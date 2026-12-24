/*
 * 用同一份 RAM 快照走通生产调用路径。安装后用新实例模拟冷启动，确认两路根并放行，
 * 然后接收 Current、Recovery 和 Next，最后接收切换后的 Current。
 * 调用点分别对应 ../examples/tc_security_commissioning_demo.c 的安装与放行，
 * 以及 ../examples/tc_security_demo.c 的上电与收帧。这里用 fixture
 * 模拟生产调用的 service，异常场景由 tc_security_exception_cases.c 执行。
 */
#include "tc_security_test_commissioning.h"
#include "tc_security_lifecycle_vectors.h"
#include "tc_security_vectors.h"
#include <stdio.h>

/* 留下失败操作和行号，便于和下面的调用对照。 */
#define CHECK_NORMAL(condition, operation) do { if (!(condition)) { \
    fprintf(stderr, "TC_SECURITY_NORMAL_DEMO FAIL %s line=%d\n", operation, __LINE__); \
    return 1; \
} } while (0)

/* maintenance 模拟工装授权和星地确认，platform 模拟星务服务。 */
int tcsec_test_normal_path(commissioning_fixture_t *fixture,
                            const tcsec_demo_platform_t *platform,
                            const tcsec_demo_commissioning_t *maintenance)
{
    tcsec_production_demo_t before_restart = {0};
    tcsec_production_demo_t runtime = {0};
    tcsec_result_t result;
    tcsec_runtime_status_t status;

    /* 工装完成授权，存储报告快照已写入并读回。安装成功后仍保持停收。 */
    fixture->install_authorized = true;
    fixture->snapshot_verified = true;
    CHECK_NORMAL(tcsec_demo_install(&before_restart, maintenance), "Install");
    CHECK_NORMAL(fixture->stage == INSTALLED && before_restart.phase == TCSEC_DEMO_RESTART_REQUIRED, "Installed state");

    /* 换用零初始化实例模拟冷启动，只沿用已提交的存储。启动成功后才能确认根。 */
    CHECK_NORMAL(tc_security_demo_boot(&runtime, platform, fixture) == TCSEC_OK &&
                 runtime.phase == TCSEC_DEMO_FIRST_BOOT, "Cold boot");
    fixture->current_confirmed = true;
    fixture->recovery_confirmed = true;
    fixture->operator_approved = true;
    CHECK_NORMAL(tcsec_demo_finish_first_boot(&runtime, maintenance), "First release");
    CHECK_NORMAL(runtime.phase == TCSEC_DEMO_RECEIVING && fixture->receipt_sent, "Release receipt");
    puts("TC_SECURITY_NORMAL_DEMO COMMISSIONING PASS");

    /* 把完整密帧交给同一收帧入口，由库识别关联。Current 交付业务明文。 */
    CHECK_NORMAL(tcsec_demo_on_tc_frame(&runtime, lifecycle_before_rotation,
                                       sizeof(lifecycle_before_rotation), &result) == TCSEC_OK &&
                 result.profile == TCSEC_PROFILE_ORDINARY_CURRENT &&
                 fixture->delivered == 1u, "Current");
    puts("TC_SECURITY_NORMAL_DEMO CURRENT PASS");

    /* Recovery 只上报管理事件，把新根留在 Pending，当前业务关联继续有效。 */
    CHECK_NORMAL(tcsec_demo_on_tc_frame(&runtime, recovery_frame, sizeof(recovery_frame),
                                       &result) == TCSEC_ROOT_PREPARED, "Recovery");
    CHECK_NORMAL(result.plaintext_length == 0u && fixture->delivered == 1u &&
                 fixture->last_event == TCSEC_ROOT_PREPARED &&
                 fixture->store.snapshot.ordinary.pending_root_present, "Pending state");

    /* 在同一任务中查询非密状态，管理事件保留完整的 64 位换根事务号。 */
    CHECK_NORMAL(tcsec_get_runtime_status(&runtime.context, &status) == TCSEC_OK &&
                 !status.reception_paused && status.pending_root_present == 1u &&
                 status.pending_root_version == 8u &&
                 status.pending_transaction_id == UINT64_C(0x0102030405060708), "Pending event");

    /* 获准的 Next 帧触发持久提升，交付明文并上报事件。后续普通帧走新 Current。 */
    CHECK_NORMAL(tcsec_demo_on_tc_frame(&runtime, next_frame, sizeof(next_frame),
                                       &result) == TCSEC_EPOCH_PROMOTED, "Next promotion");
    CHECK_NORMAL(fixture->last_event == TCSEC_EPOCH_PROMOTED && fixture->delivered == 2u &&
                 fixture->store.snapshot.ordinary.root_version == 8u &&
                 fixture->store.snapshot.ordinary.current_epoch == 9u &&
                 !fixture->store.snapshot.ordinary.pending_root_present, "Promoted state");
    CHECK_NORMAL(tcsec_get_runtime_status(&runtime.context, &status) == TCSEC_OK &&
                 !status.reception_paused && status.root_version == 8u &&
                 !status.pending_root_present && status.pending_root_version == 0u &&
                 status.pending_transaction_id == 0u, "Promotion event");
    CHECK_NORMAL(tcsec_demo_on_tc_frame(&runtime, lifecycle_after_rotation,
                                       sizeof(lifecycle_after_rotation), &result) == TCSEC_OK &&
                 result.profile == TCSEC_PROFILE_ORDINARY_CURRENT &&
                 fixture->delivered == 3u, "New Current");
    puts("TC_SECURITY_NORMAL_DEMO ROTATION PASS");
    puts("TC_SECURITY_NORMAL_DEMO PASS");
    return 0;
}

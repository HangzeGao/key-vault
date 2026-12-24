/* 提供主机 RAM 平台和首装回调。首装异常回归检查授权、中断续办和放行门控。
 * 正常路径用例共用这些回调，生命周期回归继续验证故障恢复及模拟退役。 */
#if defined(TCSEC_ENABLE_TESTS) && !defined(__BM3883Y__) && !defined(__sparc__)

#include "tc_security_test_commissioning.h"
#include "tc_security_lifecycle_vectors.h"
#include "tc_security_vectors.h"
#include <stdio.h>
#include <string.h>

/* 模拟一次获准的首装事务。已装星时拒绝再次安装。 */
static bool verify_install_authorization(void *user)
{
    const commissioning_fixture_t *fixture = user;
    /* 该用例只有一个获准事务，装星中允许同一事务续办。 */
    return fixture->install_authorized &&
           (fixture->stage == FACTORY || fixture->stage == INSTALLING);
}

/* 模拟先保存装星中记录，装星中断后可按同一事务续办。 */
static bool record_installing(void *user)
{
    commissioning_fixture_t *fixture = user;
    fixture->stage = INSTALLING;
    return true;
}

/* 用公开快照模拟授权包导入及读回。失败时保持装星中，留给维护流程续办。 */
static bool install_and_verify_snapshot(void *user)
{
    commissioning_fixture_t *fixture = user;
    /* 仅允许在已记录装星中且读回核验成功的情况下发布快照。 */
    if (fixture->stage != INSTALLING || !fixture->snapshot_verified)
        return false;
    fixture->store.snapshot = fixture->lifecycle ? recovery_seed() : seed;
    return true;
}

/* 快照确认后记录已装星。后续冷启动可以加载，但入口仍受放行状态控制。 */
static bool record_installed(void *user)
{
    commissioning_fixture_t *fixture = user;
    fixture->stage = INSTALLED;
    return true;
}

/* 已装星记录写成，但维护任务未收到确认。 */
static bool lose_installed_confirmation(void *user)
{
    record_installed(user);
    return false;
}

/* 模拟冷启动后 Current 根的双向确认结果。 */
static bool confirm_current(void *user)
{
    const commissioning_fixture_t *fixture = user;
    return fixture->current_confirmed;
}

/* 模拟独立的 Recovery 根确认结果，和 Current 分别验证。 */
static bool confirm_recovery(void *user)
{
    const commissioning_fixture_t *fixture = user;
    return fixture->recovery_confirmed;
}

/* 模拟先审批、后提交持久放行记录。未审批时保留停收。 */
static bool approve_and_commit_release(void *user)
{
    commissioning_fixture_t *fixture = user;
    /* 审批未通过时不生成持久放行记录。 */
    if (!fixture->operator_approved)
        return false;
    ++fixture->approvals;
    fixture->released = true;
    return true;
}

/* 记录星务是否在已提交放行之后发布过回执。认证报文由实机服务提供。 */
static void publish_test_receipt(void *user)
{
    commissioning_fixture_t *fixture = user;
    fixture->receipt_sent = fixture->released;
}

/* 模拟启动和重载后读取持久放行记录。 */
static tcsec_demo_release_t test_read_release(void *user)
{
    const commissioning_fixture_t *fixture = user;
    if (fixture->stage != INSTALLED) return TCSEC_DEMO_BLOCKED;
    if (!fixture->released) return TCSEC_DEMO_AWAITING_RELEASE;
    return fixture->block_release_readback ? TCSEC_DEMO_BLOCKED : TCSEC_DEMO_AUTHORIZED;
}

/* 只有已装星才允许读快照。未装星和装星中均保持停收。 */
static tcsec_status_t check_test_commissioning(void *user)
{
    const commissioning_fixture_t *fixture = user;
    if (fixture->stage == RETIRED) return TCSEC_STORAGE_UNAVAILABLE;
    return fixture->stage == INSTALLED ? TCSEC_OK : TCSEC_STORAGE_NOT_COMMISSIONED;
}

/* 返回 RAM 夹具模拟的已确认快照。 */
static tcsec_status_t read_test_snapshot(void *user, tcsec_config_t *out)
{
    const commissioning_fixture_t *fixture = user;
    *out = fixture->store.snapshot;
    return TCSEC_OK;
}

/* 四种提交共用 RAM 模型。确认丢失时保留已经应用的重放窗口。 */
static tcsec_commit_result_t commit_test_change(void *user, const tcsec_commit_t *change)
{
    commissioning_fixture_t *fixture = user;
    if (fixture->stage != INSTALLED) return TCSEC_COMMIT_REJECTED;
    const tcsec_commit_result_t rc = tcsec_test_demo_commit(&fixture->store, change);
    if (fixture->lose_replay_confirmation && change->kind == TCSEC_COMMIT_ORDINARY_REPLAY &&
        rc == TCSEC_COMMIT_NEW)
        return TCSEC_COMMIT_UNCERTAIN;
    return rc;
}

/* 普通帧按公开样本比对。生命周期中的首个 Next 使用专用测试指令。 */
static void check_test_command(void *user, const uint8_t *plaintext, size_t length)
{
    commissioning_fixture_t *fixture = user;
    const char next_marker[] = "DEMO ONLY!";
    const bool current = length == sizeof(expected) && memcmp(plaintext, expected, length) == 0;
    const bool next = fixture->lifecycle && length == 6u + sizeof(next_marker) - 1u &&
        memcmp(plaintext + 6, next_marker, sizeof(next_marker) - 1u) == 0;
    if (current || next)
        ++fixture->delivered;
}

/* 记录管理事件或故障状态，供生命周期用例检查。 */
static void record_test_event(void *user, tcsec_status_t status, const tcsec_result_t *result)
{
    commissioning_fixture_t *fixture = user;
    (void)result;
    fixture->last_event = status;
}

/* 第一个失败的断言立即退出，行号用于定位验收步骤。 */
#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "TC_SECURITY_COMMISSIONING_DEMO FAIL line=%d\n", __LINE__); \
    return 1; \
} } while (0)

/* 擦除主机夹具持有的公开测试材料。实际退役须由板级服务提供证据。 */
static void wipe_test_object(void *object, size_t length)
{
    volatile uint8_t *bytes = object;
    while (length-- != 0u) *bytes++ = 0u;
}

/* 延续同一笔首装事务和持久快照，直到主机模型拒绝重新启用。 */
static int finish_lifecycle(tcsec_production_demo_t *runtime, commissioning_fixture_t *fixture,
                            const tcsec_demo_platform_t *platform,
                            const tcsec_demo_commissioning_t *maintenance)
{
    tcsec_result_t result;
    CHECK(tcsec_demo_on_tc_frame(runtime, recovery_frame, sizeof(recovery_frame), &result) ==
          TCSEC_ROOT_PREPARED);
    CHECK(fixture->last_event == TCSEC_ROOT_PREPARED && fixture->delivered == 1u &&
          fixture->store.snapshot.ordinary.pending_root_present);
    CHECK(tcsec_demo_reload_tc(runtime) == TCSEC_OK && runtime->phase == TCSEC_DEMO_RECEIVING);
    CHECK(tcsec_demo_on_tc_frame(runtime, next_frame, sizeof(next_frame), &result) == TCSEC_EPOCH_PROMOTED);
    CHECK(fixture->last_event == TCSEC_EPOCH_PROMOTED && fixture->delivered == 2u &&
          fixture->store.snapshot.ordinary.root_version == 8u &&
          fixture->store.snapshot.ordinary.current_epoch == 9u &&
          !fixture->store.snapshot.ordinary.pending_root_present);
    CHECK(tcsec_demo_on_tc_frame(runtime, lifecycle_after_rotation, sizeof(lifecycle_after_rotation),
                                &result) == TCSEC_OK);
    CHECK(fixture->delivered == 3u);
    puts("TC_SECURITY_LIFECYCLE ROTATION PASS");

    /* 先写入重放窗口，再丢失提交确认。停收且暂不交付该指令。 */
    fixture->lose_replay_confirmation = true;
    CHECK(tcsec_demo_on_tc_frame(runtime, lifecycle_storage_fault, sizeof(lifecycle_storage_fault),
                                &result) == TCSEC_STORAGE_COMMIT_UNCERTAIN);
    CHECK(runtime->phase == TCSEC_DEMO_STOPPED && fixture->delivered == 3u &&
          fixture->last_event == TCSEC_STORAGE_COMMIT_UNCERTAIN);
    /* 停收后只能重载。即使原审批条件仍满足，也不能走首次放行。 */
    fixture->receipt_sent = false;
    CHECK(!tcsec_demo_finish_first_boot(runtime, maintenance));
    CHECK(!tcsec_demo_install(runtime, maintenance));
    CHECK(runtime->phase == TCSEC_DEMO_STOPPED && !fixture->receipt_sent && fixture->approvals == 1u);
    fixture->lose_replay_confirmation = false;
    CHECK(tcsec_demo_reload_tc(runtime) == TCSEC_OK && runtime->phase == TCSEC_DEMO_RECEIVING);
    CHECK(tcsec_demo_on_tc_frame(runtime, lifecycle_storage_fault, sizeof(lifecycle_storage_fault),
                                &result) == TCSEC_REPLAY_REJECTED);
    CHECK(fixture->delivered == 3u);
    puts("TC_SECURITY_LIFECYCLE STORAGE RECOVERY PASS");

    /* 模拟受控退役。终止标记独立于快照，关闭入口后清除主机持有的运行副本。 */
    runtime->phase = TCSEC_DEMO_STOPPED;
    fixture->released = false;
    fixture->stage = RETIRED;
    wipe_test_object(runtime, sizeof(*runtime));
    wipe_test_object(&fixture->store, sizeof(fixture->store));
    static const demo_store_t empty_store;
    static const tcsec_production_demo_t empty_runtime;
    CHECK(memcmp(&fixture->store, &empty_store, sizeof(empty_store)) == 0);
    CHECK(memcmp(runtime, &empty_runtime, sizeof(empty_runtime)) == 0);

    /* 用新实例模拟重启。即使旧快照重新出现，同一首装授权也不能恢复业务。 */
    static tcsec_production_demo_t retired_restart;
    CHECK(tc_security_demo_boot(&retired_restart, platform, fixture) == TCSEC_STORAGE_UNAVAILABLE);
    fixture->store.snapshot = recovery_seed();
    CHECK(tc_security_demo_boot(&retired_restart, platform, fixture) == TCSEC_STORAGE_UNAVAILABLE);
    CHECK(!tcsec_demo_install(&retired_restart, maintenance) && fixture->stage == RETIRED);
    CHECK(tcsec_demo_on_tc_frame(&retired_restart, lifecycle_after_rotation, sizeof(lifecycle_after_rotation),
                                &result) == TCSEC_RECEPTION_PAUSED);
    CHECK(retired_restart.phase == TCSEC_DEMO_NEW && result.plaintext_length == 0u && fixture->delivered == 3u);
    wipe_test_object(&fixture->store, sizeof(fixture->store));
    puts("TC_SECURITY_LIFECYCLE RETIREMENT PASS");
    return 0;
}

/* 按主机命令选择正常流程、首装异常回归或包含退役的生命周期回归。 */
int main(int argc, char **argv)
{
    /* 步骤 1。绑定 RAM 平台和维护回调，预留重启前后两个零初始化实例。 */
    static commissioning_fixture_t fixture;
    static tcsec_production_demo_t before_restart, after_restart;
    const bool normal = argc == 2 && strcmp(argv[1], "--normal") == 0;
    const bool lifecycle = argc == 2 && strcmp(argv[1], "--lifecycle") == 0;
    CHECK(argc == 1 || normal || lifecycle);
    fixture.lifecycle = normal || lifecycle;
    const tcsec_demo_platform_t platform = {
        .check_commissioning = check_test_commissioning,
        .read_verified_snapshot = read_test_snapshot,
        .save_auth_budget = commit_test_change,
        .save_replay = commit_test_change,
        .save_promotion = commit_test_change,
        .save_root_prepare = commit_test_change,
        .read_release = test_read_release,
        .check_command = check_test_command,
        .report_tc_event = record_test_event
    };
    const tcsec_demo_commissioning_t maintenance = {
        .user_context = &fixture,
        .verify_install_authorization = verify_install_authorization,
        .record_installing = record_installing,
        .install_and_verify_snapshot = install_and_verify_snapshot,
        .record_installed = record_installed,
        .confirm_current_after_cold_boot = confirm_current,
        .confirm_recovery_after_cold_boot = confirm_recovery,
        .approve_and_commit_release = approve_and_commit_release,
        .publish_release_receipt = publish_test_receipt
    };

    if (normal)
        return tcsec_test_normal_path(&fixture, &platform, &maintenance);

    const uint8_t *first_frame = lifecycle ? lifecycle_before_rotation : frame;
    const size_t first_length = lifecycle ? sizeof(lifecycle_before_rotation) : sizeof(frame);

    /* 缺任一维护回调都必须在首笔写入前拒绝。 */
    tcsec_result_t result = {.plaintext_length = 9u};
    CHECK(tc_security_demo_boot(NULL, &platform, &fixture) == TCSEC_INVALID_ARGUMENT);
    CHECK(tcsec_demo_reload_tc(NULL) == TCSEC_INVALID_ARGUMENT);
    CHECK(tcsec_demo_on_tc_frame(NULL, first_frame, first_length, &result) == TCSEC_INVALID_ARGUMENT);
    CHECK(result.plaintext_length == 0u);
    CHECK(tcsec_demo_on_tc_frame(&before_restart, first_frame, first_length, NULL) == TCSEC_INVALID_ARGUMENT);
    CHECK(!tcsec_demo_install(NULL, &maintenance) && !tcsec_demo_install(&before_restart, NULL));
    fixture.install_authorized = true;
    fixture.snapshot_verified = true;
#define MISSING(field) do { \
    tcsec_demo_commissioning_t missing = maintenance; \
    missing.field = NULL; \
    CHECK(!tcsec_demo_install(&before_restart, &missing)); \
    CHECK(fixture.stage == FACTORY && before_restart.phase == TCSEC_DEMO_NEW); \
} while (0)
    MISSING(verify_install_authorization);
    MISSING(record_installing);
    MISSING(install_and_verify_snapshot);
    MISSING(record_installed);
    MISSING(confirm_current_after_cold_boot);
    MISSING(confirm_recovery_after_cold_boot);
    MISSING(approve_and_commit_release);
    MISSING(publish_release_receipt);
#undef MISSING
    fixture.install_authorized = false;
    fixture.snapshot_verified = false;

    /* 步骤 2。先走未装星和无授权两条拒绝路径，再补授权。 */
    CHECK(tc_security_demo_boot(&before_restart, &platform, &fixture) == TCSEC_STORAGE_NOT_COMMISSIONED);
    CHECK(!tcsec_demo_install(&before_restart, &maintenance) && fixture.stage == FACTORY);
    fixture.install_authorized = true;
    /* 让第一次写入未通过读回核验。再次启动时仍报告未完成首装。 */
    CHECK(!tcsec_demo_install(&before_restart, &maintenance) && fixture.stage == INSTALLING);
    CHECK(tc_security_demo_boot(&before_restart, &platform, &fixture) == TCSEC_STORAGE_NOT_COMMISSIONED);
    fixture.snapshot_verified = true;
    /* 步骤 3。同一事务续办完成后仍停收。验证重复安装和断电前放行均被拒。 */
    CHECK(tcsec_demo_install(&before_restart, &maintenance));
    CHECK(fixture.stage == INSTALLED && before_restart.phase == TCSEC_DEMO_RESTART_REQUIRED);
    CHECK(!tcsec_demo_install(&before_restart, &maintenance));
    CHECK(tc_security_demo_boot(&before_restart, &platform, &fixture) == TCSEC_RECEPTION_PAUSED);
    CHECK(tcsec_demo_reload_tc(&before_restart) == TCSEC_RECEPTION_PAUSED);
    CHECK(!tcsec_demo_finish_first_boot(&before_restart, &maintenance));

    /* 步骤 4。用新实例模拟断电后启动，沿用已提交的存储对象。
     * 预期启动返回 TCSEC_OK，但实际放行之前入口保持关闭。 */
    CHECK(tc_security_demo_boot(&after_restart, &platform, &fixture) == TCSEC_OK);
    /* 只确认 Current 或两路均确认但尚无审批，均不给星务开放入口。 */
    fixture.current_confirmed = true;
    CHECK(!tcsec_demo_finish_first_boot(&after_restart, &maintenance));
    fixture.recovery_confirmed = true;
    CHECK(!tcsec_demo_finish_first_boot(&after_restart, &maintenance));
    CHECK(after_restart.phase == TCSEC_DEMO_FIRST_BOOT && !fixture.receipt_sent);
    CHECK(tcsec_demo_on_tc_frame(&after_restart, first_frame, first_length, &result) == TCSEC_RECEPTION_PAUSED);
    CHECK(fixture.delivered == 0u && fixture.store.snapshot.ordinary.current_auth_used == 0u);

    /* 步骤 5。补审批并确认持久放行，检查入口、回执及首帧交付。 */
    fixture.operator_approved = true;
    tcsec_demo_commissioning_t incomplete = maintenance;
    incomplete.publish_release_receipt = NULL;
    CHECK(!tcsec_demo_finish_first_boot(&after_restart, &incomplete));
    CHECK(!fixture.released && fixture.approvals == 0u);
    CHECK(tcsec_demo_finish_first_boot(&after_restart, &maintenance));
    CHECK(!tcsec_demo_finish_first_boot(&after_restart, &maintenance));
    CHECK(!tcsec_demo_install(&after_restart, &maintenance));
    CHECK(tc_security_demo_boot(&after_restart, &platform, &fixture) == TCSEC_ALREADY_INITIALIZED);
    CHECK(fixture.approvals == 1u);
    CHECK(after_restart.phase == TCSEC_DEMO_RECEIVING && fixture.receipt_sent);
    CHECK(tcsec_demo_on_tc_frame(&after_restart, first_frame, first_length, &result) == TCSEC_OK);
    CHECK(fixture.delivered == 1u && fixture.store.snapshot.ordinary.current_auth_used == 2u);
    CHECK(tcsec_demo_on_tc_frame(&after_restart, first_frame, first_length, &result) == TCSEC_REPLAY_REJECTED);
    CHECK(fixture.delivered == 1u);
    if (lifecycle) {
        puts("TC_SECURITY_LIFECYCLE COMMISSIONING AND CURRENT PASS");
        if (finish_lifecycle(&after_restart, &fixture, &platform, &maintenance)) return 1;
        puts("TC_SECURITY_LIFECYCLE PASS");
        return 0;
    }

    /* 步骤 6。撤销放行再重载。预期返回 TCSEC_OK，入口仍然关闭。 */
    fixture.released = false;
    CHECK(tcsec_demo_reload_tc(&after_restart) == TCSEC_OK &&
          after_restart.phase == TCSEC_DEMO_STOPPED);
    CHECK(!tcsec_demo_finish_first_boot(&after_restart, &maintenance));

    /* 独立事务。放行写入后读回失败，禁止重复提交或提前签发回执。 */
    commissioning_fixture_t separate = {.install_authorized = true, .snapshot_verified = true,
        .current_confirmed = true, .recovery_confirmed = true, .operator_approved = true,
        .block_release_readback = true};
    tcsec_demo_commissioning_t retry = maintenance;
    retry.user_context = &separate;
    retry.record_installed = lose_installed_confirmation;
    tcsec_production_demo_t interrupted = {0};
    CHECK(!tcsec_demo_install(&interrupted, &retry));
    CHECK(separate.stage == INSTALLED && interrupted.phase == TCSEC_DEMO_RESTART_REQUIRED);
    CHECK(tc_security_demo_boot(&interrupted, &platform, &separate) == TCSEC_RECEPTION_PAUSED);
    CHECK(!tcsec_demo_install(&interrupted, &retry));
    tcsec_production_demo_t locked = {0};
    CHECK(tc_security_demo_boot(&locked, &platform, &separate) == TCSEC_OK);
    CHECK(!tcsec_demo_finish_first_boot(&locked, &retry));
    CHECK(separate.released && !separate.receipt_sent && locked.phase == TCSEC_DEMO_STOPPED);
    CHECK(!tcsec_demo_finish_first_boot(&locked, &retry) && separate.approvals == 1u);
    CHECK(tcsec_demo_on_tc_frame(&locked, first_frame, first_length, &result) == TCSEC_RECEPTION_PAUSED);
    CHECK(result.plaintext_length == 0u && separate.store.snapshot.ordinary.current_auth_used == 0u);
    tcsec_production_demo_t rebooted = {0};
    CHECK(tc_security_demo_boot(&rebooted, &platform, &separate) == TCSEC_OK);
    CHECK(rebooted.phase == TCSEC_DEMO_STOPPED && !tcsec_demo_finish_first_boot(&rebooted, &retry));
    separate.block_release_readback = false;
    CHECK(tcsec_demo_reload_tc(&rebooted) == TCSEC_OK && rebooted.phase == TCSEC_DEMO_RECEIVING);
    CHECK(separate.approvals == 1u && !separate.receipt_sent);

    /* 启动后、确认前可信阶段发生变化，禁止进入审批。 */
    tcsec_production_demo_t changed = {0};
    CHECK(tc_security_demo_boot(&changed, &platform, &fixture) == TCSEC_OK);
    fixture.stage = RETIRED;
    CHECK(!tcsec_demo_finish_first_boot(&changed, &maintenance));
    CHECK(changed.phase == TCSEC_DEMO_STOPPED && fixture.approvals == 1u);
    puts("TC_SECURITY_COMMISSIONING_DEMO PASS");
    return 0;
}

#endif

/*
 * 模拟重放窗口写入失败和写入后确认丢失，验证两种故障都会触发停收。
 * 快照暂不可读时重载仍保持停收。修复后，用同一测试帧核对重放窗口是否已保存。
 */
#include "tc_security_test_fixtures.h"
#include "tc_security_vectors.h"
#include <string.h>

/* 测试回调。预算照常写入，保存重放窗口时在写入之前返回故障。 */
static tcsec_commit_result_t demo_fail_before_replay_write(void *user,
                                                          const tcsec_commit_t *change)
{
    /* 只有普通重放窗口写入失败，前置的预算预留仍按正常路径保存。 */
    if (change->kind == TCSEC_COMMIT_ORDINARY_REPLAY)
        return TCSEC_COMMIT_PERSISTENCE_FAILED;
    return tcsec_test_demo_commit(user, change);
}

/* 测试回调。先正常写入。重放窗口已保存时，模拟提交确认没有返回。 */
static tcsec_commit_result_t demo_lose_replay_write_confirmation(void *user,
                                                                const tcsec_commit_t *change)
{
    const tcsec_commit_result_t rc = tcsec_test_demo_commit(user, change);
    /* 已成功写入才模拟确认丢失。其余提交结果照常返回。 */
    if (change->kind == TCSEC_COMMIT_ORDINARY_REPLAY && rc == TCSEC_COMMIT_NEW)
        return TCSEC_COMMIT_UNCERTAIN;
    return rc;
}

/* 模拟重载时仍打不开可信存储。保持 out 原样，由调用方处理失败。 */
static tcsec_status_t demo_snapshot_unavailable(void *user, tcsec_config_t *out)
{
    (void)user;
    (void)out;
    return TCSEC_STORAGE_UNAVAILABLE;
}

typedef struct {
    demo_store_t store;
    tcsec_production_demo_t runtime;
} demo_storage_recovery_case_t;

/* 每个用例持有独立的 RAM 快照。初次启动时注册该用例的故障回调。 */
static int demo_storage_recovery(demo_storage_recovery_case_t *scenario,
                                 tcsec_state_commit_fn test_commit,
                                 tcsec_status_t fault_status, demo_frame_output_t *out)
{
    demo_store_t *store = &scenario->store;
    tcsec_production_demo_t *context = &scenario->runtime;
    store->snapshot = seed;
    store->commissioned = true;
    tcsec_demo_platform_t repairable_service = tcsec_test_demo_platform;
    repairable_service.save_replay = test_commit;
    tcsec_status_t rc = tc_security_demo_boot(context, &repairable_service, store);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Storage recovery init", rc);

    /* 写入失败和确认丢失都关闭星务接收入口，保留原故障码且不交付明文。 */
    rc = tcsec_test_demo_receive(context, frame, sizeof(frame), out);
    if (rc != fault_status) return tcsec_test_demo_error("Storage commit fault", rc);
    if (out->delivery != DEMO_CLOSE_INGRESS || out->queued_length != 0u ||
        out->event_status != fault_status || out->result.plaintext_length != 0u)
        return tcsec_test_demo_error("Storage fault delivery", TCSEC_OK);

    tcsec_runtime_status_t status;
    rc = tcsec_get_runtime_status(&context->context, &status);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Paused status query", rc);
    /* 状态查询本身成功，再用 reception_paused 和 last_status 确认停收及其原因。 */
    if (!status.reception_paused || status.last_status != fault_status)
        return tcsec_test_demo_error("Expected paused state", TCSEC_OK);

    /* 修复前尝试重载。可信快照不可读时，保留停收且后续帧不进入密码模块。 */
    repairable_service.read_verified_snapshot = demo_snapshot_unavailable;
    rc = tcsec_demo_reload_tc(context);
    if (rc != TCSEC_STORAGE_UNAVAILABLE)
        return tcsec_test_demo_error("Storage recovery unavailable", rc);
    rc = tcsec_test_demo_receive(context, frame, sizeof(frame), out);
    if (rc != TCSEC_RECEPTION_PAUSED)
        return tcsec_test_demo_error("Receive before storage repair", rc);
    if (context->phase != TCSEC_DEMO_STOPPED || out->queued_length != 0u ||
        out->result.plaintext_length != 0u)
        return tcsec_test_demo_error("Closed ingress after failed reload", TCSEC_OK);
    tcsec_test_demo_line("TC_SECURITY_EXCEPTION_DEMO Unavailable snapshot stays paused PASS");

    /* RAM 服务恢复正常写入。实机先由存储服务核验提交锚和可信快照，
     * 再在帧间复位同一实例，沿用已注册回调及 user_context。
     * 复位成功后还需核验放行，重放结果不能用来判断指令是否已执行。 */
    repairable_service.read_verified_snapshot = tcsec_test_demo_platform.read_verified_snapshot;
    repairable_service.save_replay = tcsec_test_demo_commit;
    rc = tcsec_demo_reload_tc(context);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Storage recovery reload", rc);
    rc = tcsec_get_runtime_status(&context->context, &status);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Storage recovery status", rc);
    /* 两种故障都发生在预算提交之后，重载必须恢复这两次预留。 */
    if (status.reception_paused || status.current_auth_used != 2u)
        return tcsec_test_demo_error("Expected restored budget", TCSEC_OK);

    /* 用固定测试帧验证加载的窗口，指令执行结果需另查星务业务记录。 */
    rc = tcsec_test_demo_receive(context, frame, sizeof(frame), out);
    if (fault_status == TCSEC_STORAGE_COMMIT_UNCERTAIN) {
        /* 已写入的窗口在重载后继续生效。重放拒绝发生在预算预留前。 */
        if (rc != TCSEC_REPLAY_REJECTED) return tcsec_test_demo_error("Previously committed frame", rc);
        if (out->delivery != DEMO_NO_DELIVERY || out->result.plaintext_length != 0u ||
            store->snapshot.ordinary.current_auth_used != 2u)
            return tcsec_test_demo_error("Replay after storage recovery", TCSEC_OK);
        tcsec_test_demo_line("TC_SECURITY_DEMO Storage recovery PASS (confirmation lost)");
    } else {
        /* 窗口未写入，重载后原帧仍可认证并交付。这次认证重新预留两次。 */
        const bool delivered = out->delivery == DEMO_ORDINARY_PLAINTEXT &&
            out->result.plaintext_length == sizeof(expected) &&
            memcmp(out->plaintext, expected, sizeof(expected)) == 0;
        tcsec_test_demo_wipe(out->plaintext, sizeof(out->plaintext));
        if (rc != TCSEC_OK) return tcsec_test_demo_error("Retry uncommitted frame", rc);
        if (!delivered || store->snapshot.ordinary.current_auth_used != 4u)
            return tcsec_test_demo_error("Retry after failed write", TCSEC_OK);
        tcsec_test_demo_line("TC_SECURITY_DEMO Storage recovery PASS (write failed)");
    }
    return 0;
}

/* 两种故障各用独立的实例和快照。 */
int tcsec_test_storage(demo_frame_output_t *out)
{
    static demo_storage_recovery_case_t write_failed, confirmation_lost;
    if (demo_storage_recovery(&write_failed, demo_fail_before_replay_write,
                              TCSEC_PERSISTENCE_FAILED, out)) return 1;
    return demo_storage_recovery(&confirmation_lost, demo_lose_replay_write_confirmation,
                                 TCSEC_STORAGE_COMMIT_UNCERTAIN, out);
}

/*
 * 用同一个实例验证 Recovery 准备换根、同一事务再次确认，以及后续 Next 帧的处理。
 * 任务规则通过时检查提升和明文交付。规则拒绝时检查原有 Current 和 Pending 保留。
 */
#include "tc_security_test_fixtures.h"
#include "tc_security_vectors.h"
#include <string.h>

/* 本用例先准备根版本 8。此时 Current 仍是代次 8、根版本 7。
 * 实机中准备成功由星务上报，地面核对后才发送匹配的 Next 普通帧。 */
static int demo_recovery(tcsec_production_demo_t *context, const tcsec_config_t *store,
                         demo_frame_output_t *out)
{
    /* 此处收到的是完整换根准备密帧，仍用普通收帧入口。
     * ROOT_PREPARED 表示库已确认待生效状态的提交。 */
    tcsec_status_t rc = tcsec_test_demo_receive(context, recovery_frame, sizeof(recovery_frame), out);
    if (rc != TCSEC_ROOT_PREPARED) return tcsec_test_demo_error("Recovery prepare", rc);
    const tcsec_result_t *result = &out->result;
    /* 首次准备只上报管理事件，事件携带本帧的 Recovery SPI 和计数。 */
    if (out->delivery != DEMO_RECOVERY_EVENT || out->queued_length != 0u ||
        out->event_status != TCSEC_ROOT_PREPARED ||
        result->profile != TCSEC_PROFILE_ROOT_PREPARE || result->plaintext_length != 0u ||
        result->spi != 0x7002 || result->iv_counter != UINT32_C(0x01020304))
        return tcsec_test_demo_error("Recovery result", TCSEC_OK);

    /* recovery_retry 使用新帧计数发送同一事务。期望确认原有 Pending，
     * 并更新 Recovery 重放窗口，管理结果仍然没有业务明文。 */
    rc = tcsec_test_demo_receive(context, recovery_retry, sizeof(recovery_retry), out);
    if (rc != TCSEC_ROOT_ALREADY_PREPARED) return tcsec_test_demo_error("Recovery retry", rc);
    /* 幂等确认仍走管理路径，不能分发普通指令。 */
    if (out->delivery != DEMO_RECOVERY_EVENT || out->queued_length != 0u ||
        out->event_status != TCSEC_ROOT_ALREADY_PREPARED || result->plaintext_length != 0u)
        return tcsec_test_demo_error("Recovery retry delivery", TCSEC_OK);
    /* 重载后 Current 仍是 SPI 0x2001、根版本 7。快照里的待生效根版本 8
     * 和事务号应完整保留，下一用例沿用同一实例和快照。 */
    rc = tcsec_demo_reload_tc(context);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Recovery reload", rc);
    tcsec_runtime_status_t status;
    rc = tcsec_get_runtime_status(&context->context, &status);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Recovery status", rc);
    /* 核对 Current 未切换，且同一 Pending 事务在重载后仍可用。 */
    if (!status.pending_root_present || status.current_spi != 0x2001 || status.root_version != 7u ||
        store->ordinary.pending_root_version != 8u ||
        store->ordinary.pending_transaction_id != UINT64_C(0x0102030405060708))
        return tcsec_test_demo_error("Recovery pending state", TCSEC_OK);

    tcsec_test_demo_line("TC_SECURITY_DEMO Recovery PASS");
    return 0;
}

/* 本用例演示有 Pending 的提升。提交成功后 Current 变为代次 9、根版本 8，
 * 并清除 Pending。策略拒绝时保留原 Current 和 Pending。 */
static int demo_next(tcsec_production_demo_t *context, const tcsec_config_t *store,
                     demo_frame_output_t *out, bool expect_promotion)
{
    /* next_frame 是为代次 9 构造的普通密帧，使用已准备的根版本 8。
     * 两种主机构建输入同一帧，各自链接不同的 Next 任务规则。 */
    tcsec_status_t rc = tcsec_test_demo_receive(context, next_frame, sizeof(next_frame), out);
    const tcsec_result_t *result = &out->result;
    if (expect_promotion) {
        /* 提升同时产生切换事件和业务明文。跳过 6 字节指令头，比对测试载荷。 */
        const char marker[] = "DEMO ONLY!";
        const bool promoted = out->delivery == DEMO_ORDINARY_PLAINTEXT &&
                              out->queued_length == result->plaintext_length &&
                              result->profile == TCSEC_PROFILE_ORDINARY_NEXT &&
                              result->plaintext_length == 6u + sizeof(marker) - 1u &&
                              result->spi == 0x2002 && result->security_epoch == 9u &&
                              memcmp(out->plaintext + 6, marker, sizeof(marker) - 1u) == 0;
        tcsec_test_demo_wipe(out->plaintext, sizeof(out->plaintext));
        if (rc != TCSEC_EPOCH_PROMOTED) return tcsec_test_demo_error("Next promotion", rc);
        if (out->event_status != TCSEC_EPOCH_PROMOTED)
            return tcsec_test_demo_error("Next promotion event", TCSEC_OK);
        if (!promoted) return tcsec_test_demo_error("Next plaintext", TCSEC_OK);
    } else {
        /* 默认规则拒绝该向量。星务丢弃此帧，业务回调不接收明文。
         * 此时提升和该帧的重放窗口均未提交，已预留的额度继续保留。 */
        if (rc != TCSEC_PLAINTEXT_REJECTED) return tcsec_test_demo_error("Next policy rejection", rc);
        if (out->delivery != DEMO_NO_DELIVERY || out->queued_length != 0u || out->event_status != TCSEC_OK ||
            result->plaintext_length != 0u)
            return tcsec_test_demo_error("Next rejected output", TCSEC_OK);
    }

    /* 无论规则放行还是拒绝，均重载一次核对实际保存的关联和预算。 */
    rc = tcsec_demo_reload_tc(context);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Next reload", rc);
    tcsec_runtime_status_t status;
    rc = tcsec_get_runtime_status(&context->context, &status);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Next status", rc);
    if (expect_promotion) {
        /* 新 Current 继承 Next 的两次预留。新的 Next 和 Pending 已重置。 */
        if (status.current_spi != 0x2002 || status.security_epoch != 9u ||
            status.root_version != 8u || status.pending_root_present || status.next_auth_used != 0u ||
            status.current_auth_used != 2u || store->ordinary.pending_transaction_id != 0u)
            return tcsec_test_demo_error("Next committed promotion", TCSEC_OK);
        tcsec_test_demo_line("TC_SECURITY_DEMO Next PASS (promoted)");
    } else {
        /* 拒绝后保留 Current 和 Pending，两次预留仍记在 Next。 */
        if (status.current_spi != 0x2001 || status.security_epoch != 8u ||
            status.root_version != 7u || !status.pending_root_present || status.next_auth_used != 2u ||
            store->ordinary.pending_transaction_id != UINT64_C(0x0102030405060708))
            return tcsec_test_demo_error("Next preserved pending state", TCSEC_OK);
        tcsec_test_demo_line("TC_SECURITY_DEMO Next PASS (policy rejected)");
    }
    return 0;
}

/* Recovery 和 Next 共用一个实例。准备完成后再验证 Next 的规则结果。 */
int tcsec_test_rotation(demo_frame_output_t *out, bool expect_promotion)
{
    static tcsec_production_demo_t context;
    static demo_store_t store;
    store.snapshot = recovery_seed();
    store.commissioned = true;
    tcsec_status_t rc = tc_security_demo_boot(&context, &tcsec_test_demo_platform, &store);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Recovery init", rc);
    if (demo_recovery(&context, &store.snapshot, out)) return 1;
    return demo_next(&context, &store.snapshot, out, expect_promotion);
}

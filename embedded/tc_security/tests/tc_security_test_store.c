/*
 * 用 RAM 保存测试用的完整快照，供冷启动和重载读回。提交回调按操作更新验证预算、
 * Current 的重放窗口、Next 的提升结果，或 Recovery 的待生效根和重放窗口。
 */
#include "tc_security_test_fixtures.h"
#include <string.h>

/* 模拟一次换根准备提交。store 是已确认的快照，change 是库提出的更新。
 * prepare 仅在本次回调期间可用，其中含事务号、根版本和新的业务根。 */
static tcsec_commit_result_t demo_save_pending(tcsec_config_t *store, const tcsec_commit_t *change)
{
    tcsec_ordinary_config_t *ordinary = &store->ordinary;
    const tcsec_root_prepare_t *prepare = change->root_prepare;
    /* 核对 Recovery SPI 及已确认的 Current 代次和根版本，拒绝对不上当前状态的提交。 */
    if (!prepare || change->spi != store->recovery.spi ||
        change->current_epoch != ordinary->current_epoch ||
        change->root_version != ordinary->root_version ||
        prepare->expected_current_root_version != ordinary->root_version)
        return TCSEC_COMMIT_REJECTED;

    if (ordinary->pending_root_present) {
        /* 已有 Pending 时，只确认事务号、目标版本和新根都相同的重试。
         * 用这次提交的 Recovery 窗口记录新计数，保留 Next 已预留的额度。 */
        if (ordinary->pending_transaction_id != prepare->transaction_id ||
            ordinary->pending_root_version != prepare->new_root_version ||
            memcmp(ordinary->pending_operational_root, prepare->new_operational_root,
                   TCSEC_ROOT_KEY_LENGTH) != 0)
            return TCSEC_COMMIT_REJECTED;
        /* 同一事务的新 Recovery 帧计数仍要写入窗口，供后续重放检查。 */
        store->recovery.replay = change->replay;
        return TCSEC_COMMIT_ALREADY_APPLIED;
    }

    /* 首次准备将新根放入 Pending。下一把工作密钥从新根派生，Next 预算从零开始。
     * 实机须把 Pending 和本帧的 Recovery 窗口作为同一事务提交。 */
    memcpy(ordinary->pending_operational_root, prepare->new_operational_root, TCSEC_ROOT_KEY_LENGTH);
    ordinary->pending_root_present = 1u;
    ordinary->pending_root_version = prepare->new_root_version;
    ordinary->pending_transaction_id = prepare->transaction_id;
    ordinary->next_auth_used = 0u;
    store->recovery.replay = change->replay;
    return TCSEC_COMMIT_NEW;
}

/* change 是只读的更新请求，指针及其 root_prepare 子对象只在本次调用有效。
 * Demo 用 RAM 赋值模拟提交。实机确认已落盘才返回 TCSEC_COMMIT_NEW。
 * 无法确认是否写成时返回 TCSEC_COMMIT_UNCERTAIN，由星务按停收和重载流程处理。
 * 本回调只保存安全状态，普通明文在 receive 返回后由星务另行处理。 */
tcsec_commit_result_t tcsec_test_demo_commit(void *user, const tcsec_commit_t *change)
{
    demo_store_t *storage = user;
    tcsec_config_t *store = &storage->snapshot;
    tcsec_ordinary_config_t *ordinary = &store->ordinary;
    /* Recovery 更新独立窗口，并可能建立 Pending，先分派给对应处理。 */
    if (change->kind == TCSEC_COMMIT_ROOT_PREPARE)
        return demo_save_pending(store, change);

    /* 有 Pending 时，Next 归属其根版本。同根轮换时 Next 沿用当前根版本。
     * 用 SPI、代次和根版本共同定位更新目标。SPI 的转换保留 16 位回绕语义。 */
    const uint32_t next_version = ordinary->pending_root_present ?
                                      ordinary->pending_root_version : ordinary->root_version;
    const int current = change->spi == ordinary->current_spi &&
                        change->current_epoch == ordinary->current_epoch &&
                        change->root_version == ordinary->root_version;
    const int next = change->spi == (uint16_t)(ordinary->current_spi + 1u) &&
                     change->current_epoch == ordinary->current_epoch + 1u &&
                     change->root_version == next_version;
    /* 普通提交必须指向已知的 Current 或 Next，换根请求由前面单独处理。 */
    if (change->root_prepare || (!current && !next))
        return TCSEC_COMMIT_REJECTED;

    switch (change->kind) {
    case TCSEC_COMMIT_AUTH_BUDGET: {
        /* used 指向所选工作密钥的累计预留次数。模块要求旧值加 2 且不超上限。
         * 此分支只保存预算，后续认证或任务规则拒绝时也保留这次预留。 */
        uint32_t *used = current ? &ordinary->current_auth_used : &ordinary->next_auth_used;
        if (change->auth_used != *used + 2u || change->auth_used > TCSEC_ORDINARY_AUTH_LIMIT)
            return TCSEC_COMMIT_REJECTED;
        *used = change->auth_used;
        return TCSEC_COMMIT_NEW;
    }
    case TCSEC_COMMIT_ORDINARY_REPLAY:
        /* Current 认证完成后保存本帧计数对应的新窗口。预算已在前一步提交。 */
        if (!current || change->auth_used != ordinary->current_auth_used)
            return TCSEC_COMMIT_REJECTED;
        ordinary->replay = change->replay;
        return TCSEC_COMMIT_NEW;
    case TCSEC_COMMIT_EPOCH_PROMOTION:
        /* Next 提升时一次提交新的 Current。若有 Pending，则同时启用新根。
         * 本帧的新窗口和 Next 已用预算随关联迁移，未来 Next 的预算重新从零计。 */
        if (!next || change->auth_used != ordinary->next_auth_used)
            return TCSEC_COMMIT_REJECTED;
        /* 有 Pending 时同时切换业务根。同根轮换沿用当前业务根。 */
        if (ordinary->pending_root_present)
            memcpy(ordinary->operational_root, ordinary->pending_operational_root, TCSEC_ROOT_KEY_LENGTH);
        ordinary->root_version = change->root_version;
        ordinary->current_spi = change->spi;
        ordinary->current_epoch = change->current_epoch;
        ordinary->replay = change->replay;
        ordinary->current_auth_used = ordinary->next_auth_used;
        ordinary->next_auth_used = 0u;
        memset(ordinary->pending_operational_root, 0, TCSEC_ROOT_KEY_LENGTH);
        ordinary->pending_root_present = 0u;
        ordinary->pending_root_version = 0u;
        ordinary->pending_transaction_id = 0u;
        return TCSEC_COMMIT_NEW;
    default:
        /* 未识别的提交类型一律拒绝。 */
        return TCSEC_COMMIT_REJECTED;
    }
}

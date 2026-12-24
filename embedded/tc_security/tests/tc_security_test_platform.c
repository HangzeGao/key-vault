/*
 * 提供运行测试共用的 RAM 平台回调，记录收帧产生的业务交付、管理事件
 * 与故障停收，供 Current、换根和存储故障用例断言。
 * 各用例用 tc_security_demo_boot() 绑定 RAM 平台，通过 tcsec_demo_on_tc_frame()
 * 送入公开测试帧。存储故障用例在模拟修复后调用 tcsec_demo_reload_tc()。
 * 三个函数都和生产共用。
 * 内置向量的航天器标识为 0x001，任务标识为 17H（0x017）。
 */
#include "tc_security_test_fixtures.h"
#include <string.h>

/* 模拟独立首装记录。未装星时由生产示例停止加载流程。 */
static tcsec_status_t test_check_commissioning(void *user)
{
    const demo_store_t *store = user;
    return store->commissioned ? TCSEC_OK : TCSEC_STORAGE_NOT_COMMISSIONED;
}

/* 从 RAM 复制完整快照，模拟从可信提交锚加载。生产包装层把核验后的快照
 * 交给库，擦除自身临时副本。库在使用后清理它提供的输出空间。 */
static tcsec_status_t test_read_verified_snapshot(void *user, tcsec_config_t *out)
{
    const demo_store_t *store = user;
    *out = store->snapshot;
    return TCSEC_OK;
}

/* stage 定位失败步骤。传入异常 rc 时打印数值。断言未通过时传 TCSEC_OK，
 * 日志显示 mismatch。日志只包含步骤和状态码。 */
int tcsec_test_demo_error(const char *stage, tcsec_status_t rc)
{
    tcsec_test_demo_failure(stage, rc);
    return 1;
}

/* 擦除测试断言持有的明文副本。生产示例独立清理自己的收帧缓冲。 */
void tcsec_test_demo_wipe(uint8_t *data, size_t length)
{
    volatile uint8_t *output = data;
    for (size_t i = 0; i < length; ++i) output[i] = 0u;
}

/* 测试经生产示例分发，只把业务明文和事件记录下来供断言。 */
static demo_frame_output_t *frame_observation;

/* 收帧夹具用 commissioned 同时模拟装星完成和已有放行。实机这两步分别
 * 核验。独立首装回归模拟已装星后仍停收，直到双路确认及持久放行完成。 */
static tcsec_demo_release_t test_read_release(void *user)
{
    const demo_store_t *store = user;
    return store->commissioned ? TCSEC_DEMO_AUTHORIZED : TCSEC_DEMO_BLOCKED;
}

/* 业务回调只接收密码模块认可的普通明文。先做业务校验，通过后再复制入队。
 * 测试用长度和模拟联锁判断。实机按任务格式映射后可调用 tc_pkg_check() 与
 * put_tc_msg()。生产适配代码返回时会擦除原缓冲。 */
static void test_check_command(void *user, const uint8_t *plaintext, size_t length)
{
    const demo_store_t *store = user;
    demo_frame_output_t *out = frame_observation;
    if (store->reject_command || length == 0u || length > sizeof(out->plaintext)) {
        out->delivery = DEMO_BUSINESS_REJECTED;
        return;
    }
    memcpy(out->plaintext, plaintext, length);
    out->queued_length = length;
    out->delivery = DEMO_ORDINARY_PLAINTEXT;
}

/* 独立记录事件原码。Next 提升事件之后仍由普通业务回调记录明文。
 * 星务可将事件元数据和运行状态纳入遥测。单帧拒绝按直接返回码统计。 */
static void test_report_tc_event(void *user, tcsec_status_t status, const tcsec_result_t *result)
{
    (void)user;
    frame_observation->event_status = status;
    /* Recovery 只有管理事件，故障停收事件带原码但没有单帧结果。 */
    if (status == TCSEC_ROOT_PREPARED || status == TCSEC_ROOT_ALREADY_PREPARED)
        frame_observation->delivery = DEMO_RECOVERY_EVENT;
    else if (result == NULL)
        frame_observation->delivery = DEMO_CLOSE_INGRESS;
}

/* 和生产填写相同的服务字段。四种提交回调由 tcsec_test_demo_commit()
 * 按 change->kind 更新 RAM 快照，收帧后的快照供冷启动和重载使用。 */
const tcsec_demo_platform_t tcsec_test_demo_platform = {
    .check_commissioning = test_check_commissioning,
    .read_verified_snapshot = test_read_verified_snapshot,
    .save_auth_budget = tcsec_test_demo_commit,
    .save_replay = tcsec_test_demo_commit,
    .save_promotion = tcsec_test_demo_commit,
    .save_root_prepare = tcsec_test_demo_commit,
    .monotonic_time_us = NULL,
    .read_release = test_read_release,
    .check_command = test_check_command,
    .report_tc_event = test_report_tc_event
};

/* 将完整测试帧及实际字节数送入生产示例。由库识别 Current、Next 或
 * Recovery，测试按原始处理码、result 和同步回调记录核对本帧去向。 */
tcsec_status_t tcsec_test_demo_receive(tcsec_production_demo_t *demo, const uint8_t *tc_frame,
                                        size_t frame_length, demo_frame_output_t *out)
{
    /* 先假定无交付。当前帧的回调在返回前写入观察对象。 */
    out->delivery = DEMO_NO_DELIVERY;
    out->queued_length = 0u;
    out->event_status = TCSEC_OK;
    frame_observation = out;
    const tcsec_status_t status = tcsec_demo_on_tc_frame(demo, tc_frame, frame_length, &out->result);
    frame_observation = NULL;
    return status;
}

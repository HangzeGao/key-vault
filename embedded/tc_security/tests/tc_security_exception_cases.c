/*
 * 逐个运行启动拒绝、指令拒绝、轮换规则和存储故障用例。每个场景准备自己的
 * RAM 快照并调用生产收帧入口，再检查状态、明文交付和事件。
 */
#include "tc_security_test_fixtures.h"

/* 缺少重放窗口保存回调时，星务连初始化都不能通过，入口应始终关闭。 */
static int demo_missing_callback(void)
{
    static tcsec_production_demo_t runtime;
    static demo_store_t store;
    tcsec_demo_platform_t platform = tcsec_test_demo_platform;
    platform.save_replay = NULL;
    const tcsec_status_t status = tc_security_demo_boot(&runtime, &platform, &store);
    if (status != TCSEC_MISSING_CALLBACK)
        return tcsec_test_demo_error("Missing replay callback", status);
    if (runtime.phase != TCSEC_DEMO_NEW)
        return tcsec_test_demo_error("Missing callback ingress", TCSEC_OK);
    tcsec_test_demo_line("TC_SECURITY_EXCEPTION_DEMO Missing callback PASS");
    return 0;
}

/* expect_promotion 对应当前链接的 Next 规则。其余场景使用相同的预期结果。 */
int tcsec_test_exception_cases(bool expect_promotion)
{
    static demo_frame_output_t out;
    if (demo_missing_callback() ||
        tcsec_test_current(&out) ||
        tcsec_test_rotation(&out, expect_promotion) ||
        tcsec_test_storage(&out))
        return 1;

    tcsec_test_demo_line("TC_SECURITY_EXCEPTION_DEMO PASS");
    return 0;
}

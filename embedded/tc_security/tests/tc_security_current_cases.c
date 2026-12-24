/*
 * 验证未装星时保持停收、装入测试快照后交付 Current 明文，以及业务拒绝时保持队列为空。
 * 冷启动用新实例加载同一份 RAM 快照，检查此前已接收的帧会被判为重放。
 */
#include "tc_security_test_fixtures.h"
#include "tc_security_vectors.h"
#include <string.h>

/* 演示空板启动、模拟首装后接收 Current，以及新上下文从同一存储恢复。 */
static int demo_current(demo_frame_output_t *out)
{
    static tcsec_production_demo_t context;
    static demo_store_t store;
    /* 第一次上电。未装星标记来自独立字段，空快照不作为首装依据。 */
    tcsec_status_t rc = tc_security_demo_boot(&context, &tcsec_test_demo_platform, &store);
    if (rc != TCSEC_STORAGE_NOT_COMMISSIONED) return tcsec_test_demo_error("Before install init", rc);

    /* 星务入口保持关闭，示例会拒绝把帧交给密码库。 */
    rc = tcsec_test_demo_receive(&context, frame, sizeof(frame), out);
    if (rc != TCSEC_RECEPTION_PAUSED) return tcsec_test_demo_error("Before install receive", rc);
    if (out->delivery != DEMO_NO_DELIVERY || out->result.plaintext_length != 0u)
        return tcsec_test_demo_error("Before install delivery", TCSEC_OK);
    tcsec_test_demo_line("TC_SECURITY_DEMO Not commissioned PASS");

    /* 这里只装入公开向量并标记已装星。实机由受控维护服务在装星中记录
     * 下完成授权导入、持久写入及读回核验。实际断电重启、双路确认和持久放行
     * 的调用顺序在 tc_security_commissioning_demo.c，并由独立首装用例验证。 */
    store.snapshot = seed;
    store.commissioned = true;
    /* 夹具装入预置快照后再初始化，核对正常加载和放行。 */
    rc = tc_security_demo_boot(&context, &tcsec_test_demo_platform, &store);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("After test install init", rc);
    tcsec_test_demo_line("TC_SECURITY_DEMO Test snapshot load PASS");

    rc = tcsec_test_demo_receive(&context, frame, sizeof(frame), out);
    const tcsec_result_t *result = &out->result;
    /* frame 对应 SPI 0x2002、代次 7、计数 9。先确认走普通明文分支，
     * 再将整个有效明文与测试向量 expected 比对。实机在此校验业务指令。 */
    const int matches = out->delivery == DEMO_ORDINARY_PLAINTEXT &&
                        out->event_status == TCSEC_OK &&
                        out->queued_length == sizeof(expected) &&
                        result->profile == TCSEC_PROFILE_ORDINARY_CURRENT &&
                        result->spi == 0x2002 && result->security_epoch == 7u && result->iv_counter == 9u &&
                        result->plaintext_length == sizeof(expected) &&
                        memcmp(out->plaintext, expected, sizeof(expected)) == 0;
    tcsec_test_demo_wipe(out->plaintext, sizeof(out->plaintext));
    /* 区分密码库处理失败和返回成功但业务分发数据不对。 */
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Current receive", rc);
    if (!matches) return tcsec_test_demo_error("Current plaintext", TCSEC_OK);

    /* 模拟冷启动。新 context 从零开始，只有 store 模拟掉电后保留下来的状态。
     * 不重新装入 seed。另一个存储故障用例演示同一实例的 tcsec_reset()。 */
    static tcsec_production_demo_t restarted;
    rc = tc_security_demo_boot(&restarted, &tcsec_test_demo_platform, &store);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Current cold restart init", rc);
    tcsec_runtime_status_t status;
    rc = tcsec_get_runtime_status(&restarted.context, &status);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Current status", rc);
    /* 状态查询返回 OK 后读取结构体。首帧预留了两次验证，重载后额度仍在。
     * 查询返回码报告查询结果，状态字段描述模块运行情况。 */
    if (status.self_test != TCSEC_SELF_TEST_PASSED || status.reception_paused ||
        status.current_auth_used != 2u)
        return tcsec_test_demo_error("Current budget", TCSEC_OK);
    rc = tcsec_test_demo_receive(&restarted, frame, sizeof(frame), out);
    /* 原帧原样重发，计数 9 已在重放窗口内，本次应被丢弃。 */
    if (rc != TCSEC_REPLAY_REJECTED) return tcsec_test_demo_error("Current replay", rc);
    if (out->delivery != DEMO_NO_DELIVERY || out->result.plaintext_length != 0u)
        return tcsec_test_demo_error("Current replay delivery", TCSEC_OK);
    tcsec_test_demo_line("TC_SECURITY_DEMO Cold restart replay blocked PASS");
    tcsec_test_demo_line("TC_SECURITY_DEMO Current PASS");
    return 0;
}

/* 用独立的测试快照再次送入同一组公开向量，单独演示业务拒绝。 */
static int demo_business_rejection(demo_frame_output_t *out)
{
    static tcsec_production_demo_t context;
    static demo_store_t store;
    store.snapshot = seed;
    store.commissioned = true;
    store.reject_command = true;
    tcsec_status_t rc = tc_security_demo_boot(&context, &tcsec_test_demo_platform, &store);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Business rejection init", rc);

    /* 密码层已处理并提交 Current 窗口。业务层另作判定，队列应保持空。 */
    rc = tcsec_test_demo_receive(&context, frame, sizeof(frame), out);
    if (rc != TCSEC_OK) return tcsec_test_demo_error("Business rejection receive", rc);
    if (out->delivery != DEMO_BUSINESS_REJECTED || out->queued_length != 0u ||
        out->result.plaintext_length != sizeof(expected))
        return tcsec_test_demo_error("Business rejection queue", TCSEC_OK);

    /* 联锁解除后重复送入同一测试帧，已提交的重放窗口仍拒绝这帧。 */
    store.reject_command = false;
    rc = tcsec_test_demo_receive(&context, frame, sizeof(frame), out);
    if (rc != TCSEC_REPLAY_REJECTED) return tcsec_test_demo_error("Business rejection replay", rc);
    if (out->delivery != DEMO_NO_DELIVERY || out->queued_length != 0u)
        return tcsec_test_demo_error("Business rejection replay queue", TCSEC_OK);
    tcsec_test_demo_line("TC_SECURITY_DEMO Business rejection PASS");
    return 0;
}

/* 正常交付与业务拒绝用各自的快照，验证同一条收帧路径。 */
int tcsec_test_current(demo_frame_output_t *out)
{
    if (demo_current(out)) return 1;
    return demo_business_rejection(out);
}

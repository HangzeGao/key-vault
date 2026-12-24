#ifndef TC_SECURITY_TEST_FIXTURES_H
#define TC_SECURITY_TEST_FIXTURES_H

#include "../examples/tc_security_demo.h"
#include "tc_security_example_tests.h"

/* store 在 RAM 中。commissioned 模拟独立首装记录，snapshot 模拟可信提交锚
 * 指向的快照。存储故障用例通过单独的回调模拟两种写入结果。 */
typedef struct {
    tcsec_config_t snapshot;
    bool commissioned;
    bool reject_command; /* 模拟星务业务联锁拒绝当前指令。 */
} demo_store_t;

typedef enum {
    DEMO_NO_DELIVERY,
    DEMO_ORDINARY_PLAINTEXT,
    DEMO_BUSINESS_REJECTED,
    DEMO_RECOVERY_EVENT,
    DEMO_CLOSE_INGRESS
} demo_delivery_t;

typedef struct {
    uint8_t plaintext[TCSEC_MAX_FRAME_LENGTH]; /* 模拟业务队列的单帧副本。 */
    size_t queued_length;                     /* 0 表示本次收帧未入队。 */
    tcsec_result_t result;                    /* 库填入的关联、帧计数、代次和明文长度。 */
    demo_delivery_t delivery;                 /* 星务动作在用例中的记录，供断言检查。 */
    tcsec_status_t event_status;              /* 事件回调收到的原码，TCSEC_OK 表示本帧无事件。 */
} demo_frame_output_t;

/* 运行场景共用 RAM 平台、单帧观察对象和诊断。 */
extern const tcsec_demo_platform_t tcsec_test_demo_platform;
tcsec_commit_result_t tcsec_test_demo_commit(void *user, const tcsec_commit_t *change);
tcsec_status_t tcsec_test_demo_receive(tcsec_production_demo_t *demo, const uint8_t *frame,
                                      size_t frame_length, demo_frame_output_t *out);
int tcsec_test_demo_error(const char *stage, tcsec_status_t rc);
void tcsec_test_demo_wipe(uint8_t *data, size_t length);

int tcsec_test_current(demo_frame_output_t *out);
int tcsec_test_rotation(demo_frame_output_t *out, bool expect_promotion);
int tcsec_test_storage(demo_frame_output_t *out);

#endif

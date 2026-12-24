#ifndef TC_SECURITY_TEST_COMMISSIONING_H
#define TC_SECURITY_TEST_COMMISSIONING_H

#include "../examples/tc_security_commissioning_demo.h"
#include "tc_security_test_fixtures.h"

/* 在主机 RAM 中保存首装进度、可信快照和星务回调观察结果。 */
typedef enum { FACTORY, INSTALLING, INSTALLED, RETIRED } install_stage_t;
typedef struct {
    demo_store_t store;
    install_stage_t stage;
    bool lifecycle; /* 选择覆盖换根前后的一组公开帧和快照。 */
    bool install_authorized;
    bool snapshot_verified;
    bool current_confirmed;
    bool recovery_confirmed;
    bool operator_approved;
    bool released;
    bool block_release_readback;
    unsigned approvals;
    bool receipt_sent;
    bool lose_replay_confirmation; /* 生命周期异常用例模拟提交确认丢失。 */
    tcsec_status_t last_event;
    unsigned delivered;
} commissioning_fixture_t;

/* fixture 初始为零。platform 和 maintenance 都绑定同一个 RAM 事务。 */
int tcsec_test_normal_path(commissioning_fixture_t *fixture,
                            const tcsec_demo_platform_t *platform,
                            const tcsec_demo_commissioning_t *maintenance);

#endif

#ifndef TC_SECURITY_COMMISSIONING_DEMO_H
#define TC_SECURITY_COMMISSIONING_DEMO_H

#include "tc_security_demo.h"

/* 八个回调均必填。维护服务持有待安装包、授权与事务信息，在开放收帧前完成安装和放行。
 * verify_install_authorization 核验关测、工装授权和目标身份。中断后用可信首装记录
 * 及提交锚核验同一事务并续办。 */
typedef struct {
    void *user_context;
    bool (*verify_install_authorization)(void *user);
    bool (*record_installing)(void *user);
    bool (*install_and_verify_snapshot)(void *user);
    bool (*record_installed)(void *user);
    bool (*confirm_current_after_cold_boot)(void *user);
    bool (*confirm_recovery_after_cold_boot)(void *user);
    bool (*approve_and_commit_release)(void *user);
    void (*publish_release_receipt)(void *user);
} tcsec_demo_commissioning_t;

bool tcsec_demo_install(tcsec_production_demo_t *demo,
                        const tcsec_demo_commissioning_t *maintenance);
bool tcsec_demo_finish_first_boot(tcsec_production_demo_t *demo,
                                  const tcsec_demo_commissioning_t *maintenance);

#endif

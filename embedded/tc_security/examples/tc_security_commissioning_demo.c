/*
 * 演示星务如何安装本机的首装封装包，以及冷启动后如何确认密钥并放行接收。
 * 星务用 tcsec_demo_install() 安装封装包。实际断电重启后，用新实例调用
 * tc_security_demo_boot() 加载可信快照。初始化成功后，tcsec_demo_finish_first_boot()
 * 确认两路根并提交放行。tests/tc_security_commissioning_demo_test.c 通过 RAM 服务
 * 实现这组回调，调用顺序与实机相同。
 */
#include "tc_security_commissioning_demo.h"

/* 在首次写入前检查整张回调表，避免装星后才发现缺少确认或回执服务。
 * 实机职责见 README 的首装与放行回调表，RAM 实现只在 tests/ 中维护。 */
static bool complete_maintenance(const tcsec_demo_commissioning_t *m)
{
    return m != NULL && m->verify_install_authorization != NULL &&
           m->record_installing != NULL && m->install_and_verify_snapshot != NULL &&
           m->record_installed != NULL && m->confirm_current_after_cold_boot != NULL &&
           m->confirm_recovery_after_cold_boot != NULL && m->approve_and_commit_release != NULL &&
           m->publish_release_receipt != NULL;
}

bool tcsec_demo_install(tcsec_production_demo_t *demo,
                        const tcsec_demo_commissioning_t *maintenance)
{
    if (demo == NULL || demo->phase != TCSEC_DEMO_NEW || !complete_maintenance(maintenance))
        return false;

    /* 服务核验授权和同一事务。中断后先核验提交锚，再决定是否续写。 */
    void *user = maintenance->user_context;
    if (!maintenance->verify_install_authorization(user) ||
        !maintenance->record_installing(user) ||
        !maintenance->install_and_verify_snapshot(user))
        return false;

    /* 已装星记录可能写成但确认丢失。无论返回值如何，本次上电都不能再启动。 */
    demo->phase = TCSEC_DEMO_RESTART_REQUIRED;
    return maintenance->record_installed(user);
}

bool tcsec_demo_finish_first_boot(tcsec_production_demo_t *demo,
                                  const tcsec_demo_commissioning_t *maintenance)
{
    if (demo == NULL || demo->phase != TCSEC_DEMO_FIRST_BOOT ||
        !complete_maintenance(maintenance))
        return false;

    /* 确认期间保持停收。两路确认、审批及持久提交必须绑定同一首装事务。 */
    void *user = maintenance->user_context;
    if (demo->platform->read_release(demo->service) != TCSEC_DEMO_AWAITING_RELEASE) {
        demo->phase = TCSEC_DEMO_STOPPED;
        return false;
    }
    if (!maintenance->confirm_current_after_cold_boot(user) ||
        !maintenance->confirm_recovery_after_cold_boot(user) ||
        !maintenance->approve_and_commit_release(user))
        return false;

    /* 放行已提交，读回失败只能核验记录后重载，不能再次审批。 */
    demo->phase = TCSEC_DEMO_STOPPED;
    if (demo->platform->read_release(demo->service) != TCSEC_DEMO_AUTHORIZED)
        return false;

    /* true 只表示星上已开放。地面须验收认证回执并持久提交发送许可。 */
    demo->phase = TCSEC_DEMO_RECEIVING;
    maintenance->publish_release_receipt(user);
    return true;
}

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

    /* NEW 只说明本次上电还没有启动运行实例。设备是否允许安装，要查独立首装记录。
     * 先把设备、授权、事务号和清单摘要绑定到“装星中”，再写初始快照。
     * 若写完快照后掉电，工装靠这条记录找到原事务，按可信锚核验已写内容。
     * 下面任一步返回 false 时 phase 仍是 NEW，存储却可能已改变。不能据此
     * 重新生成根、覆盖已有快照或把已服役设备的窗口和预算清零。 */
    void *user = maintenance->user_context;
    if (!maintenance->verify_install_authorization(user) ||
        !maintenance->record_installing(user) ||
        !maintenance->install_and_verify_snapshot(user))
        return false;

    /* 先锁住本次上电，再请求写“已装星”。即使回调返回 false，记录也可能已写成。
     * 工装先核对原事务，确认已装星后实际断电。下次用新实例走正常加载路径，
     * 才能验证存储中的两路根在掉电后确实可用。重载当前实例不能完成这一步。 */
    demo->phase = TCSEC_DEMO_RESTART_REQUIRED;
    return maintenance->record_installed(user);
}

bool tcsec_demo_finish_first_boot(tcsec_production_demo_t *demo,
                                  const tcsec_demo_commissioning_t *maintenance)
{
    if (demo == NULL || demo->phase != TCSEC_DEMO_FIRST_BOOT ||
        !complete_maintenance(maintenance))
        return false;

    /* FIRST_BOOT 来自启动时的读回。操作员审批可能跨越多次调用，先重查持久记录，
     * 避免上次提交已生效但应答丢失时再审批。记录变化后转 STOPPED，先查原事务。 */
    void *user = maintenance->user_context;
    if (demo->platform->read_release(demo->service) != TCSEC_DEMO_AWAITING_RELEASE) {
        demo->phase = TCSEC_DEMO_STOPPED;
        return false;
    }
    /* Current 对应普通遥控，Recovery 对应今后的换根准备。首条普通指令成功
     * 也验证不了 Recovery。两路分别用冷启动加载的根做双向确认，绑定同一事务，
     * 不发送试探性业务帧。任一路失败就短路，审批回调根本不会执行。
     * 若审批回调返回 false，先查明是否已提交，只有确认为待放行才可续办。 */
    if (!maintenance->confirm_current_after_cold_boot(user) ||
        !maintenance->confirm_recovery_after_cold_boot(user) ||
        !maintenance->approve_and_commit_release(user))
        return false;

    /* 放行已提交，读回失败只能核验记录后重载，不能再次审批。 */
    demo->phase = TCSEC_DEMO_STOPPED;
    if (demo->platform->read_release(demo->service) != TCSEC_DEMO_AUTHORIZED)
        return false;

    /* 发布回执是单向通知，无法从 void 返回值判断地面是否收到。地面须验收
     * 同一事务的认证回执并持久提交发送许可。丢失时取回原回执，不重走审批。 */
    demo->phase = TCSEC_DEMO_RECEIVING;
    maintenance->publish_release_receipt(user);
    return true;
}

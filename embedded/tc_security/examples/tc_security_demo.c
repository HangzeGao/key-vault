/*
 * 演示星务如何绑定平台回调、上电加载可信快照、接收完整密帧，以及存储修复后重载。
 * 本文件把收帧结果分发给业务校验和事件回调。测试用同一套运行函数配合 RAM 服务，
 * 设备首装和首次放行由同目录的 tc_security_commissioning_demo.c 处理。
 *
 * 星务保留一次上电期间使用的零初始化 runtime，绑定实际 platform 和 service。
 * 上电调用 tc_security_demo_boot(&runtime, platform, service)。设备首次上电还要在
 * 首装后的实际冷启动中确认两路根并完成放行。入口开放后，对每一帧调用
 * tcsec_demo_on_tc_frame(&runtime, frame, frame_length, &result)。
 * Current 交付明文。换根时，Recovery 准备待生效根，获准的 Next 帧触发提升并
 * 交付明文，随后新 Current 继续接收。../tests/tc_security_normal_case.c 按这个
 * 顺序，用相同的生产入口和 RAM 回调演示一次完整交接。
 */

/*
 * 在 Project3_3883 根目录运行 .\make.exe tc-security，将 LEON5 大端目标库和
 * 配套头文件放到 build/tc_security/leon5/。Project3 已配置包含路径和链接顺序。
 * 独立工程将 .a 放在调用对象之后、系统库之前，成对升级 .a 和 .h 并重编调用方。
 * 发布方用 MISSION_POLICY 选择已评审的 Next 规则，随包记录 SHA-256、源码提交、
 * TCSEC_INTERFACE_VERSION、工具链、字节序、调用约定、枚举和 size_t 宽度、浮点
 * ABI、任务规则版本及验收结果。主机使用 build/tc_security/host/ 的库。
 *
 * .\make.exe tc-security-normal-cases 验证首装、放行、正常收帧和换根。
 * .\make.exe tc-security-exception-cases 验证授权拒绝、指令拒绝、故障停收和重载。
 * .\make.exe tc-security-demo 运行这两组用例及两种 Next 策略的主机回归。
 * .\make.exe tc-security-commissioning-demo 单独复测首装和首次放行。
 * .\make.exe tc-security-lifecycle-demo 从首装运行到模拟退役。
 */
#include "tc_security_demo.h"

/* 清理快照和收帧明文。volatile 写入防止编译器省略擦除。 */
static void flight_wipe(void *memory, size_t length)
{
    volatile unsigned char *cursor = memory;
    while (length-- != 0u) *cursor++ = 0u;
}

/* 初始化和重载都会加载完整快照。user 指向注册时的演示实例。
 * 先核验独立首装记录，再核验锚所指快照的完整性和防回退状态。
 * 空运行区不能当作未装星依据。快照包含任务摘要、航天器标识、普通和 Recovery 根、
 * 对应版本及关联参数、两路窗口、预算和 Pending。只有确认完整快照可用才返回
 * TCSEC_OK。失败据实报告未装星、存储不可用、无可信多数、回退、持久化失败、
 * 配置非法或完整性异常。out 由库提供，库使用后清理。存储服务在返回前清理
 * 自己持有的临时密钥、候选快照和解封材料。测试用 test_check_commissioning
 * 和 test_read_verified_snapshot 提供同样的服务。 */
static tcsec_status_t flight_load_state(void *user, tcsec_config_t *out)
{
    tcsec_production_demo_t *demo = user;
    tcsec_config_t temporary = {0};
    tcsec_status_t status = demo->platform->check_commissioning(demo->service);
    /* 首装记录可信且已完成，才读取提交锚所指的快照。 */
    if (status == TCSEC_OK)
        status = demo->platform->read_verified_snapshot(demo->service, &temporary);
    /* 只交付完整可信的快照。失败时保留原错误码，并统一清理临时对象。 */
    if (status == TCSEC_OK)
        *out = temporary;
    flight_wipe(&temporary, sizeof(temporary));
    return status;
}

/* 对照 tests/tc_security_rotation_cases.c 跟踪两种帧。一次收帧可能多次进入此回调。
 * 换根准备帧只走 ROOT_PREPARE。change->spi 指向 Recovery，current_epoch 和
 * root_version 仍描述旧 Current，目标 SPI、代次和根版本在 root_prepare 中。
 * Next 普通帧先走 AUTH_BUDGET，认证和任务规则都通过后才走 EPOCH_PROMOTION。
 * 这两次的 spi、current_epoch 和 root_version 都描述目标关联。即便目标代次
 * 已出现在预算回调中，也只能记账。提前换掉 Current 会让一帧被拒的指令触发切换。
 *
 * change 及其 root_prepare 为本次调用的只读对象。BSP 在同一事务内
 * 核对当前可信状态、写全量候选并读回，原子发布锚后才可报告成功。
 * TCSEC_COMMIT_NEW 表示提交已确认。TCSEC_COMMIT_ALREADY_APPLIED 只用于
 * 提升和换根准备，要求已包含本次全部变化。未写成返回 TCSEC_COMMIT_PERSISTENCE_FAILED，
 * 无法确认锚是否推进返回 TCSEC_COMMIT_UNCERTAIN，状态冲突返回 TCSEC_COMMIT_REJECTED。
 * 回调在本次收帧中同步完成，不持有临时指针供异步使用。提交确认不明时先
 * 停收，再从可信提交锚重载。测试用 tcsec_test_demo_commit 更新 RAM 快照。 */
static tcsec_commit_result_t flight_commit_state(void *user, const tcsec_commit_t *change)
{
    tcsec_production_demo_t *demo = user;
    switch (change->kind) {
    case TCSEC_COMMIT_AUTH_BUDGET:
        /* 普通帧认证前，给选中的 Current 或 Next 持久预留两次验证。
         * 核对 auth_used 等于该关联旧值加 2。
         * 后续认证或任务规则拒绝时，已确认的额度仍保留。 */
        return demo->platform->save_auth_budget(demo->service, change);
    case TCSEC_COMMIT_ORDINARY_REPLAY:
        /* Current 认证通过后保存重放窗口。提交确认后才能交付明文。 */
        return demo->platform->save_replay(demo->service, change);
    case TCSEC_COMMIT_EPOCH_PROMOTION:
        /* 新 Current 接管本帧窗口和 Next 的累计预算。例如一次预留后被拒，
         * 另一次预留后提升，迁入的已用次数是 4。只将未来 Next 的预算清零。
         * 同根轮换保留业务根。换根时从可信快照取 Pending 根，与提升一起提交
         * 并清除 Pending。此处没有 root_prepare 指针，不能依赖上一次收帧的内存。 */
        return demo->platform->save_promotion(demo->service, change);
    case TCSEC_COMMIT_ROOT_PREPARE:
        /* Pending 与 Recovery 重放窗口一起保存，Current 继续生效。
         * 新根首次准备时清零 Next 预算，同一事务以新计数续办时保留已用额度。 */
        return demo->platform->save_root_prepare(demo->service, change);
    default:
        /* 无法识别提交类型时拒绝更新。 */
        return TCSEC_COMMIT_REJECTED;
    }
}

/* 转发板级单调时钟，单位为微秒。没有满足统计需求的时钟时注册 NULL。
 * Project3_3883 的 OSTimeTickGet 当前以 100 ms 为单位，适用于现有收包超时。 */
static uint64_t flight_time_us(void *user)
{
    const tcsec_production_demo_t *demo = user;
    return demo->platform->monotonic_time_us(demo->service);
}

/* 上电用零初始化的实例。入口先关，保留 platform 和 service 直到实例退出。
 * tcsec_init() 的 TCSEC_OK 表示模块就绪，进入 RECEIVING 还取决于持久放行。
 * 未装星走受控首装，其他失败保留原码并排查。重复初始化时检查调用顺序。 */
tcsec_status_t tc_security_demo_boot(tcsec_production_demo_t *demo,
                                     const tcsec_demo_platform_t *platform, void *service)
{
    if (demo == NULL) return TCSEC_INVALID_ARGUMENT;
    if (demo->phase == TCSEC_DEMO_RESTART_REQUIRED) return TCSEC_RECEPTION_PAUSED;
    if (demo->phase != TCSEC_DEMO_NEW) return TCSEC_ALREADY_INITIALIZED;
    /* 必需的存储、放行、业务和事件回调都到位后才调用密码库。 */
    if (platform == NULL || platform->check_commissioning == NULL ||
        platform->read_verified_snapshot == NULL || platform->save_auth_budget == NULL ||
        platform->save_replay == NULL || platform->save_promotion == NULL ||
        platform->save_root_prepare == NULL || platform->read_release == NULL ||
        platform->check_command == NULL || platform->report_tc_event == NULL)
        return TCSEC_MISSING_CALLBACK;

    /* 库初始化期间回调须能访问平台服务。 */
    demo->service = service;
    demo->platform = platform;
    const tcsec_callbacks_t callbacks = {
        .load_state = flight_load_state,
        .commit_state = flight_commit_state,
        .monotonic_time_us = platform->monotonic_time_us == NULL ? NULL : flight_time_us,
        .user_context = demo
    };
    const tcsec_status_t status = tcsec_init(&demo->context, &callbacks);
    if (status != TCSEC_OK) {
        demo->platform = NULL;
        demo->service = NULL;
        return status;
    }

    /* 未放行可能表示待首次确认，也可能是记录失效。仅接受明确的可信状态。 */
    const tcsec_demo_release_t release = platform->read_release(service);
    if (release == TCSEC_DEMO_AUTHORIZED)
        demo->phase = TCSEC_DEMO_RECEIVING;
    else if (release == TCSEC_DEMO_AWAITING_RELEASE)
        demo->phase = TCSEC_DEMO_FIRST_BOOT;
    else
        demo->phase = TCSEC_DEMO_STOPPED;
    return TCSEC_OK;
}

/* frame、明文缓冲、result 和上下文使用独立内存。星务先看返回码，
 * 再按场景读取 result。明文仅在业务回调内有效，入队前按有效长度复制。
 * 单帧返回码用于本次分发和诊断。tcsec_get_runtime_status() 查询成功后，
 * 可用 tcsec_runtime_status_t 中的非密字段组成遥测。last_status 表示模块
 * 最近记录的处理结果，保留首次故障的直接返回码便于定位。 */
tcsec_status_t tcsec_demo_on_tc_frame(tcsec_production_demo_t *demo,
                                     const uint8_t *frame, size_t length,
                                     tcsec_result_t *result)
{
    if (result == NULL) return TCSEC_INVALID_ARGUMENT;
    if (demo == NULL || frame == NULL) {
        *result = (tcsec_result_t){0};
        return TCSEC_INVALID_ARGUMENT;
    }
    if (demo->phase != TCSEC_DEMO_RECEIVING) {
        /* 星务入口关闭时不进入密码库，结果中没有可交付数据。 */
        *result = (tcsec_result_t){0};
        return TCSEC_RECEPTION_PAUSED;
    }

    const tcsec_status_t status = tcsec_receive(&demo->context, frame, length,
                                               demo->plaintext, sizeof(demo->plaintext), result);
    if (status == TCSEC_OK || status == TCSEC_EPOCH_PROMOTED) {
        /* TCSEC_OK 表示 Current，TCSEC_EPOCH_PROMOTED 表示 Next 已提升。
         * 两种情况都把有效明文交给业务校验。提升还上报切换事件。业务拒绝
         * 时不执行指令，已提交的重放窗口或提升状态不能回退。
         * 明文按任务格式映射成 tc_pkg_t 后，复用 tc_pkg_check 和 put_tc_msg。 */
        if (status == TCSEC_EPOCH_PROMOTED)
            demo->platform->report_tc_event(demo->service, status, result);
        demo->platform->check_command(demo->service, demo->plaintext, result->plaintext_length);
    } else if (status == TCSEC_ROOT_PREPARED || status == TCSEC_ROOT_ALREADY_PREPARED) {
        /* 两种准备结果都没有业务明文。result->spi 是 Recovery SPI。
         * 需要确认具体事务时，在本次调用结束后、下一帧之前串行读取运行状态，
         * 核对未停收，再将 Pending 版本和完整事务号交给任务管理遥测。
         * 若先处理了提升帧，两项已清零，不能再从当前状态还原准备回执。 */
        demo->platform->report_tc_event(demo->service, status, result);
    } else if (status == TCSEC_PERSISTENCE_FAILED ||
               status == TCSEC_STORAGE_COMMIT_UNCERTAIN ||
               status == TCSEC_RECEPTION_PAUSED ||
               status == TCSEC_STATE_COMMIT_REJECTED ||
               status == TCSEC_CALLBACK_RESULT_INVALID ||
               status == TCSEC_STATE_INTEGRITY_FAILED ||
               status == TCSEC_SELF_TEST_FAILED) {
        /* 状态或存储故障先关入口。事件保留原始故障码，无有效单帧结果。 */
        demo->phase = TCSEC_DEMO_STOPPED;
        demo->platform->report_tc_event(demo->service, status, NULL);
    }
    /* 其余单帧拒绝由调用方按原码统计。各分支结束后都清理明文缓冲。 */
    flight_wipe(demo->plaintext, sizeof(demo->plaintext));
    return status;
}

/* 星务发现确定写失败或提交结果不确定时先停收，保留首次故障码。
 * 修复存储并核验可信快照后，在帧间用已注册的回调重载同一实例。重放窗口
 * 以锚确认的版本为准，已提交帧发生重复到达时应被拒绝。指令是否执行以
 * 星务业务记录为准。无法核验可信状态时保持停收，按授权恢复流程处理。 */
tcsec_status_t tcsec_demo_reload_tc(tcsec_production_demo_t *demo)
{
    if (demo == NULL) return TCSEC_INVALID_ARGUMENT;
    if (demo->phase != TCSEC_DEMO_RECEIVING && demo->phase != TCSEC_DEMO_STOPPED)
        return TCSEC_RECEPTION_PAUSED;

    demo->phase = TCSEC_DEMO_STOPPED;
    const tcsec_status_t status = tcsec_reset(&demo->context);
    /* 重载只能恢复已放行的实例，不能进入首次放行流程。 */
    if (status == TCSEC_OK &&
        demo->platform->read_release(demo->service) == TCSEC_DEMO_AUTHORIZED)
        demo->phase = TCSEC_DEMO_RECEIVING;
    return status;
}

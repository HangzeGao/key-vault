#ifndef TC_SECURITY_DEMO_H
#define TC_SECURITY_DEMO_H

#include "tc_security.h"
#include <stdbool.h>

/* 这是星务适配示例。库的四个入口、数据类型见 tc_security.h，返回码见 README 第 2 节。
 * 同一实例由一个任务串行调用，回调期间不得重入。实例不作为持久化记录。 */

/* 从可信首装事务读取。仅已安装且确认待首次放行时才返回 AWAITING_RELEASE。
 * 记录缺失、失效、无法核验或设备已退役一律返回 BLOCKED。 */
typedef enum {
    TCSEC_DEMO_BLOCKED = 0,
    TCSEC_DEMO_AWAITING_RELEASE,
    TCSEC_DEMO_AUTHORIZED
} tcsec_demo_release_t;

/* 生产将这些回调绑定到实际星务服务，测试绑定到 RAM 服务。
 * 服务对象和回调表在实例使用期间有效。save_* 在确认整笔事务已原子提交后报告成功。 */
typedef struct {
    tcsec_status_t (*check_commissioning)(void *service);
    tcsec_state_load_fn read_verified_snapshot;
    tcsec_state_commit_fn save_auth_budget;
    tcsec_state_commit_fn save_replay;
    tcsec_state_commit_fn save_promotion;
    tcsec_state_commit_fn save_root_prepare;
    tcsec_monotonic_time_us_fn monotonic_time_us;
    tcsec_demo_release_t (*read_release)(void *service);
    void (*check_command)(void *service, const uint8_t *plaintext, size_t length);
    void (*report_tc_event)(void *service, tcsec_status_t status, const tcsec_result_t *result);
} tcsec_demo_platform_t;

/* 零初始化后从 NEW 开始。只有 RECEIVING 可以向库送帧。 */
typedef enum {
    TCSEC_DEMO_NEW = 0,
    TCSEC_DEMO_RESTART_REQUIRED,
    TCSEC_DEMO_FIRST_BOOT,
    TCSEC_DEMO_RECEIVING,
    TCSEC_DEMO_STOPPED
} tcsec_demo_phase_t;

typedef struct {
    tcsec_context_t context;
    const tcsec_demo_platform_t *platform;
    void *service;
    tcsec_demo_phase_t phase;
    uint8_t plaintext[TCSEC_MAX_FRAME_LENGTH];
} tcsec_production_demo_t;

/* 绑定本次上电所用的服务，加载可信快照，再核验持久放行。 */
tcsec_status_t tc_security_demo_boot(tcsec_production_demo_t *demo,
                                     const tcsec_demo_platform_t *platform, void *service);

/* 输入完整 TC 密帧。result 由示例填写，可用它核对本次分发的元数据。
 * 业务与事件回调同步消费各自数据，需异步留存时先复制。事件仅在提升、
 * 换根和进入故障停收时上报。单帧拒绝由调用方按直接返回码统计。 */
tcsec_status_t tcsec_demo_on_tc_frame(tcsec_production_demo_t *demo,
                                     const uint8_t *frame, size_t length,
                                     tcsec_result_t *result);

/* 先由星务核验可信快照，再在帧间重载。重载成功后重新检查持久放行。 */
tcsec_status_t tcsec_demo_reload_tc(tcsec_production_demo_t *demo);

#endif

# 星载 TC 密码模块接口手册

适用于 `Project3_3883`（BM3883Y / SpaceOS）。当前星载 C 接口为 **v1 草案**，待冻结发布。星务使用同一构建产出的 `libtc_security.a` 和 [tc_security.h](include/tc_security.h)，并重新编译调用方。

## 拷板与重建

将源码包中的 `usr/src/tc_module/tc_security/` 放到 `Project3_3883` 相同位置。使用已接入 `tc_security.mk` 的工程，在 Lightning 中全量重建。禁止混用旧的 `build/`、静态库、头文件或 ELF。核对新生成的 `build/tc_security/leon5/tc_security.h` 与模块的 `include/tc_security.h` 一致，版本为 `1u`。

BM3883Y 使用 LEON5 大端目标和 SM4 软件实现。`tc_security.mk` 不编译 ARMv7 汇编，也不启用 NEON。调试镜像的板上 Smoke 与实际遥控接入分别验收。

## 主机验证与星务接入

- [运行示例](examples/tc_security_demo.c) 和[首装示例](examples/tc_security_commissioning_demo.c) 展示星务实际调用。
- [正常路径用例](tests/tc_security_normal_case.c) 和[异常用例入口](tests/tc_security_exception_cases.c) 在主机上用 RAM 服务调用同一套生产示例。

生产接入从下方的[生产接入](#生产接入)开始。四个库入口由 `tc_security.h` 声明，`examples/` 中的函数和阶段仅用于展示星务适配层。测试根、RAM 存储和允许 Next 提升的测试规则只用于联试。

### 主机测试

1. 在 `Project3_3883` 根目录执行 `.\make.exe tc-security-normal-cases` 看正常流程，执行 `.\make.exe tc-security-exception-cases` 看拒绝和故障恢复。组合回归使用 `.\make.exe tc-security-demo`。生命周期另行运行。
2. 组合回归应显示 `TC_SECURITY_NORMAL_DEMO PASS`、首装与异常用例通过，以及 Next 默认拒绝和测试规则允许提升。
3. 遇到 `FAIL`，按日志中的失败步骤或行号定位。只复测首装时执行 `.\make.exe tc-security-commissioning-demo`。[异常用例入口](tests/tc_security_exception_cases.c) · [首装回归](tests/tc_security_commissioning_demo_test.c)

### 生命周期仿真

在工程根目录执行 `.\make.exe tc-security-lifecycle-demo`。同一份模拟持久状态贯穿未装星拒绝、授权导入和中断续办、冷启动、双路确认和放行、Current 首帧、Recovery 准备、Next 提升、故障停收与重载，直至模拟退役。退役步骤先关收帧，再清除夹具中的运行实例和存储快照。终止标记单独保留，用新实例模拟重启并恢复旧快照后，仍须拒绝启动、再次导入和收帧。全部通过输出 `TC_SECURITY_LIFECYCLE PASS`。

新加的普通帧由地面 Go 的 `ProtectTCFrame()` 生成并固化为公开测试向量。生命周期回归在主机上用 RAM 模拟存储和退役标记。真实 TPM、板级防回退和介质销毁需另行验收。[生命周期回归](tests/tc_security_commissioning_demo_test.c)

### 生产接入

按下表走完整流程。[运行 Demo](examples/tc_security_demo.c) 和[首装 Demo](examples/tc_security_commissioning_demo.c) 分别负责运行调用与首装放行，源码开头说明交接顺序。已装星设备在准备运行回调后直接走下表第 3 步。

| 步骤 | 星务调用 | 继续条件 |
| --- | --- | --- |
| 1. 准备 | 零初始化常驻实例，关闭 TC 入口，填写 [平台及维护回调](#生产回调实现示例)。 | 实例从 `TCSEC_DEMO_NEW` 开始。维护表的八项回调均必填。 |
| 2. 首装 | 关测和授权通过后调用 `tcsec_demo_install()`。 | 进入 `TCSEC_DEMO_RESTART_REQUIRED` 后由工装断电，重新上电后使用新实例。若写入已装星记录时确认丢失，返回 `false`，先核验原事务。 |
| 3. 启动 | 上电调用 `tc_security_demo_boot()`。 | 返回 `TCSEC_OK` 后读取 `phase`。`TCSEC_DEMO_FIRST_BOOT` 走第 4 步，`TCSEC_DEMO_RECEIVING` 走第 5 步。其他情况继续停收。 |
| 4. 首次放行 | 调用 `tcsec_demo_finish_first_boot()`。 | 星上返回 `true` 并开放接收。地面验收回执并持久提交发送许可后才发帧。 |
| 5. 收帧 | 入口打开时，每次用 `tcsec_demo_on_tc_frame()` 传一帧及实际长度。 | 先看返回码，再处理普通明文、管理事件或拒绝。遇到存储故障转第 6 步。 |
| 6. 恢复 | 停收、保存原始故障码，核验可信快照后在帧间调用 `tcsec_demo_reload_tc()`。 | 返回 `TCSEC_OK` 且 `phase == TCSEC_DEMO_RECEIVING` 时返回第 5 步。 |

`TCSEC_DEMO_STOPPED` 表示停收。提交确认丢失、放行读回失败或记录不可验证时，禁止重复首装和首次放行。先核对可信提交记录，再重载。回执丢失时由维护服务取回原事务回执。示例阶段只约束本次上电的调用顺序，冷启动证据、事务绑定和防回退由平台核验。

生产镜像使用干净构建目录、关闭 `DEBUG`。联试的 [next_disabled.c](integration/next_disabled.c) 在没有任务规则时拒绝 Next 提升，仍可验证 Current 收帧和 Recovery 准备。正式构建通过 `MISSION_POLICY=经评审的任务规则源码路径` 选择实际任务规则。首个 Next 帧通过这项业务内容检查并提交后才提升，星务收到普通明文后仍须业务去重和校验。

### 首装中断时如何续办

在 [首装回归](tests/tc_security_commissioning_demo_test.c) 中同时观察 `fixture.stage`、`fixture.released` 和运行实例的 `phase`。前两项模拟掉电后仍可核验的记录，最后一项只管本次上电。实机从受保护存储恢复记录，不能从新实例的零值推断设备从未装星。

| 现象 | 先查什么 | 如何继续 |
| --- | --- | --- |
| `install` 返回 `false`，阶段仍为 `NEW` | 授权是否通过，是否已记录“装星中”，提交锚是否已经指向完整快照 | 核对设备、清单和原首装事务，再确定从哪一步续办。不得直接覆盖快照。 |
| `install` 返回 `false`，阶段为 `RESTART_REQUIRED` | “已装星”是否已经写成，仅确认丢失 | 先核验原事务。确认已装星后实际断电，用新实例启动。 |
| 启动成功，阶段为 `FIRST_BOOT` | 冷启动证据、Current 和 Recovery 两路双向确认、同一事务的审批 | 确认期间停收。只有仍待放行才可续办。普通业务帧不能验证 Recovery。 |
| 放行写入后读回失败，阶段为 `STOPPED` | 已提交的放行记录和锚是否可信 | 核验后重载，确认阶段变为 `RECEIVING`。回执由维护服务取回，重载不会再次审批或自动补发回执。 |

表中 `install` 指 `tcsec_demo_install()`，阶段名省略 `TCSEC_DEMO_` 前缀。实机地面须验收认证回执并持久提交发送许可，之后才能发首帧。

### 收帧到入队

1. 星务组好一帧完整 CCSDS TC 密帧，将缓冲区和实际长度交给 `tcsec_demo_on_tc_frame()`。运行 Demo 调用 `tcsec_receive()`，由库选择 Current、Next 或 Recovery。
2. `TCSEC_OK` 或 `TCSEC_EPOCH_PROMOTED` 调用 `check_command`。先按任务格式映射并执行业务校验，通过后入队。提升另报事件。Recovery 准备只上报事件。
3. [Current 与业务入队](tests/tc_security_current_cases.c) 用公开密帧和单帧 RAM 队列跑同一条路径。它检查通过时入队，并检查密码处理成功但业务拒绝时队列仍空。业务拒绝后，已提交的 Current 重放窗口仍有效。

[接入](#1-接入) · [生产配置](#生产配置) · [接口与返回码](#2-接口与返回码) · [存储回调](#3-存储回调) · [关联转换](#4-current-next-与-recovery) · [状态遥测](#5-运行状态) · [联试与更新](#6-联试与更新)

## 1. 接入

1. 在 Lightning 工程根目录执行 `.\make.exe tc-security`，产物位于 `build/tc_security/leon5/`。本工程已配置链接。其他工程将头文件目录加入包含路径，把 `.a` 放在调用对象之后、系统库之前。默认联试库拒绝 Next 提升，正式联试须指定经评审的 `MISSION_POLICY`。[构建规则](tc_security.mk)
2. 在遥控任务启动路径 `tc_module_init()` 接入库初始化。分配零初始化、常驻的 `tcsec_context_t`，注册存储回调并调用 `tcsec_init()`。初始化成功且符合业务放行条件后开放收帧。同一实例的接收、复位和状态查询均串行执行。
3. 在 `tc_module_get_tc_pkg()` 的接收侧接入 CCSDS TC 密帧组包。现有 UART 按明文指令包组帧，接入时须按 CCSDS TC 帧边界取得完整的一帧及实际长度。库交付普通明文后，按任务定义映射到星务指令包，再通过 `tc_pkg_check()` 校验和 `put_tc_msg()` 入队。遥控构件位于工程的 `usr/src/tc_module/tc_module.c`。

### 生产配置

星务维护程序在授权首装时构建一份 `tcsec_config_t` 对应的安全快照，写入受保护存储并读回核验。遥控任务启动时，`user_context` 指向星务存储服务，由 `load_state` 交付这份快照给密码库。

| 配置字段 | 实机来源 |
| --- | --- |
| `profile_digest`、`ordinary.spacecraft_id` | 使用星地共同确认的版本 3 任务清单。摘要填其规范编码的 SHA-256 结果，共 32 字节。当前任务的航天器编号为 `0x017`（17H，十进制 23）。 |
| `ordinary.current_spi`、`current_epoch`、`root_version`、`nonce_prefix` | 首装值对应清单中 `tc.current_spi`、`security_epoch`、`current_root_version`、`nonce_prefix_hex`。前缀将十六进制解码为 6 字节。 |
| `recovery.spi`、`root_version`、`nonce_prefix` | 首装值对应清单中 `tc.recovery_spi`、`recovery_root_version`、`recovery_nonce_prefix_hex`。 |
| `ordinary.operational_root`、`recovery.recovery_root` | 维护程序在核验设备身份、安装授权和封装签名后，从绑定本板卡的密文包导入 Current 和 Recovery 根，各 16 字节。模块在内存中派生工作密钥。 |
| 两路重放窗口、Current／Next 验证预算、`pending_*` | 仅在正式首装建立新状态时置零。此后每次启动和重载均恢复已确认的最后一份记录，包括运行期写入的根版本、SPI、代次及待生效事务。待生效根由经过认证的 Recovery 换根准备流程写入。 |

生产构建使用经评审的 `MISSION_POLICY`，关闭 Demo 和 Smoke 的测试入口。初次导入后保持遥控入口关闭，待冷启动核验、星地密钥确认和授权放行后再开放。未首装、记录回退或存储状态无法核验时，由 `load_state` 返回相应错误。当前板测使用 RAM 快照，实机存储和首装放行由星务接入并验收。

### 生产回调实现示例

遥控任务填 [运行回调表](examples/tc_security_demo.h) 的 `tcsec_demo_platform_t`。受控维护任务填 [首装回调表](examples/tc_security_commissioning_demo.h) 的 `tcsec_demo_commissioning_t`。两份示例共用运行实例，遥控任务只需要运行回调。

#### 运行回调

| 回调 | 实机实现动作 | 可运行的 C 示例 |
| --- | --- | --- |
| `check_commissioning` | 核验独立首装记录。确认未完成首装时返回 `TCSEC_STORAGE_NOT_COMMISSIONED`，已装星时才继续读取快照。记录不可验证时按实际故障返回。 | `test_check_commissioning` |
| `read_verified_snapshot` | 读取可信提交锚，核验匹配版本及完整性，按附录 B 选取可信副本并向 `out` 填写完整快照。无可信多数返回 `TCSEC_STORAGE_NO_QUORUM`，发现回退返回 `TCSEC_STORAGE_ROLLBACK_DETECTED`。 | `test_read_verified_snapshot` |
| `save_auth_budget`、`save_replay`、`save_promotion`、`save_root_prepare` | 四个入口可共用一个事务实现。按 `change->kind` 核对旧 SPI、代次、根版本和对应字段，在完整候选上应用本次变化。保存、读回并确认提交锚后返回结果。 | `tcsec_test_demo_commit`、`demo_save_pending` |
| `read_release` | 核验本设备和本事务的持久放行记录。确认为待首次放行时返回 `TCSEC_DEMO_AWAITING_RELEASE`，确认已放行时返回 `TCSEC_DEMO_AUTHORIZED`，其余返回 `TCSEC_DEMO_BLOCKED`。 | 首装回归的 `test_read_release` |
| `check_command` | 将有效明文按任务格式映射到指令包，执行业务校验并入队。 | `test_check_command` 和下方 Project3 调用片段 |
| `report_tc_event` | 提升及换根事件复制所需的 SPI、代次和原始状态码。故障停收时 `result` 可为 `NULL`，只记录故障码。异步遥测使用复制出来的字段。 | `test_report_tc_event` |
| `monotonic_time_us` | 可选，返回单调微秒时间。工程现有 `OSTimeTickGet()` 在当前配置下每 100 ms 增加一拍。未提供满足统计精度的时钟时填 `NULL`。 | `tcsec_test_demo_platform` 留空计时回调 |

例如，`save_replay` 从锚确认的快照构造候选，只更新 Current 重放窗口。保留已经提交的预算，按附录 B 写入并读回三个候选副本。旧锚仍可信且写入未完成时返回 `TCSEC_COMMIT_PERSISTENCE_FAILED`。无法确认锚是否推进时返回 `TCSEC_COMMIT_UNCERTAIN`。锚更新及读回确认完成后才返回 `TCSEC_COMMIT_NEW`。[运行回调](tests/tc_security_test_platform.c) · [故障注入](tests/tc_security_storage_cases.c)

`check_command` 的最后一步可复用 星务 `tc_module.c` 的校验与入队代码。以下片段的 `packet` 和 `pkg_len` 由任务规定的明文格式映射产生，供星务在遥控任务中接入。

```c
const U8 check = tc_pkg_check(&packet, pkg_len);
tc_module_tm_pkg.tc_err_type = check;
if (check == 0u) {
    const I32 queued = put_tc_msg(&packet, pkg_len);
    tc_module_tm_pkg.tc_bus_error = (queued != 0);
    if (queued != 0)
        ++tc_module_tm_pkg.tc_cnt_err;
} else {
    ++tc_module_tm_pkg.tc_cnt_err;
}
```

密码处理码和入队结果分别记录。例如 `put_tc_msg()` 的 `-3` 表示释放锁失败，此时消息可能已复制入队，按星务队列故障处理。

#### 首装与放行回调

| 回调 | 实机实现动作 |
| --- | --- |
| `verify_install_authorization`、`record_installing` | 验证关测回执、本板身份、签名安装授权及事务绑定，持久保存装星中记录。中断时沿用同一事务。 |
| `install_and_verify_snapshot`、`record_installed` | 在受控维护域内解封，核对任务清单，提交并读回完整快照，随后推进到已装星。 |
| `confirm_current_after_cold_boot`、`confirm_recovery_after_cold_boot` | 工装断电重启后，两端分别使用实际加载的两路根完成双向确认。 |
| `approve_and_commit_release`、`publish_release_receipt` | 验证授权放行许可并持久提交，开放星上收帧后发布同一事务的认证回执。回执丢失时按已提交事务取回。 |

首装回归的 `maintenance` 提供全部回调的 C 实现，用 RAM 模拟安装、确认和放行。到工程根目录执行 `.\make.exe tc-security-commissioning-demo` 查看结果。实机的可信 NVM、提交锚、设备导入凭据及放行服务由星务/BSP 提供并按手册附录 A、B 验收。[首装与放行回调示例](tests/tc_security_commissioning_demo_test.c)

## 2. 接口与返回码

| 接口 | 入参、输出和调用时机 |
| --- | --- |
| `tcsec_init(context, callbacks)` | 上电用零初始化上下文调用。库复制回调表，`user_context` 指向的服务在实例使用期间必须有效。返回 `TCSEC_OK` 表示自检和配置加载通过。 |
| `tcsec_receive(context, frame, frame_length, plaintext, plaintext_capacity, result)` | 输入完整二进制 TC 密帧，长度为实际字节数且不超过 1024，包含主导头、安全域、密文、标签和 FECF。输出缓冲与输入、结果和上下文分离。普通明文最多 1011 字节，可统一分配 `TCSEC_MAX_FRAME_LENGTH`。 |
| `tcsec_get_runtime_status(context, status)` | 填写[运行状态快照](#5-运行状态)。用调用返回码判断快照是否有效，再读其中的自检及停收字段。 |
| `tcsec_reset(context)` | 已初始化实例在两帧之间重载已验证的持久状态，沿用注册的回调。故障排除后调用，重载失败时保持停收。 |

### 初始化返回值

上电先关闭 TC 接收入口，用零初始化的上下文调用 `tcsec_init()`。模块检查两项必需的存储回调，执行自检，通过 `load_state` 读取快照，再核验配置并派生工作密钥。星务保存这次调用的直接返回值用于诊断。只有返回 `TCSEC_OK`（0）且满足星务业务放行条件，才开放 TC 接收入口。

| `tcsec_init()` 返回值 | 直白含义 | 星务怎么做 |
| --- | --- | --- |
| `TCSEC_OK`（0） | 模块已经准备好。 | 核对业务放行条件，满足后开放收帧。 |
| `TCSEC_ALREADY_INITIALIZED` | 同一个实例已经初始化过。 | 查找重复调用。确需重载时按流程使用 `tcsec_reset()`。 |
| `TCSEC_INVALID_ARGUMENT` / `TCSEC_MISSING_CALLBACK` | 调用参数无效，或缺少 `load_state`、`commit_state`。 | 检查上下文、回调表指针和两个回调。 |
| `TCSEC_STORAGE_NOT_COMMISSIONED` | 设备还没完成授权首装。 | 关闭 TC 入口，按首装流程处理。 |
| `TCSEC_STORAGE_UNAVAILABLE` / `TCSEC_STORAGE_NO_QUORUM` / `TCSEC_PERSISTENCE_FAILED` | 存储不可用、缺少可信多数副本，或加载快照失败。 | 关闭入口，查存储服务及提交锚。 |
| `TCSEC_STORAGE_ROLLBACK_DETECTED` / `TCSEC_STATE_INTEGRITY_FAILED` | 记录回退，或安全状态完整性异常。 | 关闭入口，按故障流程核查可信记录和运行状态。 |
| `TCSEC_INVALID_CONFIGURATION` / `TCSEC_CALLBACK_RESULT_INVALID` | 快照配置不符合约定，或加载回调返回了未约定的状态。 | 检查 `load_state` 填入的配置和返回值。 |
| `TCSEC_SELF_TEST_FAILED` / `TCSEC_KEY_DERIVATION_FAILED` | 自检失败或工作密钥派生失败。 | 保持入口关闭并上报。自检失败会锁定实例。 |

`tcsec_result_t` 用于收帧结果。`tcsec_get_runtime_status()` 返回 `TCSEC_OK` 时，查询成功，运行情况接着看 `tcsec_runtime_status_t`。`commit_state` 的 `TCSEC_COMMIT_NEW` 表示存储写入已确认。

### 收帧分支

Current、Next 和 Recovery 共用 `tcsec_receive()`。星务传入完整密帧，由库根据帧的选择值和当前安全状态选择关联。调用后先判断返回码，再读取该分支允许使用的 `result` 字段。

| `tcsec_receive()` 返回值 | 星务动作 |
| --- | --- |
| `TCSEC_OK` | Current 成功。取 `result.plaintext_length` 字节做业务校验，校验通过后入队。 |
| `TCSEC_EPOCH_PROMOTED` | Next 首帧已通过并持久提升。照常处理普通明文，同时记录切换事件。 |
| `TCSEC_ROOT_PREPARED`、`TCSEC_ROOT_ALREADY_PREPARED` | 上报已准备或幂等确认事件，普通明文长度为零。 |
| 帧长、FECF、关联、认证、重放、前跳或规则拒绝 | 丢弃当前帧，计数并记录原因。已预留的普通验证预算保留。 |
| `TCSEC_AUTH_BUDGET_EXHAUSTED` | 上报受影响的普通关联，协调换钥或 Recovery。重载保持原用量。 |
| `TCSEC_PERSISTENCE_FAILED`、`TCSEC_STORAGE_COMMIT_UNCERTAIN`、`TCSEC_STATE_COMMIT_REJECTED`、`TCSEC_CALLBACK_RESULT_INVALID`、`TCSEC_RECEPTION_PAUSED` | 关闭业务入口，保留首次原始故障码，核对持久状态后重载。 |
| `TCSEC_SELF_TEST_FAILED`、`TCSEC_STATE_INTEGRITY_FAILED` | 保持关闭业务入口，按星务故障流程处理。 |

普通明文和管理结果的有效字段如下。普通明文是二进制，按有效长度消费。异步入队前复制有效字节，使用后清理缓冲。业务拒绝或入队失败时，已提交的密码重放状态仍然有效。

| `tcsec_result_t` 字段 | 星务读法 |
| --- | --- |
| `profile` | 当次帧所用的关联。Next 提升返回后，该字段仍标记本帧走的是 Next。 |
| `spi`、`security_epoch` | Next 提升时为新 Current 的 SPI 和代次。Recovery 返回 Recovery SPI 和当前业务代次。 |
| `iv_counter` | 本帧计数。普通帧用 14 位，Recovery 用 32 位。 |
| `plaintext_length` | 普通明文有效字节数。Recovery 管理事件为 0。 |

### 提交结果不确定时

收到 `TCSEC_STORAGE_COMMIT_UNCERTAIN` 即关闭业务入口，保存此次返回码。由存储服务核验可恢复的完整快照，再在帧间执行 `tcsec_reset()`。重载成功且符合业务放行条件后恢复收帧。若核验发现该帧的重放记录已提交，重发原密帧会被拒绝。指令是否执行须查星务业务记录。

## 3. 存储回调

| 回调 | 星务职责 |
| --- | --- |
| `load_state(user_context, out)` | 从受保护存储填充完整的 `tcsec_config_t`。核验首装状态、完整性、提交锚和防回退条件，仅在确认可用后返回 `TCSEC_OK`。缺失、回退、无多数或未首装时返回对应的存储状态。 |
| `commit_state(user_context, change)` | 用下表的 `kind` 判定应保存的字段。校验关联和旧状态，原子提交并核验结果后再返回。回调期间有效的指针包括 `change` 和 `change->root_prepare`。 |
| `monotonic_time_us(user_context)` | 可选的单调微秒时钟，填 `NULL` 时关闭计时统计。 |

| `change->kind` | 原子保存的内容 |
| --- | --- |
| `TCSEC_COMMIT_AUTH_BUDGET` | 认证前把对应 Current 或 Next 总预算更新为 `auth_used`。值为旧值加 2，最高 2048。根和重放窗口保留原值。 |
| `TCSEC_COMMIT_ORDINARY_REPLAY` | 保存 Current 对应的完整重放窗口，保留已预留预算。 |
| `TCSEC_COMMIT_ROOT_PREPARE` | 保存 Pending 根、版本、事务号及 Recovery 新窗口。首次准备清零 Next 预算，同一事务以新 Recovery 计数重试时保留预算。 |
| `TCSEC_COMMIT_EPOCH_PROMOTION` | 更新 Current 的根、SPI、代次和窗口。把 Next 已用预算迁为 Current 预算，清零新的 Next 预算，并在同一事务中清除 Pending。 |

确认落盘返回 `TCSEC_COMMIT_NEW`。无法完成写入用 `TCSEC_COMMIT_PERSISTENCE_FAILED`，结果不确定用 `TCSEC_COMMIT_UNCERTAIN`，状态冲突用 `TCSEC_COMMIT_REJECTED`。`TCSEC_COMMIT_ALREADY_APPLIED` 仅用于已核实完整变更的提升或换根准备。回调清理自身掌握的临时密钥数据，`load_state` 的出参交由模块清理。正式根按授权流程导入受保护存储，Demo 的测试快照只用于联试。

## 4. Current Next 与 Recovery

```mermaid
flowchart TD
    A["从快照恢复 Current、Next 和独立 Recovery"]
    A --> C["Current 帧通过认证"]
    C --> C1["提交重放窗口，交付普通明文"]
    A --> N["常规轮换，沿用业务根派生 Next"]
    A --> R["Recovery 帧通过认证"]
    R --> P["提交 Pending 和 Recovery 窗口，报告准备事件"]
    P --> N1["用 Pending 根派生 Next，Current 继续接收"]
    N --> Q{"首个 Next 帧通过认证和任务规则？"}
    N1 --> Q
    Q -->|通过| S{"持久提升是否确认？"}
    Q -->|拒绝| D["丢弃本帧，保留原关联和已预留额度"]
    S -->|确认| T["Next 成为 Current，清除 Pending，派生新的 Next"]
    S -->|失败或不确定| U["停收，核实快照后重载"]
```

Next 的 SPI 是 Current SPI 加 1 后按 16 位回绕，代次是 Current 代次加 1。Recovery 准备阶段保存 Pending 和 Recovery 窗口，首次准备新根时重置 Next 预算。提升确认后，新的 Current 承接首帧的重放窗口和已用 Next 预算。Recovery 继续使用独立关联。

### 对照一次轮换写存储回调

在 [正常用例](tests/tc_security_normal_case.c) 给 `flight_commit_state` 设断点，跟进 [RAM 存储示例](tests/tc_security_test_store.c)。从首次换根准备开始，按顺序观察以下三次提交。生产存储服务须逐次确认落盘。

| `change->kind`（省略 `TCSEC_COMMIT_`） | 回调参数指向谁 | 返回成功后应看到什么 |
| --- | --- | --- |
| `ROOT_PREPARE` | `spi=0x7002` 是 Recovery。旧 Current 的代次为 8、根版本为 7。目标参数看 `root_prepare`。 | Current 仍为 `0x2001`。保存 Pending 根 8、事务 `0x0102030405060708` 和 Recovery 窗口。没有业务明文。 |
| `AUTH_BUDGET` | `spi=0x2002`、代次 9、根版本 8 指向 Next。 | `next_auth_used` 从 0 到 2。此时还没验证标签，不能切换根或移动窗口。 |
| `EPOCH_PROMOTION` | 同一 Next，`root_prepare` 为空。新根取自已提交的 Pending。 | Current 变为 `0x2002`、代次 9、根版本 8。继承首帧窗口和 2 次预留，清除 Pending，未来 Next 预算从 0 开始。 |

**同根轮换**跳过首行，后两行目标根版本都为 7。**换根准备回执丢失**时先核对 Pending。若同一事务用新 Recovery 计数续办，更新 Recovery 窗口并保留 Next 已用预算。**Next 被任务规则拒绝**时只完成预算提交。对照 [轮换用例](tests/tc_security_rotation_cases.c) 的两种策略构建，分别检查拒绝后保留 Pending 和提升后清除 Pending。

## 5. 运行状态

`tcsec_get_runtime_status()` 返回 `TCSEC_OK` 表示快照有效。星务用 `self_test == TCSEC_SELF_TEST_PASSED` 且 `reception_paused == 0` 判断模块就绪。自检锁定时返回 `TCSEC_SELF_TEST_FAILED`，输出仅用于锁定诊断。其他查询错误按快照不可用处理。

| `tcsec_runtime_status_t` 字段 | 类型和含义 |
| --- | --- |
| `self_test` | `tcsec_self_test_state_t`，自检状态。 |
| `crypto_backend` | `tcsec_crypto_backend_t`，代码使用的密码后端。 |
| `profile_digest` | 32 字节任务配置摘要。 |
| `current_spi`、`next_spi`、`recovery_spi` | 各为 `uint16_t`，三条关联的 SPI。 |
| `security_epoch`、`root_version` | 各为 `uint32_t`，当前普通关联的代次及生效根版本。 |
| `pending_root_present` | `uint8_t`，是否有已提交的 Pending 根。 |
| `pending_root_version` | `uint32_t`，待生效根版本，无 Pending 时为零。 |
| `pending_transaction_id` | `uint64_t`，待生效根对应的换根事务号，无 Pending 时为零。 |
| `current_auth_used`、`next_auth_used` | 各为 `uint32_t`，对应普通关联已预留的验证次数。 |
| `reception_paused` | `uint8_t`，1 表示停收。 |
| `last_status` | `tcsec_status_t`，模块最近记录的收帧或重载状态。 |
| `receive_count` | `uint64_t`，已计入模块的收帧次数。 |
| `last_receive_us`、`max_receive_us` | 各为 `uint64_t`，最近和最大收帧耗时，单位微秒。 |
| `cycle_limit_exceeded_count`、`clock_anomaly_count` | 各为 `uint64_t`，超过 120 ms 的次数及计时时钟倒退次数。未配置时钟时，四项计时字段均为零。 |

遥测逐字段编码。地面 v2 状态观察只接收 Pending 标志，待生效根版本和 64 位事务号由任务管理事件承载。停收时诊断可能仍为提交前的值，必须核验可信快照并重载后再确认换根。模块就绪放周期遥测，Recovery 准备、Next 提升和停收可作为独立事件上报。发生故障时记录接口名及首次返回码，便于地面追查。

## 6. 联试与更新

| 在工程根目录运行 | 用途 |
| --- | --- |
| `.\make.exe tc-security-production-demo` | 主机编译检查生产场景示例。实机执行需要星务实现的存储和业务回调。[生产示例](examples/tc_security_demo.c) |
| `.\make.exe tc-security-demo` | 主机运行首装闭环、Current、Recovery 和 Next 测试，覆盖 Next 默认拒绝和测试规则允许提升。[异常用例入口](tests/tc_security_exception_cases.c) |
| `.\make.exe tc-security-commissioning-demo` | 用公开向量和 RAM 回调驱动生产示例，验证未授权首装拒绝、模拟冷启动、确认放行、首帧和重放拒绝。[首装回归](tests/tc_security_commissioning_demo_test.c) |
| `.\make.exe tc-security-host-smoke` | 主机检查错误帧、写入故障、重载、重放、Recovery 准备和 Next 拒绝。[Smoke](tests/tc_security_smoke.c) |
| `.\make.exe tc-security-host-cases` | 主机补测自检锁定、派生失败和 Next 提升。[补充用例](tests/tc_security_host_cases.c) |
| `.\make.exe all` | 构建目标 ELF。Lightning 的 `fsrdebugupload` 镜像含 `-DDEBUG` 时，CPU0 在 `AppInit()` 前执行 Smoke，串口以 `TC_SECURITY_SMOKE PASS` 为通过判据。 |

内置向量使用 `SCID = 0x001` 和 RAM 模拟存储。实际联试用同一套星地参数生成 `17H`（`0x017`）密帧。至少验证合法指令入队一次、原帧重发不入队、认证通过但业务校验失败不入队、Recovery 准备后能查询 Pending，以及真实 NVM 掉电后重放窗口和预算延续。正式 Next 提升用经评审的规则和合法首帧验证。

Current、Next、Recovery 和故障用例共用 `tcsec_demo_on_tc_frame()`。存储异常时先核对停收，模拟存储修复后在同一实例上调用 `tcsec_demo_reload_tc()`，用可信快照恢复并重新检查放行。用例故意重放原帧，验证写入前失败和窗口已保存两种结果。17H 正式链路禁止重发原密帧。回执不明时先核对执行记录，获准后保留逻辑帧序列号重新保护。允许 Next 提升的测试策略仅链接到主机测试程序。用 `.\make.exe tc-security-demo-sim` 可在默认调试镜像中验证拒绝分支。

已有板上冒烟记录对应早期开发构建。当前接口草案须用配套库和头文件重建镜像后上板复测。

服务器首次可用开发侧提供的 Git bundle 同步板测提交 `335a912`。两端拥有共同基线后，在本目录用 `git format-patch -o <空目录> --base=<服务器提交号> <服务器提交号>..HEAD` 生成补丁，服务器在干净的模块仓库中用 `git am <补丁文件>` 依序应用，再重建同版本库与头文件。

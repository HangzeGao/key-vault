# Key Vault ground and flight security baseline

TC 帧格式、KDF 和持久验证预算以 `docs/TC_GCM_PROFILE.md` 为准。
This repository implements one strict pre-production contract:

- complete-frame CCSDS TC protection on the ground and symmetric TC unprotection in the embedded C module;
- direct TPM sealing of TC roots;
- separate Data and Ops planes with exact source-IP enforcement, SHA-256 bearer-token verifiers, and fixed scopes;
- a release gate requiring Go and flight-C tests, 95% coverage, operations CLI tests, ARMv7 checks, and ground-to-flight vectors.
- independent open-source SM4/CMAC/GCM/GCM32/KDF vectors consumed by both ground Go and flight C, anchored by RFC 8998 SM4-GCM.

Operations are intentionally browser-free. Use the loopback-only `kvltctl`
interface documented in [docs/OPERATIONS_CLI.md](docs/OPERATIONS_CLI.md).

The software downlink core encrypts exactly 880 bytes with AES-256-ECB in flight C and decrypts that data field in ground Go. See [the software downlink contract](docs/SOFTWARE_DOWNLINK.md). Full AOS framing and authenticated AES key replacement are not yet integrated.

## 17H 遥控联调入口

| 任务 | 先看 | 核对结果 |
| --- | --- | --- |
| 首装 | [根密钥首装设计](docs/TC_ROOT_KEY_COMMISSIONING_DESIGN.md) | 关测、设备绑定导入、冷启动双路确认、星上放行回执与地面发送许可。 |
| 地面组帧 | [地面接口手册](docs/GROUND_TC_INTERFACE_MANUAL.md) · [Go 客户端](examples/tc-protect-client/main.go) | 完整明帧保护后增加 6 字节。记录发送意图，回执未知时先核对。 |
| 星上接收 | [星务接口手册](docs/FLIGHT_INTERFACE_MANUAL.md) · [联调设计](docs/TC_FLIGHT_INTEGRATION_DESIGN.md) | 按返回码区分业务交付与管理事件，分别核对安全接收、业务入队和执行结果。 |

17H 的 SCID 为 `0x017`。通用测试向量使用公开测试材料。星载 C 接口为 v1 草案，头文件与静态库须成对交付。主机回归和板卡 Smoke 的结果分开记录，生产放行还须验收实际 BSP、可信存储、防回退、掉电恢复和调试锁。

## Start here

- [Access-control user manual](docs/ACCESS_CONTROL_USER_MANUAL.md)
- [Access-control test design](docs/ACCESS_CONTROL_TEST_DESIGN.md)
- [CCSDS link security contract](docs/CCSDS_LINK_SECURITY.md)
- [TC ground/flight architecture](docs/TC_GROUND_FLIGHT_ARCHITECTURE.md)
- [Cryptographic test design](docs/CRYPTOGRAPHIC_TEST_DESIGN.md)
- [Software downlink data-field contract](docs/SOFTWARE_DOWNLINK.md)
- [Mission Security Profile](examples/mission-security-profile.example.yaml)

## Development

```bash
go test ./...
make release-gate
```

The only supported service launcher requires an explicit configuration and
never creates credentials or TPM fallbacks:

```bash
bash start.sh serve /etc/key-vault/config.yaml
```

Use [config.production.example.yaml](config.production.example.yaml) as the
field reference. Install the service under a dedicated non-root account; do not
run it through the removed Docker/Compose development path.

The database accepts schema version 5 only. Because the system is not in production, obsolete databases are deliberately rejected and must be reprovisioned through authorized commissioning. The production staging command uses a public version-3 manifest and a device-bound envelope.

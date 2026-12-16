# Android 端适配说明（LinkHelm-UM beta0.1.0）

## 适配原则：不重写，只做标识对齐

UM 的手机端沿用 `LinkHelm-exp v1.0.0` 的 Android Host——它本身就是一套标准
**RFC 1928/1929 SOCKS5 Host**（`HostService` + `ProxyServer` + `NioRelayPool`），
凭据随机生成并本地持久化，且**没有** NT 的 UWP VPN 插件 / IP 隧道路径。
因此它与 UM 的 Windows 主动代理网关协议完全兼容，无需修改数据面。

## 已做的适配性修改（仅 4 处展示标识）

| 文件 | 修改 | 性质 |
|---|---|---|
| `app/build.gradle.kts` | `versionName` → `UM-beta0.1.0` | 版本对齐 |
| `res/values/strings.xml` | `app_name` → `linkhelm-um` | 品牌标识 |
| `HostService.kt` | 通知渠道/标题 → `linkhelm-um` | 品牌标识 |
| `Myvpnservicetun2socks.kt` | VPN 会话名 → `linkhelm-um` | 品牌标识 |

## 刻意不做的改动（避免"大改"与破坏配对）

- **包名 `com.linkhelm.exp` 保持不变**——改包名会变成另一个应用，无法覆盖安装，
  也会破坏与已安装 APK 的配对关系。
- SOCKS5 协议、认证、随机凭据生成、NIO 通道、文件传输、Wi-Fi Direct / 局域网
  监听逻辑一律不动。
- 不引入 NT 插件、WFP、WinDivert、TUN 数据面（审计报告 REVIEW 08）。

## 配对方式

1. 手机安装本 Android 端（或既有的 linkhelm-exp v1.0.0 APK——协议完全一致，可直接配对）。
2. 在手机上启动 Host 服务，记下界面显示的 SOCKS5 IP / 端口 / 账号 / 密码。
3. Windows 端运行 `LinkHelm-UM.exe`，填入上述 IP / 端口 / 凭据，点"一键连接"。
4. 连接成功后，把支持代理的应用设为 `SOCKS5 127.0.0.1:1080`。

## 说明

本轮未编译 APK（无 Android SDK 环境，且用户只需要源码 + Windows 端）。
Android 源码改动为纯展示字符串，不影响编译与配对。

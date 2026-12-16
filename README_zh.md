# LinkHelm-UM

**beta0.2.0 — 纯用户态主动代理（无驱动、无虚拟网卡，TCP + UDP）。**

LinkHelm-UM 是 LinkHelm 家族的用户态分支。它不再用 WinDivert / WFP / Wintun 抓包，
而是在本机开启一个**本地 SOCKS5 监听口**，把主动配置代理的应用流量（TCP CONNECT
与 UDP ASSOCIATE）经手机上带 RFC 1929 认证的 SOCKS5 Host 转发出网。

> **先读这一段。** 本项目是研究原型。它**不能**透明接管所有应用，只有主动配置代理的
> 应用才被覆盖。游戏和硬编码直连客户端按设计不在覆盖范围内。

## 是什么 / 不是什么

| | |
|---|---|
| 内核驱动 | **无**——没有 .sys、WinDivert、WFP、TUN |
| 管理员权限 | **不需要** |
| 虚拟网卡 / 路由 / DNS / 系统代理 | **从不改动** |
| 抓包 / 注入 | **无**——仅用标准 Winsock |
| 数据链路 | 应用 → `127.0.0.1:1080` SOCKS5 → 手机 SOCKS5 → 外网 |
| UDP | RFC 1928 ASSOCIATE 同路转发（FRAG 0，实验特性） |
| 覆盖面 | 有代理设置的应用（浏览器、多数桌面客户端） |

## 使用方法

1. 安装 Android 端（`linkhelm-um`，或协议兼容的 `linkhelm-exp v1.0.0` APK），启动 SOCKS5 Host 服务。
2. 记下手机界面显示的 IP、端口、账号、密码。
3. 运行 `LinkHelm-UM.exe`，填入上述信息，点"一键连接"。
4. 连接成功后，把应用的代理设为 **SOCKS5 `127.0.0.1:1080`**，凭据同上。

Windows 端会先验证手机认证与一次真实 TCP 出口探测，才报告 `LISTEN_READY`；
握手成功不会被当作"已联网"。

首次使用 UDP 时 Windows 可能弹防火墙提示——点"允许"，否则 UDP 回包会被静默丢弃。
这是 Windows 的权限弹窗，不是 UM 的功能。

## 地址模型（审计 REVIEW 03）

支持 IPv4、域名与 IPv6 目标。域名保持为 SOCKS5 `ATYP 0x03` 交给**手机端**解析，
Windows 侧从不调用系统解析器，因此不改系统 DNS。UDP datagram 同规则：域名目标
全程保持 `ATYP 0x03`，由手机解析。由 `um_selftest` 验证。

## 生命周期与状态（审计 REVIEW 07）

`LISTEN_READY` → `AUTH_OK` → `TCP_DATA_OK` / `UDP_ASSOC_OK` → `TCP_DATA_OK` /
`UDP_DATA_OK` → `STOPPED`（另有 `DEGRADED`）。每个会话单一所有者 + 代际隔离；
Stop 会关闭准入、join 所有转发线程、排空全部 socket 后，UI 才能开启新一代。
UDP 关联带 TCP 控制连接守护、60 秒空闲回收与单客户端锁定。

## 系统代理（可选，非默认）

UM 不修改系统代理设置。若你自行启用，请仅在 `LISTEN_READY` 后操作，先备份原设置，
退出时恢复。WinINET 与 WinHTTP 是两套独立存储——不承诺所有应用都自动继承。

## 构建

```bat
cmake -S . -B build -G "MinGW Makefiles" -DLH_BUILD_TESTS=OFF
cmake --build build --parallel
cmake --install build --prefix staging
```

发布 EXE 为静态链接（无 MinGW 运行时 DLL），仅需 Windows 系统 DLL。

## 测试

用 `-DLH_BUILD_TESTS=ON` 构建。`um_selftest.exe` 用真实 socket 对进程内模拟手机跑闭环，
验证 RFC1929 认证、IPv4 CONNECT、域名 CONNECT 保留（`ATYP 0x03`）以及 UDP ASSOCIATE
中继（IPv4 与域名 datagram 往返，共 12 项）。其余套件覆盖共享的拨号/IO/取消基础设施。
全部无需驱动、无需管理员权限。

## 手机端

与 `linkhelm-um` Android Host 配对（见 `ANDROID_ADAPTATION.md`）。包名保持
`com.linkhelm.exp`，以兼容升级与配对。

## 限制

- TCP 数据面已在 IPv4 与域名目标上验证。
- UDP 中继为实验特性：仅 FRAG 0、IPv4 数据面、仅环回客户端。QUIC 与 IPv6 未验证。
- 仅覆盖支持代理的应用。
- 实验性质；普通机器上运行是安全的（无驱动），但覆盖面刻意有限。

## 许可

MIT——衍生自 LinkHelm-exp（MIT）。见 `THIRD_PARTY_NOTICES.md`。

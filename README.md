# LinkHelm-UM

**beta0.2.0 — pure user-mode active proxy (no driver, no virtual adapter, TCP + UDP).**

LinkHelm-UM is the user-mode branch of the LinkHelm family. Instead of capturing
traffic with WinDivert / WFP / Wintun, it opens a **local SOCKS5 listener** and
relays explicitly-proxied applications (TCP CONNECT and UDP ASSOCIATE) through
the RFC 1929 authenticated SOCKS5 host on your Android phone.

> **Read this first.** This is an experimental prototype. It does **not** and
> cannot transparently capture all applications. Only apps that are configured
> to use a proxy are covered. Games and hard-coded direct-connect clients are
> out of scope by design.

## What it is / isn't

| | |
|---|---|
| Kernel driver | **None** — no `.sys`, no WinDivert, no WFP, no TUN |
| Admin rights | **Not required** |
| Virtual adapter / routes / DNS / system proxy | **Never touched** |
| Traffic capture / injection | **None** — standard Winsock only |
| Data path | App → `127.0.0.1:1080` SOCKS5 → phone SOCKS5 → Internet |
| UDP | RFC 1928 ASSOCIATE relayed the same way (FRAG 0, experimental) |
| Coverage | Apps with a proxy setting (browser, most desktop clients) |

## How to use

1. Install the Android host (`linkhelm-um`, or the protocol-compatible
   `linkhelm-exp v1.0.0` APK) and start the SOCKS5 host service.
2. Note the IP, port, username and password shown on the phone.
3. Run `LinkHelm-UM.exe`, fill those in, click **Connect**.
4. Once connected, set your application's proxy to **SOCKS5 `127.0.0.1:1080`**
   with the same credentials.

The Windows client verifies phone auth and a real TCP egress probe before it
reports `LISTEN_READY`; a successful handshake alone is never shown as "online".

On the first UDP client, Windows may show a firewall prompt — allow it, or UDP
return traffic will be silently dropped. This is a Windows permission dialog,
not a UM function.

## Address model (audit REVIEW 03)

IPv4, domain names and IPv6 targets are supported. Domains are kept as SOCKS5
`ATYP 0x03` and resolved by the **phone** — the Windows side never calls the
system resolver, so system DNS is unchanged. The same rule applies to UDP
datagrams: domain targets stay `ATYP 0x03` end-to-end and the phone resolves
them. Verified by `um_selftest`.

## Lifecycle & states (audit REVIEW 07)

`LISTEN_READY` → `AUTH_OK` → `TCP_DATA_OK` / `UDP_ASSOC_OK` → `TCP_DATA_OK` /
`UDP_DATA_OK` → `STOPPED` (plus `DEGRADED`). Each session has one owner and a
generation guard; Stop closes admission, joins all pumps and drains every
socket before the UI may start a new generation. UDP associations carry a TCP
control-connection watcher, a 60 s idle reclaim and single-client pinning.

## System proxy (optional, not default)

UM does not change system proxy settings. If you choose to enable one yourself,
do it only after `LISTEN_READY`, back up the original settings, and restore them
on exit. WinINET and WinHTTP are separate stores — no promise that all apps
inherit the setting.

## Building

```bat
cmake -S . -B build -G "MinGW Makefiles" -DLH_BUILD_TESTS=OFF
cmake --build build --parallel
cmake --install build --prefix staging
```

The release executable is statically linked (no MinGW runtime DLLs). Only
Windows system DLLs are required.

## Tests

Build with `-DLH_BUILD_TESTS=ON`. `um_selftest.exe` runs real socket loops
against an in-process mock phone and verifies RFC1929 auth, IPv4 CONNECT,
domain CONNECT preservation (`ATYP 0x03`), UDP ASSOCIATE relay (IPv4 and
domain datagram roundtrips, 12 checks total). The remaining suites cover the
shared dial/IO/cancellation infrastructure. All require no driver and no admin.

## Phone side

Pair with the `linkhelm-um` Android host (see `ANDROID_ADAPTATION.md`). The
package name stays `com.linkhelm.exp` for upgrade/pairing compatibility.

## Limitations

- TCP data plane verified on IPv4 and domain targets.
- UDP relay is experimental: FRAG 0 only, IPv4 data path, loopback clients
  only. QUIC and IPv6 data are unverified.
- Only proxy-aware applications are covered.
- Experimental; use on a normal machine is safe (no driver) but coverage is
  intentionally limited.

## License

MIT — derived from LinkHelm-exp (MIT). See `THIRD_PARTY_NOTICES.md`.

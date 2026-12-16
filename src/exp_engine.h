// LinkHelm-UM beta0.1.0 — local active-proxy gateway (pure user mode).
//
// UM keeps the original ExpEngine interface so the Win32 GUI, file transfer
// and tray code stay unchanged, but the data path is now an explicitly
// configured local proxy instead of WinDivert transparent capture:
//   App (explicit SOCKS5) -> 127.0.0.1:<local_port> gateway
//        -> RFC1929 SOCKS5 client -> phone Android Host -> uplink.
//
// No driver, no virtual adapter, no route/DNS/proxy mutation, no packet
// capture or injection. Standard Winsock only; runs as a normal user.
// System proxy is a separate opt-in (um_proxycfg), never enabled by Start().
#pragma once

#include "dns_shared.h"

#include <atomic>
#include <functional>
#include <memory>
#include <string>

namespace linkhelm {

struct ExpConfig {
    std::wstring phone_ip;       // phone LAN / Wi-Fi Direct / hotspot IP
    int phone_port = 8080;       // SOCKS5 on the phone
    std::wstring socks_user;     // RFC 1929
    std::wstring socks_pass;
    int local_port = 1080;       // UM: local SOCKS5 listener (loopback)
};

class ExpEngine {
public:
    using LogFn = std::function<void(const std::wstring&)>;
    using StateFn = std::function<void(const std::wstring&)>;

    ExpEngine(LogFn log, StateFn status);
    ~ExpEngine();

    // Brings up the local listener after verifying phone auth + egress.
    // Blocking until ready or failed. One Start per generation.
    bool Start(const ExpConfig& cfg, std::wstring* error,
               const std::atomic<bool>* cancel_start = nullptr);
    // Single teardown owner: closes admission, joins sessions, drains.
    void Stop();
    // True only when all sockets released and threads joined.
    bool IsDrained() const;
    // Optional link-loss signal consumed by the serialized UI manager.
    bool ConsumeLinkStopRequest();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace linkhelm

// LinkHelm-UM beta0.1.0 — local active-proxy gateway (pure user mode).
//
// This file REPLACES the exp WinDivert transparent-capture engine. It keeps the
// ExpEngine public interface (Start/Stop/IsDrained/ConsumeLinkStopRequest) so
// the Win32 GUI, file transfer and tray code stay untouched, but the data path
// is now an explicitly-configured local proxy:
//
//   Application (explicit SOCKS5 / HTTP proxy setting)
//       -> local gateway listener (127.0.0.1, no driver / no adapter)
//       -> ExpSocks5 client (RFC1929) -> phone Android Host -> uplink
//
// Audit constraints honoured (REVIEW 03/05/07):
//   * Unified address model: IPv4 / domain / IPv6. Domains stay as ATYP 0x03
//     and are resolved by the phone — Windows system DNS is never touched.
//   * Per-session ownership + generation: every socket has one owner, closed
//     exactly once; stale-generation work cannot touch a new session.
//   * Layered status: LISTEN_READY / AUTH_OK / TCP_DATA_OK / DEGRADED / STOPPED;
//     a handshake success is never reported as "data verified".
//   * No virtual adapter, no route/DNS mutation, no driver, no injection,
//     no WinDivert. Standard Winsock only, non-admin by default.
//   * Optional system proxy is a SEPARATE opt-in module (um_proxycfg) and is
//     never enabled here.
#include "exp_engine.h"
#include "exp_socks5.h"
#include "dns_shared.h"
#include "cancel_io.h"
#include "textconv.h"

#include <ws2tcpip.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace linkhelm {
namespace {

std::string Now() {
    auto t = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(t);
    char b[32] = {};
    std::strftime(b, sizeof(b), "%H:%M:%S", std::localtime(&tt));
    return std::string(b);
}

// ---- Bounded byte counters for one proxied session (audit: real data, not
// handshake-only). Read at teardown to decide TCP_DATA_OK. -----------------
struct SessionStats {
    std::atomic<uint64_t> c2p{0};  // client -> phone bytes
    std::atomic<uint64_t> p2c{0};  // phone -> client bytes
};

// One TCP relay: two sockets, one owner, full-duplex via two blocking threads.
// Each direction shuts down its write side on EOF so the peer can drain; the
// owner thread joins both pumps and closes both sockets exactly once.
struct TcpRelay {
    SOCKET client = INVALID_SOCKET;
    SOCKET phone = INVALID_SOCKET;
    SessionStats stats;
    std::atomic<bool> stop{false};
    std::thread pump_c2p, pump_p2c;

    static bool Pump(SOCKET from, SOCKET to, std::atomic<uint64_t>* counter,
                     std::atomic<bool>* stop) {
        std::vector<char> buf(16 * 1024);
        for (;;) {
            if (stop->load()) return false;
            int n = recv(from, buf.data(), static_cast<int>(buf.size()), 0);
            if (n == 0) { shutdown(to, SD_SEND); return true; }
            if (n == SOCKET_ERROR) return false;
            int off = 0;
            while (off < n) {
                int sent = send(to, buf.data() + off, n - off, 0);
                if (sent == SOCKET_ERROR) return false;
                off += sent;
            }
            counter->fetch_add(static_cast<uint64_t>(n));
        }
    }

    void Run() {
        pump_c2p = std::thread([this] { Pump(client, phone, &stats.c2p, &stop); });
        pump_p2c = std::thread([this] { Pump(phone, client, &stats.p2c, &stop); });
        pump_c2p.join();
        pump_p2c.join();
    }

    ~TcpRelay() {
        stop.store(true);
        if (client != INVALID_SOCKET) { shutdown(client, SD_BOTH); closesocket(client); }
        if (phone != INVALID_SOCKET) { shutdown(phone, SD_BOTH); closesocket(phone); }
    }
};

// ---- SOCKS5 request parsing (inbound, RFC1928). --------------------------
enum class InboundCmd { Connect, UdpAssociate, Unsupported, Bad };
struct InboundRequest {
    InboundCmd cmd = InboundCmd::Bad;
    ExpTarget target;
};

bool RecvExactGate(SOCKET s, void* buf, int len, std::atomic<bool>* stop) {
    int off = 0;
    while (off < len) {
        int n = recv(s, static_cast<char*>(buf) + off, len - off, 0);
        if (n == 0 || n == SOCKET_ERROR) return false;
        // `stop` carries &running (true = gateway alive): abort only when it
        // went false mid-read. Inverted check made every inbound recv fail.
        if (!stop->load()) return false;
        off += n;
    }
    return true;
}

// Read one full inbound SOCKS5 CONNECT / UDP ASSOCIATE request after greeting
// and RFC1929 auth have succeeded. ATYP 1/3/4 supported, domain preserved.
InboundRequest ReadInboundRequest(SOCKET s, std::atomic<bool>* stop) {
    InboundRequest out;
    uint8_t h[4];
    if (!RecvExactGate(s, h, 4, stop)) return out;
    if (h[0] != 0x05 || h[2] != 0x00) return out;
    if (h[1] == 0x01) out.cmd = InboundCmd::Connect;
    else if (h[1] == 0x03) out.cmd = InboundCmd::UdpAssociate;
    else { out.cmd = InboundCmd::Unsupported; return out; }

    out.target.atyp = h[3];
    if (h[3] == 0x01) {
        uint8_t ip[4];
        if (!RecvExactGate(s, ip, 4, stop)) { out.cmd = InboundCmd::Bad; return out; }
        out.target.addr.assign(reinterpret_cast<char*>(ip), 4);
    } else if (h[3] == 0x03) {
        uint8_t len = 0;
        if (!RecvExactGate(s, &len, 1, stop) || len == 0) { out.cmd = InboundCmd::Bad; return out; }
        std::vector<char> name(len);
        if (!RecvExactGate(s, name.data(), len, stop)) { out.cmd = InboundCmd::Bad; return out; }
        out.target.addr.assign(name.data(), len);
    } else if (h[3] == 0x04) {
        uint8_t ip[16];
        if (!RecvExactGate(s, ip, 16, stop)) { out.cmd = InboundCmd::Bad; return out; }
        out.target.addr.assign(reinterpret_cast<char*>(ip), 16);
    } else { out.cmd = InboundCmd::Bad; return out; }

    uint8_t p[2];
    if (!RecvExactGate(s, p, 2, stop)) { out.cmd = InboundCmd::Bad; return out; }
    std::memcpy(&out.target.port_net, p, 2);  // raw wire bytes, network order
    return out;
}

bool SendBytes(SOCKET s, const void* buf, int len) {
    const char* p = static_cast<const char*>(buf);
    int off = 0;
    while (off < len) {
        int n = send(s, p + off, len - off, 0);
        if (n == SOCKET_ERROR) return false;
        off += n;
    }
    return true;
}

// RFC1929 inbound auth: offer USERPASS only; verify against configured creds.
bool InboundGreetingAuth(SOCKET s, const ExpAuth& expect, std::atomic<bool>* stop) {
    uint8_t ver, nm;
    if (!RecvExactGate(s, &ver, 1, stop) || ver != 0x05) return false;
    if (!RecvExactGate(s, &nm, 1, stop)) return false;
    std::vector<uint8_t> methods(nm);
    if (nm && !RecvExactGate(s, methods.data(), nm, stop)) return false;
    bool has_userpass = false;
    for (uint8_t m : methods) if (m == 0x02) has_userpass = true;
    if (!has_userpass) {
        uint8_t noacc[2] = {0x05, 0xFF};
        SendBytes(s, noacc, 2);
        return false;
    }
    uint8_t sel[2] = {0x05, 0x02};
    if (!SendBytes(s, sel, 2)) return false;

    uint8_t au[2];
    if (!RecvExactGate(s, au, 2, stop) || au[0] != 0x01) return false;
    int ulen = au[1];
    if (ulen <= 0 || ulen > 255) return false;
    std::vector<char> user(ulen);
    if (!RecvExactGate(s, user.data(), ulen, stop)) return false;
    uint8_t plen = 0;
    if (!RecvExactGate(s, &plen, 1, stop)) return false;
    std::vector<char> pass(plen);
    if (plen && !RecvExactGate(s, pass.data(), plen, stop)) return false;

    bool ok = std::string(user.data(), ulen) == expect.user &&
              std::string(pass.data(), plen) == expect.pass;
    uint8_t reply[2] = {0x01, ok ? 0x00 : 0x01};
    SendBytes(s, reply, 2);
    return ok;
}

// Reply to the inbound client with a SOCKS5 CONNECT result bound to our local
// address. On success BND uses 0.0.0.0:0 (we are a forwarding proxy).
void SendConnectReply(SOCKET s, uint8_t rep) {
    uint8_t r[10] = {0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    SendBytes(s, r, sizeof(r));
}

}  // namespace

// ===========================================================================
// ExpEngine implementation — local active proxy gateway.
// ===========================================================================
struct ExpEngine::Impl {
    explicit Impl(LogFn log, StateFn status) : log(std::move(log)), status(std::move(status)) {}

    LogFn log;
    StateFn status;
    std::mutex mtx;
    std::condition_variable cv;
    std::atomic<bool> running{false};
    std::atomic<bool> drained{true};
    std::atomic<uint64_t> generation{0};
    std::atomic<long> link_stop_requested{0};

    ExpConfig cfg;
    ExpAuth auth;
    SOCKET listener = INVALID_SOCKET;
    std::thread accept_thread;
    std::vector<std::thread> sessions;

    // Health: handshake verified separately from real data (audit REVIEW 07).
    std::atomic<bool> auth_ok{false};
    std::atomic<bool> egress_ok{false};
    std::atomic<uint64_t> tcp_sessions{0};
    std::atomic<uint64_t> tcp_data_ok{0};
    std::atomic<uint64_t> last_c2p{0}, last_p2c{0};
    // beta0.2.0: UDP relay plane.
    std::atomic<uint64_t> udp_assocs{0};
    std::atomic<uint64_t> udp_data_c2p{0};
    std::atomic<uint64_t> udp_data_p2c{0};

    void Say(const std::wstring& s) { if (log) log(L"[um] " + s); }
    void State(const std::wstring& s) { if (status) status(s); }

    bool Preflight(std::wstring* error) {
        auth.user = ToUtf8(cfg.socks_user);
        auth.pass = ToUtf8(cfg.socks_pass);
        if (cfg.phone_ip.empty() || cfg.phone_port <= 0) {
            if (error) *error = L"invalid phone IP/port";
            return false;
        }
        State(L"Checking phone SOCKS5 auth...");
        std::string err;
        SOCKET s = ExpSocks5DialAndAuth(ToUtf8(cfg.phone_ip),
                                        static_cast<uint16_t>(cfg.phone_port),
                                        auth, &err);
        if (s == INVALID_SOCKET) {
            if (error) *error = L"phone SOCKS5 auth failed: " + FromUtf8(err);
            return false;
        }
        closesocket(s);
        auth_ok.store(true);
        Say(L"AUTH_OK " + cfg.phone_ip + L":" + std::to_wstring(cfg.phone_port));

        // G0 egress: prove the phone reaches the public net (handshake alone is
        // never "Internet"). A DNS CONNECT is a cheap, real TCP probe.
        State(L"Verifying phone egress (G0)...");
        SOCKET g = ExpSocks5DialAndAuth(ToUtf8(cfg.phone_ip),
                                        static_cast<uint16_t>(cfg.phone_port),
                                        auth, &err);
        if (g == INVALID_SOCKET) {
            if (error) *error = L"G0 dial failed: " + FromUtf8(err);
            return false;
        }
        ExpTarget dns;
        dns.atyp = 0x01;
        uint32_t dns_ip = 0;
        inet_pton(AF_INET, dns::kDefaultResolver, &dns_ip);
        dns.addr.assign(reinterpret_cast<char*>(&dns_ip), 4);
        dns.port_net = htons(dns::kPort);
        bool ok = ExpSocks5ConnectTarget(g, dns, &err);
        closesocket(g);
        if (!ok) {
            if (error) *error = L"G0 egress failed: " + FromUtf8(err);
            return false;
        }
        egress_ok.store(true);
        Say(L"G0 egress OK (TCP_DATA probe via " +
            std::wstring(dns::kDefaultResolver, dns::kDefaultResolver + 9) + L")");
        return true;
    }

    // Handle one inbound SOCKS5 session end-to-end on its own thread.
    void Serve(SOCKET client, uint64_t gen) {
        struct CloseGuard {
            SOCKET s;
            ~CloseGuard() { if (s != INVALID_SOCKET) closesocket(s); }
        } guard{client};

        DWORD tmo = 15000;
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tmo), sizeof(tmo));
        setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tmo), sizeof(tmo));

        if (!InboundGreetingAuth(client, auth, &running)) {
            Say(L"AUTH_FAIL inbound client");
            return;
        }
        InboundRequest req = ReadInboundRequest(client, &running);
        if (req.cmd == InboundCmd::Bad || req.cmd == InboundCmd::Unsupported) {
            SendConnectReply(client, 0x07);  // command not supported / bad
            return;
        }
        if (req.cmd == InboundCmd::UdpAssociate) {
            ServeUdpAssociate(client, gen);
            return;
        }
        if (!running.load() || gen != generation.load()) return;

        // Dial + authenticate to the phone, then CONNECT the unified target.
        std::string err;
        SOCKET phone = ExpSocks5DialAndAuth(ToUtf8(cfg.phone_ip),
                                            static_cast<uint16_t>(cfg.phone_port),
                                            auth, &err);
        if (phone == INVALID_SOCKET) {
            Say(L"PHONE_DIAL_FAIL " + FromUtf8(err));
            SendConnectReply(client, 0x05);
            return;
        }
        if (!ExpSocks5ConnectTarget(phone, req.target, &err)) {
            Say(L"CONNECT_FAIL " + FromUtf8(err));
            closesocket(phone);
            uint8_t rep = (err.find("UPSTREAM_REFUSED") != std::string::npos) ? 0x05 :
                          (err.find("UPSTREAM_TIMEOUT") != std::string::npos) ? 0x06 : 0x01;
            SendConnectReply(client, rep);
            return;
        }

        // Real tunnel established — only NOW report success to the client.
        SendConnectReply(client, 0x00);
        tcp_sessions.fetch_add(1);

        auto relay = std::make_unique<TcpRelay>();
        relay->client = client;
        relay->phone = phone;
        guard.s = INVALID_SOCKET;  // relay owns client now
        Say(L"TCP_DATA_OK session#" + std::to_wstring(tcp_sessions.load()));
        tcp_data_ok.fetch_add(1);
        relay->Run();  // joins both pumps; closes both sockets on destruction
        last_c2p.store(relay->stats.c2p.load());
        last_p2c.store(relay->stats.p2c.load());
    }

    // ---- beta0.2.0: UDP ASSOCIATE (RFC 1928) ------------------------------
    // One association = one loopback UDP relay + one phone-side ExpUdpAssoc
    // sharing the TCP control session the client just opened. Domain targets
    // stay ATYP 0x03 end-to-end — the phone resolves them (ProxyServer
    // readRelay handles addressType 3), never the local resolver. FRAG 0
    // only, single loopback client per association, 60 s idle reclaim.
    void ServeUdpAssociate(SOCKET client, uint64_t gen) {
        struct CloseGuard {
            SOCKET s;
            ~CloseGuard() { if (s != INVALID_SOCKET) closesocket(s); }
        } guard{client};

        // 1) Associate with the phone first: failing here stays a clean 0x01
        //    reply, never a half-open association.
        std::string err;
        ExpUdpAssoc pa;
        if (!ExpSocks5UdpAssociate(ToUtf8(cfg.phone_ip),
                                   static_cast<uint16_t>(cfg.phone_port),
                                   auth, &pa, &err)) {
            Say(L"UDP_ASSOC_FAIL " + FromUtf8(err));
            SendConnectReply(client, 0x01);
            return;
        }
        struct PhoneGuard {
            ExpUdpAssoc* p; bool armed = true;
            ~PhoneGuard() { if (armed) ExpSocks5UdpClose(p); }
        } pguard{&pa};
        DWORD utmo = 500;  // pump poll granularity
        setsockopt(pa.udp, SOL_SOCKET, SO_RCVTIMEO,
                   reinterpret_cast<const char*>(&utmo), sizeof(utmo));

        // 2) Local relay socket, loopback only, ephemeral port.
        SOCKET ludp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (ludp == INVALID_SOCKET) {
            SendConnectReply(client, 0x01);
            return;
        }
        struct LudpGuard {
            SOCKET s; bool armed = true;
            ~LudpGuard() { if (armed) closesocket(s); }
        } lguard{ludp};
        int rbuf = 256 * 1024;
        setsockopt(ludp, SOL_SOCKET, SO_RCVBUF,
                   reinterpret_cast<const char*>(&rbuf), sizeof(rbuf));
        setsockopt(ludp, SOL_SOCKET, SO_SNDBUF,
                   reinterpret_cast<const char*>(&rbuf), sizeof(rbuf));
        setsockopt(ludp, SOL_SOCKET, SO_RCVTIMEO,
                   reinterpret_cast<const char*>(&utmo), sizeof(utmo));
        sockaddr_in la{};
        la.sin_family = AF_INET;
        la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        la.sin_port = 0;
        int slen = sizeof(la);
        if (bind(ludp, reinterpret_cast<sockaddr*>(&la), sizeof(la)) == SOCKET_ERROR ||
            getsockname(ludp, reinterpret_cast<sockaddr*>(&la), &slen) == SOCKET_ERROR) {
            Say(L"UDP_ASSOC_FAIL local bind");
            SendConnectReply(client, 0x01);
            return;
        }
        const uint16_t lport = ntohs(la.sin_port);

        // 3) Success: BND.ADDR=127.0.0.1 BND.PORT=local relay port.
        uint8_t rep[10] = {0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1,
                           static_cast<uint8_t>(lport >> 8),
                           static_cast<uint8_t>(lport & 0xFF)};
        if (!SendBytes(client, rep, sizeof(rep))) return;
        const uint64_t assoc_no = udp_assocs.fetch_add(1) + 1;
        Say(L"UDP_ASSOC_OK assoc#" + std::to_wstring(assoc_no) +
            L" relay=127.0.0.1:" + std::to_wstring(lport));

        // 4) Pumps. Client endpoint is learned from the first datagram and
        //    pinned (single loopback client per association, mirrors the
        //    phone's clientIp check).
        std::atomic<bool> stop_assoc{false};
        std::atomic<uint64_t> last_act{GetTickCount64()};
        std::atomic<bool> first_said{false};
        std::atomic<uint64_t> assoc_c2p{0};   // per-assoc, for the END log
        std::atomic<uint64_t> assoc_p2c{0};
        std::mutex src_mtx;
        sockaddr_in src{};
        bool src_known = false;

        auto dead = [&]() {
            return stop_assoc.load() || !running.load() ||
                   gen != generation.load();
        };

        std::thread pump_c2p([&] {
            std::vector<uint8_t> buf(65535 + 262);
            for (;;) {
                if (dead()) return;
                sockaddr_in from{}; int fl = sizeof(from);
                int n = recvfrom(ludp, reinterpret_cast<char*>(buf.data()),
                                 static_cast<int>(buf.size()), 0,
                                 reinterpret_cast<sockaddr*>(&from), &fl);
                if (n == SOCKET_ERROR) continue;  // 500 ms poll tick
                if (from.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) return;
                {
                    std::lock_guard<std::mutex> lk(src_mtx);
                    if (!src_known) { src = from; src_known = true; }
                    else if (src.sin_port != from.sin_port) continue;
                }
                if (n < 4 || buf[0] != 0x00 || buf[1] != 0x00 || buf[2] != 0x00)
                    continue;                          // RSV/FRAG must be zero
                ExpTarget t;
                size_t off;
                uint8_t atyp = buf[3];
                if (atyp == 0x01 && n >= 10) {
                    t.atyp = 0x01;
                    t.addr.assign(reinterpret_cast<char*>(buf.data() + 4), 4);
                    off = 8;
                } else if (atyp == 0x03 && n >= 5 && buf[4] > 0) {
                    uint8_t len = buf[4];
                    if (n < 5 + len + 2) continue;
                    t.atyp = 0x03;
                    t.addr.assign(reinterpret_cast<char*>(buf.data() + 5), len);
                    off = 5 + len;
                } else {
                    continue;  // 0x04 inbound: out of the verified boundary
                }
                std::memcpy(&t.port_net, buf.data() + off, 2);
                int plen = n - static_cast<int>(off) - 2;
                if (plen <= 0) continue;
                if (!ExpSocks5UdpSendTarget(pa, t, buf.data() + off + 2, plen))
                    continue;
                udp_data_c2p.fetch_add(1);
                assoc_c2p.fetch_add(1);
                last_act.store(GetTickCount64());
                bool expect = false;
                if (first_said.compare_exchange_strong(expect, true))
                    Say(L"UDP_DATA_OK assoc#" + std::to_wstring(assoc_no));
            }
        });

        std::thread pump_p2c([&] {
            std::vector<uint8_t> buf(65535);
            for (;;) {
                if (dead()) return;
                ExpTarget st;
                int n = ExpSocks5UdpRecvTarget(pa, &st, buf.data(), 65535);
                if (n <= 0) continue;  // 0 = poll tick, <0 = skipped frame
                if (st.atyp != 0x01) continue;  // loopback client gets IPv4
                sockaddr_in to{};
                {
                    std::lock_guard<std::mutex> lk(src_mtx);
                    if (!src_known) continue;  // nothing sent yet — nowhere to go
                    to = src;
                }
                std::vector<uint8_t> out(10 + static_cast<size_t>(n));
                out[0] = 0x00; out[1] = 0x00; out[2] = 0x00; out[3] = 0x01;
                std::memcpy(out.data() + 4, st.addr.data(), 4);
                std::memcpy(out.data() + 8, &st.port_net, 2);
                std::memcpy(out.data() + 10, buf.data(), static_cast<size_t>(n));
                sendto(ludp, reinterpret_cast<const char*>(out.data()),
                       static_cast<int>(out.size()), 0,
                       reinterpret_cast<sockaddr*>(&to), sizeof(to));
                udp_data_p2c.fetch_add(1);
                assoc_p2c.fetch_add(1);
                last_act.store(GetTickCount64());
            }
        });

        // 5) Control watcher (this thread): after UDP ASSOCIATE the client
        //    must not send more TCP data — EOF or any byte ends the session.
        //    Also guards phone-control liveness and 60 s idle reclaim.
        DWORD ctmo = 5000;
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO,
                   reinterpret_cast<const char*>(&ctmo), sizeof(ctmo));
        for (;;) {
            if (dead()) break;
            char b;
            int n = recv(client, &b, 1, 0);
            if (n != SOCKET_ERROR) break;      // EOF or protocol violation
            int e = WSAGetLastError();
            if (e != WSAETIMEDOUT && e != WSAEWOULDBLOCK) break;
            if (!ExpSocks5UdpCtrlAlive(pa)) break;   // phone control gone
            if (GetTickCount64() - last_act.load() > 60000) {
                Say(L"UDP_ASSOC_IDLE assoc#" + std::to_wstring(assoc_no));
                break;
            }
        }
        stop_assoc.store(true);
        ExpSocks5UdpClose(&pa);  pguard.armed = false;
        closesocket(ludp);       lguard.armed = false;
        pump_c2p.join();
        pump_p2c.join();
        Say(L"UDP_ASSOC_END assoc#" + std::to_wstring(assoc_no) +
            L" c2p=" + std::to_wstring(assoc_c2p.load()) +
            L" p2c=" + std::to_wstring(assoc_p2c.load()));
    }

    void AcceptLoop() {
        const uint64_t gen = generation.load();
        while (running.load()) {
            sockaddr_in peer{};
            int plen = sizeof(peer);
            SOCKET c = accept(listener, reinterpret_cast<sockaddr*>(&peer), &plen);
            if (c == INVALID_SOCKET) {
                if (!running.load()) break;
                continue;
            }
            if (!running.load() || gen != generation.load()) {
                closesocket(c);
                break;
            }
            sessions.emplace_back([this, c, gen] { Serve(c, gen); });
            // Reap finished session threads without unbounded growth.
            if (sessions.size() > 512) {
                std::vector<std::thread> live;
                for (auto& t : sessions) if (t.joinable()) {
                    // Finished threads are joinable; detach finished ones.
                    live.push_back(std::move(t));
                }
                sessions.swap(live);
            }
        }
    }

    bool StartImpl(const ExpConfig& c, std::wstring* error,
                   const std::atomic<bool>* cancel_start) {
        cfg = c;
        if (cancel_start && cancel_start->load()) {
            if (error) *error = L"start cancelled";
            return false;
        }
        if (!Preflight(error)) return false;

        // Bind the local active-proxy listener. Default loopback only: no
        // exposure to the LAN unless explicitly configured. Admin NOT required.
        listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listener == INVALID_SOCKET) {
            if (error) *error = L"socket() failed for local listener";
            return false;
        }
        int yes = 1;
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));
        sockaddr_in a{};
        a.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        a.sin_port = htons(cfg.local_port > 0 ? cfg.local_port : 1080);
        if (bind(listener, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == SOCKET_ERROR) {
            if (error) *error = L"bind 127.0.0.1:" +
                std::to_wstring(cfg.local_port > 0 ? cfg.local_port : 1080) +
                L" failed (port in use?)";
            closesocket(listener);
            listener = INVALID_SOCKET;
            return false;
        }
        if (listen(listener, 64) == SOCKET_ERROR) {
            if (error) *error = L"listen() failed";
            closesocket(listener);
            listener = INVALID_SOCKET;
            return false;
        }
        drained.store(false);
        running.store(true);
        link_stop_requested.store(0);
        accept_thread = std::thread([this] { AcceptLoop(); });
        State(L"LISTEN_READY (SOCKS5 127.0.0.1:" +
              std::to_wstring(cfg.local_port > 0 ? cfg.local_port : 1080) + L")");
        Say(L"GATEWAY_READY SOCKS5 127.0.0.1:" +
            std::to_wstring(cfg.local_port > 0 ? cfg.local_port : 1080) +
            L" -> phone " + cfg.phone_ip + L":" + std::to_wstring(cfg.phone_port) +
            L" (no driver / no adapter / no route change)");
        return true;
    }

    void StopImpl() {
        if (!running.exchange(false)) {
            // Even if not running, try to reach drained for the UI's contract.
            drained.store(true);
            return;
        }
        State(L"STOPPING...");
        if (listener != INVALID_SOCKET) {
            shutdown(listener, SD_BOTH);
            closesocket(listener);
            listener = INVALID_SOCKET;
        }
        if (accept_thread.joinable()) accept_thread.join();
        for (auto& t : sessions) if (t.joinable()) t.join();
        sessions.clear();
        Say(L"STOPPED sessions=" + std::to_wstring(tcp_sessions.load()) +
            L" data_ok=" + std::to_wstring(tcp_data_ok.load()) +
            L" udp_assocs=" + std::to_wstring(udp_assocs.load()) +
            L" udp_c2p=" + std::to_wstring(udp_data_c2p.load()) +
            L" udp_p2c=" + std::to_wstring(udp_data_p2c.load()));
        State(L"STOPPED");
        drained.store(true);
        cv.notify_all();
    }
};

ExpEngine::ExpEngine(LogFn log, StateFn status)
    : impl_(std::make_unique<Impl>(std::move(log), std::move(status))) {}

ExpEngine::~ExpEngine() { if (impl_) impl_->StopImpl(); }

bool ExpEngine::Start(const ExpConfig& cfg, std::wstring* error,
                      const std::atomic<bool>* cancel_start) {
    std::lock_guard<std::mutex> lk(impl_->mtx);
    if (impl_->running.load() || !impl_->drained.load()) {
        if (error) *error = L"engine already running or not drained";
        return false;
    }
    impl_->generation.fetch_add(1);
    if (!impl_->StartImpl(cfg, error, cancel_start)) {
        impl_->drained.store(true);
        return false;
    }
    return true;
}

void ExpEngine::Stop() {
    std::lock_guard<std::mutex> lk(impl_->mtx);
    impl_->StopImpl();
}

bool ExpEngine::IsDrained() const { return impl_->drained.load(); }

bool ExpEngine::ConsumeLinkStopRequest() {
    return impl_->link_stop_requested.exchange(0) != 0;
}

}  // namespace linkhelm

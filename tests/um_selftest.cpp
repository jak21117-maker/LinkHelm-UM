// LinkHelm-UM beta0.1.0 — end-to-end self-test (no driver, no WinDivert).
// Every Check crosses a REAL Winsock boundary against an in-process mock
// phone (RFC1928/1929 SOCKS5). Verifies the production ExpSocks5 client core
// including the UM unified address model (IPv4 + domain, ATYP 1/3).
#include "../src/exp_socks5.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace linkhelm;

static std::atomic<int> g_pass{0}, g_fail{0};
static void Check(bool ok, const char* name, const std::string& detail = {}) {
    if (ok) { ++g_pass; std::printf("PASS %s\n", name); }
    else { ++g_fail; std::printf("FAIL %s  %s\n", name, detail.c_str()); }
}

static bool SendAll(SOCKET s, const void* buf, int len) {
    const char* p = static_cast<const char*>(buf);
    int off = 0;
    while (off < len) {
        int n = send(s, p + off, len - off, 0);
        if (n <= 0) return false;
        off += n;
    }
    return true;
}
static bool RecvN(SOCKET s, void* buf, int len) {
    int off = 0;
    while (off < len) {
        int n = recv(s, static_cast<char*>(buf) + off, len - off, 0);
        if (n <= 0) return false;
        off += n;
    }
    return true;
}

// Minimal mock phone: greeting -> RFC1929 -> CONNECT; captures the target
// ATYP/name so the test can assert domain preservation. Returns success reply.
struct MockPhone {
    SOCKET listen = INVALID_SOCKET;
    std::thread worker;
    std::atomic<bool> stop{false};
    std::string seen_target;
    uint8_t seen_atyp = 0;
    uint16_t seen_port = 0;  // numeric port parsed from wire (big-endian)

    bool Start(uint16_t port) {
        listen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listen == INVALID_SOCKET) return false;
        sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = htons(port);
        if (bind(listen, (sockaddr*)&a, sizeof(a)) == SOCKET_ERROR) return false;
        if (::listen(listen, 4) == SOCKET_ERROR) return false;
        worker = std::thread([this] { Run(); });
        return true;
    }
    void Run() {
        while (!stop.load()) {
            SOCKET c = accept(listen, nullptr, nullptr);
            if (c == INVALID_SOCKET) break;
            uint8_t b[512];
            // greeting: VER NM METHODS
            if (!RecvN(c, b, 2)) { closesocket(c); continue; }
            int nm = b[1];
            if (nm > 0) RecvN(c, b, nm);
            SendAll(c, "\x05\x02", 2);  // choose USERPASS
            // auth: 01 ULEN U P PLEN P
            if (!RecvN(c, b, 2)) { closesocket(c); continue; }
            int ul = b[1];
            if (ul > 0) RecvN(c, b, ul);
            if (!RecvN(c, b, 1)) { closesocket(c); continue; }
            int pl = b[0];
            if (pl > 0) RecvN(c, b, pl);
            SendAll(c, "\x01\x00", 2);  // auth ok
            // request: VER CMD RSV ATYP ...
            if (!RecvN(c, b, 4)) { closesocket(c); continue; }
            seen_atyp = b[3];
            if (b[3] == 0x01) { RecvN(c, b, 4); seen_target = "ipv4"; }
            else if (b[3] == 0x03) {
                uint8_t len = 0; RecvN(c, &len, 1);
                std::vector<char> name(len); RecvN(c, name.data(), len);
                seen_target.assign(name.data(), len);
            } else if (b[3] == 0x04) { RecvN(c, b, 16); seen_target = "ipv6"; }
            RecvN(c, b, 2);  // port
            seen_port = static_cast<uint16_t>((static_cast<uint16_t>(b[0]) << 8) | b[1]);
            // success reply BND 0.0.0.0:0
            SendAll(c, "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00", 10);
            // hold briefly so the client can pump data
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            closesocket(c);
        }
    }
    void Stop() {
        stop.store(true);
        if (listen != INVALID_SOCKET) { closesocket(listen); listen = INVALID_SOCKET; }
        if (worker.joinable()) worker.join();
    }
};

// beta0.2.0 mock: TCP control accepts CMD 0x03 (UDP ASSOCIATE) and replies
// BND 127.0.0.1:<udp relay port>; the UDP relay echoes RFC1928 datagrams
// back with the same header it received (ATYP 1 and 3 supported).
struct MockUdpPhone {
    SOCKET listen = INVALID_SOCKET;
    SOCKET udp = INVALID_SOCKET;
    std::thread worker;
    std::thread echoer;
    std::atomic<bool> stop{false};
    uint16_t udp_port = 0;

    bool Start(uint16_t port) {
        listen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (listen == INVALID_SOCKET || udp == INVALID_SOCKET) return false;
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = htons(port);
        if (bind(listen, (sockaddr*)&a, sizeof(a)) == SOCKET_ERROR) return false;
        if (::listen(listen, 4) == SOCKET_ERROR) return false;
        sockaddr_in u{};
        u.sin_family = AF_INET;
        u.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        u.sin_port = 0;
        int ulen = sizeof(u);
        if (bind(udp, (sockaddr*)&u, sizeof(u)) == SOCKET_ERROR) return false;
        getsockname(udp, (sockaddr*)&u, &ulen);
        udp_port = ntohs(u.sin_port);
        DWORD tmo = 200;
        setsockopt(udp, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tmo, sizeof(tmo));
        worker = std::thread([this] { Run(); });
        echoer = std::thread([this] { EchoLoop(); });
        return true;
    }

    void Run() {
        while (!stop.load()) {
            SOCKET c = accept(listen, nullptr, nullptr);
            if (c == INVALID_SOCKET) break;
            uint8_t b[512];
            if (!RecvN(c, b, 2)) { closesocket(c); continue; }
            int nm = b[1];
            if (nm > 0) RecvN(c, b, nm);
            SendAll(c, "\x05\x02", 2);
            if (!RecvN(c, b, 2)) { closesocket(c); continue; }
            int ul = b[1];
            if (ul > 0) RecvN(c, b, ul);
            if (!RecvN(c, b, 1)) { closesocket(c); continue; }
            int pl = b[0];
            if (pl > 0) RecvN(c, b, pl);
            SendAll(c, "\x01\x00", 2);
            if (!RecvN(c, b, 4)) { closesocket(c); continue; }
            if (b[1] != 3) {
                SendAll(c, "\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00", 10);
                closesocket(c);
                continue;
            }
            // consume target per ATYP (mock ignores the target)
            if (b[3] == 0x01) RecvN(c, b, 6);
            else if (b[3] == 0x03) {
                uint8_t len = 0;
                RecvN(c, &len, 1);
                RecvN(c, b, len + 2);
            } else if (b[3] == 0x04) RecvN(c, b, 18);
            // BND 127.0.0.1:<udp relay port>
            uint8_t rep[10] = {0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1,
                               static_cast<uint8_t>(udp_port >> 8),
                               static_cast<uint8_t>(udp_port & 0xFF)};
            SendAll(c, rep, 10);
            // control stays open until the client goes away or stop
            for (;;) {
                char x;
                int n = recv(c, &x, 1, 0);
                if (n != SOCKET_ERROR || stop.load()) break;
            }
            closesocket(c);
        }
    }

    void EchoLoop() {
        while (!stop.load()) {
            uint8_t d[66000];
            sockaddr_in from{};
            int fl = sizeof(from);
            int n = recvfrom(udp, reinterpret_cast<char*>(d), sizeof(d), 0,
                             reinterpret_cast<sockaddr*>(&from), &fl);
            if (n == SOCKET_ERROR) continue;
            if (n < 10) continue;
            // parse header (ATYP 1/3), echo payload with the same header
            size_t hdr;
            uint8_t atyp = d[3];
            if (atyp == 0x01) hdr = 10;
            else if (atyp == 0x03) hdr = 10 + d[4];
            else continue;
            if (n < (int)hdr) continue;
            sendto(udp, reinterpret_cast<const char*>(d), n, 0,
                   reinterpret_cast<sockaddr*>(&from), fl);
        }
    }

    void Stop() {
        stop.store(true);
        if (listen != INVALID_SOCKET) { closesocket(listen); listen = INVALID_SOCKET; }
        if (udp != INVALID_SOCKET) { closesocket(udp); udp = INVALID_SOCKET; }
        if (worker.joinable()) worker.join();
        if (echoer.joinable()) echoer.join();
    }
};

int main() {
    WSADATA wsa{}; WSAStartup(MAKEWORD(2, 2), &wsa);
    ExpAuth auth{"u", "p"};

    // 3. UDP ASSOCIATE via the production client against a mock UDP phone.
    //    Validates ExpSocks5UdpAssociate/SendTarget/RecvTarget for both the
    //    IPv4 and the domain (ATYP 0x03) datagram forms.
    // 1. DialAndAuth + IPv4 CONNECT via the production client.
    MockPhone phone4;
    Check(phone4.Start(18081), "mock phone v4 listens");
    {
        std::string err;
        SOCKET s = ExpSocks5DialAndAuth("127.0.0.1", 18081, auth, &err);
        Check(s != INVALID_SOCKET, "RFC1929 auth via production client", err);
        if (s != INVALID_SOCKET) {
            ExpTarget t; t.atyp = 0x01;
            uint32_t ip = inet_addr("8.8.8.8");
            t.addr.assign(reinterpret_cast<char*>(&ip), 4);
            t.port_net = htons(80);
            bool ok = ExpSocks5ConnectTarget(s, t, &err);
            Check(ok && phone4.seen_atyp == 0x01 && phone4.seen_port == 80,
                  "IPv4 CONNECT target (atyp + RFC port byte order)",
                  err + " atyp=" + std::to_string(phone4.seen_atyp) +
                  " port=" + std::to_string(phone4.seen_port));
            closesocket(s);
        }
    }
    phone4.Stop();

    // 2. Domain CONNECT must preserve ATYP 0x03 and the exact hostname —
    // this is the audit REVIEW 03 P0: no local resolution, name kept to phone.
    MockPhone phoneD;
    Check(phoneD.Start(18082), "mock phone domain listens");
    {
        std::string err;
        SOCKET s = ExpSocks5DialAndAuth("127.0.0.1", 18082, auth, &err);
        Check(s != INVALID_SOCKET, "RFC1929 auth (domain case)", err);
        if (s != INVALID_SOCKET) {
            ExpTarget t; t.atyp = 0x03; t.addr = "example.com"; t.port_net = htons(443);
            bool ok = ExpSocks5ConnectTarget(s, t, &err);
            Check(ok && phoneD.seen_atyp == 0x03 && phoneD.seen_target == "example.com" &&
                  phoneD.seen_port == 443,
                  "domain CONNECT preserved to phone (ATYP 0x03, port, no local DNS)",
                  err + " atyp=" + std::to_string(phoneD.seen_atyp) +
                  " seen=" + phoneD.seen_target +
                  " port=" + std::to_string(phoneD.seen_port));
            closesocket(s);
        }
    }
    phoneD.Stop();

    // 3. UDP ASSOCIATE: production client against the mock UDP phone.
    MockUdpPhone phoneU;
    Check(phoneU.Start(18083), "mock udp phone listens");
    {
        std::string err;
        ExpUdpAssoc assoc;
        bool ok = ExpSocks5UdpAssociate("127.0.0.1", 18083, auth, &assoc, &err);
        Check(ok, "UDP ASSOCIATE via production client", err);
        if (ok) {
            const uint8_t payload[] = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01,
                                       0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
            // IPv4 datagram echo roundtrip
            ExpTarget t;
            t.atyp = 0x01;
            uint32_t ip = inet_addr("8.8.4.4");
            t.addr.assign(reinterpret_cast<char*>(&ip), 4);
            t.port_net = htons(53);
            bool sent = ExpSocks5UdpSendTarget(assoc, t, payload, sizeof(payload));
            Check(sent, "UDP datagram send (ATYP 0x01)");
            ExpTarget src;
            uint8_t rbuf[512];
            int n = -1;
            for (int i = 0; i < 25 && n <= 0; ++i) {
                n = ExpSocks5UdpRecvTarget(assoc, &src, rbuf, sizeof(rbuf));
                if (n <= 0) std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            Check(n == (int)sizeof(payload) && src.atyp == 0x01 &&
                  src.port_net == t.port_net &&
                  std::memcmp(rbuf, payload, sizeof(payload)) == 0,
                  "UDP IPv4 echo roundtrip");
            // Domain datagram: header preserved verbatim both ways
            ExpTarget d;
            d.atyp = 0x03;
            d.addr = "example.com";
            d.port_net = htons(53);
            sent = ExpSocks5UdpSendTarget(assoc, d, payload, sizeof(payload));
            Check(sent, "UDP datagram send (ATYP 0x03 domain preserved)");
            n = -1;
            for (int i = 0; i < 25 && n <= 0; ++i) {
                n = ExpSocks5UdpRecvTarget(assoc, &src, rbuf, sizeof(rbuf));
                if (n <= 0) std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            Check(n == (int)sizeof(payload) && src.atyp == 0x03 &&
                  src.addr == "example.com" && src.port_net == d.port_net,
                  "UDP domain echo roundtrip (ATYP 0x03 preserved)",
                  "n=" + std::to_string(n) + " atyp=" + std::to_string(src.atyp) +
                  " addr=" + src.addr);
            ExpSocks5UdpClose(&assoc);
        }
        phoneU.Stop();
    }

    std::printf("\n=== UM selftest: %d pass, %d fail ===\n", g_pass.load(), g_fail.load());
    WSACleanup();
    return g_fail.load() == 0 ? 0 : 1;
}

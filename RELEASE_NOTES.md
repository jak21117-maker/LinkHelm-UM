# beta0.2.0 — UDP relay added (RFC 1928 ASSOCIATE)

beta0.2.0 extends the pure user-mode active proxy with a **UDP data plane**
while keeping the beta0.1.0 promise: no kernel driver, no virtual adapter, no
route / DNS / system-proxy mutation, no admin rights, standard Winsock only.

> Experimental milestone. It proxies only applications that are explicitly
> configured to use a SOCKS5 proxy. It is not a transparent global proxy.

## New in beta0.2.0

- **UDP ASSOCIATE relay** (RFC 1928): the local gateway now answers CMD 0x03
  with a loopback-only UDP relay port and pumps datagrams between the local
  client and the phone's UDP relay over the phone's SOCKS5 host. FRAG 0 only —
  fragmented datagrams are refused, not reassembled.
- **Unified address model for UDP too**: datagram targets support IPv4 and
  domain (`ATYP 0x03`). Domain datagrams are forwarded verbatim and resolved
  by the **phone** — the Windows side still never touches system DNS.
- **Association hygiene**: each association gets a TCP control-connection
  watcher (EOF / protocol violation / phone-control loss tears it down), a
  60 s idle reclaim, single loopback-client pinning, and generation-guarded
  shutdown.
- **Layered states extended**: `UDP_ASSOC_OK`, `UDP_DATA_OK`,
  `UDP_ASSOC_END c2p=N p2c=N` are reported per association; the final
  `STOPPED` line carries cumulative UDP counters. A handshake is still never
  shown as "online" — a real TCP egress probe (G0) gates readiness.
- **Selftest grown from 6 to 12 checks**: UDP ASSOCIATE relay with IPv4 and
  domain datagram roundtrips against the in-process mock phone, including a
  hard assertion that domain targets keep `ATYP 0x03` and the correct port.
- **Real-data acceptance**: TCP data plane re-verified end to end (domain /
  IPv4 / HTTPS / concurrent / negative auth cases) plus real DNS answers
  through the UDP tunnel for both an IPv4 target (223.5.5.5:53) and a domain
  target resolved remotely.

## Fixes carried into this build

- **Port byte-order double swap**: the outbound CONNECT request serialized an
  already network-order port again, sending e.g. `53` as `13568`. All port
  serialization now uses one memcpy convention.
- **Inbound recv gate inverted**: the gateway's receive helper aborted every
  inbound connection while the gateway was running (the flag polarity was
  backwards). This is the bug behind silent `AUTH_FAIL` storms on a healthy
  gateway.
- **UDP domain datagram header length**: the outbound datagram header for
  `ATYP 0x03` mis-sized the frame; fixed to RSV(2)+FRAG(1)+ATYP(1)+LEN(1)+
  addr+PORT(2).
- Per-association `c2p`/`p2c` counters (the END log previously showed
  cumulative numbers, which misrepresents each association's traffic).

## What beta0.2.0 does NOT do

- No transparent capture of any kind. Only proxy-aware applications are
  covered; games and hard-coded direct-connect clients are out of scope.
- UDP relay is experimental: FRAG 0 only, IPv4 data path, loopback clients
  only. QUIC and IPv6 data are unverified.
- On first UDP use Windows may show a firewall prompt; allow it or UDP return
  traffic is silently dropped. That is an OS permission, not a UM feature.

## Verification (2026-12-16)

- `um_selftest.exe`: 12/12 PASS — RFC1929 auth, IPv4 CONNECT, domain CONNECT
  preserved (`ATYP 0x03`), UDP ASSOCIATE relay IPv4 + domain roundtrips.
- Live data plane over a real SOCKS5 host: domain / IPv4 / HTTPS / 3-way
  concurrent TCP all green; negative auth returns a clean RFC1929 rejection;
  real DNS answers (QR=1, ANCOUNT>0) through the UDP tunnel for both an IPv4
  target (223.5.5.5:53) and a remote-resolved domain target.
- Release EXE statically linked; only Windows system DLLs. No WinDivert DLL/SYS
  shipped; no driver load; no admin prompt.

## Assets

- `LinkHelm-UM-beta0.2.0-win64.zip` — `LinkHelm-UM.exe` (statically linked,
  no MinGW runtime DLLs) + deploy notes.
- `LinkHelm-UM-beta0.2.0-source.zip` — full source tree.
- `SHA256SUMS.txt` — SHA-256 of both archives. Verify before running.

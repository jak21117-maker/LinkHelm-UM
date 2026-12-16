# Security Policy

## What this program does on your machine (disclosure first)

- LinkHelm-UM is a **local active proxy**, not a transparent capture proxy. It
  opens a SOCKS5 listener on `127.0.0.1` and forwards traffic that applications
  explicitly send to it, through the phone's RFC 1929 SOCKS5 host — TCP
  CONNECT and, since beta0.2.0, UDP ASSOCIATE (FRAG 0, loopback clients only,
  60 s idle reclaim).
- **No kernel driver is loaded. No administrator privileges are required.**
  There is no `.sys`, no WinDivert, no WFP callout, no TUN adapter, no DLL
  injection and no packet capture/injection of any kind.
- The engine **never modifies the system route table, DNS, hosts file, system
  proxy, or network adapters**, and writes only its own log file next to the EXE.
- The ICS sharing module (`engine/linkhelm_ics.exe`) runs only when the user
  explicitly clicks "Start Sharing"; UM itself does not need it for proxying.
- The Android host uses the package `com.linkhelm.exp` (kept for pairing
  compatibility) and binds its SOCKS5 service with mandatory RFC 1929 auth.

## What is NOT collected

- No telemetry, no update checks, no analytics. The only network traffic is
  what you (or your configured apps) send through the local proxy, relayed to
  your own phone and onward to the internet. Credentials stay on this machine.

## Credentials

- The GUI ships with placeholder demo credentials (`linkhelm01` / ...). Replace
  them with the randomly generated credentials displayed by the phone host
  before real use. SOCKS5 username/password is authentication, not encryption;
  the local listener is bound to loopback only.

## Reporting a Vulnerability

- Report security issues through the project Issue tracker
  (<https://github.com/jak21117-maker/LinkHelm-UM/issues>). For anything
  actively exploitable, prefer a private security advisory.

## Antivirus / SmartScreen notes

- The release EXE is a statically linked, unsigned native binary. Some AV may
  still flag an unknown publisher. Verify the SHA-256 manifest
  (`SHA256SUMS.txt`) before running; do not disable Defender because of this
  project. UM loads no driver, so the driver-related false positives of the
  WFP/WinDivert branches do not apply here.

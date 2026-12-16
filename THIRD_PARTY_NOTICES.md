# Third-party notices (LinkHelm-UM)

## No WinDivert / WFP / Wintun binaries

LinkHelm-UM ships **no** third-party kernel driver or packet-capture binary.
WinDivert (LGPL-2.1/GPL-2.0), wfp-divert (MIT) and Wintun were evaluation
references only; none of their code or binaries are part of this build. The
removed sources are archived under `_removed_exp_capture/` for provenance and
are excluded from the release.

## LinkHelm-exp derived sources (MIT)

`src/app_main.cpp`, `src/net_control.cpp`, `src/tray.cpp`, `src/file_transfer.cpp`,
`src/exp_socks5.cpp`, `src/exp_dns.inc` and the Android `com.linkhelm.exp`
sources derive from LinkHelm-exp v1.0.0 (MIT). The UM gateway (`src/um_gateway.cpp`)
and unified address model are new code for this branch.

## Build toolchain

Release EXE is built with MinGW-w64 (g++, GCC runtime statically linked). The
GCC runtime libraries are linked into the executable under their respective
licenses; only Windows system DLLs are required at runtime.

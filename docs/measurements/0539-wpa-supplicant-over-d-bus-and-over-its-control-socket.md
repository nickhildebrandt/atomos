# 0539 -- wpa_supplicant 2.12.2 over D-Bus and over its control socket

**Date:** 2026-12-29
**Question:** Decision 0243 drives `wpa_supplicant` over its D-Bus API
(`fi.w1.wpa_supplicant1`) and refused its per-interface control socket. The
card's engine (M21.6) and the move to hostap 2.12.2 (M24.19) reopen the
choice (research supplicantsocket, D-20261229-0227). What does each form cost
in memory, in the time from start to the first scan results, and in a
WPA3-SAE join; what does each say about a wrong password, a join refused by
operating channel validation and a BSS with long elements; and does the
recipe row's build serve the D-Bus form at all?
**Answer:** **The two forms cost the same; what they say differs, and the
row's build serves no D-Bus call.** Memory, start and join are within a few
per cent of each other (table 2): the D-Bus interface costs 31 KiB of
proportional memory at run time and, linked, 294 KiB of it (Debian's
libdbus) and 115,168 bytes of program. **The row's build (`CONFIG_ELOOP_EPOLL`
beside `CONFIG_CTRL_IFACE_DBUS_NEW`) answers no D-Bus call**: `CreateInterface`
times out, and the supplicant logs `eloop_sock_queue: epoll_ctl(ADD) for
fd=4 failed: File exists`. **A WPA2 join that operating channel validation
refused is a wrong passphrase on D-Bus** (`PskMismatch`, measured twice),
and on the socket `OCV-FAILURE ... frame=eapol-key-m3` four times before the
same `WRONG_KEY`; a refused WPA3 join is a bare disconnection with reason
15 on D-Bus, the same four `OCV-FAILURE` lines on the socket. A wrong SAE
password is said by both (`SaePasswordMismatch`; `CTRL-EVENT-AUTH-REJECT ...
status_code=15`). **A BSS with 1,048 bytes of elements has an empty answer
to `BSS <bssid>`** on the socket, and is read whole when asked for its
elements alone (`MASK=0x400`); D-Bus hands every element whole.

---

## Input

hostap `2.12.2+git20261219+21d46c2c2b8f`: Debian's source package
`wpa_2:2.12.2+git20261219+21d46c2c2b8f-1` (sid), its upstream tarball
`wpa_2.12.2+git20261219+21d46c2c2b8f.orig.tar.xz`, SHA-256
`3e09b34ad7ea7a84e3468cb13796e2e35c51a5071f9d446f384002dbca97b09a` as its
`.dsc` names it (the `.dsc`'s signature was not checked: no Debian keyring
on the machine that fetched it). `src/common/version.h` says `2.12.2`; the
ChangeLog's newest entry is v2.12.2 of 2026-12-07. Upstream's own tree
(git.w1.fi) refuses automated clients and was not read. Debian's patches
were not applied: every build is upstream's source with a `.config` of its
own.

Five `wpa_supplicant` builds, each from the same source with a `.config`
written whole (nothing from `defconfig`):

| Build | Switches |
| --- | --- |
| A | the recipe row as it stands (`debianexit-recipes.tsv`:100, `on_switches`) with 02-systembase's `CONFIG_SAE_PK=y`: `DRIVER_NL80211 LIBNL32 DRIVER_WIRED IEEE8021X_EAPOL EAP_TLS EAP_PEAP EAP_TTLS EAP_MSCHAPV2 EAP_GTC PKCS12 TLS=openssl SAE OWE IEEE80211R IEEE80211AC IEEE80211AX IEEE80211BE CTRL_IFACE BACKEND=file IPV6 BGSCAN_SIMPLE DEBUG_SYSLOG GETRANDOM ELOOP_EPOLL OCV NO_TKIP SAE_PK`, and `CTRL_IFACE_DBUS_NEW CTRL_IFACE_DBUS_INTRO` |
| A2 | A on hostap's default event loop (`select`, as Debian builds it): A without `ELOOP_EPOLL` |
| B | A without the two D-Bus switches |
| C | A with `MACSEC DRIVER_MACSEC_LINUX TLS_ENGINE_TRUSTED_PATH NO_CONFIG_WRITE` (built and sized only) |
| D | B with `MACSEC DRIVER_MACSEC_LINUX TLS_ENGINE_TRUSTED_PATH NO_CONFIG_WRITE`: the socket form proposed |

The access points: hostapd from the same source (`DRIVER_NL80211 LIBNL32 SAE
OWE OCV IEEE80211AC IEEE80211AX TLS=openssl GETRANDOM ELOOP_EPOLL NO_TKIP
SAE_PK TESTING_OPTIONS CTRL_IFACE DEBUG_FILE`), eight of them on
`mac80211_hwsim radios=9`, the ninth radio (`wlan8`) the station:

| Radio | Channel | SSID | Security |
| --- | --- | --- | --- |
| wlan0 | 1 | sae-net | SAE, `sae_pwe=1`, `ieee80211w=2`, `ocv=1`, `beacon_prot=1` |
| wlan1 | 6 | psk-net | WPA2-PSK, `ieee80211w=1`, `ocv=1`, `beacon_prot=1` |
| wlan2 | 11 | big-ie | open, 1,200 bytes of vendor elements (the most the radio took: 1,300 was refused, "Failed to set beacon parameters") |
| wlan3 | 1 | sae-ocv | as wlan0, `oci_freq_override_eapol_m3=2462` (its third handshake message names channel 11) |
| wlan4 | 6 | psk-ocv | as wlan1, `oci_freq_override_eapol_m3=2412` |
| wlan5, wlan6 | 1, 6 | fill-one, fill-two | as wlan1 |
| wlan7 | 11 | fill-three | open, 1,000 bytes of vendor elements |

## Hardware

A throwaway Debian 13 guest (`debian-13-generic-amd64.qcow2`, cloud.debian.org,
its SHA-512 checked; kernel 6.12.122+deb13-amd64), QEMU under KVM with
`-cpu host -smp 16 -m 8G -machine q35`, on the Azure build VMs atomos-build10
(the socket runs, run 4) and atomos-build14 (the D-Bus runs, run 5), both
Standard_D64ads_v7 Spot, AMD EPYC 9V45, 64 vCPUs.

## Command lines

The harness: `~/tcc/atomos-supplicantsocket-trials/` (`run.sh` boots the
guest, `g-build.sh` builds, `g-measure.sh` starts the radios and access
points and runs the driver `drive.py`), run as
`VM_RUN_TIMEOUT=5000 vm-run.sh ~/tcc/atomos-supplicantsocket-trials -- bash run.sh`
(run 4) and `... -- bash run.sh bus-only` (run 5).

- **D-Bus form:** `wpa_supplicant -u` as root, the source's own policy
  (`wpa_supplicant/dbus/dbus-wpa_supplicant.conf`) in
  `/etc/dbus-1/system.d/`; `CreateInterface({Ifname: wlan8, Driver: nl80211})`,
  `Scan({Type: active})`, `Set(SaePwe, "1")`, `AddNetwork(...)`,
  `SelectNetwork(...)`, signals from the name heard.
- **Socket form:** `wpa_supplicant -i wlan8 -D nl80211 -C /run/wpa-trial`;
  two `AF_UNIX` datagram sockets bound by the kernel (autobind) and connected
  to `/run/wpa-trial/wlan8`, one for requests, one that sent `ATTACH`;
  `SCAN`, `SET sae_pwe 1`, `ADD_NETWORK`, `SET_NETWORK` per field,
  `SELECT_NETWORK`.
- The block, both forms: `ssid sae-net`, `key_mgmt SAE`, `ieee80211w 2`,
  `ocv 1`, `beacon_prot 1`, `proto RSN`, `pairwise CCMP`, `group CCMP`,
  `sae_password`.
- **Times** from just before the program is started (`up`: the name on the
  bus or the socket's file is there; first scan results: `ScanDone(true)` or
  `CTRL-EVENT-SCAN-RESULTS`), and for the join from `SelectNetwork` /
  `SELECT_NETWORK` to `State=completed` / `CTRL-EVENT-CONNECTED`. The driver
  waits with 1 ms sleeps, so each time carries up to 1 ms of the harness.
- **Memory** from `/proc/<pid>/smaps_rollup` half a second after the join.
- Twelve runs per form and build, each a new process.

## Raw numbers

Table 1, sizes (stripped, `size`), and libraries linked (`ldd`, Debian's
libraries in the guest):

| Build | Bytes | text/data/bss | Linked beyond B's |
| --- | --- | --- | --- |
| A | 1,421,072 | 1,372,007 / 39,424 / 1,008 | libdbus-1, libsystemd, libcap, libm |
| A2 | 1,421,072 | 1,371,584 / 39,400 / 976 | libdbus-1, libsystemd, libcap, libm |
| B | 1,305,904 | 1,270,023 / 28,600 / 1,008 | -- (libc, libcrypto, libssl, libnl-3, libnl-genl-3, libz, libzstd) |
| C | 1,483,024 | 1,429,884 / 42,768 / 1,104 | as A, and libnl-route-3 |
| D | 1,363,760 | 1,328,148 / 32,072 / 1,104 | libnl-route-3 |

The D-Bus switches compile six files of hostap's `wpa_supplicant/dbus/`
(`dbus_common`, `dbus_dict_helpers`, `dbus_new`, `dbus_new_handlers`,
`dbus_new_helpers`, `dbus_new_introspect`): 15,841 lines of C. The string
`not in trusted path` is in no build: with `CONFIG_SMARTCARD` off,
`src/crypto/tls_openssl.c` defines `OPENSSL_NO_ENGINE` itself, and the
engine loader and its trusted-path check are not compiled.

Table 2, twelve runs each: median (least-most).

| Form | Build | Up, ms | Start to first scan results, ms | Join, ms | Rss, KiB | Pss, KiB | Private, KiB | Messages heard |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| D-Bus | A2 | 10 (4-15) | 3,784 (3,760-3,824) | 87 (52-131) | 10,538 (10,472-10,584) | 4,372 (4,324-4,421) | 3,180 (3,124-3,240) | 28 |
| socket | A2 | 13 (9-21) | 3,764 (3,756-3,789) | 62 (43-78) | 10,324 (10,280-10,376) | 4,341 (4,295-4,379) | 3,128 (3,080-3,176) | 22 |
| socket | B | 11 (8-20) | 3,759 (3,752-3,774) | 73 (48-83) | 9,502 (9,456-9,592) | 4,047 (4,001-4,077) | 2,936 (2,892-2,968) | 22 |
| socket | D | 10 (8-12) | 3,759 (3,752-3,776) | 63 (47-159) | 9,948 (9,916-10,056) | 4,488 (4,455-4,575) | 3,364 (3,324-3,440) | 22 |

Every join agreed SAE: `CurrentAuthMode` `SAE` (D-Bus); `key_mgmt=SAE`,
`sae_h2e=1`, `pmf=2`, `wpa_state=COMPLETED` (socket, `STATUS`). Private is
`Private_Clean` and `Private_Dirty`: what a second instance of the same
program would add. The bus daemon's memory for the connection is not
counted.

**Build A over D-Bus** (run 4): `CreateInterface` unanswered after 10 s
(`org.freedesktop.DBus.Error.NoReply`); its log: `eloop_sock_queue:
epoll_ctl(ADD) for fd=4 failed: File exists`. The cause, read in the source:
`dbus_common.c` `add_watch` registers the bus connection's descriptor for
exceptions and then for reading, and `eloop.c`'s `epoll` form adds a
descriptor once per registration (`EPOLL_CTL_ADD`), which the kernel
refuses the second time; the read watch is never registered.

Table 3, what each form said (each case one run of D (socket) and of A2
(D-Bus), 25 s from the selection; times in ms from it):

| Case | D-Bus | Socket |
| --- | --- | --- |
| Wrong SAE password (sae-net) | 84: `AuthStatusCode` 126, `SaePasswordMismatch`, `AuthStatusCode` 15 with `State` disconnected; again at 3,984, 8,306, 13,095 | 20: `CTRL-EVENT-AUTH-REJECT 02:00:00:00:00:00 auth_type=3 auth_transaction=2 status_code=15`, `CTRL-EVENT-NETWORK-NOT-FOUND`; again at 3,882, 8,141, ... |
| Wrong WPA2 passphrase (psk-net) | 4,117: `PskMismatch`; `DisconnectReason` 15; `State` disconnected; again at 21,773 | 4,081: `CTRL-EVENT-DISCONNECTED bssid=02:00:00:00:01:00 reason=15`, `CTRL-EVENT-SSID-TEMP-DISABLED id=0 ssid="psk-net" auth_failures=1 duration=10 reason=WRONG_KEY`; again at 21,745 |
| WPA2, OCV refused (psk-ocv) | 3,160: `PskMismatch`; `DisconnectReason` 15; again at 20,158 | 16, 116, 1,117, 2,118: `OCV-FAILURE addr=02:00:00:00:04:00 frame=eapol-key-m3 error=primary channel mismatch in received OCI (we use 2437 but receiver is using 2412)`; 3,166: `CTRL-EVENT-DISCONNECTED ... reason=15`, `CTRL-EVENT-SSID-TEMP-DISABLED ... reason=WRONG_KEY` |
| WPA3, OCV refused (sae-ocv) | 3,213: `DisconnectReason` 15, `State` disconnected; again at 10,309, 17,390 | 29, 131, 1,131, 2,132: `OCV-FAILURE ... frame=eapol-key-m3 ... (we use 2412 but receiver is using 2462)`; 3,166: `CTRL-EVENT-DISCONNECTED ... reason=15` |
| big-ie, 1,244 bytes of elements | `IEs`: 1,244 bytes | `BSS 02:00:00:00:02:00`: empty answer (0 bytes); `MASK=0x400`: 2,492 bytes, the 1,244 bytes; `MASK=0x406`: 2,526 bytes, the same |
| fill-three, 1,048 bytes | `IEs`: 1,048 bytes | `BSS ...`: empty answer; `MASK=0x400`: 1,048 bytes read |

The access points' log: the stations refused by OCV were deauthenticated by
hostapd after its handshake timed out (reason 15 at the station). The guest
had `net.unix.max_dgram_qlen = 512`.

## Conclusion

- Neither form is cheaper in a way that matters: the choice rests on what
  each says and whom each lets in (research supplicantsocket's report).
- The recipe row cannot serve NetworkManager's D-Bus form: while any image
  drives the supplicant over D-Bus, the build takes hostap's default event
  loop; `CONFIG_ELOOP_EPOLL` needs a build without the D-Bus interface.
- 2.12.2's `PskMismatch` does not tell a wrong passphrase from a join that
  OCV refused; the socket's `OCV-FAILURE` before the disconnection does.
- The socket's `BSS` answer is held to 4,096 bytes and is empty, with no
  error, when the whole record does not fit; a client asks for the elements
  alone, which holds up to 2,045 bytes of them.
- Each instance of the proposed build holds about 3.4 MB of memory of its
  own; a process per card or port costs that per process.

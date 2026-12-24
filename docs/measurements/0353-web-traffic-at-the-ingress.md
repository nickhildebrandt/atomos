# 0353 -- Web traffic at the ingress: HTTP/3 against HTTP/2, the hybrid's cost, buffers, congestion control, compression and chains

**Date:** 2026-12-24
**Question:** Before roadmap M5.92 sets the ingress's protocol settings
(the owner's D-20261224-0557-4: the reverse proxy's traffic "at its
best" with TLS 1.3 and HTTP/3; D-20261224-1402: everything compressed by
default, Traefik stays), what does each setting do to handshakes, first
bytes, page loads, bulk transfers, server processor time and memory on
the paths people use? quic-go, the QUIC stack inside Traefik, has only
NewReno congestion control, so HTTP/3 is not assumed faster (study
webtraffic, §3 and §4).
**Answer:** Every setting measured, each value chosen by its figure
(section 10), but for two questions to the owner: what HTTP/3 costs for
bulk data, and the TLS 1.3 suite Traefik agrees. Measured in two QEMU
guests on Azure build VMs, Traefik v3.8.3 against nginx 1.26.3 with
OpenSSL 3.5.10, Chromium 156 and a client written for this measurement,
on the LAN and four emulated paths.

1. **HTTP/3 saves one round trip on every new connection** (DSL 44 to
   25 ms, mobile 128 to 69, far 307 to 157) and loads the Manual's
   index page 18 to 25 % sooner on DSL, mobile and far than h2 with BBR
   (10 to 26 % than h2 with cubic; 300 samples each); on the LAN it changes
   nothing (sections 2, 3).
2. **But bulk data is slower over HTTP/3,** because quic-go has only
   NewReno: against h2 with BBR and fq, the 680 KB heavy page loads 13 %
   later on mobile and takes 2.4 times as long far (100 samples,
   indicative), and a 100 MiB download runs at 3.1 Mbit/s on mobile and
   1.0 far against 18.3 and 50.9 (sections 3, 4). HTTP/3 stays on as
   decided; what to do about large responses is put to the owner
   (section 10).
3. **BBR with fq, in the ingress pod's network namespace,** moves TCP 9.5
   to 83 times faster on the lossy paths, loads the heavy page over h2
   24 % sooner on mobile and 2.6 times as fast far, and changes nothing
   on the clean paths: recommended. Set for the whole node it would reach
   other workloads' flows, which was not measured (sections 3, 4, 10).
4. **The hybrid costs nothing a person sees:** X25519MLKEM768 adds 0.2
   ms to a LAN handshake, SecP384r1MLKEM1024 0.8 ms more; its processor
   cost is within the spread of these runs (sections 2, 8).
5. **UDP buffers of 7,340,032 bytes** in the same namespace take every
   receive-buffer drop away and speed up h3 uploads, 1.3 times for one
   on the LAN, 3.0 times for eight at once, 6.3 times for one on the
   fibre path, with Traefik unprivileged as in a pod; downloads gain up
   to 1.4 times (section 4). Recommended.
6. **Compression pays:** without it the heavy page took 3.7 times as
   long on mobile (100 samples, indicative). **Traefik's zstd is its
   largest coding** (5 to 12 % above its gzip, 18 to 24 % above its
   brotli), costs less processor time than gzip, and with zstd first Traefik
   needs no more memory than with gzip first (60 against 62 MiB, ten runs
   each); whether zstd first loads pages slower than gzip first is not
   resolved. Recommended: zstd, br, gzip, the owner's "most modern
   methods" (sections 5, 10).
7. **No chain costs a round trip:** the long Let's Encrypt-shaped chain
   with the larger hybrid sends 5.6 of the 7.7 KB QUIC allows before the
   client's address is validated; the short one saves 1.9 KB a handshake
   (section 6).
8. **A DNAT in front of the ingress costs nothing measurable.** One run
   lost 9 of 300 h3 handshakes to tracker entries the host-bound run just
   before it had left: an artefact of switching one node's binding mode
   within seconds, which chooses no setting (section 7).
9. **Facts:** Traefik agrees TLS_AES_128_GCM_SHA256 on every connection
   that offers it, where Q-411 asks for 256-bit suites (an owner's
   question, section 10); it exposes no Retry and sent none under load; Go's
   server answers no certificate compression; quic-go uses GSO, not GRO;
   a ClientHello split over two Initials is reassembled; Chromium 156
   headless asked no HTTPS record (section 9).
10. **Traefik spends 2 to 23 times nginx's processor time per request**
    in three runs on loaded VMs, and more over h3 than over h2 (section
    8).

---

## 1. Input and hardware

- **Machines.** Two throwaway QEMU/KVM guests on an Azure build VM,
  started for each batch and powered off after it: a server (4 vCPUs,
  4 GiB) and a client (4 vCPUs, 6 GiB), Debian 13's cloud image
  (`debian-13-genericcloud-amd64.qcow2`, checked against Debian's
  SHA512SUMS), kernel 6.12.122+deb13-cloud-amd64 in both. The build VMs
  are Standard_D64ads_v7 Spot VMs (AMD EPYC 9V45, 64 vCPUs),
  so the guests run nested. Four VMs carried the first batches, each
  batch's comparisons on one VM: `atomos-build21` (handshakes and first
  bytes, processor time, the DNAT path again), `atomos-build20`
  (transfers, chains, the DNAT path, the facts, pages, the buffers
  again), `atomos-build19` (compression, pages a second time) and
  `atomos-build15` (processor time a second time); for the record's
  revision after its review the pages against BBR on `atomos-build21`,
  `atomos-build8`, `atomos-build2` and `atomos-build12`, and Traefik's
  memory on `atomos-build20`. The VMs were shared
  with other lanes' gates: their one-minute load averages, read before
  and after each batch, stood between **13.8 and 202** (on 64 vCPUs);
  each batch's are in its raw files and named below where they matter.
  The round trips of the emulated paths dominate what is measured on
  them; on the LAN and in processor time the load shows (sections 2, 3,
  8).
- **The link.** Both guests on a Linux bridge in a user and network
  namespace of the VM user's own (no route anywhere), each on a tap with
  vhost-net and virtio-net. Management went over a second, separate card
  (QEMU's user-mode network, reaching only the namespace's loopback). The
  client's card was given no segmentation or receive offload from the
  host (`guest_tso4=off ... guest_uso6=off`), and `tso`, `gso` and `gro`
  off in the guest, so that the emulation sees packets as a wire carries
  them.
- **The paths**, emulated by netem on the client's side, on its card for
  what it sends and on an `ifb` for what it receives (each direction its
  own delay, rate and loss; `limit 20000`). The round trips are the ones
  `ping` measured before every batch:

| Path | Round trip (set; measured) | Rate down / up | Loss, each direction |
| --- | --- | --- | --- |
| LAN | none added; 0.15 to 0.26 ms on an idle VM, up to 1.1 ms under load | the link's | 0 |
| DSL | 20 ms; 20.3 ms | 50 / 10 Mbit/s | 0 |
| mobile | 60 ms; 60.4 ms | 20 / 20 Mbit/s | 1 % |
| far | 150 ms; 150.4 to 150.9 ms | the link's | 2 % |
| fibre (added, for buffers and congestion control) | 40 ms; 40.2 ms | 1,000 / 1,000 Mbit/s | 0 |

- **Server.** Traefik **v3.8.3**, the upstream release archive
  `traefik_v3.8.3_linux_amd64.tar.gz` checked against the release's
  SHA-256 list (`363fd1d4...743cd1`; `traefik version`: Go 1.27.5;
  its go.mod: quic-go v0.66.0). It is **not** built from source: the Go
  toolchain is 05-k3srecipe's to settle, and that brief has not run.
  Traefik ran as a transient systemd service of its own, so its cgroup's
  `cpu.stat` and `memory.peak` are its own. Behind it two nginx backends
  in a service of their own: the static one serving the atomos Manual as
  `cargo xtask manual build` built it on 2026-12-24 (262 files, 15 MiB;
  `index.html` and the 2.7 MB `print.html`, every chapter on one page, as
  the heavy page) and a 100 MiB object of random bytes; the dynamic one a
  handler answering 33 to 40 bytes with the request's id and time.
  Certificates: a P-384 leaf (EX-2) for `wm.test`, chains as in
  section 6.
- **Reference stack.** nginx 1.26.3 with OpenSSL 3.5.10 (Debian 13, built
  `--with-http_v3_module`), the same backends, TLS 1.3 alone, groups
  `SecP384r1MLKEM1024:X25519MLKEM768`, suites `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`,
  HTTP/3 on, gzip at level 1. HAProxy (optional in the brief) was left
  out.
- **Clients.** A measurement client written for this measurement, `wmclient`
  (Go 1.27.5, quic-go v0.67.0, golang.org/x/net v0.65.0): one program
  for HTTP/2 over TLS over TCP and HTTP/3 over QUIC, so that a difference
  is the protocol's, not the tool's; it times the handshake (from the
  first packet to the handshake's end, TCP's included for h2), the time
  to the response's headers, and transfers, and reports the group agreed
  and whether a session was resumed. Chromium **156.0.8078.159** headless
  (Debian 13), driven over the DevTools protocol: every sample in a new
  browser context (its own network context: no connection, cache or
  Alt-Svc entry of an earlier sample), Navigation Timing's
  `loadEventEnd`, the protocol of the page and of every resource; h2 with
  `--disable-quic`, h3 with `--origin-to-force-quic-on=wm.test:443`. curl
  8.14.1 (OpenSSL 3.5.10, nghttp3 1.8.0: speaks h3) for sizes, `openssl
  s_client` 3.5.10 for the handshake's messages, tcpdump for the
  flights.
- **Samples.** 300 for every latency claim of sections 2, 3 (the index
  page), 6 and 7 (the owner's rule), medians, 95th percentiles and
  ranges. The heavy page (sections 3, 5) and nginx's chain row (section
  6) have 100 samples each: they are indicative, below the rule.
  Transfers 3 to 5 runs, each cut at 30 s (60 to 90 s in section 4's
  second run). Every figure below was read back from the raw files by one
  summary program.

## 2. Handshakes and first bytes

`wmclient`, 300 samples each: a cold handshake, a request on it (time to
the response's headers), a second request on the warm connection, then a
new connection resuming the first one's session. Medians in ms, the 95th
percentile in parentheses. Variants: **T0** Traefik's defaults (TLS 1.2 and
up, classical groups allowed, no h3); **T2** the Q-411 TLS option
(`minVersion: VersionTLS13`, `curvePreferences: [SecP384r1MLKEM1024,
X25519MLKEM768]`, `sniStrict: true`) with `http3: {}` on the entry point.
**T1** is T2 without the UDP listener. T1's latencies were not measured
on their own: its h2 figures are taken as T2's, the same TLS option on
the same TCP listener (T1 was run for the refusals and the processor
time). On `atomos-build21` (load 18 to 105 for Traefik's batches, 105 to
194 for nginx's).

| Path | T0 h2 X25519 | T0 h2 hybrid 768 | T2 h2 hybrid 768 | T2 **h3** hybrid 768 | T2 h2 hybrid 1024 | T2 **h3** hybrid 1024 | nginx h2 768 | nginx **h3** 768 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| LAN, cold handshake | 1.97 (2.22) | 2.17 (2.42) | 2.13 (2.38) | 2.31 (2.89) | 2.90 (3.11) | 3.12 (5.91) | 4.93 (8.97) | 5.88 (11.62) |
| LAN, resumed | 0.58 (0.71) | 0.77 (0.93) | 0.77 (0.93) | 0.94 (1.26) | 1.53 (1.73) | 1.74 (3.38) | 2.11 (4.61) | 2.90 (7.83) |
| DSL, cold handshake | 44.54 (49.44) | 45.06 (46.52) | 44.19 (44.55) | **24.92** (25.87) | 48.84 (52.97) | **29.67** (35.05) | 47.53 (52.69) | **28.06** (33.05) |
| DSL, first response | 21.39 (25.50) | 21.12 (21.54) | 20.85 (21.06) | 20.74 (21.74) | 22.09 (28.41) | 23.65 (28.22) | 22.03 (25.13) | 23.11 (26.68) |
| mobile, cold handshake | 126.89 (210.30) | 128.20 (210.44) | 128.32 (135.70) | **68.64** (106.27) | 130.07 (212.94) | **70.70** (138.96) | 127.78 (135.82) | **68.10** (78.72) |
| mobile, first response | 63.03 (144.81) | 63.37 (70.93) | 63.49 (126.71) | 63.62 (73.06) | 63.67 (146.17) | 63.66 (70.23) | 62.11 (145.50) | 62.99 (68.72) |
| far, cold handshake | 306.69 (943.57) | 306.37 (787.99) | 306.84 (1306.91) | **156.87** (170.19) | 308.02 (1314.86) | **158.39** (536.72) | 306.37 (939.97) | **156.82** (687.87) |
| far, first response | 153.24 (345.39) | 152.53 (347.90) | 153.17 (346.82) | 153.74 (492.40) | 152.91 (345.22) | 153.33 (491.16) | 152.15 (353.35) | 152.51 (404.73) |

The same samples' ranges, the fastest to the slowest, ms:

| Path | T0 h2 X25519 | T0 h2 hybrid 768 | T2 h2 hybrid 768 | T2 h3 hybrid 768 | T2 h2 hybrid 1024 | T2 h3 hybrid 1024 | nginx h2 768 | nginx h3 768 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| LAN, cold handshake | 1.85 to 3.67 | 2.02 to 3.64 | 2.01 to 4.04 | 2.18 to 4.35 | 2.76 to 4.48 | 2.86 to 8.54 | 4.03 to 18.96 | 4.09 to 24.54 |
| LAN, resumed | 0.49 to 1.70 | 0.67 to 1.40 | 0.66 to 1.66 | 0.82 to 1.59 | 1.39 to 2.88 | 1.52 to 4.46 | 1.58 to 12.42 | 1.98 to 14.84 |
| DSL, cold handshake | 42.92 to 55.45 | 44.16 to 49.60 | 43.94 to 46.10 | 24.69 to 26.68 | 45.12 to 81.08 | 28.05 to 41.66 | 46.27 to 57.12 | 26.97 to 54.59 |
| DSL, first response | 20.77 to 31.68 | 20.82 to 23.20 | 20.71 to 21.33 | 20.60 to 22.74 | 20.70 to 34.01 | 21.79 to 35.37 | 21.28 to 44.05 | 21.58 to 45.95 |
| mobile, cold handshake | 125.43 to 2,177.73 | 126.14 to 1,213.34 | 126.27 to 1,193.94 | 66.24 to 270.92 | 128.17 to 1,485.75 | 67.84 to 365.65 | 126.37 to 1,435.65 | 66.38 to 378.62 |
| mobile, first response | 61.52 to 230.22 | 61.51 to 190.94 | 61.56 to 440.61 | 61.68 to 239.84 | 61.53 to 230.47 | 61.94 to 268.34 | 61.05 to 414.18 | 61.50 to 343.02 |
| far, cold handshake | 304.54 to 1,946.94 | 304.76 to 1,467.01 | 304.77 to 2,270.29 | 154.36 to 616.67 | 303.70 to 1,739.21 | 154.84 to 1,254.68 | 304.83 to 1,803.44 | 154.16 to 2,071.32 |
| far, first response | 151.41 to 458.10 | 151.21 to 461.67 | 151.31 to 1,063.10 | 151.75 to 613.06 | 150.73 to 834.97 | 151.45 to 962.37 | 150.94 to 1,006.67 | 151.43 to 979.32 |

- **HTTP/3 saves one round trip on every new connection** and nothing
  after it: on DSL 44.2 against 24.9 ms, on mobile 128.3 against 68.6,
  far 306.8 against 156.9. The first response on a connection takes one
  round trip with either protocol. A resumed handshake keeps its round
  trips (TLS 1.3 resumption without 0-RTT; Traefik has 0-RTT off) and
  saves only the certificate's flight and its signature: 0.77 against
  2.13 ms on the LAN.
- **The hybrid costs nothing a person sees.** X25519MLKEM768 against
  X25519 alone: +0.20 ms on the LAN (2.17 against 1.97), +0.5 ms on DSL,
  +1.3 ms on mobile, nothing far; SecP384r1MLKEM1024 adds 0.77 ms against
  768 on the LAN and 4.7 ms on DSL (h2 48.84 against 44.19; h3 29.67
  against 24.92). Browsers send an X25519MLKEM768 key share (decision
  0066), so with T2's list that is the group they agree.
- **Resumption over QUIC** failed for 2 to 8 of 300 samples on the lossy
  paths (h3: mobile 298, far 292 and 297 of 300 resumed; h2: 300 of 300
  everywhere): a lost NewSessionTicket leaves the next connection
  without a ticket.
- **Resumed handshakes keep the round trips on every path:** DSL h2
  42.9 against 44.2 ms cold, h3 23.4 against 24.9; far h2 304.0 against
  306.8, h3 153.7 against 156.9.
- **nginx with OpenSSL took the same round trips** on every emulated
  path. On the LAN it took longer (cold 4.93 against Traefik's 2.13 ms
  for h2, 5.88 against 2.31 for h3), but its batch ran at a load of 105
  to 194 against Traefik's 18 to 105, so these figures do not rank the
  two stacks.

## 3. Pages in Chromium

Chromium, every sample a new browser context (cold: new connection, empty
cache), the server T2 with T3's buffers, cubic and `fq_codel`, Traefik's
default compression (gzip first). The Manual's `index.html` (6,241 bytes
on the wire and 17 resources, 110,389 bytes: style sheets, scripts,
fonts), 300 samples; the heavy page `print.html` (680 KB on the wire,
the same 17 resources), 100 samples. `loadEventEnd` in ms, median (95th
percentile) [the fastest..the slowest]. On `atomos-build20` (load 22 to 111). The same batch on
`atomos-build19` (load 142 to 193) went the same way for the index page
on the emulated paths, h2 against h3 on DSL 247.8 against 223.2 ms (-10
%), mobile 512.8 against 420.7 (-18 %), far 1,294.7 against 960.4 (-26
%); its heavy page gained less (DSL 1,989.3 against 1,944.9, mobile
2,537.1 against 2,429.4, far 6,983.6 against 6,701.4: -2 to -4 %). On its
LAN h3 was 38 % faster (152.8 against 94.9), where `atomos-build20`
showed no difference: the LAN figures follow the VM's load.

| Path | index, h2 | index, **h3** | heavy, h2 | heavy, **h3** |
| --- | --- | --- | --- | --- |
| LAN | 115.1 (155.6) [60.6..179.2] | 115.3 (152.4) [82.5..221.3] | -- | -- |
| DSL | 185.6 (268.1) [157.8..314.0] | **167.6** (234.6) [124.9..273.1] | 1,678.9 (2,221.9) [988.7..2,307.8] | 1,685.9 (2,021.5) [1,115.1..2,085.3] |
| mobile | 484.4 (891.6) [407.1..1,286.9] | **359.9** (542.4) [296.1..775.1] | 2,288.2 (4,519.7) [1,585.8..7,087.2] | **2,187.0** (3,098.4) [1,215.6..3,429.8] |
| far | 1,273.8 (2,539.4) [930.1..4,343.2] | **966.3** (1,454.2) [678.3..1,812.7] | 7,450.0 (12,329.6) [2,181.4..15,252.9] | **6,109.9** (9,140.0) [1,891.9..11,016.1] |

- **A page over h3 loads 10 to 26 % sooner where a round trip is long:**
  DSL -18 ms (-10 %), mobile -125 ms (-26 %), far -308 ms (-24 %), the
  round trip h3's handshake saves and more on the lossy paths, where one
  lost packet no longer holds up every stream. The 95th percentiles fall
  further (mobile 892 to 542 ms, far 2,539 to 1,454). On the LAN nothing
  changes.
- **The heavy page gains less** (100 samples: mobile -4 %, far -18 %,
  DSL none; on `atomos-build19` -2 to -4 %), and only against cubic's
  TCP: its 680 KB are bulk data, where section 4 puts BBR's TCP far ahead
  of quic-go.

**Against h2 with BBR.** The pages again, with the settings section 10
recommends: T3's buffers, Traefik unprivileged, and for h2 BBR with fq
against cubic with `fq_codel`; h3 with the server on BBR and fq (quic-go
uses its own NewReno either way). The three variants in turns, 50 index
loads (25 of the heavy page) each, Traefik started anew for every turn
so that its sockets take the congestion control just set (read back in
every first turn), until each had 300 index and 100 heavy loads. Each
path on a VM of its own: DSL on `atomos-build21` (load 139 to 152),
mobile on `atomos-build8` (61 to 96), far's index on `atomos-build2`
(112 to 124) and its heavy page on `atomos-build12` (25 to 30). Median
(95th percentile) [the fastest..the slowest], ms:

| Path | index, h2 cubic | index, h2 **BBR + fq** | index, **h3** | heavy, h2 cubic | heavy, h2 **BBR + fq** | heavy, **h3** |
| --- | --- | --- | --- | --- | --- | --- |
| DSL | 237.1 (284.7) [163.1..342.8] | 229.4 (276.2) [165.0..333.3] | **187.4** (247.3) [124.7..301.4] | 1,777.7 (2,147.8) [1,034.2..2,242.0] | 1,791.3 (2,211.9) [1,132.8..2,306.5] | 1,939.6 (2,171.6) [1,437.3..2,228.8] |
| mobile | 502.1 (934.9) [402.4..1,367.6] | 490.2 (622.1) [425.9..996.0] | **370.0** (523.2) [293.7..675.0] | 2,021.5 (4,175.9) [1,206.3..4,737.5] | **1,526.9** (2,298.3) [1,295.3..2,652.8] | 1,732.0 (2,844.7) [1,113.3..4,065.2] |
| far | 1,278.0 (2,658.5) [926.4..3,590.0] | 1,232.7 (1,596.0) [1,029.4..3,066.3] | **944.5** (1,477.1) [673.3..2,144.4] | 7,022.2 (11,968.0) [2,117.6..13,158.6] | **2,694.1** (3,389.6) [2,020.4..3,553.2] | 6,446.1 (9,008.1) [1,840.8..10,055.8] |

- **The index page still loads sooner over h3 than over h2 with BBR:**
  DSL -18 %, mobile -25 %, far -23 % (300 samples each). BBR barely
  moves the index page's median over h2 (-2 to -4 %), but cuts its 95th
  percentile on the lossy paths (mobile 935 to 622 ms, far 2,659 to
  1,596).
- **The heavy page loads sooner over h2 with BBR than over h3** (100
  samples each, indicative): mobile 1,527 against 1,732 ms (h3 13 %
  slower), far 2,694 against 6,446 (h3 2.4 times as long); on DSL h3 was
  the slowest of the three (1,940 against 1,778 and 1,791). Its 680 KB
  are bulk data on quic-go's NewReno (section 4).

## 4. Transfers: buffers (T3) and congestion control (T5)

`wmclient`, the 100 MiB object, one connection, each run cut at 30 s
(goodput over the time it ran); 3 runs, median and range in Mbit/s.
Server settings: **base** is Debian's `net.core.rmem_max` and `wmem_max`
of 212,992 (atomos pins `rmem_max` to that value where the SYN proxy runs,
`RECEIVE_BUFFER_ASKED` in `filtering.rs`, and leaves `wmem_max` at the
kernel's default, the same 212,992); **T3** raises both to 7,340,032; **cubic** is the
kernel's default with `fq_codel`, **T5** sets `tcp_congestion_control =
bbr` (BBR v1, the kernel's `tcp_bbr`) and `default_qdisc = fq` (with T3's
buffers). On `atomos-build20`.

| Path | h2, cubic | h2, **BBR + fq** | h3 | h3, BBR + fq | nginx h2 (cubic) | nginx h3 |
| --- | --- | --- | --- | --- | --- | --- |
| LAN | 3,066 [2,650..3,235] | 3,068 [2,933..3,093] | 3,292 [3,216..3,336] | 3,308 [3,124..3,390] | 2,272 [2,112..2,848] | 557 [545..638] |
| fibre, 1 Gbit/s, 40 ms | 458.7 [458.5..459.4] | 461.9 [460.9..463.2] | 530.9 [515.9..574.7] | 531.4 [473.2..560.8] | 449.6 [446.3..461.5] | 12.9 [12.9..12.9] |
| DSL, 50 Mbit/s | 47.36 [47.34..47.36] | 46.79 [46.78..46.80] | 47.46 [47.46..47.46] | 47.47 [47.41..47.47] | 47.24 | 24.65 [24.35..25.09] |
| mobile, 20 Mbit/s, 1 % | 1.93 [1.75..2.15] | **18.30** [18.27..18.32] | 3.12 [3.04..3.37] | 3.06 [2.68..3.28] | 2.12 [2.05..2.19] | 8.14 [8.13..8.26] |
| far, 150 ms, 2 % | 0.61 [0.58..1.14] | **50.92** [49.88..52.85] | 0.91 [0.86..1.07] | 0.99 [0.87..1.13] | 0.69 [0.63..0.87] | 3.33 [3.28..3.35] |

h2 with cubic ran with the base buffers and with BBR with T3's; TCP's
own buffer sizing (`tcp_rmem`, `tcp_wmem`) is not bounded by
`rmem_max` or `wmem_max`, so the two h2 columns differ in the congestion
control alone. Traefik ran as root in this batch, so quic-go forced its
UDP buffer past `rmem_max` and the buffers' setting could not show here.

**The buffers (T3), measured again** on `atomos-build20` (load 30 to
74) with Traefik as an unprivileged user with `CAP_NET_BIND_SERVICE`
alone, as in a pod: quic-go then gets no more than `rmem_max` allows.
Uploads are POSTs read to their end by the backend's first hop (nginx,
buffering the whole body; its second hop answered `413` to a body that
large, after every byte had arrived), so they time the whole transfer.
The UDP socket's `RcvbufErrors` (`/proc/net/snmp`, the server guest)
counted during each run. 3 runs, median and range in Mbit/s; errors per
run:

| Transfer, path | `rmem_max` 212,992 | `rmem_max` 7,340,032 |
| --- | --- | --- |
| h3 upload, one connection, 100 MiB, LAN | 305 [247..323]; 102 to 489 drops | **384** [347..443]; 0 |
| h3 upload, **8 connections at once**, 25 MiB each, LAN | 469 [337..539]; 5,427 to 6,460 drops | **1,402** [998..1,450]; 0 |
| h3 upload, one connection, fibre | 98 [91..294]; 443 to 1,570 drops | **616** [593..641]; 0 |
| h3 upload, 8 at once, fibre | 829 [816..834]; 110 to 337 drops | 834 [834..835]; 0 |
| h2 upload, one connection, LAN | 1,423 [1,100..1,518] | 1,432 [957..1,444] |
| h3 download, one connection, LAN | 485 [420..608] | 547 [491..585] |
| h3 download, 8 at once, LAN | 1,367 [1,261..1,400] | 1,515 [1,306..1,875] |
| h3 download, one connection, fibre | 397 [355..412] | **545** [477..612] |
| h3 download, 8 at once, fibre | 885 [859..920] | 907 [833..908] |

- **On a lossy path BBR moves TCP 9.5 to 83 times faster:** mobile 1.93
  against 18.30 Mbit/s (the link's 20), far 0.61 against 50.92. On the
  clean paths it changes nothing beyond the spread (DSL 47.36 against
  46.79, fibre 458.7 against 461.9, LAN 3,066 against 3,068).
- **HTTP/3 through quic-go does not get that gain:** its NewReno takes
  3.06 to 3.12 Mbit/s on mobile and 0.91 to 0.99 far whatever the
  kernel's congestion control, a little above cubic's TCP and far below
  BBR's. So with BBR on, **a large download over a lossy path is 6 times
  (mobile) to 50 times (far) faster over h2 than over h3**. On clean
  paths h3 equals or beats h2 (LAN 3,292 against 3,066, fibre 531
  against 459).
- **The larger UDP buffers take away every drop at the server's
  socket** and speed up h3 uploads: 1.3 times for one on the LAN, **3.0
  times for eight at once** (469 against 1,402 Mbit/s), **6.3 times for
  one on the fibre path** (98 against 616), where the 1 Gbit/s link
  bounds eight at once either way. The server's one UDP socket carries
  every QUIC connection, so its receive buffer is shared by all of them.
  Downloads gain less: 1.4 times for one on the fibre path, the ranges
  apart; elsewhere within the spread. h2 is untouched. Traefik logged no
  warning about its buffer in either case.
- **nginx's QUIC is no better reference for bulk data:** better than
  quic-go on the lossy paths (mobile 8.1, far 3.3) and far worse on the
  clean fast ones (fibre 12.9, DSL 24.7, LAN 557).

## 5. Compression (T4)

Traefik's compress middleware in three orders: **zstd first**
(`encodings: [zstd, br, gzip]`, study webtraffic's proposal), **Traefik's
default** (no `encodings`: gzip, br, zstd in that order) and **off** (no
middleware). On `atomos-build19`.

Bytes on the wire for each coding a client asked alone (curl; the same
bytes in every order but brotli's `print.html`, 594,739 and 594,779), and
which one a browser gets (Chromium sends
`gzip, deflate, br, zstd`):

| File | none | gzip | br | zstd | a browser gets, zstd first / default |
| --- | --- | --- | --- | --- | --- |
| `index.html` | 20,842 | 5,941 | **5,440** | 6,471 | zstd 6,471 / gzip 5,941 |
| `print.html` (heavy page) | 2,695,629 | 679,034 | **594,739** | 714,158 | zstd 714,158 / gzip 679,034 |
| `css/general.css` | 11,478 | 3,768 | **3,414** | 4,098 | zstd / gzip |
| `css/chrome.css` | 18,032 | 5,019 | **4,544** | 5,625 | zstd / gzip |
| `highlight.js` | 137,537 | 48,472 | **43,854** | 51,689 | zstd / gzip |
| `searchindex.js` | 3,933,717 | 785,960 | **685,700** | 850,825 | zstd / gzip |

The heavy page in Chromium over h3, 100 samples each (indicative),
`loadEventEnd` in ms, median (95th percentile) [the fastest..the slowest], load 117 to 193:

| Path | zstd first | default (gzip) | off |
| --- | --- | --- | --- |
| DSL | 2,027.7 (2,221.1) [1,648.3..2,350.2] | **1,704.6** (1,964.8) [1,481.9..2,095.2] | 2,147.7 (2,471.4) [1,063.8..2,547.5] |
| mobile | 2,417.2 (3,472.0) [1,816.5..4,103.9] | **2,098.3** (3,193.3) [1,488.1..3,522.0] | 7,849.3 (10,408.2) [3,082.3..11,263.4] |

The front's processor time, `wmclient` over h2 asking as Chromium asks,
5 runs, median and range in ms:

| | zstd first | default (gzip) | off |
| --- | --- | --- | --- |
| 1,000 `index.html` | 2,663 [2,348..3,131] | 2,200 [2,015..2,608] | 781 [703..1,734] |
| 200 `print.html` | **31,291** [28,047..31,581] | 49,739 [49,134..54,129] | 15,113 [13,661..16,201] |

- **Traefik's zstd is its largest coding:** 5 to 12 % larger than its
  gzip and 18 to 24 % larger than its brotli on every file. Traefik
  compresses zstd at its fastest level (study webtraffic §3 row 10), and
  the level cannot be set.
- **Compression pays:** without it the heavy page took 2,148 ms on DSL
  and **7,849 ms on mobile**, 3.7 times gzip's (100 samples each,
  indicative); its 2.7 MB against 680
  KB explain that.
- **zstd first against gzip first is not resolved by these runs.** zstd
  first loaded the heavy page later (DSL 2,028 against 1,705 ms, mobile
  2,417 against 2,098), but the same setting, gzip first, measured
  1,686 to 1,945 ms on DSL and 1,732 to 2,430 on mobile in the four
  batches that ran it (here and section 3), a spread as large as the
  difference; and zstd's 35 KB more explain about 6 ms at 50 Mbit/s, not
  320.
- **zstd costs less processor time than gzip** on the large page (31,291
  against 49,739 ms for 200 of 2.7 MB): about twice the uncompressed
  figure, gzip 3.3 times; brotli's was not measured. On the small index
  the codings' costs lie within the spread.
- **zstd first costs no more memory than gzip first.** The first run
  read 174 MiB as Traefik's memory peak with zstd first, against 52 to
  64 with gzip first; it was zstd first's start that came first after
  the guest's boot. Measured again (below), the cgroup's peak holds
  Traefik's binary, about 108 MiB of page cache, whenever its start is
  the first to read the binary, whatever the order; with the binary
  already read, zstd first peaks at 60 MiB like gzip first, and brotli
  first at 109.
- **brotli is the smallest** (12 % below gzip on the heavy page, 13 % on
  the search index), and took curl 0.10 and 0.16 s for the heavy page
  against gzip's 0.06 on the LAN (two samples each; Traefik compresses
  each response anew); its order was not measured in a browser.

**Traefik's memory, measured again** on `atomos-build20` (load 31 to
108): each order ten times with the page cache warm (Traefik's binary
read by an earlier start, as on a running node) and ten times with the
page cache dropped before Traefik's start (as the first start after a
boot), the orders in turns, every run a new unprivileged Traefik
(T2 with h3), then 1,000 `index.html` and 200 `print.html` over h2
asking as Chromium asks, then eight clients at once with 50 `print.html`
each. The cgroup's `memory.peak` at the end, and its `anon` and `file`
pages (`memory.stat`), MiB, median [the lowest..the highest] of ten:

| Order | peak, warm | peak, cold | anonymous at the end, warm | file at the end, warm / cold |
| --- | --- | --- | --- | --- |
| zstd first (zstd, br, gzip) | **60** [56..61] | 168 [164..173] | 41 [40..42] | 0 / 109 |
| Traefik's default (gzip, br, zstd) | 62 [58..66] | 172 [167..175] | 46 [42..48] | 0 / 108 |
| brotli first (br, gzip, zstd) | 109 [104..119] | 217 [212..225] | 91 [84..102] | 0 / 109 |
| off | 48 [47..52] | 157 [156..161] | 32 [28..34] | 0 / 107 |

- **The page cache explains every outlier.** Right after a cold start,
  before a request, the peak stood at 129 MiB [127..134] (warm: 23),
  106 to 110 MiB of it file pages, Traefik's binary read from disk and
  charged to the cgroup of the first process to read it. Section 8's
  144 MiB (runs 1 and 2) were the first Traefik start after the guest's
  boot; its 37 MiB (run 3) came after another batch had read the binary
  first; and the first run's 174 MiB with zstd first was that batch's
  first start too.
- **brotli first needs the most memory** (anonymous 91 MiB against 41
  for zstd first and 46 for gzip first) and the longest per response.


## 6. Chains and the first flight (T6)

Two Let's Encrypt-shaped chains, made with OpenSSL in the server guest
with the key types of Let's Encrypt's hierarchy as study webtraffic §3
row 16 read it (2026-12-24): **short** = leaf (P-384, 652 bytes DER) +
YE1 (P-384, 693), anchored at Root YE; **long** = leaf + YE1 + Root YE
cross-signed by ISRG Root X2 (P-384, 718) + ISRG Root X2 cross-signed by
ISRG Root X1 (RSA-4096 signature, 1,140), anchored at X1. The certificates
are of the right algorithms and about the right sizes, not Let's
Encrypt's own (no Signed Certificate Timestamps; a real leaf is about 250
bytes larger). Pebble, which the brief named, was not used: it cannot
issue this hierarchy's key types and cross-signatures.

Cold handshakes alone, the far path (150 ms, 2 % loss), 300 each, ms,
median (95th percentile) [the fastest..the slowest]:

| Chain | h3, hybrid 768 | h3, hybrid 1024 | h2, hybrid 768 |
| --- | --- | --- | --- |
| short | 153.47 (353.57) [152.94..606.69] | 154.05 (534.85) [153.13..984.57] | 303.35 (1,311.72) [302.72..4,081.44] |
| long | 154.64 (354.78) [154.03..607.95] | 155.70 (335.96) [154.60..911.11] | 308.90 (922.87) [304.12..1,625.85] |
| long, nginx (100 samples, indicative) | 158.40 (613.02) [153.88..1,142.95] | -- | 304.28 (922.33) [303.54..1,334.01] |

The flights, read from packet captures on the client (5 handshakes per
row of `wmclient`, 3 to 4 of Chromium; the server's first burst of UDP
payload before the client's next flight):

| Client, chain, group | Client's first flight | Server's first burst | Anti-amplification budget (3x) |
| --- | --- | --- | --- |
| wmclient, short, 768 | 2 Initials, 2,560 B | 3,101 B | 7,680 B |
| wmclient, short, 1024 | 2 Initials, 2,560 B | 3,630 B | 7,680 B |
| wmclient, long, 768 | 2 Initials, 2,560 B | 5,011 B | 7,680 B |
| wmclient, long, 1024 | 2 Initials, 2,560 B | 5,562 B | 7,680 B |
| Chromium, short | 2 Initials, 2,500 B | 3,055 B | 7,500 B |
| Chromium, long (3 of 4; the fourth's second Initial was lost) | 2 Initials, 2,500 B | 4,959 B | 7,500 B |
| nginx, wmclient, long, 768 | 2 Initials, 2,560 B | 5,087 B | 7,680 B |

Over TCP (h2), from a second capture on `atomos-build20` (5 handshakes
of wmclient, 4 of Chromium per row): the server's whole flight left in
one burst in every handshake, the long chain with the larger hybrid
too: 2,984 bytes (short, 768), 3,529 (short, 1024), 4,854 (long, 768)
and 5,399 (long, 1024), against TCP's initial window of ten segments
(14,480 bytes). Chromium received exactly the bytes wmclient did (2,984
and 4,854).

- **No chain costs a round trip.** Even the long chain with the larger
  hybrid's ciphertext fits in one flight: 5,562 of 7,680 bytes; with
  Chromium 4,959 of 7,500. The handshake medians of the two chains differ
  by 1.2 to 1.7 ms over h3 and 5.6 ms over h2 (both two round trips,
  303.4 and 308.9 ms) on a 150 ms path, and 88 to 91 % of all h3
  handshakes ended within 1.5 round trips with either chain (the rest
  lost a packet).
- **The long chain costs 1.9 KB a handshake** (1,904 bytes with
  Chromium, 1,910 with wmclient): the two cross-signed certificates.
  The room left under the budget with the long chain is 2.1 KB (1024,
  wmclient) to 2.5 KB (768, Chromium): a leaf with its two timestamps and
  a longer name still fits.

## 7. The path through a DNAT (T7)

The ingress bound on the host's address against the ingress in a pod's
network namespace reached through a DNAT, as kube-proxy with
`externalTrafficPolicy: Local` and flannel's bridge give it: a namespace
`pod` on a bridge `cni0` with a veth, `nft` prerouting `dnat to
10.42.0.5` for tcp/443 and udp/443 arriving on the host's card, IP
forwarding on, and in **both** variants a stateful filter (`ct state
established,related accept`), as atomos's firewall is, so that the
connection tracker runs in both. The LAN path, on `atomos-build20`.

| | host-bound h2 | DNAT h2 | host-bound h3 | DNAT h3 |
| --- | --- | --- | --- | --- |
| cold handshake, ms (300), median (95th percentile) [range] | 3.91 (6.37) [2.43..10.27] | 2.22 (2.73) [2.07..4.13] | 2.54 (3.12) [2.26..4.78] | 2.46 (5.34) [2.21..8.46] (291 completed) |
| resumed handshake, ms | 1.51 (2.92) [0.93..8.36] | 0.81 (1.09) [0.72..2.19] | 1.08 (1.49) [0.89..1.86] | 1.00 (2.79) [0.80..6.13] |
| handshakes that failed | 0 | 0 | 0 | **9 of 300** |
| 100 MiB download, Mbit/s (5) | 2,822 [1,766..2,882] | 3,139 [3,012..3,397] | 2,971 [1,080..3,358] | 2,628 [2,493..2,731] |
| front's CPU per 1,000 new connections, ms (5) | 1,560 [1,362..2,255] | 1,389 [1,336..1,453] | 1,921 [1,748..4,504] | 1,757 [1,657..2,067] |
| guest's CPU per 1,000 new connections, ms | 1,450 [1,330..2,510] | 1,350 [1,280..1,380] | 1,640 [1,460..7,160] | 1,470 [1,290..1,930] |
| tracked connections at the variant's end (both protocols) | 4,392 udp, 68 tcp | 4,446 udp, 55 tcp | -- | -- |

- **The DNAT costs nothing measurable** on this path: every difference
  between the columns lies within the run-to-run spread, and goes either
  way; host-bound h2 against itself in other runs varies by about 1.7 ms
  (3.91 here, 2.13 in section 2), so a DNAT cost below that is not
  resolved.
- **The 9 failed h3 handshakes were the tracker's, not the DNAT's.** The
  DNAT run came right after the host-bound one, whose 4,392 UDP entries
  (one for each QUIC connection; each new connection takes a new client
  port) were still in the tracker, un-translated. A new connection whose
  client port matched such an entry was delivered to the host's own
  port 443, where nothing listened any longer, and timed out after
  quic-go's 5 s. Run again on `atomos-build21` with the tracker emptied
  first (`conntrack -F`), **900 h3 and 900 h2 handshakes through the
  DNAT failed none** (cold handshake medians 5.6 to 6.3 ms for h3 and 5.2
  to 5.5 for h2 on that more loaded VM). This happens only when a node
  switches between the two binding modes while the other mode's entries
  are alive, as this run's order did within seconds: an ingress bound on
  the host's address has no translation that can go stale, and
  kube-proxy already deletes a Service's UDP entries when its endpoints
  change. It is an artefact of the test, not a cost of either mode, and
  chooses no setting; whether to leave udp/443 untracked was not
  measured.
- **Every QUIC connection is an entry in the tracker** where the
  firewall tracks udp/443: 4,392 to 4,446 UDP entries were left at the
  end of each run from the h3 connections of its last minutes (the TCP
  connections, run first, had left theirs by then, so the table's TCP
  figures are no comparison).

## 8. Server processor time and memory

The front's cgroup time (`cpu.stat` `usage_usec`) per 1,000 requests to
the dynamic handler (or to the Manual's index page, gzip), the LAN path,
5 runs each, medians in ms; the same batch three times: run 1 on
`atomos-build21` (load 83 at its start, 18 at its end), run 2 on
`atomos-build15` (135 and 58), run 3 on `atomos-build21` again (202
and 142). The ranges are in the raw files.

| Front, protocol, workload | run 1 | run 2 | run 3 |
| --- | --- | --- | --- |
| Traefik T0, h2 X25519, new connections | 5,960 [1,188..6,933] | 4,500 | 5,686 |
| Traefik T0, h2 768, new connections | 3,006 [1,521..5,713] | 4,803 | 6,534 |
| Traefik T0, h2 768, resumed | 4,427 | 2,649 | 5,046 |
| Traefik T1, h2 768, new connections | 6,049 | 5,088 | 6,578 |
| Traefik T2, h2 768, new connections | 1,409 | 4,486 | 5,901 |
| Traefik T2, h2 1024, new connections | 1,790 | 5,514 | 6,599 |
| Traefik T2, h2 768, resumed | 1,067 | 3,614 | 4,510 |
| Traefik T2, h2, on one connection | 271 | 1,010 | 1,228 |
| Traefik T2, h2, index pages on one connection | 1,060 | 2,133 | 2,386 |
| Traefik T2, h3 768, new connections | 3,168 | 6,993 | 7,892 |
| Traefik T2, h3 1024, new connections | 2,237 | 4,308 | 9,326 |
| Traefik T2, h3 768, resumed | 1,467 | 2,812 | 6,781 |
| Traefik T2, h3, on one connection | 348 | 1,361 | 2,145 |
| Traefik T2, h3, index pages on one connection | 729 | 2,809 | 4,840 |
| nginx, h2 768, new connections | 677 | 990 | 2,300 |
| nginx, h2 768, resumed | 411 | 484 | 1,562 |
| nginx, h2, on one connection | 39 | 44 | 213 |
| nginx, h2, index pages on one connection | 132 | 131 | 654 |
| nginx, h3 768, new connections | 905 | 1,017 | 3,253 |
| nginx, h3 768, resumed | 626 | 1,258 | 2,361 |
| nginx, h3, on one connection | 57 | 84 | 293 |
| nginx, h3, index pages on one connection | 173 | 192 | 938 |

- **These figures rank only large differences.** The same configuration
  measured 1,188 to 6,933 ms within one batch (T0 with X25519, run 1);
  T1 and T2 share their TLS option and differ by 4.3 times in run 1; run
  3 lies above run 1 in every row but T0 with X25519. The VMs' load reaches the nested guests'
  clocks, and Go's collector adds its own variation.
- **What holds in all three runs:** Traefik spends **2 to 23 times
  nginx's processor time per request**: 2.1 to 6.9 times for a new
  connection, 5.8 to 23 times for a request to the dynamic handler on a
  kept one. The index-page rows are not like for like and are left out of
  that ratio: nginx compressed them with gzip at level 1, Traefik with its
  compress middleware's gzip at the middleware's own level, which cannot
  be set; they show Traefik at 3.6 to 16 times nginx's time. With the 768
  hybrid, h3 costs Traefik more than h2 for a new connection and for a
  request on a kept connection in every run (index pages: in two of
  three). A resumed handshake costs less than a cold one in 13 of the 15
  pairs of runs (all six of T2's; not T0's run 1 or nginx's h3 run 2).
- **The hybrid's processor cost is within the spread:** T0 with
  X25519MLKEM768 against X25519 alone was lower in run 1, 7 % higher in
  run 2 and 15 % higher in run 3.
- **Memory peaks:** Traefik 37 to 47 MiB serving h2 and 46 to 52 MiB
  with h3; T0's batch peaked at 144 MiB in runs 1 and 2 and at 37 MiB in
  run 3, with the same work: in runs 1 and 2 T0 was the first Traefik
  started after the guest's boot, so the cgroup's peak held Traefik's
  binary, about 108 MiB of page cache; in run 3 another batch had read it
  first (section 5's second memory run). nginx 20 to 26 MiB.

## 9. Facts

| Question | Answer | Evidence |
| --- | --- | --- |
| Which TLS 1.3 suite does Traefik choose? | **TLS_AES_128_GCM_SHA256**, even for a client that lists AES-256 first (OpenSSL 3.5's default order); a client offering only AES-128 is served. nginx with Q-411's suites chose TLS_AES_256_GCM_SHA384 and refused an AES-128-only client (alert 40). | `openssl s_client` against T0, T1, T2 and nginx (`refusals.txt`) |
| Are classical clients and TLS 1.2 refused by T1/T2? | Yes: an X25519-only client gets `handshake failure` over h2 and h3 (`CRYPTO_ERROR 0x128`); TLS 1.2 gets alert 70 (`protocol version`). T0 serves both (X25519; TLS 1.2 with ECDHE-ECDSA-AES128-GCM-SHA256). | same |
| Does Traefik say h3 on h2? | Yes, with T2: `alt-svc: h3=":443"; ma=2592000`. | `curl -I` |
| Does Traefik expose quic-go's Retry (address validation)? | **No.** Its `http3.Server` sets `QUICConfig{Allow0RTT: false}` and no `quic.Transport` with `VerifySourceAddress` (Traefik v3.8.3 `pkg/server/server_entrypoint_tcp_http3.go`), so quic-go never sends Retry. Under 16 clients opening 4,800 handshakes as fast as they could (median 8.4 ms, 95th percentile 26.9 ms, 0 failed), the server sent **no Retry** in any of the 4,354 connections captured. | source; `flights-facts-h3-load` |
| Does Go's server answer RFC 8879 certificate compression? | **No.** Chromium, which offers brotli certificate compression, and wmclient, which offers none, receive the same flight less 46 to 53 bytes of their own over h3, the very same bytes over h2 (2,984 and 4,854), and the long chain adds the same 1,904 to 1,910 bytes to both: the certificates go uncompressed. `openssl s_client` 3.5.10 without options received a plain `Certificate` (1,365 bytes) from Traefik and from nginx 1.26 alike; its run with `-cert_comp` printed nothing (the option is not one of 3.5.10's), so it does not show what the client offered. | section 6; `certcomp.txt` |
| Does quic-go use UDP GRO? | **No:** quic-go v0.66.0 sets `UDP_SEGMENT` (GSO) on sending and nowhere `UDP_GRO`. | grep of its source |
| Is a ClientHello split over two Initials reassembled (tldr.fail)? | **Yes.** Every Chromium h3 handshake sent its hybrid ClientHello in two Initial datagrams (2 x 1,250 bytes; in one capture on the far path the second was lost and came again), every wmclient one in two of 1,280; Chromium's h2 ClientHello took two TCP segments (1,915 to 2,011 bytes); every handshake completed. | `flights-facts-chromium-*`, section 6 |
| Does an HTTPS record (RFC 9460) bring Chromium to h3 on its first visit? | **Not shown in this setup.** With a local resolver answering `wm.test HTTPS 1 . alpn=h3,h2 ipv4hint=10.99.0.2`, Chromium 156 headless asked only `A` and `AAAA` (23 of each over its 20 first visits), with and without `--enable-features=AsyncDns,UseDnsHttpsSvcb,UseDnsHttpsSvcbAlpn`, and went h2 on 20 of 20. | `facts.txt`, `httpsrr.txt` (a second run, three variants with 5 visits each, the third with `AsyncDns:skip_nss_check/true`, asked 18 `A` and 18 `AAAA` in all and no `HTTPS`; Chromium's net log was cut off at its end and could not be read) |

## 10. Recommended values for M5.92

Each value with the figure that chose it. Where a value is the
owner's already, the figure says what it costs.

| Setting | Value | Chosen by |
| --- | --- | --- |
| HTTP/3 | `http3: {}` on every `websecure` entry point, `advertisedPort` unset (decided: D-20261224-0557-4); its cost for bulk data an owner's question, see below | one round trip less per new connection (section 2: DSL 44.2 to 24.9 ms, mobile 128.3 to 68.6, far 306.8 to 156.9); the index page 18 to 25 % sooner on DSL, mobile and far than over h2 with BBR (section 3). **Its cost:** bulk data runs on quic-go's NewReno: against h2 with BBR the heavy page loads 13 % later on mobile and takes 2.4 times as long far (section 3, 100 samples), a 100 MiB download is 6 to 50 times slower on the lossy paths (section 4: mobile 3.1 against 18.3 Mbit/s, far 1.0 against 50.9) |
| TLS option | T2's: `minVersion: VersionTLS13`, `curvePreferences: [SecP384r1MLKEM1024, X25519MLKEM768]`, `sniStrict: true` (Q-411) | classical clients and TLS 1.2 refused over h2 and h3 (section 9); the hybrid costs 0.2 ms on the LAN and nothing a person sees elsewhere (section 2) |
| TLS 1.3 suites | no value chosen here: an owner's question, see below | **every connection gets TLS_AES_128_GCM_SHA256** where the client offers it, also with T2 (section 9); Go's TLS 1.3 suites cannot be configured |
| Where the next three apply | **the ingress pod's network namespace only**. Nothing machine-wide. Measured with Traefik and its backends as the server guest's only workload, set in the guest's own namespace and on its card; BBR and fq behind a pod's veth were not measured | kernel 6.12 keeps `tcp_congestion_control`, `rmem_max` and `wmem_max` per network namespace: read on a build VM (6.12.122), a new namespace lists them among its own sysctls, with `cubic` and 212,992, while machine-wide ones such as `default_qdisc` are absent from it; `rmem_max` and `wmem_max` are writable there only by the machine's root (read-only in a namespace a user namespace owns), as a pod's namespace is set. A host-bound ingress (the host's own namespace) would need them for every program on the node, where BBR v1 takes more than its share from other workloads' cubic flows on a shared bottleneck: **not measured** |
| `net.core.rmem_max`, `wmem_max` in that namespace | **7,340,032** (from 212,992), as study webtraffic §3 row 11 computed: `WINDOW_SCALE` stays 7 | Traefik unprivileged: no receive-buffer drop left; h3 uploads 1.3 to 6.3 times faster (LAN eight at once 469 to 1,402 Mbit/s, fibre one 98 to 616); fibre download 397 to 545 (section 4) |
| `net.ipv4.tcp_congestion_control` in that namespace | **`bbr`** (the host loads the `tcp_bbr` module; a namespace cannot load it) | mobile 1.93 to 18.30 Mbit/s, far 0.61 to 50.92; clean paths unchanged (section 4); over h2 the heavy page 24 % sooner on mobile and 2.6 times as fast far, the index page's 95th percentile a third (mobile) to two fifths (far) lower (section 3) |
| `fq` | **`fq` on the pod's own interface** (a qdisc is set per interface; `net.core.default_qdisc` is not per namespace and stays as it is) | measured together with BBR. BBR paces itself without fq since Linux 4.13; BBR without fq was not measured |
| Compression | on for every route (decided: D-20261224-1402), **`encodings: [zstd, br, gzip]`**, the most modern first as the owner's words read | section 5: off is 3.7 times slower on mobile (100 samples, indicative); zstd first costs less processor time than gzip first and no more memory (60 against 62 MiB with the page cache warm, ten runs each); its responses are 5 to 12 % larger than gzip first's (Traefik's zstd at its fastest level, which cannot be set); page times between the two orders were not resolved |
| Chain | the **shortest** `preferredChain` the target browsers trust | no round trip either way (section 6), 1.9 KB less per handshake |
| udp/443 and the connection tracker | nothing to set from these runs | the handshakes lost in section 7 came from switching one node's binding mode within seconds, a test artefact; kube-proxy already deletes a Service's UDP entries when its endpoints change. Leaving udp/443 untracked (brief 05-quicguard's item (c)) was not measured |
| Retry | **cannot be set in Traefik**: the QUIC flood guard (brief 05-quicguard) must hold QUIC floods without it; its item (d) has its answer | section 9 |
| HTTPS records | the HTTPS records' brief (05-httpsrecords) must prove the first visit over h3 with the browser it names: Chromium 156 headless on a plain resolver asked no HTTPS record | section 9 |

**The compression order.** D-20261224-1402 says "with the most modern
methods": zstd, br, gzip. All three codings stay offered; the order
decides which one a browser that offers all three gets. This record's
first version argued for gzip first, partly on a memory peak of 174 MiB
with zstd first; measured again ten times each, that peak was Traefik's
binary in the page cache after a boot, the same with every order, and
zstd first needs no more memory than gzip first (section 5). What zstd
first costs: responses 5 to 12 % larger than gzip first's; what it
saves: a third of gzip's processor time on a large page. Page load times
did not separate the two beyond the spread. brotli first would give the
smallest responses (12 % below gzip) at the most memory (109 MiB against
60) and the longest compression per response. Once Traefik lets zstd's
level be set, the sizes are worth measuring again.

**An owner's question (HTTP/3 and bulk data).** D-20261224-0557-4
decided HTTP/3, and it stays on. Measured against h2 with BBR and fq,
the TCP this section recommends, h3 loads the index page 18 to 25 %
sooner on DSL, mobile and far, but the 680 KB heavy page 13 % later on
mobile and in 2.4 times the time far (100 samples each), and a 100 MiB
download runs 6 (mobile) to 50 (far) times slower: quic-go has NewReno
alone, and a browser that has learnt h3 for a name takes every request
to it over h3. The ways open: (a) h3 on every name as decided, the cost
for large responses accepted; (b) names that serve mainly large objects
(downloads, the S3 gateway's public names of M23.18) without Alt-Svc,
so that browsers stay on h2 with BBR there; (c) h3 later, once quic-go
has a congestion control that holds on lossy paths. No choice is made
here.

**An owner's question (the TLS 1.3 suite).** Q-411 and the
cryptography standard's TLS row (`atomos_cryptography::policy`: TLS 1.3
with `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`, "only a
declared tls_1_2 or tls_aes_128 relaxes it") ask for 256-bit suites.
Traefik, whose Go library EX-6 covers ("configured to the strongest each
supports"), agrees TLS_AES_128_GCM_SHA256 on every connection that
offers it, also with T2's option, and Go offers no setting for TLS 1.3's
suites (section 9). The ways open, with what each costs: (a) an
exception for the ingress under EX-6, confirmed by the owner: no work,
connections keep AES-128; (b) Go's TLS 1.3 suite order changed in
atomos's build of Go once Traefik is built from source (brief
05-k3srecipe): a patch to carry through every Go release, AES-128 until
then; (c) TLS ended in front of Traefik by a server that honours the row
(nginx with OpenSSL chose TLS_AES_256_GCM_SHA384 here): a second proxy
in every request's path, with its own processor time, against
"Traefik stays" (D-20261224-1402). No choice is made here.

Not measured, so no value is chosen here: the ServersTransport's pool
(`maxIdleConnsPerHost`), which the brief did not list; HAProxy.

**For atomos's own interfaces (API-1117, no content coding)** nothing
here shows a gain worth changing it: the dynamic handler's answers (33
to 40 bytes) lie below Traefik's `minResponseBodyBytes` of 1,024, and the
gains of section 5 are those of pages and their style sheets and
scripts, which no native API serves. API-1117 stays as it is.

## 11. Departures from the brief, and limits

- **Traefik from the release archive**, not built from source: 05-k3srecipe
  (the Go toolchain) has not run (brief: "until then, the upstream
  release archive checked against its SHA-256 list").
- **Chains made with OpenSSL** in the guest, not issued by Pebble
  (section 6).
- **T7 modelled** with nftables, a bridge and a veth as kube-proxy and
  flannel lay them, not with k3s itself: one DNAT rule where kube-proxy
  walks a few chains.
- **h3 forced in Chromium** by `--origin-to-force-quic-on`; the HTTPS
  record's way did not bring Chromium to h3 (section 9).
- **A fifth path, fibre** (1 Gbit/s, 40 ms), added for the buffers and
  congestion control, where a clean high-bandwidth path is the case
  that matters.
- **The first page and compression runs on atomos-build19 were
  discarded:** the Manual had been built only on atomos-build21, its
  copy into build19's guest failed silently, and those runs measured the
  backend's 153-byte "not found" page. The harness then carried the
  Manual itself and checked it in every batch (`manual.txt`), and both
  were run again.
- **Processor time** is measured in nested guests on shared VMs (section
  8): ratios between fronts hold, small differences between settings do
  not.
- **h2load not used:** `wmclient` measured both protocols, so that one
  tool measured h2 and h3 alike;
  curl and Chromium were used as the brief names them.
- **T1's latencies not measured on their own** (section 2).
- **The heavy page and nginx's chain row have 100 samples**, below the
  owner's 300 for latency claims; they are named indicative where they
  stand.
- **Pages were first measured with cubic only.** A review of this record
  found that h3's lead was measured against a TCP that section 10 does
  not recommend; the pages were measured again against h2 with BBR and
  fq (section 3's second table), and Traefik's memory again with each
  compression order, ten runs each (section 5).
- **Traefik ran as root** in every batch but section 4's second buffer
  run and the second pages and memory runs: quic-go then forces its socket buffer past `rmem_max`, so the
  first buffer run measured nothing of `rmem_max`; and the first run's
  uploads ended early (the backend answered before reading the body).
  Both were found in a review of this record; that run's buffer figures
  are left out, and the buffers were measured again. In atomos, Traefik
  runs unprivileged in its pod, so the second run is the one that holds.
- HAProxy (optional) was not measured.

## 12. Reproducing

Everything below ran inside the two guests; the program that set them up
and drove them (a throwaway harness on the build VM, in Python) is not
part of the tree, and neither are the raw files (one JSON line a sample,
and the packet captures). What it did, verbatim where a value matters:

**Guests.** Debian 13's `debian-13-genericcloud-amd64.qcow2`, checked
against its SHA512SUMS, copied once per guest and grown to 12 GiB, set
up by cloud-init (a root key, a static address on the measurement card).
Each batch booted them with `qemu-system-x86_64 -enable-kvm -cpu host
-machine q35` (server 4 vCPUs and 4 GiB, client 4 vCPUs and 6 GiB), a
management card on QEMU's user network first and the measurement card
second (`tap`, `vhost=on`, `virtio-net-pci`; on the client's
`guest_tso4=off,guest_tso6=off,guest_ecn=off,guest_ufo=off,guest_uso4=off,guest_uso6=off`),
both taps on a bridge `br0` (10.99.0.1/24) inside `unshare -Urn`. Server
10.99.0.2, client 10.99.0.3.

**Server packages** (Debian 13): `nginx-light` (or `nginx`), `openssl`,
`tcpdump`, `nftables`, `conntrack`, `ethtool`, `curl`. Traefik: the
newest v3.8 release's `traefik_<tag>_linux_amd64.tar.gz` and
`traefik_<tag>_checksums.txt` from Traefik's GitHub releases,
`sha256sum -c` on the archive's line, the binary installed as
`/usr/local/bin/traefik`. The 100 MiB object: `head -c 104857600
/dev/urandom`. The Manual: `ci/manual-diagrams.sh`, then `cargo xtask
manual build --into <dir>`, copied to `/srv/www/manual`.

**Client packages** (Debian 13): `chromium`, `curl`, `nghttp2-client`,
`openssl`, `tcpdump`, `ethtool`, `python3-websocket`, `libnss3-tools`,
`dnsmasq-base`; Go from go.dev's newest release (1.27.5), checked
against its listed SHA-256. The two test roots trusted in
`/etc/wm/roots.pem` and in Chromium's NSS store (`certutil -A -t C,,`).
The client's `net.core.rmem_max` and `wmem_max` 7,340,032 throughout, so
that only the server's setting varied.

**The certificates** (section 6), made in the server guest with
`openssl` 3.5.10: ISRG Root X1 (`rsa:4096`, self-signed); Root X2, Root
YE, YE1 and the leaf on P-384; `x2-by-x1` (X2 signed by X1, SHA-256),
`ye-by-x2` (YE signed by X2, SHA-384), YE1 by YE and the leaf by YE1
(SHA-384), with Let's Encrypt's extensions (AIA, CRL distribution point,
policy 2.23.140.1.2.1, key identifiers; the leaf `subjectAltName=DNS:wm.test`,
45 days). `chain-short.pem` = leaf + YE1; `chain-long.pem` = leaf + YE1
+ ye-by-x2 + x2-by-x1.

**The paths**, on the client (`$IF` its measurement card): offloads off
(`ethtool -K $IF tso off gso off gro off`), then

```text
tc qdisc add dev $IF root netem <card>
tc qdisc add dev $IF handle ffff: ingress
tc filter add dev $IF parent ffff: matchall action mirred egress redirect dev ifb0
tc qdisc add dev ifb0 root netem <ifb0>
```

with these `<card>` (what the client sends) and `<ifb0>` (what it
receives):

```text
lan     card: netem delay 0ms limit 20000
        ifb0: netem delay 0ms limit 20000
dsl     card: netem delay 10ms rate 10mbit limit 20000
        ifb0: netem delay 10ms rate 50mbit limit 20000
mobile  card: netem delay 30ms rate 20mbit loss 1% limit 20000
        ifb0: netem delay 30ms rate 20mbit loss 1% limit 20000
far     card: netem delay 75ms loss 2% limit 20000
        ifb0: netem delay 75ms loss 2% limit 20000
fibre   card: netem delay 20ms rate 1000mbit limit 20000
        ifb0: netem delay 20ms rate 1000mbit limit 20000
```

**The server's settings** for a run:

```text
modprobe tcp_bbr
sysctl -q -w net.core.rmem_max=<212992|7340032> net.core.wmem_max=<the same> \
  net.ipv4.tcp_congestion_control=<cubic|bbr> net.core.default_qdisc=<fq_codel|fq>
tc qdisc replace dev $IF root <fq_codel|fq>
```

**The backends** (`nginx -c /etc/wm/backend.conf`, a service of its own):

```nginx
worker_processes 2;
pid /run/wm-backend.pid;
error_log /var/log/wm-backend.log error;
events { worker_connections 4096; }
http {
  include /etc/nginx/mime.types;
  access_log off;
  sendfile on;
  keepalive_requests 100000;
  server {
    listen 8080;
    root /srv/www;
    location /manual/ { }
  }
  server {
    listen 8081;
    default_type text/plain;
    location /upload { client_max_body_size 0; client_body_buffer_size 1m; client_body_temp_path /dev/shm/wm-body;
                       proxy_request_buffering on; proxy_pass http://127.0.0.1:8082; }
    location / { return 200 "dynamic $request_id $msec\n"; }
  }
  server {
    listen 127.0.0.1:8082;
    location / { return 204; }
  }
}
```

**Traefik**, started as `systemd-run --unit wm-traefik
/usr/local/bin/traefik --configFile=/etc/wm/traefik.yml`; for section 4's
second buffer run and the pages and memory runs of this record's revision
unprivileged with `-p User=wm -p AmbientCapabilities=CAP_NET_BIND_SERVICE`
added. Static configuration (T2; T0 and T1 without `http3`):

```yaml
entryPoints:
  websecure:
    address: ":443"
    http3: {}
providers:
  file:
    filename: /etc/wm/dynamic.yml
log:
  level: WARN
  filePath: /var/log/wm-traefik.log
```

Dynamic configuration (T2 with zstd first; T0 has `tls: {}` in place of
the option; Traefik's default order has `compress: {}`; off has no
middleware; section 6 names `chain-long.pem`; section 7's pod variant
names `10.42.0.1` as the backends' host):

```yaml
http:
  routers:
    static:
      rule: "Host(`wm.test`)"
      entryPoints: [websecure]
      service: static
      tls:
        options: q411
      middlewares: [compress]
    dyn:
      rule: "Host(`wm.test`) && (PathPrefix(`/dyn`) || PathPrefix(`/upload`))"
      entryPoints: [websecure]
      service: dyn
      tls:
        options: q411
      middlewares: [compress]
  middlewares:
    compress:
      compress:
        encodings: [zstd, br, gzip]
  services:
    static:
      loadBalancer:
        servers: [{url: "http://127.0.0.1:8080"}]
    dyn:
      loadBalancer:
        servers: [{url: "http://127.0.0.1:8081"}]
tls:
  stores:
    default:
      defaultCertificate:
        certFile: /etc/wm/chain-short.pem
        keyFile: /etc/wm/leaf.key
  certificates:
    - certFile: /etc/wm/chain-short.pem
      keyFile: /etc/wm/leaf.key
  options:
    q411:
      minVersion: VersionTLS13
      curvePreferences: [SecP384r1MLKEM1024, X25519MLKEM768]
      sniStrict: true
```

**nginx as the reference front** (`systemd-run --unit wm-front`; without
HTTP/3 the `quic` line's parts left out; section 6 names
`chain-long.pem`):

```nginx
worker_processes 4;
pid /run/wm-front.pid;
error_log /var/log/wm-front.log error;
events { worker_connections 8192; }
http {
  include /etc/nginx/mime.types;
  access_log off;
  upstream st { server 127.0.0.1:8080; keepalive 200; }
  upstream dy { server 127.0.0.1:8081; keepalive 200; }
  server {
    listen 443 ssl reuseport; http2 on; listen 443 quic reuseport; http3 on; add_header Alt-Svc 'h3=":443"; ma=86400' always;
    server_name wm.test;
    ssl_certificate /etc/wm/chain-short.pem;
    ssl_certificate_key /etc/wm/leaf.key;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768;
    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
    ssl_session_tickets on;
    ssl_session_cache shared:wm:10m;
    gzip on; gzip_comp_level 1; gzip_min_length 1024; gzip_proxied any;
    gzip_types text/css application/javascript text/javascript application/json image/svg+xml text/plain;
    proxy_http_version 1.1; proxy_set_header Connection ""; proxy_set_header Host $host;
    location / { proxy_pass http://st; }
    location /dyn { proxy_pass http://dy; }
    location /upload { client_max_body_size 0; proxy_request_buffering off; proxy_pass http://dy; }
  }
}
```

**Section 7's DNAT model** (the `pod` variant; the host-bound one has
the same filter and no `wmnat` table; Traefik then runs with `-p
NetworkNamespacePath=/run/netns/pod`):

```sh
set -e
IF=$(ip -o -4 addr show to 10.99.0.0/24 | awk '{print $2}')
ip netns add pod 2>/dev/null || true
ip link add cni0 type bridge 2>/dev/null || true
ip addr replace 10.42.0.1/24 dev cni0; ip link set cni0 up
if ip link add veth-h type veth peer name veth-p 2>/dev/null; then ip link set veth-p netns pod; fi
ip link set veth-h master cni0 up
ip -n pod addr replace 10.42.0.5/24 dev veth-p; ip -n pod link set veth-p up; ip -n pod link set lo up
ip -n pod route replace default via 10.42.0.1
sysctl -q -w net.ipv4.ip_forward=1
nft flush ruleset
nft 'table inet wmfilter { chain input { type filter hook input priority 0; policy accept; ct state established,related accept; tcp dport 443 accept; udp dport 443 accept; }; chain forward { type filter hook forward priority 0; policy accept; ct state established,related accept; }; }'
if [ "$1" = pod ]; then
  nft "table ip wmnat { chain prerouting { type nat hook prerouting priority -100; iifname \"$IF\" tcp dport 443 dnat to 10.42.0.5; iifname \"$IF\" udp dport 443 dnat to 10.42.0.5; }; }"
fi
nft list ruleset | grep -c dnat || true
```

**`wmclient`'s command lines**, all against `10.99.0.2:443` with the name
`wm.test` and the test roots (its defaults); `-label` only names the
output:

```text
section 2   wmclient -mode latency -n 300 -proto h2|h3 -curve x25519|mlkem768|mlkem1024
section 3   (Chromium, below)
section 4   wmclient -max 30s -mode get -proto h2|h3 -path /obj100m.bin
            wmclient -max 60s|90s -mode put -proto h3 -path /upload -size 104857600
            wmclient -max 60s|90s -mode put -proto h3 -path /upload -size 26214400 -c 8
            wmclient -max 60s|90s -mode put -proto h2 -path /upload -size 104857600
            wmclient -max 60s|90s -mode get -proto h3 -path /obj100m.bin [-c 8]
section 5   wmclient -mode reqs -n 1000 -proto h2 -curve mlkem768 -path /manual/index.html -enc 'gzip, deflate, br, zstd'
            wmclient -mode reqs -n 200 -proto h2 -curve mlkem768 -path /manual/print.html -enc 'gzip, deflate, br, zstd'
            memory: one Traefik start before the warm runs; each cold run after
            `sync; echo 3 > /proc/sys/vm/drop_caches` with Traefik stopped; then
            the two lines above, then eight at once of
            wmclient -mode reqs -n 50 -proto h2 -curve mlkem768 -path /manual/print.html -enc 'gzip, deflate, br, zstd'
            curl -s -o /dev/null --resolve wm.test:443:10.99.0.2 --cacert /etc/wm/roots.pem \
              -H 'Accept-Encoding: <gzip, deflate, br, zstd|gzip|br|zstd|identity>' \
              -w '%{http_code} %{size_download} %{header{content-encoding}} %{time_total}' https://wm.test/<file>
section 6   wmclient -mode hs -n 300 -proto h3|h2 -curve mlkem768|mlkem1024   (nginx: -n 100)
            tcpdump -i $IF -s 96 -w <file> 'host 10.99.0.2 and port 443'  around wmclient -mode hs -n 5 ...
section 7   wmclient -mode latency -n 300 -proto h2|h3 -curve mlkem768
            wmclient -mode reqs -n 1000 -proto h2|h3 -curve mlkem768 [-new]
            wmclient -max 30s -mode get -proto h2|h3 -path /obj100m.bin
section 8   wmclient -mode reqs -n 1000 -proto h2|h3 -curve x25519|mlkem768|mlkem1024 [-new [-resume]]
            wmclient -mode reqs -n 1000 -proto h2|h3 -curve mlkem768 -path /manual/index.html -enc 'gzip, deflate, br, zstd'
section 9   openssl s_client -connect 10.99.0.2:443 -servername wm.test -CAfile /etc/wm/roots.pem \
              [-tls1_2 | -groups X25519MLKEM768:SecP384r1MLKEM1024 | -ciphersuites TLS_AES_128_GCM_SHA256 -groups X25519MLKEM768 | -msg]
            16 at once of: wmclient -mode hs -n 300 -proto h3 -curve mlkem768   (tcpdump on 'udp port 443')
```

Section 8's processor time is the difference of the front's
`/sys/fs/cgroup/system.slice/<unit>.service/cpu.stat` `usage_usec`
across one such command; memory is that directory's `memory.peak`,
`memory.current` and `memory.stat`. Section 4's receive-buffer errors
are the difference of `RcvbufErrors` in the server's `/proc/net/snmp`.

**Chromium**, driven over the DevTools protocol by a small program:
Chromium started once per series with

```python
flags = ["chromium", "--headless=new", "--no-sandbox", "--remote-debugging-port=9222",
         "--user-data-dir=/tmp/wm-chrome", "--no-first-run", "--disable-background-networking",
         "--disable-component-update", "--disable-sync", "--disable-features=OptimizationHints,MediaRouter",
         "--disable-gpu"]
if args.map:
    flags.append(f"--host-resolver-rules={args.map}")
if args.proto == "h2":
    flags.append("--disable-quic")
elif args.proto == "h3":
    flags += ["--enable-quic", "--origin-to-force-quic-on=wm.test:443"]
else:
    flags.append("--enable-quic")
flags += args.flag
if args.netlog:
    flags.append(f"--log-net-log={args.netlog}")
```

(`--proto h2`, `h3` or `auto`; `--map` the `MAP wm.test 10.99.0.2` rule,
empty for the HTTPS-record runs, which used a local `dnsmasq` with
`--dns-rr=wm.test,65,00010000010006026833026832000400040a630002`). Then
one load not counted, and for every sample: `Target.createBrowserContext`
(`disposeOnDetach`), `Target.createTarget` on `about:blank`,
`Page.navigate` to the page, `Page.loadEventFired` awaited (120 s at
most), Navigation Timing read until `loadEventEnd` is set
(`performance.getEntriesByType('navigation')[0]`: `loadEventEnd -
startTime`, `nextHopProtocol`, and every resource's), and
`Target.disposeBrowserContext`.

**`wmclient`**, built in the client guest with Go 1.27.5 (`go mod init
wm/wmclient`, `go get github.com/quic-go/quic-go@latest
golang.org/x/net@latest`, resolving quic-go v0.67.0 and x/net v0.65.0;
`go build`), verbatim:

```go
// wmclient: the measurement client of webmeasure (a throwaway instrument, run
// only inside the client guest). One binary measures HTTP/2 over TLS over TCP and
// HTTP/3 over QUIC the same way, so that a difference is the protocol's, not the
// tool's. Every sample is one JSON line on standard output.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

var (
	mode    = flag.String("mode", "latency", "latency | reqs | get | put")
	proto   = flag.String("proto", "h2", "h2 | h3")
	addr    = flag.String("addr", "10.99.0.2:443", "server address")
	sni     = flag.String("sni", "wm.test", "server name")
	curve   = flag.String("curve", "mlkem768", "x25519 | mlkem768 | mlkem1024 | default")
	roots   = flag.String("roots", "/etc/wm/roots.pem", "trust anchors")
	path    = flag.String("path", "/dyn", "request path")
	n       = flag.Int("n", 300, "samples or requests")
	newConn = flag.Bool("new", false, "reqs: a new connection per request")
	resume  = flag.Bool("resume", false, "reqs with -new: resume each from the first")
	maxTime = flag.Duration("max", 30*time.Second, "get/put: time limit")
	size    = flag.Int64("size", 100<<20, "put: bytes sent")
	conc    = flag.Int("c", 1, "get/put: concurrent connections")
	label   = flag.String("label", "", "copied into every line")
	enc     = flag.String("enc", "", "Accept-Encoding sent (empty: none)")
)

type conn struct {
	rt        http.RoundTripper
	close     func()
	handshake time.Duration
	resumed   bool
	curveID   uint16
	version   uint16
	alpn      string
}

func tlsConfig(cache tls.ClientSessionCache, alpn string) *tls.Config {
	pem, err := os.ReadFile(*roots)
	if err != nil {
		fail(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	c := &tls.Config{ServerName: *sni, RootCAs: pool, ClientSessionCache: cache, NextProtos: []string{alpn}, MinVersion: tls.VersionTLS13}
	switch *curve {
	case "x25519":
		c.CurvePreferences = []tls.CurveID{tls.X25519}
	case "mlkem768":
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	case "mlkem1024":
		c.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}
	case "default":
	default:
		fail(fmt.Errorf("unknown curve %q", *curve))
	}
	return c
}

func quicConfig() *quic.Config {
	return &quic.Config{MaxIdleTimeout: 60 * time.Second}
}

func dial(ctx context.Context, cache tls.ClientSessionCache) (*conn, error) {
	start := time.Now()
	if *proto == "h3" {
		qc, err := quic.DialAddr(ctx, *addr, tlsConfig(cache, http3.NextProtoH3), quicConfig())
		if err != nil {
			return nil, err
		}
		hs := time.Since(start)
		st := qc.ConnectionState().TLS
		tr := &http3.Transport{}
		cc := tr.NewClientConn(qc)
		return &conn{rt: cc, close: func() { qc.CloseWithError(0, "") }, handshake: hs, resumed: st.DidResume, curveID: uint16(st.CurveID), version: st.Version, alpn: st.NegotiatedProtocol}, nil
	}
	d := net.Dialer{}
	raw, err := d.DialContext(ctx, "tcp", *addr)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, tlsConfig(cache, "h2"))
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	hs := time.Since(start)
	st := tc.ConnectionState()
	tr := &http2.Transport{}
	cc, err := tr.NewClientConn(tc)
	if err != nil {
		tc.Close()
		return nil, err
	}
	return &conn{rt: cc, close: func() { cc.Close() }, handshake: hs, resumed: st.DidResume, curveID: uint16(st.CurveID), version: st.Version, alpn: st.NegotiatedProtocol}, nil
}

func request(ctx context.Context, c *conn, method, p string, body io.Reader, length int64) (ttfb time.Duration, total time.Duration, n int64, ce string, err error) {
	req, err := http.NewRequestWithContext(ctx, method, "https://"+*sni+p, body)
	if err != nil {
		return
	}
	if body != nil {
		req.ContentLength = length
	}
	if *enc != "" {
		req.Header.Set("Accept-Encoding", *enc)
	}
	start := time.Now()
	resp, err := c.rt.RoundTrip(req)
	if err != nil {
		return
	}
	ttfb = time.Since(start)
	n, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	total = time.Since(start)
	ce = resp.Header.Get("Content-Encoding")
	if resp.StatusCode >= 400 {
		err = fmt.Errorf("status %d", resp.StatusCode)
	}
	return
}

func emit(m map[string]any) {
	m["label"] = *label
	m["proto"] = *proto
	m["curve_asked"] = *curve
	b, _ := json.Marshal(m)
	os.Stdout.Write(append(b, '\n'))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "wmclient:", err)
	os.Exit(1)
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func latency() {
	for i := 0; i < *n; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cache := tls.NewLRUClientSessionCache(4)
		row := map[string]any{"i": i}
		c, err := dial(ctx, cache)
		if err != nil {
			row["error"] = err.Error()
			emit(row)
			cancel()
			continue
		}
		ttfb, _, _, _, err := request(ctx, c, "GET", *path, nil, 0)
		row["cold_hs_ms"], row["cold_ttfb_ms"], row["curve"], row["version"], row["alpn"], row["cold_resumed"] = ms(c.handshake), ms(ttfb), c.curveID, c.version, c.alpn, c.resumed
		if err != nil {
			row["error"] = err.Error()
		}
		// A second request on the warm connection: the request's own time.
		ttfb2, _, _, _, _ := request(ctx, c, "GET", *path, nil, 0)
		row["warm_ttfb_ms"] = ms(ttfb2)
		c.close()
		r, err := dial(ctx, cache)
		if err == nil {
			ttfb3, _, _, _, _ := request(ctx, r, "GET", *path, nil, 0)
			row["res_hs_ms"], row["res_ttfb_ms"], row["resumed"] = ms(r.handshake), ms(ttfb3), r.resumed
			r.close()
		} else {
			row["res_error"] = err.Error()
		}
		emit(row)
		cancel()
	}
}

// handshakes: cold handshakes alone, the connection closed at once.
func handshakes() {
	for i := 0; i < *n; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		row := map[string]any{"i": i}
		c, err := dial(ctx, tls.NewLRUClientSessionCache(4))
		if err != nil {
			row["error"] = err.Error()
		} else {
			row["cold_hs_ms"], row["curve"], row["alpn"] = ms(c.handshake), c.curveID, c.alpn
			c.close()
		}
		emit(row)
		cancel()
	}
}

func reqs() {
	ctx := context.Background()
	cache := tls.NewLRUClientSessionCache(4)
	start := time.Now()
	errs := 0
	firstErr := ""
	resumed := 0
	var c *conn
	var err error
	if !*newConn {
		if c, err = dial(ctx, cache); err != nil {
			fail(err)
		}
	}
	for i := 0; i < *n; i++ {
		if *newConn {
			if !*resume {
				cache = tls.NewLRUClientSessionCache(4)
			}
			if c, err = dial(ctx, cache); err != nil {
				errs++
				continue
			}
			if c.resumed {
				resumed++
			}
		}
		if _, _, _, _, err := request(ctx, c, "GET", *path, nil, 0); err != nil {
			if errs == 0 {
				firstErr = err.Error()
			}
			errs++
		}
		if *newConn {
			c.close()
		}
	}
	if !*newConn {
		c.close()
	}
	emit(map[string]any{"requests": *n, "seconds": time.Since(start).Seconds(), "errors": errs, "resumed": resumed, "new": *newConn, "path": *path, "first_error": firstErr})
}

type zeroReader struct{ left int64 }

func (z *zeroReader) Read(p []byte) (int, error) {
	if z.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > z.left {
		p = p[:z.left]
	}
	for i := range p {
		p[i] = 0
	}
	z.left -= int64(len(p))
	return len(p), nil
}

// countingReader counts what has been read from it, for a transfer cut off at
// the time limit.
type countingReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c countingReader) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	c.n.Add(int64(k))
	return k, err
}

func transfer() {
	var wg sync.WaitGroup
	var bytesDone atomic.Int64
	results := make([]map[string]any, *conc)
	start := time.Now()
	for k := 0; k < *conc; k++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), *maxTime)
			defer cancel()
			row := map[string]any{"stream": k}
			results[k] = row
			c, err := dial(context.Background(), tls.NewLRUClientSessionCache(4))
			if err != nil {
				row["error"] = err.Error()
				return
			}
			defer c.close()
			t0 := time.Now()
			var counted atomic.Int64
			if *mode == "get" {
				req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+*sni+*path, nil)
				resp, err := c.rt.RoundTrip(req)
				if err == nil {
					_, err = io.Copy(io.Discard, countingReader{resp.Body, &counted})
					resp.Body.Close()
				}
				if err != nil {
					row["error"] = err.Error()
				}
			} else {
				body := countingReader{&zeroReader{*size}, &counted}
				_, _, _, _, err := request(ctx, c, "POST", *path, body, *size)
				if err != nil {
					row["error"] = err.Error()
				}
			}
			el := time.Since(t0).Seconds()
			row["bytes"], row["seconds"], row["mbit_s"] = counted.Load(), el, float64(counted.Load())*8/el/1e6
			bytesDone.Add(counted.Load())
		}(k)
	}
	wg.Wait()
	el := time.Since(start).Seconds()
	emit(map[string]any{"mode": *mode, "path": *path, "c": *conc, "bytes": bytesDone.Load(), "seconds": el, "mbit_s": float64(bytesDone.Load()) * 8 / el / 1e6, "streams": results})
}

func main() {
	flag.Parse()
	_ = bytes.MinRead
	switch *mode {
	case "latency":
		latency()
	case "reqs":
		reqs()
	case "hs":
		handshakes()
	case "get", "put":
		transfer()
	default:
		fail(fmt.Errorf("unknown mode %q", *mode))
	}
}
```

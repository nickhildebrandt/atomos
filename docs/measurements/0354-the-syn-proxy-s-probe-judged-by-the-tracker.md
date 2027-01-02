# 0354 -- The SYN proxy's probe, judged by what the router's tracker did with it

**Date:** 2026-12-24
**Question:** The two SYN-flood oracles of atomos-modules' `tests/filtering.rs`
-- `a_flood_of_forged_syns_fills_no_table_and_a_client_still_connects` and
`a_client_without_timestamps_keeps_its_window_scale_until_a_flood_comes` --
failed on four gates of 2026-12-24 after measurement 0212's fix, each with
the listener's answer where the proxy's was asserted. Why, proven from the
kernel's own record rather than from the flood's clock; and does an oracle
whose premise holds by construction pass in every run at the gates' load?
**Answer:** **The probe's SYN found a token in the port's threshold. The
flood judged "under the flood" by its own clock; the router's `limit` judges
by the moment it takes the SYN in, after the wire's softirq, and in every
run whose probe the listener answered, the tracker had taken the probe's
SYN.** The flood now asks the router what its tracker did with each probe's
SYN and judges each answer by that: a SYN the tracker took is answered as
below the threshold, and the flood's answer is that of the first probe whose
one SYN came over the threshold and was kept from the tracker. At the gates'
load: before, 2 such reds in 900 runs (one of each test); after, none in
900, though 6 runs met a first probe the router judged otherwise -- 2 below
the threshold, answered by the listener and judged so, 4 sent twice by the
kernel and not judged -- and the next probe came over the threshold. A
different defect stays, in both trees: a client the proxy answers and then
never hands to the server (section 5). It is not the probe's premise.
**Amended 2026-12-25 (synproxyack, roadmap M4.205):** its causes are
proven by a kernel trace -- the proxy's answer tracked into a closed
connection's entry, and the proxy's SYN to the server lost to the test
machines' shared hash, which no probe of the client's can recover -- and
mended where the ruleset and the test can. The kernel's part stays: a
client the proxy answered whose next packet to the server is lost is never
handed on. A report to netfilter is drafted and not yet sent -- the owner
decides on sending it -- and whether mainline mends it already was not
checked (section 5).
**Amended 2026-12-26 (synproxywindow, roadmap M4.205, REQ-FIREWALL-215):**
the ruleset softens the kernel's part after all: the proxy's answer is
given a window of one byte, so that **a client that speaks first** whose
handshake ACK or whose SYN to the server is lost is handed on at its probe
timer -- in a lab of 10,000 clients a cell, none hung where 104 did at
0.5 % loss. What stays is **a client that waits for the server to speak
first** and whose handshake ACK, or whose SYN to the server, is lost,
which no ruleset can reach (section 6). Mainline was read since, by the
study synproxytrace: neither mainline (7.4-rc) nor linux-6.12.y (6.12.123)
changes the window, the probe's cookie check or the tracking of the
SYN-ACK.

The runs' own outputs are not in the repository: the loops' captures
(`before48.log` to `after48-v1.log`) name the measuring account, and the
three labs' traces and records (synproxyack's 12 MB, synproxytrace's `runs/`
8.9 MB, synproxywindow's 13 MB) are too large. The numbers of the loops are
read from records a reader makes again with the scripts of the lab folder.

**Not reproducible:** the three labs' runs in their QEMU guests --
synproxyack's traced runs and `repro.py`'s scenarios, synproxytrace's cells,
mechanism cases and processor times, synproxywindow's cells, MSS tries and
recoveries. Each guest was booted by a host program of its lab that is not in
the repository; what lies in the lab folders is the guest's own programs and
the analysis of its records. What ran on the build machine without a guest
can be run again: the loops of section 4 (`loop.sh`) and synproxyack's
`hostloop.py`.

## The runs

All runs are on Azure build VMs of the Standard_D64ads_v7 size (64 vCPU AMD
EPYC 9V45, 251 GiB, local NVMe; Debian 13's kernel
6.12.122+deb13-cloud-amd64), beside other lanes' gates: atomos-build8
(before48, after16), atomos-build20 (before16, after48), atomos-build21 (the
diagnostics of section 5). Each loop is, on the build machine from the root
of a checkout of the tree,

```sh
bash -c "$(cat docs/measurements/0354-the-syn-proxy-s-probe-judged-by-the-tracker/synfloodproof/loop.sh)" loop <name> <runs> <at once> <test>...
```

with
[`loop.sh`](0354-the-syn-proxy-s-probe-judged-by-the-tracker/synfloodproof/loop.sh),
the lab's as it ran, a licence line added: it builds the test binary of
`cargo test --locked -p atomos-modules --test filtering --no-run`, runs it
`--ignored --exact --nocapture <test>` under `timeout 600`, `<at once>` runs
at a time (`xargs -P`), each run's output and exit kept, and then counts the
non-zero exits per test, the probes' lines, the floods' durations, and
prints each failing run's output. before48 ran an earlier form of it: the
two tests named in it, without `--nocapture`. The load is the runs' own
floods beside each other.

The trees: "before" is `0093d3cb36` with the record of section 2 added and
printed when the flood is calmed (`before-tree.patch`); "after" is this
change (`the-change.patch`) with what `behaviour.sh` said printed by the
test (`eprintln!` in `flooded_behaviour`), so that passing runs show their
probes. The diagnostic tree of section 5 is `diag-tree.patch`. The loop and
the three patches are in
[synfloodproof/](0354-the-syn-proxy-s-probe-judged-by-the-tracker/synfloodproof/).
The review of the change then made its judgement stricter (an unseen probe
must be unanswered, a raw SYN judged twice fails, the run without a
threshold for every SYN says its probe untracked) and had the harness name
nft: none of the loops' 1,800 "after" runs would have read otherwise, as
none had an unseen probe or a raw SYN judged twice.

## 1. The captures

| gate | test | what it said |
| --- | --- | --- |
| displaylayouts stage 2, 09:41 | window scale without timestamps | `flooded options: timestamps 0 sack 1 wscale 1`; `flood: 60000 SYNs in 0.891 s, its probe sent 1 times` |
| screencast stage 2, 10:04 | a flood of forged SYNs | `flooded synack: flags 0x12 window 65160 scale 7`; `connected: 10 of 10`; `flood: 237396 SYNs in 3.072 s, its probe sent 1 times` |
| unusedshell stage 2 run 3 | window scale without timestamps | `wscale 1`; `60,000 SYNs in 0.905 s` |
| recipeeffective stage 2, ~15:30 | window scale without timestamps | `timestamps 0 sack 1 wscale 1`; `60000 SYNs in 0.859 s` |

Each probe was sent once: the flood's own clock had found the probe and the
burst + 1 SYNs before it within one token's time (0212, section 3), and the
listener answered all the same.

## 2. The cause, from the kernel's record

A table of the test's own, loaded after the ruleset in the router's
namespace, records each SYN of the world's own address to the public port
as it came in on `uplink`, after the tracker, by its source port: in
`untracked` where the threshold kept it from the tracker (`notrack`, the
`limit` over), in `tracked` where the tracker took it. It decides nothing
(policy accept, a table of its own).

- before48 (300 runs of each test, 48 at once): 4 runs had the listener's
  answer to the probe, two of each test; in all four the probe's source
  port was in `tracked` alone. Only failing runs printed; in those, every
  probe the proxy answered was in `untracked`.
- before16 (300 runs of each of the three flood tests, 16 at once, every
  run printed): of the forged-SYN test, 299 probes answered by the proxy,
  each in `untracked` alone, and 1 by the listener, in `tracked` alone; of
  the timestamps test the same, 299 and 1.

The flood's clock cannot know when the router judges: the veth hands what
the flood sends to the receiving softirq, which a loaded machine defers; a
pause there longer than a token's time (1 / 68 s) gives the bucket tokens
for whatever is taken in next. A probe sent in one batch with its burst is
no remedy either, as the softirq's budget can split a batch.

## 3. The oracle as it is now

- `packets.py flood` sends each probe from a source port of its own (20001
  on, below the ports the kernel picks for its own connections), and, once
  the probe is answered or 3 s passed, asks the router's table what met its
  SYN (`nft -j list table ip observed` in the router's namespace, nft as
  `behaviour.sh` names it).
- With `THRESHOLD=exceeded`, the first probe whose one SYN the threshold
  kept from the tracker is the flood's answer. Every other probe is said as
  it is (`probe <n> <what met its SYN>: <answer>`) and another follows a
  thousand SYNs later: one the tracker took (`tracked`), one the kernel sent
  again whose SYNs were judged apart (`tracked,untracked`: which of them was
  answered is not known), one the router never took in (`unseen`). With
  `THRESHOLD=absent` -- a ruleset without the threshold, or an address it
  does not judge -- the first probe's answer is the flood's.
- The test judges every probe it can: each `tracked` one before the last was
  answered as below the threshold (the listener's SYN-ACK with its window;
  every option agreed; for the other network, not connected); each `unseen`
  one was unanswered; the last was `untracked`. A connection the kernel sent
  again has no premise and is not judged; a raw SYN is never sent again, and
  one read `tracked,untracked` fails. Every run without a threshold says
  what met its one probe too (`tracked` without the proxy, `untracked` with
  the proxy for every SYN). No answer decides when the flood stops: a ruleset whose proxy
  does not answer a kept SYN fails on the last probe, and one whose
  threshold never keeps one fails at the flood's 50 s.
- The sender's timing (the probe within one token's time of its burst) is
  gone, with the rate and burst it was told: the router's record replaces
  it.
- What is left open: against the other network with the restriction in
  place (`absent`, one probe), a defect that dropped the restriction would
  pass unseen only where the probe's SYN and the kernel's second one both
  found a token (about 4 in 300 first SYNs of that test did, below).

The proxy's own handshake with the server, made in the client's name once
the client answered its cookie, comes in again on the loopback as a tracked
SYN of the same ports: the record counts only what came in on `uplink`. The
record's first form counted both, and every proxied connection read
`tracked,untracked` (`after48-v1.log`, `after16-v1.log`, runs of an earlier
form of this change).

## 4. The loops

| loop | tree | at once | runs | forged SYNs | without timestamps | the other network | flood medians (s) |
| --- | --- | ---: | ---: | --- | --- | --- | --- |
| before48 | before | 48 | 300 of two | 104 red: 2 premise, 102 other | 58 red: 2 premise, 56 other | -- | 9.09, 4.15 |
| before16 | before | 16 | 300 of three | 2 red: 1 premise, 1 `connected: 9 of 10` | 1 red: premise | 0 red | 3.07, 1.10, 1.07 |
| after16 | after | 16 | 300 of three | 0 red | 0 red | 0 red | 3.14, 1.30, 1.19 |
| after48 | after | 48 | 300 of three | 21 red, none of a probe's judgement | 4 red, none of a probe's judgement | 2 red, none of a probe's judgement | 3.12, 1.12, 3.03 |

The gates' captures put the floods at 3.07 s and 0.86-0.91 s: 16 at once is
the gates' load, 48 at once up to four times it. The "other" reds and those
of after48 are, in both trees alike, the oracles' liveness bounds giving way
under that load -- a calm SYN unanswered within 3 s, a greeting not read
within 3 s -- and the client of section 5 (after48: 13 runs with fewer than
10 of 10 connections, 2 proxied connections to the other network not made);
none is a probe judged against its record.

In after16, 6 runs met a first probe the router judged otherwise: 2 of the
timestamps test whose SYN the tracker took, answered by the listener
(`sack 1 wscale 1`, the four gates' red) and judged so; 4 of the other
network's, whose first SYN found a token and was dropped as it arrived and
whose second, a second later, was kept and proxied (`tracked,untracked:
connected: 1 of 1`), not judged. In each, the next probe came over the
threshold and the proxy answered it.

## 5. What stays: a client the proxy never hands on

`connected: 9 of 10` (and fewer at 48 at once) is in both trees: one of the
ten connections made under the flood reads no greeting within its 3 s. With
the per-attempt outcome, `/proc/net/stat/synproxy` of the router's namespace
and the record extended to the client's ACKs and to SYNs on the loopback
(the diagnostic tree):

- 27 of 200 runs at 48 at once had a stalled connection; in all 27 the
  synproxy counter `cookie_invalid` was above 0, in all 173 others 0;
- each stalled client is ESTABLISHED (its connect returned, the proxy's
  SYN-ACK taken), its ACK reached the router (recorded on `uplink`), and no
  SYN of its ports was sent to the server on the loopback;
- tcpdump on both ends of the veth (120 runs, 9 stalls): the client's
  handshake ACK arrives on `uplink` within 70 microseconds of leaving the
  client -- it is not lost; in 8 of the 9 the client had sent its SYN twice
  (no SYN-ACK within 1 s), both kept from the tracker, in the 9th one was
  tracked and one kept; afterwards the client probes the zero window the
  proxy's SYN-ACK announced, without end.

**Amended 2026-12-25 (synproxyack, roadmap M4.205, REQ-FIREWALL-215): the
causes, from a kernel trace.** The flood oracle's test binary of the
unchanged tree ran in a QEMU guest on atomos-build11 (Debian's generic
kernel 6.12.122+deb13-amd64, 32 vCPU, 24 GiB, the VM's root read-only over
virtiofs), 300 runs at 48 at once, with kprobes on
`synproxy_send_client_synack` (the cookie and options), `synproxy_recv_client_ack`
and `__cookie_v4_check` (their arguments and results), the packets on the
veth and the loopback, and `kfree_skb` with its reason. 3 runs of 300 read
`connected: 9 of 10`; the trace follows each connection the proxy
answered:

- Runs 291 and 296: the client's ACK passed the cookie check (MSS 1460),
  and the proxy's SYN to the server, made in the client's name, was dropped
  on its way out (`NETFILTER_DROP` at the confirmation of its new entry).
  The client then has nothing to send but probes of the zero window the
  proxy announced, SEG.SEQ = SND.UNA - 1, its first sequence number; each
  was checked as a handshake's ACK and refused (`cookie_invalid`): the
  kernel checks the cookie against SEG.SEQ - 1, one below the SYN's, which
  decodes an MSS index one too large. For a client of MSS 1460, msstab's
  last entry, the index is out of range: **a zero-window probe can never
  pass, and the client is never handed on.** For a smaller MSS it passes as
  the next larger one -- a client of 1400 handed on as 1440 (`repro.py`,
  `lost-1400`: the server's socket says 1428). The path that keeps the
  conntrack entry in `SYN_SENT` adds one for keep-alives, but only to the
  server's SYN; the cookie check reads the segment's own sequence number
  there too.
- Run 8: the client connected from port 59936 again 0.9 s after an earlier
  connection from it, which the server had closed first (the client keeps
  no `TIME_WAIT`, the router's entry does). The proxy sends its SYN-ACK with
  the SYN's entry, and an untracked SYN has none: the tracker looked the
  SYN-ACK up afresh, found the earlier connection's entry, and shifted its
  sequence number by that entry's offsets (cookie 1876633210 sent as
  1972767017) and its timestamp likewise. The client's ACK of it was
  refused.
- Why the SYN to the server is dropped at the gates: the kernel keeps one
  hash of every network namespace's entries (262,144 buckets on the build
  VMs and in the guest) and refuses to confirm an entry whose chain is
  longer than a random bound of 50 to 79. The oracle's run without the
  proxy tracked every forged SYN, up to the table's ceiling, while 47 other
  runs flooded beside it. With the hash cut to 4,096 buckets, 96 runs at 48
  at once: 3,993 packets dropped at confirmation, 91 runs with fewer than
  10 of 10. On an atomos machine `atomos-connection-table` sizes the hash to
  the table, one bucket an entry, so the bound is out of reach there; it is
  the test machines'.
- The brief's hypotheses: (a) a retransmitted SYN is answered with the
  same cookie (the cookie is a function of the SYN's addresses, ports and
  sequence number and of the minute), (b) the check takes the minute's
  counter and the one before, and every handshake of the loops lasted under
  a second, (c) the options the proxy carries in its timestamp are decoded
  from the ACK and never checked. None is a cause.

`repro.py` reproduces each without a flood, in two namespaces with the
nftables wiki's SYN proxy: the server's SYN lost once (client of MSS 1460:
times out, `cookie_valid 1`, `cookie_invalid 5`; of 1400: handed on as 1428,
`cookie_retrans 1`), and a client connecting twice from one port (the
second times out, `cookie_invalid 1`; with the mend both are greeted,
`cookie_valid 2`). The lab's scripts, as they ran with the paths made the
repository's, and its patch of atomos-modules' own ruleset generator
(`generator.patch`, of `crates/atomos-modules/src/firewall/mod.rs`):
[synproxyack/](0354-the-syn-proxy-s-probe-judged-by-the-tracker/synproxyack/).
The lab's host program, which booted its QEMU guest, is not in the
repository.

**The mend.** The ruleset keeps the proxy's own answer from the tracker in
`early_output`, as the SYN it answers was: `tcp sport <port> tcp flags &
(fin|syn|rst|ack) == syn|ack tcp window 0 notrack` for each port the proxy
answers -- a listener's SYN-ACK announces a window, the proxy's none, so the
service's own answers below the threshold stay tracked. The proof models
`tcp window` to read it (decision 0309, amended). The oracle's run without
the proxy calms its flood once its count is out (`tracked`), which leaves
the 30,000 entries the claim needs and not the ceiling. The claim keeps its
bound and now also asserts `cookie_invalid 0` and that every connection the
proxy alone answered reached the server on the loopback; the reuse has an
oracle of its own whose breaker, the proxy's answer tracked again, reads
the second connection made and never greeted, never handed on
(`cookie_valid 1`) -- in 100 runs of the breaker at 48 at once, each so.
Whether the client's ACK of the shifted cookie then reaches the cookie
check varies: it was refused there (`cookie_invalid 1`) in the first runs
of the oracle, and never reached it (`cookie_invalid 0`) in those 100 and
in 144 of 300 runs at 48 at once of an earlier form of the oracle, which
asserted the refusal and so read red; this was not traced.

**What the ruleset cannot mend, said plainly.** Under a flood, a client the
proxy answered is still lost for good where one packet goes missing after
its cookie: its handshake ACK on the internet, or the proxy's SYN to the
server on the router. From then on the client sends only probes of the
window of none it was given, the kernel checks their cookie one below the
SYN's sequence number, and for a client of MSS 1460 -- most clients -- that
check never passes: the connection hangs until the client's application
gives up. At a path loss of 0.5 %, about one client in two hundred answered
during an attack. Only the kernel can mend it, by checking a probe's cookie
against the SYN's sequence number. A report to netfilter is drafted, with
`repro.py` and a fix for each defect (the cookie checked against SEG.SEQ +
1 for an ACK without payload that fails it; the SYN-ACK of an untracked SYN
sent untracked); it is **not yet sent** -- the owner decides on sending it --
and mainline was not checked for a fix already made. The kernel's fix is
the end of this mend, and the ruleset's rule may go once it is in the
kernel atomos ships. Whether the ruleset can soften it meanwhile -- the
proxy's SYN-ACK given a small window, so that a client's first data segment
retries the cookie check -- and the kernel's own SYN cookies on the
listener in place of the proxy are traced in a block of their own
(synproxytrace).

| loop | tree | where | at once | runs | red | handed on |
| --- | --- | --- | ---: | ---: | ---: | --- |
| run48 | before | guest, traced | 48 | 300 | 3 | 2,538; 2 never sent on, 1 refused |
| hash4096 | before, hash of 4,096 | guest, traced | 48 | 96 | 95 | -- |
| after48 | mended | guest, traced | 48 | 300 | 0 | 2,665 of 2,665 |
| after16 | mended | guest, traced | 16 | 300 | 0 | 2,974 of 2,974 |
| host16 | mended | atomos-build11 | 16 | 300 of the claim and 300 of the reuse oracle | 0 | asserted per run |
| host48 | mended | atomos-build11 | 48 | 300 of the claim and 300 of the reuse oracle | 0; 144 of the reuse oracle, each at its breaker's earlier assertion of a refused cookie, the mended half green | asserted per run |
| again48 | mended, the breaker asserting a refused cookie | atomos-build11 | 48 | 100 of the reuse oracle | 100 at that assertion, each `second connected, not greeted`, `cookie_valid 1`, `cookie_invalid 0`, the mended half green | -- |
| final16 | as handed over | atomos-build11 | 16 | 300 of the claim and 300 of the reuse oracle | 0 | asserted per run |
| final48 | as handed over | atomos-build11 | 48 | 300 of the claim and 300 of the reuse oracle | 0 | asserted per run |

## 6. The window of one byte

**Amended 2026-12-26 (synproxywindow, roadmap M4.205, REQ-FIREWALL-215;
the study synproxytrace).** Section 5's "only the kernel can mend it" does
not hold for a client that speaks first. The kernel checks a probe's
cookie against SEG.SEQ - 1, which is to be the SYN's: a zero-window probe
is sent at SND.UNA - 1, the SYN's own, and fails, but a segment that
carries data is sent at SND.UNA, one above the SYN's, and passes. A client
may send one byte of data where its window is one: Linux's probe timer
then sends that byte
(`tcp_write_wakeup` sends data where the window holds it, a probe only
where it does not), a BSD-derived client (macOS, iOS) sends its first byte
at once behind its ACK, its silly-window avoidance sending
`len >= max_sndwnd / 2`, and so does a sender of RFC 1122's rule (section
4.2.3.4: a fraction of the largest window seen). The proxy checks that
byte's cookie as a handshake's, hands the client on, and consumes the
segment, which the client sends again. So the ruleset's rule in
`early_output` writes the window after it reads it:

```nft
meta nfproto ipv4 tcp sport <port> tcp flags & (fin|syn|rst|ack) == syn|ack tcp window 0 notrack tcp window set 1
```

The match still reads the kernel's 0, which no listener sends; the write
comes after it, in the same rule, so a port's answer is still one rule
(decision 0309, amended, models the write and refuses a read of the window
after it on what the machine sends). The 6.12.y change "nft_synproxy: only
handle pure SYN and ACK packets" (6.12.122) still takes a data segment
with ACK and PSH, so this holds on the kernel atomos ships. Every cookie is
still checked; a client may send one byte before it, which the proxy
consumes.

**The study's lab** (synproxytrace, 2026-12-26, on atomos-build18: a QEMU
guest of Debian's generic kernel 6.12.122+deb13-amd64, its network
namespaces the topology, a path of 10 ms that loses p each way, the
server leg as lossy; every SYN answered by the proxy, as above a flood's
threshold; Python asyncio clients, 200 at once, 10,000 a cell, "hung" =
connected and no first byte in 30 s; its scripts, as they ran with the
paths made the repository's, in
[synproxytrace/](0354-the-syn-proxy-s-probe-judged-by-the-tracker/synproxytrace/),
where `xdp_cookie.c` is the kernel's
`tools/testing/selftests/bpf/progs/xdp_synproxy_kern.c` with
`xdp_cookie.patch` applied -- NVIDIA's file, under LGPL-2.1 OR
BSD-2-Clause, not in the repository: fetched on 2026-12-26 from
git.kernel.org's stable/linux.git, branch `linux-6.12.y` at 6.12.123,
21,365 bytes, SHA-256
`f717e7c18998614ce22db666600893eb6db253bdc90c28488dd2f03f154e9a73`, laid
out for the build as the paragraph after the table says; the lab's host
program, which booted its QEMU guest, is not in the repository):

| window | client | hung at 0 / 0.5 / 2 % loss | one packet lost once, three tries each |
| --- | --- | --- | --- |
| 0 (before) | speaks first, its request in one write | 0 / 104 / 384 | hung, every try, its probes refused |
| 0 (before) | speaks first, its first byte alone | 0 / 97 / 350 | -- |
| 0 (before) | waits for the server's greeting | 0 / 95 / 388 | hung, every try |
| 1 | speaks first, its request in one write | 0 / 0 / 0 | first byte after 0.280-0.287 s, one cookie checked, none refused |
| 1 | speaks first, its first byte alone | 0 / 0 (1 reset) / 0 (1 reset) | -- |
| 1 | waits for the server's greeting | 0 / 104 / 396 | hung, every try |
| 1,380 (a segment) | speaks first, its first byte alone | 0 (1 reset) / 1 (160 resets) / 17 (560 resets) | -- |

The lab's build (`lab.py build`) reads a folder `upstream/` in the
synproxytrace folder. It held the fetched file as
`upstream/xdp_synproxy_kern.c`, of which `patch -o xdp_cookie.c
upstream/xdp_synproxy_kern.c xdp_cookie.patch` makes `xdp_cookie.c` in the
synproxytrace folder. In `upstream/`, beside the fetched file, lie
libbpf's `bpf_helpers.h` and `bpf_endian.h`, which `xdp_cookie.c` and
`xdp_small.c` include from there, and `bpf_helper_defs.h`, which
`bpf_helpers.h` includes from its own folder. The lab did not record where
it took these three from: in that kernel tree the first two are
`tools/lib/bpf/bpf_helpers.h` and `tools/lib/bpf/bpf_endian.h`, and the
third is generated there by that folder's own build (`make -C
tools/lib/bpf`), which runs `scripts/bpf_doc.py`; Debian's package
libbpf-dev holds all three in `/usr/include/bpf/`. The last file of
`upstream/`, `bpf_compiler.h`, is the lab's own stand-in for the
selftests' `tools/testing/selftests/bpf/bpf_compiler.h`, holding only the
one definition the program uses, `#define __pragma_loop_unroll
_Pragma("unroll")`. The build makes `vmlinux.h` itself, from the running
kernel's BTF; synproxywindow's `xdp_small.c` writes the helpers'
declarations out and needs no `upstream/`.

- **Why one byte and not a segment.** At a window of a segment the client
  sends its whole request behind its ACK, which races its own hand-on: the
  resets of the last row.
- **The one reset at a window of one byte.** One client writing its first
  byte alone was reset at 0.5 % loss, and one at 2 %, of 10,000 each: a
  `ConnectionResetError` 23 and 21 ms after it began, about a round trip
  after its connect, the client's `TcpEstabResets` 1 in each cell, and no
  cookie refused (the raw records, `runs/ttfb1/raw/`). The segment's 160
  resets at 0.5 % fell at a median of 24 ms after their clients began. So
  the likely cause is the same race at one byte: the byte, sent right
  behind the ACK, checked as the handshake once more, and the proxy's
  second hand-on resetting the first. It was not traced -- synproxytrace's
  report leaves these two resets untraced -- so the cause is not known. A
  client writing its first byte alone is handed on, but for this reset,
  which it sees as an error at once, not as a hang: 2 of 20,000 in the lab.
- **The price.** Linux bounds a segment by half the largest window it has
  seen, so a client that writes before the window update cuts that first
  write into small segments (12 against 6 a connection): one client at a
  time, 31 ms to the first byte against 31; 200 at once, 4 to 9 ms more at
  the median. Only during a flood -- below the threshold the listener
  answers -- and only the first write.
- **Processor time** at a million SYNs a second: 4.99 to 6.05 cores against
  4.87 to 5.45 at window 0, the runs overlapping; no difference resolved.
- **Why 0.28 s.** The lab's 200 ms least retransmission timeout and its
  10 ms path; on the internet it is the client's own timeout, backed off if
  the byte is lost too.

**What no ruleset mends.** A client that waits for the server to speak
first -- SMTP, IMAP, POP3, FTP -- sends nothing after its ACK, so no later
packet can carry its cookie: RFC 4987, section 3.6, "When a
handshake-completing ACK from the initiator is lost, the passive side's
application layer never is notified of the connection's existence". It
hangs during a flood until it gives up, as with every SYN-cookie scheme --
the listener's own cookies too. Where the proxy's SYN to the server is
lost, such a client hangs as well: the proxy sends that SYN once, and the
client sends nothing that would make it send it again. A kernel could mend
the second with a timer of its own on that SYN, and the first only for a
client that sends keep-alives (Linux's default: after two hours of
silence), checking their cookie against the SYN's sequence number; no
ruleset can mend either.

**This block's own runs** (synproxywindow, 2026-12-26, on atomos-build16,
its load two a core at the start): the oracle
`a_client_that_speaks_first_is_handed_on_when_a_packet_of_its_handshake_is_lost`
-- in namespaces, every SYN proxied, one packet lost once by a netdev rule
that counts it: the handshake's ACK, or the proxy's SYN to the server; a
client writing its 517 bytes at once, and one writing its first byte
alone; each with the write and without it -- ran 100 times, 16 at once,
in 6 min 12 s: 100 green, each run 45 to 65 s. So 400 planted losses with
the window of one byte, each answered with no cookie refused, and 400
without it, each unanswered in 10 s with its probes refused.

**This block's lab** (synproxywindow, 2026-12-26 19:14-20:04, the study's
lab carried on, on atomos-build10 and atomos-build14, Debian's generic
kernel 6.12.122 in a QEMU guest; its scripts, as they ran with the paths
made the repository's, in
[synproxywindow/](0354-the-syn-proxy-s-probe-judged-by-the-tracker/synproxywindow/);
the lab's host program, which booted its QEMU guest, is not in the
repository):

- **A client's own MSS after a recovery** (`ip route ... advmss`, every
  SYN captured with it; a Linux client that speaks first, three tries a
  cell, no loss, the handshake ACK lost, the server's SYN lost): at window
  1 the server is handed the cookie table's step at or below the client's
  own MSS in all 54 tries, as without a loss -- 536, 1300, 1440 and 1460 each
  its own; 1,000 gives 536 and 1,400 gives 1300. At window 0 a client below
  1460 whose server SYN was lost is handed on with the next larger step
  (536 to 1300, 1300 to 1440, 1440 to 1460), so that the server sends it
  segments larger than it announced, which a narrower path loses; at 1460
  it hangs, and a lost handshake ACK hangs every MSS. The one byte mends
  that too: the byte carries the cookie at the SYN's own number.
- **A sender of RFC 1122's rule** (a raw-socket client: RFC 1122's
  `Fs = 1/2`, RFC 6298's least timeout of one second, a zero-window probe
  carrying an octet of data; and a variant with a least timeout of 300 ms
  and resending once later data is acknowledged selectively, as recent
  Windows is described, not checked against Windows itself): it never hung,
  at either window -- at window 0 its probe carries an octet, at the SYN's
  number plus one. But at window 1 it sends its first byte right behind its
  ACK, and where both reach the machine in one batch, the proxy checks the
  byte as a handshake again, sends the server a second SYN and drops the
  byte: the client gets its answer only once its timeout sends the byte
  again. Without any loss, a request written at once: the first byte after
  1.03 s against 0.04 s, 10 of 10 one at a time, 989 of 1,000 50 at once; with 50 us to 2 ms between ACK and write,
  0 of 70 one at a time, but 166 to 385 of 1,000 clients 50 at once,
  100 us apart, on a host at a load of four a core (Linux's own clients
  lost it too, 76 of 1,000, and sent it again on their selective
  acknowledgement with no timeout seen). 1,000 clients, 50 at once, the request written at once, the
  first byte p50 / p99: 1,022 / 1,036 ms at window 1 against 34 / 48 at 0,
  without loss; the variant 47 / 63 against 34 / 45. Of 18,000 clients at
  window 1 none hung; at window 0 Linux's clients hung 10 and 30 of 1,000 at
  0.5 and 2 % loss.
- **So the price of the one byte** is, during a flood and for the first
  write alone: a Linux client's first write cut into small segments,
  milliseconds; a sender of RFC 1122's strict rule a retransmission
  timeout, up to a second, where its byte races its own ACK; one with a
  later timer tens of milliseconds. Against it every client that speaks
  first and loses one packet of its handshake is handed on, with its own
  MSS.


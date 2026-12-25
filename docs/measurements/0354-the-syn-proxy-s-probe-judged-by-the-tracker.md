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
never hands to the server (section 5). It is not the probe's premise, and
it is the coordinator's to judge.

## The runs

All runs are on Azure build VMs of the Standard_D64ads_v7 size (64 vCPU AMD
EPYC 9V45, 251 GiB, local NVMe; Debian 13's kernel
6.12.122+deb13-cloud-amd64), beside other lanes' gates: atomos-build8
(before48, after16), atomos-build20 (before16, after48), atomos-build21 (the
diagnostics of section 5). Each loop is

```sh
vm-run.sh <tree> -- bash -c "$(cat loop.sh.txt)" loop <name> <runs> <at once> <test>...
```

with `loop.sh.txt` kept beside the captures: it builds the test binary of
`cargo test --locked -p atomos-modules --test filtering --no-run`, runs it
`--ignored --exact --nocapture <test>` under `timeout 600`, `<at once>` runs
at a time (`xargs -P`), each run's output and exit kept, and then counts
the non-zero exits per test, the probes' lines, the floods' durations, and
prints each failing run's output. before48 ran an earlier form of it: the
two tests named in it, without `--nocapture`. The load is the runs' own
floods beside each other.

The trees: "before" is `0093d3cb36` with the record of section 2 added and
printed when the flood is calmed (`before-tree.patch`); "after" is this
change (`the-change.patch`) with what `behaviour.sh` said printed by the
test (`eprintln!` in `flooded_behaviour`), so that passing runs show their
probes. The diagnostic tree of section 5 is `diag-tree.patch`. Everything is
in `~/tcc/offload-logs/synfloodproof-evidence/`. The review of the change
then made its judgement stricter (an unseen probe must be unanswered, a raw
SYN judged twice fails, the run without a threshold for every SYN says its
probe untracked) and had the harness name nft: none of the loops' 1,800
"after" runs would have read otherwise, as none had an unseen probe or a
raw SYN judged twice.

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

Why the kernel's cookie check refuses that ACK is not proven here (it needs
a trace of `synproxy_recv_client_ack` on a VM). The test that sees it,
"a client still connects", is a security claim and keeps its bound; the
finding went to the coordinator on 2026-12-24.

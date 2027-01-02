# 0440 -- names after the way out returns

**Date:** 2026-12-26
**Question:** How long after a machine's way out returns does its Unbound
answer names again, when both resolvers it forwards to over TLS were out of
reach for a while -- and which of Unbound's own means bring that within two
seconds, without a flood of probes, without asking anything in the clear,
and without failing a resolver on a slow line? QA's infraprobe of
2026-12-26 found a router answering SERVFAIL after its way out was back,
and `unbound-control reload` did not mend it.
**Answer:** **Up to fifteen minutes by Unbound's defaults; with
`infra-keep-probing: yes` and `infra-cache-max-rtt: 12000` -- the least cap
a reload keeps -- within 0.6 s of a minute's hole and 15.9 s where the
resolvers themselves refused every connection, Unbound reloaded once as an
image's boot reloads it; a cap of 2000, within two seconds where Unbound
was never reloaded, answered nothing for minutes after one reload, in the
lab and in QEMU (below, "A reload"); within 1.4 s,
and 0.25 s at most in the four runs of each form at five minutes, told
`flush_infra all` and `flush_requestlist` at the return** -- two of the four
commands the Network Manager tells, `flush_negative` and `flush_bogus`
beside them for what a client asked again. After a five-minute cut in which a client
kept asking, Unbound 1.26.3 counted both resolvers out of reach and
answered nothing right for 585 to 586 seconds after the return in 11 of 16
runs -- the infrastructure cache's entries expiring, `infra-host-ttl`'s 900
seconds from their making: every hole and every reset, three ICMP cuts of
four (the fourth 24 s); the hole that became a link lost after 30 seconds
answered after 3.6 to 6.6 s. Probing with the timeout held to two seconds
answered within 0.1 to 1.8 s of the return where the way was a black hole
or answered ICMP unreachable, and within 3.0 s -- the probe's delay -- where
every connection was reset; held to two seconds alone, without probing, it changed nothing.
Told at the return, every form answered within 1.4 s, and within 0.25 s
in every run at five minutes. No form sent a
packet to port 53; the connections a second while the way was gone -- each
probe over TLS is a connection, its SYN counted -- were at most 2.5 over a
minute or more, and 3.6 in the first ten seconds of a reset. A resolver a second's round trip away was answered
as often with the timeout held to two seconds as without. One resolver
gone alone cost two answers in its first seconds, whatever the
configuration.

**Correction, the same day:** the matrices below ran Unbound started once,
never reloaded, and chose a cap of 2000 on them. The QEMU test showed the
image's Unbound, reloaded at boot, never answering after a minute's cut;
the section "A reload" has why and the cap that replaced it.

**Not reproducible:** QA's infraprobe log and the lab's logs of "A reload",
whose build machines' own lines name the measuring account's home folder, and
every case's log of the lab (11.5 MiB) and the QEMU runs' kept workspaces (2.0
to 2.6 MiB each), too large for the repository, were kept on the workstation
alone; the harness and the lab's tables lie beside this record.

---

## Input and hardware

- **Resolver:** Unbound 1.26.3, Debian's `1.26.3-0+deb13u1`, the oracles'
  pin (`ci/oracles/packages.lock`), laid over a user, mount, network and
  process namespace of its own (decision 0077), on the configuration the
  build writes for a gateway that asks `10.0.0.53` and `10.0.0.54` over
  TLS proving `dns.test.example` -- the image's `unbound.conf` and
  `atomos.d/`, with `domain-insecure: "example.net"` beside it and, per
  case, what the case changes.
- **The world:** a second network namespace across a pair of cards
  (`192.168.100.2` the machine's, `192.168.100.1` the world's), the two
  resolvers' addresses on a card of its own, answered by an Unbound of the
  test's own over TLS 1.3 with a certificate of an authority the machine's
  trust store holds, answering every name below `example.net` with
  `198.18.0.7`. nftables in the world counts every SYN to port 853 and
  every packet to port 53 before a cut's rule.
- **The client:** `dig +time=1 +tries=1 @127.0.0.1 n<i>.example.net`, a
  name never asked before each time, then 200 ms of sleep, for the whole
  case: about 4.5 questions a second.
- **Hardware:** Azure Spot D64alds-class VMs (atomos-build15, -16, -18),
  64 vCPUs of AMD EPYC 9V45, 251 GiB, Debian's kernel
  6.12.122+deb13-cloud-amd64; every case its own namespaces, the cases of a
  matrix run side by side.
- **The harness:** a scratch test of the block's, never shipped
  ([outagelab.rs.txt](0440-names-after-the-way-out-returns/outagelab.rs.txt); for "A reload"
  [outagelab-reload.rs.txt](0440-names-after-the-way-out-returns/outagelab-reload.rs.txt), the same with
  reloads, the lease's cut and Unbound's state asked; both the lab's as
  they ran), every case's script and output kept beside it, each
  matrix's table beside this record
  ([outagelab-m1/table.tsv](0440-names-after-the-way-out-returns/outagelab-m1/table.tsv),
  [outagelab-m2/table.tsv](0440-names-after-the-way-out-returns/outagelab-m2/table.tsv),
  [outagelab-one/table.tsv](0440-names-after-the-way-out-returns/outagelab-one/table.tsv),
  [outagelab-slow/table.tsv](0440-names-after-the-way-out-returns/outagelab-slow/table.tsv),
  [outagelab-v3/table.tsv](0440-names-after-the-way-out-returns/outagelab-v3/table.tsv)); the committed oracle
  `unbound_answers_soon_after_its_way_out_returns` (`atomos-modules`,
  `tests/way_out_returns.rs`) reproduces its cases on what the build writes.

Each case: Unbound started and asked for 15 seconds; the way cut; asked
throughout; the way given back; asked until 30 seconds of right answers
followed the last wrong one, or 16 minutes. The first right answer is
measured from the moment the way is back; with the telling, from before it.
So is the time to every answer right -- from the return to the first right
answer after the last wrong one, `all right` beside `first right` in each
log: in every run of the lab that cut a way, 347 in all, it is the first right
answer's time, or no answer after the return was wrong at all (`all right`
0). No wrong answer followed a right one after the return, so the tables
give the one figure for both. The QEMU test stops at the first right
answer.

### The forms of a cut

| Form | What the world does | As |
| --- | --- | --- |
| hole | drops all the machine sends | a line dead behind a modem that keeps its carrier; PPP before its echoes fail |
| icmp | answers it ICMP net unreachable | a router in front that has no way out |
| reset | resets every connection to port 853 | resolvers not listening, or a middlebox refusing |
| link | the machine's card down, its route gone | a cable pulled, a PPP session ended |
| holelink | a hole, and after 30 s the card down | a line that dies and a session that ends after it |
| one | drops what goes to `10.0.0.53` alone | one resolver gone |
| slowN | no cut; each way delayed N ms, jitter N/3 | a satellite, a congested line |

### The configurations

| Name | What the case adds |
| --- | --- |
| base, old | Unbound's own defaults, as the build wrote them before: no probing, `infra-cache-max-rtt` 120000 -- base in matrices 1 and 2 and on the slow line, old in the runs after them, once the build wrote a mend (the cap of 2000 the runs after them called base is written kpm2 here) |
| kp | `infra-keep-probing: yes` |
| kpm2, kpm3, kpm5, kpm12 | that, and `infra-cache-max-rtt` 2000, 3000, 5000, 12000 |
| m2 | `infra-cache-max-rtt: 2000` alone |
| ttl60, kpttl60 | `infra-host-ttl: 60`, without and with probing |
| flush | the defaults, and at the return `unbound-control flush_infra all` and `flush_requestlist` |

## Results

### Matrix 1: every form, 10, 60 and 300 seconds, one run each

The first right answer after the return, in ms:

| Configuration | hole 10/60/300 | icmp | reset | link | holelink |
| --- | --- | --- | --- | --- | --- |
| base | 143 / 3,006 / 585,682 | 716 / 1,091 / 585,675 | 3,717 / 33,989 / 585,719 | 418 / 189 / 210 | 2,797 / 3,302 / 3,884 |
| flush | 627 / 1,361 / 292 | 277 / 815 / 54 | 126 / 200 / 225 | 251 / 16 / 117 | 371 / 266 / 207 |
| kp | 1,052 / 3,504 / 38,561 | 344 / 842 / 55,196 | 3,943 / 34,273 / 19,133 | 124 / 192 / 154 | 1,993 / 2,438 / 4,469 |
| kpm12 | 956 / 619 / 422 | 656 / 300 / 4,554 | 3,825 / 5,550 / 12,345 | 103 / 156 / 132 | 388 / 11,902 / 5,791 |
| kpm5 | 1,013 / 712 / 335 | 526 / 1,439 / 3,888 | 1,517 / 315 / 247 | 165 / 235 / 122 | 420 / 3,548 / 3,223 |
| kpm2 | 828 / 1,374 / 245 | 932 / 907 / 380 | 1,475 / 2,891 / 389 | 223 / 236 / 43 | 443 / 879 / 1,735 |
| ttl60 | 410 / 1,193 / 157 | 654 / 566 / 397 | 3,678 / 25,613 / 4,172 | 166 / 240 / 153 | 3,872 / 93 / 82 |

A link that goes down teaches Unbound nothing: a connect with no route
fails at once and is counted nowhere (`services/outside_network.c`), so
every configuration answers at once. Every other form teaches it: each
question that times out or is refused doubles the resolver's timeout
(`util/rtt.c`, `rtt_lost`), and from twelve seconds on the resolver is out
of reach until its entry expires -- unless probing is on, when one
question is let through once `(timeout + 1999) / 1000` seconds have passed
since the last failure (`services/cache/infra.c`, `infra_host`,
`infra_get_lame_rtt`).

### Matrix 2: 300 seconds, four runs each

First right answer after the return, in ms, four runs:

| Configuration | hole | icmp | reset | holelink |
| --- | --- | --- | --- | --- |
| base | 585,151 585,369 585,384 585,794 | 24,133 585,091 585,345 585,795 | 585,157 585,423 585,914 585,987 | 3,644 4,818 6,065 6,646 |
| m2 | 583,855 585,330 585,674 585,984 | 583,854 585,386 585,482 585,907 | 584,011 585,244 585,441 586,025 | 584,160 585,361 585,731 585,832 |
| kpm2 | 100 542 690 840 | 180 688 906 982 | 11 2,339 2,549 541 | 1,118 416 634 795 |
| kpm3 | 278 463 494 887 | 213 574 785 852 | 175 3,539 3,855 526 | 1,516 2,676 525 65 |
| kpm5 | 431 697 763 812 | 1,543 309 4,661 772 | 5,598 5,753 5,779 89 | 1,314 2,650 3,014 3,375 |
| ttl60 | 170 2,172 2,437 925 | 307 386 467 546 | 220 3,114 3,311 3,722 | 10 142 222 43 |
| kpttl60 | 226 446 522 676 | 295 31 72 739 | 3,258 3,460 3,919 882 | 129 160 17 41 |
| flush | 127 13 179 40 | 124 198 241 254 | 120 33 35 54 | 155 189 192 35 |

The connections that reached the world while the way was gone, at most
per second: base 1.82, kpm2 1.92, kpm3 1.77, kpm5 1.69, ttl60 2.38,
kpttl60 2.35, flush 1.41 (it is base until the return), m2 0.18. Not one
packet reached port 53 in any case of any matrix.

### The probing's spread: 10, 60 and 90 seconds, four runs each

The first right answer after the return, in ms, and the connections a
second while the way was gone; old is Unbound's defaults, kpm2 the cap of
2000 then chosen, never reloaded (see "A reload"):

| Configuration | hole 10 | hole 60 | hole 90 | reset 10 | reset 60 | reset 90 |
| --- | --- | --- | --- | --- | --- | --- |
| old | 433 610 367 794 (2.2/s) | 1,928 1,371 2,750 3,329 (1.3/s) | 8,332 8,757 7,957 8,568 (1.0/s) | 4,067 3,441 3,788 4,100 (3.2/s) | 33,716 34,101 33,488 33,957 (0.7/s) | 3,514 3,782 3,310 3,682 (0.4/s) |
| kpm2 | 525 270 855 800 (2.2/s) | 300 775 173 342 (1.7/s) | 180 395 1,799 331 (1.7/s) | 2,071 1,583 2,175 1,572 (3.6/s) | 2,895 2,435 2,754 2,974 (1.7/s) | 2,779 55 2,535 2,854 (1.6/s) |

Where every connection is refused, the cap of 2000 answered within the
probe's delay of three seconds, never sooner as a rule: each refused probe
sets the next three seconds on (13 at the cap of 12000 now written). Unbound's defaults wait for the timeout they doubled
-- 34 s after a refusing minute in four runs of four.

### A slow line: 120 seconds of delay, two runs each

Questions answered right while every packet each way was delayed, of those
asked:

| Configuration | 150 ms each way | 300 ms | 500 ms |
| --- | --- | --- | --- |
| base | 232/232, 229/229 | 145/145, 145/145 | 91/92, 84/86 |
| kpm2 | 230/230, 232/232 | 133/134, 140/141 | 91/92, 91/92 |
| kpm3 | 239/239, 234/234 | 135/136, 147/147 | 94/95, 83/85 |
| kpm5 | 229/229, 229/229 | 150/150, 143/143 | 80/83, 86/88 |
| kpm12 | 233/233, 231/231 | 140/141, 139/140 | 85/87, 90/91 |
| ttl60 | 230/230, 228/228 | 123/125, 120/122 | 52/58, 75/78 |

### One resolver gone alone: two runs each

| Configuration | hole to one, 60 s / 300 s | reset by one, 60 s / 300 s |
| --- | --- | --- |
| old | 2 of 256 and 255 wrong; 2 of 1,309 and 1,306 | none of 265 and 267; none of 1,321 and 1,320 |
| kpm2 | 2 of 256 and 255; 2 of 1,309 and 1,308 | none of 266 and 266; none of 1,320 and 1,321 |

Every hole cost two answers, a second or two apart -- the first 1.6 to
4.2 s into the cut, the second within five seconds but once (old, at
6.1 s) -- whatever the configuration and however long the cut; after the
return every answer was right. The oracle counts them, not a window:
under a gate's load its second came 5.05 s in (2026-12-27).

One resolver gone alone was measured in the lab, and is held by the
oracle's `one-60` case -- in namespaces, on what the build writes -- and
in no QEMU run: there the prober answers as both resolvers from one card,
and unplugging its end of the wire takes both.

## A reload

The QEMU test (`way_out_returns`, the wired router and the prober as its
world, the world's end of the wire unplugged for 10, 60 and 300 seconds;
the world's DHCP lease is a minute, so the longer cuts take the router's
address too) failed with the cap of 2000: after the 10 s cut the first
right answer came in 0.2 to 0.6 s, after the 60 s and 300 s cuts none in
the 30 s watched, every answer `SERVFAIL` within 20 ms
(`atomos-outagedns-qemu-20261226T212244-408538`, `-215411-1892507`).
With `log-servfail: yes` for one run, every one of them said "all the
configured stub or forward servers failed, at zone . no server to query
nameserver addresses not usable", from 124 s of uptime to the run's end
at 540 s, and only two probes timed out in all that time
(`-221131-2748391`). `unbound-control dump_infra` and `lookup` asked
beside the claim (`-223513-3786868`): both forwarders at `rto 2000`,
`delay 0` -- the probe's delay long past --, no lameness,
`infra-keep-probing` written: probed by the rule as read above, yet
never asked.

The rule that was not read: `PROBE_MAXRTO` is worked out anew at every
start and reload, `config_apply` (`util/config_file.c:2544`) calling
`config_apply_max_rtt` (`:535-545`), and from the value it had:
`probe_maxrto` (`:527-531`) returns the cap where `PROBE_MAXRTO` is above
it, and twelve seconds otherwise. Started, twelve seconds are above 2000:
2000. Reloaded, 2000 is not above 2000: twelve seconds -- which a timeout
capped at two never reaches, so the branch that probes
(`services/cache/infra.c:846`) is never taken, and a resolver at the cap,
`USEFUL_SERVER_TOP_TIMEOUT`, is filtered out until its entry's 900 s are
up. A second reload sets it back to 2000. The image reloads Unbound at
boot (its configuration told it, `unbound-control reload` at 37 s of
uptime in each run), the lab never had.

The lab, the hole and the refusing minute of 60 s, Unbound reloaded before the
cut (`lab-reload.log`; a hole that became a lost lease after 25 s, never
reloaded, `lab-lease.log`: 0.1 to 1.8 s):

| Configuration | Reloads | Hole 60 s | Refused 60 s |
| --- | --- | --- | --- |
| cap 2000, probing | 1 | 826 s | 825 s |
| cap 2000, probing | 2 | 0.9 s | 2.6 s |
| cap 12000, probing | 1 | 0.6 s | 15.9 s |
| Unbound's defaults | 1 | 0.5 s | 107 s |

So **12000, the least cap a reload keeps**: at or above twelve seconds
`probe_maxrto` returns twelve seconds whatever it had, and a capped timeout
reaches it. The probe's delay at that cap is (12000 + 1999) / 1000 = 13 s,
and 15.9 s were measured from the return where the resolvers refused all
along. The two seconds the block was given hold where the Network Manager
tells Unbound (within 1.4 s above), and not by probing in an image whose
Unbound is reloaded.

At the cap of 12000 the QEMU test passed (`-225523-559541`): the first
right answer 1.02 s, 0.21 s and 0.21 s after the way out was up again
from cuts of 10, 60 and 300 seconds -- the address back from the world's
DHCP server 0.2, 9.2 and 2.8 s after the wire --
`dns:nothing_in_the_clear` held. Held to two seconds, it failed both
ways, on 2026-12-27. With the mend taken out -- Unbound's defaults,
built into the image for one run -- 0.82 s and 0.21 s after the cuts of
10 and 60 seconds, and after the five minutes no right answer in the
30 s watched, 140 questions failed
(`atomos-outagedns-qemu-20261227T022208-2791124`). With the mend,
0.82 s, 0.21 s and 2.82 s, twelve questions failed after the five minutes
first (`atomos-outagedns-qemu-20261227T024111-3989877`): a cut that
takes the address too is answered whenever the next probe goes, as the
lab's holelink at the cap of 12000 shows (5.8 and 11.9 s, matrix 1). So
the test is held to the probe's delay, 18 s, which the mend meets and
its absence fails; the two seconds come with the telling. The QEMU test
counts no connections: the probes' rate is counted by the world's
nftables in the lab and the oracle (at most 3.6 a second), and in QEMU
only what reaches port 53, nothing. A hole, there and in the lab, is
found at once by the probe in flight when the way returns; it is the
refusing resolver that waits out the probe's delay.

## What follows

- **Probing is what mends it; the timeout's cap is what makes it fast.**
  Held to two seconds alone (m2), nothing changed: a resolver over the cap
  is not asked. Probing alone (kp) waited for timeouts doubled to two
  minutes: 19 to 55 s. Both: the probe's delay is three seconds at most at
  a cap of 2000, 13 at the 12000 a reload keeps.
- **Two seconds, the cap -- withdrawn, see "A reload".** At 2000 the first right answer came within
  1.8 s in every form a way out dies by, and within the probe's delay,
  3.0 s, where the resolvers themselves refused -- above the two seconds
  the block was given, and below them only where the way out's owner tells
  Unbound, which no owner can where the way never went down; 3000 and 5000 waited up
  to 3.9 and 5.8 s. A cap below two seconds would leave a resolver with a
  second's round trip -- three of them for TLS's handshake -- probed
  rather than asked: at a second's round trip the cap of two answered as
  base did.
- **The telling meets the bound wherever it is told**, within 1.4 s, where
  somebody knows the moment the way is back -- the Network Manager, which
  owns the ways out (decision 0121): a session ended and dialled again, a
  lease lost and given anew, a laptop's network joined. That is the line
  that dies and whose session ends after it (holelink: 3.6 to 6.6 s by the
  defaults, 0.4 to 1.1 s probing, 0.2 s told), and every name asked while
  the way was gone, which Unbound keeps failed five seconds (`NORR_TTL`)
  and only `flush_negative` forgets. It needs that knowledge: nothing tells
  a machine that a black hole behind its modem has closed, and there the
  probing alone answers.
- **Both are written** ([the unbound module's
  rule](../modules/unbound.md#when-a-way-out-comes-back), roadmap M5.248):
  the probing in every image, the telling by the Network Manager.

## Unbound's rules, as the source has them

Unbound 1.26.3, `release-1.26.3`:

| Rule | Where |
| --- | --- |
| A lost question doubles the timeout, capped at `RTT_MAX_TIMEOUT` (`infra-cache-max-rtt`, 120000 by default) | `util/rtt.c:49`, `:59-60`, `rtt_lost` at `:103` |
| The timeout's floor, `RTT_MIN_TIMEOUT` (`infra-cache-min-rtt`, 50 by default), bounds a timeout from below only: neither the probe's delay nor its threshold reads it, so the image leaves it at its default | `util/rtt.c:47`, `calc_rto` at `:57-58`; `util/config_file.c:694`, `:2543`; `services/cache/infra.c:637`, `:846` |
| The cap is also the bound past which a server is no candidate, `USEFUL_SERVER_TOP_TIMEOUT`, and the probe's threshold, `PROBE_MAXRTO`, is twelve seconds or the cap if lower -- worked out at every start and reload from the value it had, so that a cap below twelve seconds gives twelve seconds at every second application | `util/config_file.c:524-545`, `:2544`, `iterator/iterator.c:78`, `:82`, `util/config_file.h:58` |
| A server at `PROBE_MAXRTO` or more gets a probe's delay, `now + (timeout + 1999) / 1000` seconds, where `infra-keep-probing` is on or it has timed out often | `services/cache/infra.c:637`, `:652`, in `infra_host` at `:587` |
| Past the delay, with `infra-keep-probing`, it is asked; without, a server at the cap stays out until its entry's time, `infra-host-ttl` (900 s) | `services/cache/infra.c:846-880`, `infra_get_lame_rtt` at `:834`; `util/config_file.c:701` |
| A server at the cap is filtered out of the selection | `iterator/iter_utils.c:370`, `iter_filter_unsuitable` at `:303` |
| A TLS connection's failure -- a reset, an ICMP unreachable, a timeout -- counts as a lost question; a connect that fails at once for want of a route counts nowhere | `services/outside_network.c:3217` (`serviced_tcp_callback`), `:3281`, `:3296` |
| A failed answer is kept five seconds a name | `util/data/msgparse.h:97` (`NORR_TTL`), `iterator/iterator.c:296` (`error_response_cache`) |
| A key that could not be fetched, or proved bogus, is kept a minute | `validator/validator.h:62`, `:68` |
| The commands told: `flush_infra`, `flush_requestlist`, `flush_bogus`, `flush_negative`, `flush <name>` | `daemon/remote.c:2342`, `:2377`, `:2532`, `:2620`, `:2652` |

dnssec-trigger, NLnet Labs' own helper, tells `flush_infra all`,
`flush_bogus` and `flush_requestlist` at a wake (`osx/wakelist.c:97-104`)
and on a change of its upstream (`riggerd/ubhook.c:295-296`, `:331-332`).

## Proposals

- **Measured again** where Unbound's version changes: the probe's delay
  and the server selection are the source's, not the manual's.
- **A repeated name** after the return: a name that failed while the way
  was gone is kept failed five seconds (`NORR_TTL`), which the telling's
  `flush_negative` forgets and the probing does not; the matrices asked new
  names only.

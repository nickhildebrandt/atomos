# 0394 -- The recommended time servers answer atomos's own client

**Date:** 2026-12-25
**Question:** Do the seven servers `atomos init` recommends since decision
0207's amendment of 2026-12-25 -- `ptbtime1.ptb.de`, `ptbtime4.ptb.de`,
`sth1.nts.netnod.se`, `gbg1.nts.netnod.se`, `bevtime1.metrologie.at`,
`bevtime2.metrologie.at` and `time.cloudflare.com`, of PTB, Netnod, BEV and
Cloudflare -- answer the time service's own client, not only a TLS
handshake: its key exchange (RFC 8915 section 4: `ntske/1`, its AEAD
algorithm, its records, the server and port a server names), its NTS
requests and their sealed answers (section 5), and its selection by
operator (decision 0207)? A server whose records atomos's client refused
would leave every new project on three operators while it names four.
**Answer:** **Yes, all seven, from two build machines.** Each agreed keys
and handed eight cookies; each answered with a time proven by the keys
within 0.26 to 0.69 s of the start; and the selection took all seven as
agreeing, the four operators' intervals meeting, after 248 s on one machine
and 116 s on the other. The offsets lay within 2.2 ms of the machines' own
clocks on the first, and between 4.0 and 5.8 ms on the second, which was
that far off itself. Netnod's key exchange names another address and port
4123 for the time, which the client followed; the others are asked at the
key exchange's address on port 123.

---

## Input and hardware

The tree of the block timesources on develop at `46b25c9926`, its diff
staged. Azure Standard_D64ads_v7 Spot machines, 64 vCPUs, Debian 13, Linux
6.12; atomos-build12 (run 2) and atomos-build13 (run 3), each with the
resolvers Azure hands it and Debian's trust store (`ca-certificates`).

## The measurement

`crates/atomos-cli/tests/qemu/real_world.rs`,
`the_recommended_time_servers_answer_the_time_service_s_own_client`, an
ignored test behind the `real-world` feature (CONTRIBUTING.md §5d rule 33),
which stage 3's `measurements` stage runs and records without gating:

```
~/tcc/atomos-coordination/vm-run.sh ~/tcc/atomos-timesources -- \
  cargo test --locked -p atomos-cli --features real-world --test qemu -- \
  real_world::the_recommended_time_servers_answer_the_time_service_s_own_client \
  --exact --ignored --nocapture
```

Moved on 2026-12-27, as no program links another program's library (§5d
rule 4): the test is the time service's own since,
`crates/atomos-time/tests/measurements/real_world.rs` behind atomos-time's
`real-world` feature, run as `cargo test --locked -p atomos-time --features
real-world --test measurements --
real_world::the_recommended_time_servers_answer_the_time_service_s_own_client
--exact --ignored --nocapture`; what it asks and judges is unchanged.

It builds `atomos_time::synchronise::Synchroniser` as the program does, over
`atomos_config::choices::TIME_SERVERS`, the image's date of a build that
knows no archive's state (`atomos_config::debian::image_date(None)`, Debian
13's release), the machine's NTS client (`NtsClient::machine`), the host's
`/etc/resolv.conf` asked with checking disabled, Debian's Public Suffix
List, and no steerer: its record and socket in a directory of the test's
own, so the clock of the build machine is never touched, and every step it
would ask for is a request never sent. It runs the synchroniser's rounds
until every source is `agreeing` in the record it writes, within a
scenario's bound (15 minutes), and fails where one is not.

## Raw numbers

The record as the synchroniser wrote it at the end (offset and uncertainty
in nanoseconds; `synchronised no`, as no steerer set the clock):

| Server | Run 2 (atomos-build12) | Run 3 (atomos-build13) |
| --- | --- | --- |
| `ptbtime1.ptb.de` | agreeing, 336 716 ± 43 814 | agreeing, 3 990 518 ± 682 013 |
| `ptbtime4.ptb.de` | agreeing, 1 762 582 ± 80 463 | agreeing, 5 508 030 ± 596 492 |
| `sth1.nts.netnod.se` | agreeing, -203 331 ± 54 407 | agreeing, 5 450 331 ± 290 547 |
| `gbg1.nts.netnod.se` | agreeing, 159 547 ± 50 407 | agreeing, 4 549 576 ± 124 144 |
| `bevtime1.metrologie.at` | agreeing, -519 275 ± 51 087 | agreeing, 4 720 121 ± 1 061 206 |
| `bevtime2.metrologie.at` | agreeing, -316 513 ± 67 327 | agreeing, 5 206 516 ± 600 679 |
| `time.cloudflare.com` | agreeing, -2 195 850 ± 64 066 | agreeing, 5 819 389 ± 228 458 |
| first proven answer, earliest to latest | 0.37 to 0.69 s | 0.26 to 0.60 s |
| all seven agreeing | 248.2 s | 116.4 s |

Each run's journal says `keys agreed with <server>, 8 cookie(s); asking the
time at <address>` once a server: `162.159.200.1:123` (Cloudflare),
`192.53.103.108:123` and `194.94.95.123:123` (PTB), `178.189.127.148:123`
and `178.189.127.149:123` (BEV), `194.58.207.79:4123` and
`194.58.203.196:4123` (Netnod). A first run on atomos-build7, which stopped
at the first proven answer of each, gave the same keys and addresses: all
seven answered within 0.60 s, offsets 3.6 to 10.2 ms; its record then read
every source `outvoted`, as no selection had yet taken one -- a source is
`agreeing` only once its filter has its first eight samples, which is why
the measurement waits for agreement.

The runs' whole output is kept with the block's logs
(`timesources-measurement-0394-run2.log`, `-run3.log` and
`-firstanswer.log`).

## What follows

The four operators decision 0207 recommends answer atomos's client whole,
not only TLS: no record of theirs is refused, and they agree. The time to
agreement, two to four minutes here, is that of a client asking every 16 s
from its first request; the initial burst (roadmap M5.190) shortens it
where it lands. A server whose answers this client stopped taking would
show here first: the `measurements` stage runs it with every release.

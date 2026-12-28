# 0402 -- atomos's own intrusion detection engine replaces Suricata

**Date:** 2026-12-27 · **Status:** accepted: the owner's decision of
2026-12-27 09:58 (D-20261227-0958), the coordinator's rulings of the same
day on the study's questions O2, O3, O4 and O5, and the owner's answer to
O1 at 15:26 (D-20261227-1526-8: the engine stays passive); drafted by the
study ownids, written by the block idsrules with its first part, the rule
reader · **Paragraphs:** §3, §4, §7, §11 · **Evidence:** the study ownids
(its report of 2026-12-27 and its strands; every run's raw output kept
outside the repository); the census of the pinned ET Open set
(`crates/atomos-intrusion-rules/tests/golden/census/`); Suricata 8.0.9 in
the comparison lab · roadmap M5.252, M5.254-M5.266 ·
[Q-456](../QUESTIONS.md), Q-457, Q-495 · **Amends:**
[0056](0056-the-build-sandbox-a-central-facility.md) (as amended by
D-20261222-2201: no release builds Suricata)

## Context

The router's intrusion detection was planned as Suricata 8 (M5.58,
Q-456, Q-457, Q-495, research/suricata.md): built by atomos's release from
OISF's signed source (D-20261222-2201, amending decision 0056), passive,
one engine per network, ET Open fetched by atomos-feeds, alerts to a
responder that has the firewall write timed sets. On 2026-12-27 at 09:58
the owner decided, in the register's words (D-20261227-0958): *"Suricata
is replaced by a detection engine of atomos's own, wholly in Rust: it
takes Suricata's rules so that it is always up to date, learns from
Suricata's code, leaves out what atomos does not need, is faster and more
secure, and works perfectly with atomos's other parts."* The
coordinator's relay of the same decision named the other parts as the
firewall, the reverse proxy's inspection and the logs, and the measure as
one comparison on the same traffic and rules. Suricata was in no atomos
image when it was decided.

## Decision

1. **One engine of atomos's own**, wholly in Rust: the program
   `atomos-intrusion-detection` and its crates -- `atomos-intrusion-rules`
   (the rule reader, built first), the shared matcher, the traffic
   generator and the engine -- each named by its block under the
   rulebook. `unsafe` only inside the exceptions of CONTRIBUTING §3 as
   they stand: the engine's crates are `forbid(unsafe_code)`, packet
   sockets go through `atomos-syscall`, netlink through `atomos-netlink`.
   One program serves every network, each with its own `HOME_NET`; Q-495's
   switch `engines: per_network | shared` has nothing left to choose and
   goes. **What it reads first:** the packet and the TCP stream, HTTP/1,
   DNS, TLS (with JA3/JA4 and certificates) and HTTP bodies
   (`file.data`) -- 99.1 % of the enabled rules (the study's census);
   then the QUIC Initial (no ET Open rule names QUIC, but the name rules
   must see it) and the other parsers (SMTP, RDP, FTP, SMB, DCERPC, SSH
   and the rest: 0.9 %, 472 rules), each by the rules that need it.
   **Left out** because atomos does not need them, each named in the
   manual: Lua rules, file extraction to disk, Redis, GeoIP, packet
   logging to disk, Suricata's EVE file (typed alerts replace it) and its
   datasets (name tables fed by atomos-feeds replace them; no ET Open
   rule uses a dataset).
2. **Suricata's rule language is the input**, ET Open (and ET Pro where a
   project holds its key) as atomos-feeds fetches them. The carried set is
   counted from the rule sets, not guessed: the pinned ET Open set
   (version 11363) holds 53,291 enabled rules in 23 header protocols, and
   its census, kept as the reader's goldens, names every option of the
   normal form. **A rule the engine cannot carry is refused whole, counted
   per keyword and said** -- with its sid, its place and the keyword --
   never dropped in silence and never read in part. The 464 rules whose
   regular expressions need backtracking are refused and counted by the
   matcher's reader of the expressions, not by the rule reader, and are
   carried before Suricata stops being the reference (the coordinator's
   ruling O3).
3. **One normal form of a rule** (`atomos-intrusion-rules`): the header's
   sets with variables resolved by the caller's table; every option its
   own type; every content bound to its buffer with its modifiers and the
   buffer's transforms in order, the older modifiers and buffer names read
   into the sticky form; Suricata's refusals at load the reader's too; the
   fast pattern chosen as Suricata chooses it; a `pcre` kept as its
   expression and typed flags for the matcher. Where Suricata's
   documentation is silent, Suricata 8.0.9's behaviour in the comparison
   lab decides, and every difference is a case of the reader's own tests.
4. **One matching technology for inspection and validation**, shared by
   the engine, the reverse proxy's inspection (atomos's own reverse
   proxy, roadmap M5.233; its inspection, webguard, has no record yet)
   and the schema patterns (`atomos-ecmascript-pattern` becomes its
   ECMA-262 reader): one crate, `atomos-patterns`, holding a
   multi-literal prefilter, one program form run by a lazy DFA with an
   explicit give-up and a Pike machine whose steps the caller grants, and
   a backtracking matcher with a hard step bound for the 464 rules'
   constructs. No matcher of these inspectors without a hard step bound.
   Which other matchers of the workspace (the regex stack adopted by
   43-commandssearch, `fancy-regex` of the highlighter, `regex` in the
   conformance and secret-pattern crates) join it is the coretech
   review's to decide. Its multi-literal prefilter must be **at least as
   fast as Hyperscan/Vectorscan** on ET Open's patterns on the same core
   (the study's measurement: the best existing Rust automaton,
   daachorse's double-array form, took 1.0-1.25 times Hyperscan's time on
   the stream set and 1.1-1.6 times on all patterns, in one scan with
   equal hits). Safe Rust first; an eighth `unsafe` exception is not
   asked (the coordinator's ruling O4) unless a block misses its bound in
   safe Rust and comes back with its figures.
5. **Passive, as decided** (Q-457; the owner's answer to O1,
   D-20261227-1526-8: *"The intrusion detection keeps reading a copy and
   cuts connections right after (ids-1): no connection waits for it"*):
   the engine reads a copy, a fault of it never cuts the network, and no
   connection waits for its verdict (F54 stands). The firewall stays the
   one enforcer, through timed nftables sets (atomos-respond asks
   `Enforce` of decision 0136, atomos-firewall writes them). The DNS rules
   are also judged inside atomos's own resolver (D-20261227-0958-2) as it
   answers, alerting.
6. **Integration by typed interfaces, not by log files:** the engine
   hands its findings to atomos-respond as typed messages, not as an EVE
   file read back; the responder names devices and destinations by the
   leases and the resolver's answers; the engine writes the journal fields
   every detector shares (`ATOMOS_DETECTOR`, `ATOMOS_SENDER`, ...); its
   memory is declared in the image's hardware record (Q-505) and bounded
   at run time.
7. **Licences:** Suricata is GPL-2.0-only, refused in any build graph by
   CONTRIBUTING §11, and no GPL-2.0 code is taken over (the coordinator's
   ruling O2): the engine is written new under atomos's licence, in a
   clean room -- the implementing blocks do not open Suricata's source;
   its documentation is the specification, its behaviour in the comparison
   lab decides where the documentation is silent. ET Open's enabled rules
   are BSD-licensed (the sid range its `LICENSE` names): the pinned ET
   Open archive is vendored as test data with its notice. ET Pro binds a
   project that holds its key and is never vendored.
8. **Suricata is the lab's reference, never in an image** (the
   coordinator's ruling O5): the engine ships in stages, a stage a class
   of rules, each when one comparison on the same recorded traffic and the
   same rules proves it equal to Suricata on what it carries -- equal
   alerts, every difference explained in a list that only shrinks -- then
   throughput, latency, memory and hostile input. `atomos status` and the
   manual say which rules are loaded and which are not yet carried.

## Alternatives

- **Suricata built by atomos's release** (the plan before, D-20261222-2201):
  a C program of GPL-2.0 beside atomos's own parts, its EVE file read
  back, its memory per network; the owner chose an engine of atomos's own.
- **Inline from the start** (O1's options (i) and (ii)): the resolver
  refusing a listed name, or the first packets of a new connection held
  for the verdict; the owner kept the engine passive (ids-1).
- **Rules translated into another engine's language** (Snort 3, Zeek): a
  second language to keep up with, and the rule sets are written for
  Suricata.

## Consequences

- No Suricata-only work is started; Suricata is built only as the
  comparison lab's reference, never by atomos's release (0056 as amended
  by D-20261222-2201 no longer builds it) and never in an image.
- M5.58 becomes the engine-neutral `ids` module (on by default where a
  machine forwards for others, off per machine and then absent: Q-456
  unchanged); M5.77 (ET Open fetched by atomos-feeds), M5.78 (the
  responder, on a typed channel, through `Enforce`) and M5.80 (metrics,
  no 8-to-9 name map) carry over; M5.79 is re-pointed (atomos-feeds'
  threat names into the engine's name tables); M5.70 (tenants), M5.81
  (replaced by the comparison, M5.264) and M5.83 (Suricata 9) end; M5.59,
  M9.57, M21.20, M24.20 and the rows that name "Suricata" say "the
  engine".
- New rows M5.252, M5.254-M5.266: the rule reader, the shared matcher,
  the traffic generator, capture and flows, stream, application parsers,
  the QUIC Initial, detection, the backtracking rules, the comparison
  with its verdict per stage, the integration, the remaining parsers,
  inline (not taken: the owner's answer to O1 keeps the engine passive;
  M5.262 keeps its line with days 0) and DNS judged in the resolver,
  alerting; about 151 work-days (the study's 158 less inline's 7), and
  about 10 work-days a year of upkeep of the rule language.
- webguard's 04-guardengine takes its matchers from `atomos-patterns`;
  `atomos-ecmascript-pattern` becomes its ECMA-262 reader.
- Every rule the reader refuses is counted per keyword with its sid and
  place, so that what is not carried is said, never silent.
- JA3's MD5 and the certificate fingerprint's SHA-1 need a row in decision
  0074's list (fingerprints a rule format dictates, never security),
  asked by 03-idsprotocols.
- Q-513's memory floor, which counted Suricata per network, is measured
  again with the engine (M9.57).
- Q-457 stands whole (the owner's answer to O1); the superseded phrases
  of Q-495 and D-20261222-2201 are amended in the register by the
  coordinator in the act that lands this record.

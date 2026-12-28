# 0428 -- A program's data between versions: fetched by the project's router from its publishers, compiled on the machine

**Date:** 2026-12-28 · **Status:** accepted: the form the owner's
D-20261227-1526-9 leaves (no server of atomos's, no key that signs daily),
as the coordinator ruled it for the browser's lists on 2026-12-27 (R88-5,
the brief 02-webfeeds rewritten); the catalogue's rows, the licences'
readings and the mechanism the block webfeeds' · **Paragraphs:** §3,
§6a, §11, §12 · **Evidence:** the browser's design (browserdesign §3.4,
§4.1, §4.8, 2026-12-27); each list's licence and header read at its
publisher's page on 2026-12-28 (the block's report) · roadmap M22.712 ·
**Amends:** [0089](0089-dns-threat-feeds.md) (its catalogue holds a
program's lists beside the threat feeds, in one form of terms)

## Context

The browser blocks advertising and trackers by filter lists and warns of
dangerous sites by lists of their names. Those lists change by the hour:
uBlock Origin's quick fixes expire in 8 hours, HaGeZi's threat feed in 8,
EasyList in 4 days. A browser that waited for atomos's next version would
block with lists weeks old. The design first sent every list through a
release service of atomos's that fetched, compiled, signed and published a
package; the owner then ruled out any server of atomos's and any key that
confirms daily (D-20261227-1526-9): releases are signed with his one key
and put on ordinary web space. Nothing of atomos's is left to fetch or sign
a list between versions.

Two facts shape what remains. First, no publisher signs its list: EasyList,
uBlock Origin, AdGuard, Phishing.Database and HaGeZi publish over HTTPS and
nothing else. Second, licences differ: some lists may be passed on and
compiled freely, some under copyleft, and some not at all -- abuse.ch's
terms (clauses 3.4, 4.1 and 7.3) let nobody pass URLhaus on or derive from
it, Peter Lowe's list states no licence, and Phishing Army's page, read on
2026-12-28, names none for its feed and marks some of its entries as not
for commercial use from 2027.

## Decision

1. **Every list is a row of the one feed catalogue** (decision 0089's form,
   `atomos_feeds::data::catalogue`): its publisher, its source on the
   publisher's host over HTTPS (its own, or the one it publishes on), how often it is asked where it says
   nothing itself, how many entries it usually holds, and its licence --
   the licence's name, the address where its publisher states it, the words
   that grant or withhold, the day atomos read them, and two marks: whether
   the list may be passed on, and whether it may be derived from.
2. **A row is taken only where its licence allows both**: a project's router
   passes the list on, and each machine derives from it by compiling it. A
   licence that says neither, or leaves either unclear, is read the
   conservative way (decision 0089), and its row is withheld with the
   reason. A constant of the catalogue holds every row to this as the crate
   is compiled: a row taken against its licence does not build. Withheld on
   2026-12-28: URLhaus (abuse.ch's terms), Peter Lowe's list (no licence;
   taken once its author permits it in writing), Phishing Army's (no
   licence named for the feed, non-commercial entries from 2027), and uBlock
   Origin's fork of AdGuard's parameter filter until the filter's block
   measures which of the two it keeps. A list built from other sources is
   taken only where every source's terms are read and allow both (the
   coordinator's ruling, 2026-12-28): HaGeZi's threat intelligence feed
   (some hundred sources, some under terms of their own) and
   Phishing.Database's active domains (whose README leaves open whether
   its entries are listed by others under terms of their own) are withheld
   on that ground, and no list of dangerous sites is taken yet.
3. **The project's router fetches; its machines ask the router.** A router
   runs `atomos-feeds data <program> --serving`: it asks each list of its
   publisher, keeps the last good version as published, and serves those to
   the project's machines. A machine behind it runs `atomos-feeds data
   <program> --from <router>`, whose client reaches the router alone
   (`atomos_http_agent::policy::ROUTED_DATA`): no person's machine contacts a
   publisher. A machine outside any project with a router fetches from the
   publishers itself, through the same code (`PROGRAM_DATA`, which names
   their hosts).
4. **A list is asked as often as it says it expires**, from its header's
   `Expires` line, never more often than hourly and at least weekly, by a
   conditional request (RFC 9110, 13.1), and a server's `Retry-After`
   followed. The timer starts the run hourly, each machine at a moment of
   its own within the hour.
5. **Each list is checked as it arrives, then compiled and gated on the
   machine that reads it.** A list is held to its kind's form (an error page
   answered with a 200 is refused; a list of dangerous sites holds names or
   addresses, 99 entries in 100 at the least), to listing something, and to
   its row's bounds against the version kept (no more than five times its
   usual count; no more than the growth the threat feeds allow, of the
   larger of the version before and the usual count; not half of a large
   list gone at once). Each kind's typed compile step and its gate -- the
   filter's by the filter engine's block, the dangerous sites' by the
   browser's safety block -- run in the fetcher's confined unit on the
   machine. A list that is refused keeps its last good version. A step that
   is red is asked again over its kind's versions before: passing then, the
   new versions were to blame and are refused; red again, the step is, and
   its kind keeps the lists and the files of the set read -- a step names
   its files for its kind, so that they can be carried. Either way the
   other kind's new lists are taken, and which and why is said. The version
   refused is remembered, so that the next fetch asks after it and is
   answered `304` rather than sent it again, until the version kept is
   late: then it is asked and judged anew, against no version that bounds
   it, so that a list that truly shrank or grew is taken.
6. **The set is swapped whole**, the staged directory exchanged with the
   one read in one step (`RENAME_EXCHANGE`): a reader that opens the set's
   directory once and reads its files through it reads the old set or the
   new one, never a mix -- the browser's module reads it so. Only what is
   known of a list (its `.kept` file, replaced whole) is written into the
   set read. The set holds each list's text as published and a file of
   their licences, `licences.txt`, readable on the machine. The image
   carries a baseline of the lists, read until each is fetched once, and a
   list of the baseline enters the next set staged.
7. **Late is said, never repaired.** A list unconfirmed for twice its
   interval, and a day at least -- a router that withholds, a publisher
   gone -- is said at `error`; the last good version stays in use.

## What vouches for a list, and its limit

Nothing is signed by a key of atomos's, and no publisher signs its list. A
list is taken over HTTPS from the host its publisher publishes it on,
checked against the machine's certificates, and held to the checks and its
kind's gate; the router's copy is to reach a machine over the project's own
authenticated connection (07-edgecertificates); until that connection
exists, the client that asks the router checks its certificate against the
machine's certificates like any host's. **The limit:** a publisher's host
that serves a hostile list -- one within its bounds and its gates -- is not
detected. The bounds limit how much a list can change at once, the
browser's switch for a site undoes a filter that breaks a page, and a
dangerous-site list can only warn more, never let a page through that the
browser would otherwise refuse. The manual says this limit (the DNS threat
protection's page, "The browser's lists").

## Threat model (STRIDE, per boundary)

| Boundary | Threat | Answer |
| --- | --- | --- |
| Publisher to router or machine | Spoofing a publisher | HTTPS to the host it publishes on, the machine's certificates; the client's hosts named in its policy |
| | Tampering with a list | the form, bounds and kind's gate; the last good kept |
| | Denial: a list withheld or cut | the last good kept, late said; a cut answer refused by its length |
| Router to machine | Spoofing the router | the project's own authenticated connection (the route of atomos-edge that serves the set, 07-edgecertificates); until then the machine's certificates |
| | A machine asking a publisher behind a router | the machine's client reaches the router alone (`ROUTED_DATA`) |
| Set to browser | A half-written set read | one exchange of directories; nothing written into the set read but what is known of a list |
| Licence | A list passed on or compiled against its terms | the catalogue's constant: a row taken against its licence does not build |

## Consequences

- One fetcher for every program's data: the threat feeds and a program's
  lists share `atomos_feeds::fetch::answered`; the revocation list's fetch
  (04-revocationfetch) is a row of this form, not a second path.
- The router's serving is a route of the one HTTP front, atomos-edge, over
  the set's directory -- never a server of atomos-feeds' own; until that
  route exists, a machine behind a router has nothing to ask, and the
  browser's module sets `--from` only once it does.
- The publishers' hosts join the names the threat protection never refuses
  only where the browser's unit runs (`atomos_http_agent::policy::Passed`, the
  coordinator's ruling of 2026-12-28): its module (05-webmodule) passes
  them there; a project with no such machine keeps every list free to
  refuse them.
- Until the browser's module (05-webmodule), the router's route (06-edge)
  and the project's connection (07-edgecertificates) are built, the fetcher
  runs from no unit and the browser reads no list: nothing says to a
  person that these lists protect them (the coordinator, 2026-12-28).

## Alternatives

- **A release service of atomos's that fetches, compiles and signs** (the
  design's first form): ruled out by D-20261227-1526-9.
- **Every machine fetching from every publisher**: the publishers would see
  every person's machine, against the design's rule that behind a project's
  router no person's machine contacts a publisher; and HaGeZi and
  Phishing.Database ask to be fetched once and handed out.
- **The router compiling and serving the compiled set**: one compilation
  for many machines, but a machine would then read a derived work whose
  origin is the router, not the publisher, and the engine's compiled form is
  tied to the browser's version on each machine.
- **A list of unclear licence taken because its publisher means well**
  (Peter Lowe's "feel free to combine this list"): the conservative reading
  of 0089 holds; the author's written permission is asked by the
  coordinator.

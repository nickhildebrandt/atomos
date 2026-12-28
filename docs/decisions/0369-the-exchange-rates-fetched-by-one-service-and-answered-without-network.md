# 0369 -- The exchange rates, fetched by one service and answered without network

**Date:** 2026-12-25 · **Status:** proposed (roadmap M22.53, within the
owner's decisions of 2026-12-20: the ECB's reference rates for the
Calculator's currencies, the last rates kept with their date and labelled
reference rates (Q-601, ~21:15), and F5, one system service fetching
them so that the Calculator loses its network right (~23:39); research
`central-search.md` §5, CS-7) · **Paragraphs:** §3, §5, §6, §7, §12 ·
[specification](../specification/rates.md)

**Amended 2026-12-27** (block answeredrefusal, roadmap M22.627): point
4's ending of an instance -- a caller's fault said at `Debug` and ended
well, the service's own said at `Error` and failed -- is now the one
decision every program an instance of a connection runs ends by
(`atomos_journal::per_connection`, CONTRIBUTING §6, "A peer's fault never
fails the instance of its connection"), its priority for a peer's fault
taken from this decision -- the reason it carries everywhere is that a
caller's fault is no state of the machine; the privacy of the instance's
name is this unit's own `LogLevelMax=notice`, which the other units of a
connection do not set (whether they should is open in roadmap M22.627).
Whose a fault is, the error's type says: a
standard input that is no socket, which systemd handed and no caller
sent, is the service's own and fails the instance, where it was ended
well as a broken connection before.

## Context

GNOME Calculator 51.1 downloads its currencies itself, from four
providers through a mirror, synchronously at its start, inside the app's
process, and caches them per person; that code was dropped from atomos's
port (porting specification, `currency.vala`). The owner chose the
European Central Bank's euro foreign exchange reference rates as the one
source -- official, free, no key, about thirty currencies, published on
working days at about 16:00 CET -- with the last rates kept and shown with
their date, labelled as reference rates and never as bank rates (Q-601),
and then one system service that fetches them for every person's apps, so
that the Calculator, and the central search's answers after it, reach no
network for them (F5). The protocol rule puts a system service atomos
defines on Varlink (decision 0136); decision 0206 built the same shape for
the weather, and its amendment of 2026-12-22 set the bar that nothing a
service answers, nor how fast, may tell one person what another asked.

The ECB publishes `eurofxref-daily.xml`, a GESMES envelope of about 1.5 KB
around one dated cube of the day's rates (read on 2026-12-25: 29
currencies, `Last-Modified: Thu, 24 Dec 2026 14:56:32 GMT`, not packed,
`Cache-Control: max-age=300`). It publishes on TARGET working days only:
Monday to Friday but 1 January, Good Friday, Easter Monday, 1 May, 25 and
26 December, the closing days the Eurosystem has kept since 2002 and kept
for T2 in March 2023.

## Decision

1. **One crate, `atomos-exchange-rates`** (Apache-2.0, outside the
   desktop's family, deriving from nothing of GNOME's), and **one program
   of two runs**, each a unit of its own with only the rights its job
   needs:
   - **the fetcher**, `atomos-exchange-rates fetch`
     (`atomos-exchange-rates-fetch.service`, a oneshot): the one process
     with the network for the rates, IPv4 alone, and no socket and no
     caller -- its timer alone starts it;
   - **the answerer**, `atomos-exchange-rates answer`
     (`atomos-exchange-rates@.service`): a process for each connection on
     `/run/atomos-exchange-rates/de.ts13.atomos.ExchangeRates`, which every
     person's apps may reach (`SocketMode=0666`); systemd hands it the
     connection as its standard input (`Accept=yes`, as
     `atomos-search-feed` is served, decision 0205) and bounds them -- 16
     at once, 4 of one user, a Unix socket's source being its peer's uid
     (`MaxConnections=`, `MaxConnectionsPerSource=`). It has no network at
     all: a network namespace of its own (`PrivateNetwork=yes`,
     `IPAddressDeny=any`) and Unix sockets alone.

   Both run as one user of the moment, `atomos-exchange-rates`
   (`DynamicUser=yes`), sharing `CacheDirectory=atomos-exchange-rates`,
   under the baseline of every atomos unit. A caller can make nothing
   leave the machine, and the process that reads what the internet sends
   takes nothing from any caller.

2. **When the ECB is asked: by the calendar and the clock alone.** The
   newest rates published at an instant are those of the latest working
   day whose 16:00 in Frankfurt -- CET, and CEST between 01:00 UTC of the
   last Sundays of March and October (Directive 2000/84/EC), computed in
   the crate rather than read from the machine's time zone database --
   has come. A run of the fetcher asks the ECB only where the rates held
   are of an earlier day, or of a day after the one it is in Frankfurt
   (held while the clock was behind them), which count as none. The
   timer starts it at twenty past each hour, every day, and two minutes
   after each boot, and makes up a start missed while the machine was
   off or asleep (`Persistent=true`). So the ECB is asked once a working
   day's rates are due -- the first start after 16:00 in Frankfurt, twenty
   minutes after it -- and again each hour while it is late or the
   network fails; on a holiday or a weekend only where the rates held are
   older than the last working day's, as on a machine that was off or
   away from a network when they came. A start that finds the newest held
   asks nothing.
   **Nothing a person does makes the machine ask**: the answerer only
   reads. That is the privacy decision 0206's amendment asks for, by
   construction: whether and when the ECB was asked, how fresh the rates
   are and how fast an answer comes are the same whoever used the rates,
   and the rates are the same for everyone, so there is nothing to keep
   per person.

3. **What is asked and kept.** `GET` of
   `https://www.ecb.europa.eu/stats/eurofxref/eurofxref-daily.xml` over
   `atomos-https` (the machine's trust store, TLS as the policy has it),
   no redirect followed, within 30 s, at most 64 KiB read, nothing packed
   accepted, the User-Agent `atomos-exchange-rates/<version>
   +https://atomos.ts13.de` and nothing of the machine or a person. The
   answer is read by the one reader (`atomos_exchange_rates::rates::read`)
   through atomos's one XML reader (`atomos-xml`) and kept only where it
   reads whole and is of a later day than the rates held -- never an older
   copy a cache on the way may give -- and of no day after the one it is
   in Frankfurt, which no publisher can have published, as the document
   the ECB published, replaced whole
   (`atomos_syscall_process::replacement`) in the cache directory. Keeping
   the ECB's own document, not a format of atomos's, gives the rates held
   one reader and one fuzz target (`read_reference_rates`), and a reader
   meets the old rates or the new, never a part. A failure -- the network,
   a status, an answer that does not read -- keeps the rates held and is
   said to the journal with its cause; a held document that does not read
   is said by the fetcher as it finds it and set aside, so that the state
   is said once, as it changes, not at every run, and the next fetch keeps
   the ECB's in its place.

4. **What is answered.** `de.ts13.atomos.ExchangeRates.Rates() -> (date,
   newest, rates)`: the day the rates held are of (`YYYY-MM-DD`), whether
   they are the newest published by the machine's clock -- of the newest
   working day published or a later one, and of none after the day it is
   in Frankfurt; false where the fetcher has not fetched the newer yet,
   which a caller says beside the date -- and each currency's rate by its
   code, a decimal string as the ECB wrote it, exact to its last digit,
   never a binary float; `NotHeld` where none are held yet. A call is at
   most 1 KiB, `Rates` takes no parameter, and a connection ends 10 s
   after it began (the unit's `RuntimeMaxSec=15s` beyond it). An
   instance's name holds its caller's process and user (`Accept=yes`), so
   nothing of an instance reaches the journal below `Notice`
   (`LogLevelMax=notice`, which holds systemd's own lines of the unit
   too): a caller's fault -- a protocol broken, a connection ended early
   or past its 10 s -- is said at `Debug` and ends the instance well, so
   that no failed instance is said either; the service's own faults -- no
   cache directory, a wait on the socket that failed -- are said at
   `Error` and name no caller. Nothing is said for each request: a
   document held that does not read, which every caller meets until the
   fetcher sets it aside, is the fetcher's to say, once; the answerer
   answers `NotHeld` and says it at `Debug` alone. Every instance is
   collected, ended well or not (`CollectMode=inactive-or-failed`).

5. **Currencies by their form, the reader strict otherwise.** A currency
   passes as three capital letters (ISO 4217's form), never by a list, so
   that one the ECB adds costs nothing; the euro, which every rate is of,
   is refused as a currency of the list, and a currency given twice is
   refused. A rate is a positive decimal of at most 18 digits, no leading
   zero but the one before the point, no sign and no exponent. Each
   refusal names its line and column.

6. **The Calculator's part** -- its currency category and expressions
   reading this interface, the rates' date and the label "reference rates"
   shown, its profile declaring the socket and no network (R18.8) -- is
   M22.53's second half, carried by the brief that follows this one; the
   answers helper of the central search (M22.52) reads the same interface
   through its front.

## Threat model (STRIDE, per boundary)

- **The internet to the fetcher** (the one boundary that carries input
  from outside). *Spoofing:* TLS against the machine's trust store,
  `https_only`, no redirect. *Tampering:* the same; a document that does
  not read, or of an earlier day, is not kept. *Repudiation:* none to
  hold; the journal says what was kept. *Information disclosure:* the
  request is the same for every machine and carries nothing of a person;
  when it is made follows the calendar alone. *Denial of service:* 64 KiB
  read, 30 s, a oneshot under the baseline; a hostile answer at worst
  keeps the old rates. *Elevation:* no capability, a user of the moment,
  `MemoryDenyWriteExecute`, the system call filter; the reader is pure
  and fuzzed.
- **Every person's apps to the answerer.** *Spoofing:* nothing to spoof --
  every caller is answered the same rates. *Tampering:* the answerer
  writes nothing, by its code, and cannot: its unit holds the cache
  directory it shares with the fetcher read-only (`ReadOnlyPaths=`), so
  that a caller who took an answerer over cannot change the rates every
  other person is answered. That the entry holds against systemd's own
  mount of the cache directory only a boot shows: a QEMU claim whose
  breaker's write meets `EROFS` is a condition of the units' being carried
  (roadmap M22.53); where systemd drops the entry, the two runs become two
  accounts, the answerer's reading the fetcher's directory through a
  group. *Information disclosure:* it answers what is public and keeps
  nothing of who asked. *Denial of service:* a process per connection, 16
  at once, 4 of one user, 1 KiB a call, 10 s a connection: one user's
  callers cannot hold the others' answers up. *Elevation:* no network, no
  capability, the baseline.
- **The cache directory between them:** the shared user of the moment's
  alone (`0700`), written by the fetcher by replacement, read-only to the
  answerers, which read it with the same reader that checked it.

## Consequences

- One process holds the network right for the rates on a machine, and it
  takes no input from any person's processes; the Calculator and the
  central search's answers declare the socket and no network.
- An image with a desktop carries the four units and the program beside
  `atomos` once the desktop module installs them (with M22.61's and the
  Calculator's part); until then the program is `carried = false`.
- `www.ecb.europa.eu` is a host atomos reaches, never refused by the
  threat feeds -- named since 2026-12-25 by the service's policy in the
  one client's register, `atomos_https::policy::EXCHANGE_RATES`, which
  the threat protection reads (roadmap M3.239, M5.53); before, by
  `atomos_config::threats::REACHED` -- and the ECB's two XML namespaces
  are names, never fetched.

## Alternatives

- **The Calculator fetching for itself**, as Q-601 first had it: the
  network right in every person's app and a request at its use; F5
  replaced it.
- **One process that both fetches and serves**, as the forecast service
  does: the process every local caller reaches would hold the network,
  and the one that reads the internet's answer would take callers' input.
  Two runs of one program separate them at no cost; the forecasts need
  one, as a forecast is fetched for the cell a caller names.
- **A fetch when a caller asks and the rates are stale**, or a timer that
  fetches only where currencies were used in the last 30 days (research
  `central-search.md` §5): either makes whether, when and how fast the ECB
  is asked a trace of somebody's use, which decision 0206's amendment
  rules out; the saving is one request of 1.5 KB a working day.
- **A file the apps read directly**: a `DynamicUser`'s directories are
  readable by it alone, so the file would need an account of its own and
  a path every app's profile names, beside a protocol rule that puts a
  system service atomos defines on Varlink.
- **A long-running server with a thread per connection** (as the forecast
  service): systemd's `Accept=yes` bounds connections at once and per
  user, isolates each caller in a process of its own, and leaves no
  serving loop to write; a call costs a process's start, once per use of
  the currencies.
- **The time zone database's `Europe/Berlin`**: the rule is the EU's and
  fixed by law; reading it from the image's database would make the
  moment depend on a file the image may not carry.
- **The ECB's 90-day or full history files**: one day is what a
  conversion needs; the history is 50 times the size.
- **A timer on working days alone**, each hour from 16:20 in Frankfurt:
  a machine that missed the working day's starts -- asleep, off, away
  from a network -- would hold Friday's rates as stale until Monday
  afternoon; the hourly start costs a process's start and asks nothing
  where the newest are held.
- **`If-Modified-Since`**: the request is made only when a newer day is
  due, and the document is 1.5 KB; a condition would save nothing.

## Amendment (2026-12-26, block appproviders): the search's currencies by this interface alone

The central search's brief (roadmap M22.52, block appproviders) had the
Calculator's answers helper read the rates from "a published file". That
gives way to this decision: the rates reach the search as the Varlink
answer of `de.ts13.atomos.ExchangeRates` alone (point 6), which the
Calculator's front asks and hands its confined helper over the helper's
one channel; no file of rates is published for apps ("A file the apps
read directly" under Alternatives). The search's currencies wait for the
block exchangecalculator, which carries M22.53's Calculator part; the
coordinator ruled so on 2026-12-26, on the review of block appproviders.

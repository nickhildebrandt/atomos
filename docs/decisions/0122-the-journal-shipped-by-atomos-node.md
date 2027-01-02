# 0122 -- The journal shipped by atomos-node, from journald's own files

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-20: shipping as such,
mutual TLS, the internal CA's certificates, clients filtered and the
retention in the YAML by the owner's voice (F8 and the logging answers of
2026-12-20); the path through `atomos-node` by Q-366; how it is built the
builder's, within them · **Amends:** [0047](0047-k3s-and-the-cluster-stack.md)'s
"telemetry through the OpenTelemetry Collector" for the journal, as Q-366
did · **Paragraphs:** §3, §5, §7, §12f · [the module](../modules/telemetry.md),
roadmap M7.5 · **Amended by:** the owner's voice of 2026-12-22: journald seals nothing, and the
verifier this record names is gone; the shipper is the format's one reader
(see the amendment at the end);
[0324](0324-io-systemd-metrics-the-one-way-metrics-are-read.md), 2026-12-23
(the metrics over the same client, certificate and receiver); the
coordinator's ruling of 2026-12-27 on the review of the block otlpcompress
(§5: a 400 in no encoding of OTLP's is a fault of the path, its batch
passed over); the coordinator's brief leasequiet, 2027-01-01 (where a
person was stays on the machine, see the amendment at the end) · **Amended
2026-12-23**: journald removes nothing by age; `atomos-time retain-journal`
does ([decision 0295](0295-the-journal-kept-by-the-clock-as-set.md))

> **Reopened 2026-12-23** (Nick, voice, 07:20, D-20261223-0720-4): whether
> the newest systemd's own sealing seals the journal well enough is tested
> first (the block systemd263); atomos's own sealer is built only if it
> does not, and then in the most elegant form. Where this record says that
> atomos seals the journal itself (roadmap M4.123), that holds only on
> that condition.

## Context

Every machine keeps its journal, sealed where it has a pool (Q-439,
[decision 0095](0095-journal-verification-in-rust.md); *unsealed since
2026-12-22, see the amendment*). The owner decided
on 2026-12-20 that every machine also ships it: over mutual TLS, buffered on
disk, to VictoriaLogs and VictoriaMetrics, with certificates of the
project's own CA, clients filtered and the retention set in the YAML; a
machine of a VM set keeps a volatile journal and is shipped only. Q-366
(2026-12-12) had already folded telemetry into `atomos-node`, one agent per
device, over OTLP/HTTP with a buffer on disk, rather than the OpenTelemetry
Collector beside it.

What Debian offers was checked first (decision 0039): trixie packages
`victoria-metrics` 1.112.0 (VictoriaMetrics, vmagent, vmalert, vmauth,
vmbackup, vmctl, vmrestore), and neither VictoriaLogs nor the OpenTelemetry
Collector. `systemd-journal-upload` is packaged, and links libcurl over
GnuTLS, which has no hybrid key exchange (decision 0066); it also speaks
journald's export format to `systemd-journal-remote` only. journald's own
`ForwardToSocket=` sends each entry once, as it is written, to a socket
that has to be there: nothing waits for a receiver that is away.

## Decision

**`atomos-node ship-journal` reads journald's files where they lie and
sends their entries as OpenTelemetry's logs over HTTPS with mutual TLS;
the journal is the buffer.**

1. **One reader of the format.** journald's file format -- the header, the
   objects, their checks -- moves from the vault's verifier into
   `atomos_journal::file`, which both read through: the verifier over a
   whole file in memory, the shipper an object at a time by `pread`. No
   second reader of the format exists, and no `libsystemd` (no `unsafe`
   outside the two crates that may have it, §3) and no `journalctl` (no
   external command, §3).
2. **The journal is the buffer.** The shipper keeps a cursor: for each of
   journald's files, by the identity journald gave it (`file_id`), how many
   of its entries were shipped. It moves only past what was answered for
   good -- a batch taken, one called malformed, a single entry too large --
   or passed over: entries the selection keeps on the machine, and those of
   a file put away that never mend. It is written atomically (a new file, `fsync`, rename, the
   directory's `fsync`) into the unit's state directory, which shares the
   journal's fate -- on the pool where the journal is, in memory where it
   is. A receiver that is away costs nothing but the wait: the entries
   stay in journald's files, which journald rotates and removes by its own
   limits (`MaxRetentionSec`, `SystemMaxUse`) -- by age, since 2026-12-23,
   `atomos-time retain-journal` (amendment below). An entry journald removed
   before it was shipped is counted and said, at error, with its file; a
   file the cursor names is forgotten, and its loss said, only once two
   whole looks at the directory in a row miss it, as a listing made while
   journald renames a file may miss it (`readdir(3)`). A file opened again
   at the next look reads on from the entry array it was in, not from the
   chain's head.
3. **At least once, and named.** A batch taken whose cursor a crash kept
   from being written is sent again. Each record carries
   `log.record.uid`, the entry's sequence (`seqnum_id`) and number
   (`seqnum`), which an entry keeps when journald copies it from the
   volatile journal to the persistent one: a receiver knows a record sent
   twice for one. The shipper reads exactly one directory -- the
   persistent journal where the machine keeps one, after
   `systemd-journal-flush.service`, the volatile one otherwise -- so that
   no entry is read in both.
4. **OTLP/HTTP, written by hand.** The request is
   `ExportLogsServiceRequest` in protocol buffers' binary encoding, posted
   to `<receiver>/v1/logs` as `application/x-protobuf`: one resource (the
   machine: `host.name`, and `host.id`, its machine ID), one scope (the
   shipper and its version), the records. A dozen messages do not need
   `prost`'s code generator or `tonic`; the writer and the two readers (a
   request, for the tests' receiver, and an answer) are pure, bounded and
   fuzzed. An entry's `MESSAGE` is the body, its `PRIORITY` the severity
   (the logs data model's syslog mapping), its own time, where a client
   gave one, the time, and every other field an attribute by its own name.
5. **What an answer means.** 2xx moves the cursor (records the receiver
   says it refused are said); 400 answered in the request's own encoding,
   `application/x-protobuf`, as an OTLP/HTTP receiver answers, moves it
   too, as asking again cannot change "malformed", said at error -- a 400
   in anything else, such as a store's word that it cannot decode the
   request's content coding or the page a TLS front answers a certificate
   it does not take with, judges no record but is a fault of the path,
   said at error as one, and moves the cursor too, as OTLP/HTTP says of
   every 400, rather than the same bytes being sent for ever *(amended
   2026-12-27, the coordinator's ruling on the review of otlpcompress; it
   kept the cursor before)*; 413 halves the
   batch down to one entry, and one entry still too large is passed over,
   said; every other answer or none -- 401, 403 and 404 too, which a
   receiver set up wrongly answers -- keeps the cursor and asks again after
   a backoff from 1 s doubling to 300 s, each wait drawn between half and
   all of it. 429, 502, 503 and 504 are the answers whose `Retry-After`
   (OTLP/HTTP's "retryable" answers) is followed, up to 300 s and never
   sooner than the backoff says; a redirect is not followed, as the
   receiver is named once, in the project's file.
6. **Clients filtered, by the entry.** A person's entries -- one of an
   account systemd counts as a person's (UIDs 1000 to 60513: regular and
   `systemd-homed`'s), by the process (`_UID`) or the session's owner
   (`_SYSTEMD_OWNER_UID`), or a user service's (`_SYSTEMD_USER_UNIT`)
   whose account does not read; the manager systemd starts for a system's
   account, `nobody`'s or a greeter's, is the system's --
   leave the machine only from a warning up (`PRIORITY` 4 and lower);
   the system's leave in full. What a person did -- the programs they ran,
   what their desktop did -- stays in the machine's journal: data
   protection's minimisation (GDPR Art. 5(1)(c)) and what a works council
   asks of a system that could watch how people work. The line is drawn
   by the entry, not the machine, as atomos has no kinds of machine: a
   server where a person logs in keeps that person's lines as a laptop
   does. An entry is selected by its fields of up to 4 KiB -- the account,
   the unit, the priority, which journald never compresses -- before any
   larger field of it is read or unpacked; one it keeps costs those few
   kilobytes, however large its message. An entry with a small field the
   reader could not read may be a person's by that field, and counts as
   one: where the line cannot be drawn, it is drawn on the person's side.
   A round reads and unpacks 16 MiB at most -- what it passes over counted
   with what it ships, the first entry always read -- and the cursor moves
   after it; systemd is told the shipper is alive within a round too, so
   that no local user's flood of large, deduplicated fields stalls what the
   system ships, or lets the watchdog end the shipper and begin the same
   round again. A limit stated openly: the
   kernel's own lines and the audit records (`_TRANSPORT=kernel`,
   `audit`) carry no account of a session, so a line of the kernel's
   that names a person's program -- a crash, an out-of-memory kill, an
   audited call -- leaves the machine as the system's event it is.
7. **The machine's certificate from the project's CA.** The internal CA's
   root (§12f) issues, for each machine's certificate, a clients'
   intermediate (`pathlen:0`, extended key usage `clientAuth`, 365 days,
   Q-201), which issues the machine's certificate for `<machine>.<domain>`
   -- one intermediate per issuance, as the root's server certificates
   have theirs: a receiver trusts the root and takes only a chain whose
   every certificate allows `clientAuth`, so that no server's certificate
   passes. The build issues it as the
   derived vault entry `telemetry_<machine>` -- the chain and the key, in
   PEM -- and issues it anew within 30 days of its end; the keyring gives
   it to the unit as the credential `telemetry-client` (decision 0033).
   A root made anew makes every machine's certificate anew under it. The
   shipper says when the certificate ends as it starts, warns from 30
   days before its end -- when a build issues it anew -- and says it at
   error once it has passed: the receiver refuses it then, and the journal
   waits on the machine until the machine is built again.
   The receiver is checked against the machine's trust store, which holds
   the project's root beside Debian's authorities -- every machine of a
   project that names a receiver trusts the root, as every machine of one
   whose clock is served from the internal CA does (the `trust` module) --
   over the same OpenSSL client every atomos program speaks HTTPS with, its
   hybrid key exchange included (decision 0066).
   *Amended 2026-12-23* (archreview-r18 R18-21, strand F's F-3; how the
   receiver is checked is the builder's under this record's status line,
   the mutual TLS itself the owner's): the receiver is taken by the
   project's root alone, not by the machine's store. It is the project's
   own service under the project's CA (§12f), and the shipper sends it
   every machine's whole journal: a certificate any of Debian's
   authorities issued for the receiver's name, by mistake or by force,
   would otherwise be shown all of it. The shipper's settings name the
   file the `trust` module puts the root in, and its client trusts the
   certificates of that file and nothing else
   (`atomos_https::Client::trusting_only_presenting`); a receiver another
   authority certified is refused in the handshake. Debian's
   `ca-certificates` is no longer installed for the shipper. Ruled by the
   coordinator the same day, on the review's two questions: **no
   address** -- the project's CA excludes every IPv4 and IPv6 address in
   the root's and every intermediate's name constraints and issues for
   names under the domain alone (Q-365), so that a certificate one stolen
   intermediate signs for an address verifies nowhere, and `atomos
   validate` refuses a receiver named by an address; and **a receiver
   outside the domain** stays possible, with its authority named
   (`telemetry.authority`, the certificate in PEM): the shipper then
   trusts exactly that one, for exactly that host, and validation refuses
   such a receiver without it, and an authority beside a receiver under
   the domain.
8. **Configured once, for the project.** `telemetry.to` in the project's
   file names the receiver (`https://` only, a domain required -- and,
   since 2026-12-23, the receiver's name, never an address, with
   `telemetry.authority` beside a receiver outside the domain); every
   machine of the project whose vault opens at boot ships to it. A class's
   machines, and a machine whose vault waits for an installer that is not
   built, ship nothing, and the warning `unbuilt-telemetry` says so: their
   certificates come with the per-device certificates (M18.7, M18.10).
9. **A unit like every other.** `atomos-node-journal.service` runs as an
   account of its own, `atomos-node`, which owns the cursor's kept place
   ([decision 0094](0094-one-state-model.md)), in the group
   `systemd-journal` to read the files, the journal's directory read-only
   beside what the baseline lets every unit read, with the network and
   nothing else beyond the baseline;
   `Type=notify` with a watchdog of three minutes, started again after it
   failed or hung, and never given up. `systemd-analyze security` scores it
   1.7.

## Consequences

- The receiving side is not built with it, and the row says so: the
  stores, VictoriaLogs and VictoriaMetrics in k3s (M7.6, on M5.1), the
  Management Server's ingest (M9.23, M9.30), the per-device certificates
  (M18.7, M18.10) and the VM sets whose volatile journals are shipped only
  (M11.18). Until a receiver exists a machine with `telemetry.to` keeps
  asking, and its journal waits; nothing is lost but what journald itself
  removes.
- VictoriaLogs is not in Debian: per decision 0039 and the container rules
  it runs as a pinned image from scratch in k3s (M7.6). Its open-source
  edition, like vmauth's, verifies no client certificate (`-mtls` is an
  Enterprise flag): M7.6 needs a front that terminates mutual TLS -- the
  project's root trusted, only a chain allowing `clientAuth` taken -- and
  hands VictoriaLogs plain HTTP on the node's own network -- a design
  point of M7.6, not built here.
- Retention lives in the stores and so in M7.6, set from the YAML's
  `retention:` block; what a machine keeps is journald's, set by the
  journal module.
- Pod logs and metrics, the rest of Q-366's telemetry, are later parts of
  `atomos-node` over the same client, certificate and receiver.

  > **Amended 2026-12-23** ([decision 0324](0324-io-systemd-metrics-the-one-way-metrics-are-read.md),
  > roadmap M7.2): the metrics are built -- `atomos-node ship-metrics`,
  > a unit of its own as the journal shipper's account, reads every
  > provider of `io.systemd.Metrics` the configuration installs and sends
  > `ExportMetricsServiceRequest`s to the receiver's `/v1/metrics` over the
  > same client and certificate, the readings the receiver has not taken
  > kept on disk (`/var/lib/atomos-node-metrics`, 64 MiB at the most, the
  > oldest dropped and said). Pod logs remain a later part.
- A crash between a batch taken and its cursor written sends that batch
  twice; `log.record.uid` lets the receiver tell.
- Tested: the reader against journald's fixtures and journalctl (an
  oracle), fuzzed (`read_journal_entries`, `read_shipper_state`, `read_otlp_request`,
  `read_otlp_answer`); the OTLP writer against Debian's `protoc`, Google's
  own protobuf runtime, over opentelemetry-proto's schema at v1.12.0
  pinned by SHA-256 (an oracle: every request decoded field by field,
  encoded again to the same bytes, read without a schema to the same
  numbers); a round's cost against a person's flood of large fields; one
  entry's fields read to one bound -- the small fields read first and the
  large ones after them, each item charged at least its object's header --
  at the bound and a byte past it, and a property that the bytes read of a
  file never pass it; the unit's `MemoryMax=` derived from that bound and
  measured over the largest rounds (amended 2026-12-23, archreview-r18
  R18-21); the rounds against a receiver of the test's that asks every
  client for a certificate, goes away and comes back -- every entry
  arrives once, and a shipper without the project's certificate, with
  another project's or with a server's is refused; the CA's client
  certificate against `openssl verify -purpose sslclient` (an oracle).

## Amendments

### 2026-12-22: the copy shipped, with the journal not sealed

The owner switched journald's sealing off on 2026-12-22 (Q-439 as amended;
[decision 0095](0095-journal-verification-in-rust.md)'s amendment records
why), and a machine's journal is not tamper-evident until atomos seals it
itself (roadmap M4.123). Shipping stays as decided here, and what it ships
is unchanged. The verifier of point 1 went with the sealing:
`atomos_journal::file` is read by the shipper alone, and its fuzz target
`read_journal_entries` stays.

Until M4.123, the receiver's copy is the evidence to read first where a
machine's own journal is in doubt: what the receiver took before a break-in
is out of the reach of whoever became root on the machine. What was still
waiting in journald's files -- the journal being the buffer, point 2 -- is
not: it reaches the receiver as the machine's root left it.

### 2026-12-23: removed by age by the time service's retention

Since [decision 0295](0295-the-journal-kept-by-the-clock-as-set.md),
journald removes nothing by age (`MaxRetentionSec=0`): `atomos-time
retain-journal` removes an archived file once its newest entry has passed
`journal.keep`, dated by the clock as the time service set it, hourly, and
says each file it removes in the journal; journald still removes the
oldest files by size (`SystemMaxUse=`). So where the shipper says an entry
was removed before it was shipped, the cause is in the retention's lines
(`journalctl -u atomos-time-retain-journal`) or in journald's size, not in
`journald.conf`'s age. An entry is removed no earlier than its days by the
clock as the time service set it, so a receiver away for less than
`journal.keep` loses nothing to age -- except where 0295 says otherwise: a
machine that serves time judges by the stamps, and a file that cannot be
read goes by the moment its name says.

### 2027-01-01: where a person was stays on the machine

A machine that learns networks -- an address handed to it by a network's
DHCP or a provider's session, or a desktop session from which a person
joins networks nobody named (`Config::learns_networks`); never a machine
that provides a network other than a WireGuard tunnel alone, a router, by
a way out on a wire, which keeps what the project configured (the
coordinator's ruling on leasequiet's review, 2027-01-01), though a
router's way out by a WLAN it joins is learnt as a laptop's is: it goes
where the router is carried (the coordinator's ruling 2, 17:56) -- runs
programs that manage them in another's words: NetworkManager and
`wpa_supplicant` write the name of a joined WLAN, its access point's
address, a lease's address, its router and its name servers into their own
text, at every level. Point 3's line by the person's account does not
catch them: they run as the system's accounts. On such a machine the build
names their units and the names they say their lines as in the shipper's
settings (`withheld`, `withheld_identifiers`, from the one list of the
programs that manage networks,
`atomos_config::withheld::NETWORK_PROGRAMS`) -- a line NetworkManager
writes as it ends carries its name alone -- and no line of theirs leaves
it, at any level, nor a line with a small field that could not be read,
which could have named one (REQ-OBSERVE-394; [decision
0160](0160-three-retention-classes.md): a person's data is in no log that
leaves; the coordinator's brief leasequiet, 2027-01-01). atomos's own
Network Manager, on no image but the test world's until M21.27, is listed
as atomos's and its lines are not withheld: its texts say no address, what
it learnt standing in fields of their own, classed as a person's
(D-20261231-0708; the block foldtrainb4p3's mend, on cut 8), and that is
sound once the shipper refuses such fields (the block personalstays). Nor
does a line of the kernel's below a warning leave such a machine
(`withheld_kernel learnt`): its wireless stack says each access point's
address at `info`, in its own text, with no field that tells such a line
apart, and a driver may say one in its own words; by priority, not by the
text, the coordinator ruled on leasequiet's measurement (2027-01-01). A
warning or worse still leaves, but not a martian line, which names a
visited network's addresses, nor a line of the firewall's in the kernel's
log (`withheld_firewall`, by the words they begin with), which says a
packet's addresses and its frame's header as a martian line does, nor a
crash record systemd-pstore keeps, which holds the crashed boot's kernel
log: the shipper says once that one lies on the machine, without its text
(the coordinator, 2027-01-01, 14:30). The security events' shipper
withholds nothing. A machine whose every address the project wrote learns
nothing a person's place could be read from, and withholds nothing.

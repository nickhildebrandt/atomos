# telemetry

## Summary

Every machine of a project that names a receiver keeps its journal and ships
it there as well: OpenTelemetry's logs over HTTPS with mutual TLS, by
`atomos-node ship-journal`, the agent every machine runs (Q-366,
[decision 0122](../decisions/0122-the-journal-shipped-by-atomos-node.md)).
The journal itself is the buffer: the program reads journald's own files
where they lie and keeps a cursor -- how many entries of each file were
shipped -- which moves only once the receiver took them. A receiver that is
away misses nothing journald still keeps.

```text
  journald                    atomos-node ship-journal             the receiver
  /var/log/journal/<id>/  -->  read by the one reader     -- OTLP/HTTP, mTLS -->  /v1/logs
  (or /run/log/journal)       of the format; selection;       the machine's
                              cursor kept after a 2xx          certificate shown
```

What the build writes for it:

- **Its settings**, `/etc/atomos/telemetry`, by the program's own writer: the
  receiver, the file of the one authority the receiver is taken by -- the
  project's root, which the [`trust`](trust.md) module puts there, for a
  receiver under the project's domain, under the key `root`; for one outside
  it, the authority the project names, `telemetry.authority`, written to
  `/etc/atomos/telemetry-authority.pem`, under the key `authority` -- the
  coding each request is sent in, `coding`: Zstandard to the project's own
  stores, which each store's release decodes -- the build refuses where one
  does not (VictoriaMetrics v1.158.0 and VictoriaLogs v1.40.0, read in their
  source) -- gzip, the one coding every receiver of OTLP's takes, to one
  outside the domain (measurement 0455) -- and the directory journald keeps the
  journal in -- on the pool where the machine keeps it there, in memory
  otherwise -- and, on a machine that learns its networks, the units and the
  program names whose lines stay on it, `withheld` and `withheld_identifiers`,
  `withheld_kernel learnt` for the kernel's lines below a warning, its martian
  lines and its crash records, and `withheld_firewall` for the words the
  firewall's lines in the kernel's log begin with (below) -- in the journal's
  settings alone. Names only. A line ends at its line feed alone, as the writer
  ends it, and a line that holds a control character -- a carriage return among
  them -- is refused there, so that the program never reads an address other
  than the build wrote it.
- **Its unit**, `atomos-node-journal.service`, through
  [`systemd-unit`](systemd-unit.md): an account of its own, `atomos-node`, in
  the journal's group, the journal's directory read-only beside what the
  baseline lets every unit read, the internet,
  its cursor in a state directory that shares the journal's fate (kept on the
  pool where the journal is, decision 0094), started once journald moved what
  it kept in memory to the pool and once the keyring answers -- never after
  `network-online.target`, which the boot would wait for with it: without a
  way out the receiver takes no batch, asked again after the backoff, five
  minutes at most; its memory held to what one round holds at its largest
  and what coding its request holds beside it (`MemoryMax=`, below).
- **The keyring's table** for it, `/etc/atomos/credentials.d/telemetry`: the
  credential `telemetry-client` is the machine's own entry of the project's
  vault, `telemetry_<machine>` -- its certificate, the chain above it and its
  key -- and nothing else is given it.
- **Debian's libraries**: OpenSSL, Zstandard and XZ (journald compresses a
  long field with one of them), and zlib, whose gzip a receiver outside the
  project's domain is sent, on every machine, as the program is.

The program is one atomos ships beside `atomos-keyring`, put into the image
with the vault it needs -- beside the `atomos` binary in a release, or in the
directory `atomos build --programs` names ([the CLI](../../manual/src/reference/commands.md)).

### The machine's status

On **every machine** -- whatever its project names -- the same program
judges the machine and says what it found: `atomos-node serve-status`
([decision 0302](../decisions/0302-what-a-machine-says-of-itself.md),
roadmap M17.45). It reads what any account may read -- the time service's
record, the root file system's room, the power supplies -- and judges each
reading by its check of the runtime catalogue alone, once a minute, as
soon as the time service writes its record, and when root asks; a
warning or a fault raises a finding in the journal (`finding-raised`),
cleared there as it is fine again (`finding-cleared`), and said on its
item, with the moment it was raised, to whoever sees that item. No
history: the journal is that. A power supply's change waits for the next
round: the kernel announces it only on the host's network, which the
agent, on none, never joins.

```text
  /run/atomos-time/status, /, /sys/class/power_supply
            |                                    de.ts13.atomos.Status (Varlink)
            v                                    Get, Subscribe, Check
  atomos-node serve-status  <--  /run/atomos-node/de.ts13.atomos.Status  <--  root, anyone
  (a user of the moment, no capability,         (systemd's socket, 0666)
   no network; a minute's round)
```

- **Its unit**, `atomos-node-status.service`, started at boot, and its
  socket, `atomos-node-status.socket`, systemd's from `sockets.target` on:
  a stream for Varlink's messages, every user's to connect to. A call made
  while the agent is not running waits in the socket's queue.
- **Each caller its tier**, by the user the kernel names for its
  connection: root's user root, every other anyone. Every verdict is
  anyone's; a value is told only to its tier -- the item table's -- and
  never written to a connection below it.
- **A check is root's.** `Check` evaluates anew for root, at most once in
  ten seconds; anyone else is answered the last evaluation, with its
  moment, at once. The agent starts nothing for it: starting what is due
  of the root oneshots and the claims runner over systemd's D-Bus, and
  waiting for them before `Check` is asked, is `run0 atomos status
  --check`'s (roadmap M17.53).
- **Bounded.** 16 connections of one user, 64 of all users but root, a
  call of 4096 bytes at most, 1 MiB not read by a subscriber; past a bound
  the connection is ended and said.

### The machine's metrics

Where the machine runs a program of atomos's that has metrics -- the
velocity brake's, on a machine that receives pushes; the firewall's
reputation sets', on one that loads them -- `atomos-node ship-metrics`
ships them to the same receiver's `/v1/metrics`, as OpenTelemetry's
metrics, over the same client and certificate
([decision 0324](../decisions/0324-io-systemd-metrics-the-one-way-metrics-are-read.md),
roadmap M7.2):

```text
  /run/systemd/report/de.ts13.atomos.Brake      --Describe, List-->  atomos-node ship-metrics  -- OTLP/HTTP, mTLS -->  /v1/metrics
  /run/systemd/report/de.ts13.atomos.FeedsSets      (Varlink,        every minute, twice that      the machine's
   each an instance per connection             io.systemd.       on the battery; a buffer      certificate shown
                                               Metrics)          on disk while it is away
```

- **One way, systemd's.** Each program is a provider of
  `io.systemd.Metrics`, as systemd's own are: a socket at
  `/run/systemd/report/<interface>` (`Accept=yes`, the shipper's account's
  alone, mode 0600) whose service answers the one connection it is handed
  and ends. Each provider is declared once
  (`atomos_config::schema::telemetry::PROVIDERS`): the module writes its
  socket and its service from that declaration, and the settings name its
  interface on a line `sources`, where the shipper connects -- never a scan
  of the directory.
- **One clock.** The shipper reads every provider at once, each in its own
  thread within 10 s, every minute, twice that on the battery; a provider
  keeps no timer of its own. A reading of the brake's provider, its
  instance started in its sandbox, takes about 83 ms on a booted machine
  (the QEMU test below, 2026-12-23).
- **Never a silent gap.** A provider that does not answer in its time is
  said once, at warning, and every reading carries
  `de.ts13.atomos.Node.SourceAnswered{source=<interface>}` -- 1 or 0 -- so the
  receiver sees the gap; one whose replies are no reading is said once, at
  error, and nothing of it is shipped. A reading is bounded: 64 KiB a reply,
  4 MiB in all, 16384 metrics; every name under its provider's interface
  and every field's name checked.
- **The mapping**: a counter a cumulative monotonic sum, a gauge a gauge, a
  string a gauge of 1 with the attribute `value`, a histogram -- three
  counter families on the interface, `<name>.Bucket{le}`, `.Count` and
  `.Sum`, read as one -- a cumulative histogram of its explicit bounds; the
  metric's object and fields its attributes; its unit the UCUM spelling of
  what the family measures, where that is known (the interface carries no
  unit: a family read has none until the table of names, M7.57, gives it
  one); each provider a resource named by its interface (`service.name`),
  which carries neither the machine nor its site -- the ingest sets them
  from the certificate. A program that runs in a pod, with no socket of
  systemd's to answer at, renders the same families as Prometheus's text
  through `atomos_metrics::text` for the plane's scraper, each family the
  same series the mapping makes of it (decision 0324 as amended on
  2026-12-27).
- **The buffer.** A reading the receiver does not take is kept in
  `atomos-node-metrics.service`'s state directory,
  `/var/lib/atomos-node-metrics`, beside the journal's fate, up to 64 MiB;
  the oldest dropped beyond it, which is said once and counted when the
  receiver is back.
- **Experimental in systemd 263.** The interface is built against tag
  `v263` (commit `43cffb16`), its description pinned in
  `crates/atomos-metrics/data/io.systemd.Metrics.varlink`; until systemd 263
  is in the images the reader is held against replies shaped from PID1's
  source, not against a running systemd.

## Parameters

The block is the project file's
([And shipped to the project's receiver](../schema/README.md#and-shipped-to-the-projects-receiver)):

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `telemetry.to` | `https://` URL | required in the block | The receiver: its host -- a name, never an address -- its port where it is not 443, a path where it is under one; `/v1/logs` follows it |
| `telemetry.authority` | a certificate, PEM | none: the receiver is under the project's domain | The authority that certifies a receiver outside the project's domain, the one the shipper takes it by for its host alone; refused beside a receiver under the domain, required for one outside it |
| `telemetry.security` | a block | none: the journal's receiver is sent every security event already | The [security receiver](#the-security-receiver), a SIEM, sent the security events alone |
| `telemetry.security.to` | `https://` URL | required in the block | Its address, as `telemetry.to`; never the journal's receiver again |
| `telemetry.security.authority` | a certificate, PEM | none: the receiver is under the project's domain | As `telemetry.authority`, for the security receiver |

Decided here and not offered:

- **Every machine of the project ships**, as each keeps its journal: a server
  is no different from a desk.
- **A person's entries leave the machine only from a warning up.** An entry of
  an account systemd counts as a person's (UIDs 1000 to 60513) -- its
  processes, its session, its own services -- is shipped at `PRIORITY` 4 or
  lower; the system's entries
  are shipped in full. What a person ran stays on the machine -- data
  protection's minimisation, and what a works council asks of a system that
  could watch how people work. An entry is selected by its small fields --
  its account, its unit, its priority -- before anything larger of it is
  read: a person's line kept on the machine costs a few kilobytes of
  reading, however large its message. One with a small field that could
  not be read counts as a person's: that field could have said so. The kernel's own
  lines and the audit records carry no session's account, so one that
  names a person's program -- a crash, an out-of-memory kill -- is shipped
  as the system's event it is.
- **Where a person was stays on the machine.** On a machine that learns
  networks -- an address handed to it by a network's DHCP or a provider's
  session, or a desktop from which a person joins networks nobody named; never
  a machine that provides a network other than a WireGuard tunnel alone, a
  router, by a way out on a wire, which keeps what the project configured (the
  coordinator's ruling of 2027-01-01 on leasequiet's review), though a router's
  way out by a WLAN it joins, a travel router's, is learnt (ruling 2, 17:56) --
  no line of a program that manages its networks in another's words leaves it,
  at any level: NetworkManager and `wpa_supplicant` say the name of a joined
  WLAN, its access point's address, a lease's address, its router and its name
  servers in their own text, which tells where the machine, and the person with
  it, was (decision 0160). The build names their units and the names they say
  their lines as in the shipper's settings (`withheld`,
  `withheld_identifiers`), from the one list of the programs that manage
  networks -- a line NetworkManager writes as it ends carries its name alone; a
  line with a small field that could not be read stays too. What atomos's own
  Network Manager says -- on no image but the test world's until M21.27 --
  leaves as any entry of atomos's does; that is sound as its texts say no
  address -- what it learnt stands in fields classed as a person's
  (foldtrainb4p3's mend, on cut 8) -- once the shipper refuses such fields,
  which the block personalstays brings. A machine whose every address the
  project wrote withholds nothing. Nor do the kernel's lines below a warning
  leave a machine that learns networks (`withheld_kernel learnt`): its wireless
  stack says the address of each access point it authenticates with, associates
  with and leaves at `info`, in its own text and with no field that tells such
  a line apart, and a driver may say one in words of its own -- so by priority,
  not by the text (the coordinator, 2027-01-01). A warning or worse from the
  kernel -- a crash, a failing disk -- still leaves, but not its martian lines
  (`martian source ... on dev ...` and the frame's `ll header:`), which name a
  visited network's addresses, nor the firewall's lines in its log
  (`withheld_firewall`, by the words they begin with,
  `atomos_config::filtering::FIREWALL_SAID`: `atomos-forged`, `atomos-blocked`,
  `atomos-in-the-clear`), which say a packet's addresses and its frame's
  link-layer header at a warning as a martian line does -- how many there were
  the firewall's named counters keep --, nor the crash records systemd-pstore
  keeps of it, which hold the crashed boot's kernel log at every level: the
  shipper says once that one lies on the machine, without a word of it (the
  coordinator, 2027-01-01, 14:30). On a machine whose networks the project
  wrote or runs all of these leave as before. The security events' shipper
  withholds nothing: an event of its table is said by the services that act.
- **At least once.** A batch the receiver took whose cursor a crash kept from
  being written is sent again; each record carries `log.record.uid`, the
  entry's sequence and number, so a receiver knows it for one.
- **A round reads 16 MiB at most** (twice what a request carries), what it
  passes over counted with what it ships, and the cursor moves after each:
  a journal long behind, or one a person filled with what nobody ships, is
  read a round at a time, and systemd is told the shipper is alive within
  a round too. No local user can stall what the system ships.
- **The certificate's end is said** as the shipper starts, warned of from
  30 days before it (when a build issues it anew), and said at error once
  it has passed.
- **The receiver's answers**: 2xx moves the cursor, and so does a 400 in
  the request's encoding, protocol buffers (said at error), and so does a
  400 in anything else, such as a store's word that it cannot decode the
  request or a TLS front's page, said at error as a fault of the path,
  since the same bytes sent again would meet it again (decision 0122 §5,
  amended 2026-12-27); 413 halves the batch, down to one entry, and
  one entry still too large is passed over, said; every other answer, or
  none, keeps the cursor and asks again after a wait that doubles from 1 s
  to 5 min, or the `Retry-After` of a 429, 502, 503 or 504 where that is
  longer. A redirect is not followed.
- **HTTPS only, the receiver taken by one authority alone**: the shipper
  sends it every machine's whole journal -- so no other authority the
  machine's store holds, Debian's among them, is asked: a certificate one
  of them issued for the receiver's name, by mistake or by force, is
  refused (decision 0122, item 7, amended 2026-12-23). Under the project's
  domain the receiver is the project's own service, certified by the
  project's CA (§12f), and that authority is the project's root; outside
  it, the authority the project names for it, for its host alone. The
  receiver under the domain is asked as atomos's machines ask each other,
  `SecP384r1MLKEM1024` alone; one outside it as every server that is not
  atomos's, `SecP384r1MLKEM1024:*X25519MLKEM768`, as its declared exception
  allows where the project names one for its host ([decision
  0066](../decisions/0066-post-quantum-key-exchange.md) as amended on
  2026-12-28). Never an
  address: the project's CA excludes every address in its name
  constraints, so that a certificate a stolen intermediate signs for one
  verifies nowhere, and `atomos validate` refuses a receiver named by one.
  The machine shows
  the certificate the project's CA issued it, which the build issues anew
  within 30 days of its end.
- **One entry read to a bound, whatever the file says**: an object larger
  than 16 MiB is not read, nor more than 64 MiB of one entry's fields --
  one budget for the small fields the selection reads first and the large
  ones read where the entry leaves, each item charged at least the 16 bytes
  of its object's header and each field not read the words said of it, so
  that an entry that names one field again and again is read to the bound
  and the rest said in one line. A small field past what is left is said
  unread, so that the selection draws the line on the person's side.
- **Its memory held** to 352 MiB (`MemoryMax=`,
  `atomos_node::program::MEMORY`): what one round holds at its largest --
  fewer than 16 MiB of fields before its last entry and 64 MiB of that one, as
  entries and again as the request's records, each field's bookkeeping less
  than four times the least a field is charged -- what coding its request
  holds beside it, 16 MiB (`atomos_node::program::CODED`: the coded copy in a
  buffer sized once, and the encoder's state), and the program's own; measured
  at 181 to 270 MiB over the largest rounds of large, small and unpacked
  fields, with a scripted receiver in the process, and a request of noise at
  its 8 MiB bound coded at 12.0 MiB beside it for Zstandard and 8.6 MiB for
  gzip. Not in the bound: the entry array each open file keeps, at most 16 MiB
  each and as many as there are files, some kilobytes each in the files
  journald writes.
- **What the stores keep, and for how long**, is the receiver's: retention
  lives with VictoriaLogs (roadmap M7.6).

## The security receiver

Every entry the machine ships that is a **security event** carries its class
of the Open Cybersecurity Schema Framework, OCSF 1.10.0, as attributes of
its record beside the entry's own fields -- `ocsf.class_uid`,
`ocsf.activity_id`, `ocsf.type_uid`, `ocsf.severity_id`, `ocsf.status_id`,
`ocsf.time`, `ocsf.metadata.*` and the class's own, such as
`ocsf.user.name` -- numbers as OTLP integers, so that a SIEM reads the class
without a parser of atomos's words ([decision
0356](../decisions/0356-security-events-classed-by-ocsf-over-otlp.md),
roadmap M7.55). Which entries those are is one table of data,
`atomos_node::security::TABLE`, keyed by the entry's `MESSAGE_ID` and the
system unit journald says wrote it:

| Message | Said by | OCSF class | Activity | Status | Attributes from its fields |
| --- | --- | --- | --- | --- | --- |
| systemd's `SESSION_START` | `systemd-logind.service` | Authentication (3002) | Logon (1) | Success | `user.name` (`USER_ID`), `session.uid` (`SESSION_ID`) |
| systemd's `SESSION_STOP` | `systemd-logind.service` | Authentication (3002) | Logoff (2) | Success | the same |
| [`login-authenticated`](../warnings/journal/README.md#login-authenticated) | `atomos-login.service` | Authentication (3002) | Logon (1) | Success | `user.name` (`ATOMOS_LOGIN_ACCOUNT`) |
| [`login-guess-failed`](../warnings/journal/README.md#login-guess-failed) | `atomos-login.service` | Authentication (3002) | Logon (1) | Failure | `user.name`, `status_detail` (`ATOMOS_LOGIN_STATUS`, PAM's verdict) |
| [`login-refused`](../warnings/journal/README.md#login-refused) | `atomos-login.service` | Authentication (3002) | Logon (1) | Failure | the same |
| [`login-failed-closed`](../warnings/journal/README.md#login-failed-closed) | `atomos-login.service` | Authentication (3002) | Logon (1) | Failure | the same |

Every row names the machine as the endpoint the event is to,
`dst_endpoint.hostname` from journald's `_HOSTNAME`, which OCSF's
Authentication asks of every event. logind's rows are said on every
machine; the login daemon's match nothing until its unit runs (roadmap
M22.16). A containment level (M5.127), an intrusion detected (M5.78) and
a finding of the machine's checks (M7.16) are security events no atomos
program says yet: each adds its catalogue message and its row -- of OCSF's
Detection, Compliance or Vulnerability Finding -- as it lands.

The unit is journald's word, never the entry's: any process can write any
`MESSAGE_ID`, a person's program too, but only journald writes
`_SYSTEMD_UNIT`, from the sender's cgroup. A person who forges a logon in
their own session's journal sends a SIEM nothing. The severity is the
entry's priority, by the one pairing of the journal's priorities with
OCSF's severities (`atomos_journal::Priority::ocsf_severity`), which the
[scan's](../build/scan.md) findings are rated by too. A test holds every row to OCSF's own published
schema, pinned by hash.

A project that runs a SIEM of its own names it as the **security
receiver**, in the words the journal's receiver is named in:

```yaml
# atomos.project.yaml
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
networks:
  - name: lan
    range: 192.168.10.0/24
    internet: none
machines:
  - name: gw01
    instances: one
telemetry:
  to: https://telemetry.office.example.com:4318
  security:
    to: https://siem.office.example.com:4318
```

Every machine that ships its journal then sends that receiver its security
events alone, by `atomos-node ship-security` in a unit of its own,
`atomos-node-security.service`: the same program, account, certificate and
mutual TLS, its settings `/etc/atomos/telemetry-security` (and
`/etc/atomos/telemetry-security-authority.pem` outside the domain), its
cursor `security-cursor` beside the journal's in the one state directory --
so that a receiver that is away holds back nothing the other takes. It
runs under its own AppArmor profile, enforced, compiled from its manifest
and its trace: a unit that came after the rule that a new unit brings its
own profile (D-20261230-0038-3), it has no row of the hardening claims'
debt, and its profile is loaded at the machine's start by the one loader
of every enforced profile (D-20261230-1133). What it reads of its own its
manifest says (`ReadOnlyPaths=`): its settings, which it cannot start
without, and its receiver's authority, passed over with systemd's `-`
where the project names none -- as the journal's shipper says its own; its
lookup of its receiver's name the trace holds, taken by the AppArmor QEMU
test's shipping machine
(`a_shipping_machine_s_profiles_load_in_its_guest_and_its_shippers_keep_to_the_trace`),
and the breaker
`the_security_shipper_s_enforced_profile_refuses_it_a_file_outside_its_own`
shows a process under its profile refused the journal shipper's settings
beside its own, the kernel's record read. The journal's shipper keeps
its row of that debt until M4.9's profiles. A person's own lines keep the
floor the journal's receiver keeps them to.
OTLP is the one wire (the owner's answer Q6 (a)): a SIEM that reads syslog
or another format takes OTLP through the OpenTelemetry Collector on its own
side.

The security receiver keeps what it is sent by its own rules, beyond the
project's `retention`: the held finding
[`receiver-outside-retention`](../warnings/receiver-outside-retention.md)
names it and the security evidence's period (decision 0160) until the
project acknowledges it with why. The journal's receiver is the project's
own stores, which keep by `retention` (decision 0122, roadmap M7.6).

## Prerequisites

- **Declares** [`system-file`](system-file.md), [`systemd-unit`](systemd-unit.md),
  [`apt`](apt.md) and [`account`](account.md).
- **Needs** the project's `domain` -- the machine's certificate is for
  `<machine>.<domain>` -- and a vault that opens at boot, which the keyring
  gives the certificate from.
- **Nothing** without a `telemetry` block, or on a class's machine: the
  warning [`unbuilt-telemetry`](../warnings/unbuilt-telemetry.md) says so, and
  per-device certificates end it (roadmap M18.7, M18.10).
- **The program alone** on a machine that observes a network kept apart
  ([`networks`](networks.md#isolation-leaks-found-at-run-time),
  `atomos-node observe-isolation`) and ships no journal: the image holds
  `atomos-node`, and nothing of this module's is written. Its settings and
  unit are the networks module's.

## Declared ports

None. The program answers nothing: it asks the receiver, and the firewall
lets out what the machine starts.

## Hardening

- **Its own unit under the baseline**: an account of its own, no capability,
  the file system read-only but its state directory and the journal's
  directory read-only, no privilege to gain. `systemd-analyze security`
  scores it 1.7, the journal in memory and on a pool alike; it is held under
  2.0 (`hardening:confined/atomos-node-journal.service`).
- **The key on no disk.** systemd asks the keyring for the credential as the
  unit starts, into its own credential directory, in memory; OpenSSL holds the
  key from then on, and wipes it when it goes.
- **The journal read, never written**: in `systemd-journal`'s group, the
  directory read-only.
- **Every receiver checked, by one authority alone**: no switch turns the
  check off, and no certificate is accepted that the project's CA -- or,
  outside its domain, the receiver's named authority -- did not issue: not
  one of an authority the machine's store holds besides.
- **Each metrics provider in a sandbox of its own**: an instance for each
  reading, as the account its declaration names (the brake's as root, as
  `atomos-update` is; the sets' as the feeds' account), no network -- the
  connection is handed in --, of `/run` what it reads alone, read-only, a
  minute at the most; its socket the shipper's account's alone.
  each unit, the metrics shipper's too, held under the exposure ceiling
  the unit builder derives from its directives and writes into it.
- **Its memory bounded**: one entry's fields to 64 MiB whatever a forged
  file says, and the unit to `MemoryMax=` above it, so that a journal file
  whoever was root wrote cannot take the machine's memory.

## Cut to atomos

**Checked:** 2026-12-20

A program of atomos's own, so the cut is what it was written to: OTLP/HTTP's
logs (`ExportLogsServiceRequest` in protocol buffers' binary encoding, the
specification's "Failures" and "Throttling"), the logs data model's syslog
severity mapping, and journald's file format as systemd documents it
(`JOURNAL_FILE_FORMAT`).

| For | Decision | Why |
| --- | --- | --- |
| Security | The machine's certificate a credential the keyring gives the unit | No file on the machine holds the key, and no other unit can ask for it |
| Security | A person's entries only from a warning up | What people do stays on the machine; what is wrong with it leaves |
| Security | On a machine that learns networks -- never a router, a machine that provides a network other than a WireGuard tunnel alone, by a way out on a wire --, no line of NetworkManager's or `wpa_supplicant`'s, at any level, and none of the kernel's below a warning, no martian line, no line of the firewall's and no crash record | Their text names the networks a person joined and the leases they were handed: where the person was |
| Security | The receiver taken by one authority alone -- the project's root, or the one the project names for a receiver outside its domain -- not the machine's store; never by an address | A certificate any other authority issued for the receiver's name would be shown every machine's journal, and one a stolen intermediate signed for an address would too |
| Stability | One entry's fields read to one bound, each item charged its header; the unit's memory held to a round's at its largest | A forged file's entry naming a field a million times reads 64 MiB, not gigabytes, and the shipper stays within its ceiling |
| Stability | The journal is the buffer, the cursor written atomically and moved only past what was answered or passed over: a 2xx, a 400, a single entry too large, entries the selection keeps or that never mend | Nothing is lost while the receiver is away, and nothing is kept twice on the machine |
| Stability | A round bound to what it reads, those passed over counted; systemd told within it | A person's flood of what nobody ships cannot stall the system's lines, nor the watchdog end the shipper |
| Stability | A file the cursor names forgotten only when two looks in a row miss it | A file journald renames while the directory is listed is neither said lost nor shipped again |
| Stability | The cursor shares the journal's fate | A kept journal is not shipped again at every start, and a fresh one is not skipped |
| Stability | 401, 403 and 404 asked again, not given up | A receiver set up wrongly is mended; what it missed meanwhile still arrives |
| Speed | Woken by inotify on the journal's directory, then a second's wait | A burst of lines goes as one request; nothing runs while nothing is said |
| Speed | Read by `pread`, an object at a time; the entry array of the last entry read kept, its place across looks | A file of hundreds of megabytes is not read into memory, nor its chain of arrays followed from the head at each look |

## Tests

**The program** (`crates/atomos-node`): the journal reader against the
testkit's journald fixtures and, as an oracle, against a real journald in a
namespace of its own and `journalctl -o export` -- compact and 64-bit files,
Zstandard and XZ unpacked, and an entry with a field compressed with LZ4,
which nothing here unpacks, shipped without that field and said; the OTLP
writer against Debian's `protoc`, Google's own protobuf runtime, over
opentelemetry-proto's schema pinned by hash (an oracle: decoded field by
field, encoded again to the same bytes, read without a schema to the same
numbers); a round's cost against a person's flood of large fields; one
entry's fields read to the bound and a byte past it, an entry naming one
small field again and again, and a property over generated entries of every
kind of field that the bytes read of the file never pass the bound (measured
by the file, apart from the reader's own count); a round at its largest held
under the unit's ceiling, each of four kinds of field in a process of its
own; the receiver taken by the project's root and one another authority
certified for the same name refused; a receiver outside the domain taken by
the authority the project names, written where the settings name it; the readers fuzzed (`read_journal_entries`, `read_otlp_request`,
`read_otlp_answer`, `read_shipper_state`); every answer of a receiver and what
it means; and the rounds end to end against a receiver of the test's on the
loopback that asks every client for a certificate: every entry arrives once
though the receiver went away and answered 503, and a shipper without the
project's certificate, with another project's or with a server's is refused.

**The metrics** (`crates/atomos-metrics`, `crates/atomos-node`): names and
labels checked by construction (the reserved names, systemd's grammar, the
longest); every family written as `Describe` and `List` replies reads back
as it was (a property), and any replies are refused or read again the same
(a property); replies shaped from systemd v263's PID1 source read; each
bound a reply past it; the interface description held to the pinned v263
fixture; a provider absent, silent, ending half way or too large told
apart; the record a program keeps fuzzed (`read_metrics_record`); the OTLP
metrics against `protoc` over opentelemetry-proto v1.12.0, as the logs are;
and `atomos-node`'s sampler end to end (`tests/sampled.rs`) against the
receiver that asks for a certificate, goes away and comes back -- every
sample arrives, in order -- and refuses a shipper without the project's
certificate.

**Mechanism (L1).** `crates/atomos-modules/tests/telemetry.rs`:

| Assertion | Why it is there |
| --- | --- |
| The settings the build writes are what the program's own reader reads | One format, both sides |
| The unit runs the program, reads the journal's directory, keeps its cursor beside it, is given the credential, is watched, and is held to its memory | What it needs, and only where it needs it |
| The cursor is kept on the pool where the journal is, and in memory where it is | The cursor shares the journal's fate |
| The keyring's table gives the unit the machine's own entry and nothing else, root's alone | The one secret, to the one unit |
| The libraries the program links are installed | What `linked.rs` reads from its ELF |
| A machine that ships nothing has none of it; a step without what it names is refused | Nothing without the block |

**Derived claims**, asked on the running machine:

| Claim | Level | What is asked |
| --- | --- | --- |
| `telemetry:reads/to` | L3 | What the shipper says it ships to as it starts, in its journal: the receiver `telemetry.to` names |
| `telemetry:authority` | L2 | Where the receiver is outside the project's domain: the file the settings name holds the authority the project names, as it names it |
| `telemetry:given` | L3 | The unit holds a certificate in its credential directory -- which only the keyring can have given it |
| `telemetry:reads/security-to`, `telemetry:security-given`, `telemetry:security-authority` | L3, L3, L2 | The same of `atomos-node-security.service`, where the project names a security receiver |
| `hardening:confined/atomos-node-journal.service`, `hardening:running/atomos-node-journal.service` | L3 | It runs, under its ceiling -- and `atomos-node-security.service` alike, where it is written |

**Booted** (`crates/atomos-cli/tests/qemu/shipping.rs`,
`a_machine_ships_its_journal_and_metrics_and_loses_no_line_while_its_receiver_is_away`):
a machine of a project whose receiver is the harness's, on the host, named
by its name under the project's domain and certified by the project's CA
for that name -- the test image names it at the host for the shipper's unit
alone (`/usr/lib/atomos/test-world/hosts`), as a guest on QEMU's user
network has no resolver that knows the project's names. First the receiver
asks for another project's certificates and refuses the machine's, taking
nothing; then it shows the test world's certificate -- an authority the
test image's drop-in puts where the shipper's OpenSSL would look -- and
admits the project's clients, and the shipper ends the handshake, sending
nothing; then it shows the project's certificate again, asks for the
project's on the same port and takes the journal from its first entry; then
it goes away for 40 s while the machine writes on (its cable pulled for 3
s), and comes back. The machine's journal, read back as root, is held to
what arrived: every entry the shipper's own selection lets leave the
machine taken exactly once, none it keeps, none the journal does not hold.
And where the machine was stays on it (REQ-OBSERVE-394): it joins a WLAN
the test stands for, as `atomos test` stands for one -- an access point on
a simulated radio beside the machine's, bridged to a wire the test gives
it, on which QEMU's DHCP stands for a network of its own, `10.213.47.0/24`
--, named `Leasequiet Harbour Cafe`. Read from the journal the machine
hands out by the harness's port, no shell, the test image's own daemon's
lines aside (it answers the claims and stands for the access point; no
image that ships carries it), its lines name the WLAN's name, its access
point's address and the lease there, and its lease and router on its wire,
each of which the selection that withholds nothing -- the breaker -- would
send; no line names the WLAN's router or name server. Once the receiver has
taken the journal past the last of them, no record taken names any of them,
nor the WLAN's router or name server, but sshd's lines of a login on the
wire, which the block personalstays keeps. Measured on atomos-build5 on a
WLAN (2027-01-02): booted after 83.4 s, 30 lines of the machine's journal
naming where it was, each kept on it; the journal caught up 13.8 s after
the receiver came back, 1059 entries taken, 874 kept on the machine,
300.3 s for the test. Measured on the build VM before the machine joined a
WLAN (2026-12-20): refused 9.5 s after QEMU started, booted after 69 s, the
journal caught up 18 s after the receiver came back, 1381 entries taken,
164.8 s for the test. With the receiver taken by one authority alone and
named by its name (atomos-build11, 2026-12-23, on the code of index tree
`3a1a444b6723`; what changed after it -- the check of a named authority and
its claim -- concerns a receiver outside the domain, which this test does
not name): refused 17.0 s after QEMU started, the world's receiver refused
twice within 2.0 s and nothing sent to it, booted after 93.5 s, caught up
9.5 s after the receiver came back, 1386 entries taken, 232.6 s for the
test.

Then the machine's metrics (roadmap M7.2): the brake's families
(`LedgerEntries`, `ClockAnchored`, `Enforced` among them) taken by the same
receiver at `/v1/metrics`, each reading saying the brake answered; twenty
readings of the brake's provider by `varlinkctl` as root, each an instance
in its sandbox, timed beside twenty calls of journald, which runs already;
then the breaker -- the brake's socket stopped and its name made a link to
PID1's `/run/systemd/userdb/io.systemd.DynamicUser`, which speaks Varlink
but no `io.systemd.Metrics` -- said by the shipper at error, every reading
after it saying the brake did not answer, and none of them carrying the
brake. Measured on atomos-build13 (2026-12-23): a reading of the provider
90 ms on average against journald's 6.5 ms, `varlinkctl`'s start in both;
the breaker found 21.9 s after it was made; booted after 115.8 s, 1408
entries taken, 265.4 s for the test.

**Booted, with a security receiver** (`crates/atomos-cli/tests/qemu/shipping.rs`,
`a_machine_sends_its_security_receiver_a_logon_classed_by_ocsf_and_nothing_else`):
the same project naming a security receiver beside the journal's -- a
second receiver of the harness's, under its own name in the project's
domain, certified by the project's CA -- its finding
`receiver-outside-retention` acknowledged. Both shipper units run under
their ceilings; root logs in over ssh and logind says the session's start.
The security receiver takes it as an OCSF Authentication logon of root's
(`ocsf.class_uid` 3002, `ocsf.activity_id` 1, `ocsf.user.name` root) and
nothing else: every record it takes is of the class, and named by an entry
the journal's receiver took too, which is held to the journal as above.
Measured on atomos-build2 (2026-12-24, on the code of this block): the
SIEM took root's logon 0.5 s after the login, 8 events in all (the
sessions' starts and ends of the test's logins), each taken by the
journal's receiver as well; 1392 entries taken by the journal's receiver,
none kept on the machine; 145.6 s for the test.

## Pitfalls

**The receiver must ask for the project's certificates.** VictoriaLogs' and
vmauth's open-source editions verify no client certificate; the front that
terminates mutual TLS is roadmap M7.6's.

**A receiver away longer than the journal is kept loses what journald
removed.** The shipper says how many entries of which file, at error;
The security evidence's period of the project's `retention` and journald's
size bound decide how long it can wait.

**A class's machines ship nothing yet**: their certificates come with the
per-device certificates.

## Example

```yaml
# atomos.project.yaml
name: office
organisation: Example Organisation
title: The office's machines
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
networks:
  - name: lan
    range: 192.168.10.0/24
    internet: none
machines:
  - name: gw01
    instances: one
telemetry:
  to: https://telemetry.office.example.com:4318
```

```yaml
# gw01.atomos.yaml
networks:
  - network: lan
    socket: pci-0000:00:10.0
    tagged: false
    address: 192.168.10.2
vault:
  unlock: passphrase
```

The build issues `gw01`'s certificate into the project's vault as
`telemetry_gw01` and the keyring gives it to the shipper at every start.

## See also

- [journal](journal.md) -- what the machine keeps, and for how long
- [keyring](keyring.md) -- what gives the shipper its certificate
- [systemd-unit](systemd-unit.md) -- the baseline its unit is written under
- [decision 0122](../decisions/0122-the-journal-shipped-by-atomos-node.md) -- the design, and what it is held to

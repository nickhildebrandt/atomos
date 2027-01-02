# time

## Summary

The clock. Every machine keeps time from servers that prove who they are:
over NTS (RFC 8915), which proves with TLS who answered, from the servers
of five operators -- PTB's, Netnod's and BEV's, the national time
services of Germany, Sweden and Austria, TimeNL's, which carry the
Netherlands' legal time, and Cloudflare's
([Q-150](../QUESTIONS.md#settled), decision 0207 as amended 2026-12-25
and 2026-12-31).

**One keeper on every machine, and a server where networks are served.**
Every machine keeps its clock with the time service, `atomos-time`,
atomos's own ([decision 0207](../decisions/0207-the-time-service.md)). A
machine that runs a network (`role: provider`) keeps it the same way and
also serves it there, with a fourth process of the same program,
`atomos-time serve`, because the DHCP option [`kea`](kea.md) hands out
says "the clock is here", and something has to be there -- unless the
network's `without` leaves its time out (roadmap M3.172,
[networks](networks.md#the-services-of-a-network-one-by-one)); then neither
the server nor the option is there. Its names cannot be left out without
it: the clock is asked for by the name the resolver answers.

It matters more than it sounds. A network of machines that disagree about
the time is one where every certificate is arguable, every log is
unorderable and every token expires at a moment nobody agrees on -- a
fault with a dozen symptoms and no obvious cause. And a clock anybody on
the path can set is worse: set back, it makes an expired or revoked
certificate valid again.

| File | Written where | What it says |
| --- | --- | --- |
| `/etc/atomos/time.yaml` | Every machine | The time service's file, written by the program's own writer and read back by its reader before the image has it: the clocks of the machines that run its networks first, `nearby`, then the project's servers, each once; on a virtual machine `hypervisor: kvm`; and `epoch`, the image's date ([Q-277](../QUESTIONS.md#settled)), before which the clock is never set |
| `/usr/lib/clock-epoch` | Every machine | Empty; its modification time is the image's date, which the packed image gives it: systemd's PID 1 starts no clock earlier ([Q-244](../QUESTIONS.md#settled), [below](#the-clock-at-start)) |
| `/var/lib/systemd/timesync/` | Every machine | The directory, the synchronising account's, `0755`, the last time the clock was known synchronised is kept in -- systemd's place and form ([below](#the-clock-at-start)) |
| `atomos-time-steer.socket`, `atomos-time-steer.service` | Every machine | The **steerer**, the one process that sets the clock, holding `CAP_SYS_TIME` and nothing else, with no network, the one process that reads and writes the TPM's record of the latest time the machine vouches for ([below](#the-clock-at-start)), started by its socket and again after a failure, keeping what it granted this boot in `/run/atomos-time-steer/granted` before the grant takes effect -- so that a steerer started again grants nothing a second time --, under an account of its own, `atomos-time-steer`, whose number the journal's retention takes its records by (decision 0295). The socket, `/run/atomos-time/steer`, is a sequential-packet one, `0600` and owned by the time service's account, which alone may ask it. The steerer answers at once, so an answer later than a second is a steerer gone -- except a connection's first, which waits for the steerer's start as well and is given ten seconds |
| `atomos-time.service` | Every machine | The **synchronising process**, under the account `atomos-time`, with no capability at all and the internet its one reach. It asks the servers, counts agreement per operator, hands the steerer what to do, and says what it knows over its interface ([below](#the-interface); it wrote it to `/run/atomos-time/status` until 2026-12-30); on a virtual machine it reads the hypervisor's clock, `/dev/ptp_kvm` ([below](#a-virtual-machine)). A check of the boot's assessment (Q-383) |
| `atomos-time.socket` | Every machine | The time service's **interface**, `de.ts13.atomos.Time`: a stream socket, `/run/atomos-time/de.ts13.atomos.Time` (`ListenStream=`), `0666`, which systemd listens on from the start of the boot and hands the synchronising process as its standard input, starting it at the first connection ([below](#the-interface)) |
| `atomos-time-wait.service` | Every machine anything can set the clock of: a server it reaches, or its hypervisor's (`settable`) | The **waiter**, which provides `time-sync.target` once the time service says the clock is set (`atomos-time wait`, three minutes at most, over the time service's interface; the kernel's word until 2026-12-30), as `systemd.special(7)` has a provider do it; where nothing can set the clock there is none, as a wait that can only run out would hold the target, and every calendar timer behind it, back at every boot. Only what is ordered after the target waits for it: it has none of systemd's default dependencies, as `systemd-time-wait-sync.service` has none, so `multi-user.target` is not held back; and a wait whose time ran out -- a machine offline at its start -- is said and no failure of the unit's (`SuccessExitStatus=3`, the status `atomos-time wait` ends with then, apart from every failure), which a boot's assessment would count against the version that runs; a wait that failed -- killed, or crashed -- is started again (`Restart=on-failure`), as it grants nothing |
| `atomos-time-synchronised.service`, `atomos-time-synchronised.target` | Every machine | The **target of the clock synchronised**, reached only once the time service says the clock synchronised, however late that is, and reached once a start, as a target stays active: its waiter, `atomos-time wait` with no overall bound over the interface -- each step of it with its deadline: its connection, the service's first answer, each read -- ends well there alone, past holdover and past `unsettable`, and its success starts the target (`OnSuccess=`). The waiter is up once executed (`Type=exec`), so no job of the boot waits for it; a socket away -- stopped, or not there yet -- ends nothing: it says once that the time service is away, waits for the socket's directory to change, and says once that it is back, two lines for the whole of it; started again where it failed for real (`Restart=on-failure`, after a wait that grows from a second to a minute, never given up), and after the interface's socket without wanting it, so that a start of its own never starts a socket somebody stopped; killed at a stop (`KillSignal=SIGKILL`), so that a stop -- the machine's among them -- is no success and reaches nothing; the waiter's account and walls. What is to happen once the clock is set, whenever it is set, is wanted by it: the minimum's raise of the [updates](updates.md) module, which a clock later than its wait leaves outstanding ([measurement 0415](../measurements/0415-a-raise-the-clock-starts-later.md)). Unlike `time-sync.target`, which the waiter lets be reached once its wait runs out; on every machine, as a clock judged unsettable from the configuration may still be set. The time service gains no right to start units for it. **Amended 2026-12-30** (timeinterface, D-20261224-1329-4; [decision 0207](../decisions/0207-the-time-service.md), *The target of the clock synchronised*): until then a path unit, `atomos-time-synchronised.path`, enabled for `paths.target`, watched the mark `/run/atomos-time/synchronised` the synchronising process made as its quorum and the kernel said so (`PathExists=`) and started the target -- a second way of telling the clock's state beside the interface, which the owner's decision leaves one |
| `atomos-time-serve.socket` | A machine that runs a network | For each address it serves on -- each `provider` network's own address, and a router pair's shared one ([decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md)) -- a datagram socket on 123 and, where it serves NTS, a stream socket on 4460, bound by systemd whether the machine holds the address yet or not (`FreeBind=yes`), open to the served networks alone |
| `atomos-time-serve.service` | The same | The **server**, `atomos-time serve`, under an account of its own, `atomos-time-serve`, with no capability and no network of its own: it answers on the sockets it is handed ([below](#the-server)) |
| `/etc/atomos/credentials.d/atomos-time-serve` | A machine that serves NTS | The [keyring](../boot/atomos-keyring.md)'s table, `0600`: `issue atomos-time-serve.service nts.pem nts.key ca_issuing_<machine> <names>`, a certificate for the machine's names under the domain and its key, issued at every start of the server from the machine's own issuing intermediate, which the project's CA root issued at the build (Q-485) |

It installs `ca-certificates`, the authorities NTS checks a certificate
against, and `publicsuffix`, the list an operator is told by: a server's
registrable domain is its operator. The list's path is
`/usr/share/publicsuffix/public_suffix_list.dat`
(`atomos_publicsuffix::LIST`); on an image whose base is laid from the
recipes the base line's libpsl recipe lays it there from its signed
release, the list the library compiles in (D-20261229-0227, [the
recipes](../build/recipes.md#a-file-of-the-release-an-install-does-not-lay)).
`atomos-time wait` is how a unit that
judges by the clock asks the time service whether it is set -- the
updater's among them ([updates](updates.md)), which asks through the same
client in its own process. `atomos-time trusted` is how what destroys by
the clock -- the [backup](backup.md)'s thinning -- asks for the time it
may take: the time in seconds where the time service's clock keeps time
by the rule the server answers by (below), `6` and the time where the
clock jumped ahead in this boot, and `5` and nothing where no time is
trusted or the service says nothing, each but the first said at the
warning level. The interface carries what that needs ([below](#the-interface)),
said by the synchronising process alone: this boot's last trusted moment,
the wall clock and `CLOCK_BOOTTIME` read together (`trusted`), and whether
the clock has since run ahead of the time since the boot by more than its
own steering moves it -- the slew limit, 500 ppm of that time, and a
second (`jumped`). A jump holds for the boot, and is said once as it is
found; the synchronising process leaves both in its runtime directory for
a process of its own started again in the boot, and nobody else's, so the
next boot judges anew, and a machine that was off for weeks has jumped
nowhere (amended 2026-12-30: the status record carried both until then). A clock set back as far behind its last trusted
moment is no trusted time either (`5`; the coordinator's ruling of
2026-12-27): it would date and age by a moment before the true one -- set
back a day an hour after the last trusted moment, a snapshot taken then
would look a day older than it is -- so it only ever thins less; the
steerer, which only slews once the clock is set, never brings it back within
the boot. The program's command line names the
role a unit runs -- `synchronise`, `steer`, `serve [RECORD]`, `wait
SECONDS`, `status`, `trusted`, `check [FILE]` and `retain-journal DAYS
KEEPER DIRECTORY... [--optional=DIRECTORY]...` -- and is read by its tree as
every program of atomos reads its own, GNU's way: it answers `--help` and
`--version`, and refuses any other word with status 2.
And on every machine the [journal](journal.md) module runs `atomos-time
retain-journal` hourly, which keeps the journal for `retention.security_evidence` days by
the clock as the steerer set it: the steerer's own entries of its steps,
the catalogue's `clock-stepped` with the step in its field
`ATOMOS_STEP_NANOSECONDS`, date what journald stamped before them
([decision 0295](../decisions/0295-the-journal-kept-by-the-clock-as-set.md)).
An entry is a record only where it came from the steerer's unit by
journald's native protocol and from its account's number, which journald
takes from the socket's own credentials: any process may say an entry of
the records' message, and the unit alone is no proof. Those entries are a
record the retention reads, so it finds them by their message's identity
(`MESSAGE_ID`, judged by `atomos_journal::identity` as every reader of an
entry's identity judges it; a record's field comes only by the native
protocol, so that is the one form a record has) and reads the field,
never their words
(`atomos_time::record`, [decision
0256](../decisions/0256-one-standard-of-logging-and-diagnosis.md)); each
run says how the running boot's clock was set. Where the clock is
not set, the retention holds the journal and warns, never removing by the
stamps.

chrony kept every machine's clock until decision 0207: from 2026-12-20
the time service kept that of every machine that served no time, and from
2026-12-22 (roadmap M5.155) every machine's, chrony gone from every image
and every test -- what it cost is measurements
[0038](../measurements/0038-time.md) and
[0065](../measurements/0065-what-nts-costs.md), records of their day.

### The interface

Programs learn the clock's state through the time service's interface,
never through a file (the owner, 2026-12-24, D-20261224-1329-4; amended
2026-12-30, the lane timeinterface: until then the synchronising process
wrote a status record, `/run/atomos-time/status`, by the crate
`atomos-time-record`, and kept the markers `synchronised` and
`unsettable` beside it, which the waiters were woken by):
`de.ts13.atomos.Time`, on atomos's own Varlink ([decision
0136](../decisions/0136-varlink-synchronous-for-the-network-manager-s-model.md)),
which `varlinkctl introspect /run/atomos-time/de.ts13.atomos.Time` shows.
`Status` says the synchronisation now -- how the clock stands (`unset`,
`synchronised`, `holdover`, or `unsettable` with why), how far off it is
thought and how surely, what a server of it says (RFC 5905 section 7.3),
each source's part, and this boot's last trusted moment and whether its
clock jumped since -- and `Watch`, called with more, says it at once
and again at each change. `synchronised` is the quorum met and the
kernel's mark set with a maximum error of a second at most; `unsettable`,
that nothing the machine reaches can set its clock, so that a waiter ends
at once. Every program asks it through its one client
(`atomos-time-interface`): `atomos-time status` prints it one fact a line;
`atomos-time trusted` judges by it; `atomos-time serve` follows it;
`atomos-time wait SECONDS` follows it until it is synchronised or
unsettable, or its time is up -- and `atomos-time wait` with no bound
until it is synchronised alone, waiting out a socket away by its
directory's changes and saying so once each way -- and follows a service
started again on a new connection; the updater's check of the minimum
version waits by the same client. A bounded wait waits out a socket away
too, within its time, as it waits for the clock (the raise of the
minimum, five minutes, as before the interface). A service that cannot be
reached by the end of a wait, or gives no answer within the client's
bound of 10 seconds, is an error of its own -- `atomos-time wait` ends
with 255, never with 0 or 3, so that a unit that waits in its
`ExecCondition=` fails rather than skip (REQ-TIME-200) -- and never the
clock set; every wait has its deadline, the one with no bound at each
of its steps.

The socket is systemd's (`atomos-time.socket`) and outlives the process:
a program that starts before the time service -- a waiter, ordered after
the socket alone -- connects all the same, its question starts the
service, and it is answered once the service has started. Nothing polls.
Anyone on the machine may ask -- nothing the interface says is secret,
and no method changes anything. The synchronising process has no accept
loop of its own: it takes its connections through atomos-serving's one
core ([decision 0381](../decisions/0381-atomos-reactor-the-one-i-o-engine.md)),
which counts each by the user the kernel names ([decision
0216](../decisions/0216-a-peer-s-identity-by-its-pidfd.md)): eight at most
of one account's, the people of the machine (user IDs from 1000 on, but
not systemd's dynamic users, which the waiters run as) together half of
the 64 it holds, the other half a reserve for the system's own callers,
so that no person crowds them out; a call longer than 4 KiB, or a
watcher more than four replies behind, is cut off, and the synchronising
process never waits on a caller -- nor turns without an event where the
kernel has no descriptor left to hand it a connection by: the core pauses
its accepting by its one backoff, the connections held served meanwhile.

### The server

`atomos-time serve` holds what the other three never see -- the key of the
certificate its key exchange presents, and the keys its cookies are sealed
under -- and can move no clock: the synchronising process, which parses
what the internet sends, holds neither, and the server, which parses what a
served network sends, holds no capability. It binds nothing: systemd binds
its sockets and hands them over (`LISTEN_FDS`); it tells a datagram socket
from a stream socket by the socket's own type (`SO_TYPE`), and as each is
bound to one address, an answer leaves from the address it was asked at.

**What it answers with** is what the time service knows, followed over
its interface ([above](#the-interface), `Watch`; amended 2026-12-30: the
status record `/run/atomos-time/status`, read again at most once a second
where its file changed, before): what a server says of its clock by RFC
5905 section 7.3 -- the stratum it answers with (one more than its
source's, sixteen while the clock is not synchronised), the reference ID
of the source followed, the root delay and the root dispersion -- a
bound, five of the estimate's standard deviations, as a client of
`atomos-time` reads a server's (decision 0153) -- the moment of the update
and the leap second announced, said again at each round of the
synchronising process. `serve` adds to the root dispersion the dispersion
since the update, at PHI, 15 parts per million; the root dispersion said
holds the offset still to be slewed, so a clock found far off after it was
set reads as far off as it is. While it holds no synchronisation -- none
said yet, the service stopped with its socket, or no answer within the
client's bound -- and where the one it holds says the clock is not
synchronised, puts the root distance past RFC 5905's MAXDIST of 1 second,
was taken more than 2048 seconds ago -- twice the longest the synchroniser
waits between two rounds, so that a live one is never taken for a dead
one -- or more than a second ahead of the clock, as one taken before the
clock was set back is, which would otherwise never grow old, it answers
with the alarm: leap indicator
3, stratum 0 on the wire and the kiss code `INIT` (section 7.4), which no
client takes the time from. A router never serves a clock it does not know
set.

**NTS (RFC 8915)**, its key exchange on 4460 and its time on 123:

- the key exchange's TLS is OpenSSL's, through `atomos_cryptography::tls`:
  TLS 1.3 alone; the key agreed in the two hybrids of the serving profile,
  `SecP384r1MLKEM1024:X25519MLKEM768`, in one tuple -- a client that sent
  the X25519MLKEM768 share alone is served with it and never sent back for
  another, one that asks for SecP384r1MLKEM1024 gets it -- and a client
  that offers no hybrid refused, unless the project's declared exception
  for the server's name (`cryptographic_exceptions`, `served:`) lets it in,
  in X25519, P-384 or P-256 after the hybrids (exception EX-8; [decision
  0066](../decisions/0066-post-quantum-key-exchange.md) as amended on
  2026-12-28); `ntske/1`
  required by ALPN -- a client that offers other protocols gets the fatal
  `no_application_protocol` alert (RFC 7301 section 3.2), and one that
  offers none, with which OpenSSL completes the handshake as RFC 7301
  allows, is closed at once;
- the request read by section 4.1: Next Protocol Negotiation, critical,
  naming NTPv4; the AEAD algorithms, of which the first of the client's
  that the server has is agreed -- `AEAD_AES_SIV_CMAC_256`, which section
  5.1 makes mandatory, or `AEAD_AES_SIV_CMAC_512`; an unrecognised
  critical record answered with Error 0, a malformed request with Error 1
  -- End of Message or Next Protocol Negotiation without its critical bit
  among it; Server and Port Negotiation records read and passed over, as
  the time is served on the address asked. The answer: NTPv4, the
  algorithm, eight cookies (section 4.1.6) and End of Message; to a request
  of no algorithm the server has, NTPv4, an empty AEAD Algorithm
  Negotiation record and End of Message (section 4.1.5), and no keys;
- **cookies sealed under a rotated key set** (section 6, its recommended
  form): the key's identifier, a nonce of 16 bytes, and the algorithm and
  both session keys sealed under the key with `AEAD_AES_SIV_CMAC_512`, the
  identifier its associated data, padded to whole four-byte words as an
  extension field carries them (RFC 7822). A key of 64 bytes is made every
  24 hours, timed by the monotonic clock, from the cryptography library's
  randomness; the newest eight are kept, so a cookie opens for a week
  after its key was replaced, and one older is answered with the negative
  acknowledgement (`NTSN`), after which its client agrees keys again. Key
  identifiers count up from a random start. The set lives in the process
  alone and is never written: a restart, or a router pair's failover to
  the member that holds a set of its own, costs each client one key
  exchange, as section 6 allows;
- a time request with an NTS cookie is opened with the cookie's keys, its
  authenticator verified with the client-to-server key, and answered
  sealed under the server-to-client key, its one unique identifier back --
  the one it carries in the clear (section 5.7); a request with none, more
  than one, or one inside the seal is dropped -- and one fresh cookie for
  the cookie and each placeholder it carried: eight at most, as many as a
  client keeps, and as many as the request's length has room for, counted
  before any is sealed. One whose cookie or authenticator does not open is
  answered with `NTSN`. Every answer passes one bound -- one longer than
  its request is dropped -- so the server amplifies nothing (section 5.7);
- a machine without a certificate -- one whose instance has no domain --
  is handed NTP's datagram sockets alone and no credentials, and
  reads none: it answers NTP plain, and a request over NTS with `NTSN`, as
  no cookie opens under keys no key exchange handed out -- which tells a
  client holding cookies of an earlier run to agree keys anew at once;
- a machine not updated for ninety days, whose issuing intermediate has
  ended ([decision 0392](../decisions/0392-a-machine-s-issuing-intermediate-held-in-its-vault-for-ninety-days.md)),
  is given no certificate, as the keyring issues none and says every day
  as critical that the intermediate ended: started with its certificate
  not given, it serves as one whose vault did not open (Q-499) -- NTP
  plain, a request over NTS with `NTSN`, and the key exchange refused at
  once, so that a client falls back to plain NTP at once rather than when
  it gives up waiting. A certificate given that cannot be served ends the
  server with a failure, never served plain.

**Plain NTP beside it** (Q-263): a request of mode 3 without NTS's fields
is answered as RFC 5905 answers it, unauthenticated, in its own version, 4
or 3, and no longer than the request -- for the devices of a served
network that speak no NTS. atomos's own machines never ask so (Q-243).
Anything that is no client's request -- another mode, the control and
private modes 6 and 7, a packet cut short, NTS's fields in a shape no
client sends -- is dropped unanswered. Every refusal is said to the
journal, each kind at most once a minute, with the count passed over.

**The reference ID, and one departure from RFC 5905.** An answer names the
source the machine follows by its reference ID (section 7.3): an IPv4
address itself; of an IPv6 address, the RFC takes the first four bytes of
its MD5, and atomos the first four of its SHA-256, MD5 being computed in
atomos for CHAP's response alone (decision 0207). The value is opaque and
compared for loop detection alone: atomos's client drops an answer whose
reference ID is that of the address it asked from -- a server that
follows this machine -- and between atomos's machines that holds for both
families. Only a loop between a foreign IPv6 server and an atomos one goes
unseen, and atomos serves its own networks and follows operators'
servers, never a machine it serves.

### The clock at start

systemd's PID 1 advances the clock, as it starts, to the latest of its own
build's date and the modification times of `/usr/lib/clock-epoch` and
`/var/lib/systemd/timesync/clock` (systemd(1), *System clock epoch*) --
in the initrd and right after it switched root, while atomos's `/var` is
still the writable layer in memory and no pool is imported
([decision 0094](../decisions/0094-one-state-model.md)). So:

- **`/usr/lib/clock-epoch` is the image's date** (Q-244's `clock-epoch`):
  PID 1 never starts the clock before it, in the initrd and after it alike.
- **`/var/lib/systemd/timesync/clock` is the last authenticated time**,
  systemd-timesyncd's file in its form: an empty file whose modification
  time is the time. `synchronise` touches it while the clock is
  synchronised -- set from sources that met the quorum, and the kernel's
  maximum error a second at most -- every hour (as Debian's `fake-hwclock`
  saves a clockless machine's time; never more often than timesyncd's
  `SaveIntervalSec=` minute, decision 0207), and once more as it stops
  (`SIGTERM`), and only with a time within the image's dates. On a pool
  each save is a transaction group of its own, some 30 writes of the
  pool's disk: saved every minute, it was the one writer of a machine at
  rest ([measurement 0577](../measurements/0577-what-writes-a-resting-pool.md)).
  The hour is the wall clock's, which runs on while the machine sleeps, so
  the first round after a sleep saves it; a clock set back since the last
  save is saved again once a minute of the boot's clock (`CLOCK_BOOTTIME`)
  has passed since it, never sooner; a power cut costs the next boot
  an hour at most of the time the machine was last up, of a floor its
  first authenticated time steps from. While synchronised the service
  still reads the kernel's word on the clock every minute, which writes
  nothing to the pool. It is a place of the
  state model that nothing waits for ([`storage`](storage.md)): a dataset
  of its own, `<pool>/atomos-timesync`, where the machine has a pool,
  reached by `ReadWritePaths=-` with no `StateDirectory=`, so that a pool
  that did not import leaves the file in memory and never the machine
  without its clock; in memory where there is no pool, which the build
  says and does not warn of.
- **The saved time is applied by the time service**, as timesyncd applies
  it, since PID 1 never finds it: `synchronise`, before its first key
  exchange, asks the steerer to **raise** the clock to it -- forward only,
  where the clock is a second or more behind, at most once a boot, only
  before the clock is set, only to a time within the image's dates. A
  raise is not the boot's one step and leaves the clock marked
  unsynchronised: the first authenticated time still steps it once.
- **The clock never falls behind the latest time the machine vouches
  for** ([decision 0207](../decisions/0207-the-time-service.md), amended
  2026-12-29 and 2026-12-30): once the clock is set, the quorum holds and
  the kernel marks it synchronised, and the steerer has held it so itself
  an hour of the boot's time since its last step, the mark seen at every
  request -- a day after a step more than a day past where the boot
  began, so that a synchronising process taken over that steps the clock
  years ahead must hold it a day; and a time ahead the quorum corrects
  minutes later is not kept -- and the time lies within the boot's cap
  (where the hold began, the boot's time since and the most the steerer
  slews in it; beyond, refused and said once), the steerer writes the
  time it reads into the TPM's record beside the
  minimum version (`NvIndex::Vouched`, [decision
  0094](../decisions/0094-one-state-model.md)), at most once a day --
  some 3,650 writes in ten years of a true clock, the minimum counter's
  order, and some 5,500 at the very worst, as every write raises the
  record by a day and none past the image's horizon. As
  it starts, the steerer reads the record and takes it as the clock's
  floor: no step and no raise lands before it, an unset clock is raised to
  the later of it and the saved time, and the synchronising process judges
  certificates by it while the clock is not set, so a server's key retired
  before that time sets no clock back. No TPM, or none of the record, is
  said, and the image's date alone bounds the clock; a record past the
  image's horizon is said and not taken. Root lowers a time ahead by an
  operator's fault: `atomos-time vouched` prints the record,
  `atomos-time vouched forget` writes nought, and the next start takes the
  image's date again -- the way each refused key exchange of an unset
  clock with such a floor names, beside the floor it was judged at. Root
  signs in over SSH by key, which judges no time. The synchronising
  process never reaches the TPM.

- **The first step comes at the first answers.** A source counts from its
  first answer, its offset as uncertain as half its round trip -- within
  which an NTP measurement lies of the true offset, however unevenly the
  delay falls on the two ways (RFC 5905 section 8) -- so that the
  selection's quarter of a second holds a path of up to 200 ms; and every
  estimate is taken at the latest moment any source was measured at, a
  starting source's frequency as uncertain as the filter's own start
  ([decision 0153](../decisions/0153-the-network-time-protocol-adopted-from-ntp-proto.md),
  item 6; M5.197). Upstream's forms took no source over some 15 ms until
  its eighth sample, and none at all, over any path, where an answer
  measured first was handed over second: two minutes on, at 16 s apart.
  The second set a loaded virtual machine's clock some 100 s late in one
  start of four.

A saved time rolled back raises the clock less; one in the future is
bounded by the image's horizon and stepped back by the first authenticated
time; and the raise gives the synchroniser nothing it did not have, as it
could already ask for the one step within the same dates. What a raise
does not reach: everything stamped before it -- the initrd's lines, the
early journal -- carries the earlier time, the firmware's clock or the
image's date.

## Parameters

```yaml
# atomos.project.yaml
name: office
time:
  servers: [clock1.example.net, clock2.example.net]
machines:
  - name: gw01
    instances: one
```

The block is the project's, a choice written where a machine of it goes
online (decision 0100), and atomos recommends these nine, each asked
over NTS.

| Server | Whose | Where |
| --- | --- | --- |
| `ptbtime1.ptb.de` | PTB | Braunschweig |
| `ptbtime4.ptb.de` | PTB | Berlin |
| `sth1.nts.netnod.se` | Netnod | Stockholm |
| `gbg1.nts.netnod.se` | Netnod | Gothenburg |
| `bevtime1.metrologie.at` | BEV | Vienna |
| `bevtime2.metrologie.at` | BEV | Vienna |
| `ntppool3.time.nl` | TimeNL (SIDN Labs with VSL) | the Netherlands |
| `ntppool4.time.nl` | TimeNL (SIDN Labs with VSL) | the Netherlands |
| `time.cloudflare.com` | Cloudflare | worldwide, one name for many places |

Five operators. The time service counts agreement per operator, the
server's registrable domain (decision 0207): at least two operators must
agree before the clock is set, and more than half of those that answer --
three while four or all five answer -- so an operator whose servers all
lie is outvoted by the others, and one unreachable leaves four that still
set it. Netnod's NTS handshake hands over another of its addresses for the
time itself, which NTS allows.

One lying operator moves the clock at most across two honest operators'
intervals: wherever the time is set it lies within an honest operator's
interval, and a liar whose answers move from one side to the other
between polls swings it across both (decision 0207, amended
2026-12-31). Servers named by an address, or by a name in no registrable
domain, are of no known operator: together they count as one voice and
never towards the quorum of known operators, so a project that adds
servers of its own names them in the domain of whoever runs them, and
each operator is counted as itself.

Each is asked as its category is: time servers, of which none of the
public ones atomos recommends agrees a post-quantum key exchange yet, have
a minimum of their own, which every time server is asked at -- a name
does not tell a public one from another -- set in the product with its reason and measurement
([`approved::PUBLIC_TIME`](../downloads.md#what-atomos-approves-below-the-strict-key-exchange);
the owner's answer of 2026-12-29 to he-1) -- `SecP384r1MLKEM1024`, then
`X25519MLKEM768`, then the classical groups, TLS 1.3 and its 256-bit suites
alone, so that a server with a post-quantum exchange agrees it. No
exception is declared for them -- `validate` refuses one naming a time
server -- and none changes how a time server is asked; a server of TLS 1.2 alone is refused, as NTS is TLS 1.3's alone (RFC
8915 section 3). The clock of a machine that runs a network this one is on,
`nearby`, is asked in SecP384r1MLKEM1024 alone ([decision
0066](../decisions/0066-post-quantum-key-exchange.md) as amended on
2026-12-28). Measured 2026-12-29 and, for TimeNL's and BEV's, again
2026-12-31: each of the nine agrees X25519 alone, as do 19 more public NTS servers of PTB, Netnod, SIDN, Cloudflare, System76,
NIC.br, FAU and others; two run by private persons, `time.txryan.com` and
`ntp1.glypnod.com`, agree SecP384r1MLKEM1024. A check of the CI's asks the
nine again (`crates/atomos-cryptography/tests/public_time.rs`, behind
`network`) and fails the day one of them agrees a post-quantum exchange:
then the minimum rises.

The set's certificates come from two authorities -- PTB's, Netnod's,
BEV's and TimeNL's from Let's Encrypt, Cloudflare's from SSL.com (read
2026-12-25 and 2026-12-31).
The quorum does not count by authority, so this protects nothing on its
own: whoever can forge Let's Encrypt's certificates for two operators and
silence the others still sets the clock, and should Let's Encrypt's
certificates fail for an image, Cloudflare alone never meets the quorum
(decision 0207, *Two certificate authorities*).

**Preset without asking.** RFC 8633 (BCP 223) section 6.2 asks a vendor
to preconfigure only servers it has permission to use. None of these
operators grants presetting in words; each offers its time to anybody,
without registration, and nothing in its published terms excludes a
product -- that offer is taken as the permission (the owner, 2026-12-25,
D-20261225-0926-2: the operators are not asked). TimeNL's terms exclude
presetting in words; its two servers stay recommended, as from
2026-12-20, on the owner's leave (D-20261229-1147-17; the coordinator's
ruling D-20261230-1800). Should an operator
object, the next release recommends another; a project changes its own
line, and its machines take it with their next update. atomos changes no
project's file: a project made earlier keeps the servers it was given
until it changes them.

| Field | What it says |
| --- | --- |
| `servers` | The time servers every machine of the project keeps time from, those nine or others: names or IPv4 addresses, each once, at least one. A network with a clock of its own, or one that does not reach the internet, names it here. Each is asked over NTS; one named by its address needs a certificate that names the address |

Where the machine serves time is not a field, and is decided by the
configuration:

| What decides | What follows |
| --- | --- |
| The `networks` with `role: provider`, through their `address` | A socket on the address for each, and the network around it, the host part cleared, as what may send to it: `192.168.10.1/24` is served at `192.168.10.1`, open to `192.168.10.0/24`, and `10.20.30.1/20` at `10.20.30.1`, open to `10.20.16.0/20` |
| A member of a router pair (`instances: pair`) | The pair's shared address on each network as well, bound before the member holds it; a certificate for the pair's name there as well as its own |
| A domain | NTS beside plain NTP: the stream sockets on 4460, the keyring's table and the certificate ([Q-263](../QUESTIONS.md#settled)) |
| No domain | Plain NTP alone: no CA to vouch for the machine (Q-278). Every vault opens at boot, the TPM's too ([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)), so the vault never leaves a router without its certificate |
| No network with `role: provider` | No server: the time service keeps the clock, and nothing answers anybody about it |

There is no field for plain NTP: atomos keeps its own clock over NTS alone
(Q-243), since a clock anybody on the path can set decides which
certificates are valid. `nts:` is an unknown field.

The build says which it is: `Configure time synchronisation over NTS
(atomos-time)`, or `... over NTS (atomos-time), serving 192.168.10.0/24,
10.20.16.0/20`; and it prints, among the decisions, where the clock comes
from and why.

Decided here and not offered:

- **Nothing that has not proven who it is sets the clock**: the
  synchronising process speaks NTS alone, and the steerer takes requests
  from that process's account alone.
- **The clock of the machine that runs its network is asked first**
  (Q-243): on a machine of a project, each network another machine of the
  project runs and serves NTS on gives it one more server, before the
  others -- by its name there, the name its certificate is for (a router
  pair's name, where a pair runs it), which its resolver answers --
  `nearby`, asked from every sixteen seconds on: a router booted beside it
  answers unsynchronised at first. The servers every machine has stay
  behind it, for a router that is down. What a DHCP option names is not
  asked (Q-243).
- **A virtual machine reads its hypervisor's clock, where that is KVM**
  (round 16, M5.7), [below](#a-virtual-machine).
- **A clock far behind at boot is set by its first authenticated time**
  (Q-244): while the clock is not synchronised, a certificate not valid yet
  is taken, and one that ended after the image's date is taken for a time
  before its end and beside a second operator alone (decision 0207,
  *Certificates and the clock*). Every key exchange after the clock is set
  checks the dates whole.
- **A machine serves time exactly on the networks it runs**, on its
  addresses there: the sockets are bound to those addresses alone, and
  take packets from the networks around them alone, which needs nothing
  the hardware has not told us yet ([Q-034](../QUESTIONS.md#settled)). A
  machine that serves no network answers no query about the time.
- **And it serves NTS there first, plain NTP beside it** (Q-263) for the
  devices that speak no NTS, where the instance has a domain: its keys
  agreed over TLS on 4460/tcp, with a certificate the keyring issues
  `atomos-time-serve.service` at every start from the internal CA, for its
  name under the domain and under each subdomain of a network it runs --
  on a member of a router pair, for the pair's name there as well as its
  own, since the network's clients ask the pair's shared address by the
  pair's name and whichever member holds it answers. The unit is given
  `nts.pem` and `nts.key` by the keyring's socket (`LoadCredential=`),
  both optional to it (a `SetCredential=` default beside each, the words
  "not given: its source gave nothing at this start", which the credential
  reader takes for none), and wants the vault's gate and starts after it,
  never requiring it: where the vault opened it is given the keyring's,
  and where it did not it serves NTP plain, closes the key exchange's
  socket so that a client is refused at once, and the machine's own clock
  is kept (Q-499, the coordinator's ruling of 2026-12-24). Such a
  machine needs the vault, and the CA's root in it, which the build makes
  where it lacks it; one without a vault is refused.

### A virtual machine

The host keeps the guest's clock in its hands anyway -- it pauses it,
moves it and starts it again -- so where the hypervisor is KVM the
synchronising process reads it, PTP-KVM's `/dev/ptp_kvm`, as one more
source: enough alone where nothing outvotes it, and outvoted by a majority
of operators that agree elsewhere (decision 0207). Which hypervisor runs
the image only the running machine knows -- the `vm` target's disks are
for VMware and Hyper-V too:

- systemd's own `modprobe@ptp_kvm.service` loads the driver, as systemd
  ships it: it asks `ConditionCapability=CAP_SYS_MODULE` and runs
  `modprobe -abq ptp_kvm` with its failure ignored (`ExecStart=-`). On
  KVM the driver makes the PTP clock that systemd's own udev rule names
  `/dev/ptp_kvm`; anywhere else it refuses to load (`EOPNOTSUPP`),
  `modprobe` exits 1, and the unit ends as on KVM, finished with its
  result a success (measured under KVM and under QEMU's emulation, TCG,
  2026-12-24) -- where `/etc/modules-load.d` would have
  `systemd-modules-load.service` failed at every boot. The image lays
  nothing of its own for the unit; the synchronising process wants it and
  starts after it;
- `/etc/udev/rules.d/70-atomos-ptp-kvm.rules` gives the device to the
  group `atomos-time`, `0640` -- Debian leaves it root's alone, and the
  synchronising process runs as its own account from its start;
- the synchronising unit may read the PTP clocks (`DeviceAllow=char-ptp
  r`), on a virtual machine alone; a real machine's has a `/dev` of its
  own (`PrivateDevices=yes`);
- the synchronising process waits for the clock by events alone (decision
  0207, amended 2026-12-27): it starts after the driver's unit has ended,
  so the kernel's list of PTP clocks says at its first look whether KVM's
  is there. Where it is not, the process says so at once -- "the
  hypervisor's clock is not there" -- and watches and reads nothing
  again (a driver loaded by hand later is read once the service starts
  again); where the kernel holds it and udev has not named it yet, the
  process says it awaits it, udev's naming it in `/dev` wakes the
  process, and the servers are asked and judged meanwhile as ever.

The step says it: its input `hypervisor` is `kvm` for the `vm` target, so
a virtual machine's step is not a real machine's.

## Prerequisites

- **Declares** [`system-file`](system-file.md),
  [`systemd-unit`](systemd-unit.md), [`apt`](apt.md) and the account
  module: the files go through the first, the units through the second,
  and the packages through the third -- `ca-certificates` and
  `publicsuffix` on every machine. The time service's accounts,
  `atomos-time`, `atomos-time-steer` and, where the machine serves time,
  `atomos-time-serve`, are service accounts of their own; the two waiters,
  `atomos-time-wait` and `atomos-time-synchronised`, run as users of the
  moment (`DynamicUser=yes`). The steerer's account keeps
  the number its name leads to, 469, on every image and every update: the
  journal's reader takes a record as the steerer's by that number, in
  older boots' journals too, so an image on which another account holds
  it is refused, and a reader that finds the account at another number
  judges nothing (decision 0295, amended 2026-12-26). The program itself reaches the
  image as every program of atomos's does, built by the engine. Where its
  step runs among the others is worked out from what each reads and writes
  (Q-106).
- **Nothing to declare.** Every configuration gets this step, including
  one with nothing in it but a `name`.

## Declared ports

| Port | Opened on | Limit, per client |
| --- | --- | --- |
| 123/udp | The interface of each `provider` network, and nowhere else | 60 a minute, by source address, every packet counted |
| 4460/tcp | The same, where the machine serves NTS ([above](#parameters)) | 30 a minute, by source address, each key exchange counted |

This module declares nothing itself: [`firewall`](firewall.md) derives the
opening from `role: provider`, the same fact that decides the server's
sockets, and writes it with the reason beside it -- "the clock this machine
keeps", "the keys of the clock this machine keeps, over NTS". A client
polls every sixty-four seconds at its most eager, so sixty a minute is
sixty times that, and the burst at a client's start passes. A machine that
provides no network has no opening for either.

## Hardening

- **Answers only where it serves**, said three times: each socket is
  bound to an address the machine serves on, and nothing listens on
  another; the socket unit and the service let the served networks alone
  send to them (`IPAddressAllow=` their subnets, `IPAddressDeny=any`) --
  on the socket unit, whose control group's filter is the one that sees a
  socket systemd made, and on the service for anything it opened itself;
  and the firewall opens 123/udp and 4460/tcp on their interfaces alone.
- **One rate limit**, the firewall's, per source, without anybody asking
  ([§12](../../CONTRIBUTING.md#everything-has-a-rate-limit-and-nobody-has-to-switch-it-on)).
  The server bounds only what it alone can: 32 key exchanges at once and
  4 of one peer's address, one more closed at once; a failed `accept`
  retried, never the end of the server; each within 10 seconds, its handshake and request
  together, or closed; a request of at most 1024 bytes (RFC 8915 sets no
  bound); no answer longer than the request; and no kiss of `RATE`.
- **No control port, and no listener on the network**: modes 6 and 7 are
  dropped unanswered, and what the time service knows is said over its
  interface on the machine alone, a path, every caller counted by its user
  ([above](#the-interface); a file read by `atomos-time status` until
  2026-12-30); the steerer's socket is a path, its owner's alone.
- **Authenticated time**: every server is asked over NTS, and the steerer
  holds every request to the image's bounds (decision 0207).

**The time service's units are atomos's own**, written through the unit
module under its baseline (Q-091, decision 0207), and measured by
`systemd-analyze security --offline` (systemd 257, 2026-12-22):

| Unit | What it keeps | Scores | Ceiling |
| --- | --- | --- | --- |
| `atomos-time-steer.service` | `CAP_SYS_TIME` alone, and `@clock` with `ProtectClock` lifted by name -- setting the clock is what it is for -- the real-time clock's device closed to it; no network (`PrivateNetwork`, `AF_UNIX` alone); the time service's file to read; its own account, `atomos-time-steer`, whose number dates the journal's records (a user of the moment until 2026-12-26: the score is the same, 1.1 measured that day before and after, the only line changed `User=`), 32 MiB and two tasks at most; started by its socket and again after a failure (`Restart=on-failure`), its mark of what it granted in a runtime directory its own alone (`RuntimeDirectoryMode=0700`, `RuntimeDirectoryPreserve=yes`) -- once a boot until 2026-12-29, when the long run's crash test found a crash left the machine without a clock until the next boot; the TPM's resource manager, `/dev/tpmrm0`, the one device allowed, and the group `tss`, for the record of the latest time the machine vouches for (amended 2026-12-29: no `PrivateDevices=` with a device allowed -- 1.4 measured that day, the offline score of the units the build writes, before 1.3) | 1.4 (2026-12-29) | 1.6 |
| `atomos-time.service` | No capability, an empty bounding set; the account `atomos-time`; `AF_INET`, `AF_INET6`, `AF_UNIX`, and `AF_NETLINK` for the kernel's announcements of its routes; started with the machine, never after `network-online.target` (decision 0207, amended 2026-12-27); `@clock` to read the kernel's discipline, which `ProtectClock` refuses, with no capability to change it; its file and the Public Suffix List to read, the saved time's directory to write where it is there (`ReadWritePaths=-`); on a virtual machine the PTP clocks to read (`char-ptp r`); its runtime directory kept when it stops, as the steerer's socket and its interface's are in it; its interface's socket handed by systemd as its standard input | 1.7, 2.0 on a virtual machine | 2.3 |
| `atomos-time-wait.service` | No capability and no network: local sockets alone (`PrivateNetwork`, `AF_UNIX`), over which it asks the time service's interface; `ProtectClock=yes`, as it reads the kernel's clock no more (amended 2026-12-30, D-20261224-1329-4: the kernel's state of the clock read before, `RestrictAddressFamilies=none`) | 1.0 measured 2026-12-22, when it read the kernel's clock; held to its ceiling by the oracle since | 1.3 |
| `atomos-time-synchronised.service` | The waiter's walls: no capability and no network, local sockets alone, over which it asks the time service's interface with no overall bound; `ProtectClock=yes`; killed at a stop (`KillSignal=SIGKILL`), which no score weighs (2026-12-30); its own `AppArmor` profile, enforced (`AppArmorProfile=` without `-`), loaded before it by the one loader of the enforced profiles, `atomos-apparmor-profiles.service`: its program, the libraries, local sockets and its own temporary files, nothing more (D-20261230-0038-3, 2026-12-31) | Not measured yet; held to the waiter's ceiling by the oracle | 1.3 |
| `atomos-time-serve.service` | No capability, an empty bounding set; the account `atomos-time-serve`; no network of its own (`PrivateNetwork=yes`, `AF_UNIX` alone) -- its sockets systemd's, bound in the machine's namespace and handed over -- the served networks alone allowed to send; `ProtectClock=yes`; the time service's interface asked, as everyone may (the status record read before 2026-12-30), the file system read-only (`ProtectSystem=strict`); its certificate and key as credentials; started again after a failure (`Restart=on-failure`), as it keeps nothing whose loss grants anything | 0.7, on a real and a virtual machine alike | 1.0 |
| `atomos-time-retain-journal.service` | Root, as journald's directories are, with no capability (an empty bounding set) and no network (`PrivateNetwork`, no address family): those directories the one place it writes, measured 2026-12-23 (decision 0295) | 1.2 | 1.5 |

The `hardening:confined/<unit>` claims hold each under its ceiling on the
running machine, and an oracle holds the units the build writes under the
same ceilings offline ([below](#tests)).

## Cut to atomos

**Checked:** 2026-12-22

What was read:

- RFC 5905, the Network Time Protocol version 4 -- sections 7.3 (the
  header, the reference ID), 7.4 (the kiss codes), 8 (on-wire), 10 and 11
  (the dispersion, PHI, the clock select);
- RFC 8915, Network Time Security -- sections 4 (the key exchange), 5 (the
  extension fields, 5.7 on amplification) and 6 (the cookies); RFC 7822 on
  extension fields; RFC 7301 on ALPN;
- systemd 257: systemd(1)'s *System clock epoch* and its source
  (`src/core/main.c`, `src/core/clock-warp.c`), systemd-timesyncd.service(8)
  and timesyncd.conf(5) on the saved clock, systemd.special(7) on
  `time-sync.target`, systemd.socket(5) on `FreeBind=` and
  systemd.resource-control(5) on `IPAddressAllow=` for a socket unit;
- the [CIS Debian Linux 13 Benchmark](https://www.cisecurity.org/benchmark/debian_linux)
  1.0.0, section 2.3.1.1 (one time synchronisation daemon in use);
- PTB's [page on its time servers](https://zeit.ptb.de/) and its
  [data sheet](https://zeit.ptb.de/files/Zeitserver_der_PTB_v1.0.pdf) v1.0
  (2026-02-12), Netnod's
  [how-to](https://www.netnod.se/netnod-time/how-to-use-nts), BEV's
  page *Internet Time Synchronization*
  ([bev.gv.at](https://www.bev.gv.at/)), TimeNL's
  [pages](https://time.nl/) and Cloudflare's
  [time services](https://developers.cloudflare.com/time-services/),
  asked of the owner in Q-150, widened by decision 0207 and read again
  for their terms on 2026-12-25; RFC 8633 section 6.2 on servers a vendor
  presets.

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | One time service, a configured source, enabled, on every machine | CIS 2.3.1.1: one daemon keeps the clock, and it runs |
| Security | The process that talks to the network sets nothing; the steerer holds `CAP_SYS_TIME` alone and bounds every request | Decision 0207: a process taken over by whoever answers it moves the clock only within the image's dates, once a boot |
| Security | Every server over NTS, agreement counted per operator | Q-150, decision 0207: a clock anybody on the path can set decides which certificates are valid |
| Security | The server a process and an account of its own, no capability, its sockets systemd's | Decision 0207: the key exchange's key and the cookie keys never in the process that parses the internet, the steerer's socket never in the one that parses a served network |
| Security | The key exchange's TLS 1.3 alone, the two hybrids alone, `ntske/1` required | Q-249 and decision 0066 as amended on 2026-12-28: every TLS server of the machine's holds 128 bits at every step it chooses, and a post-quantum exchange with every client, a classical one only where a declared exception names the server |
| Security | The cookie keys in memory alone, rotated daily, kept a week | RFC 8915 section 6: no key on a disk; a restart costs a client one key exchange |
| Stability | The alarm while the server holds no synchronisation, or one unsynchronised or stale | RFC 5905 section 7.3: no client takes the time of a clock nobody keeps |
| Stability | Programs learn the clock's state over the time service's interface, its socket systemd's from the start of the boot, through one client whose every wait has a deadline | The owner, D-20261224-1329-4: an interface and not files; socket activation, so that a program that starts first waits on the socket, never on a timer; a service that does not answer is no clock set |
| Stability | `/usr/lib/clock-epoch` and the saved time in systemd's place, applied as the time service starts | Q-244; systemd's own mechanism, which PID 1 cannot apply on atomos, as systemd-timesyncd applies it |
| Stability | On a virtual machine under KVM, the hypervisor's clock as a source | Round 16: the host keeps the guest's clock anyway; the servers still vote |
| Speed | One thread per socket for NTP, a thread per key exchange | A request costs a cookie's opening and a seal; measurement 0141 measures it |

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/time.rs` runs the planner
and the module against an in-memory image, with a stand-in sandbox that
records what it was asked to install:

| Assertion | Why it is there |
| --- | --- |
| A router and a laptop alike ask for `publicsuffix` and `ca-certificates`, and enable the synchronising unit | One keeper of the clock on every machine, with nothing to configure |
| The file names the nine servers atomos recommends, on the router as on every machine; `time.servers` in their place; `nts:` refused as an unknown field | PTB's, Netnod's, BEV's, TimeNL's and Cloudflare's over NTS, and never plain NTP (Q-243) |
| A router's socket unit: `ListenDatagram=` on 123 and `ListenStream=` on 4460 at its address on each network it runs, `FreeBind=yes`, `IPAddressAllow=192.168.10.0/24 10.20.16.0/20`, `IPAddressDeny=any`, `Accept=no`, wanted by `sockets.target` | Served exactly where addresses are served, as the network and not the address |
| The server: `atomos-time serve`, its own account, `Restart=on-failure`, requiring the keyring and its socket unit, `PrivateNetwork=yes`, `AF_UNIX` alone, the same addresses allowed, an empty bounding set, `ProtectClock=yes`, `nts.pem` and `nts.key` from the keyring; the keyring's table `0600`, issuing to `atomos-time-serve.service` | The server binds nothing, holds nothing, and is issued its certificate |
| A serving step that names no names (no domain): the datagram sockets alone, no credential, no keyring | Plain NTP where no CA vouches for the machine (Q-278) |
| A network the machine only uses is not served, even at a fixed address | Serving follows the role |
| A router pair's member binds its own address and the pair's on each network, `FreeBind=yes`, and is certified for both names | Decision 0128 |
| The step's summary names how it keeps time and where it serves | The build log says what was decided |
| A machine told of its router's clock asks it first, `nearby`; one whose router reaches nothing asks nobody first | Q-243 |
| A machine that serves no time listens on no port: the steerer's socket, `/run/atomos-time/steer`, of records, and the interface's, `/run/atomos-time/de.ts13.atomos.Time`, a stream, `0666`, wanted by `sockets.target` | Decision 0207 and D-20261224-1329-4: an interface on the machine, no listener on the network |
| The file written by the program's own writer, read back by its reader: the routers first, each once, then the servers; the image's date as `epoch`, the archive's day where the build knows it and Debian 13's release otherwise | What the build writes is what the program reads, one format |
| `/usr/lib/clock-epoch` empty, `0644`, root's; `/var/lib/systemd/timesync` the synchronising account's, `0755`; the unit's `ReadWritePaths=-/var/lib/systemd/timesync` and no `StateDirectory=`; the place the state model's | The clock at start, never waited for |
| The steerer: `CAP_SYS_TIME` alone, `@clock`, `ProtectClock` left out with why, no network, its own account `atomos-time-steer` at the number its name leads to, started again after a failure, its mark of what it granted `0700` and kept past its run; its socket `0600` and the time service account's; `/dev/tpmrm0` and the group `tss`, after `tpm2.target`, the synchronising process neither | The privileges decision 0207 splits; the TPM's record of the time vouched for the steerer's alone (amended 2026-12-29) |
| The synchronising process: an empty bounding set, its own account, the internet, `@clock` to read, its runtime directory kept, requiring and after its interface's socket and handed it as its standard input, a check of the boot's assessment | The same |
| The waiter: wanting and before `time-sync.target`, wanting and after the interface's socket, `atomos-time wait 180`, `TimeoutStartSec=200s`, no default dependencies, conflicting with `shutdown.target`, `SuccessExitStatus=3`, local sockets alone, `ProtectClock=yes` | systemd.special(7); the waiter may start first, and waits on the socket |
| The target of the clock synchronised, on every machine: a target of a description alone; its waiter `atomos-time wait`, `OnSuccess=` the target, `Type=exec`, `Restart=on-failure` from a second to a minute and no start limit, `KillSignal=SIGKILL`, wanted by `multi-user.target`, after the interface's socket and not wanting it, local sockets alone, a user of the moment, no `RemainAfterExit=` and no other success status; no path unit (amended 2026-12-30: until then the path unit `PathExists=/run/atomos-time/synchronised`, `Unit=` the target, enabled for `paths.target`). A target a unit cannot say, or a waiter whose start would hold the boot, whose stop would reach the target or whose success starts another unit, refused, nothing written | systemd.unit(5), systemd.service(5) and systemd.target(5) of systemd 257; decision 0207, *The target of the clock synchronised* |
| A virtual machine, serving time or not: `hypervisor: kvm`, `char-ptp r`, the driver's unit, systemd's as systemd ships it, wanted and waited for; the udev rule; a real machine none of it | Round 16: the hypervisor's clock where it is KVM, and nothing anywhere else |
| A file the program would refuse is refused by the build; a step without its inputs is refused; a sandbox that installs nothing fails the step | A machine is never built with a file its keeper refuses at boot |
| The places the claims read are the program's own | The file by the program's own name of it ([decision 0367](../decisions/0367-the-settings-a-program-is-handed.md)); the interface's socket by the interface's own name of it (the record's path until 2026-12-30) |

**Oracle.** Each unit the build writes says the ceiling its walls derive,
which the booted machine is held to; the [unit
module](systemd-unit.md#the-exposure-each-unit-says)'s oracle asks
`systemd-analyze security --offline` of every example's units, the time
service's among them.

**The program.** `crates/atomos-time/tests/serve.rs` stands `atomos-time
serve` on sockets of the loopback as systemd hands them, its certificate
and key read from a credentials directory, and asks it with the time
service's own client -- its key exchange and its NTS source, the
synchroniser's: keys agreed over TLS 1.3 with `ntske/1`, and the time
answered sealed under them, near nought from the machine's own clock. The
same file holds: a plain request answered unsigned with its transmit time
as its origin; the alarm for a clock that keeps no time, and a new
synchronisation followed; `NTSN` for a cookie or a seal that does not open; the key
exchange's refusals as its Error records; a client that closes before its
request ends agreeing nothing; a key exchange beyond 32 at once closed at
once; a cookie opening while its key is kept and refused once it is
forgotten; a server handed no socket ending at once; and the loop check, a
server that follows its client over IPv6 not taken. `atomos-ntp`'s
`server` module holds the cookie format, the key exchange's records and
the request's reading by their RFC sections; fuzz targets read what a
network sends it, `read_ntp_request` and `read_nts_key_exchange_request`,
and the interface's reply it serves from, `read_time_status`; and
`drive_ntp_system` drives `atomos-ntp`'s system over up to sixteen rounds of
three servers' answers, against a steerer of one step a boot, holding every
step to the quorum of operators the synchronising process asks and to the
answers of as many operators, and the clock set by the first round whose
servers are of three operators alike in each of the six orders its answers
can come in (decision 0153). Every test of `atomos-ntp` and `atomos-time` names the
time's requirements it verifies, `REQ-TIME-<n>`. The steerer's
raise, the saved time and the synchroniser's stop on `SIGTERM` are
`crates/atomos-time/src/steering/mod.rs`', `src/saved.rs`' and
`tests/stopped.rs`'.
The floor the machine vouches for is `src/vouched.rs`' decision table --
no TPM, the record missing, unwritten, nought, behind the image's date,
within its dates, past its horizon -- and its day between two writes;
`src/steering/mod.rs`' steps and raises held above it and the time kept
once the clock is set and marked, a day after the last, whatever order the
requests come in; `src/steering/held.rs`' steerer's own hold and cap, a
property over any order of steps, marks lost, requests and the boot's time
-- no time kept before the hold or beyond the cap -- with the breakers of
each, the hold taken from the request and the cap without the step;
`src/synchronise/clock.rs`' asking, once the clock stayed synchronised an
hour without a break and hourly after, a break beginning the hour anew;
`src/synchronise/mod.rs`' way back named in a refused key exchange;
`src/program.rs`' entries -- every refusal of a keeping said as the time
not kept, but one asked within the day, before the hold passed or with no
record read, and the cap's said once a boot with its figures -- and
`vouched [forget]`; and
`tests/program.rs`' steerer started on each record, its entries read
back.

**Derived claims.** Every machine:

| Claim | Level | What is asked |
| --- | --- | --- |
| `time:kept` | L3 | `atomos-time status` prints what the service says over its interface. Broken by the synchronising process stopped with its socket, which would start it again at the next question (its record taken away, until 2026-12-30) |
| `time:steerer_alone` | L3 | Every capability set of the steerer's process, as `/proc/<pid>/status` says it, is `CAP_SYS_TIME` alone. Broken by a drop-in that gives it `CAP_NET_RAW` besides, the steerer started again once its start limit is forgotten |
| `time:synchroniser_unprivileged` | L3 | Every capability set of the synchronising process's is empty. Broken by a drop-in that gives it `CAP_NET_RAW` |
| `time:synchronised` | L4 | Where anything can set the clock (`settable`), asked once the boot's wait for the clock (`atomos-time-wait.service`) is over, as its manager says it (`once-started`, 200 s at most): the status says `clock synchronised` -- set from sources that met the quorum, the kernel's mark set too -- and, where it does not, the status is printed, which says why (the record's `synchronised yes` until 2026-12-30). Broken by a drop-in that takes every source out of reach: `IPAddressDeny=any`, and on a virtual machine no device |
| `time:sync_target` | L3 | Where anything can set the clock, asked once the boot's wait for the clock is over: `time-sync.target` and `atomos-time-wait.service` active, the waiter's result `success`, and the waiter ordered before the target. Broken by the waiter's command replaced with `/bin/false` |
| `time:synchronised_target` | L3 | Where anything can set the clock, asked once the boot's wait for the clock is over and then the target's own start, where the waiter's success queued it: `atomos-time-synchronised.target` active, and its waiter `atomos-time-synchronised.service` inactive with the result `success` -- ended well, the clock synchronised. Broken by the waiter stopped -- killed where it still waits, a failure that reaches nothing -- and the target stopped; mended by the waiter started again, which the time service tells the clock synchronised at once, so that its success reaches the target -- starting again what it wants that is not active, a raise of the minimum its condition skipped among it, which reads the TPM (one that ran stays active): the mend waits until the target is active and none of the units it wants has a job queued or is still `activating`, a minute at most, then fails saying the unit still starting, so that no breaker after it that touches the TPM races the raise. Amended 2026-12-30: until then its path unit `running`, broken by the path unit watching a file nobody makes and mended by the path unit started again |
| `time:hypervisor_clock` | L3 | On a virtual machine: where `systemd-detect-virt` says KVM, the status `atomos-time status` prints lists the hypervisor's clock answering -- agreeing, outvoted or unsynchronised; anywhere else it holds. Broken by a drop-in that closes the devices to the synchronising process |
| `time:router/<network>` | L1 | `/etc/atomos/time.yaml` names the router's clock by its name there, `nearby: true` |
| `time:router_reached/<network>` | L3 | The status `atomos-time status` prints, asked of the time service's interface (the record until 2026-12-30), lists the router's clock answering -- agreeing, outvoted or unsynchronised, not unreached. Broken by its addresses refused to the synchronising process (`IPAddressDeny=`, at run time) |
| `hardening:confined/<unit>` | L3 | Each of the units under its ceiling on the running machine, `systemd-analyze security --threshold=<ceiling>` |
| `hardening:running/<unit>` | L3 | The synchronising process and the waiter active; the steerer's running is `time:steerer_alone`'s, as a stop would end it for the boot |

Where the machine serves time, asked from the networks it serves -- the
port claims from a card on each network, as [the
prober](../planning/the-prober.md) asks them:

| Claim | Level | What is asked |
| --- | --- | --- |
| `services:ntp/<network>` | L4 | Port 123/udp reachable from each `provider` network, at the machine's address there |
| `services:ntp_closed/<network>/from/<other>` | L4 | The clock on one network's address does not answer from another network, whatever the routes |
| `time:answers/<network>` | L3 | A time request sent to the machine's address on each `provider` network gets the clock's answer to it -- asked by `atomos-testd` itself, the way a client asks ([`ntp-answers`](../boot/testd.md#the-file-it-reads)). Broken by the server's socket unit and service stopped |
| `time:server_unprivileged` | L3 | Every capability set of the server's process is empty. Broken by a drop-in that gives it `CAP_NET_RAW`, its socket unit and service started again |
| `hardening:confined/atomos-time-serve.service`, `hardening:running/atomos-time-serve.service` | L3 | As above: under 1.0, and active |

Where it serves NTS:

| Claim | Level | What is asked |
| --- | --- | --- |
| `time:nts/<network>` | L4 | Asked from the network, as a client there asks, 4460/tcp serves a certificate for the machine's name there that the instance's root vouches for (`tls`, [the daemon](../boot/testd.md#as-the-prober)). Broken by the port dropped on its way in |
| `time:nts_audited/<network>` | L4 | And what that port shows a client there, audited by the daemon's own TLS checker as every TLS server of the machine's is (Q-249), met as an NTS client meets it, `ntske/1` offered by ALPN: TLS 1.3 alone, the key agreed in the hybrid X25519MLKEM768 with a client that offers atomos's groups and in SecP384r1MLKEM1024 with one that asks for it, a client without a hybrid refused unless a declared exception for the name lets it in, `ntske/1` agreed, no suite with a short tag nor a group under 128 bits, a certificate for the name within its lifetime and of a key strong enough, chained to the instance's root where the test was handed it (`tls-audited`, [the checks](../boot/testd.md#a-tls-server-audited)). Broken by the port refused on its way in |
| `time:nts_served/<network>` | L4 | And the clock served over it, to a client there (review R18-25): a key exchange naming the machine's name there under the instance's root, then one time request with a cookie it handed -- answered authenticated, the request's unique identifier back, not the alarm, at a stratum of 1 to 15 (one a clock read straight from a reference, the hypervisor's), its root distance within RFC 5905's MAXDIST of one second (100 ms at stratum 1, on the hypervisor's clock), and its time within its root dispersion, half its root delay, half the round trip and the prober's own 10 ms of the prober's true clock (`nts-time`, [the daemon](../boot/testd.md#the-file-it-reads)). Broken by the synchronising process stopped with its socket: the server holds no synchronisation, and answers with the alarm (its record taken away, until 2026-12-30) |
| `time:nts_given` | L1 | The keyring's table, `/etc/atomos/credentials.d/atomos-time-serve`, issues `atomos-time-serve.service` `nts.pem` and `nts.key` from the machine's own intermediate, `ca_issuing_<machine>` |

**Where they stand today.** The time service's units were first booted on
2026-12-22, on the pooled machine
(`a_machine_with_a_pool_loads_the_openzfs_its_build_signed`) and by
`clocked.rs`, the hypervisor's clock their one source: every `time:` claim
held. A clock started three days ahead was stepped back once
(-259 126 s) before `time-sync.target`; paused for 8 seconds afterwards, it
was slewed, never stepped. The test asserts the slew's direction, the wall
clock running faster than the kernel log's clock than it did while kept,
and the steerer's 500 parts per million -- not its speed, measured at 115
and 21 parts per million beyond the kept drift instead of the controller's
200, which roadmap M5.176 mends and then asserts. A clock started a year behind was
raised by systemd to its build date and then stepped forward once
(+252.8 days), every `time:` claim holding. journald archives its file as
the clock jumps; until 2026-12-22 the retention `journal.keep` wrote into
journald (`MaxRetentionSec=90d`) then removed at once the archive whose
entries were stamped a year back -- the kernel's lines and the boot's first
units (measured with journald's debug output, [decision
0295](../decisions/0295-the-journal-kept-by-the-clock-as-set.md)). Now
`atomos-time retain-journal` keeps the journal by the clock as set (above),
and journald seals nothing (Q-439 as amended 2026-12-22), whose seal had
dropped the step's own line and failed after a step back: both clocked
tests assert that the boot's first line, the kernel's, is still there
after the step; that the build's retention unit, its days changed by a
drop-in, keeps the journal of a boot set on 2026-12-01 for as many days as
it is old and thirty more, removes it and nothing of the boot when told
one day, and says the running boot's clock was stepped by the steerer's
step; and that `journalctl --verify` passes after it.

Every test of the time service in QEMU, on the final code of the server
slice (2026-12-23), with `atomos-time serve` as the world's NTS servers
run by the prober in the world's namespace:

| Test | VM | Result |
| --- | --- | --- |
| `clocked::a_clock_a_year_before_its_servers_certificates_began_is_set_forward_by_them`, `clocked::a_clock_ahead_past_its_servers_certificates_is_set_back_where_two_operators_agree`, `clocked::a_clock_ahead_past_its_servers_certificates_is_left_where_one_operator_alone_answers` | atomos-build13 | passed: stepped forward from a year before, set back where two operators agree, left where one alone answers |
| `clocked::a_machine_started_with_its_clock_days_ahead_is_stepped_back_once_and_slewed_after`, `clocked::a_machine_started_with_its_clock_a_year_behind_is_stepped_forward_once_and_slewed_after` | atomos-build8 | passed: stepped back once, and forward once, every claim holding |
| `routed::a_router_serves_its_network_to_a_machine_on_it` | atomos-build8 | passed: the router serves its network over NTS and plain NTP |
| `atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one` (the office gateway) | atomos-build3 | passed: `time:nts_served/` on each network failed while broken and held once mended |
| `a_desk_keeps_its_clock_through_the_router_it_goes_out_by` | atomos-build5 | passed |
| `a_virtual_machine_opens_its_vault_from_its_hypervisor` | atomos-build12 | passed |
| the saved time's four tests of `clocked.rs`, on the bench machine `saved` with the world's time ahead of the host's by as much as each case needs (`offset`, [the world's clock](../boot/testd.md#the-worlds-clock)) | atomos-build12 | an hour back: raised once to the saved time, then stepped +3629 s; a week rolled back: raised to it and no further, then stepped +604828 s; a day ahead: raised to it, then stepped back -86385 s -- PID 1 each time advanced the clock only to `/usr/lib/clock-epoch`; 91 days back: raised (+172924 s) and stepped once (+7862427 s), but journald's 90-day retention then removed this boot's entries stamped before the step and the boot before, so the test, which reads the boot's whole journal, is ignored until the journal retention settles it ([decision 0207](../decisions/0207-the-time-service.md), *What it does not cover*) |

How the world serves the clock in a test: a machine `atomos test` stands
the prober in front of follows the prober's servers, `atomos-time serve`
at the time servers' addresses, over NTS, with a certificate for each the
run's world signs ([the world's clock](../boot/testd.md#the-worlds-clock)),
and the test image's time service trusts the world's authority beside
every other, by a drop-in of the test's over its unit (`SSL_CERT_DIR`).
The machines a login and a kept host key are tested on join their network
with no `internet` on it, so no default route leads anywhere, and claim no
server.

## Pitfalls

**A network you run without a `dhcp` block is still served time.** The
sockets follow from the role, not from the pool; only the DHCP option that
tells clients about it needs a pool.

**A router without a domain serves plain NTP
alone.** Its clients that speak NTS -- atomos's own machines among them --
find no key exchange there, and keep their clocks from the project's
servers instead. Give the instance a domain.

**A machine built without its wiring may have nobody to ask.** The keeper
of the clock starts on every machine, but a network nothing bound is
brought up nowhere (see [`networks`](networks.md#pitfalls)), and a machine
with no network up reaches no server. Where its networks are bound, the
time service asks its servers through them -- on a machine that provides a
network, by names its own Unbound resolves, with checking disabled
(decision 0207).

**A network that comes late is asked without a wait.** The time service
waits for no network as the machine starts: a socket whose DHCP server never answers,
or a Wi-Fi not joined yet, holds no boot and fails no version's trial. Its
servers' key exchanges fail until there is a way out, each asked again
after a wait that doubles to 1024 s; the moment the kernel announces a
route -- a lease taken, a cable plugged in -- every one of them is asked
again without its wait, 4 s after its last exchange began at the latest,
and the journal says `a route was made: N server(s) asked again without
their waits` (decision 0207, amended 2026-12-27). The route a link's own
link-local addresses take, which the kernel makes on every link it brings
up, is no route for it; a server that refused the client keeps its hour.

**The clock is never stepped to before the image's date.** The time
service refuses a step that would land before `epoch`, the day of the
Debian archive the image was built from, and judges a certificate by the
later of the clock and that day. A machine whose battery died starts at
the time it last saved, where it has a pool, and at the image's date
otherwise, until servers of two operators agree on one. Until the clock is
set, a server counts only for a time inside its certificates' dates, and
is asked again once it is set. A clock far ahead finds every certificate
ended: one that ended after the image's date counts only beside a second
operator -- so two operators' retired keys, or on a project of one
operator one key and a clock behind at boot, can set a clock back to
between the image's date and their end, and no further (decision 0207
says who needs what, for how long).

**A clock set and then found far off is slewed, never stepped.** A virtual
machine paused for long runs behind by the pause and is slewed back at
200 parts per million, an hour in some 208 days; meanwhile `atomos-time
wait` and every claim read it as unsynchronised (decision 0207's price,
roadmap M5.176).

**A router that does not know its clock set serves the alarm.** Its
clients take no time from it until its own clock is synchronised -- a
router whose way out is down serves its networks no time, and its
clients' own servers decide.

**A network that keeps its clients from the internet keeps them from the
clock.** A machine on it asks PTB, Netnod, BEV, TimeNL and Cloudflare and is
answered by nobody: name the network's own server in `time.servers`, over NTS.

**An NTS server named by its address needs a certificate that names the
address**, as an IP address in its subject alternative names; one that
names only the server's host name is refused.

**The address's host part does not matter, the prefix does.**
`10.20.30.1/20` opens `10.20.16.0/20`, all 4096 addresses of it -- the
whole network the address is on -- to the socket at `10.20.30.1`.

## Example

The smallest configuration there is. It still keeps time, with the time
service, from PTB's, Netnod's, BEV's, TimeNL's and Cloudflare's servers over NTS;
it answers nobody about it.

```yaml
# kiosk01.atomos.yaml
```

A gateway with two networks it runs and one it joins. The server listens
on its address on `private` and on `guests`, open to `192.168.10.0/24` and
`192.168.20.0/24`, and the firewall opens 123/udp -- and 4460/tcp, where
its project has a domain, as the vault opens at boot -- on `private` and
`guests` and not on `external`.

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    socket: pci-0000:00:10.0
    tagged: false
    role: provider

  - network: guests
    socket: pci-0000:00:11.0
    tagged: false
    role: provider

  - network: external
    socket: pci-0000:00:12.0
    tagged: false

dns:
  upstream: [9.9.9.9, 149.112.112.112]

firewall:
  routes:
    - from: private
      to: external
    - from: guests
      to: external
vault:
  unlock: passphrase

acknowledge:
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
    because: what it keeps is fetched or handed out again at every start
```

A project on a network with a clock of its own, which speaks NTS:

```yaml
# atomos.project.yaml
name: lab
organisation: Example Organisation
title: The office's machines
networks:
  - name: lab
    internet: outbound
time:
  servers: [clock.lab.example]
machines:
  - name: bench
    instances: one
```

```yaml
# bench.atomos.yaml
networks:
  - network: lab
    socket: pci-0000:00:10.0
    tagged: false
```

## See also

- [`kea`](kea.md) -- the DHCP option that tells clients the clock is here
- [`networks`](networks.md) -- the roles that decide where time is served
- [`firewall`](firewall.md) -- the openings for 123 and 4460 and their
  limits
- [`storage`](storage.md) -- the dataset the saved time is kept on
- [the keyring](../boot/atomos-keyring.md) -- the server's certificate
- [decision 0207](../decisions/0207-the-time-service.md) -- the time
  service, its server and the clock at start
- [`timezone`](timezone.md) -- which zone the clock is shown in, which is
  a different question

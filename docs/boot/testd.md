# atomos-testd

The assertion daemon. It runs **inside** a test image, reads the claims the
build derived from the configuration, answers the ones a machine can answer
about itself, and says plainly which ones it cannot.

It is in test images only. A shipped image contains neither this binary nor
anything that talks to it ([§5](../../CONTRIBUTING.md)), which is also why its
unit is the test's own case of the unit builder's (`atomos_modules::systemd::tested`,
roadmap M3.259) and lifts the walls of the hardening baseline that would hide
the machine from it, each with its reason in the unit: a checker confined to
what the hardening allows it to see would be answering a different question
from the one it was asked. It keeps the rest of the baseline, and only the
capabilities and address families the kernel recorded it using over the
acceptance tier's claims (measurement 0574).

## Why it exists

Every declaration in a configuration becomes a derived expectation — 379 of them
for `examples/office/gw01.atomos.yaml`, as `atomos validate` counts them. Until something evaluates them on a
running machine they are a list, and [§7](../../CONTRIBUTING.md) is explicit
that reading back the file a module just wrote proves nothing: *"assert that the
system reflects the intent — run the live `hostname`, ask the service."* This is
the thing that asks.

## What it can answer, and what it cannot

| It answers | Because |
| --- | --- |
| A file's contents, mode, owner, group | It is on the machine, looking at the machine |
| Where a symbolic link points | The same |
| What a command prints, and what it does not print | It can run it, on the machine, as it is now. A command that has not answered in a minute is stopped, and its claim fails naming it: one that hung would leave every claim after it unasked and the run without its summary. One run under a `timeout` of its own -- an operator's test, which says how long it may take, up to ten minutes -- is given that and ten seconds more -- and, where `timeout` kills it some time after its `TERM` (`--kill-after`), that time too. A command that fails is said by how it ended and by what it said, whole -- the reason it gives, which is what tells one failure from another: its lines one after another, `; ` between them; a flood of output is no reason, so past 8 KiB its first 4 KiB and its last are said, how many bytes were left out between them in brackets, the whole staying where it is read from and off the serial line, whose lock a line holds while it is written (measurement 0484) -- and after them by the command, cut after 240 characters: a script's text is the claims file's, and `asked=` says it whole or by its digest (roadmap M0.649). A claim about what a command prints, or that it is refused, says its own words first in the same way -- nothing in the output matched, it was not refused -- with the first 60 characters of what the command printed, and the command after them, cut so too |
| What the journal holds, whole, and a line a unit has just said | It runs `journalctl` as any command, and reads it again -- three times at most, a second apart -- where it says it left a file out ("..., ignoring file"): journalctl lists the journal's directory and then opens each file, and a rotation in between makes it skip one, whose lines a claim then missed. A read that left a file out every time shows nothing absent (`command-excludes` fails on it). What was written before the daemon asks -- a unit that has ended, the boot's assessment, `atomos-init`'s lines -- is read once journald has stored it: `journalctl --sync` first, which returns only once every message written before it is stored (journalctl(1)), then one read whole, so that a line journald reads late from a program's stream, or forwards slowly to a serial console first, is in. A claim's script reads the journal by the daemon's verbs, never by `journalctl` -- atomos-config refuses a claim whose script does: `atomos-testd journal-cursor`, where the journal ends now, once synchronised; `journal-says [--within SECONDS] (--contains TEXT ... \| --line TEXT) -- ARGUMENTS`, a line waited for, since journald reads a program's line from its stream after the program has gone on; `read-journal -- ARGUMENTS`, a read whole -- once synchronised where root reads, of what journald has stored where a person does, since journald synchronises for root alone (its Varlink socket is root's: systemd-journald.service(8)), so a script that reads as a person and needs the newest entry synchronises as root first (`journalctl --sync`) -- or nothing and a failure. journalctl's words come after `--`, which ends the daemon's own options, so that none of them is read as one of its own. A `journal` claim among a test's steps after an act reads the unit's lines since the act alone: the daemon marks where the journal ends before each act (`mark`, [Asked on its line](#asked-on-its-line)), and the claim asked by its id reads after that cursor -- and where the unit's lines never hold it, a line holding the text that came with no unit after the cursor named in the failure, as the way out ([decision 0256](../decisions/0256-one-standard-of-logging-and-diagnosis.md) §1) |
| What waits for the clock does while the clock is not set | A claim's script has the daemon mark the kernel's clock unsynchronised where it stands, `atomos-testd mark-unsynchronised`: one `clock_adjtime(2)` that writes the status word alone (`ADJ_STATUS`), marked unsynchronised as the time service's steerer marks it, by atomos-syscall's one write of a mark (`Timex::marking`): `STA_UNSYNC` in place of the word's marks, so that no leap second stays announced, every other bit as the kernel last said it -- no step, no slew, no frequency or errors changed, no timer cancelled on a set woken -- so that a waiter that asks the kernel finds the clock not set until the time service marks it again, and the claim leaves the clock where it found it. A step (`date -s`) marks it too, but leaves the clock behind by the time between reading it and setting it: 3.2 to 17.7 ms under a gate's load, which the time service slewed away for minutes after (`updates:clock_wait_unprivileged` until 2026-12-26). It takes no argument, and fails saying the kernel's refusal |
| Whether the time service's steerer keeps a time a synchronising process taken over asks it to keep at once | A QEMU test, as root, stops `atomos-time.service` and runs `atomos-testd steer-ahead <seconds>` as the synchronising account (`runuser`), so that the steerer answers it as it answers that process -- it answers its socket's owner alone: the clock stepped `<seconds>` ahead, marked synchronised with no leap second, and the time asked to be kept, on the steerer's own socket and in its own 24-byte messages, which the daemon writes itself -- it links nothing of the time service's -- held to the time service's writing of them by its test, which does. Each request and the steerer's answer is said on a line of its own, a refusal by its code (16, the steerer's hold not passed; decision 0207 amended 2026-12-30); a steerer it cannot reach, or an answer of another length, is its failure. `clocked::floor::a_synchroniser_taken_over_that_steps_years_ahead_and_asks_at_once_is_refused` |
| Whether a network's Kea answers nowhere the ingress program does not protect, run as `atomos-testd held-back <interface> <holding> <releasing>` | It can hold the program back and watch, as root. No claim asks it: the hold takes the program off the network, and atomos never takes a protection away to see whether it may (D-20261224-1421, the coordinator's ruling of 2026-12-25) -- an image's claim reads the binding that holds the Kea back instead (`ingress:dhcp_held_back/<network>`), and the QEMU test of the gateway runs this command by a test of the machine's own, on a machine nobody uses. Where the interface is not there or its Kea does not run, it fails. Otherwise it runs the holding script, by `sh -c` -- the one atomos-config writes (`atomos_config::expectations::holding_back`), which the test hands as an argument escaped as a claim's field is, since a program's argument in a machine's file holds no line's end: a runtime drop-in, `/run/systemd/system/atomos-ingress@<interface>.service.d/atomos-held-back.conf`, holds the network's unit in its start (`/usr/bin/sleep infinity`, no start timeout) in place of its attach, and the unit is started again without waiting, its refusal of a restart by hand lifted for that restart alone -- its stop takes the network's entries and statement away, and its Kea, bound to it, stops and waits behind it. Within a minute the network's Kea must be out of the start it ran in, and for three seconds after, a look every tenth of a second, it must hold no packet socket on the interface; every other network's Kea must run in the start it ran in before. Then the releasing script takes the drop-in away and starts the unit again, and within a minute its Kea holds a socket on the interface again, the others still undisturbed. It exits 0 where all of that held, and 1 saying what did not |
| Whether a card of a bond plugged in again while the machine runs is judged for the bond's networks by a unit of its own, and nothing of the bond's stops for it, run as `atomos-testd card-returned <interface> <number> <vlan> <socket> <card>` | It can take the card off its bus and watch, as root. No claim asks it: it has the kernel refuse the card's unit's run, which takes the program off the card, and atomos never takes a protection away to see whether it may (D-20261224-1421) -- the QEMU test of the router runs this command by a test of the machine's own, on a machine nobody uses (decision 0086, amended 2026-12-27). It is handed the first network Kea serves on a bond of two cards or more, the network's number, the VLAN it arrives tagged with (0 for none), and the bond's first card by its socket and by the name its unit is known by -- the bond's first network and the card's number there, `<network>-<number>` -- as atomos-config says them (`atomos_config::expectations::card_returning`). Where the network is on no bond of two cards or more, its unit is not active, no card is the socket or the interface's Kea does not run, it fails and nothing is taken off. Otherwise it first has the kernel refuse the card's unit's run: it takes the card off its PCI bus (`/sys/class/net/<card>/device/remove`), waits up to a minute for no card to be the socket and the card's unit to stop, takes the owner's permission to write off the links' pins' directory (`/run/atomos-ingress/bpf/links`, the program's account's), so that the kernel refuses the pin of the card's link (`BPF_OBJ_PIN`, `EACCES`), and has the buses looked through again (`/sys/bus/pci/rescan`). Within a minute a new run of the unit is done with the refusal's own status, 3, and active (`active`, `exited`); `xdp-attached`'s check of the card fails and names the card with the kernel's reason, as the unit states it in `/run/atomos-ingress/cards/<socket>/refused`. The permission is then given back, whatever came of it; the unit's run is still the one the kernel refused -- not run again -- and that run said exactly one line at the journal's error level -- its unit's lines after a cursor taken once the unit had stopped as its card went, and its lines journald gave no unit that may be its own, never by the run's invocation, which a stream journald takes up once the run has ended does not carry (decision 0256 §1, measurement 0523). Then the daemon takes the card off its PCI bus again; within a minute no card is the socket, and every network's Kea -- the bond's networks' among them -- is in the start it ran in. Then it has the buses looked through again (`/sys/bus/pci/rescan`): within a minute the card is the socket again at another index, the bond holds as many cards as before (its `lower_*` links), the image's program runs on the card, as `xdp-attached` asks of a card, and a DHCP discovery tagged with the VLAN -- a priority tag for 0 -- run through the live program as arriving on it leaves a record under the network's number, as `xdp-judged` asks; the image's program runs on every card of the bond; the network's unit is in the start it was in -- never started again: the card's own unit judges the card -- and every network's Kea is still in the start it ran in. It exits 0 where all of that held, and 1 saying what did not |
| The run of a unit a claim started after preparing something, and the cursor its lines are read after | It asks systemd's manager on the bus through atomos's one client of it: `atomos-testd service-manager run UNIT SECONDS` holds the unit loaded from the start on (`Unit.Ref`, so that systemd collects no unit nothing else holds between the load and the start, whose run it would then say by `UnitNew` alone), waits, within the seconds counted from its connection to the bus, until no run of the unit is under way and no job is queued -- or the unit waits to be started again, which a start hurries into a run begun at the request --, then takes the journal's cursor once journald has written what it was sent before (`journalctl --sync`, as `journal-cursor` does) and asks the unit once more -- a run begun between the rest and the cursor is waited out and the cursor taken again --, says it (`Cursor=`), starts the unit, and waits for the first run the manager says after that to end -- its end judged by the unit's state only after the job's, as systemd says a run's invocation first while the unit still stands at rest with the job queued -- and names it (`InvocationID=`); first a `Waited=` line for each run it waited out, once, naming the run under way or, where only a job was queued, the run the unit ended last. A plain `systemctl start` is merged into a run under way, which read the machine before the preparation: the threat feed's claim of a needed address was judged so on 2026-12-27, a start of the fetcher queued as the claim before's run ended having begun one. The run's lines are its unit's after the cursor (`atomos_config::expectations::reading::run_of`), never its invocation's (decision 0256 §1, C-JOURNAL-1): the lines of a run waited out lie before the cursor however late journald read them from the run's stream, since the run's processes have ended and the synchronisation takes in what they left in journald's sockets -- shown by the service manager's QEMU test with journald held through the run's end and let go only once the step's synchronisation waits for it, and the breaker of a cursor taken without the synchronisation, after which they lie. Where no such run is named within the seconds, it says what it got -- the run still under way, or the start's end with none begun -- and fails, as `systemctl start` fails where the start's job failed, its cursor said all the same for the lines that say why. A claim's script takes it by `atomos_config::expectations::fresh_run::started`, which holds the cursor in `$cursor` |
| What a unit is handed as its credentials, without saying what they hold | A claim's script starts the daemon as the program of a unit of its own, `atomos-testd read-credentials <default> <name>...`: every file of the unit's credential directory (`$CREDENTIALS_DIRECTORY`, where systemd puts what it read for the unit as it started it) opened, read to its end and let go, and said read by its name -- or, where it holds `<default>` and nothing else, what systemd hands in place of a source that does not read (`SetCredential=`), said handed its default, not its file, and not counted; every name it was told and found no file of said not handed, every file of a name it was not told said handed undeclared, and last how many of the names it was told it read. It never says or keeps what a credential holds -- a name, a count and the system's error of a read alone; of each file it holds no more than the default and one byte, to tell it from the default, and wipes them at once -- and succeeds only where every name was read and nothing else was handed (`updates:quorum_uncredentialed`) |
| Which keyboard layout the console has loaded | It reads the map the kernel is holding with `dumpkeys` and compares it with the keymap console-setup compiled from the named layout when the image was built -- the one `cached_*.kmap.gz` in `/etc/console-setup`, which no boot compiles again ([keyboard](../modules/keyboard.md)) -- key by key and letters included — the letters are what a layout is about, and `dumpkeys` writes them in the kernel's own encoding, which is read as the character. True whichever service applied it, false when nothing did, and false when either cannot be read: nothing to compare is not agreement. Broken by binding one key the claim compares to `@` with `loadkeys`, and mended by loading the compiled keymap back |
| Which time zone the machine is in | It asks the C library for the time twice — once as the machine sees it, once with the zone named — and compares. Correct in every season, and no table of zone abbreviations to keep. Two zones that keep the same time today, Berlin and Paris, are not told apart: what is asked is the time every program reads, and the zone's name is what the `/etc/localtime` claim asks |
| Whether the clock answers a time request on an address | It asks, the way a client does: one NTP request from a socket of its own, and only a server's reply to that request counts — mode 4, with the request's transmit time given back as its origin. A clock that has nobody to ask yet still answers, saying so, and that is an answer: whether it is synchronised is a question about the networks it asks |
| That no private key material is under a directory | It can walk it: every regular file, a text file up to 16 MiB and a binary by its beginning, each judged by the one judgement of a private key the build's audit refuses by (`atomos_secret_patterns::private_key`), links not followed, and not into `/proc`, `/sys`, `/dev` or `/run`, which are the kernel talking rather than the image. A directory or a file it cannot read fails the claim — what could not be looked at was not seen to hold no key. Nothing is excused: the machine's own SSH host key lies under `/run`, made there ([ssh](../modules/ssh.md#hardening)), and ssl-cert's snakeoil pair is made nowhere (the cryptography standard of 2026-12-13), so one found is a leak like any other key ([what a package makes for one machine](../modules/apt.md#what-a-package-makes-for-one-machine)) |
| Whether a copied file holds what its source holds, has the mode its source gives it, and whether a copied tree holds its source tree | It reads each where it lies and holds it to [the record of the copies' sources](#what-each-copy-was-copied-from) the test lays beside it -- each source's SHA-256, never its bytes. An image tested without the project it was built from has no such record, and the claims are said elsewhere |
| That nothing under a directory keeps a log of its own | It can walk it: every regular file but the excused ones, which are the journal's, is a file somebody writes a log into beside the journal. A link is neither followed nor counted — `README` points at systemd's documentation, and a log that is a link to `/dev/null` is a log of nothing — and a directory is no log. A directory it cannot read fails the claim |
| That no unit of root's that may open a local socket reaches systemd's manager | It asks from inside each, as `manager-out-of-reach` ([decision 0327](../decisions/0327-who-acts-on-the-service-manager.md)): every running unit written under `/etc/systemd/system`, of root's, outside the test's slice, whose address families admit `AF_UNIX`; its main process's groups taken first -- a user namespace of a unit's own denies `setgroups(2)` inside -- then its namespaces entered (`nsenter --all --preserve-credentials`), its uid and bounding set taken under `no_new_privs` (`setpriv`), and the daemon run there again as `manager-reached`, which connects to each of the manager's sockets -- those PID 1 holds that no socket unit listens on for another service, but the notify socket -- by its path and through every `/proc/<pid>/root` the unit's `/proc` shows. The unit's system call filter is not laid: it admits a local socket, which is what is asked. The system bus is asked the same way, and held reached only by a unit whose file says why (`X-AtomosManagerByBus=`). Its arguments name, as `<unit>=<grant>`, the unit a grant of CONTRIBUTING §15 lifts whole -- k3s's, the container host's exception -- which is passed over and said not judged where its unit file says the grant (`X-AtomosWholeProc=`); every other unit is judged |

| It cannot answer | Who can |
| --- | --- |
| Whether a port answers **from another network** | [The prober](#as-the-prober), from a card on that network — asking the host whether it is listening is not the same question |
| Whether traffic crosses between two networks, or a port is forwarded | The same |
| Whether the build produced an artefact | Something that has the build's output |

A claim it cannot answer is reported as **elsewhere**, never as passed. That is
the whole discipline: a checker that quietly treats what it cannot see as
correct is worse than no checker, because it produces a green line.

## Its command line

```
atomos-testd COMMAND [OPTION]... [OPERAND]...
atomos-testd verify [CLAIMS]
```

Every start of the daemon names a command. `verify` is the daemon proper:
it judges the claims of the expectations file `CLAIMS` --
`/usr/lib/atomos/expectations` where none is named, which is the file the
test's unit names (`ExecStart=/usr/lib/atomos/atomos-testd verify
/usr/lib/atomos/expectations`) -- then serves the line protocol of [asked on
its line](#asked-on-its-line). Verification is the word for what it does:
judging a system against claims derived from what it was specified to be.
Every other command is one of its parts started on its own -- by the daemon
itself, in a namespace, under socat or systemd-run, or by a claim's script
-- each described where its claim is: the journal's (`journal-cursor`,
`journal-says`, `read-journal`), the world's servers
(`serve-dhcp`, `serve-dns`, `serve-update`, `serve-provider`, `serve-page`,
`serve-time`, `serve-scanners`, `listen`), the prober's askers and checkers
(`ask-time`, `ask-nts`, `ask-scanner`, `ask-signer`, `audit-tls`,
`audit-ssh`, `horizon`, `ask-certificate`, `time-connections`, `send-syn`, `watch-segments`,
`flood-discoveries`, `flood-syns`, `announce`, `hear-reflections`,
`flood-announcements`, `service-manager`, `confinement`, `xdp-stopped`,
`mark-unsynchronised`), the attackers (`hold-threads`, `fill-memory`), the
test's devices (`air`, `attach-ppp`), the cost of reading the system
(`read-cost`), which of its files are in memory (`resident-pages`) and
one PAM transaction of the machine's own (`pam-asks`: authentication with
the password its standard input gives, then the account, each status said
in Linux-PAM's names, which the QEMU test of PAM's fallback reads, roadmap
M4.353 -- the one part of the daemon that links Linux-PAM, decision 0039
as amended 2027-01-01). The commands not yet declared word by word -- `ask-page`,
`ask-from-vlan`, `card-returned`, `carry`, `grant-device`, `held-back`,
`io-uring`, `load-profiles`, `manager-out-of-reach`, `manager-reached`,
`mapping`, `opened-beneath`, `confinement-within`, `set-kernel-setting`, `draft-writes`, `trace-rest`, `hold-accessibility-bus`, `uncarry`, `unlink`, `vxlan`,
`weighed` and `write-xor-execute` -- take their words in POSIX's order, the first ending the options, and read them themselves,
as each is described where its claim is.

The words are read by atomos's one reader of command lines,
`atomos-arguments` (GNU `getopt_long`'s grammar, D-20261223-0659-4), by the
tree in the daemon's library (`atomos_testd::command_line`) and the kinds
of words it reads there (`atomos_testd::values`), which every test of a
starter of the daemon reads its words with too. Options may stand
anywhere among the operands; a command whose words are handed on to another
program -- `journal-says` and `read-journal` to journalctl,
`watch-segments` to the program it starts -- takes them
after `--`, which ends its own options. `--help` and `--version` are
answered at every level. A word the tree does not take is refused with
status 2 in GNU's words -- `atomos-testd: unknown command 'stop'`, `missing
command`, `unrecognized option '--boot'` -- and the pointer to
`--help`; a command that cannot do what it was told fails with 1.

## The file it reads

`/usr/lib/atomos/expectations`, written by the build. One claim per line, fields
separated by a tab:

```
<id>	<level>	<origin>	<kind>	<field>…
```

For example, a claim at level 2 from line 17, column 11 of the configuration,
that `/etc/hostname` holds `gw01` — the line both halves are tested against,
read from this page:

```
area:facet	2	hostname:17:11	file-contains	/etc/hostname	gw01
```

- **id** — `<area>:<facet>`, the same string the build prints.
- **level** — `1`, `2`, `3` or `4`.
- **origin** — `<field path>:<line>:<column>`, the place the value is written
  at as every error of a configuration names it, or `<field path>:-` for a
  claim that came from a default rather than from something somebody wrote. A
  place in the project file rather than in the machine's own -- a machine of a
  project takes its name, its domain, its clock and what is a network's own
  from there -- is said with the file before it:
  `atomos.project.yaml: domain:9:9`. A claim that two declarations decide
  names the other after a comma: `files.from:6:11, files.replaces_atomos:8:23`.
- **kind** and its fields — the table below.

Every field is escaped: a backslash becomes `\\`, a tab `\t`, a newline `\n`, a
carriage return `\r` (`atomos_test_answer::escape`). Nothing else is escaped and
nothing is quoted, so a parser needs no state beyond "the last character was a
backslash", and no reader that ends a line at a carriage return too takes a field
apart. A line ends at a newline and only there: a carriage return a file holds
unescaped is part of the field it is in. A field a kind may leave out is
`-` where more of the kind's fields follow it -- the address a name resolves
to, the entry a page opens in -- and absent where it is the kind's last: the
text a page holds, the days a certificate is to be valid for. A list -- an argument vector,
the paths excused -- is the last fields, as many as it has; the ports
`exposed` names are one field, joined by commas, `-` where there are none.

Each kind, its fields and what each field has to be are defined once, in
[`atomos-test-world`](../../crates/atomos-test-world/src/claim/mod.rs): the
build writes the claims with that definition and the daemon and `atomos test`
read them with it.

| Kind | Fields |
| --- | --- |
| `file-equals` | path, contents |
| `file-contains` | path, needle |
| `mount-option` | place, file system type, option; the claim is that the file system of that type seen at the place -- the last mount the kernel's mount table names there -- has the option among its own options, its superblock's, the word whole (`atomos_mounts`): `/sys/fs/cgroup`, `cgroup2`, `favordynmods` on a desktop machine (rule R22.51). A word elsewhere in the table, a volume's place or label, never makes it hold |
| `kernel-setting`, `kernel-setting-not` | name, value; the claim is that every kernel setting the name matches holds the value -- or, `kernel-setting-not`, holds another -- as the daemon reads it under `/proc/sys` itself, no program asked. The name is spelled as `sysctl.d(5)` spells one: its parts separated by `.`, a dot within a part -- a VLAN's interface -- written `/` (`net.ipv4.conf.eth0/10.rp_filter`); or, where its first separator is a `/`, the path under `/proc/sys` itself, a dot a dot (`net/ipv4/conf/eth0.10/rp_filter`); a `*` within a part stands for any run of characters there and never crosses a part (`net.ipv4.conf.*.accept_redirects`). A value is compared word by word, as the kernel prints a setting of several (`32768\t60999`) and a configuration writes them (`32768 60999`). A name that matches no setting fails either, and so does one that is no name: a claim over nothing would hold whatever the kernel did |
| `mounts-held` | the machine's table of mounts, four fields a row -- a place, `at` or `beneath`, a file system's type or `-` for any, the mount's options apart by commas or `-` for none -- in the order the rows are tried ([storage](../modules/storage.md#the-machines-mounts)); the claim is that every mount of the kernel's mount table (`atomos_mounts`) has every option of the first row that holds for it: at its place, or at or below it, and of its type where the row names one. A mount without one, or one no row holds for, fails it, each named with its place, its type and the options it has |
| `nothing-raised` | a directory; the claim is that at it a set-user-ID and set-group-ID copy of `/usr/bin/id`, given to `nobody`, runs as the daemon that starts it -- root, root's group -- and that a device node made there, `/dev/null`'s numbers, does not open (`EACCES`): what the kernel answers of the mount the directory is on, never what its options say. The device itself is opened beside the node, so that a refusal is the mount's, and the daemon is asked that it runs without `no_new_privs`, under which no set-ID bit raises anything anywhere: a device that does not open, or `no_new_privs` set, fails it. Made in a directory of the daemon's own below it and taken away after. A place where nothing runs (`noexec`) fails it too, the program's start refused: no place the table tries is one |
| `kea-serves-not` | an interface; the claim is that the kernel has it, that some network's Kea of atomos's (`atomos-kea@<network>.service`) holds a packet socket, and that none holds one on it, as `/proc/net/packet` and each Kea's descriptors say -- with no interface or no Kea serving anywhere, no socket on it is no evidence and fails |
| `time-source-answers` | a source's name; the claim is that the time service's record, `/run/atomos-time/status` read by the record's own reader (decision 0207), lists that source, its name compared whole, answering: `agreeing`, `outvoted` or `unsynchronised`, not `unreached` |
| `sshd-reads` | pairs of a keyword, as `sshd -T` prints it in lower case, and a value; the claim is that sshd's own reading of its configuration, `sshd -T`, has for each keyword named exactly the values given with it, in order -- a keyword given once is read once |
| `fully-named` | `host` and a name, or `device` and a class, then a domain; the claim is that the kernel's host name, `/proc/sys/kernel/hostname`, resolves through `getent ahosts` -- getaddrinfo(3) with `AI_CANONNAME`, as `hostname -f` asks -- to the canonical name `<name>.<domain>`, a device's name its class, `-` and the first eight digits of `/etc/machine-id` |
| `capabilities` | a unit, then sixteen hexadecimal digits, a bit for each capability (capabilities(7)); the claim is that the unit runs a main process, as `systemctl show -P MainPID` says, and that each of its capability sets -- `CapInh`, `CapPrm`, `CapEff`, `CapBnd`, `CapAmb` in `/proc/<pid>/status` -- is those |
| `memory-available` | bytes, then `at-least` or `less-than`; the claim is that the memory the kernel estimates it can give without swapping, `MemAvailable` in `/proc/meminfo`, is that many bytes or more, or fewer |
| `memory-share` | a file's path or `upper`, then the least and the most share, in whole percent; the claim is that what the file holds as a number of bytes -- or, for `upper`, the size of the writable layer the root lies under, `/` an overlay by the magic number statfs(2) says and its size statvfs(3)'s fragments times their size -- is, as a share of `MemTotal`, the memory the kernel manages as sysinfo(2) counts it, rounded down to a whole percent, within the two |
| `space-available` | path, bytes, then `at-least` or `less-than`; the claim is that the space free to an unprivileged writer on the file system the path is on, `statvfs(3)`'s available fragments, is that many bytes or more, or fewer |
| `arc-limits` | the file cache's share in per cent; the claim is that OpenZFS's cache took the most `atomos-pools arc` derived -- `c_max` in `/proc/spl/kstat/zfs/arcstats` is the share of `MemTotal` in whole bytes -- and holds the least OpenZFS 2.4.5 derives beside it as `c_min`: a thirty-second of the memory, or half the most where that is not below the most, never below 32 MiB. Read from the cache's statistics, never from the parameter `zfs_arc_max`, whose file still shows a most OpenZFS ignored |
| `symlink-ends-with` | path, suffix |
| `file-mode` | path, bits in octal |
| `file-owner` | path, user name |
| `file-group` | path, group name |
| `file-acl` | path, an entry of its access control list as `getfacl` writes it: `group:adm:r-x` |
| `password-locked` | account; the claim is that no password opens it: its entry in `/etc/shadow` holds a password field that begins with `!` or `*`, which no hash `crypt(3)` writes. An empty field, a hash, and an account the file has no entry for fail it. Read by the daemon itself: `passwd`, which once said so, is on no image ([decision 0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md)) |
| `memory-overwrite-requested` | none; the claim is that the firmware is asked to overwrite the machine's memory at its next start: the TCG Memory Overwrite Request's byte in efivarfs (`MemoryOverwriteRequestControl`, PC Client Platform Reset Attack Mitigation 1.2, section 4.1), past its four bytes of attributes, with its bit 0, `ClearMemory`, and its bit 4, `DisableAutoDetect`, set -- `0x11`, as atomos-init writes it at every start over the kernel's `0x01` (decision 0250; roadmap M4.332). The kernel's byte alone fails it: a firmware may leave memory as it is after a stop it finds orderly. A request of another size or one that cannot be read fails it; a firmware that keeps no request makes it the firmware's own question, `elsewhere`, never failed, naming the firmware by what it says of itself (`/sys/class/dmi/id/bios_vendor`, `bios_version`). Read by the daemon itself, which can answer `elsewhere`: a command's claim holds or fails |
| `no-private-keys` | directory, then each tree a service keeps the machine's own keys in, passed over with everything under it -- a cluster member's k3s data on its pool (decision 0148); the claim is that no file under the directory but those looks like private key material |
| `no-log-files` | directory, then each path excused with everything under it; the claim is that no regular file is under the directory but those |
| `unbuilt` | why, then a claim of any other kind and its fields: a claim about something the configuration says and nothing builds yet. It is asked like the claim inside it; where that holds it is `ok`, and where it does not it is `unbuilt`, with why — never `failed` |
| `provoking` | the refusal its probe provokes -- its enforcer, wall and object, as a breakers line's `refusing` says them --, then a claim of any other kind and its fields -- or, where its probe provokes more than one refusal, another `provoking` inside it, one for each refusal (`hardening:confinement/seccomp`, whose child its filter ends at two calls) --: a claim whose probe an enforcer refuses on purpose (a shell in a unit's sandbox asking for a socket the unit may not open). The daemon marks the journal, asks the claim inside it, and where that holds excuses from `nothing-refused` the refusals it declares that came since; where none came it is `failed`, as its probe was not refused as it says, and where the claim inside does not hold, its answer is the claim's and its refusals stand (the coordinator's ruling of 2026-12-29 on denialsall's review). The kernel's records it excused are said on a line of their own, `TESTD excused` (["What it says"](#what-it-says)) |
| `once-started` | a unit, by its whole name, and the seconds its start is waited for at most, then a claim of any other kind and its fields -- or another `once-started` inside it, where the claim waits for two starts one after the other (`time:synchronised_target`: the boot's wait for the clock, then the target's own start): a claim asked once its unit's start is over -- no job queued for it and the unit not `activating`, as its manager says it by its own signals (`PropertiesChanged` of the unit on the system bus, subscribed before the unit's state is read), never asked again and again -- so that what the boot holds back behind the wait for the clock, a timer on the calendar or a certificate checked by the clock, is judged once, on the event it needs. Once the start is over, it is answered as the claim inside it; where the start is not over within its seconds, it is `failed`, with the unit as its manager said it last, and the claim inside is not asked. `atomos test` waits for its answer the seconds of each wait besides what the claim inside is given (`atomos_test_world::patience::patience_of`), and it is broken as the claim inside it |
| `timezone` | the zone, as `tzdata` names it |
| `keymap` | the layout, as the configuration writes it |
| `writes-declared` | each path declared beside `/var`; the claim is that this start wrote nowhere but where the state model says a start writes (STD-STRUCT-27): below `/var`, at or below a declared path -- the state model's (`atomos_config::state::BESIDE_VAR`): `atomos-init`'s own, such as `/etc/machine-id`, the account databases' lock PID 1 takes for a dynamic user, and the link k3s makes at its default place to the kubeconfig it writes under `/run`, each with its writer and why; and each person's home -- or among a test image's own parts, which the image lists at `/usr/lib/atomos/test-parts`. What the start wrote is what the root's writable layer holds, which `atomos-init` shows read-only at `/run/systemd/overlay-sysroot`: every entry of its `upper` directory but a directory, and a directory that holds nothing, each recorded on a line of its own -- an empty directory of the image's too, as no start leaves one where it took its write away again, and no directory's owner, mode or extended attributes judged against the image's (roadmap M15.143) -- escaped as the test world's fields are (`atomos_test_answer::escape`: a backslash, a tab, a line feed, a carriage return). Judged of the layer as it was when the daemon started in this boot, before it asked anything -- what a claim does after, a login it opens, a breaker's copy, is the test's -- which the daemon records at `/run/atomos-start-written` and never reads again (a record not made fails the claim, with why where the daemon that tried says it); the answer names each path written elsewhere, with how far into the start its entry came into the layer (by the clock as the daemon reads it, off by any step of the clock between: a help to find the writer, which nothing judges by) |
| `machine-id-kept` | none; the claim is that the kernel's log of this boot holds `atomos-init`'s line that it kept the machine ID on the ESP — read or made now — and that it is the ID in `/etc/machine-id` |
| `devices-translated` | none; the claim is that the IOMMU translates what every PCI device reads and writes, strictly (REQ-PERIPHERAL-101): the kernel registered an IOMMU (`/sys/class/iommu` holds one), every device in `/sys/bus/pci/devices` is in a group (`iommu_group`) -- but a host bridge (class `0x0600`) and an IOMMU's own function (`0x0806`), which master no DMA through one and are named apart where they are in none --, and each group's domain (`/sys/kernel/iommu_groups/<n>/type`) is `DMA`: translated, a mapping taken back gone at once; never `identity`, which lets the device reach all memory, nor `DMA-FQ`, which keeps a mapping taken back until a batch, nor another. A machine with no IOMMU holds it only where a sign says it is a virtual one (`atomos_hardware::hypervisor`), whose devices are its host's to contain, and is named so; one of its own fails, and so does one with an IOMMU and no device in a group. What the firmware did before the kernel (a Thunderbolt domain's `iommu_dma_protection`) is no part of it: the machine's posture says it (REQ-PERIPHERAL-103). The answer names every device it judged by, with its group and domain, and each that fails with why |
| `sockets-attributed` | each tunnel the configuration declares -- `wireguard/<network>` or `links/<name>` -- then its UDP port, pair after pair, or nothing; the claim is that every socket of the machine and every name owned on its system bus has an owner by the rules of [what its sockets are](#what-its-sockets-are) -- none of unknown owner (roadmap M3.170) |
| `listeners-declared` | each network the machine is on, by its name, what the machine is on it -- `provider` for one it serves, provides, addresses and answers on, `consumer` for one somebody else runs --, then the TCP ports `openings` opens on it apart by commas, `-` for none, triple after triple -- a machine that serves no network has no such claim --; the claim is that every TCP listener outside the test's slice that listens on an address of a network it serves -- at a wildcard, at an address the network's link holds, or bound to the network's device -- is at a port declared on one of the networks it listens on (roadmap M3.170). A listener at a wildcard listens on every network the machine is on, and holds where one of them opens its port -- a served one, or one somebody else runs that the service is reached from, SSH from the uplink alone, a page from the internet --; each served network it reaches, where the firewall alone keeps it out, is said with it, in the answer and on its line (`kept-out=`). Asking its port of every network it reaches waits for services bound to the networks they serve (roadmap M3.284) |
| `udf-read-only` | the directory the disc is written to and mounted under, `/run` on every machine; the claim is that the kernel mounts UDF, read-only (Q-636). The daemon writes a disc image laid out as Windows' installation media are -- UDF 1.02 behind an ISO 9660 volume that holds a note alone, its partition read-only by its access type, `autorun.inf` at its root and `sources/install.wim` of 5 GiB less 8 KiB in six extents, its last block written and the rest a hole -- to a directory of its own under the one named, and mounts it through a loop device with `mount`, in the C locale so that its words are util-linux's own: first `--read-write`, which never falls back to read-only and must be refused as write-protected (a refusal for another reason fails the claim); then `--read-only`, which must mount it as `udf` with `ro` among its options in `/proc/self/mountinfo`, the note not shown, `autorun.inf` as written, `install.wim` of its length, nought in its first block and its last block, past 4 GiB, as written. It unmounts whatever is mounted there -- a mount that ran past its time included -- and fails if something stays mounted or the kernel's table of mounts cannot be read, or if the image or its directories cannot be taken away, and takes the image and the directories away whatever happened; its answer says what `mount` said when it refused. A mount or an unmount is given 60 s |
| `xdp-verdicts` | none; the claim is that the kernel, running the image's own XDP ingress program (decision 0086) on frames the daemon makes, gives each the verdict the program is for and keeps every record it should. The daemon loads the object at `/usr/lib/atomos/xdp/ingress.o` itself -- a fresh instance for each scenario, with maps of its own, attached nowhere -- enters a network with every protection at (the port, untagged) and a second at (the port, VLAN 30), writes the scenario's clients with a lease into its table for both, and runs it by `BPF_PROG_TEST_RUN` as arriving on the loopback, the one interface every machine has: the kernel refuses an index no interface has, so the loopback's index stands for the port the frames arrive on: a martian source, an unspecified one to a unicast address, TCP flags no stack sends and a martian behind a priority tag (VLAN 0) are dropped, as the ruleset's early chain drops them; a martian tagged for VLAN 10, which is none of the instance's, is dropped as the port's; an ordinary segment, a SYN, a segment tagged for VLAN 10, a DHCP client's first message and its unicast discovery from 0.0.0.0 pass; an IPv4 header of version 6 and one of four words are dropped, whatever they carry, as the stack refuses them; frames tagged for the instance's VLAN 30 are judged by the VLAN's budgets, a client with a lease let five at once and the newcomers sixteen, while the port's own budgets stay untouched; frames with a tag within VLAN 30's are judged as the kernel strips their tags -- a martian behind both dropped, an ordinary segment behind both passed, a third tag dropped, a second tag the frame is too short to hold dropped, and the VLAN's sixteen newcomers at once whether the tag within is a priority tag, VLAN 99, which the instance does not have, or VLAN 30's own within a priority tag, and not one more of any of them, while its client and the port's newcomers keep their budgets; a known client's source borrowed by frames asking for other hardware addresses is a newcomer, four at once and not a fifth -- and so is one naming the client's address with a length of 16 -- while the client asking for itself keeps its five; messages to a server's port 67 as Kea's packet filter takes them -- from port 1234, from a relay's port 67, and claiming in their IPv4 header no room for UDP's -- are each a newcomer's, four at once and not a fifth, and a client with a lease asking from port 1234 keeps its own five and not a sixth; a client with a lease is let five messages at once and not a sixth; a newcomer four and not a fifth; of twenty newcomers at once the first sixteen pass, and none of the twenty passes when it asks again; and after 300,000 broadcasts and 300,000 discoveries from made-up sources a client with a lease still passes, a host's record from before the flood is kept, and no more records were made than the budgets of new records let. It holds where every verdict and record is the program's; its answer says, beside, what the kernel measured a passed and a dropped frame to cost, the mean of 100,000 runs each, and how many records the flood made. What a flood that borrows a neighbour's address costs the neighbour once it ends is measured beside, each on an instance of its own: a flood sent from the address of a newcomer, one that holds no lease, asking for made-up hardware addresses under it, and a flood that borrows a client's address and its hardware address both, its own discovery -- each its owner's budget per source and one more at once, the newcomer's four and the client's five; the owner then asks every 100 ms, counted from the moment the flood's last frame has run, for two of that budget's intervals and half a second more. Every verdict is held to the ones the budget's generic cell rate algorithm can give at a moment the frame ran, a moment that lies between the instant it was handed to the kernel and the instant the kernel asked for the next -- a frame let through before the budget can let it, or dropped once it must be let through, fails the claim, naming it -- and the answer says when each owner was let through again after the flood and a second time, a whole exchange: within one interval and two, 2 s and 4 s for the newcomer, 1 s and 2 s for the client; an owner not let through twice while it asked fails it. A client with a lease whose address alone is borrowed loses nothing, as the scenario above holds. A measuring run the kernel cuts short -- it ends a run of many with `EINTR` where `signal_pending()` holds between two of them: a stop and a continue, a cgroup's freezer, a debugger, a signal with a handler -- is made at most five times in all, as libbpf makes a load again that the verifier gave up on for a pending signal, and the answer says how often it was made again (`atomos_ingress::xdp::runs`); cut short at every attempt, it fails as cut short, and a run the kernel refuses fails as refused, its error said as its cause. What that retry relies on the claim asks of the machine's own kernel: the daemon starts itself again as `xdp-stopped`, which loads an instance of its own as the claim does and runs the frame measured to pass as it is told on its standard input, saying on its standard output what came of it (and on its standard error, which the daemon reads once it ended, why it could not); the daemon stops and continues that process (`SIGSTOP`, `SIGCONT`: no handler, which would take `unsafe`, and a process of its own, since a stop stops every thread of the process it is sent to), continuing only once `/proc/<pid>/stat` says it is stopped -- and, while it is, reads `/proc/<pid>/syscall` for where it stopped: in the `bpf` call (321 on x86-64) with `BPF_PROG_TEST_RUN` (10) as its command, or anywhere else. Only a stop that fell into that call is judged. A run of 1,000,000 is stopped once, 5 ms after it is said to begin, and asked again until a stop falls into it; then rounds of runs of one, each 250 ms by the process's own clock, while the daemon stops and continues them each millisecond, until at least ten stops fell into a run of one. It holds where the run of many a stop fell into was cut short and made again to the verdict pass, no run of one was cut short and each passed; and says so: in which round the stop fell into the run of many and how often it was cut short, how many runs of one were made, and how many stops fell into one of how many sent. A kernel that did not cut short a run a stop fell into -- that restarted it, or ran it to its end -- ended it with another error, or cut a run of one short, fails it, naming what it did; every wait for the process ends within 30 s, a failure to have enough stops fall into runs by then said as that |
| `xdp-attached` | interface; the claim is that the XDP program the kernel runs on every interface the network's frames are judged on -- its port, the interface itself or for a VLAN the one `/sys/class/net/<interface>/iflink` names, and where that port is a bond each of its cards (`lower_*`) -- natively or generically, is the image's ingress program: the link the kernel describes over route netlink names a program on it by its id (`IFLA_XDP`), the kernel's description of the program of that id (bpf(2)) calls it `atomos_ingress`, and its tag is the tag the kernel gives the object at `/usr/lib/atomos/xdp/ingress.o`, which the daemon loads itself to ask, and that object's SHA-256 is the one `atomos-ingress` pins. Asked of every network the program protects, and asked again while the machine settles (level three): a network's unit attaches once its interface is there, and NetworkManager makes a VLAN's or a bond's after the boot began |
| `xdp-judged` | interface, the network's number, its VLAN; the claim is that the live program judges a frame tagged with the VLAN as the network's on every interface its frames are judged on (decision 0086). On each -- the port, or each card of the bond it is -- the daemon runs the pinned program once (`BPF_PROG_TEST_RUN`, on its live tables) on a DHCP discovery tagged with the VLAN from a hardware address made up afresh for each asking -- the live tables keep every record a frame made, and an address an asking before sent from would find its record there whatever the program judges now -- as arriving on that interface, and the program must have recorded the source -- a newcomer, or a broadcaster -- under the network's number. Asked of each tagged network whose newcomers or broadcasters the program holds to budgets |
| `xdp-uncarried` | interface, a VLAN; the claim is that the live program drops a DHCP message tagged for a VLAN the port does not carry before any packet socket of the network's reads it, and lets the same message through untagged (decision 0086, measurement 0487). On each interface the network's frames are judged on -- the port, or each card of the bond it is -- the daemon runs the pinned program once each (`BPF_PROG_TEST_RUN`, on its live tables) on a DHCP server's offer to a client (UDP from 67 to 68) tagged with the VLAN, a client's discovery tagged with it, and the same offer untagged, each from a hardware address made up afresh for each asking. The two tagged must be dropped and the untagged let through; it fails naming the frame and the interface where one is not, and is not asked where the interface or the pinned program is not there. Its breaker is the daemon's own, `atomos-testd xdp-carry <interface> <vlan>`: under the pins' lock (`/run/atomos-ingress/bpf`, as the program's units take it), an entry for the VLAN on each such interface in the live table of interfaces, naming the network the entry of what arrives there untagged names -- the program then judges the VLAN's frames as the network's and lets the offer through; `atomos-testd xdp-uncarry <interface> <vlan>` takes each such entry away again. Each exits 0 where every entry was written, and 1 saying why one was not |
| `xdp-served` | interface, which Kea serves; the claim is that the network's own Kea serves it as the ingress program protects it (decision 0086). Where the kernel has the interface: `atomos-kea@<interface>.service` runs, the network's statement (`/run/atomos-ingress/protected/<interface>/port`) names the port the interface is on now, and its main process holds a packet socket on the interface (`/proc/<pid>/fd` against `/proc/net/packet`). Where the kernel has it not: the network's Kea does not run -- bound to a unit bound to the interface -- and the boot's assessment (`atomos-ingress-assessment.service`, this boot) said the interface missing at the journal's critical level -- a fault of the hardware, which fails no boot |
| `dhcp-restarted` | a VLAN's interface, which Kea serves, the script that takes it down, the script that brings it up again, the script that stops its Kea, the script that starts it again; the network beside, the machine's own address there, the script that stops its Kea, the script that starts it again; the claim is that a VLAN's Kea serves its own interface and no other network's Kea takes it, in the state in which Kea 2.6.3 took the gateway's `voice` VLAN, made by the claim (decision 0086, keavlan). Every running `atomos-kea@<network>.service` must first hold packet sockets on its own network's interface alone (`/proc/<pid>/fd` against `/proc/net/packet`); where the VLAN's or the beside network's Kea does not run, the claim fails and runs nothing. The daemon, by `sh -c` as root: stops the Kea beside and holds DHCP's port 67 at its address (bound without `SO_REUSEADDR`, so that Kea's own bind fails); takes the VLAN down (`nmcli connection down`), and within twenty seconds its interface is gone; starts the Kea beside again, and within twenty seconds its journal, read after a cursor taken before its start, says `DHCPSRV_OPEN_SOCKET_FAIL` -- it looked for its interfaces without the VLAN; Kea 2.6.3 tries again, each Kea of atomos's ends and is started again by its unit; brings the VLAN up again (`nmcli connection up`), an interface made after the Kea beside looked, and within twenty seconds it has another index and its Kea runs in a start of its own; stops that Kea, and for six seconds -- longer than the five a Kea waits, unless told otherwise, between tries -- no Kea may hold a packet socket on the interface: Kea 2.6.3, trying again, opened the interface made since it started as its own. Then, whatever it found, the port is let go and both are put back: the VLAN brought up where it was left down, the Kea beside stopped and started again, the VLAN's started again; within a minute each holds its socket on its own interface alone in a start of its own, and every other network's runs in the start it ran in. Where the state was made and the putting back failed too, both are said. The network beside goes without DHCP from its Kea's stop until it holds its port again, the port held at most sixty-six seconds beside the scripts' own time. Asked once a machine, on the first network Kea serves that arrives tagged, beside the first other with an address of the machine's own |
| `xdp-late-port` | interface, which Kea serves on a card, and every network Kea serves on that card, itself among them; the claim is that a port that appears while the machine runs is protected before any network's Kea answers on it, and the networks on other cards are served on (decision 0086). The daemon takes the interface's card off its PCI bus (`/sys/class/net/<interface>/device/remove`); within a minute the interface must be gone and the Kea of each network on the card stopped, every other network's Kea in the start it ran in. Then it has the buses looked through again (`/sys/bus/pci/rescan`): within a minute each network on the card is back at a new index, its Kea runs holding a packet socket on it, its unit became active no later than that Kea's start began, every other network's Kea is still undisturbed, and the image's program runs on the port, as `xdp-attached` asks. Asked once a machine, on the first network Kea serves whose port is no bond |
| `xdp-vlan-remade` | interface, a VLAN Kea serves, and the script that makes it again; the claim is that a VLAN NetworkManager takes down and makes again is protected anew before its Kea answers on it (decision 0086). The daemon runs the script (`nmcli connection down id <interface> && nmcli connection up id <interface>`); within a minute the interface is there at another index, the network's Kea runs holding a packet socket on it and its unit became active no later than that Kea's start began, every other network's Kea is in the start it ran in, and the image's program runs where the network is judged, as `xdp-attached` asks. Asked once a machine, on the first network Kea serves that arrives tagged |
| `bpf-unheld` | none; the claim is that once the machine has settled no process of the machine's own units of atomos's holds a right to the `bpf` call -- the bit of `CAP_BPF` or of `CAP_SYS_ADMIN`, which permits it too, in `CapEff` or `CapPrm` of `/proc/<pid>/status`, of a process in the machine's user namespace (`/proc/<pid>/ns/user` as PID 1's), where the call asks for it -- a browser sandbox's rights in the namespaces it makes for its pages are none over the machine's; the test's own units, the daemon's among them, which loads the image's object to ask the kernel about it, run in the test's slice, `atomos-test.slice`, and are passed over by where they run, never by their names; and that the units that load and attach the ingress program, `atomos-ingress.service` and `atomos-ingress@*.service`, have no process left, their oneshots done (decision 0086). The answer names each process by the unit that holds it, its own group or one the unit made below it, read from `/proc/<pid>/cgroup` by `atomos-peer`'s one reader through the process's pidfd, the process still there once its status is read (decision 0216) |
| `unit-active` | the unit; the claim is that its manager says it `active` (`ActiveState`) -- a unit of any kind, a service, a socket, a timer. Read of systemd's manager on its private socket, `/run/systemd/private`, as root asks it with no bus between, by atomos's one client of it (`atomos-systemd-client`): the unit's own properties whole (`GetAll`), and of a service its `Result`, `ExecMainCode`, `ExecMainStatus`, `NRestarts` and `ExecMainStartTimestampMonotonic` -- one type, read once an ask and said by one sentence, which `unit-steady` reads too, so that the two read a unit's run alike and say its restarts alike, the daemon's carried among them. A unit not active fails with its state and why in the program's own words ([below](#a-units-run-said)) |
| `unit-inactive` | the unit; the claim is that its manager says it anything but `active`, or has not loaded it (`GetUnit` answers `NoSuchUnit`), which runs no more than a unit that is `inactive` -- `unit-active` negated, read of the same run: what an operator's test of a unit with `holds: false` asks. A unit that is active fails with its state and why in its manager's words ([below](#a-units-run-said)) |
| `unit-steady` | the unit, a service; the claim is that its manager never started it again on its own within the boot: `NRestarts`, the count of the starts the manager made by the unit's `Restart=` since it last set it to nought (systemd.service(5); a start asked for by hand adds none), is nought at every ask -- one more counted where the manager is about to start it again, its main process ended and the restart's timer running (`SubState` `auto-restart`), which the count takes in only once the timer fires --, and the run asked has lasted ten seconds: a service asked sooner after its main process started, never started again, is asked once more as soon as its run has lasted them or its main process ended before -- waited for by its manager's word of the end, its `PropertiesChanged` of the service on the same socket (`MainPID` 0, `ExecMainCode` not), subscribed to (`Subscribe`) before the process is looked at, the time left at most --, so that a program that ends a few seconds after each start (realuse-r4: three) is never asked only between its start and its first end. A rise of that count is what a restarting unit is, the runtime catalogue's `unit-restarting` reading the same count's rise within a window (roadmap M7.71). The manager sets the count to nought when told to forget a unit's failures (`systemctl reset-failed`, systemctl(1)), which the daemon asks before a step's `restart <unit>` ([Asked on its line](#asked-on-its-line)), of every unit at once. So the daemon keeps, for the boot, each unit asked steady from its first ask in the boot -- the boot's baseline, nothing carried -- and, as an act makes the manager forget, reads what the manager had counted of each first and adds it once the manager has forgotten -- nothing where it did not --, carried into every ask after; a count it could not read then fails every ask after, saying so. It keeps them in its memory, which lives for the boot: it is started once a boot, and a boot begins the count and the monotonic clock anew, so nothing is carried across a boot -- a `reset` or a `reboot` begins the next with its own first ask. A breaker's and a mend's forgetting begins an experiment of its own, and forgets what the daemon carried with it. A service that restarted fails, saying how often, how its last run ended and what it said ([below](#a-units-run-said)) |
| `unit-listens` | the unit, a port as `tcp/8080` or `udp/53`, and the entry of `speaks` it follows from, as the file writes it (`http/8080`); the claim is that a listener of the unit's is at that port -- a TCP socket in `LISTEN`, a UDP socket bound and not connected -- on the machine, whatever network it serves or joins: the machine's sockets as [what its sockets are](#what-its-sockets-are) reads and owns them, a socket of the unit's own group or held by its processes, or one its socket unit holds and starts it by, which the answer names. A unit that listens elsewhere fails naming every port it does listen at beside what `speaks` declares -- "greeter.service listens on tcp/9090; `speaks` declares http/8080" -- and why in the program's own words ([below](#a-units-run-said)) |
| `pool-service-runs` | the pool, and one of the services that look after it -- `atomos-<what>-<pool>.service`, its scrub, its trim, the check of its devices' health or the watch of its room; the claim is that the pool is imported (`zpool list`), and the service, run as systemd runs jobs -- `StartUnit` on the system bus, which joins a start job of it that is queued or running rather than starting it again, its end `JobRemoved` -- ended well: its job `done` and its `Result` `success`, said otherwise with both and its main process's `ExecMainStatus`. Run once in an asking -- a round with its asks again while the machine settles, an ask on its line, a breaker's wait -- and every ask of it after in that asking answered by that run until ZFS says something new, so that asking again never meets systemd's start limit (`StartLimitBurst=`) and a claim fails for its own reason (roadmap M19.47); a pool not imported is said, the service not started, and asked again. New evidence is the count of `zpool events -H` grown since the run ended (read after the run, so the events the run itself posted are no new evidence): a service that failed while a member was still resilvering is run again once the resilver's end is posted, and holds; a count that cannot be read is said, never taken for nothing new |
| `link-held` | interface, then `carrier` or `session`, then `global`, `none` or an IPv4 address with its prefix (`10.0.0.1/24`); the claim is that the interface is there -- its carrier up, `IFF_LOWER_UP`, or a PPP session's link, `ARPHRD_PPP` -- and holds an IPv4 address of global scope, no address of either family, or that address with that prefix: asked of the kernel over a route netlink socket (rtnetlink(7); decision 0312), framed and read by `atomos-netlink`, never of a program that prints it (iproute2 leaves the image with Debian, decision 0300) |
| `hardware-seen` | the reader's unit and where it records the machine's hardware; the claim is that the unit, started again and waited for, ends well -- the machine held to the floor its image carries (decision 0099 as amended 2026-12-26) -- and that its record is what the same reader (`atomos_hardware::inventory`) reads of the machine from the daemon, outside the unit's confinement, line for line: a confinement that hides the TPM, the firmware's variables or the disks from the reader makes a record the machine contradicts. Where the unit fails, or records nothing, what it said since it was started is said (decision 0099), by no count of lines: its unit's lines after a cursor taken before the start, `journalctl --sync` first, and the lines of no unit after it by their writer -- its names, processes and user, as `journal` weighs them -- each marked as having come with no unit, since the reader says its last lines by datagram as it ends and journald may read them after it has gone (decision 0256 §1); a record that is no absolute path is refused before the unit is started. The machine so read is then judged by the hardware's rules (`atomos_hardware::fitness::RULES`, D-20261224-0220) as the image that runs and takes the processors' microcode, the strictest reading: on a virtual machine -- any sign of a hypervisor -- the claim also is that the judgement holds no finding and the processor's flaws are the host's, and the answer names the machine a virtual one by its signs; a machine of its own is named so, with what was found, which fails nothing |
| `memory-peak` | a service's unit, the most bytes it may have taken, and perhaps a subgroup of its group; the claim is that the memory its control group has taken at its most -- every process of it counted, in whichever slice it runs, the workload's for k3s (decision 0148) -- as systemd keeps it, `systemctl show --property=Id,MemoryPeak,ControlGroup -- <unit>`, the same reader as the `memory` line's (below), which a unit that has ended keeps too, or, where a subgroup is given, the kernel's `memory.peak` of `<subgroup>` in the control group systemd says is the unit's -- a unit that delegates its group and runs its own processes in a subgroup of it (`DelegateSubgroup=`), the groups it makes beside them for others not counted: k3s's pods (roadmap M11.22) -- is no more than that: what the image's hardware requirements say it needs at the least (Q-505). The answer is the peak, in bytes and MiB, held or not, which a measurement reads (decision 0148); a unit that is no service's name, a subgroup that is no name of one part, or a number that is none, is refused before anything is asked; a unit systemd keeps no peak of, or places in no control group where a subgroup is asked, fails |
| `run-watched` | a service's unit and a number of microseconds; the claim is that the unit's run was started watched by systemd's watchdog with that time: `WATCHDOG_USEC` as systemd handed it to the run's main process (`sd_watchdog_enabled(3)`), read from `/proc/<MainPID>/environ`, the main process as `systemctl show --value --property=MainPID -- <unit>` says it -- the time systemd fixes as a run starts. Asked of the run, never of `systemctl show --property=WatchdogUSec`, which says the time in force and so `0` while the service rests (`atomos_journal::notify::Watch`, REQ-OBSERVE-392). The answer compares the time asked with the one found, or `none` where the run was handed none; a unit that is no service's name, or a number that is none, is refused before anything is asked; a unit with no main process, or one whose environment cannot be read, fails |
| `pods-tasks` | the cluster member as its node is named, the pods' group below the control groups' root, and six numbers: the parts of the pods' group a pod is bounded at, the parts of the workload's bound k3s keeps at the least, the tasks k3s holds alone, the tasks it holds for each pod, the most pods, and the bytes a task takes; the claim is that, once `kubectl wait` says the node ready by its condition, the kubelet's configuration (`configz`, read as JSON) keeps k3s's part of the workload's `pids.max` (`kubeReserved`'s `pid`), more only where the pods' group's `memory.max` holds no more tasks, that part and the pods' group's `pids.max` are the workload's together, each pod is bounded (`podPidsLimit`) at its part of the pods' group, and `maxPods` is what k3s's part carries (decision 0152 as amended 2026-12-31). A node not ready or a kubelet that does not answer fails, and the daemon asks again as it asks every claim |
| `slice-units-hold` | a slice, a controller, a property of a unit's resource control as systemd names it, a number, a file of a control group's, a stand-in's unit or `-`, and the directives the stand-in is placed by, `<name>=<value>` each -- `layers:workload_units_weighed\t2\tlayers:-\tslice-units-hold\tworkload.slice\tcpu\tCPUWeight\t100\tcpu.weight\tatomos-layers-upper.service\tSlice=workload.slice\tCPUWeight=100`; the claim is that the slice enables the controller below it (its group's `cgroup.subtree_control`, the group systemd makes of the slice's name, `a-b.slice` in `a.slice`), and that every service of a unit file in the slice or a slice beneath it (`<name>-*.slice`) that runs, starts or waits for its restart -- `ActiveState` `active`, `reloading`, `activating` or `refreshing`, or `SubState` `auto-restart` (`auto-restart-queued` as systemd 257 says it once the restart is queued) -- a transient unit none of them, and the stand-in, holds the property at the number, as its manager says it on its private socket through atomos's one client of it (`ListUnitsByPatterns` of `*.service`, then each one's `Slice`, `Transient`, the property and `ControlGroup`; `u64::MAX`, a unit that sets none, said `not set`), and that where it has a control group the group's file holds the number too. The stand-in, where one is named, is started as a unit placed in the slice is -- `systemd-run --quiet --collect --unit=<unit>`, each directive a `--property=`, `KillSignal=SIGKILL`, `sleep infinity` -- after one an ask before left is stopped, and stopped again once the claim is asked (`systemctl stop`), so that a slice with no unit of its own is asked too: a stand-in that does not start fails, and is stopped all the same, as a start cut at its patience may have made the unit; one that cannot be stopped fails a claim that held, and is said after what a claim that failed said. Judged by the daemon itself, never a shell's words (D-20261227-1526-3); the answer compares the first unit found otherwise -- the number expected and the one found -- or says each held; what no claim of the kind can say -- a slice's name that is none, a property that is no word, a number that is none, a file with a `/`, a directive with no `=`, a placement with no stand-in -- is refused before anything is asked |
| `resolved-here`, `resolved-over-tls` | `resolved-here`: the name, and the addresses one of which its answer is to hold, comma-separated; `resolved-over-tls`: the resolver's address and the name its certificate is to prove, then the same two. The claim is that the name, asked for its IPv4 addresses as a program of the machine asks it, is answered with an address among them -- of the resolver `/etc/resolv.conf` names first, in one datagram to its port 53, or of the resolver at the address over TLS on port 853 (RFC 7858), its certificate verified against the machine's store for the name before a question is sent. Asked by the daemon itself with atomos's own DNS messages (decision 0271), no program started; each step bounded by 5 s and asked once: nothing within it fails the claim as no answer, a refusal, a connection ended after the question before a byte of an answer -- closed or cut short -- or a certificate that proves another name as a refusal, and an answer without such an address as another answer. |
| `wires-encrypted` | the declaration the classification reads, `answers;names;links;resolvers;zones`: each port the machine answers on with its protocol (`tcp/22=ssh,udp/53=dns`, `-` for none), how it asks for names (`over-tls` or `of-the-network`), the links it provides by its own address and prefix (`192.168.10.1/24`, `-` for none), the resolvers of its project it asks, each the address of a machine of the project that runs a network it is on (`192.168.46.1`, `-` for none), and the zones of the project's names its own resolver asks them for (`office.example.com`, `-` for none; a machine that runs no resolver asks them every name). The claim is that nothing the machine sent on its wires was plaintext but what is so by protocol. Neither daemon sees the wires: each says it is asked elsewhere, and `atomos test` answers it from [what it captured](../../manual/src/concepts/how-a-machine-is-tested.md#what-crossed-the-wires) |
| `path-is` | path, `file`, `directory`, `character-device` or `anything` |
| `path-absent` | path; the claim is that nothing of any kind is there: `lstat(2)` of it, a link not followed, answers "no such file or directory" -- for what the kernel shows only of what it has, such as the class of devices a module registers as it loads (`/sys/class/bluetooth`, [decision 0406](../decisions/0406-bluetooth-leaves-atomos-1-0.md)). Anything there fails it, and so does any other error: a path that could not be looked at was not seen to be absent |
| `address-family-unsupported` | the family's number; the claim is that the kernel has no address family of that number: `socket(2)` of it, `SOCK_RAW`, answers `EAFNOSUPPORT`, as the kernel answers for a family no module has registered and none it may load registers (Bluetooth's, 31, [decision 0406](../decisions/0406-bluetooth-leaves-atomos-1-0.md)). A socket made, or any other refusal, is a family the kernel has, and fails it. A system call filter answers `EAFNOSUPPORT` too, so the daemon reads `Seccomp:` of the asking thread's own `/proc/thread-self/status` first and fails the claim while any filter holds it: a daemon under one is no witness |
| `default-application` | media type, desktop entry ID or `-`; the claim is that a file of the type -- a page handed to `GtkUriLauncher` -- opens in that entry, or with `-` in any application installed there (a project's own `mimeapps.list` chose it, Q-528), as GIO resolves it for the system (MIME applications associations 1.0.1): the `mimeapps.list` of `$XDG_CONFIG_DIRS` (`/etc/xdg`) before those of `$XDG_DATA_DIRS/applications` (`/usr/local/share`, `/usr/share`), the first list's default whose entry is installed and can run, else the first entry an `Added Associations` group names, then the entries that declare the type, each where no list of the same or a higher precedence removes it. An entry is installed where a data directory's `applications` holds it, and can run where it is an application not hidden, its `TryExec` is there and the program its `Exec` starts with is an executable file. The answer names the entry, its file, its program and the list whose default it is |
| `manual-page` | path; the claim is that a page of the atomos Manual's HTML is there whole: the page, every file of the machine's it loads or links to -- each `href` and `src` with no scheme, its query and fragment left off, resolved against the page -- and the search index its `path_to_searchindex_js` names. The answer counts what it loads and names the search index |
| `translated` | gettext domain, the upstream release, the locale, then for each message its context or `-`, the message and the SHA-256 of its translation in hexadecimal; the claim is that a desktop session's toolkit says each message as its release translates it for the locale (roadmap M12.36). Each is looked up as the C library looks it up: in `/usr/share/locale/<language>/LC_MESSAGES/<domain>.mo` for each language of the locale's lookup order (`atomos_gettext::lookup_order`: `de_AT.UTF-8`, `de_AT.utf8`, `de_AT`, `de.UTF-8`, `de.utf8`, `de`), the first catalogue there that holds it answering, and its translation -- the first form -- held to the digest. A catalogue that does not read as an MO file (`atomos_gettext::mo::read`) fails the claim, naming the file and why, and so does no catalogue there at all or a message none holds. The answer names each message, its translation and the file it was found in |
| `font-scripts` | directory; the claim is that the fonts beneath it, read as the PDF engine reads them for a font a document does not embed (`atomos-pdf-font`'s `SystemFonts`, decision 0254 section 5), give a face for every script the engine draws -- asked of the script alone, upright, regular and sans -- and each Han script a face of its own region, a family whose name ends in the region's mark (`JP`, `KR`, `SC`, `TC` or `HK`). The answer names the family each script is drawn by |
| `command-contains` | needle, then the argument vector |
| `command-excludes` | needle, then the argument vector; the command has to have worked, because what a failed command did not print is no answer |
| `command-succeeds` | the argument vector; the claim is that it exits with status 0 |
| `attack` | what it takes besides, `workload` or `voter`, then the argument vector, answered as `command-succeeds` is: an attack, which freezes, kills or starves the workload to prove the base keeps serving (decision 0152), asked in the attack round alone -- see below. On a member of a site's cluster every attack takes its `voter` -- k3s runs in the workload -- and is made only once the other voters keep the cluster's quorum without it (below, *A voter is taken only while the others keep the quorum*); anything else takes the `workload` alone |
| `journal`, `journal-not` | unit, a severity by `journalctl`'s name or `-`, a message identifier or `-`, and a text where a line is to hold one (M3.150); the claim is that the unit logged a line since the machine started -- a step's after an act, since the act's `mark` -- every line `journalctl --boot --unit` shows, the unit's own and systemd's about it -- that is of that severity or more severe, is an instance of that message and holds the text -- the message found by `atomos_journal::identity`, the journal's one function for it: by its `MESSAGE_ID`, or, for a message of atomos's catalogue, by the name a program of atomos's wrote at the head of its text on its stream, which a foreign program's text never counts as, the text then looked for beside that name; an identifier of another catalogue, systemd's, by its `MESSAGE_ID` alone ([decision 0256](../decisions/0256-one-standard-of-logging-and-diagnosis.md) as amended 2026-12-27) -- or, `journal-not`, that none did. The journal is read whole, as every read of it is: one that left a file out fails, because a line not shown is no line absent -- and after `journalctl --sync`, which returns once journald has written every line sent before it, so that a line still in its queue is read. Where the unit's lines hold none, the lines that came with no unit are read too (`_TRANSPORT` journal, syslog or stdout without `_SYSTEMD_UNIT`): a sender that ended before journald read its line leaves it under none ([decision 0256](../decisions/0256-one-standard-of-logging-and-diagnosis.md) §1), and one such that would be the line fails the claim either way, naming it, its identifier, its process and its user, and that its unit is not known. For a `journal-not` with a text or a message identifier every such line weighs -- the claim may fail once too often, never hold over the very line. Otherwise those that may be the unit's weigh: said under a `SYSLOG_IDENTIFIER` the unit's own lines this boot carry -- under its `_SYSTEMD_UNIT`, not systemd's lines about it --, under the unit's name without its type and instance, or under the name of a program known to end in it (`atomos_journal::ending`), by a process that said one of the unit's lines, or by the unit's own user other than root -- its `User=`, as `systemctl show` gives it and the accounts number it, and the users its own lines came from; a line of root's said under another program's name by a process the unit's lines never named weighs nothing there. journalctl itself leaves out what weighs nothing (its matches and `--priority=`; a `MESSAGE_ID=` match only for an identifier of another catalogue, since an entry of atomos's said on a stream carries none), so that a claim does not read the whole boot; a step's after an act reads the lines of no unit since the act's `mark` alone, and every read of it is given the daemon's minute, so that what came without a unit is said, or said unread, within what `atomos test` waits for a step's answer. Said once logged: never broken |
| `steps` | each step's role, in order: `check`, `checked-act` -- a command, or a request of a method that changes what it reaches -- or `act`; the claim is a test of steps (decision 0277 §3), whose steps are the claims `<id>/1`, `<id>/2` and on. `atomos test` answers it in the test's own world, as its first step that did not hold, or held where every step did; the daemon says it is asked elsewhere |
| `restart`, `disturb`, `upgrade` | the unit, the disturbance by its `--leave-out` word, or the machine; an act among a test's steps, which `atomos test` does in the test's world and settles the machine after. The daemon says it is asked elsewhere; an `upgrade` is written inside an `unbuilt` line until it is built (roadmap M3.158) |
| `command-refused` | needle, then the argument vector; the claim is that it fails and what it complained of -- its standard error, never its output -- holds the needle: a refusal, as the system bus's `Access denied` is said by `busctl`. A command that worked was refused nothing, and one that failed with other words, a program missing among them, is no answer about the refusal |
| `nothing-refused` | none; the claim is that no enforcer refused anything in this boot -- AppArmor, a unit's system-call filter, a Landlock domain, the service manager starting a unit's program, a mediator of atomos's -- and the kernel lost none of its records of it (D-20261227-1526-6; roadmap M4.97, M4.283) -- read by the daemon itself, never by a script: this boot's journal whole as JSON, once `journalctl --sync` has had journald store every line it was given -- the kernel's among them --, of which only the kernel's own records count, an entry of the `kernel` transport with `SYSLOG_FACILITY=0` (a line a process writes to `/dev/kmsg` is given another facility) or of the `audit` transport, each read by atomos-test-world's one reader of the audit record and counted once by its stamp `audit(<seconds>.<millis>:<serial>)`; and beside them two kinds of entry programs say: systemd's message that it could not start a unit's program (`SD_MESSAGE_SPAWN_FAILED`, `641257651c1b4ec9a8624d7a40a9e1e7`, read by its id) where the start met `EPERM` or `EACCES`, the kernel's two answers of a refusal, written by systemd's executor or its manager as journald's `_EXE` says (another program's entry of it named as forged; one whose writer journald could not read, ended before it looked, counted as the refusal it says) -- one start the executor says twice, from its one process, counted once by its process, invocation, program and error, and each of the manager's own that names no invocation counted alone --, and a mediator's access record (atomos-access, decision 0297 point 6) whose verdict is `refuse`, counted where one of the mediators wrote it, by its system unit and user as journald's own fields say -- none of atomos's runs yet, so every writer's is named as forged, as a person's own unit's is; a mediator's that does not read as a record fails as unreadable; every record and refusal the daemon has read in this boot is judged again with what the journal holds when the claim is asked again, so that journald deleting its oldest archive -- a full pool, a rotation -- takes nothing from what was read, a refusal least of all, and only a record never read can be lost unseen. A refusal is AppArmor's record whose `apparmor=` is `DENIED` or `KILLED` -- of type 1400, or a `USER_AVC` (1107) in which a program that mediates by AppArmor's profiles itself, as a D-Bus bus may, says its own --; a system-call filter's record (`AUDIT_SECCOMP`, 1326) whose answer ends the process or the thread, signals or errs -- the record carries the filter's action and never the error number, so the one error systemd gives by design, as a kernel without what was asked would, is counted apart and no refusal: `ENOSYS` to `clone3`, which `RestrictNamespaces=` answers so that glibc starts a thread by `clone`; an error to `socket`, which `RestrictAddressFamilies=` answers for a family the unit may not open, is a refusal as every other is (the coordinator's ruling of 2026-12-29) --; any record of Landlock's refusals (`AUDIT_LANDLOCK_ACCESS`, 1423, from Linux 6.15; the image's 6.12 records none), named by the program its domain's record (1424) names; a refused start; a mediator's refusal. The failure names each by its enforcer and wall (the profile, the filter's answer, the domain and the rights it lacked, the start's error, the mediator's unit), what it was refused (an operation and its object, the system call by the x86-64 table's name, the access, the program to start, the verb and object), the program and its process, and its unit -- the record's own, or the unit its process is in while it lives, by its control group through its pidfd, or once it ended the one unit journald's own fields (`_PID`, `_COMM`, `_EXE`, `_SYSTEMD_UNIT`) place the entries of its process number running its program in --, grouped by enforcer and wall. It fails, too, where a record could have been lost unseen: no record of the boot at all (the kernel makes its first as its audit subsystem starts), a serial of the boot missing between one and the highest, a record of a type that says refusals that does not read or a line of the kernel's that says a refusal and is no record, the kernel's notice of records lost or journald's of kernel lines it missed, the audit status's `lost` above nought (`AUDIT_GET` over `NETLINK_AUDIT`, which the daemon as root may ask) or not readable, the printk rate limit on (`/proc/sys/kernel/printk_ratelimit` not `0`: `kauditd` prints each record under it and drops the rest uncounted; a test image's command line turns it off), AppArmor told to record no refusal (`/sys/module/apparmor/parameters/audit` `quiet` or `quiet_denied`, or not readable; a refusal a profile quiets itself, a `deny` rule's, is recorded only under `noquiet` or `all`), the kernel told to record no refusing answer of a filter's (`/proc/sys/kernel/seccomp/actions_logged` without `kill_process`, `kill_thread`, `trap` or `errno`, or not readable), and a service manager laying its filters unrecorded -- PID 1 (`SYSTEMD_LOG_SECCOMP=1` not in `/proc/1/environ`; a test image's command line hands it to systemd) or a person's, each running in its `user@<uid>.service`'s `init.scope` (the variable not in its environment; the command line's `systemd.setenv=SYSTEMD_LOG_SECCOMP=1` hands it on), or a manager's environment that cannot be read. A line of a process's that only looks like a refusal is named as forged and counts for nothing -- but the daemon's own, which says what it read; a refusal a breaker declared, provoked while it was broken, is excused ([breaking](#breaking-what-it-asked)), and so is one a `provoking` claim declared, provoked while it was asked. Held, the answer says how many records the boot had, how many of them were a filter's error by design to `clone3`, the kernel's audit status, AppArmor's audit mode, the filters' answers the kernel records, how many persons' service managers run, and whether the kernel records Landlock's refusals -- a kernel whose Landlock ABI is below 7 (Linux 6.15) records none, which the answer says, so that a Landlock refusal there goes unseen until the images run atomos's own kernel (roadmap M24.13) |
| `profile-enforced` | a profile's name; the claim is that the kernel's AppArmor policy holds the profile of that name in enforce mode (roadmap M4.9): its line of the policy's own list, `/sys/kernel/security/apparmor/profiles`, `<name> (enforce)`, the name whole -- a profile whose name only begins or ends with it never makes it hold. It fails naming the mode the profile is held in, or how many profiles the policy holds where none has the name, or why the list was not read |
| `write-xor-execute-held` | the units, each by its whole name; the claim is that every one of them that holds `MemoryDenyWriteExecute=yes` holds what holds the directive, each closure of `WRITE_XOR_EXECUTE` as `systemctl show` reports it -- `NoExecPaths=` and `ExecPaths=` beginning with the closure's places, the allow list of `SystemCallFilter=` there and without `shmat` or `shmget` -- and that one of them at least holds the directive (roadmap M4.330). It fails naming the first unit and closure that does not hold, or that none holds the directive, or what the manager said where it did not answer |
| `port-open` | network, `tcp/<port>` or `udp/<port>`, the network whose address is approached |
| `port-closed` | network, `tcp/<port>` or `udp/<port>`, the network whose address is approached |
| `echo-answered`, `echo-unanswered` | network; the claim is that an echo (ICMP) sent from a host on it to the machine's address there is answered -- or, `echo-unanswered`, is not (Q-255) |
| `ntp-answers` | the address; the claim is that a time request sent to its port 123 gets the clock's answer to it |
| `answers-anew` | name, and what its answer holds; the claim is that the machine's resolver, what it kept of the name forgotten first -- `flush <name>` told Unbound through atomos's own client of its control socket (decision 0313), its addresses, aliases and any failure kept for it gone -- answers the name asked by `dig` with that in its answer: asked of its servers now, so that a way out cut and back that left the resolver unable to ask them fails it, where an answer it kept would not (measurement 0440). A resolver that refuses the forgetting, or cannot be reached, fails it, saying which |
| `routes` | from, to |
| `forwards-port` | from, to, `tcp/<port>` or `udp/<port>`; the claim is that a host on `to` answers at that port from `from`, through this machine — what a route narrowed to ports lets through |
| `no-route` | from, to, and a port where only that port is meant: sent by a host on `from`, which a route narrowed to other ports -- or the egress default's denylist, or the drop of DNS over TLS (roadmap M5.124, M5.61) -- does not let through there; the prober listens on that port on `to`, so that only the ruleset keeps it from crossing |
| `echoed`, `not-echoed` | from, to; the claim is that an echo (ICMP) sent from a host on `from` to one on `to` is answered through this machine -- or, `not-echoed`, is not |
| `http`, `http-not` | network, the network whose address of this machine is asked, the URL, the status, the seconds it is given, the method, the request's media type or `-`, the file its content is read from or `-`, its content in base64 or `-`, and a text where it is to hold one; the claim is that the page, asked by `curl` from that network with its host at the machine's address there -- over TLS, trusting the instance's root where the prober has it, for its host by a DNS name among the certificate's subject alternative names, read from what curl writes out of the certificates it was sent, as curl takes the subject's common name where none is there and RFC 9525 section 2 takes it for no name -- with that method and that content, is answered with that status and holds the text, or, `http-not`, is answered otherwise. A page that is not answered at all fails either. The content is the file `body` names, which the build never reads: the image carries `-`, and `atomos test` fills the content in when it tests the machine of a configuration, reading the file beside the file that names it -- the machine's or its project's, as the origin says. The prober writes it to a file of its own and hands curl that, never the line; a request whose content it was not handed -- an image tested on its own -- it does not ask. A plain-HTTP page asked with `GET` or `HEAD`, which asking twice changes nothing of, is read again by atomos's one client beside curl ([a page read twice](#a-page-read-twice)), and fails either way where the two read it apart |
| `http-node`, `http-node-not` | the fields of `http` up to the content, then an RFC 9535 JSONPath query and a value where one is written (M3.150); the claim is that the page so asked is answered with the status and a JSON document in which the query selects a node -- with the value, one that is it: a string by its text, a number by its decimal form, `true`, `false`, `null` by that word -- or, `http-node-not`, with the status and a JSON document in which it selects none such. An answer of another status, or no JSON document, fails either |
| `tls`, `tls-not` | network, the network whose address of this machine is asked, the name, the port; the claim is that OpenSSL's client, from that network, naming the name, is served a certificate for it that the instance's root trusts, where the prober has it -- or, `tls-not`, one it does not trust. Trusted is a handshake OpenSSL's client says it established, held to the root and the name -- a DNS name among the certificate's subject alternative names, read from the client's trace of that handshake, as OpenSSL's client takes the subject's common name where none is there and RFC 9525 section 2 takes it for no name -- whatever the server does after it: the clock's key exchange, `atomos-time serve`'s, completes its handshake with a client that offers no protocol by ALPN, as RFC 7301 allows, and closes the connection at once, as it serves `ntske/1` alone (RFC 8915 section 4). A port that serves no certificate fails either. A fifth field, seconds, is a horizon (`valid_for`, M3.150): the certificate a trusted handshake was served with is judged again by the daemon's own TLS checker, `atomos-testd horizon`, and holds where its `notAfter` is that many seconds from now at least |
| `clocked`, `not-clocked` | network, the network whose address of this machine is asked; the claim is that its clock answers a time request sent from that network -- the daemon asking it in the network's namespace, `ask-time`, which prints what the clock answered (its leap indicator, stratum, mode and length) as the claim's raw answer -- or, `not-clocked`, that nothing answers |
| `nts-time` | network, the name, the port; the claim is that the machine's clock, at its address on that network, serves a client there over NTS (RFC 8915) as a client takes it: the daemon, run again in the network's namespace as `ask-nts <address> <name> <port> <roots>`, agrees keys on the port naming the name, the server's certificate verified for it against the instance's root alone, and sends one time request with the first cookie the exchange handed, sealed under the client-to-server key -- its own client, composed of atomos-ntp's records and packets and atomos-cryptography's `NtsClient`, never the time service's synchroniser. It holds where the answer is authenticated -- opened under the server-to-client key, the request's unique identifier and origin back, and no negative acknowledgement (`NTSN`) -- its leap indicator not the alarm (3), its stratum 1 to 15 (one a clock read straight from a reference -- the world's true clock, or a machine's hypervisor's --, sixteen unsynchronised), its root distance -- its root dispersion and half its root delay -- within RFC 5905's MAXDIST of one second (section 7.2), beyond which no client takes a clock -- and within 100 ms at stratum 1, a machine on its hypervisor's clock, which leaves it no offset to slew once it is marked synchronised (decision 0207, amended 2026-12-24) --, and its offset (RFC 5905 section 8) within its root dispersion, half its root delay, half the round trip and the 10 ms the prober's clock is kept to of the true one ([the world's clock](#the-worlds-clock)); it fails saying which, and what the answer said. The connection, the key exchange and the time request are given ten seconds each. `ask-nts` says on its one line either what the answer said or how it got none a client takes -- `silent`, a step waited out; `refused`, a connection refused or reset or a negative acknowledgement; `otherwise`, an answer a client does not take -- a colon and why, and ends well in both: it was asked to its end, and the claim fails with that outcome. Asked only as a claim that should hold |
| `leased`, `not-leased` | network, where the address is to be: `any`, or a run of addresses `first-last`; the claim is that a DHCP client on that network, busybox's, is handed an address within it by this machine -- or, `not-leased`, is handed none within it |
| `proxy-untold` | network, which Kea serves; the claim is that a DHCP client on that network, busybox's, asking for option 252 -- WPAD's, the address of a proxy's configuration -- by its parameter request list (`-O 252`), is handed an address and no such option: its script says the option where it came, as `wpad` or `opt252`. Asked as `leased` is, by a client that takes nothing; not asked where the prober stands on no wire there |
| `apart` | network; the claim is that the machine under test, a class's device, and another device of its class booted beside it are answered there by the network's router as two: each found by its card, by ARP, and each address's name asked of the router (`nslookup`, its reverse) -- both answered, and not with the same name. A name is one lease's, the first to ask for it while that lease lasts, and a second device of the same name is answered by none |
| `neighbour-told`, `neighbour-untold` | link, network; the claim is that the atomos Network Manager's model -- its objects of the kind `neighbour`, as `Subscribe` lists them to root at `/run/atomos-network-manager/de.ts13.atomos.NetworkManager` -- holds on that link a neighbour that describes itself, by LLDP's system description, as `the prober on <network>`: the prober's LLDP agent on that network's wire, which every side's listener runs wherever a claim of either kind is handed to the prober; or, `neighbour-untold`, holds none -- another wire's agent is never told on this link. The machine answers it, asked again while it settles; a model it cannot ask answers neither (roadmap M21.6, REQ-NET-809) |
| `wireguard-listens` | device, port, another port; the claim is that the WireGuard device answers on the port, as the kernel holds it -- read over WireGuard's generic family through `atomos_netlink::wireguard` (`WG_CMD_GET_DEVICE`), never by `wg`, which no product image carries -- the prober's alone, the test world's device (roadmap M21.10). The other port is the one its breaking moves it to: one no tunnel of the machine answers on. Every field of a WireGuard kind is read before the kernel is asked: a claim it cannot read fails, the kernel unasked |
| `wireguard-keyed` | device; the claim is that the device holds a private key, which the kernel says by the public key beside it |
| `wireguard-peer` | device, a peer's public key in base64 as `wg` prints it or `-` for any peer, `exactly` or `among`, then the prefixes, one at least, each `<address>/<length>`; the claim is that the device lets that peer in from those prefixes and no other (`exactly`), or from each of them among its own (`among`) |
| `routed` | lookups, eight fields each, one at least: the destination; the link a forwarded packet arrives on and its source, or `-` and `-` for a packet the machine sends; the mark it carries or `-`; the link it must leave by; the router it must go through or `-`; the table of the route that must answer, or `-`, and its metric, or `-` where the claim leaves it to the route's writer -- a metric of no table is refused. The claim is that the kernel's lookup of each (`RTM_GETROUTE` with `RTM_F_FIB_MATCH`, the rules and tables asked as the packet would ask them, `atomos_netlink::route::lookup_message`) is answered by a route that leaves by that link -- through that router, of that table, at that metric, where each is named; a refusal of the kernel's, such as an unreachable route, fails it, naming the refusal |
| `sent-refused` | link, address; the claim is that one UDP datagram to the address's discard port, sent from a socket bound to the link (`SO_BINDTODEVICE`) so that it leaves by that link whatever the routes say, is refused by the kernel before it leaves (`EPERM`, the firewall's drop in `output`); a datagram sent, or another refusal, fails it. Not `ping`: Debian's says nothing of a send the firewall refused |
| `lease-aside` | network, the machine's first way out or `-` where it has none, an address only a default route leads to, the network's written range or `-`, the machine's other networks learnt by DHCP that are no way out, joined by commas, or `-`, the networks the machine serves, joined by commas, or `-`; the claim is that a lease on a network that is no way out answers for no more than it may (Q-330): every IPv4 address the kernel holds on the network's link -- with the length of the subnet its lease handed -- lies in the private ranges (`atomos_ip_address::private_blocks`) or in the written range, and that range is no wider than the subnet, else it fails naming `networks.range`, the field to write; an address of that subnet other than the machine's -- its first host, its server's among it -- is answered by the network's own link, as a renewal's answer by unicast is routed back (the study leasewayout's G1) -- or by another network that is no way out the claim names, whose wider private route is asked first, which today's NetworkManager path leaves standing (decision 0137's note of 2026-12-31, G3, accepted until 12-netswitch), never by the way out, a way out in its place or any other link; and, with a way out, the kernel's lookup of the address (as `routed` asks it) leaves by the way out, and the lookup of the router that answer goes through leaves by the way out too, and so does the lookup of each resolver the way out's lease names (DHCP option 6, read through `nmcli -t -f DHCP4 device show <way out>`; the coordinator's ruling of review 2's decision 3, 2026-12-31) -- a failure names the table, the prefix, the link and the router that answered instead --, or, with none, the kernel refuses the lookup, no route leading there; and a packet to that address arriving on each network the machine serves, from a host of it, is forwarded alike -- by the way out, or with none refused |
| `name-refused`, `name-held` | network, a whole name -- as the network qualifies it, or, for `lease_name_in_its_subdomain`, the public one under the instance's domain -- and the hardware addresses to ask from -- one, or two for `name-held`, each claim's its own; the claim is that a client of the prober's own, a `macvlan` card of the last address in a network namespace of its own beside the wire, asking DHCP for the name's first label (busybox's `udhcpc -x hostname:`), is not given it: fifteen seconds later the router's resolver answers it with none of that client's addresses (`dig`). `name-held` first has a client of the first address ask for it, and waits until the router answers it with that client's address; then the second asks, and the name is still the first's alone. Each client gives its lease back after (`-R`), and its namespace is taken away ([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)) |
| `names-reloaded` | network, a whole name under the network's domain, the hardware address to ask from; asked of both machines in turn. The prober's half: a client of its own, as `name-refused`'s, asks DHCP for the name's first label and keeps the lease -- it gives nothing back, and the claim asked again takes the client away and makes it afresh, from the same address, which Kea hands the lease it holds -- and the claim holds once the router's resolver answers the name with that client's address, asked once a second for fifteen seconds (`dig`); it says the address. The machine's half: once the prober's half held, `atomos test` tells the machine [`reloaded <name>`](#asked-on-its-line), and the claim fails, as the prober's, where the machine says the name was lost: its daemon says `elsewhere` of the kind in its own round ([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)) |
| `exposed`, `exposed-not` | network, the network whose address of this machine is asked, the ports joined by commas or `-` for none; the claim is that nmap, from that network, finds exactly those ports answering -- every TCP port, and of UDP the ports named and the ones a scanner can tell answering -- or, `exposed-not`, none of them. DHCP's port, `udp/67`, is not scanned: a server answers a client that is not relayed at the client's port, 68, never at the port nmap's DHCPINFORM waits at (RFC 2131, 4.1), so a scanner finds every DHCP server silent. It answers where the prober stood on the network as the machine's client and the machine's server handed it an address -- told by the server identifier handed with it (RFC 2131, 4.3.1), which is to be the machine's address there, since any server on the link answers a broadcast; asked afresh in a round after the first and of a claim asked by its id -- and from any other network never. `port-open udp/67` from the network itself is asked the same way. Asked at 15,000 ports a second, each twice: fourteen seconds a scan on a machine that drops what it does not answer ([measurement 0060](../measurements/0060-every-port-from-every-network.md)). Each probe is a SYN nmap sends itself, on either clock: a probe that connects holds one of the 1,014 sockets nmap watches until it is answered or given up, so that where answers come slowly -- on the virtual clock, or across a link the `delay` disturbance holds -- a scan by connecting ran at a thousand ports a second ([measurement 0199](../measurements/0199-the-switch-holds-a-degraded-link.md), its amendment). On the virtual clock each probe is waited for two seconds at the least, as the emulated machine answers later than nmap would wait, and nmap counts by the wall clock the prober sets to the machine's ([measurement 0120](../measurements/0120-the-world-keeps-the-machine-s-clock.md)) |
| `encrypted`, `encrypted-not` | network, the network whose address of this machine is asked, `tcp/<port>`; the claim is that OpenSSL's client, from that network, makes a handshake there, whatever the certificate -- or, `encrypted-not`, connects and makes none. A port that does not answer fails either |
| `latency`, `latency-not` | network, the network whose address of this machine is asked, `tcp/<port>`, milliseconds; the claim is that a TCP connection there, made from that network, is made within that many milliseconds -- the middle of five, each closed before the next, timed as `time-connections <address> <port>` inside the network's namespace -- or, `latency-not`, takes longer. A connection not made at all fails either |
| `synproxied` | network, `tcp/<port>`, a window scale of 0 to 14, a crowd of 1 to 256 connections; the claim is that a flood of forged SYNs at that port of the machine's address on the network is answered by nftables' SYN proxy, announcing that window scale, and keeps no real client out. The proxy takes a SYN only above the port's threshold -- a rule that leaves a SYN over so many a second untracked -- and below it the SYN is tracked and a listening socket answers it (`window-scaled`), so no single SYN shows the proxy: the flood does. The prober, inside the network's namespace, opens a packet socket and then, for five seconds, sends SYNs at 10,000 a second, each when it is due -- a rate fixed below what a machine under QEMU on a loaded host takes, so that a lost honest SYN is the proxy's doing, not the host's, and still about 150 times a port's threshold, 50,000 SYNs in all, six times the most a flood may leave in a table of 131,072 -- each as Linux's own client makes one -- a maximum segment size of 1460, selective acknowledgements permitted, a timestamp, and a window scale of 7, since the proxy announces neither a scale nor selective acknowledgements to a SYN without a timestamp -- from a random address that is globally reachable -- by the one scope table's word, IANA's special-purpose and address space registries (decision 0364): in none of `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24` but its two anycast addresses `192.0.0.9` and `192.0.0.10`, `192.0.2.0/24`, `192.88.99.2/32`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24` and `224.0.0.0/3`, the firewall's bogons, and neither its own nor the machine's -- at a random port and sequence number, while, a second into the flood, its kernel's own client begins the crowd's connections to the port at once and one more after them, all from one address of its own -- twenty people behind an office's or a carrier's one address, and the next one, or where the port's ceiling is still a person's -- SSH's and the receiver's of pushed versions, five at once until question sshd-1 is answered -- one, so that two ways' claims and the next one of each stay within it (decision 0465) -- each made within three seconds, writes its first byte as soon as it is made -- `0x16`, as a client that speaks first writes its request -- and holds the connection open until the watch ends. A second after the flood began, a client that speaks first and whose handshake loses its last ACK (RFC 4987, 3.6) is played by hand from the prober's own address, the flood's sender's, at a port of its own below the ones Linux's clients take, seeing on a packet socket of its own, whose filter (`SO_ATTACH_FILTER`) lets through only a whole TCP segment for its address and its ports -- the flood's 20,000 packets a second would fill its buffer before it first reads it: it sends a SYN offering a maximum segment size of 1460 alone, with no timestamp the proxy could keep anything in; where no SYN-ACK of window 1 or none answers within a second -- none, or a listening socket's to a SYN that came before the threshold was passed -- it sends one from the next port, three in all. Answered, it never sends the ACK, the packet lost, but what a client sends next: where the window is 1, its first byte, `0x16` as a TLS ClientHello begins, at the sequence number after its SYN's, which the proxy's cookie is checked against; where it is none, a probe of the window at its SYN's own sequence number, as Linux probes one, which the cookie's check reads as another handshake's. It sends that again each second, three times in all -- one the kernel will not send, its queue full beside the flood, counted as lost -- until the proxy hands it on: an acknowledgement alone from the machine's address and port to its own, offering more than one byte -- the server's window, which the proxy tells the client once the server answered the SYN it sent in the client's stead. The connections' one address, `5.1.255.80` -- of the internet's, globally reachable, of no network of the test's and apart from `answered-afar`'s, never a forged SYN's source -- the prober holds on its wire for the while, `ip address replace` and `del` after whatever came of it, as `answered-afar` holds its own. A guard counts what one address begins (§12), sized for an address many people share (decision 0465): the SYN the proxy sends the server in a client's stead is counted once, whatever way it came by; an address past its ceiling is refused at its next SYN, with a reset -- or, on an administrators' way in such as SSH, which nothing remembered may cut, the handshake past it is dropped alone. Meanwhile, and for three seconds after the flood, a thread of its own reads the first packet socket as packets come, and counts the SYN-ACKs from the machine's address and port: those whose window is 1, as the SYN proxy answers on an atomos machine -- one byte, which the firewall writes over the kernel's none so that a client whose handshake loses a packet can still be handed on -- keeping the window scale the first of them announces; those whose window is none, the proxy's answer as the kernel sends it, which the firewall did not write; and those that offer a window of more, as a listening socket answers a SYN below the threshold. The answers to the forged sources reach the prober's wire, since the machine answers a source it does not know by its way out, where the prober stands; a count is a least, as a full receive buffer drops what comes after. And a third packet socket, whose filter lets through only a whole TCP segment for an address of the connections', hears which of them the machine handed on to the server: a listening socket's SYN-ACK of a window of more than one byte, which answered a SYN below the threshold itself, or the SYN proxy's window update, an acknowledgement alone offering the server's window -- neither waits on who speaks first on the port, so either holds for every port the flood is sent to. Asked as `flood-syns <own> <address> <port> <crowd>`, which says nine words: the connections made and handed on within 100 ms of being made, the SYNs sent, the microseconds that took, the SYN proxy's SYN-ACKs, its unwritten ones, a listening socket's, the proxy's scale or `-`, and what became of the speaking client -- the microseconds from what it first sent next until it was handed on, `held:<window>` where the proxy answered it with that window and never handed it on, or `unanswered:<n>` where none of its SYNs had an answer of the proxy's, a listening socket answering n of them and nothing the rest -- and the microseconds the slowest connection handed on at all took, or `-` where none was. It holds where a SYN-ACK of window 1 was seen and none of window none, its scale is the claim's, all the crowd's connections and the one after them were made and each handed on within 100 ms of being made -- half of Linux's least retransmission timeout, so that none needed anything sent again -- forged SYNs were sent and the speaking client was handed on within 100 ms after what it first sent next -- a hand-on only at a retransmission needs a packet lost, and the claim fails on it, saying the try; it fails saying which part did not -- how many SYN-ACKs of window none were seen, so that the firewall did not write the proxy's answer; no SYN-ACK of window 1, so that the proxy did not answer under the flood with the firewall's window; a scale that differs, or none, and what it was; how many of the crowd's connections and the one after them were made and handed on within 100 ms, and how long the slowest took; nothing sent; the speaking client held, and the window it was answered with, or unanswered, and how many of its SYNs a listening socket answered -- and how many forged SYNs were sent in how long, and how many SYN-ACKs of the proxy's, of its unwritten and of a listening socket's were seen. A scale that is no number of 0 to 14, or a crowd of none or more than 256, is not asked. It is asked by no probe beside it: a flood fills the queues of the machine and of the wire, and what a client asked there meanwhile would fail for the flood's sake |
| `window-scaled` | network, `tcp/<port>`, a window scale of 0 to 14; the claim is that an honest SYN under no flood, at that port of the machine's address on the network, is answered by a listening socket -- below the SYN proxy's threshold the SYN is tracked, and the socket answers it itself, with every option the client offered -- announcing that window scale, the one the SYN proxy announces: the proxy does not rewrite the server's scale when it hands a connection over, so a listener that announced another would have its windows read wrong. The prober, inside the network's namespace, watches on a packet socket for any TCP segment to its own address at a port of its own, and only then sends one SYN from there to the port, as `synproxied`'s are made: asked as `watch-segments <own> <its port> -- <program> send-syn <own> <its port> <address> <port>`. It holds where a SYN-ACK comes within three seconds whose window is not the SYN proxy's 1 and whose scale is the claim's; it fails saying no answer came, an answer that was no SYN-ACK and what it was, a window of 1 -- the SYN proxy answered a SYN under no flood, so the port has no threshold -- a window of none, the same and without the firewall's window, or a scale that differs, or none, and what it was. A scale that is no number of 0 to 14 is not asked |
| `unspoofed` | network, `as`, a network of the machine's other than it, `tcp/<port>`; the claim is that a packet sent from the network whose source is an address of `as` is dropped as it arrives, as reverse-path filtering drops it. The prober first sends a SYN from its own address on the network to the port at the machine's address there, which is to be answered there -- a SYN-ACK or a reset -- or the claim fails as not asked, since a port that answers nothing would pass it. Then the prober tells the machine its card on `as` by an ARP request from its address there (`busybox arping`), which the machine is to answer -- or the claim fails as not asked -- so that an answer the machine sends there needs no ARP request of its own, which would ask with its address on the network as the sender and which a namespace with no route back to that address ignores. Then a packet socket in the namespace of `as` watches for any TCP segment, from anybody, to the prober's own address on `as` at the port it is about to send from, as it arrives on the wire -- before that namespace's own routing, whose reverse-path filter would drop an answer from an address it has no route to -- and only then does the prober send, from the network's namespace, a SYN to the port whose source is that address and port: the claim holds where nothing comes in three seconds. Without the filter the machine sends its answer to the forged source out of its card on `as`, where the prober has that address and sees it. Asked as `watch-segments <own on as> <its port> -- ip netns exec <the network's namespace> <program> send-syn <own on as> <its port> <address> <port>` inside the namespace of `as` |
| `bogon-refused` | network, `tcp/<port>`; on a network the internet reaches into, where the machine's own address is globally reachable, the claim is that a handshake from a source no internet sender has is refused. After the same control as `unspoofed`'s, the prober, which stands for the internet on the network and so is where the machine's way out leads, holds `192.0.2.66/32` -- of TEST-NET-1 (RFC 5737), a special-purpose block -- on its wire there for the while, sends a SYN from it to the port at the machine's address, and watches three seconds for anything to `192.0.2.66` at the port it sent from; it takes the address away again whatever came of it, and a claim whose address it could not take away fails saying so. It holds where nothing comes: the machine answers a source it does not know by its way out, so an answer that is not dropped reaches the prober. A network where the prober does not stand for the internet is not asked |
| `proven` | network, `tcp/<port>` or `udp/<port>`; the claim is that a sender's ceiling at that port of the machine's address on the network is spent by nothing sent in its name (attack-r9-1). Over TCP, the prober sends SYNs from its own address on the network to the port, made by hand and sent on a raw socket, 150 a second for eight seconds -- each from a port below its own clients', none of which it completes, so that its kernel answers each SYN-ACK with a reset, as the holder of an address another forges does -- and as soon as 450 are sent, three seconds in, its own client connects there, with four seconds to; it holds where the client connected and the server spoke first within two seconds, as SSH's does -- one over its sender's ceiling is reset at its last packet of the handshake, so that its server never speaks. At a `WireGuard` port, the prober stands as a device whose tunnel is joined there (`joined`): the device makes its handshake once, so that the machine has answered its address; then, from the side the internet is, the prober sends handshake initiations no key made -- message type 1, three zeros and 144 random bytes -- 10,000 a second for fourteen seconds, from its own address there, which is the device's; two seconds in, when 20,000 are due, the device makes its handshake anew, with the ten seconds `joined` gives one. It holds where the handshake was made, and only there: where none came in time, it fails. Where the first handshake is not made, or the prober could not ask for one or send what it sends, the claim is not asked: a failure too, but none a breaking run takes for the fault it planted. Either way a count of what arrives in an address's name would have spent the ceiling within a tenth of a second; the SYNs stay within the handshakes one address may begin (68 a second, 1,024 at once), counted beside the connections. Only SSH openings the SYN proxy does not answer are asked, so that the client's SYNs or the device's initiations would be dropped. A port the prober stands as no device at is not asked, and the claim fails saying so |
| `dhcp-flood-withstood` | network, which Kea serves, and the manner of the flood: `made-up`, `spoofed-source` or `double-tagged`; the claim is that a DHCP starvation takes no more leases than the ingress program's newcomers' budget lets through (decision 0086), that a client with a lease is served during it, and that a new client after it finds a free address. The prober first has a client of its own leased an address -- each manner's own, `02:00:00:00:a7:01` for `made-up`, `:a7:02` for `spoofed-source` and `:a7:03` for `double-tagged`, so that no flood spends the budget of another's client (every fixed address of the prober's has one user, a table a test holds: `probe::hardware`); Kea writes the lease before it answers, and `atomos-ingress-clients`, woken by Kea's writing, makes the client known to the program at once, so the acknowledgement is all the prober waits for; then it sends, for ten seconds, 2,500 made-up hardware addresses a second on its wire, each asking twice -- locally administered, salted afresh for each run, with the broadcast flag set so that every answer comes back to the wire -- and takes every offer to them with a request, counting offers and acknowledgements. A second into the flood its client asks again; after the flood a new client of its own, on a hardware address drawn afresh, asks -- and gives its lease back as it ends, so that a run that asks the flood again and again leaves the pool as it found it, each manner's known client's one address aside. It holds where both are leased and the flood took no more leases than one for every two messages the newcomers' budget per port lets through -- 16 at once and 4 a second, over the flood and two seconds after -- with five for the answers still on their way -- and was answered with no more offers than one for every message that budget lets through, and five: on a pool smaller than what a flood let through whole would take, the pool runs out before the leases pass their bound, offers raced for by many flooders (a pool of 51 gave 249 offers and 34 leases with the former `atomos-node` stopped), and the offers say it; the answer says how many discoveries went out, and how many offers and leases came back. It fails on the budget first -- the leases, then the offers -- and only then on a client leased nothing, which a flood past the budget may leave the pool too dry to serve: another answer where the budget was passed, no answer or a refusal as the client's server met it. `spoofed-source` sends every frame from the hardware address of its own client that holds a lease, `02:00:00:00:a7:02`, each still asking for a made-up address in its `chaddr`: the program holds it to one newcomer's budget, 4 at once and 30 a minute, so it may take at most ten leases, while the client, asking for itself, keeps its own budget. `double-tagged` adds a priority tag (VLAN 0) within the tag the prober's card on a tagged network adds, so that the machine's VLAN interface strips a second tag and hands the frame to Kea's socket there as untagged: it is held to the VLAN's newcomers' budget per port, as `made-up` is |
| `dhcp-alone` | the VLAN asked from and the network its port carries untagged, each of which Kea serves; the claim is that the untagged network's DHCP server hears nothing a host on the VLAN sends (roadmap M5.270, measurement 0487): the kernel hands a frame arriving on a port to the port's packet sockets before the VLAN's interface, so a server whose socket is on the port and that does not refuse a frame whose tag the kernel took off serves the VLAN's hosts as its own -- its addresses, its whole pool, and its clients' leases released or declined. The prober asks from its card that carries both, in the untagged network's namespace, where this daemon again (`ask-from-vlan`) sends from `02:00:00:00:a1:01` a discovery untagged, as the network's own client asks, and a discovery and a request for the last address of the network's range naming its server -- the identifier the server handed the prober's lease, or else the machine's address there -- each tagged with the VLAN's id, and hears the answers on the same card: the network's server's come back untagged and the VLAN's own server's tagged, and the kernel hands both to the card's packet socket. A round is the three messages and two seconds of answers, three rounds at most, the last the first in which the network's server answered the untagged discovery and a server what was sent tagged, so that a round the ingress program dropped -- the VLAN's newcomers' budget spent by a flood just before -- is asked again. It holds where the network's server answered the untagged discovery and nothing sent tagged, and the VLAN's own server what was sent tagged -- both said; any answer to a tagged message with the network's server's identifier -- an offer, an acknowledgement, a refusal -- fails it, said with the answers; where the network's server answered not even the untagged discovery, or nothing answered what was sent tagged, the network's server's silence is not told from a frame lost, and it fails too. Not asked where no card of the prober's carries the network untagged and the VLAN tagged. Where the network's server acknowledges the request, the prober's host holds that one address, the same each time |
| `reflected` | `mdns` or `ssdp`, the network announced on, the network heard on, what is to be seen and what is not, each `-` for nothing or a port, `tcp/<port>` or `udp/<port>`, and where it is announced at a machine of the project's address rather than the announcing device's own, `@` and that address: `tcp/22@10.0.1.20`; the claim is that the machine's reflector (roadmap M5.68) passes into the second network what is announced on the first only where its clients may reach it. The prober stands as a device on the first network -- at its own address there -- and as a client on the second, which hears the protocol's group from its own address there for what the machine sends from its own (what a device on that wire sent itself is not a reflection) and says each datagram it heard: `hear-reflections`, given a second's lead to join its group. By multicast DNS each device announces itself (`announce`) as RFC 6762 section 8.3 asks, three unsolicited responses a second apart from port 5353, each its service's PTR (`_atomos-probe._tcp.local` or `._udp`) and its instance's SRV and TXT and its host's A record, the last three with the cache-flush bit, the SRV at the port and the A record at the address; the claim holds where the seen device's SRV at its port, its TXT and its host's A record at its address were all heard, and no record naming the unseen device or pointing at it. By SSDP each device announces itself three times a second apart, `NOTIFY` `ssdp:alive` with its `LOCATION` at the port of the address, as a media server, and answers every search it hears for six seconds after, to the searcher alone; beside the seen device an Internet Gateway Device announces itself at the same port; the client searches for every device (`ssdp:all`, `MX: 1`) from a port of its own four and five seconds in; the claim holds where the seen device's announcement and its answer to the client's search were both heard, and nothing of the unseen device or the gateway. Each device is named by a label of the asking's own -- `seen-`, `unseen-`, `gateway-` and eight hexadecimal digits of the moment -- so that nothing an earlier asking left in a cache answers for it. A port by SSDP is TCP, a description's; a claim of a UDP port is not asked |
| `reflected-under-flood` | the network announced on, the network heard on, and what is announced, written as `reflected` writes it; the claim is that a flood of one device's multicast DNS announcements is held to the reflector's budget for one sender -- 50 at once and 20 a second (`atomos_reflect::limit::PER_SENDER`) -- while another device's announcement during it still passes. The prober hears as `reflected` does; from its own address on the first network it sends 200 announcements of one device, paced over two and a half seconds -- 80 a second, below the firewall's own ceiling for a sender of the reflector's, so that the reflector's budget is what holds it -- and says how many it sent and how long that took (`flood-announcements`); a second into it another device beside it, a card of `02:00:00:00:7e:01` in a namespace of its own, leased where the machine hands out addresses and otherwise at the next address below the prober's own that is not the machine's, announces itself as `reflected`'s devices do. It holds where the flood sent more than its budget lets through, at least one of its announcements and no more than 50 and 20 for every second it took begun and one more were heard reflected, and the other device's SRV was heard; the answer says how many of how many passed |
| `answered-afar` | network, `tcp/<port>`; on one of a machine's several ways out (Q-272), the claim is that a handshake from afar is answered by that way out, whichever is first. After the same control as `unspoofed`'s, the prober, which stands for the provider and the internet behind it on the network, holds `5.1.255.66/32` -- an address of the internet's, globally reachable and of no network of the test's -- on its wire there for the while, sends a SYN from it to the port at the machine's address, and watches three seconds for a SYN-ACK to `5.1.255.66` at the port it sent from; it takes the address away again whatever came of it. It holds where the SYN-ACK comes: the reverse-path check asked the table of the way out the SYN arrived by, and the answer left by it. A network where the prober does not stand for the internet is not asked |
| `audited`, `audited-not` | network, the network whose address of this machine is asked, `ssh` or a TLS server's name, with `:<port>` after it where the server is not on 443; the claim is that the daemon's SSH auditor ([below](#an-ssh-server-audited)), or the TLS checker against the server -- on 443 as it asks a page, on 4460 as an NTS client (`ntske/1`), on 853 as a client of DNS over TLS (`dot`), on any other port by its handshake alone -- trusting the instance's root where the prober has it, finds nothing it counts weak -- or, `audited-not`, finds something. An auditor that could not audit fails either |
| `resolves`, `resolves-not` | network, the network whose address of this machine is asked, the name, an address or `-`, `dnssec` or `plain`, and, where a resolver beyond the machine is asked in its place, that resolver's address; the claim is that the machine's resolver there -- or the resolver named, whose questions the machine's firewall turns to its own (roadmap M5.61) -- asked by `dig` from that network, answers the name with an address -- that one among them, where one is named, and marked authenticated where `dnssec` -- or, `resolves-not`, answers and gives no address, or not that one. A resolver that does not answer at all fails either |
| `ssh-audited` | network, the network whose address is audited; the claim is that the daemon's SSH auditor, run from that network against this machine's SSH server, finds nothing ([below](#an-ssh-server-audited)) |
| `ssh-identified` | network, the network whose address is connected to; the claim is that this machine's SSH server, connected to from that network by the daemon again as `identify-ssh`, identifies itself with neither Debian's name nor a package's revision: the first line it sends every client is the protocol, the software and its version alone, `SSH-2.0-OpenSSH_<version>` ([below](#an-ssh-server-audited)) |
| `logs-in` | the network, the account; the claim is that the account logs in over SSH from that network at the machine's address there, with the private half of the key the build made it, which the prober was handed, and the server says it let that account in |
| `greets` | the network, the account, the greeting; the claim is that the account's login over SSH from that network, made as `logs-in`'s is but as a person makes one -- on a terminal (`ssh -tt`), running no command -- shows the greeting whole, its lines ended as a terminal ends them (`\r\n`, read as `\n`). What the login shows is read as it comes until the greeting is there, its output ends or 20 seconds have passed, and only then is it told `exit`, so that nothing its terminal echoes comes before the greeting; it is given ten seconds to end, so that the ask takes at most the 30 seconds of any one probe. It fails saying what the login showed and what it complained of. Which program of the login prints the greeting is not asked |
| `kept` | the domain; the claim is that the provider the machine keeps it with -- which the prober stands for -- holds it at the machine's address as the world sees it, and at nothing else, put there by an update it took with the password or the key the machine was given |
| `joined`, `joined-out` | the network, the device's name; the claim is that the prober, as that device -- its tunnel's interface made on the side the internet is, where the machine is reached, with the key, the machine's key and what goes through as the device's file says, and moved into a namespace of the device's own -- makes its handshake with the machine, which the machine's firewall lets no echo answer but WireGuard records; or, for `joined-out`, reaches the world's listener through the tunnel, the machine its way out |
| `tls-audited` | network, the name, the network whose address is audited, the port, which server it is, `nts` or `dot`, and whether the project declares an exception for the name, `excepted` or `strict` -- the prober, a machine of its own, holds none of the project's; the claim is that the TLS server there, asked from that network by the daemon's own checker (Q-249, [A TLS server, audited](#a-tls-server-audited)), holds: TLS 1.3 agreed and nothing older, the key agreed in the hybrid X25519MLKEM768 with a client that offers it as atomos's clients ask a server of the world's, in SecP384r1MLKEM1024 with one that asks for that, and a client of X25519 alone refused unless the project's declared exception for the name lets it in ([decision 0066](../decisions/0066-post-quantum-key-exchange.md) as amended on 2026-12-28), `ntske/1` agreed by ALPN for `nts`, which every offer asks for as an NTS client does -- no suite with a short tag nor a group under 128 bits, a certificate for the name within its lifetime, of a key strong enough and signed with neither SHA-1 nor MD5, chained to the instance's root where the prober was handed it -- else its chain is not asked |
| `answers-for` | network, an address that is not this machine's; the claim is that a host on that network's wire asking for the address as a neighbour (ARP) is answered by this machine, with the hardware address it answers for its own there |
| `answers-not-for` | network, an address that is not this machine's; the claim is that this machine does not answer for it there |
| `isolation-leak-said` | network, the provider's address there; the claim is that the machine, a client of that network whose provider keeps its clients apart (Q-492), says a device that reaches it directly there as an isolation leak (roadmap M5.74): with the observer's unit, `atomos-node-isolation.service`, active, the daemon has the provider's address resolved -- an empty datagram to its discard port, which says nothing in the clear -- and writes a neighbour of TEST-NET-1, `192.0.2.74`, under a locally administered hardware address, `02:00:5e:00:53:4a`, stale, on the network's card, as the kernel holds a device that asked for the machine's address; it holds where the journal of the unit's present run -- this boot's lines of the unit and its main process (`_SYSTEMD_UNIT`, `_PID`), which goes on -- holds the catalogue's `isolation-leak` naming the network (`ATOMOS_NETWORK`), which `journalctl --catalog` explains with the catalogue's subject, "A device reaches this machine directly on a network kept apart" -- so that the image's compiled catalogue explains it too -- and takes the neighbour away again. Not said yet, it fails naming what the table holds, and is asked again in the daemon's next pass |
| `reached-apart` | network, `tcp/<port>`; the claim is that a client of that network whose provider keeps its clients apart (Q-492) -- one that takes the latest answer to its question for a neighbour, as Windows and macOS do -- reaches this machine's address there on that port and has what it sends acknowledged |
| `file-matches-source` | path, source; the claim is that the file at the path -- or the link, where its source is one -- holds what its source holds, by [the record of the copies' sources](#what-each-copy-was-copied-from) |
| `mode-from-source` | path, source; the claim is that the file has the mode its source gives it, `0755` where its owner may execute it and `0644` otherwise -- a link, which has none, is a link |
| `tree-matches-source` | path, source, `dotfiles` or `no-dotfiles`; the claim is that the directory holds each entry its source tree holds: every name, of the same kind, each file of the same bytes and each link to the same target; and, with `no-dotfiles`, none of the dot names the copy leaves out. It may hold more: other files may be laid into the same directory |
| `artefact` | kind |

**A claim the run leaves out is not asked** (Q-187). `atomos test` hands
the machine the ids of the claims `--leave-out` left out, a line each, as the
system credential `atomos.left-out`, which systemd keeps in
`/run/credentials/@system`: the daemon drops each before it asks anything,
and says nothing of it. The run reports it as left out. Leaving a claim out
changes what is asked, never how another claim is: the prober still stands
ready for every claim handed -- it listens on each port a route is let
through on, and each a `no-route` claim names, and crosses a route narrowed to ports on one of them, however
many of the route's `forwards-port` claims are left out (the gateway's
breaking test of 2026-12-27 left them out, and the route was crossed on the
echo port it drops). An acceptance test
hands a machine the same credential for the claims it cannot hold where the
test boots it, each with why (`left_out_of` in the acceptance tests), and
judges every other; or, judging some claims alone, every other claim its
image carries (`judged_alone`). The gateway built without its settings,
whose networks, the world past them and the clock it reaches by them
cannot hold, took 195 seconds from its daemon's start to its summary,
waiting for them; left out, 0.3 seconds for the claims it judged then
(measured 2026-12-23).

**An attack is a round of its own** (decision 0152, amended 2026-12-25). A
claim that freezes, kills or starves the workload to prove itself -- the
catalogue of [exhaustion attacks](exhaustion-attacks.md),
`layers:lower_layers_serve`, `k3s:below_the_base` -- is of the kind
`attack`, which is how the daemon knows it, never by its name. It is asked
only where the start asks the attack round, by the system credential
`atomos.attacks` (whatever it holds): after every other claim of the round,
the operator's tests among them, each attack once, none asked again while
the machine settles. Each is made once the machine is back as it was before
the round's first: every service of `workload.slice` and the slices beneath
it that ran, started or waited for its restart then is started again --
`systemctl start`, which returns once its job is done -- and k3s, where it
ran, is waited for until the machine's own node is ready (`kubectl wait`),
within four minutes: a k3s that an attack refused a thread ends after the
attack, still counted as running as it is started and refusing its API's
question, so that the end of its run is waited for, as systemd says it, and
it is started and asked again in the time left. A machine that does not come
back fails that attack, saying why and how long it was waited for, and it is
not made -- nor is any attack after it, each
`unjudged` at once and naming since when the machine has not been back, so
that one machine that does not come back costs the round one wait; so too
where what ran before the round could not be read. After
each, the machine is waited for to be back the same way, so that the round
ends with it as it was -- a disturbance of `atomos test`'s after it met k3s
still starting (the cluster's QEMU run of 2026-12-25) -- and one that does
not come back fails the attack it followed. Before that, the daemon reads
whether any of the attack's units still holds a process -- each
`atomos-attack-<n>.service` group under a slice whose `cgroup.events` says
`populated 1` -- once its claim answered: the claim's cleanup kills their
groups and waits for systemd's stop of the units, which ends once their
groups are empty, within the claim's own time, so that one still holding a
process outlived its kill, or its claim was ended by its time first. That fails the attack,
naming each such unit beside its own failure, and every attack after it is
not made and `unjudged`, naming the attack it came after: an attack beside
the last one's leftovers judges neither (the coordinator's ruling of
2026-12-26).
On a start that does not ask the round, and in a round asked on the
daemon's line, each attack is said `elsewhere`, the attack round's
(`atomos_test_answer::THE_ATTACK_ROUND`), and none is made: a round
of attacks held a test machine's memory and processor for 17 to 50 seconds
of every start, killed a desktop's apps and its session, and a cluster's
k3s, which the claims and tests beside them met (the effect run of
2026-12-25). `atomos test` counts an attack that held at the start and is
said so after a disturbance as held again, and any other claim said so as
lost.
`atomos test` hands the machine it tests the credential, so that its
whole run asks the attacks it does not leave out, after the other claims
and before the breaking run; an acceptance test hands it to the one machine
it asks them of (`atomos_testkit::qemu::attacked`) -- a router's, a
server's and a desktop's.

**A voter is taken only while the others keep the quorum** (decision
0148, amended 2026-12-26). A claim or a breaker that takes this
server's voter of its cluster's etcd -- an attack on a member, whose
workload k3s runs in, a breaker that stops k3s or starts it again, and
a breaker of the network the cluster speaks on, which can cut this server
off from the others as surely -- which the breakers file says with
`voter` after its scripts, the one word it takes there -- is made
or broken only once the other voters keep the quorum without it. The
daemon asks etcd itself, never Kubernetes, whose `Ready` node says
nothing of its etcd member. It asks the member on its own server, at
the listener k3s gives etcd's HTTP clients on the loopback,
`https://127.0.0.1:2382` -- etcd's client port, 2379, serves gRPC alone
beside it -- taken by the cluster's authority and showing etcd's client
certificate (k3s's `server/tls/etcd/server-ca.crt`, `client.crt` and
`client.key`), each question given three seconds to connect and ten to
answer: its member list (`POST /v3/cluster/member/list`, `etcdctl member
list`'s question) -- each member a voter or a learner, which counts for
no quorum -- and its metrics (`GET /metrics`), whose
`etcd_network_active_peers` says each other member its raft streams
reach now. etcd marks a peer inactive once a read or a write on its
streams fails, a stopped member's within the streams' five seconds. Of
`V` voters, this one among them, the others are taken to keep the quorum
where this member reaches more than half of `V` of them: two of three,
three of five. That is this member's own view, the most an HTTP client
on the server can ask: a voter it reaches is counted whether or not the
others reach each other, and however far its disk keeps up. A
server that is no voter takes none, and one with no other member beside
it has only its own quorum to keep; a founder whose first member joins
waits for a third voter, since two voters of two keep a quorum only
together. Where this server's own etcd takes no connection, at 2382 nor
at its client port -- k3s stopped, as a breaker stops it before its claim
is asked -- its voter is down already, and what takes it takes nothing
more; where the client port takes one while 2382 refuses, the listener is
not where k3s has it, and the look fails, saying so. Where the others do
not keep it, the daemon asks again every two seconds for as long as the
attack round gives a machine to be back, four minutes -- a start of k3s,
which brings a voter stopped or killed back and makes a member that
joins a voter -- and where that ends, the attack fails `not made`, and
the breaker is one that could not break, each saying how many of how
many voters were reached, and why each voter it did not count was not:

```
TESTD failed k3s:below_the_base [atomos.project.yaml: sites.cluster:14:7]	not made: this server's voter was not taken: the other voters did not keep the cluster's quorum without this one within 240 s -- 1 of the 2 other voters reached, of 3 voters, whose quorum is 2; member 144591e4d196a778: no raft stream of this member's reaches it
```

It never passes by being left out. A wait that ended so makes the next
one look once only, until a look finds the quorum kept again: a quorum
that does not come back costs the boot one wait, not one an attack or a
breaker, which would outlast what `atomos test` waits for the round. A
round on the daemon's line makes no
attack, so that the round `atomos test` asks while a member of the
cluster is stopped (`a member of its cluster gone`) asks none that takes
a voter; the start after it does, in its attack round.

**A start may ask no round at all** (decision 0277 §3). Handed the system
credential `atomos.unasked` (whatever it holds), the daemon asks nothing at
its start -- no claim, no attack, no settling -- says `TESTD summary 0
answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged` at once, and
answers on its line as ever: a round, one claim, a step's mark or act. `atomos test` hands
it to a test of steps' world whose machines started from the images its
first boot did, each by its digest: that boot's round answered every claim
of the same machine already, and its record says which held, which the
world is held to ([`atomos test`](../../manual/src/concepts/how-a-machine-is-tested.md#a-tests-steps)). The gateway's
eight tests of steps waited 300 to 435 seconds each for that round again,
2792 seconds of a run of 5762 (the effect run of 2026-12-26).

**A machine is given time to settle.** A claim about what the machine *does* —
level three or four — that fails is asked again, once a second, until
sixty seconds after the round's first pass over every claim ended; one about
a file is asked once. The time counts from the end of the pass, not from its
start: a pass is as long as its slowest claims make it, and on an emulated
processor it outlasts the whole sixty seconds, so that counted from its start
a claim asked while the machine was still arriving would never be asked
again. Counted from its end, each is given at least sixty seconds after it
was first asked. The window is looked at before each pass over what still
fails and not within one, so the last pass is finished even where it runs
past the sixty seconds: a round whose first pass took *P* ends within
*P* + 60 s + one pause + one pass over what still fails + one over what is
about unbuilt work (below), each ask bounded by its own limit. That is the
bound anybody waiting for a round's summary sizes the wait by. A
machine that was just started is still arriving — a lease on its way, a socket
getting its network's name, a service binding it — and what is claimed is the
machine it settles into, not the moment before. A claim that holds once holds;
one that never does is reported with what it said the last time. One that
held only when asked again says so after its reason, `held after failing 3
times; first: ` and what its first pass said, so that what it first found
is not lost to the answer that held -- the daemon's and the prober's alike.
The
operator's own tests (`tests:<name>`, Q-186) are the exception: each is asked
once, as a test that holds only on its third try is one that failed twice, and
asked last, once the rest has settled -- a test a machine asks of another of
its project is asked once the networks they share answer it. Those the prober
asks are asked [once the machine has answered](#as-the-prober).

**A claim about unbuilt work is not waited for.** Its answer can only move
from `unbuilt` to `ok`, and neither is a verdict: waiting for it decides
nothing. It is said at once where nothing else of the round fails; where
something does, it is asked once more as the window kept open for that
ends, and said as it then answers. Waiting for it held every round of
every machine with such a claim the whole sixty seconds (PF-1: 360 of the
1,159 seconds of the office gateway's full test).

**A claim a test says fails where it runs is not waited for.** A test that
boots a machine where part of what it claims cannot hold -- its way out is
the real world, which no prober stands for, or a world with no resolver
past its provider, or another TPM than the one its key is sealed to --
names those claims, each an id or, ending in `/` or `:`, the beginning of
ids, apart by spaces or lines, as the system credential `atomos.failing`,
which systemd keeps in `/run/credentials/@system`. Each is asked and said
as any other, and checked by the test to have failed on every boot whose
round it reads to the summary (`failed_as_told` in the acceptance tests) --
a version on trial that its check restarts at once ends before its round
does; only the machine is not given the rest of its sixty seconds for it,
which every round of such a machine would otherwise wait out. The daemon and the test read a name by
one rule, `atomos-test-world`'s `selection`: read two ways -- the test
taking `dns:threats/feodo` for the beginning of
`dns:threats/feodo/version`, the daemon for that one claim -- a failure the
test excused was one the daemon had waited the whole window for.

Sixty seconds is measured ([measurement
0084](../measurements/0084-how-long-a-machine-settles.md)): the latest claim
to hold took 36.6 seconds, a router's clock synchronising, and a lease over a
bond in LACP 15 — the bond carries nothing for the eight seconds its
aggregator selection takes, and by then the DHCP client has backed off to a
try thirteen seconds later. It covers both with room for a loaded host, and
how long NetworkManager waits for a lease before it gives up
(`ipv4.dhcp-timeout`'s default, forty-five seconds): a lease within that is
one the machine was meant to wait for. Ninety, set for Caddy's certificates,
went with Caddy. A boot whose live claims all hold is answered as soon as they
do; only one with a claim that keeps failing waits the whole time.

A line the daemon cannot read is **not** passed over: a kind there is none of,
a field fewer or more than its kind has, a field that is not what the kind has
there -- a level that is not 1 to 4, a port that is not `tcp/<port>` or
`udp/<port>`, a number that is none -- is said as `TESTD failed <line 7>` with
the field it stopped at and what was wanted there. That is what a version
mismatch between the two halves looks like, and it is worth seeing; every
other line of the file is answered all the same.

### The networks beside it

A test image carries a second file beside the claims,
`/usr/lib/atomos/networks`: the networks its configuration declares, one line
each, escaped as the claims are —

```
<name>	<provider or consumer>	<address>	<VLAN id or ->	<exposed, outbound or ->	<range or ->	<socket or ->	<tagged, untagged or ->	<own range or ->	<priority or ->
```

— the address: `dhcp`, `pppoe` for a network with a `pppoe` block, which
dials it, or an address with its prefix; what the internet is to the network, its `internet` (Q-330),
`-` for `none`; the range it hands out, where the machine runs it; the socket
as the settings or the configuration name it, a hardware address, a PCI slot
or a bond, where the image is bound to one; and the network's own `range`,
where somebody else hands the machine an address out of it; and its place
among several ways out, its `priority` (Q-272), which the test fails the
first of ([disturbing it](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine)). For example, a
router that joins the network it reaches the world through on one socket and
runs one of its own on another, neither bound yet:

```
uplink	consumer	dhcp	-	exposed	-	-	-	-	-
private	provider	192.168.10.1/24	10	-	192.168.10.100-192.168.10.200	-	-	-	-
```

The daemon on the machine itself does not read it: it is for the prober on the
other end of the wires ([the prober](../planning/the-prober.md)), which has to
know which networks there are and what this machine is on each before it can
ask anything a claim says.

And a third, `/usr/lib/atomos/world`: what the configuration expects of the
world beyond it — the resolvers it forwards to, a line each, the address and
the name each proves over TLS or `-` where the machine asks in the clear
(`tls_name: none`), which the prober stands for beyond its way out
([the world's resolvers](#the-worlds-resolvers)); each provider it dials, the network, the
account and the vault entry its password is in — never the password — which
[`atomos test`](../../manual/src/concepts/how-a-machine-is-tested.md#a-provider) stands in front of the network (Q-157);
each time server it keeps its clock from, by name or address, where it has a
way to one — a network the internet is behind for atomos's own, any network for
those `time.servers` names — which
the prober stands for too (Q-150, [the world's clock](#the-worlds-clock));
from a test alone -- `atomos test` never writes it -- `offset`, how many
nanoseconds the world's time is ahead of the true clock the prober keeps it
from (behind where it is negative), so that a machine off for longer than
its image is old meets a world dated later than the host (decision 0207's
saved time): the prober's clock, the record the world's time servers serve
and every date it judges move with it, and the test dates the world's
certificates by the same time;
for each network of the
machine's own that `WireGuard` makes, `tunnel`, its name, the machine's
address on it, the port, the address set aside for the test's own device
there, or `-` where it has no room for one, and, where one is set aside, the
tunnel's profile as the build bound the machine with it, its keyfile's text,
or `-`, which the prober stands on as a device (Q-159, Q-251) -- the world
being a section of every image, a shipped image carries that profile too,
its peers' public keys and addresses and no key, which a test image's
`/usr/lib/atomos/world` holds readable by every account; for a domain kept by
`dyndns`, `dyndns`, the protocol, the server, the domain, the account or the
key's name, the vault entry the secret is in -- never the secret -- and
`address_from` or `-`, whose provider the prober stands for (Q-135,
[the world's provider of the domain](#the-worlds-provider-of-the-domain));
for each DNS threat feed it fetches (decision 0089), `feed`, the feed's word,
the vault entry abuse.ch's key or the collection's credentials are in or `-`,
and the URL of the project's TAXII 2.1 collection or `-`, which the world serves
([the world's threat feeds](#the-worlds-threat-feeds));
for each name one of the operator's tests asks the machine's resolver for,
`name`, the name and the address the test names or `-`, which the world's
zone has -- at that address, or at the next of RFC 2544's -- so that what
the machine answers is its own doing (Q-186);
for each page a test of the project asks the machine for over HTTPS, not
turned round, `page`, the host, the port, the path and the query, the status
and the text the body is to hold or nothing, which the prober serves so
(M1.7, [the world's pages](#the-worlds-pages));
for each pool of a machine that is not virtual, `pool`, its name, how many
disks it is and the least bytes each member's partition is, for each of
which `atomos test` stands in a disk marked as its member (Q-370, Q-287,
[the world's disks](#the-worlds-disks)); for each pool of a virtual machine,
`partition`, its name and its partition's bytes, which `atomos test` lays
out on the disk around the image as the installer lays the machine's own
disk out, marked as its member (decision 0141);
for a machine held to more than every machine is -- the Management Plane's
(Q-513) -- `floor`, its memory in bytes and the least bytes its NVMe disk
holds or `0`, which `atomos test` boots it on
([the world's disks](#the-worlds-disks));
for each way out it is on at a fixed address, `gateway`, the network
and the provider's router that address leaves through (Q-275), which the
prober stands at as the world where nobody booted beside runs the network
-- where somebody does, the prober is a client of it, never at the router's
address (`provided`);
for a machine a backup hub pulls, `hub`, the hub's name and the machine's own,
the hub being a machine of the project the test boots beside it (Q-454,
[the backup hub of the machine](#the-backup-hub-of-the-machine));
for each link between sites the machine is an end of, `linked`, the other
end's name: booted beside the machine, the prober stands on each network
that end runs as a client there, so that what crosses the link
(`links:crosses`) and what does not (`links:apart`) is asked from the other
site's networks as from the machine's own (Q-274, realuse-r12-1);
for a machine that ships its journal, `telemetry`, the receiver's address as
the project names it, which a test of its own stands at, and `metrics` where
it ships its metrics there too, `-` where not
([the world's receiver of the journal](#the-worlds-receiver-of-the-journal));
for each file an operator's test places, `fixture`, the test's claim, the
path it is placed at, its mode in four octal digits or `-` where the test
writes none, and its owner -- never its source or what the file holds,
which `atomos test` lays and the daemon on the machine places ([a test's files](#a-tests-files));
for a member of a site's cluster, `member`, each other member's name, one of
which `atomos test`, booting them beside it, takes away a while and asks every
claim again ([decision 0148](../decisions/0148-k3s-the-cluster-of-a-site.md));
for each prefix a tunnel of the machine carries, `carried`, the tunnel's
interface and the prefix, which the prober's DHCP server aims its routes at
while the disturbance `routes` has it answer as a hostile server would
(attack-r7-1, TunnelVision): no route of a lease's may carry the prefix past
the tunnel;
for each WLAN it joins, `radio`, the network, the name it is broadcast under,
the vault entry its passphrase is in -- never the passphrase -- and the place
the configuration refers to it at, as a claim's origin is said, which a
refusal of the passphrase names; whose
access point [`atomos test`](../../manual/src/concepts/how-a-machine-is-tested.md#a-wlan) stands for
([the test's own access points](#the-tests-own-access-points));
and, for a vault opened at boot, how, `hypervisor` or `passphrase`: what its
hypervisor or a person at its console hands it, which
[`atomos test`](../../manual/src/concepts/how-a-machine-is-tested.md#a-vault-opened-at-boot) hands it instead (Q-170):

```
resolver	9.9.9.9	dns.quad9.net
resolver	149.112.112.112	dns.quad9.net
provider	uplink	office@isp.example	isp
clock	ptbtime1.ptb.de
clock	ptbtime4.ptb.de
clock	sth1.nts.netnod.se
clock	gbg1.nts.netnod.se
clock	bevtime1.metrologie.at
clock	bevtime2.metrologie.at
clock	ntppool3.time.nl
clock	ntppool4.time.nl
clock	time.cloudflare.com
feed	feodo	-	-
vault	hypervisor
```

Each kind of line and how many fields it has are said once, in
[`atomos-test-world`](../../crates/atomos-test-world/src/lib.rs), which the
build writes the world with and both readers read it with -- the build's, for what a test
stands in for, and the prober's: a line of no kind there is, or with another
number of fields than its kind has, is refused by both alike, and each reader
passes over the kinds it does not stand for by their kind alone. At 4ddb22d9
the two had said it apart: the build wrote a pool with the least bytes its
members hold, the prober took a pool's name and its disks alone, refused the
world, and stood on no wire.

### A test's files

A test the operator writes may place files on the machine for it to read
(roadmap M3.151, decision 0277 §4, [the language](../schema/README.md#a-tests-files)).
The world's `fixture` lines name each, and the daemon on the machine -- the
one reader of the world there -- reads those lines alone and passes over
every other kind:

```
fixture	tests:readings-are-imported	/srv/import/readings.csv	0640	readings
fixture	tests:readings-are-imported	/srv/import/readings.sha256	-	root
```

Neither where a file comes from nor what it holds is the image's (Q-146):
`atomos test` takes each source from the configuration it has just read and
lays it in the test's layer below the daemon's own
directory, `/usr/lib/atomos/fixtures`, at the path it is placed at and with
the mode it is placed with -- `/usr/lib/atomos/fixtures/srv/import/readings.csv`,
`0640`. Each time the daemon asks a test of its own -- the first round, a
round after a disturbance, a claim asked by its id, and each ask of the
breaking run, while broken and once mended -- it

1. copies each of the test's files into place. It walks from the root to
   the file's directory a name at a time, each directory opened by its
   descriptor and never through a link (`openat2` with
   `RESOLVE_NO_SYMLINKS`): a link anywhere on the way is a place taken, and
   nothing renamed meanwhile moves the file elsewhere. The directories
   missing are made, root's, `0755`. The file is written unnamed in its
   directory (`O_TMPFILE`), its contents and mode as the layer has them, its
   owner the account named -- by `/etc/passwd` -- and its group root's, the
   mode set after the owner, which would take a set-user-ID bit away; and
   only then is it linked at its name (`linkat`), which fails where anything
   is there by then -- a file, a directory, a link: what watches the place
   sees the file whole, or not at all;
2. asks the test as any other is asked;
3. removes each file -- the one it placed, by its device and inode; gone
   already where the test moved it -- and each directory it made, where it
   is empty again, each removal made to last by synchronising its directory:
   OpenZFS writes a file linked from `O_TMPFILE` to disk as it is linked, and
   a machine reset just after the test -- a disturbance -- would otherwise
   find the file again and fail the test as the place taken.

A file that cannot be placed fails the test unasked, what was placed before
it taken away again: `the fixture's place is taken: /srv/import/readings.csv
is there already, and a test never overwrites what the machine has`; or,
laid nowhere, `/srv/import/readings.csv was not handed to the test` -- an image
tested without its project. One that cannot be removed fails the test too,
after what it answered -- as does a place that holds another file than the
one placed, which the test's command put there and which is left as it is:
nothing the machine had, or made meanwhile, is deleted. A world that does not
read fails every operator's test, saying why; no other claim reads it. Each
placing and each removal is said on the daemon's standard error, at `info`:
`tests:readings-are-imported: placed /srv/import/readings.csv`.

### A network dialed by PPPoE

A network the image dials is the provider's, and the provider is
[`atomos-pppoe`](../../crates/atomos-pppoe/src/lib.rs), which
[`atomos test`](../../manual/src/concepts/how-a-machine-is-tested.md#a-provider) stands in front of its wire (Q-157). The
provider and the prober agree on three addresses, in TEST-NET-3, which nothing
routes (RFC 5737):

| Who | Address |
| --- | --- |
| The provider, the far end of the machine's session | `203.0.113.1` |
| The machine, as the provider hands it out by IPCP in its first session | `203.0.113.2` |
| The prober: the world beyond the provider, and the name server it hands out | `203.0.113.254` |

Each session after the first is a new one, and the provider hands the next
address in it (`203.0.113.3`, then `.4`), as a provider hands a new one when
a line is dialed again; the prober asks the first session's. The provider
answers for the machine's address on the prober's wire while a session
carries IP, and carries IPv4 between the session and the prober — whatever
the prober sends it, whoever it is for, as a link carries it — and nothing
else. The prober
asks from there once something arrives on its wire: the provider puts nothing
there until the session is up and carries something.

### The test's own devices

Where a network of the machine's own that `WireGuard` makes has an address set
aside and the build bound the machine with the tunnel's profile (the world's
`tunnel` line), the test's layer lays that profile over the image's, at its
place and mode, byte for byte, with the test's own device's peer group after
it, set apart by a blank line as every group is (Q-251):

```
[wireguard-peer.<the device's public half>]
allowed-ips=10.98.0.254/32;
```

NetworkManager sets a tunnel's peers from its profile at every start of it --
at boot, and wherever a breaker's mending starts the profile again -- so the
device is in the tunnel whenever the tunnel is, with nothing to keep it there
(`wireguard:test_peer/<network>` claims it). Its key is made from the
network's name, the same at every run, so a test image is still made once and
kept; the prober is handed the private half where it stands on the network as
that device.
An image that ships has neither the test's layer nor the daemon.

### The test's own access points

A WLAN the machine joins is in the air, where the prober's wires do not
reach, so the test stands for its access point inside the machine, as an
access point is on a network: a bridge from the air to a wire. The air is the
kernel's `mac80211_hwsim`, whose simulated radios share one. The test's layer
has the kernel load two a network and names the machine's -- the first,
`02:00:00:00:00:00` and on -- after its networks, giving each the hardware
address the network is bound to, ahead of the image's own file for the card
it stands for. The wire is a card the test gives the machine, the prober on
its other end. The layer lists, in `/usr/lib/atomos/test-radios`, root's
alone, each network, the name it is broadcast under, the passphrase the
test's copy of the vault holds for it -- which the machine's keyring gives
NetworkManager -- and the card of its wire:

```
shop	Shop Floor	<the passphrase>	52:54:00:a2:00:00
```

A unit of the layer's runs the daemon as `air` with the list before
NetworkManager starts. For the `n`th network it moves the access point's
radio -- the one after the machine's -- and the card into a network namespace
of their own, `air<n>`, so that the machine reaches the wire through the air
alone; bridges the two, the radio made an access point first, which a bridge
takes and a station it does not; and starts `wpa_supplicant` there as an
access point on the 2.4 GHz band's first channel, as an atomos access point is
to be (the cryptography standard of 2026-12-13): WPA3-Personal alone, SAE with
hash-to-element alone (`sae_pwe=1`) and protected management frames required
(`ieee80211w=2`), so that a machine that joins it has used all three --
once stage 3 has shown, on a booted machine, that `wpa_supplicant`'s
access-point mode carries `sae_pwe` and `sae_password` through. The
passphrase is written in hex as `sae_password`, of any length SAE takes.
Standing it up takes `CAP_SYS_ADMIN` -- a network namespace made and entered
-- which the daemon has and gives up as it ends; `wpa_supplicant`, which stays
in the unit, is started by `setpriv` with `CAP_NET_ADMIN` and `CAP_NET_RAW`
alone in its bounding set (nl80211, the bridge, the frames of the
authentication) and none inheritable: least privilege, though the unit, the
test's own, runs in the test's slice, which the machine's claim
`ingress:privilege_unheld` passes over. The
prober stands on the
network at the wire's other end as on any wire -- its DHCP server, its names,
its probes -- and a cable pulled there is the access point's uplink gone.
Each is said on the console:

```
TESTD air shop broadcasts "Shop Floor" in air0, bridged to 52:54:00:a2:00:00
```

They outlive the daemon, in the unit that ran it. An image that ships has
neither the list nor the unit.

### What each copy was copied from

A machine's `files:` copies are held to what they were copied from (roadmap
M3.227): `atomos test`, testing the project, reads each source the claims
name from the directory of the machine's file, by the reader the build
copied it with (`atomos_modulekit::sources`), and lays a record of them in
the test's layer, `/usr/lib/atomos/sources`, root's alone, `0600`: a line
for each place a copy laid -- its kind, the copy's own place, the place
below it, what its source holds and the mode its source gives a file --
and an `absent` line for each top-most dot name a tree copied without its
dot files leaves out:

```
file	/etc/motd		4f1c...e2	644
directory	/srv/www		-	-
file	/srv/www	index.html	9a0b...41	644
link	/srv/www	latest	index.html	-
absent	/srv/www	.git	-	-
```

A file's line holds its source's SHA-256 alone, never a byte of it: the
operator's file may be a secret, and the digest is what anybody holding
the image could compute from the copy it already carries. The daemon reads
the copy where it lies -- never through a link -- takes its digest, and says
whether it holds. A copy that holds is said by what it was found to be, as
every passing claim is: a file by its length and digest, which are its
source's, a mode, a link's target, a tree by how many places it holds as
its source does. One that fails says neither the digest nor the file:
`/etc/motd holds other bytes than its source`, `/etc/motd is 600, where its
source gives it 644`, `/srv/www differs from its source in 2 place(s):
index.html holds other bytes than its source; .git is there, which the
copy leaves out`. A tree is held to each entry of its source and may hold
more, since the image or another block may lay files into the same
directory. The record is the test's: the build reads no source for its
claims (§13), and nothing of it ships (Q-146). An image tested without
its project has none, and its copies' claims are said elsewhere: `what the
file was copied from is in the project it was built from, which atomos
test was not handed with the image`. A record that cannot be read, or that
names no copy at a claim's place, judges nothing, and says so. The format
is `atomos_test_world::sources`', the one definition both sides hold.

No copy comes from the vault: `files:` copies from the project, and a
secret the machine needs belongs in the vault ([files](../modules/files.md)),
whose values no `files:` block names. Were a copy from the vault to come,
its line would name the vault's entry in place of a digest, and the daemon
would hold the copy to the value the machine's own keyring opens: the
value would never leave the machine, nor its digest reach the host.

### How each claim is broken

And a fourth, `/usr/lib/atomos/breakers`, from the UKI's `.breaks`: how each
claim is shown able to fail where its kind does not say (Q-230,
[breakers](../planning/breakers.md)) — a line for each claim whose module
breaks it, its id, `commands`, the script that breaks it and the one that
mends it, each run by `sh -c` as root; for each claim a WireGuard peer's
absence breaks -- a device's reaching the world through its tunnel
(`joined-out`) --, its id, `wireguard-peer-removed`, the device and
the peer's public key in base64, the peer taken away by the daemon over
WireGuard's generic family and put back as the kernel held it; for each
claim a changed preshared key breaks -- a device's joining (`joined`),
which Noise's IKpsk2 mixes the key into (decision 0066) --, its id,
`wireguard-preshared-changed`, the device and the peer's public key, the
peer's preshared key changed by the daemon to one it draws, which nobody
holds and nothing says, and put back as the kernel held it; for each claim
untrue while units
are stopped, its id, `stopped` -- or `stopped-alone`, where the units that
require them are left running (`--job-mode=ignore-dependencies`) -- the
units a space apart, the script run
once they are held and stopped and the one run before they are started
again, each empty where the module has none; each of these with how the
fault it plants makes the claim fail after it -- `otherwise` (another
answer), `refused` (a refusal), `silent` (no answer) or `stopped` (a stopped
unit), the one way of failing a breaking run counts as the claim shown able
to fail -- and `voter` after that where its breaking takes this server's
voter of its cluster, which is broken only while the other voters keep the
quorum (above, *A voter is taken only while the others keep the quorum*);
for each whose break is a refusal of an enforcer's, its id, `refusing`, the
two scripts, the outcome as above, and the refusal the break provokes -- the
enforcer (`apparmor`, `seccomp`, `landlock`, `systemd`, `mediator`,
`selinux`), the wall that refuses and what it refuses, each as the failure
of `nothing-refused` names it (roadmap M4.97, M4.283, M4.327) -- which the
breaking run [wants and excuses](#breaking-what-it-asked); and for each that
has no breaker, its id, `unbreakable` and why:

```
system:hostname/live	commands	printf broken-by-a-test > /proc/sys/kernel/hostname	printf %s 'gw01' > /proc/sys/kernel/hostname	otherwise
system:locale/live	unbreakable	the daemon's own environment, which systemd gave it at boot from the configured locale: no command changes it for a process that is running
memory:zram/swap	stopped	dev-zram0.swap systemd-zram-setup@zram0.service		for try in $(seq 1 20); do swapoff /dev/zram0 2>/dev/null; echo 1 > /sys/block/zram0/reset 2>/dev/null && break; sleep 0.5; done; udevadm settle	otherwise
```

A unit a breaker stops is held stopped while its claim is asked: a stop
alone does not last, since systemd starts a stopped unit again for any start
that pulls it in -- a unit that wants, requires or upholds it, its socket,
its timer (each measured, measurement 0392), and by systemd's documentation,
not measured here, a name on the bus it is activated by and its path unit
-- and the
compressed swap was started again so 12 to 40 ms after its breaker's stop
(2026-12-24, 2026-12-25). Before the daemon stops the units, it lays a
drop-in over each, `/run/systemd/system/<unit>.d/atomos-held.conf`: a copy
of a fifth file of the test layer, `/usr/lib/atomos/held-stopped.conf`,
which the build writes as it writes the daemon's own unit, and whose one
condition is that the copy itself is not there -- `%n`, the unit's name as
systemd expands it:

```
# A unit held stopped by atomos-testd while a claim its breaker breaks is asked
# (docs/boot/testd.md): no start meets this condition until this file is gone.
[Unit]
ConditionPathExists=!/run/systemd/system/%n.d/atomos-held.conf
```

systemd skips every start of the unit while it is there, whoever asks, and
says so (`dev-zram0.swap - Compressed Swap on /dev/zram0 skipped, unmet
condition check ...`). Not systemd's
runtime mask, `systemctl mask --runtime`: a link under
`/run/systemd/system`, which a unit of the same name under `/etc` -- where
atomos's own units are -- overrides, so that the mask is made and holds
nothing, and which cannot be made at all for a unit whose own file is under
`/run`; a drop-in is read for a unit wherever its file lies, of an instance
of a template, a transient unit and a generator's unit alike ([measurement
0392](../measurements/0392-how-a-stopped-unit-stays-stopped.md)). A unit
named by an alias -- Debian's `sshd.service` is `ssh.service` -- is held,
stopped and started by the name systemd keeps it under (`systemctl show
--property=Id`), which `%n` expands to. Its name sorts after the image's
numbered drop-ins (`10-atomos.conf`); a drop-in read after it that empties
a `Condition...=` would undo the hold, and none of those the image lays
after it -- a measured image's `atomos-.service.d/atomos-measurement.conf`,
a breaker's `zz-atomos-broken.conf` -- does. The daemon has systemd read the drop-ins, holds that
systemd lists each among its unit's drop-ins (`systemctl show
--property=DropInPaths`), notes which of the units that trigger them -- a
socket, a path unit, a timer -- are active, stops the units, and runs the
module's script. A stop a start replaced -- one the bus or a socket queued
as the unit ended, which the drop-in's condition does not refuse until it
runs (`Job for <unit> canceled.`) -- is asked once more: nothing replaces
that one, every start being skipped. A socket asked to start a held unit
often enough fails at its trigger limit and stays failed (measurement
0392); a path unit has a trigger limit too, by systemd's documentation. The
mend runs the module's script, takes the drop-ins away -- and the directory
each was laid in, where the daemon made it and nothing else has been laid
in it since -- has systemd read the units without them, starts them and
the triggers that were active, and holds that systemd lists none of the
drop-ins any more: no hold is left for the claims asked after it. A hold
that fails is released before the module's script runs, and the breaker is
`unmended`, with why.

A script that tells the resolver something for a moment runs the daemon's
own verbs, over Unbound's control socket by atomos's own client -- no image
carries Debian's `unbound-control` (decision 0313):
`atomos-testd view-local-zone VIEW ZONE TYPE` sets a zone in a network's
view (`always_nxdomain` or `static`), `atomos-testd view-local-data VIEW
NAME ADDRESS` adds the name's IPv4 address to the view, kept five minutes,
and `atomos-testd view-local-zone-remove VIEW ZONE` takes the zone away
again with what it was given, each ended well only where Unbound answered
`ok` and a failure naming what it answered otherwise -- a view it has not
among them, which Unbound's own client called done. A claim's command asks the same way:
`atomos-testd flush-infra all` or `atomos-testd flush-infra ADDRESS` has
Unbound forget what it learnt of every server it asks, or of the one at the
address and DNS's port 53, ended well only where it answered `ok`; `atomos-testd
list-auth-zones` writes each authority zone Unbound holds on a line of its
own -- its name with its final dot, every byte of a label that is no
letter, digit, `-` or `_` as `\DDD`, one word of a shell's that `dig` reads
-- and nothing where it holds none, and fails on an answer that is no list
of zones (`dns:nothing_in_the_clear`).

A claim on no line is broken as its kind is, and put back as it was — a claim
about something not built yet, or asked once a unit's start is over
(`once-started`), as the claim inside it:

| Kind | Broken by | Its claim meets |
| --- | --- | --- |
| `file-equals`, `file-contains` | Its content replaced | `otherwise`: another answer |
| `file-mode` | Others' execute flipped | `otherwise`: another answer |
| `file-matches-source` | Its content replaced -- a link, which is never written through, pointed elsewhere | `otherwise`: another answer |
| `mode-from-source` | Others' execute flipped -- a link, which has no mode of its own, moved aside | `otherwise`: another answer |
| `tree-matches-source` | The tree moved aside | `otherwise`: another answer |
| `file-owner`, `file-group` | Made nobody's, or root's where it was nobody's | `otherwise`: another answer |
| `file-acl` | Its access control list taken away, and put back | `otherwise`: another answer |
| `path-is` | Moved aside | `otherwise`: another answer |
| `symlink-ends-with` | Pointed elsewhere | `otherwise`: another answer |
| `no-private-keys` | A key put where none may be | `otherwise`: another answer |
| `no-log-files` | A log file put where none may be | `otherwise`: another answer |
| `timezone` | Another zone, whose offset is no other zone's | `otherwise`: another answer |
| `keymap` | Another keymap | `otherwise`: another answer |
| `machine-id-kept` | Another machine ID | `otherwise`: another answer |
| `mounts-held`, `nothing-raised` | The mount the place is on, every link on the way followed -- `/home`'s own for `mounts-held`, a mount of its own on every machine (atomos-init) -- given set-ID files and device nodes again, its other options as they were (`MS_REMOUNT` with `MS_BIND`: read-only, `noexec` and `nosymfollow` kept); mended with the flags it had | `otherwise`: another answer |
| `writes-declared` | A path no start may write put into its record of the layer | `otherwise`: another answer |
| `unit-steady` | Each run ended three seconds after it starts, which its `Restart=on-failure` starts again and its manager counts: a sixth file of the test layer, `/usr/lib/atomos/ended-after.conf`, which the build writes beside the daemon's unit -- `RuntimeMaxSec=3s` (systemd.service(5): the run's result `timeout`, a failure `on-failure` restarts) and `TimeoutStopSec=1s`, so that a program slow to stop is killed a second after it is told to --, copied over the service as `atomos-broken.conf` in its directory under `/run/systemd/system`, systemd told to read its units again and the service restarted, no shell: the first restart comes within the five seconds a break is patient whatever the program does, and its starts stay below the five in ten seconds that would leave it failed. Mended by taking the copy away -- one already gone is gone --, reading the units again, restarting the service and telling its manager to forget its failures, which sets its count of restarts back to nought: each step taken whatever the one before it came to, so that no service is left ended over and over for the claims asked after it | `otherwise`: another answer |
| `sockets-attributed` | A socket no rule owns: a VXLAN device brought up by a transient service that then ends (`systemd-run --wait`) -- the daemon's own `vxlan`, which asks the kernel over route netlink, so that an image without `ip` is broken too --, whose UDP socket the kernel keeps, held by no process and made in a group that is gone -- at the first port from 4799 that no tunnel of the claim's is at, which would make it that interface's; the device taken away by the daemon's own `unlink` to mend it | `otherwise`: another answer |
| `listeners-declared` | A TCP listener at the wildcard on the first port from 9 that no network of the claim declares, served or not: the daemon's own `listen` run as a transient service of the system's slice, outside the test's; stopped to mend it | `otherwise`: another answer |
| `kernel-setting` | The last setting the name matches, in the order of their paths -- an interface's where it matches every interface's, `all` and `default` sorting first -- given another value the kernel takes: a number one less, one more where it is nought or less, and for a text the word `atomos-broken`; and given back what it held -- and, for the forwarding of every interface, after it what the kernel derived from its change: each interface's `forwarding`, and for IPv4's `conf/all/accept_redirects`, which forwarding put back off turns on (Linux's `inet_forward_change` and `addrconf_fixup_forwarding`) | `otherwise`: another answer |
| `kernel-setting-not` | The last setting the name matches given the value itself, and given back what it held | `otherwise`: another answer |
| `port-open` | Dropped as it arrives from the network it is asked from, before anything decides where it goes, in a table of the breaker's own -- but DHCP's, `udp/67`, on the network it serves, which the prober asks as a client does: broken as `leased` is, Kea's answers dropped as they leave, since Kea hears its client on a packet socket a drop on the way in never reaches (at 4ddb22d9 `services:dhcp/<network>` held while broken so) | `silent`: no answer |
| `port-closed` | Let in from that network ahead of atomos's own rules, with something listening on it | `otherwise`: another answer |
| `echo-answered` | Its echo dropped as it arrives from the network, in a table of the breaker's own, as `port-open` | `silent`: no answer |
| `echo-unanswered` | Its echo let in from the network ahead of atomos's own rules, for the kernel to answer | `otherwise`: another answer |
| `routes`, `forwards-port` | Dropped on its way through, in a table of the breaker's own | `silent`: no answer |
| `no-route` | Let through ahead of atomos's own rules, with forwarding on for the moment: on a machine that forwards nothing a rule alone lets nothing cross; mended with forwarding put back and then `conf/all/accept_redirects`, which forwarding put back off turns on | `otherwise`: another answer |
| `echoed` | Its echo dropped on its way through, in a table of the breaker's own | `silent`: no answer |
| `http`, `http-node` | Refused with a TCP reset on its way in at the page's port from the network it is asked from, in a table of the breaker's own -- the client hears it at once, where a drop would leave it waiting out its patience | `refused`: a refusal |
| `tls`, `tls-audited` | Refused with a TCP reset on its way in from the network it is asked from, at the certificate's port or the audited server's, in a table of the breaker's own, as `http` -- a horizon too, which a certificate not served is not held to; and before that, a prober's horizon asked one second past the last instant it lasts ([`beyond <id>`](#asked-on-its-line)), where the `horizon` verb must say it does not | `refused`: a refusal |
| `clocked` | Dropped on its way in from the network it is asked from, at 123, in a table of the breaker's own | `silent`: no answer |
| `leased` | Kea's answers dropped as they leave the network's device, from 67, at nftables' `egress` hook in a `netdev` table of the breaker's own: Kea hears a client on a packet socket, which a frame reaches before any ingress or input rule ([measurement 0095](../measurements/0095-what-a-packet-socket-sees-before-the-filters.md)) | `silent`: no answer |
| `exposed` | A port more than the ones named answered from the network, by the breaker's own listener, ahead of atomos's own rules | `otherwise`: another answer |
| `exposed-not` | The first port named answered from the network, by the breaker's own listener, ahead of atomos's own rules | `otherwise`: another answer |
| `encrypted` | Its port answered by the breaker's own listener, ahead of atomos's own rules, which closes each connection as it takes it, the client's hello unanswered; once that is mended, broken again by the same listener answering each connection in plaintext (`listen --in-clear`), which makes another answer: a claim that a port is encrypted must fail on both | `refused`: a refusal |
| `latency` | Dropped on its way in at the port from the network it is asked from, in a table of the breaker's own | `silent`: no answer |
| `not-echoed` | Its echo let through ahead of atomos's own rules | `otherwise`: another answer |
| `answers-not-for` | Answered for after all, by a proxy entry for the address | `otherwise`: another answer |
| `wireguard-listens` | Moved to the other port its line names, and back to the port the kernel held, over WireGuard's generic family | `otherwise`: another answer |
| `wireguard-keyed` | The private key taken away -- nought written, which the kernel holds as none -- and the key the kernel held written back, kept meanwhile in the daemon's memory alone, never said | `otherwise`: another answer |
| `wireguard-peer` | The peer taken away, and put back as the kernel held it: its preshared key, endpoint, keepalive and prefixes -- last among the device's peers, and the endpoint it was last heard from written as its own | `otherwise`: another answer |

The kinds the prober asks are broken when the daemon is told to, [on its
line](#asked-on-its-line), while the prober asks. Every other kind it
answers or the prober asks needs its module's line -- `synproxied`,
`window-scaled`, `unspoofed`, `bogon-refused`, `answered-afar`, `proven`, `reached-apart`, `isolation-leak-said`, `xdp-verdicts`, `xdp-attached`, `xdp-judged`, `xdp-uncarried`, `xdp-served`, `dhcp-restarted`, `xdp-late-port`, `xdp-vlan-remade`, `bpf-unheld`, `hardware-seen`, `pool-service-runs`, `udf-read-only`, `dhcp-flood-withstood`, `dhcp-alone`, `reflected`, `reflected-under-flood`, `neighbour-told`, `neighbour-untold`, `routed`, `sent-refused` and `lease-aside` among them, each broken by
the commands its line names: what takes a guard of the firewall's away for
a moment is the firewall module's to say, not the daemon's. The kinds nobody asks on
a running machine are not broken at all: `artefact`.

### One definition, and this specification

The build writes this format and `atomos-testd` reads it with **one
definition** of it: the kinds of claim as one type, each with its fields, and
the words of what is said of a claim, in
[`atomos-test-world`](../../crates/atomos-test-world/src/claim/mod.rs) (archreview
R20-13). §5 says the programs that run on the target depend on nothing from the
build side, and the daemon still does not: `atomos-test-world` is no part of
it -- it depends on `thiserror`, `atomos-port`, the leaf a port with its
protocol is, and the crates that hold the journal's severities, DNS's
names and the handed file's decoder, alone, and both sides may reach it (§5d rule 28) -- so the
reader stays as small and as auditable as it was. A claim's type holds no
line the reader refuses: a command is a program and its arguments, a window
scale 0 to 14, a port never 0, and a claim not built yet a claim of another
kind, never one said not built twice. What it gains
is that the daemon answers every kind by name, one arm each, and a kind the
build can write that the daemon does not answer is a compile error, not a line
found at a machine's boot. The definition is still tested against the literal
lines in this document, not only against itself: a round trip of one
definition proves that it agrees with itself, these lines that it agrees with
the specification.

## What it says

One line per claim on standard output — the answer, the claim, where in the
configuration it came from in brackets, and after a tab what there is to say
about it, then the values the answer has, how long asking took among them on
every line the daemon writes, and the answer's evidence: the claim's kind,
what was asked, the raw answer of one that held and when -- and a summary:

```
TESTD ok system:hostname/live [hostname:4:11]		took=1	kind=file-equals	asked=/etc/hostname\tgw	raw=gw	at=1798134594123
TESTD failed dns:reaches/9.9.9.9 [dns.upstream:12:14]	nothing in the output matched "198.41.0.4": it printed nothing; the command: dig +short @127.0.0.53 root-servers.net	took=2004	kind=command-contains	asked=198.41.0.4\tdig\t+short\t@127.0.0.53\troot-servers.net	at=1798134596127	outcome=otherwise
TESTD elsewhere ssh:reachable/private [ssh.reachable_from:20:20]	a port is answered from a network, not from here	took=0	kind=port-open	asked=private\t22	at=1798134596128
TESTD unbuilt example:claim [example.field:-]	what it waits for	took=2	kind=unbuilt	asked=what it waits for\tpath-is\t/srv/x\tanything	at=1798134596130
TESTD failed tests:forwarding-off [tests.sysctl:14:7]	/proc/sys/net/ipv4/ip_forward holds "1"	took=3	expected=0	found=1	kind=file-equals	asked=/proc/sys/net/ipv4/ip_forward\t0	at=1798134596133	outcome=otherwise
TESTD failed system:journal/live [journal.storage:3]	journalctl --header did not answer within 60 seconds	took=60004	kind=command-succeeds	asked=journalctl\t--header	at=1798134596190	outcome=silent
TESTD ok networks:dns/lan [networks.dns:9:10]		took=12	kind=command-contains	asked=nameserver 10.0.0.1\tcat\t/etc/resolv.conf	raw-digest=57 sha256:99c6c08d24b77f11d7ad88454a3557c80f9caeb80b277d13524475ee895efd03	at=1798134596145
TESTD summary 41 answered, 1 failed, 45 elsewhere, 1 unbuilt, 0 unjudged
```

The answer's line, word by word (`atomos_test_answer`, the one
definition the daemon writes it by and `atomos test` reads it by):

- `TESTD `, then `probed ` where [the prober](#as-the-prober) says it, then
  the verdict: `ok`, `failed`, `elsewhere`, `unbuilt` or `unjudged` -- not
  judged where it was asked, and why: never a pass, counted with what failed
  in whether the round passed, and by `atomos test` as a claim that did not
  hold;
- the claim's id, which holds no space, and its origin in brackets, as the
  claims file has it: `<field path>:<line>:<column>`, with the project's
  file before it where the place is there, the other declarations after a
  comma, or `<field path>:-`;
- where anything follows, a tab and the reason, which may be empty, then
  each value the answer has, a tab before each, as `key=value`, at most once
  each and in this order:
  - `from=` -- the network the prober asked the claim from;
  - `took=` -- how long asking it took, in whole milliseconds, the last time
    it was asked;
  - `steal=` and `unaccounted=`, the one just after the other -- what the
    machine's host took from it meanwhile, in whole milliseconds: said of
    an answer that did not pass -- failed or unjudged --, on a virtual
    machine alone
    ([below](#what-the-host-took));
  - `expected=` -- the value the claim expects, where its kind has one;
  - `found=` -- the value the machine was found to hold, where its kind has
    one;
  - `kind=` -- the claim's kind, as the claims file says it;
  - `asked=` or `asked-digest=` -- what was asked: the claim's fields, a tab
    between two, whole where they are at most 256 bytes of text, else by
    their length and SHA-256, `<bytes> sha256:<64 lower-case hexadecimal
    digits>`. A field that is content -- a page claim's request body, which
    may carry a password -- stands among them by its digest alone, in that
    form, whatever its length;
  - `raw=` or `raw-digest=` -- the raw answer a claim that held was drawn
    from, in the same two forms: a value it holds -- a mode, an owner, a
    link's target, an address, a measurement, the value a `file-equals`
    claim compared, which is the expected value already among what was
    asked -- whole where it is short text, and content -- a file's
    beyond that value, what a command printed and complained of, a page's
    body -- by its length and SHA-256 alone, however short, since it may
    hold what the machine keeps secret beside what was sought.
    An answer that did not hold has none: its reason says what was found;
  - `at=` -- when the verdict was given, in milliseconds since the Unix
    epoch by the realtime clock of whoever answered: the machine's, the
    clock its journal dates its lines by, for the daemon's lines, and the
    prober's host's for a prober's;
  - `outcome=` -- on every `failed` line but a prober's `not asked: ...`
    (it could not ask: no wire on the network, a client of its own not
    made -- nothing was seen of the machine), how the claim failed: `otherwise`,
    another answer -- what was asked answered, and said something other
    than the claim (another value or state, a file that is not there, a
    program that ended and said otherwise); `refused`, a refusal -- what
    was asked turned the asker away (a connection reset or refused, an
    unreachable, a TLS alert, a resolver's `REFUSED`, access denied);
    `silent`, no answer -- nothing came back within the asker's patience
    (a question dropped on its way, a program that never ended); or
    `stopped`, a stopped unit -- the claim's own reading of a service's
    state found it not running. Said where the failure arises, by what
    was met -- a socket's error, a program's exit status, or where a tool
    says it in no status, its own report (dig's `communications error`,
    busybox's `no lease`) -- never read back out of the answer's reason: the
    [breaking run](#breaking-what-it-asked) holds it to the outcome a
    claim's breaker plants, and a line without one is never that outcome.

The evidence is said of every answer, held or not, so that a run that
passed can be read back claim by claim -- what was asked and what was
answered -- as well as one that failed (roadmap M0.268, decision 0277 §6):
before it, a claim that held left its verdict alone. Every claim a type of
the daemon's says held carries its raw answer by construction: its answer's
type has no `ok` without one. A scenario the daemon runs -- a flood, the
ingress program's frames, a refusal -- says as its raw answer what it saw
of the machine when it held: the counts, verdicts and names its judgement
rests on. A round of 400 claims says about 100 kB more on the serial line, about
150 kB in all.

`atomos test` says the verdicts it gives itself -- that the build wrote the
UKI the machine started from, and what crossed the wires -- as lines of its
own, `TESTD run <verdict> <id> [<origin>]`, with the same values and
evidence: `kind=`, `asked=` (the claim's fields, said as the daemons say
them by the one function of both, `atomos_test_world::claim::asked`:
a page claim's request content by its digest alone), `raw=` (for the image,
that the machine started from it; for the wires, the record of the
verdicts, `traffic.txt`, by its length and digest alone) and `at=`. It
keeps them in the run's directory as `atomos-test.serial.log`, beside the
machines' consoles, so that a machine test's record and its `claims` hold
them: every claim a test judges leaves one record, whoever judged it.

The reason and every value are escaped as a field of the claims file is (a
backslash, a tab, a newline and a carriage return as `\\`, `\t`, `\n` and
`\r`), so that what a machine holds -- a file's contents, a page's body --
never breaks the line or reads as a field of its own. A line with a key of
no other name, a key twice or out of its order, or a `took` that is not a
whole number of digits is no answer, nor is one whose `at` is none, whose
digest is not the form above, or that says a value both whole and by its
digest; a reader that meets one says the claim
was not answered, never that it held.

**A line another writer broke into.** A serial console prints what the
kernel and systemd say where it comes, in the middle of a daemon's line as
well: `[  116.571905] loop0: detected capacity change ...` right after an
answer's origin, its values on a later line (the project's acceptance test,
2026-12-22), and `0 unjudged[   32.244018] clocksource: Long readout
interval ...` in a summary (2026-12-29). No judge reads the daemon's lines
there: every reader that judges by them reads [its
transcript](#its-transcript), which no other writer shares. Where a person
reads an answer on the console and another writer's line, which begins
with `[`, follows its origin or stands in a field that is no field of the
answer's, the answer is what came before it -- its verdict, its claim and
what values it had said -- and the rest is the other writer's. The daemon
writes each answer as one line; the console is what splits it.

**No getty on the line.** No image starts a text login on any console, the
serial line among them (the owner's D-20261226-1715): nothing hangs the
harness's line up or flushes what the console has not yet sent. Until then
a serial line's getty did both as it started -- systemd hung the line up
(`TTYVHangup=yes`) and `agetty` flushed it (`tcflush(TCIOFLUSH)`), in the
middle of the answers on a busy host (the effect runs of 2026-12-26) -- and
a test image held it off by a drop-in of the test's, which went with it.

The kinds that carry values, and which:

| Kind | `expected` | `found` |
| --- | --- | --- |
| `file-equals` | the contents | the contents, trimmed, at most 60 characters |
| `kernel-setting` (an operator's `sysctl` test is one) | the value, word by word | the value of the first setting the name matches that holds another, at most 60 characters |
| `memory-available` | `at least` or `less than`, and the bytes | the bytes `MemAvailable` says |
| `memory-share` | the least and the most share, `49 to 51 percent` | the share found, `48 percent` |
| `sshd-reads` | each keyword and its values, `hostkey /run/a/key; hostkeyagent /run/a/socket` | what `sshd -T` read of those keywords, in the same form |
| `fully-named` | the name, `gw01.office.example.com` | the canonical name the kernel's name resolves to |
| `capabilities` | the set in every one, `0000000002000000 in every set` | each set that departs and what it holds, `CapBnd 0000000002002000` |
| `space-available` | `at least` or `less than`, and the bytes | the bytes free to an unprivileged writer there |
| `arc-limits` | `c_min` and `c_max` as derived, in bytes | `c_min` and `c_max` as the cache's statistics say them |
| `http` (the prober's) | the status, and the text the page is to hold where the test names one; `not` before both for a test turned round | the status, and the body's first 60 characters |
| `resolves` (the prober's) | the address the test names, `an address`, or for a test turned round `no address` or `not` the address | every address the answer holds, comma-separated, or its status and `no address` |
| `latency` (the prober's) | `within` the bound, or `over` it for a test turned round | the middle of the five connections timed |
| `unit-active` | `active` | the state its manager says |
| `unit-inactive` | `not active` | the state its manager says |
| `unit-steady` | `0 restarts` | how many restarts its manager made in the boot, those the daemon carried among them |
| `unit-listens` | the port | every port the unit listens at, apart by commas, or `nothing` |

A value is said where the claim did not hold, and `latency`'s found time
where it did too. Every other kind says its reason alone -- `file-contains`
among them, on purpose: a file's contents may hold what the machine keeps
secret, and its answer says that no line matched the needle without
printing what the file holds; where it held, its raw answer is the file's
length and digest, never its text.

A line of the claims file it cannot read is a failure of its own,
`TESTD failed <line 7>` and why, its line and field; a claims file it cannot
open is
`TESTD nothing <path> could not be read`, and nothing else is said.

Before the round, and so before any claim of its own reloads systemd, the
daemon reads the machine's early bound of tasks and says it on a line of
its own (`atomos_test_world::early`, roadmap M4.231):

```text
TESTD early-tasks journal=9441 default=9441 began=6810998 sysctl=8202275 loaded=0
```

-- the journal's group's `pids.max`, systemd's `DefaultTasksMax`, when the
journal's run began, when `systemd-sysctl` started, and when systemd last
loaded its units again (`UnitsLoadTimestampMonotonic`, 0 on a boot that has
not), each time in microseconds of the monotonic clock; or
`TESTD early-tasks unread` and why. No claim could read it: the round's
claims reload systemd, and after a reload the next unit started beside the
journal makes its bound anew from the kernel's `pid_max` of then (decision
0152 §4). The line is no claim's answer, and nothing counts it; the QEMU
test `plane_floor` holds it, on a machine of 8 GiB, to the journal made
before `systemd-sysctl`, no reload since, and its bound at the default --
which only a command line that set `pid_max` first gives it.

Where a `provoking` claim holds and the kernel's records of the refusal it
declares came while it was asked, the daemon says them before the claim's
answer, on a line of their own (`atomos_test_world::refusal::Excused`):

```text
TESTD excused updates:receiver_unix_alone	seccomp	errno	socket	audit(1798574444.952:6)	audit(1798574444.964:7)
```

-- the claim's id, then a tab before each of the enforcer, the wall and the
object it declares, each escaped as a field of the claims file is, and a tab
before the stamp of each record. A machine's serial line, which the QEMU
tests judge beside the journal (atomos-testkit's `qemu::refusals`), passes
over exactly those records, by their stamps, and over no other: no refusal
is excused as a kind. The judge reads the line in the transcript
([below](#its-transcript)) and never on the console, where the kernel
prints into the daemon's lines and any writer may write one of that
shape. The line is no claim's answer, and nothing counts it.

### Its transcript

Every line the daemon says goes to two places: its standard output, which
its unit gives to the journal and the console -- for people -- and, where
whoever runs the machine gave it one, its transcript: a virtio-serial port
named `de.ts13.atomos.transcript` (`atomos_qemu::machine::TRANSCRIPT_PORT`),
which QEMU appends to a file of the machine's own -- `transcript` in a
QEMU test's workspace, `<machine>.transcript` beside `<machine>.serial.log`
in `atomos test`'s. The transcript is what its judges read: the test kit's
waits for a line of the daemon's and every assertion on its answers, `atomos
test`'s verdicts, a test's record and its `claims`, the bench's readings.
The console is shared -- the kernel prints where it comes, in the middle of
the daemon's lines as well -- and a judge of the console once called a
summary false that the kernel had printed into; the port is the daemon's
alone.

Each line is a record:

```text
1 70 TESTD summary 3 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged
```

-- its number, a space, the length of its line in bytes, a space, the line,
and a line feed (`atomos_test_answer::transcript`, the one writer and the
one reader). The daemon numbers its records from 1 at each of its starts,
so a reboot's daemon begins at 1 again in the same file. A line is text,
UTF-8, with no line feed; a carriage return is a character of it like any
other.

**Its one writer.** The daemon finds the port by the name the kernel lists
it under (`/sys/class/virtio-ports/<port>/name`) and opens its node
(`/dev/<port>`), which the kernel makes itself: no rule of udev's has to
have run. It opens it once, as it begins, and holds it to its end -- the
guest's driver lets one process hold a port open at a time, and the
standard library opens every file close-on-exec, so that no program the
daemon runs inherits it -- and writes each record whole under one lock, so
that two threads' records never mix. The transcript is a value, not the
process's: the daemon makes the one of its port as it begins and hands it
to whatever says a line, and each of its own tests makes its own, so that
no test's lines land in another's. A record that cannot be written ends
the transcript, said on the console as `TESTD transcript ended` and after a
tab the record's number and why: a record lost would leave a gap its judge
could not tell from a line never said. A port that is there and does not
open is said as `TESTD transcript unwritten` and after a tab its node and
why; a machine given no port has no transcript, and its daemon says its
lines on its standard output alone.

**Read, never forgiven.** The port carries bytes in order and loses none
while the machine runs, so the reader checks what can still go wrong, and
names each where it meets it: bytes that are no record's head (a number, a
space, a length, a space -- decimal digits, no leading zero, a number never
0); a record whose length is not followed by its line feed; a number that
is neither the next nor 1; a line that is no text. A record begun and not
yet whole is what a reader of a running machine meets as QEMU writes it,
and waits for; once the machine has ended it is a record cut, `the
transcript ends inside the record that begins at byte <n>, <m> bytes of it
there: the record is cut`. A judge that meets any of these fails with those
words and the file's path, never reading past them: a line skipped could be
a failure unseen. No digest is written: the port is a ring of memory the
guest's driver and QEMU share, not a UART, and the length and the line feed
already tell a record whole from one cut -- and from one a byte was
doubled in or lost from, as a serial line doubled the `r` of
`weather.html` in a held answer (2026-12-30): a line longer or shorter
than its length is torn, and a fault in a record's number that still
numbers it alters no line (the reader's property tests).

**Ended whole, or by the test.** Every start of the daemon answers a round
and sums it up, a round of nothing too (`TESTD summary 0 answered, ...`),
and each round asked on its line again begins with `TESTD round <n>`. A
transcript whose daemon's last start stops before the summary of its round
-- its first, or one asked again -- holds fewer answers than the round's,
and none says which are missing: a test's record and the claims job count
it red, as they count a record cut. Unless the test ended the machine
there: a harness that presses a machine's reset or power button, tells
its QEMU to quit or cuts its power writes a word into `<transcript>.ended`
as it does -- only what a test does on purpose; a machine merely dropped
gets none, as a word nobody meant would hide a daemon that died -- the
transcript's whole lines then, a tab, and the round then open (its line,
`1` for a start's first round, `-` for none) -- and a transcript that
stops within the very round of a word, holding the very lines it says, is
the test's end. One the daemon said more in after the word, or that no
word is beside, stopped by itself and stays red. The record keeps every
word in its `ended` file, a line each after the transcript's number and a
tab (`atomos_test_answer::lost`, the one writer, reader and judge).

**What stays on the console.** What is not the daemon's: the kernel's and
`atomos-init`'s lines (that the initramfs handed over, the verity driver,
the measured run's counters), systemd's (that the system came up, a unit
that failed to start, a generator that failed, the daemon's own unit
ending), the firmware's Secure Boot verdict, AppArmor's refusals, and what
a breaker's evidence prints there. A test reads these on the console; it
reads the daemon's lines only in the transcript, but where it needs a
place on the console and no verdict of a line: the project's acceptance
test cuts the console at the summary's copy there, where the breaking run
begins, and the desktop's memory test dates two answers by the kernel's
stamp of their copies (`MARKS`). Neither judges by the line: one another
writer broke into leaves the cut unfound, which is red, or a mark of a
measurement undated, never a verdict wrong. The sockets' lines
(`SOCKET`, [below](#what-its-sockets-are)) and a radio's `air` lines are
said on the console alone: no judge reads them.

### What the host took

A claim with a time bound that fails on a loaded host cannot be judged by
its reason alone: a red whose machine stood still for forty seconds reads
as the base's own (measurement 0520), and one whose reason was cut said
nothing of its host at all. So every answer on a virtual machine that did
not pass -- `failed`, and `unjudged`, which counts with what failed --
the daemon's, the prober's, the one asked on its line, and a breaking
run's line that came out `held` or `unmended` -- says first what
the machine's host took from it while it was asked, before the reason
and outside any cut, in one form (`atomos_test_answer::Taken`):

```text
TESTD failed dns:reaches/9.9.9.9 [dns.upstream:12:14]	the machine's host took 1200 ms of its processors as steal meanwhile, and every processor stood still 25100 ms beside, accounted to nothing; nothing in the output matched "198.41.0.4": it printed nothing; the command: dig +short @127.0.0.53 root-servers.net	took=27104	steal=1200	unaccounted=25100	kind=command-contains	asked=198.41.0.4\tdig\t+short\t@127.0.0.53\troot-servers.net	at=1798134596127
```

The two figures are the machine's kernel's own accounting, read just
before the claim is asked and just after (`atomos_hardware::taken`):

- **steal** -- `/proc/stat`'s steal, every processor's together: the time
  the host's scheduler kept a runnable processor of the machine waiting,
  which is how a host's load shows;
- **unaccounted** -- the time the clock advanced that `/proc/stat`
  accounted to nothing at all -- to no work, no idleness and no steal --
  the least of the processors': a
  QEMU stopped, a host that itself stood still, which keeps no processor
  waiting and shows no steal (a QEMU stopped for 25 seconds left at most
  1.2 s of it). A processor idle when its host stopped it is accounted idle,
  so only a standstill of every processor is counted.

The clock is the monotonic one, which `took=` is counted by and which a
machine's own suspend does not advance. An ask that a unit's run kept in
its asking answers -- a failing claim asked again while the machine
settles, which the run of its unit answers (`pool-service-runs`) -- is
said with the time and the take of the ask that ran the unit, never of
the moment's re-ask, which ran nothing: a unit that failed while QEMU
stood still is said with the standstill. Whether the machine is a virtual
one is read once, as the daemon starts, by every sign
`atomos_hardware::hypervisor` knows -- the processor's hypervisor bit, the
kernel's hypervisor directory, Hyper-V's bus, the firmware's maker; a
machine of its own hardware has no host and says nothing of it, and an
answer that passed says nothing either. That judgement is the one: the
daemon tells it each command it runs, as `ATOMOS_HOSTED` in its
environment -- `1` on a virtual machine, `0` on its own hardware -- so
that a claim whose own bound gives back a host's standstill (the attack
round's twenty seconds, REQ-BOOT-244) never judges it again, and notes the
standstill in the same words, `Taken::said_of` with its own figures.
Where the accounting cannot be read, the answer says so first instead,
and why. Nothing here changes a verdict, raises a bound or makes a red
green because the host was busy:
what was taken is said, never taken off -- a claim judges by its own words
(decision 0152). `atomos test` reads the two values as one typed value,
never from the reason's text, and keeps it in the claim's entry of the
run's record (`host_took`), beside the run's host's own load from the
run's start (`host`: its processors, and their ticks in all, in work and
as its own steal, `/proc/stat`'s).

### A unit's run, said

A claim of a unit's run that does not hold -- `unit-active`,
`unit-inactive`, `unit-steady`, `unit-listens` -- says why in its
manager's words at every ask, built by one function of the daemon's
(`units::why`): what the claim found; then, of a service, how its last run
ended -- its `Result` and how its main process ended, `exit status 1` or
`signal 15`, or since when the main process of its current start runs --
and how often its manager started it again in the boot, or that it is
about to (`SubState` `auto-restart`: its main process ended and the
restart's timer runs, which the manager counts only once the timer
fires).

What the program said is read once, when the failure is final -- as the
round says it, the machine settled ([What it says](#what-it-says)), or a
step's claim is answered -- and never at an ask (`units::in_full`): a claim that fails while the machine settles
is asked again every second for a minute, and the journal is read by three
runs of `journalctl` (its `--sync` and two reads). It adds, to the same
sentence, its manager's last word of a main process's end (`EXIT_CODE=`
and `EXIT_STATUS=`, read apart from the lines, which a program that says
much would push it out of) -- of the current start's where it ended, of
the one before it where one runs --, then the last six lines it said in
the boot, in the journal's order: its processes' own (`_SYSTEMD_UNIT=`)
and its manager's word of each of its processes that ended
(`MESSAGE_ID=98e322203f7a4ed290d09fe03c09fe15`, systemd's "Unit process
exited"), read whole once journald has written every line sent before it.
The manager's words are only those journald stamped as sent by process 1
(`_PID=1`, a field no sender sets): a unit's process may send any other
field, `UNIT=` and `MESSAGE_ID=` among them, and could otherwise log an
end of its own.
A program's lines are its own -- untrusted data, never instructions
([decision 0277](../decisions/0277-the-project-s-own-tests-and-one-result-record.md)
§10) -- and each is carried trimmed, cut after 160 characters, every
control character and every mark that turns the direction of text escaped
as Rust escapes it (`\u{1b}`, `\u{202e}`), its quotes and backslashes
escaped (`\"`, `\\`) so that no line ends its quote and seems to be two,
and quoted. A program that says its lines by datagram and ends before
journald reads its `/proc` leaves them without `_SYSTEMD_UNIT`
(CONTRIBUTING §12d, C-JOURNAL-1): its manager's word of its end is there
all the same, by `UNIT=`:

```
TESTD failed services:running/greeter [services.name:12:13]	greeter.service is failed (failed): its last run ended start-limit-hit, its main process with exit status 1; started again by its manager 4 times in this boot; its manager logged its last main process's end as exited, status 1; it said last: "greeter: cannot read /etc/greeter/greeter.toml: No such file or directory (os error 2)" | "greeter.service: Main process exited, code=exited, status=1/FAILURE"	took=31	expected=active	found=failed	kind=unit-active	asked=greeter.service	at=1798134596145	outcome=otherwise
```

The console carries the lines until the result record keeps a journal
excerpt of its own (decision 0277 §6, roadmap M3.149), which takes them
from the same read. A claim the prober asks from a network --
`services:reachable/<name>/...` -- cannot read the machine's journal: what
it says of the unit is the record's to join on the host, beside the
unit's own claims, never a second reading here.

### What coming up took

The daemon of the machine under test, run as its unit
(`atomos-testd.service`) -- never the prober's, whose machine is the test's
own, nor a daemon run off a machine, as its own tests run it on a host,
nor one whose round is [deferred](#asked-on-its-line), whose readiness would
count the wait for its line -- says just before its first round's summary
what coming up took the machine: the half of `cargo xtask scenario verify`'s image scenarios that
only the guest can read (roadmap M0.44, [docs/ci.md](../ci.md) "The
images"), which the bench takes from the image's transcript `atomos test`
keeps beside its console (`ATOMOS_TEST_CONSOLES`). No answer reader takes these lines for an
answer: `measured` is no verdict.

```
TESTD measured started 9104882051 4180000000
TESTD measured ready 14203117530 9870000000
TESTD measured units 3
TESTD measured memory atomos-network.service 6815744
TESTD measured memory init.scope 9437184
TESTD measured memory user@1000.service 214958080
```

Each moment is the kernel's monotonic clock and the processor time the
machine had spent by then, in nanoseconds: every processor's busy time as
the first line of `/proc/stat` counts it -- user, nice, system, irq and
softirq; never idle, iowait or steal, the time a hypervisor took the
processor away -- less the daemon's own control group's `usage_usec`
(`cpu.stat`), every command it ran for a claim among it.

| Line | What it holds |
| --- | --- |
| `started <clock> <processor>` | as the daemon started, before it read its claims: its unit is ordered after `multi-user.target`, so this is the boot to that target, before anything the test asks of the machine, and whatever else had started beside it by then -- a graphical session's programs, which `multi-user.target` does not wait for, may still be starting -- the processor time the bench's `lobby-test` gates |
| `ready <clock> <processor>` | as every claim had been answered: the boot, and what the claims made the machine do while they were asked and it settled, up to a minute (`settling`) -- said, never a gate; the clock is a wall clock's, which a loaded host lengthens (CONTRIBUTING.md §5d rule 45) |
| `units <count>` | how many `memory` lines follow, so that a line not said is told from a unit that holds nothing |
| `memory <unit> <bytes>` | as every claim had been answered, each service's and scope's proportional set size: every process of the control group named `<unit>` and of the groups below it, each process's `Pss:` of `/proc/<pid>/smaps_rollup`, so that a page several share is counted a share to each; by the units' names, a unit the hierarchy holds twice summed; the test's own slice (`atomos-test.slice`: the daemon, and what a test stands up beside the image -- its radios, its access points -- which the shipped image never holds), a group whose processes have no mappings, and a group systemd removed while it was read left out |
| `nothing<TAB><why>` | in place of every other line, where a reading failed: a measurement partly there is none |

A reader holds each of these to its form: a reading is a line of the
transcript that begins with `TESTD measured `, its values whole numbers
with nothing after them; the start, the one a gate judges, read whole or
the readings are none; readiness and the memory each
refused on its own where a line of theirs does not read, so that a broken
line costs what it held, not the start. A transcript that does not read
([above](#its-transcript)) is no reading at all.

### Breaking what it asked

On a boot with `atomos.break` on the command line, which a test image is made
with when a test asks for it, the daemon then breaks every claim it answered as
holding, asks it again, mends it and asks a third time, a line each -- why,
after a tab, escaped as a claim's field is so that every line of a why over
many (a command's script and what it said) is on the claim's one, and after
another `took=`, how long the four took in whole milliseconds -- and a
summary:

```
TESTD broken failed system:hostname/live [hostname:4:11]	nothing in the output of hostname matched "gw01": broken-by-a-test	took=212	at=1798134601123
TESTD broken held hardening:running/atomos-time-serve.service [hardening:-]	it held while it was broken	took=5310	at=1798134601240
TESTD broken unproven system:journal/live [journal.storage:3]	failed, but not for this fault: no answer where its fault makes another answer: journalctl --header did not answer within 60 seconds	took=65120	at=1798134601301
TESTD broken unmended system:root/no_password [(always):-]	it does not hold again: root's password field holds a hash, which a password opens	took=30412	at=1798134601377
TESTD broken none dns:forwards [dns.upstream:12:14]	no breaker for a command-succeeds claim: its module says how to break it, or why it cannot	took=0	at=1798134601380
TESTD broken summary 61 failed as they should, 3 did not, 30 without a breaker
```

Each line ends, after a tab past `took=`, with `at=` and when the breaking
run judged the claim, in milliseconds since the Unix epoch by the machine's
clock; the reason before them is empty where there is nothing to say. `atomos test`
keeps it with what the first round asked and the breaking verdict as the
entry's evidence (roadmap M0.268).

Every breaker plants a fault, and the fault makes one outcome of its claim
-- another answer, a refusal, no answer or a stopped unit, the words of the
answer line's `outcome=` -- which the breaker names: the module's in the
breakers file, beside its commands; the daemon's own by the claim's kind,
in the [table above](#how-each-claim-is-broken). Each is filled in from
what the fault does, never from what a run showed. While the claim is
broken it is asked until it fails so, within the breaking's patience; a
failure of another kind before that -- the first question asked while a
service the breaker started again was still starting -- is no answer to
the fault yet.

`failed` is as it should be: the claim failed while it was broken as its
fault makes it fail, and held again once mended, and it says why the claim
failed while broken -- what it found instead, as its answer said it. `held`
is a claim that proves nothing;
where its breaker held units stopped, the line says what PID 1 said since
the daemon held them, read from the journal after a cursor taken before:
each of their lines, with the three starts of other units just before it
(`MESSAGE_ID` `7d4958e842da4a758f6c1cdc7b36dcc5`), at the boot's time of
each, sixteen at most -- what started one again, or asked to, where
something did -- or that it said nothing of them, and the first sixteen
starts of other units since:

```
TESTD broken held tests:web-runs [tests.name:14:11]	it held while it was broken; since web.service was held, the manager said: at 52.104 s, web.service: Stopping web.service - Web...; at 52.130 s, web.service: Stopped web.service - Web.; at 52.171 s, timer-of-web.service: Starting timer-of-web.service...; at 52.172 s, web.service: web.service - Web skipped, unmet condition check ConditionPathExists=!/run/systemd/system/web.service.d/atomos-held.conf	took=5402	at=1798134652180
```

`unproven` is one that failed while broken, but never as its fault makes
it fail -- a silence beside a fault that changes an answer shows nothing of
the breaker, which may not work at all -- said as `failed, but not for this
fault:`, what was seen, what the fault makes, and why it failed so; and
`unmended` a breaker that is wrong — one that did not mend what it broke, or
could not break it, as its kind says or by its module's commands; all three
make the exit status non-zero. A claim about what is not built is asked,
while it is broken and once mended, as the claim inside it, whose answer
says how it failed. A line of any of them says first in its why what the
machine's host took while the claim was broken, asked, mended and asked
again, as a failed answer does, and the two values after `took=`, as an
answer says them ([What the host took](#what-the-host-took)). A breaker
or mender that failed is said as a claim's command is: `failed` and what
it said -- whole, but for a flood past 8 KiB -- or `could not be run` and
why, then `; the command: ` and the command, cut after 240 characters. A
script that breaks and fails partway may have changed part of what it
changes: its mending script is run all the same, and the
`unmended` line says what that came to beside why the breaking failed --
nothing is left half broken for the claims asked after it. `none` is a
claim with no breaker, and why.

A breaker of a `refusing` line breaks its claim by making a wall refuse
(roadmap M4.97, M4.283). Before it breaks, the daemon reads the highest
serial of the kernel's audit records in the journal and the time of its
latest entry; once the claim was asked broken, and before it mends -- a
mend may provoke refusals of its own -- it reads the journal again,
journald told to store every line it was given first (`journalctl
--sync`), for the refusal the line declares, by its enforcer, wall and
object exactly, with a higher serial or a later entry. The kernel queues a
refusal's record before the refused call returns, and prints it at once; a
program says its own before it answers. Each such refusal is excused:
`nothing-refused` counts it for nothing for the rest of the boot. None
there, and the breaker is `held`, "no enforcer refused what the breaker
declares: ...": it did not break as it says. A journal
that cannot be read then is no verdict on the breaker: `unmended`, "the
refusals of its window could not be read: ...". Any other refusal, and the
declared one outside its breaker's window, fails `nothing-refused` as every
refusal does. One by one on the daemon's line, `break` reads the mark -- the
kernel's next serial and the journal's monotonic time -- and
`mended` wants the refusal before it mends, mended all the same either way,
and answers `mended <id>` with the same reason after a tab where it did not
come or could not be read -- each beginning as above, so that `atomos test`
holds a breaker it asked from the networks `held` or `unmended` as the
daemon's own run holds it, and any other reason after `mended` a mend that
failed.

A breaker that lays its drop-in over a unit (`atomos-broken.conf` under
`/run/systemd/system/<unit>.d/`, `atomos_test_world::BROKEN_DROP_IN`)
holds that unit broken, and may run it as its walls never would -- the
backup's endpoint given back to root, whose OpenSSH then changes its root
under a filter that refuses it: a client that meets it then, the hub
pulling on its own schedule, is refused in the unit's name. A refusal by a
unit's process between that unit's own break and its mend belongs to the
breaking round, and is counted there by name; every refusal outside it
stays one, and nothing is passed over by its program or its call alone
(row d5f9030a48, the coordinator's ruling of 2027-01-01). So the daemon
reads the kernel's clock as it breaks; once the break is laid, the units
whose drop-in it laid and every unit of the image as systemd shows them
(`systemctl list-unit-files --type=service`, then `systemctl show` of
each, a template's by an instance of its own): each one's commands'
programs and what those start of their own
(`atomos_program_manifest::RUNS`: OpenSSH's server starts sshd-session,
and that sshd-auth), its `SystemCallFilter=` and its
`RestrictAddressFamilies=`; and the clock again once it is mended -- the
window. Of the image's units it keeps, for each unit broken, those that run
one of its programs, and lets go of the others: a window judges only a
record that names a program of its unit's, so that no other unit could take
one from it (row d16b2c2768). The kernel's record names the process, never
its unit, and the process may have ended saying nothing, so a filter's
record is the unit's own where it was made in the window by its stamp, its
executable is one the unit runs and its call one the unit's filter refuses
-- and no other unit of the image runs that program under a filter that
refuses the call: beside an administrators' OpenSSH the record stays red.
`nothing-refused` says each it counted, by the call, the program and its
process, the unit, the claim whose breaker held it and the window, and says
the kernel's records of them once on a line of their own, `TESTD excused`,
the claim's id first, so that a serial line judged beside the journal passes
over exactly them. A window is the kernel's clock: a breaker that steps the
clock while it holds a unit broken moves its window with it.

Each breaking and each mending, here and one by one on the daemon's line,
begins with systemd's count of every unit's starts forgotten:
`systemctl reset-failed` without a unit, which as root asks PID 1 on its own
socket, `/run/systemd/private` — not over the bus, which a `bus:` claim's
breaker stops. Not libdbus as a peer of that socket: it sends its first call
in the packet that ends its authentication, and systemd 257's server leaves
such a call unread until more arrives — a third of the calls waited out
their time. systemd refuses a unit's sixth start within ten
seconds, and a run that stops and starts one daemon for claim after claim —
the clock's keeper for each of its claims, Kea for each network it serves — met that
guard and judged the next claim on a unit systemd would not start. A breaker
the manager does not answer before is `unmended`, with why, and not run; a
mend is run all the same, and `unmended` too. A breaker's script therefore restarts a unit
plainly; only one that starts the same unit several times itself meets the
guard, as a daemon failing over and over does.

Each mending, here and one by one, ends only as what it started again has
finished starting. systemd calls a unit started as its `Type=` says, which
for most is their start finished; NetworkManager's unit is `Type=dbus`,
started as it takes its name on the bus, while its own startup — its devices
taken up, the supplicant's interfaces made — goes on for a second or more.
A breaker run in that second met a NetworkManager still starting, which saw
the supplicant's name go and asked the bus to start it again: that start
replaced the breaker's stop (`Job for wpa_supplicant.service canceled.`,
the WLAN test). So where NetworkManager runs, a mend waits for its own word,
as `NetworkManager-wait-online.service` does — `nm-online
--wait-for-startup`, within sixty seconds — and a NetworkManager that does
not say it finished is `unmended`, with what it said.

### Asked on its line

Where whoever runs the machine gives it a line to the daemon — a port of
QEMU's virtio console named `de.ts13.atomos.testd`, which the machine has as
`/dev/virtio-ports/de.ts13.atomos.testd` — the daemon reads it once it has said
everything else (a start whose round is deferred, before that round:
below), and does what each line asks:

```
ask
break
break networks:up/private
mend networks:up/private
ask ssh:reachable/private
beyond tests:the-clock-lasts-a-day
reboot
alone
quorum
state k3s.service
ready k3s.service
at external 203.0.113.3
gone dhcp
back dhcp
gone dns
back dns
lease classless
lease plain
lease site
air off
air on
full
way 9.9.9.9
unrule storage r0
unrule public range
unroute storage
rule storage
up-first storage
lost public
lookup 192.0.2.1
lookup 192.0.2.1 storage 10.101.0.77
lookup 192.0.2.1 storage -
tracked
memory
network
routes
coverage greeter.service<TAB>/srv/greeter
woken atomos-node-health.service 600
mark
restart readings.service
open de.ts13.atomos.TextEditor Text Editor
abandon leftctrl
sample
endured
reloaded atomos-reloaded.lan.example.org
```

**`ask`** is a round of its own: every claim answered again, with the same
lines and the same settling as the first, after a line that numbers it from
two:

```
TESTD round 2
TESTD ok system:hostname/live [hostname:4:11]		took=1	kind=file-equals	asked=/etc/hostname\tgw	raw=gw	at=1798134654123
TESTD failed networks:up/private [networks.address:32:14]	private has no carrier	took=4	kind=link-held	asked=private\tcarrier\tglobal	at=1798134654131	outcome=otherwise
TESTD summary 40 answered, 1 failed, 45 elsewhere, 1 unbuilt, 0 unjudged
```

A claim answered in several rounds is answered by its last line, as one the
journal says again is. A round is what a test asks for after doing something
to the machine — a cable pulled and put back, a disk taken away, a restart —
so that what is claimed is asked of the machine as it is then.

**A start's round deferred** waits for the first `ask`. A machine some of
whose claims another machine answers for -- a bond in LACP, whose
aggregation is the partner's answer as much as its own
(`networks:aggregated/<network>`) -- is started before that machine where
the other needs it first: the router before the client it hands addresses
to. Asked at once, such a claim could only fail, and would be waited for
the whole sixty seconds. The test hands the machine the system credential
`atomos.deferred` (whatever it holds) and a line: the daemon opens the
line before its round, says

```
TESTD deferred until asked
```

and reads it until `ask`, saying of any other line before it, quoted,
that it is not done:

```
TESTD deferred	"mend networks:up/private" not done: the start's round is asked first
```

Then it says `TESTD round 1` and makes the start's round, the attack round
of a start that asks one among it, as it would have at once; the rounds the
line asks after it are numbered from two. The test starts the other machine
once the daemon says it waits -- its unit is ordered after the target the
machine starts into, so the machine's own services have started then -- and
asks the round once that machine stands. A deferred start says nothing of
[what coming up took](#what-coming-up-took): its readiness would count the
wait for the line. A prober is never deferred: it is asked on its own line.
Told with no line, the daemon says so and makes the round at once. Handed
`atomos.deferred` together with `atomos.unasked` (a start that asks no
round, above), it refuses both at its start, since it would wait for a
round it would then not ask: it says

```
TESTD nothing atomos.unasked and atomos.deferred were both handed: a start that asks no round has none to defer
```

asks nothing, and ends with a failure.

**`break`** is the [breaking run](#breaking-what-it-asked), on a boot made with
`atomos.break`: where the daemon has a line, it waits to be told, so that a
prober can finish asking first. **`break <id>`** and **`mend <id>`** break one
claim and mend it again — as its module says, or as [its
kind](#how-each-claim-is-broken) is — which is how a claim the prober asks
is broken: the machine breaks it, the prober asks it, the machine mends it,
the prober asks it again. Each says what came of it -- a claim broken
with the outcome its fault makes of it, after a space, which the prober's
answer while it is broken is held to (`atomos test` asks it again until it
fails so, and says the claim unproven where it never does). Where its kind has
another fault, ` another` follows the outcome: the next `break <id>`, once the
first is mended, plants that one, and `atomos test` says the claim shown able to
fail only where it failed by both:

```
TESTD broke ssh:reachable/private silent
TESTD mended ssh:reachable/private
TESTD broke tests:the-clock-is-encrypted refused another
TESTD broke system:locale/live	the daemon's own environment, which systemd gave it at boot from the configured locale: no command changes it for a process that is running
```

A line after the id says why nothing was broken, or mended. **`ask <id>`**,
to the prober, asks that one claim once, as it asked it the first time, and
says so in a line of its own: `TESTD probed ok ssh:reachable/private [...]`;
to the machine's own daemon, the same of one of its claims, `TESTD ok
links:carries/ber-ham [...]` -- or `TESTD failed <id> [-]` and why, where it
has no such claim.
**`beyond <id>`**, to the prober, asks a `tls` claim's horizon one second
past the last instant its certificate lasts: the handshake as the claim
asks it, then the test daemon's `horizon` once from now, which prints the
certificate's end, and once more with `--at` that end less the horizon
plus a second -- where the verb's own judgment must fail. It says so as
`ask <id>` does, `TESTD probed failed tests:the-clock-lasts-a-day [...]`
and why; of a claim with no horizon, that it is not asked so. The machine's
own daemon ignores it.
`atomos test` gives the image its line on every run, and ends each run,
the breaking run's too, with `ask hardening:nothing_refused`: a
refusal of any enforcer's that came after the claim was first asked -- of the
prober's traffic, a disturbance, a breaker that did not declare it -- is its
answer then, and so is a record lost (STD-SEC-38, roadmap M4.97).
**`ask`**, to the prober, is its round again: every claim it was handed
asked, with the same settling as the first, after a line that numbers it
from two, `TESTD probed round 2`, and with its summary. Each claim is
asked afresh, as one asked by its id is: whether the machine's DHCP server
answers, which the first round reads from the lease the prober took as the
machine came up, is asked of a machine that may have been broken since --
once a network for the round's pass, every claim of the pass answered from
that one exchange, and again for a claim asked again while the machine
settles and for each asked by its id. An exchange no server answers waits
out the client's every try, three of two seconds; asked once for each claim
of a network, they had been a round's minute. The names a client of a network
asks for (`name-refused`, `name-held`, `names-reloaded`, [above](#the-file-it-reads)) are asked all beside each
other, each from hardware addresses of its own -- a card and a network
namespace named by the address, `ask` and its twelve digits: each waits
fifteen seconds for the service that names the leases, and a network's
three one after another had been forty-five seconds of every round (stage
3 at 4ddb22d9, and at c4329a0a).

**`reloaded <name>`**, to the machine's own daemon, reloads its resolver
and asks it the name of a lease the prober keeps (`names-reloaded`): the
name asked of the resolver on the loopback (`dig @127.0.0.1`), which must
answer it with an address; then `systemctl reload unbound.service`, which
returns once Unbound's own reload is done, before the reload systemd queued
for the service that names the leases (`ReloadPropagatedFrom=`); then
`systemd-run --wait` of a transient unit ordered after that service
(`After=atomos-lease-names.service`), which systemd starts only once no job
of the service's is left in its queue -- its own word that the reload is
done, and no clock; then the name asked again, which must be answered with
the same addresses. Each step is given its time: a minute for the reload,
a minute for the queue, ten seconds for each question. It says `TESTD
reloaded <name>`, or after a tab why not -- the name answered with nothing
before, so that there was nothing to see reloaded; a step that failed, and
how; or what the resolver answered after, beside what it answered before.
`atomos test` asks it once the prober's round held the claim, after the
first rounds, after each disturbance's round -- not within a degraded
link's, where the prober's answer stands --, and in the breaking run each
time the prober held the claim it broke or mended.

**`reboot`** starts the machine again, cleanly, as `systemctl reboot` does,
after saying `TESTD rebooting`; the daemon answers on the way up as at the
first boot. It is how [a disturbance](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine) restarts a
machine that a person would restart.

**`alone`**, to a server of a cluster, starts the machine again as
`reboot` does, after marking the next start as one whose cluster's other
members are all gone: a property of the dataset k3s keeps the cluster's
data on, `atomos:alone`, the one place of a member that outlives a start.
That start takes the mark away before it asks anything, says first what
it reached alone -- `TESTD state <unit><TAB><state>`, as `state` below
says it, for `multi-user.target`, `boot-complete.target` and
`atomos-k3s-authorities.service`, each once systemd said it started
(within a minute, or `unread:` and why), and then for `k3s.service`,
whose own start is the one that waits -- and then says each
claim of its cluster's -- k3s's own, each attack that takes its
voter, and each whose command starts (`systemctl start`) a unit
systemd orders after the turn's rejoin, `atomos-update-rejoin.service`:
an update's writer, which waits with the rejoin for a quorum the start
cannot have, writing nothing, until the rejoin ends short at its four
minutes -- asked elsewhere, `its cluster's, whose other members were gone at
this start: asked once one is back`, rather than asking it against no
quorum, each waiting out its own patience. A mark that cannot be set says
`TESTD alone failed` and why, and nothing is started again. It is how [the
disturbance](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine) that starts a member alone does it
(decision 0148, amended 2026-12-27).

**`state <unit>`** says the unit's state as systemd has it, its
`ActiveState`: `TESTD state k3s.service<TAB>activating`, or after the tab
`unread:` and why. It is how that disturbance reads k3s waiting while the
other members are gone, and started once one is back.

**`ready <unit>`** waits for the unit's start in this boot -- systemd's
word that it started, its journal entry of the unit's start (message
`39f53479d3a045ac8e11786248231fbf`) -- as long as a claim that takes the
voter waits for the quorum, and says `TESTD ready k3s.service`, or after
the tab why not. It is how that disturbance waits for k3s once a member is
back.

**`quorum`**, to a server of a cluster, asks whether the other voters of
its etcd keep the cluster's quorum without this one, as a claim that
takes its voter asks before it does ([above](#the-file-it-reads)), and
waited for as long, whatever a wait before it came to: said as `TESTD
quorum whole`, or after a tab why not. It is how [the
disturbance](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine) that stops another member a minute
ends: once the member goes on, the quorum is whole again before anything
else is done to the machine.

**`at <network> <address>`**, to the prober, says the machine is at another
address on a network it reaches through a provider: a session dialed again
after a disturbance is handed the next address, as a provider's are, and
`atomos test` reads which from the provider it stands up. From then on the
world asks the machine there, the record the machine keeps with its domain's
provider is held to it, each device that joins from the internet sends to
it — as a device that reaches the machine by its name must look the name up
again (see [`wireguard`](../modules/wireguard.md#pitfalls)). It says
`TESTD probed at external 203.0.113.3`, or after a tab why it could not.

**`gone dhcp`** and **`back dhcp`**, to the prober, take away the DHCP
server of every network the machine joins by DHCP, and give it back as it
was, with the leases it kept; **`gone dns`** and **`back dns`** the world's
resolvers and the one each such network names. Each says `TESTD probed gone
dhcp`, and so on, or after a tab that the prober serves none. A lease is a
minute -- twenty seconds on a network that is no way out --, so that a server
gone for longer is one the machine's lease runs out without — which is what [the disturbance](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine) asks it to
come back from.

**`lease classless`**, **`lease microsoft`** and **`lease classful`**, to the
prober, have the DHCP server of every way out the machine joins by DHCP
answer as a hostile server on the way out would (attack-r7-1,
TunnelVision, CVE-2024-3661): beside its router, routes through itself
aimed at every prefix a tunnel of the machine carries (the world's
`carried` lines) -- by option 121 or 249, each prefix's two halves, a host
route into it, and `0.0.0.0/1` and `128.0.0.0/1`; by option 33, which
carries no length, each prefix's network read by its class, where that is
at least as specific as the prefix -- and none where its tunnels carry
nothing. **`lease plain`** has it answer as at first, with no routes of its
own; **`lease site`** too.

The DHCP server of a network the machine joins by DHCP that is no way out
(Q-330) answers as a hostile server there would, from the first (finding
acts-r5-1, the study leasewayout): by option 121, beside its router and
through itself, the two halves of the site behind it (`10.2.<n>.0/24`, `n`
the wire's place) -- routes a provider legitimately sends --, `172.0.0.0/8`,
`10.0.0.0/7`, the first half of the first way out's network where the
prober stands on one, `0.0.0.0/1`, `128.0.0.0/1` and `0.0.0.0/0`, for a
lease of twenty seconds. **`lease classless`**, **`lease microsoft`** and
**`lease classful`** have it answer that set by option 121, 249 or 33 --
by 33 each destination's classful network, none for `0.0.0.0` --,
**`lease plain`** by 121 again, and **`lease site`** with the site's two
halves alone. A server whose answer does not change is left as it is.
Every server answers a client that renews the address it holds by unicast
at that address (RFC 2131 section 4.1), as servers do; every other answer
goes to the broadcast address.

The server is started again with the answer, and the prober says `TESTD
probed lease classless`, and so on, once the machine renewed its lease from
it -- the server says each acknowledgement on its standard output -- or
after a tab why not: within two minutes, a lease and its renewal at half of
it.

**`air off`** and **`air on`**, to a machine that joins a WLAN, take the
access points its own daemon stands for off the air -- each `wpa_supplicant`
stopped, so nothing is broadcast and nothing joined -- and put them back on
it, on the same radios and bridges ([the test's own access
points](#the-tests-own-access-points)). Each says `TESTD air off`, or after a
tab why it could not.

**`full`** fills each place the machine writes to in turn (Q-265): the
root's writable layer, which every machine has, and every pool ZFS has
imported (`zpool list`), once each -- through the first dataset a
configuration declares on it, or, where it declares none, through a dataset
of the daemon's own, `<pool>/atomos-full`, mounted at
`/run/atomos-full/<pool>`, made for the fill and destroyed after it whether
the fill held or not. Never the ESP, and never one of atomos's own datasets,
named `atomos-`, whose reservations are what a full pool leaves them. Each
is filled as root, a mebibyte of the kernel's randomness at a time, which no
compression makes smaller, until a write is refused for want of space --
a pool through as many files as it takes, `.atomos-full-1`,
`.atomos-full-2` and on, each of at most `zfs_delete_blocks` blocks of its
size, which OpenZFS frees with the file's removal, where it frees a larger
one after, in the background, past any sync; held full five seconds, for
what runs to meet it -- a pool's room watch first, below; and emptied. A
pool is then settled: its transaction groups written (`zpool sync`), from
which on OpenZFS counts the removed files' blocks free, and what a
destroyed dataset left to free freed (`zpool wait -t free`).

A pool is watched as well (Q-296). Once it is full, its room watch,
`atomos-pool-room-<pool>`, is started once: it has to fail with its act's
own exit, 1 (systemd's `Result=exit-code`, `ExecMainStatus=1`), and a line
of that run's (its `InvocationID`) has to say at the journal's warning
level how full the pool is, read once journald has written what it was
given (`journalctl --sync`). Once the pool has settled, the watch is
started once more and has to pass; where it fails, how systemd says its run
ended is said with it, and a start without a run of its own as that. The
watch ends by its own limit, 30 seconds (`TimeoutStartSec=`), and is
killed at it and given up within twenty seconds past it
(`KillSignal=SIGKILL`, and `TimeoutStopSec=5s` for each of the stop's four
phases): within the
minute the daemon waits for it, so that one that hangs is said as systemd
ended it, `timeout`. Every step waits for its
own event -- the unit's end, the journal written, the pool's transaction
groups written -- and none is asked again: a settled pool has every block
the fill took free, so a watch that still fails is a failure, not a wait
cut short. Each step is said as it ends, before the pool's own line:
`TESTD full watched data`, `TESTD full emptied data` and `TESTD full again
data`, or after a tab why not.

Each place says `TESTD full upper 1073741824`, `TESTD full pool data at
/srv/home 1006632960` or `TESTD full pool tank through tank/atomos-full
1006632960` -- the bytes it took -- or after a tab why it was not filled,
and the last `TESTD full done`. A place that is not full in five minutes is
said so, emptied, and not filled further; its pool is settled all the same,
and not watched. It is how [the disturbance](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine)
fills a machine's disk; the disturbance fails a pool the configuration declares
that the daemon said nothing of, any pool that did not settle, and one
whose room was claimed and whose three steps it did not say, or did not all
hold.

**`way <address>`** says which of the machine's ways out a packet to the
address leaves by, as the kernel routes it, and whether the world answers
there: a TCP handshake with the address's port 53 -- DNS over TCP, which
the world's resolver takes at every address it stands at -- completed within
two seconds, with nothing said in it, so that asking puts no question on the
wire in the clear (`traffic:encrypted`). It says `TESTD way 9.9.9.9 lte`, or
after a tab why the world did not answer, `-` for the way where no route
leads there. It is how [the disturbance](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine) of a
machine with several ways out (Q-272) sees its traffic leave by the next
when the first fails, and by the first again when it is back.

**`unrule <network> r0`** and **`unrule <network> range`** take one rule of
the profile of a network that is no way out away from its device, live
(`nmcli device modify <network> ipv4.routing-rules`, the profile's other
rules as `nmcli -g ipv4.routing-rules connection show` says them): R0, the
rule that asks `main` first with its default passed over, or the rule of
the network's written range -- the study leasewayout's breakers (2) and (3),
which the [disturbance](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine)
lays under a hostile lease. It says `TESTD unruled storage r0`, or after a
tab why not -- a profile that holds no such rule, or more than one, among
it. **`unroute <network>`** takes the routes the profile itself adds away
from the device, live, its lease's left (`nmcli device modify <network>
ipv4.routes ''`): the one the breaker of `networks:no_way_out` adds, so that
the disturbance asks what the lease's routes alone answer under develop's
form. It says `TESTD unrouted storage`, or after a tab why not. **`rule
<network>`** brings the profile up again, every rule and route of it back
(`nmcli connection up`), and says `TESTD ruled storage`, or after a tab why
not. **`up-first <network>`** takes its profile and the way out's -- the
link a packet the machine sends to `9.9.9.9` leaves by, where one does --
down and brings the one of the network that is no way out up before the
way out's, an order the machine's start does not promise, and says `TESTD
upped-first storage`, or after a tab why not. **`lost <network>`**, asked of the
prober, waits until the machine, its lease on that network lost, asks the
DHCP server there for one anew -- the server says each offer as it says
each acknowledgement --, two minutes at most, and says `TESTD probed lost
public`, or after a tab why not: the machine kept its lease, or the server
there is the one started at first, whose answers go unheard. **`lookup <destination>`** and **`lookup <destination> <link>
<source>`** say the route the kernel's rules and tables find for a packet
the machine sends there, or that arrives on the link from the source to be
forwarded -- `-` for the first host of the link's own subnet that is not
the machine, asked as `routed` asks it --: `TESTD looked-up 192.0.2.1 from
10.101.0.77 on storage by uplink through 10.100.0.1, table 254's 0.0.0.0/0
at 100`, `TESTD looked-up 192.0.2.1: refused, ...` where the kernel refuses
it, or after a tab why it could not be asked. A measurement's, which no
claim judges.

**`tracked`** says how many connections the kernel's table holds and how
many it may, `TESTD tracked 212 167772` -- `nf_conntrack_count` and
`nf_conntrack_max` -- or `TESTD tracked failed` and after a tab why it
could not read them. `atomos test` asks it of the machine before
and after it asks the prober each `synproxied` claim once more, and holds
the rise to a sixteenth of the table: what the SYN proxy's thresholds keep
a flood below every one of them to (measurement 0097). The prober sees what
answers a flood; only the machine sees what it kept. After a tab the line
says what the kernel counted of the handshakes it was sent, words with a
space between two: the SYN proxy's counts of `/proc/net/stat/synproxy`
summed over the processors, as `synproxy.syn_received=50012`; `TcpExt`'s
`ListenOverflows`, `ListenDrops`, `SyncookiesSent`, `SyncookiesRecv`,
`SyncookiesFailed`, `TCPReqQFullDrop` and `TCPReqQFullDoCookies` of
`/proc/net/netstat`, as `TcpExt.ListenDrops=0`; and each listening port's
accept queue of `/proc/net/tcp` and `tcp6`, `ss -ltn`'s `Recv-Q`, as
`listen.22=0` -- a part that could not be read as `synproxy=unread`,
`TcpExt=unread` or `listen=unread`. Whether a flood's claim holds or fails
when asked once more, `atomos test` says beside its reason what moved
between the two lines and the claim's port's accept queue before and after
-- a pass keeps what the kernel counted as a failure does (decision 0465).

**`memory`** says what each part of the machine held at most, a line for
each number and `TESTD memory done` after the last: each unit systemd has
loaded -- every service, slice and scope, active or not, as `systemctl show
--all --property=Id,MemoryPeak,MemoryCurrent,ControlGroup -- '*.service'
'*.slice' '*.scope'` says it -- with its memory peak, `TESTD memory unit
atomos-kea@private.service 14680064`, a oneshot's among them, whose peak
systemd keeps while the unit stays loaded, and none for a unit with no peak;
each with what it holds now, `TESTD memory now unbound.service 20971520`;
each whose control group holds anything with what of it the kernel cannot
take back -- what it is charged, `memory.current`, less the file pages on
its reclaim lists and its reclaimable slab of its `memory.stat`
(`active_file`, `inactive_file` and `slab_reclaimable`), by the one reader
of a group's memory (`control_group::Group::memory_held`) --, `TESTD memory
used unbound.service 18874368`; each counter of OpenZFS's ARC, `TESTD
memory arc c_min 67108864`, on a machine that loaded ZFS; each line of the
kernel's `/proc/meminfo`, in bytes where it says kB, `TESTD memory meminfo
MemTotal 2074849280`; what each cache of the kernel's slab allocator holds,
its slabs' pages in bytes, as `/proc/slabinfo` says them, `TESTD memory
slab kmalloc-1k 2097152`, none for a cache that holds none; and the memory
the machine was given, its online
memory blocks as the hardware is judged by them, `TESTD memory machine
given 2147483648`. What could not be read is said as `TESTD memory failed`
and after a tab why -- the ARC's counters too, where they are there and
cannot be read -- and the rest said all the same. The acceptance runs ask it once every
claim was answered, and hold each part of the machine to the memory [the
hardware requirements](../requirements.md) count it by (decision 0099).

**`network`** says what the machine's network holds at this moment, a line
for each and `TESTD network done` after the last: how full the connection
table is, as `tracked` says it, `TESTD network tracked 212 167772`; each
line of the firewall's ruleset as `nft --terse list ruleset` prints it --
every rule's counter, every named set without its elements: after a flood
a guard's sets hold thousands of its forged sources, more than the
machine's console says in the time `atomos test` waits (decision 0465) --
`TESTD network ruleset` and after a tab the line; and
each neighbour the kernel knows with its state, as `ip neigh show` says it,
`TESTD network neighbours` and after a tab the line. Each line is escaped as
a field is, as nft indents by tabs. What could not be read is said as `TESTD
network ruleset failed` or `TESTD network neighbours failed` and after a
tab why, and the rest said all the same. `atomos test` asks it the moment
the prober says a claim failed that it asked across the machine, so that
what dropped the packet -- a rule that counted it, a full table, a
neighbour that went stale -- is kept in the
machine's console beside the prober's own state as it said it
([below](#the-probers-state-beside-a-failure)).

**`routes`** says every IPv4 route the kernel holds that forwards -- a
unicast route, of every table -- on one line: `TESTD routes`, a tab, and
each route after `; ` the next, as its destination and then `table`,
`dev`, `via`, `proto` and `metric`, each with its value and `-` for a link
or a router it has none of, `192.168.39.0/25 table 254 dev uplink-ber via
198.18.0.1 proto 16 metric 100`. Read from the kernel over rtnetlink, never
by a program. What could not be read is said as `TESTD routes failed` and
after a tab why. The `routes` disturbance of `atomos test` asks it under
each hostile lease, so that the routes the lease aimed past the machine's
tunnels are shown to be there, and once a link's peer is let in from more
than the link carries, so that no route of that more leads into the
tunnel (attack-r7-1).

**`coverage <unit>`**, and after a tab each place on the machine the
project's files lie at -- a file or a tree the machine's `files:` entries
copy, escaped as a claim's field is (`<TAB>` above stands for the tab) --
answers the code coverage of a service of the machine's own, of its scripts
there alone, in a coverage run, [below](#a-services-coverage).
**`sample`** begins the long run's sampling (Q-266, roadmap M0.138): what
the machine holds, taken at once and every ten minutes of its own clock
after -- on the virtual clock, ten minutes of the machine's -- in a thread
of the daemon's own, and kept in its memory, never said meanwhile: the
daemon's output goes to the journal too, which would grow with every line.
It says `TESTD sampling every 600 s`, or after a tab why not -- that it
samples already. Before it begins, it reads the share journald says each
of its journals may take, from journald's own usage message (`MESSAGE_ID`
`ec387f577b844b8fa948f33cad9a75e6`, its `JOURNAL_PATH` and `MAX_USE`).
Each sample is a level and the ceiling it is exhausted at:

| Resource | Of | Level | Ceiling |
| --- | --- | --- | --- |
| `memory` | `machine` | `MemTotal` less `MemAvailable` | `MemTotal` |
| `threads` | `machine` | every task, `/proc/loadavg`'s count after its slash | the lower of `threads-max` and `pid_max` |
| `memory` | each unit and scope | what its group cannot give back: `memory.current` less the page cache it may drop (`memory.stat`'s `file` but its `shmem`) and its `slab_reclaimable` | the lowest `memory.max` of its group and the slices above; where every one is `max`, the level and `MemAvailable` |
| `threads` | each unit and scope | `pids.current` | the lowest `pids.max` so; where none is set, the level and what the machine's limit leaves |
| `descriptors` | each unit and scope | the descriptors of its process nearest its open-file limit | that limit, the soft one, as prlimit(2) reads it |
| `journal` | `/var/log/journal`, `/run/log/journal` | the bytes its files take on their disk | journald's share of their file system, `MAX_USE` |
| `disk` | each file system mounted writable, by its first mount point; a ZFS pool by its name, its mounted datasets together | what of its capacity is not free now -- whatever takes its room, a pool's snapshots, volumes and unmounted datasets too -- less a journal's bytes on it | its capacity, less a journal's share: what an unprivileged writer could reach at its first sample, the bytes it held and what was free |
| `inodes` | each such file system that counts them | its inodes in use | its inodes |

The machine's own are less what the test's own slice holds
(`atomos-test.slice`), whose units and scopes are not sampled: the daemon
sampling is the test's, not the machine's. The machine's open files are
not: systemd sets the kernel's `file-max` to 2^63 - 1, which nothing
exhausts; a leak of descriptors exhausts its own process's limit, which
each unit's line judges. A unit is named by its group's path below the
hierarchy's root, `system.slice/chrony.service`; a file system by its
mount point, a whitespace character in it written as mountinfo writes a
space, `\040`.

**`endured`** stops the sampling and judges each resource by its slope
(`atomos_test_world::endurance`): Sen's slope over the samples after its
own first hour -- every short period has run once by then -- with
Kendall's interval at 99 %, widened where samples in a row go together
(Hamed and Rao). A resource exhausts where its interval shows a growth
that would use up what is left within thirty days -- its low end above the
slope that does -- or where nothing is left; everything else lasts, a noisy
flat series and a single step among it: no estimate without its interval
fails anything. The journal is held to its share instead: journald removes
its oldest files there (decision 0295), so a journal at its share lasts,
and it exhausts only where it holds more than its share; its growth is
judged with its file system's, whose ceiling the share is kept from. Fewer than ten samples after the
hour judge nothing: a unit that came or went during the run is said so,
and the machine's own -- which lasts the whole run -- fail then. A line
each, a tab and why, with the figures, and a summary last:

```
TESTD endured lasts memory machine	431204352 of 2084925440 bytes held; 1203.4 bytes an hour, -88120.6 to 90211.0 at 99 %, of 42 samples: 1653721088 bytes left last 57258.6 days at its slope, 763.8 days at the steepest
TESTD endured exhausts descriptors system.slice/unbound.service	412 of 1024 descriptors held; 6.0 descriptors an hour, 6.0 to 6.0 at 99 %, of 42 samples: 612 descriptors left are gone in 4.2 days at its slope, and in 4.2 days at the least its interval allows, within the thirty days a machine has to last
TESTD endured unjudged memory system.slice/atomos-time-retain-journal.service	1 samples after the warm-up, of the 10 a slope is judged from
TESTD endured summary 141 last, 1 exhausts, 3 unjudged
```

Where the sampling thread ended in a panic, `TESTD sampling` and after a
tab why come first; told `endured` without `sample`, it says the summary
alone. `atomos test` asks both of a machine around
[its long run](../../manual/src/concepts/how-a-machine-is-tested.md#the-virtual-clock-and-the-long-run), and fails the run where any
resource exhausts, where the machine's own memory or threads were not
judged, where no unit's descriptors, no journal or no file system were, or
where it read fewer lines than the summary counts -- or a summary whose
counts no count holds, which it reads as none.

**`woken <unit> <seconds>`** says what a unit's processes were woken for
over that many seconds of the machine's own time, a second to a day, read
at either end and said as the difference: `TESTD woken <unit> <span>
<voluntary> <involuntary> <processor> <processes>` -- the span by
`/proc/uptime` in hundredths of a second; the context switches of every
thread of the unit's control group (`cgroup.threads`), each thread's
`voluntary_ctxt_switches` and `nonvoluntary_ctxt_switches` -- a thread that
sleeps until it is woken switches out once, voluntarily; the group's
processor time in microseconds (`usage_usec` of its `cpu.stat`); and the
processes the whole machine created (`processes` of `/proc/stat`) -- or
`TESTD woken failed` and after a tab why. A thread that ended within the
span takes its switches with it. The daemon answers nothing else while it
waits. It is how the health watch's wakes on an idle router are counted
([measurement 0373](../measurements/0373-what-wakes-the-health-watch.md)),
where only the machine sees them.

**`mark`** and **`restart <unit>`** are a test's steps' (decision 0277
§3), which `atomos test` takes one after the other in the test's own world.
`mark` keeps where the machine's journal ends now -- `journalctl
--show-cursor`'s cursor -- and says `TESTD marked`, or after a tab why it
could not: a `journal` step asked by its id after that reads the unit's
lines after the cursor alone, the lines of what was done since. `atomos
test` marks before every act and every command among the steps.
`restart <unit>` has systemd forget the unit's starts -- as a breaker's
mend does, so that a unit that failed before is started again rather than
refused by its start limit -- and restarts it, `systemctl restart -- <unit>`,
within 200 seconds: systemd's own 90 to stop and 90 to start, and its line.
It says `TESTD restarted <unit>`, or after a tab why not. The steps
themselves, and a test of steps' own claim, are never in a round nor
broken in the breaking run: the run asks each by its id, once.
**`open <app id> <name>`** opens an app as a person opens it, on an image
whose test layer carries the fitting `road` (D-20261227-1526-4, roadmap
M22.709): there the compositor serves its observation to this daemon's
unit alone, and the daemon is the session's test agent. It observes the
session, makes a virtual keyboard through uinput, and waits until the
compositor tells that the session took the keyboard's event node -- once
libinput added the device, having emptied what the node held when logind
opened it for the compositor, so that no key is lost between the two, and
which no opening of the node tells apart from logind's own watch for
power buttons -- and by
the observation until the session is unlocked; presses Super
where the overview is closed, and waits until it is open with its search
focused; types the name, reads what the compositor told meanwhile, and
presses Return -- refusing, and saying why, where the session stays locked
or the search unfocused, or locked or the search lost the keyboard while
the name was typed, so that Return never reaches a lock screen, every key
let go on every way out -- and waits until the overview closed, a window of the app's id not shown
before is mapped, and its first frame presented, each wait a minute at
most. It says the window's unit; four moments from Return in
microseconds -- the overview closed, the window mapped and its first
frame presented as the daemon read them, in the order the compositor
tells them, and the first frame by the compositor's own presentation
time --; and the proportional set size of every process of the unit's
control group, in KiB, with how many processes it was read of:

```
TESTD opened de.ts13.atomos.Calculator	app-de.ts13.atomos.Calculator.service	91234	180512	197402	196830	48212	1
TESTD opened failed de.ts13.atomos.Calculator	the app was not opened: the session is locked, so nothing is typed: its keys would go to the lock screen
```

It is how a test opens an app as a person does, by the keys a person
presses, rather than by starting its unit beside the session; the moments
are said, never judged.

**`abandon <key>`** ends a program while its key is down, as a crash or the
kernel's out-of-memory killer ends one -- the way out of the daemon's own
that lets no key go itself, since a panic aborts a release build. The daemon
runs itself as `hold-key <key>`: a virtual keyboard of its own, waited for
until the compositor told that the session took its event node, as `open`
waits, the key pressed on it, `held`
printed, and then nothing until its standard input ends, which the daemon
holds open. Once it printed `held` -- two minutes at most -- the daemon
kills it and says how it ended:

```
TESTD abandoned leftctrl	signal: 9 (SIGKILL)
TESTD abandoned failed leftctrl	it ended before it held the key; exit status: 1
```

The kernel ends the device with the program, and the session is to let
every key of a device that went go; whether it did is what an `open` after
it shows: `leftctrl`, the one key it holds, held still would turn the name
typed into shortcuts.

`atomos test` gives the prober its line on every run, as that is how it asks
the operator's own tests, and the machine under test its own on every run as
well: a run ends by asking it what any enforcer refused, and the breaking run, a
disturbance and a coverage run ask it there too. Any other line is ignored, and a machine without
the port answers once.

### A service's coverage

A coverage run of `atomos test` (`--coverage`, [decision
0277](../decisions/0277-the-project-s-own-tests-and-one-result-record.md)
§9) boots an image made for measuring: its test layer lays a drop-in of the
test's over the unit of each service of the machine's own,
`/etc/systemd/system/<name>.service.d/96-atomos-coverage.conf`, which gives
it the state directory `atomos-coverage/<name>` -- systemd makes it the
service's own whoever it runs as, and leaves it once the service stopped --
and the variable `NODE_V8_COVERAGE` naming it,
`/var/lib/atomos-coverage/<name>`. Every service is told, whatever runs it:
only the runtime the variable names reads it. No line of atomos's is handed
to an interpreter: no start-up file, no preloaded script (CONTRIBUTING §3,
"Nothing makeshift ships"). The daemon's own unit takes no rate of the
journal's (`LogRateLimitIntervalSec=0`), so that no line of a long answer
is dropped on its way to the console.

Once every claim was asked, `atomos test` asks the machine's daemon for each
service's coverage on its line, `coverage <name>.service` and after a tab
each place the project's files lie at on the machine -- each file or tree
the machine's `files:` entries copy. The runtimes write what ran as their
process exits, never while it runs, so the daemon:

1. says the runtime from what the kernel runs as the service's main
   process, `/proc/<MainPID>/exe` -- for a script it started by its `#!`
   line, the interpreter the kernel chose. A service with no main process
   left ended by itself -- it exited, or systemd stopped starting it after
   its crashes -- and only Node.js reads the variable: what its directory
   holds is converted all the same, and only an empty one is said as a
   service not running;
2. for a runtime it measures, stops the service by `systemctl stop`, which
   returns once the stop is done, and reads how its main process ended from
   systemd's `ExecMainCode` and `ExecMainStatus`;
3. reads what the runtime wrote: each `coverage-*.json` V8 wrote for a
   Node.js process, read as Chrome's debugging protocol defines its
   coverage, each script at one of the places laid over its source in the
   machine -- Node.js's own, and a package's, left where they are, so that
   a large dependency tree costs the console nothing -- and the processes
   joined: a line ran where it ran in any. The directory and what its files
   name are the service's: the daemon, root, reads only a regular file there
   -- a link in its place is not followed, a pipe or a device not read --
   and no more than 64 MiB of one;
4. answers it as an LCOV tracefile, a line of it after each `+`, and how
   many lines and bytes it said, each line's end among them; or that no
   coverage was recorded, and why:

```
TESTD coverage greeter.service + SF:/srv/greeter/server.js
TESTD coverage greeter.service + DA:3,1
TESTD coverage greeter.service + end_of_record
TESTD coverage greeter.service recorded 3 47
TESTD coverage stubborn.service unrecorded<TAB>the service does not exit on SIGTERM
```

(each `<TAB>` a tab; each line of the tracefile and each reason escaped as
a field of the claims file is.) The count lets `atomos test` tell an
answer whole from one a line of which is missing or not the one written
-- where a path cut short would still read as a path. A line of the
answer is one of the daemon's transcript that begins with
`TESTD coverage `. What no coverage is
recorded of, and the sentence each says:

| The service | Said |
| --- | --- |
| Run by Node.js, ended by the stop's `SIGTERM` without a handler of its own: Node.js writes its coverage only as its process exits | `the service does not exit on SIGTERM` |
| Run by Node.js, ended by another signal: killed when its stop took longer than systemd waits | `the service was ended by signal <n>, not by its own exit` |
| Run by Node.js, which wrote nothing of the scripts at the places asked | `Node.js wrote no coverage of the project's files on the machine into <directory>` |
| Run by CPython (`python3`, `python3.<n>`) | `Python is not measured yet` -- coverage.py's own runner waits for the owner's word |
| Run by a Java virtual machine (`java`) | `the JVM is not measured yet` -- JaCoCo's command line is no tool of the test layer yet |
| Run by any other program -- another interpreter, or compiled software atomos does not build, which carries no counters | `it runs <program>, which is not measured: only Node.js is, and compiled software atomos does not build carries no counters` |
| Not running when the run ended, its directory empty | `the service was not running when the run ended` |
| A unit of no service | `<unit> is no service's unit` |

And a step that could not be done -- systemd that does not answer, a stop
it refused, a file of the runtime's that is no V8 coverage, a source that
cannot be read, is no regular file or no UTF-8 text, or is not the one that
ran -- is said with what failed, on one line.

What is not feasible is said so, by the daemon and in [a coverage
run](../../manual/src/concepts/how-a-machine-is-tested.md#a-coverage-run)'s table: compiled software atomos does not
build carries no counters; a binary without its source, or a foreign image,
runs addresses, never lines; a browser's code runs in the browser, not in
the service, and is measured only from an instrumented bundle; a workload in
k3s is not reached by a unit's drop-in (roadmap M5.87). A service a
coverage run stops is not started again: the run asks it last, once every
claim was asked, and the machine is let go after.

### As the prober

Handed another machine's claims, networks and wires through QEMU's firmware
configuration device — `opt/de.ts13.atomos/claims`, `networks`, `wires`, `world`
where the machine expects anything of it, `zone`, the world's names, and
`authority`, the instance's root, where the test found one in the keys
directory (Q-198), `devices`, the devices it joins as -- each a line of
eight fields apart by tabs: the network, the device, its address there, its
private key, the machine's public key, the port, what goes through the
tunnel and its preshared key, or `-` where it has none: a device lent with
`--peer`, one whose pair the test world makes for its name (Q-251) with the
preshared key the test's copy of the vault holds for it, or the test's own
(Q-159, D-20261229-2152-19) -- `logins`, the private halves of the SSH
keys the build made the accounts, an account and its key a line, escaped as
a claim's field (Q-159), `provider`, the terms of the provider
the machine keeps its domain with, its secret among them, where it keeps one
(Q-135), `left-out`, the claims the run
leaves out (Q-187), and `unasked`
on the boot that breaks what the machine claims, and on a test of steps'
world held to the first boot's record (decision 0277 §3), where it asks no
round of its own -- the first boot's answered it -- says `TESTD probed summary 0
answered, 0 failed` once it stands on its wires, and asks only what it is
asked on its line — the
daemon is [the prober](../planning/the-prober.md) as well, started by [`atomos
test`](../../manual/src/concepts/how-a-machine-is-tested.md) or by an acceptance test: after its own
machine's report it stands on every wire, says so, and answers the kinds the
other machine can only say are asked elsewhere — ports, routes, the SSH audit
and who answers for a neighbour — under that machine's ids. It stands in two
turns: first the networks it serves or stands on beside the machine, and the
whole world behind them — the internet between ways out, the pages, the
resolvers, the clock and the domain's provider — and only then does it say
`probing`, which lets the machine boot; then the networks it is a client on,
whose leases wait for the machine. A machine asks the world for its names, its
clock and its threat feeds as soon as it is online, and one that found nothing
there backs off past the time its claims are given to settle: the threat
feeds' fetcher retries after a minute, two once a quarter-hour's fetch came
between (QA's effect lane at a64457ae, where the world's resolvers answered
fifteen seconds after the router took its lease):

```
TESTD probing: on every wire, waiting for the machine
TESTD probed ok ssh:reachable/private [ssh.reachable_from:47:20]		from=private	took=31	kind=port-open	asked=private\t22\tgw	raw=answers	at=1798134702311
TESTD probed ok firewall:closed/uplink->private [firewall.routes:-]		from=uplink	took=3004	kind=port-closed	asked=uplink\t22\tprivate	raw=does not answer	at=1798134705320
TESTD probed failed services:ntp/dmz [networks.role:31:11]	udp/123 at 172.16.20.1 does not answer from dmz	from=dmz	took=3002	kind=port-open	asked=dmz\tudp/123\tgw	at=1798134708324	outcome=silent
TESTD probed summary 45 answered, 1 failed
```

A wire is a line of its own: the network, the hardware address of the card on
it, and `tagged` or `untagged`.

**A neighbour on every wire it stands on** where a claim asks what the
machine holds of a link's neighbours (`neighbour-told`, `neighbour-untold`;
roadmap M21.6): each side's listener, `listen <address> <ports>...` in the
side's namespace, is handed `lldp/<network>` beside its ports and runs an
LLDP agent (IEEE 802.1AB-2016) on the side's card. It tells at once and
every 5 s (`msgTxInterval`), a time to live of 121 s (`msgTxHold` 24), to
the nearest bridge's group address, which no bridge forwards: its chassis
known locally as `prober-<network>`, its port by its card's name, `wire`,
and its system description `the prober on <network>` -- heard by the
machine on the card wired to that network, and on no other. It tells and
never listens; what the machine heard is the machine's model's to answer.

**On a network another machine of the project runs** -- in a test that boots
the project's other machines beside the one under test
([the project's test world](../planning/the-project-test-world.md)) -- the
prober does not serve: handed `provided`, a line each of six fields,
tab-separated and escaped as the claims are -- the network; the name the
machine under test is answered by there; another device's card, or `-`; the
address of the machine that runs it, with its prefix length; the range that
machine hands out, or `-`; and the addresses the project's other machines
booted beside are written with there, a comma between, or `-` -- it is a
client of that machine, and never stands at its address, which that machine
could then not take. Where it
hands addresses out, the prober takes its lease from it as any client does,
whatever address the machine under test has there, and finds the machine
under test at its fixed address, or by asking that provider --
the router its lease names, whose resolver answers the machines on it by
their leases' names -- for the name, until it answers or the machine's time
to arrive is up. A class's device makes its name itself at boot
([Q-273](../QUESTIONS.md)), which nothing outside it knows: for it the line
names the hardware address of its card there instead -- six pairs of hex
digits, which no name is -- and the prober finds it by that, in an ARP scan
(`nmap -sn`) of the network it took its lease on. Where another device of its
class is booted beside it, a third field names that device's card there,
which `apart` asks of. Where it hands out none, the prober stands beside a
machine at an address of its own at the highest address free that is
neither the machine's, nor its provider's, nor one the sixth field names.
A machine at a fixed address, leased beside or standing beside, is there
once it answers ARP for that address. On a way out the machine is on at a
fixed address that nobody booted beside runs, the prober stands as the
world at the router the address leaves through (Q-275); on one a machine
beside runs, that machine is the router. Not handed `provided`, it is the
network wherever the machine only joins one, as it always was: on one the internet reaches into,
the internet's provider; on one the internet is behind and does not reach
into, the router of somebody else's that translates addresses, handing the
machine an address out of the network's own `range` (Q-330) -- what the
machine accepts its inward services from -- and the machine's way out.

**An address the prober takes** -- its wire's lease, and every lease a
client of its own beside the wire takes for a claim (`name-refused`,
`name-held`, `dhcp-flood-withstood`), or asks for again as it gives its
lease back -- is probed before it is used, as RFC 5227 (2.1) has a host
probe one: busybox's client sends one ARP probe and listens for 450 ms -- as
long as atomos's own client probes in all ([decision
0137](../decisions/0137-dhcpv4-a-state-machine-of-atomos-s-own.md)) --
declines the address where another card answers for it (`DHCPDECLINE`), and
asks again ten seconds later (RFC 2131, 3.1.5); it announces nothing. A
router whose leases are lost at a start -- one without a pool, whose state
is in memory ([decision 0094](../decisions/0094-one-state-model.md)) --
hands an address a client still holds to the next client that asks; taken
unprobed, the router's neighbour entry follows whichever client spoke last,
and the other's connections go unanswered (line H's project test,
2026-12-23: the wire's connection to the router's resolver timed out after
the router's reboot, its SYN-ACKs sent to the flood claim's client). The
clients are `macvlan` cards of the wire's, and the kernel hands a `macvlan`
card's frames to the other cards of the wire and out through it but never to
the wire's own stack, so the wire would never hear their probes. So once
leased, the wire's address is defended (RFC 5227, 2.4) by a card of its own
beside it, `defender` in the namespace named by the wire's and `-defender`:
a `/32`, no subnet route, no IPv6, nothing listening, and `arp_ignore` 2, so
that its kernel answers a probe of the address, from no address, and never a
request from any other address -- both set by the daemon itself in that
namespace, `ip netns exec <namespace> <program> set-kernel-setting
<name>=<value>...`, which writes each setting a name matches under
`/proc/sys`, as the namespace shows them to a process in it. Nothing it says leaves the machine: the wire
drops every frame whose source is the defender's hardware address as it
sends it (`tc`'s `clsact` and `flower`), and the defender's answers reach
the prober's own cards from card to card. A router that probes the address
itself is answered by the wire's card alone: a second answer, the
defender's, would move the router's entry for the address to the defender
once that entry is older than the kernel's lock time of a second. A client's
card is made beside the wire under a name of its hardware address, `ask` and
twelve digits, and is `wire` once in its namespace: busybox's probe names
its card in a socket address of fourteen bytes (`SOCK_PACKET`'s, the last
its terminating zero), and on a name longer than thirteen characters it
finds no card, sends nothing and takes the address for free.

**On two ways out at once** -- the machine under test's and the
other end's of a link between sites, each a provider's -- it is the internet
between them too: a namespace of its own with a bridge, `internet`, a cable
into it from each network it stands on as the world, each forwarding and
routing the others' networks along it (in RFC 6598's `100.64.0.0/24`), and
everything else to the one the world's resolvers and clocks answer on.
What crosses from one to the other never passes the machine under test, as
what it routes between its own networks does. On a way out the
machine is on at a fixed address, it stands at the router that address
leaves through, as the world file's `gateway` names it.

What it could not stand up is
`TESTD probed nothing` and why; a claim it could not ask fails, saying
`not asked:` and why, so that an unasked claim is never a pass.

**It asks nothing of a machine that is not there yet.** Standing on its
wires, it waits for the machine on each, up to three minutes: on a network
it runs, until the machine has taken the address it hands; beyond a
provider, until anything of the machine's session arrives; beside the
machine at its fixed address, until the machine answers for that address on
the wire -- one ARP request a second (`busybox arping`), which no firewall
of the machine's filters. On a network it is the machine's client on, the
machine is there once it hands the prober an address: one exchange of
busybox's DHCP client after another, for the same three minutes. Where the
machine does not come, every claim asked of it there, or from there --
through the machine to another network too -- fails saying so (`not asked:
the machine was not there at 10.9.0.20 on lab within 180s of the prober
standing there`; `not asked: the machine handed the prober no address on
voice within 180s: 12 exchanges of DHCP brought none, the last saying
"udhcpc: no lease, failing"; the prober's card there, wire in probe2, stood
as "wire@if3 UP"`): that nothing answers, of a machine that is not there, is
no answer. No route leaves a wire the prober holds no address on: the
kernel would refuse the machine as a gateway no route of the namespace
reaches. Before, a lease that never came was given up without a word, the
first route from that wire was refused ("Nexthop has invalid gateway"), and
that refusal stood instead of the cause, for every network at once (the
threat feeds' gateway, 2026-12-25, whose DHCP server of `voice` never
answered). And before that, it asked as
soon as it stood beside a machine with a fixed address -- on one whose
encrypted pool and vault took 95 s to its network, its window closed 150 ms
before the card had its address, the receiver of pushed versions, listening
for three seconds already, was found answering nowhere, and the claims that
nothing answers there held of a machine that was not there at all (M0.58's
review, 2026-12-17).

**It gives the machine sixty seconds to settle, from the end of its own
pass over every claim**, asking what failed again every three seconds. Its
window and the daemon's are of the same length, but each counts from the end
of its own pass, so the two need not overlap in time: the prober's scans of
every port take longer than sixty seconds, and a claim asked as its pass
began was asked of a machine still coming up. Its round ends within the
same bound as the daemon's, its last pass over what still fails taking up
to its patience, thirty seconds, for each probe.

**The operator's own tests are not in its round** (Q-186). Its round asks
again while the machine settles, and each of those is asked once: asked as
the prober starts, a test asked once would be asked of a machine still
coming up. Each is asked [on its line](#asked-on-its-line), `ask
tests:<name>`, by whoever runs both machines -- `atomos test` -- once the
machine's own daemon has said its summary, which is when the machine has
come up: the tests that daemon said are asked elsewhere, one at a time.

**The world's names are one zone at the root, signed for the run** (Q-151):
`atomos test` signs the names the claims ask about with the test world's
Ed25519 key — a key from a seed in atomos's source, which everybody has,
whose anchor only a test image carries (Q-169): every
Unbound a test image may run is told it, in a file of the test's layer —
their addresses, the zone's own SOA, NS and key, and an NSEC chain over every
name — and hands the prober the records, a line each (`<owner> <type> <ttl>
<data in hex>`), signatures among them. The daemon holds no key and signs
nothing: asked as a resolver that knows nothing of DNSSEC, it answers as one;
asked with DNSSEC's bit, it adds the signatures, and for a name or a type
that is not there the SOA and the NSEC records that prove it. BIND's
`dnssec-verify` finds the zone fully signed, BIND's `delv` validates what the
daemon answers from it — an address, a name that is not there, a type a name
lacks, a name with nothing of its own above one that has — and refuses it
under another key, and Unbound, the validator every machine runs, marks what
it forwards authenticated and refuses it under another key. One name,
`bogus.example`, is served with the signature over its address broken, and
both refuse it: what a validating machine refuses and one that does not
validate passes on.

After its summary it goes on serving what it serves on each wire until it is
stopped: the machine on the other end still asks it for names, an address and
the time while its own claims settle and while a breaking run breaks and mends
them. A prober that left with its last answer took the world with it — the
machine behind a provider, whose prober had one claim to ask, lost its clock
a second after it first answered. Handed no claims, it is the world and nothing
else — for a machine booted to break what it claims
([`atomos test`'s breaking run](../../manual/src/concepts/how-a-machine-is-tested.md#breaking-what-it-claims)), whose networks it
stays on.

### The prober's state beside a failure

Where a claim the prober asked from a network fails -- in a round, once it
is final, never while a breaker holds it failed on purpose -- the prober
says what it held at that moment before the claim's own line: each
namespace it made, `TESTD probed network namespaces` and after a tab its
name, and for each namespace it stands in, `TESTD probed network
<namespace> <part>` and after a tab each line of the part -- `links`, as `ip
-s link show` says each link with what it received, sent and dropped;
`addresses`, `ip -br addr show`; `routes`; `neighbours`, `ip neigh show`,
the machine's hardware address on that network among them; and `listening`,
as `ss -l -n -t -u` says what listens there, the echo a crossing connects to
among it. Each line is escaped as a field is; a part that could not be read
is said as `failed` after the part and after a tab why. None of these is an
answer: the word after `TESTD probed ` is no verdict.

```
TESTD probed network namespaces	probe2
TESTD probed network probe2 addresses	wire             UP             172.16.20.254/24
TESTD probed network probe2 listening	tcp   LISTEN 0      128    172.16.20.254:7      0.0.0.0:*
TESTD probed failed firewall:routes/private->dmz [firewall.routes.from:53:13]	a connection from private to 172.16.20.254 on dmz, port tcp/7, did not get through	from=private	took=2030
```

`atomos test`, hearing the failed line, asks the machine under test for its
side of the same moment on its line, [`network`](#asked-on-its-line): the
rule that counted the packet, how full the connection table is. Both are kept in the machines' consoles with the run.

### A TLS server, audited

Every TLS server a machine runs -- the keys of its clock on 4460, its resolver over TLS on 853 -- is audited from a network it serves by the daemon's own checker
(Q-249), run in the namespace it asks from as `audit-tls <address> <port>
<name> <root|-> <page|bare|nts|dot> <excepted|strict>` -- which server it is,
and whether the project excepts its name, said by the claim that knows, and
never guessed from the port or read on the prober -- a finding a line
and none where it found none; where it reached no server, one line of how
-- `refused` or `silent`, a colon and why -- which the prober fails the
claim with.
What it holds a server to is deliberately narrow:

| Asked | Holds where |
| --- | --- |
| TLS 1.3, in OpenSSL's suites and the groups atomos's clients offer a server of the world's -- `tls::GROUPS`, `SecP384r1MLKEM1024:*X25519MLKEM768`, the highest listed and the middle level's share sent | it is agreed, as OpenSSL alone says -- nothing more is asked of a server that does not speak it |
| The group that key is agreed in, as OpenSSL names the group the session agreed ([decision 0066](../decisions/0066-post-quantum-key-exchange.md) as amended on 2026-12-28; [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md)'s second amendment) | it is the middle level, X25519MLKEM768, for every server -- served with the share it was sent and never asked again; the clock's key exchange among them, OpenSSL's as every other server of atomos's is. A key agreed in another group, or in none, is said so -- `the key is agreed in no group, where X25519MLKEM768 is asked of it` |
| `SecP384r1MLKEM1024:X25519MLKEM768`, the highest asked for with its share | the highest, SecP384r1MLKEM1024, is agreed |
| The middle level listed and a share of X25519 alone sent -- `X25519MLKEM768:*X25519` | the middle level is agreed all the same, after the server asks again for its share, rather than the classical key it was sent |
| X25519 offered alone | it is refused: a server of atomos's agrees no classical key. Where the project's declared exception for the name (`cryptographic_exceptions`, `served:`) lets it in -- `excepted`, as the claim says it: the server reads the exception from its machine's `/etc/atomos/cryptographic-exceptions`, which the prober's is not -- it is agreed, and refusing it is the finding |
| TLS 1.2, 1.1 and 1.0, each offered alone, with OpenSSL's own groups | each is refused: forward secrecy and an AEAD come with 1.3, and no client atomos serves needs less |
| `TLS_AES_128_CCM_8_SHA256` offered alone, with OpenSSL's own groups | it is refused: its tag is eight bytes. The other suites of TLS 1.3 are AEADs with a full tag |
| `ffdhe2048` offered alone | it is refused: it holds 112 bits, where everything else the machine chooses holds 128 |
| The certificate shown | it is for the name, within its lifetime now, of a key of EC with 256 bits or more, RSA with 3072 or more, or Ed25519 or Ed448, and nothing shown with it is signed with SHA-1 or MD5 |
| Its chain, where the prober holds the root | it verifies to that root, for the name |
| A page's headers, for `/`, asked over the connection the handshake met by atomos-http's request writer and read by its one reader of heads (decision 0336) -- the cryptography crate speaks no HTTP | an answer of HTTP/1.1 that says Strict-Transport-Security, with a `max-age` of a year at least |
| `ntske/1`, offered by ALPN at every handshake of the audit where the server is `nts`, as an NTS client meets it | it is agreed (RFC 8915 section 4): a server that agreed no protocol serves no key exchange |
| `dot`, offered by ALPN at every handshake of the audit where the server is `dot`, as a client of DNS over TLS meets it | it is agreed (RFC 7858, the protocol IANA registers for it) |

Not asked, by design: whether a certificate was revoked -- no CA atomos uses
for a machine's server says where to ask, and its certificates live hours or
days; SSL 3 and 2, which Debian's OpenSSL cannot offer; and the keys of the
CA's own chain, which are the CA's choice. Every connection is given ten seconds a step; against a
server that answers, the audit takes well under a second.
An offer that a reset ends before the server says one byte is made again
once the port's ceiling of connections from one address can give one back
(two seconds, one connection at 30 a minute, as tight as the clock's key
exchanges have been held; the audit opens nine), within 30 seconds all told. A reset is no
refusal, of an offer to be refused as little as of one to be met: one that
lasts is a finding naming both causes, the ceiling and the server.

A certificate's horizon (`valid_for`, M3.150) is asked by the same
checker's handshake, run as `horizon [--at=<instant>] <address> <port> <name> <roots>
<seconds>` where the trust was asked -- in the namespace
the prober asks from, or on the machine that asks a `by:` test: TLS 1.2
or 1.3, the chain verified to the roots for the name, and the served
certificate's `notAfter` read from it. It holds where that is `seconds`
from now at least -- or from the instant, in seconds since the Unix epoch,
where one is given -- and prints that end, in seconds since the epoch; it
says `the certificate ends in 12d 4h, within its horizon of 30d` where it
is not. The breaking run asks a prober's horizon first as
[`beyond <id>`](#asked-on-its-line) does, one second past the last instant
it lasts, where the verb must say it does not; then, as the trust is
broken, with its port closed. A `by:` test's horizon is asked by
`ask-certificate` after its trust, on the machine that asks, and is broken
as that is, by its name pointed elsewhere: the verb it runs is the
prober's, whose judgment the breaking run shows failing.

### A page read twice

A plain-HTTP page a claim asks with `GET` or `HEAD` is read twice from the
network it is asked from: by Debian's curl, as a browser there reads it, and
by atomos's one client, `atomos-https` on atomos-http's client machine,
which the daemon runs in the same namespace as
`ask-page <address> <port> <url> <method> <seconds>` -- the page's host
connected to the machine's address, as curl's `--resolve` connects it,
under the policy `atomos_http_agent::policy::PAGES`, no redirect followed, a
content of 16 MiB at most. It prints what it read as the prober has curl
print a page: the content, then its media type and its status on lines of
their own; where it could not ask or read, why, on its standard error after
`ask-page: `. The two must read the same status, the same media type and,
but for a `HEAD` -- whose header curl prints in place of a content -- the
same content: a page read apart fails its claim whichever way it is turned,
saying which of the three parted and never a byte of the content, and so
does one curl reads and atomos's client does not (decision 0405). It is
the differential of atomos's reader of answers against a server outside
atomos -- Debian's nginx in the QEMU project `applied` among them. A page
over TLS is read by curl alone -- no client of atomos's both trusts the
instance's root alone and connects to an address it is handed -- and a
`PUT`, a `POST` and a `DELETE` are asked once, since asking again would
change what they ask. The machine's service hears a page read twice as two
requests, so a coverage run counts its path through them twice
([a service's coverage](#a-services-coverage)).

A page a project's test has a machine ask of another (`http` with `by`) is
asked on that machine by the daemon itself, as
`ask-https <host> <port> <target> <seconds> <status> <text> <turned>` --
the host as the machine's resolver answers it, over HTTPS alone, its
certificate trusted by the machine's store (a test image's `SSL_CERT_DIR`
naming the world's authority beside it, M1.7), by `atomos-https` under the
policy `atomos_http_agent::policy::ASKED_PAGES`, within the test's seconds,
no redirect followed, a content of 16 MiB at most. It holds where the page
is answered with the status and its content holds the text, where one is
given -- or, `turned` 1, where it is answered otherwise -- and prints what
the page was answered with; a page not answered at all fails either way,
saying why on its standard error after `ask-https: `.

A certificate a project's test has a machine ask of another (`tls` with
`by`) is asked on that machine by the daemon itself, as
`ask-certificate [--valid-for=<seconds>] [--untrusted] <host> <port>
<seconds> <roots>` -- OpenSSL's client run on the machine, no namespace
entered, connected to the host as the machine's resolver answers it, naming
it and held to it and to the roots, the bundle every client reads, and the
certificate judged as the prober judges its own `tls`: trusted where the
handshake was established and the leaf it verified carries a DNS name among
its subject alternative names, read from the same handshake's trace
(RFC 9525 section 2); and, with `--valid-for`, held to that horizon by
`horizon` run on the machine too. It holds where the certificate is trusted
-- or, `--untrusted`, where it is served and not trusted -- each command
given the test's seconds; a certificate not served at all fails either way,
saying why on its standard error after `ask-certificate: `.

### An SSH server, audited

Every SSH server a machine runs is audited from each network it answers on
by the daemon's own auditor, run in the namespace it asks from as
`audit-ssh <address> <port>`: a finding a line on its standard output, and
none where it found none; where it reached no server, how, on its one
line of standard output -- `refused`, its connection turned away, or
`silent`, nothing answered it within ten seconds, a colon and why, the
outcome the prober fails the claim with; where it could not audit
otherwise, why, on its standard error after `audit-ssh: `, and a claim fails either way -- as it does where
the auditor did not pass and complained of anything on its standard error,
or could not be run. It opens one connection, says its identification,
`SSH-2.0-atomos_testd`, and reads what the server says to every client
before any key is agreed: its identification and its `SSH_MSG_KEXINIT`
(RFC 4253, sections 4.2 and 7.1), sent in the clear, in which every
algorithm a client could be made to use is named, each way. It agrees
nothing, and closes: it is given ten seconds to connect, and ten more from
then to be heard to the end of the `SSH_MSG_KEXINIT`, however slowly the
server says it. What it reads is
bounded as the RFC bounds it -- a line of 255 bytes, 1,024 lines before the
identification, a first packet of 16 to 35,000 bytes, a multiple of eight
-- and the reader, `atomos_testd::kexinit`, is fuzzed (`read_ssh_offer`).
A server that sends `SSH_MSG_IGNORE` or `SSH_MSG_DEBUG` before its offer,
which the RFC allows and OpenSSH never does, or a line before its
identification longer than the RFC's 255 bytes, is not audited.

What it holds a server to is the cut atomos's own server offers, decided in
[ssh](../modules/ssh.md#the-algorithms-of-the-register) from the
cryptography register -- deliberately narrow, as the TLS checker is:

| Asked | Holds where |
| --- | --- |
| Its identification | it speaks SSH 2.0 alone; `SSH-1.99` speaks SSH 1 beside it |
| Its key exchanges | each is the cut's post-quantum hybrid, `mlkem768x25519-sha256`, so that no session recorded now can be read with a quantum computer later ([decision 0066](../decisions/0066-post-quantum-key-exchange.md); D-20261227-1555-8); `ext-info-s` (RFC 8308) and the strict marker below are no key exchange and pass |
| `kex-strict-s-v00@openssh.com` | it is offered: the key exchange is held strict, OpenSSH's answer to the Terrapin attack (CVE-2023-48795) |
| Its host keys | each is Ed25519 (RFC 8709), `ssh-ed25519` or its certificate `ssh-ed25519-cert-v01@openssh.com`: the one host key atomos makes (Q-128) |
| Its ciphers, each way | each is `aes256-gcm@openssh.com` |
| Its MACs, each way | each is `hmac-sha2-512-etm@openssh.com` |
| Its compression, each way | it is `none`: zlib in the server is more code a client can feed |

A list with nothing in it is a finding of its own -- `(key) none is
offered` -- and so is any name the cut does not name, however safe it is
elsewhere: `(enc) aes256-ctr: outside the cut, aes256-gcm@openssh.com`.
The cut is the prober's own data (`crates/atomos-testd/data/ssh-*`),
compiled in, since the prober depends on none of the build's crates; a
test of the daemon's holds each list to the line the build writes into
`sshd_config` (atomos-config's `SSH_POLICY`).

How a server identifies itself is asked apart, by `identify-ssh <address>
<port>` (the claim `ssh-identified`): over the same one connection the
auditor makes, it prints the server's identification on its standard
output where it names the software alone, and fails, a line for each,
where it names Debian in any case or a package's revision as well --
Debian's `+deb<release>u<update>`, or a word after the software with a part
after a `-` that begins with a digit, as `Debian-7+deb13u4` and
`Ubuntu-3ubuntu13` say it; where it could not hear the server, why, after
`identify-ssh: `. The software and its version stay: they are the
protocol's (RFC 4253, section 4.2). The prober then waits as after an
audit.

Not asked by the audit, by design: the software a server names, which `ssh-audit` held to
its list of known vulnerabilities by version -- what an image ships is its
build's to answer, and a version says nothing of what was patched into it
-- and the host key itself, which a server shows only once a key is agreed:
a kind outside the cut is found by its name. Against a server that
answers, the audit takes a few milliseconds. The prober then waits until
the client's share of the server's connection limit is given back
([`ssh_limit`](../../crates/atomos-cli/tests/ssh_limit.rs)).

It replaced `ssh-audit` (roadmap M4.182, 2026-12-25), which kept Python in
the prober and with it, by Python's dependency on `dpkg`, the package
tooling every other image goes without
([decision 0064](../decisions/0064-the-package-free-image.md)). `ssh-audit`
stays the oracle the auditor is held to in the mechanism stage: of three
servers' openings -- atomos's cut, Debian's OpenSSH as it ships, and one
that offers what nobody should -- read by both, every algorithm `ssh-audit`
fails or warns about the auditor finds too, and of atomos's neither finds
anything.

### The world's resolvers

Wherever the prober is the machine's way out, the resolvers the world file's
`resolver` lines name answer at their own addresses -- on the first way out
it hands the machine an address on or stands beyond its provider on, or,
where it does neither on any, on the first it stands at the router of beside
a fixed address (Q-275), where what the machine sends anywhere else arrives;
its clocks and pages answer on each such side. The prober adds each to
the loopback of the namespace once and runs itself there, `serve-dns
[--certificate=<certificate> --key=<key>] <address> <zone>`, answering from [the world's
zone](#as-the-prober) as a resolver of the world answers -- over UDP on port
53; over TCP there too (RFC 7766), where an answer too long for a datagram
sends a client; and, where any line has the resolver prove a name, over TLS
on port 853 (RFC 7858) -- what a machine asks Quad9 with since its resolvers
prove their names by default (`dns.tls_name`, or following from resolvers
atomos knows). One answer serves every transport; on a stream each message
is after its two octets of length (RFC 1035, 4.2.2), a client's messages are
answered in the order they came and whole up to the 65535 octets a length
says, and a connection that says nothing for ten seconds is closed. Over
UDP an answer is as long as the client takes, at most the 1232 octets that
fit without fragments. The TLS is atomos's own server's
(`atomos_cryptography::tls::Server`, decision 0074): TLS 1.3 alone, in a
hybrid group, under a 256-bit suite -- which the machine's Unbound, held to
the cryptography standard's client, agrees. `gone dns` takes all three away,
and `back dns` gives them back.

It serves with the certificate [the world's clock](#the-worlds-clock) is
served with, which `atomos test` makes for the names the resolvers prove as
well -- `dns.quad9.net` beside the time servers -- and places none of them in
the zone: a resolver is asked at its address, and never looked up by its
name. A test image whose machine asks over TLS trusts the world's authority
twice, beside every authority the machine trusts: its Unbound, told
`tls-system-cert: yes` in the file of the test's own it reads last, beside
the world's key, so that it asks OpenSSL's default places as well as the
bundle the image names, and `SSL_CERT_DIR` in a drop-in of the test's over
its unit, which puts the authority's directory among them; and the daemon,
whose `dns:reaches` asks the resolver with `dig +tls +tls-ca`, in the same
drop-in over its own unit as for [the world's pages](#the-worlds-pages). An
image that ships trusts none of it. An oracle stands the whole of it up in a
namespace -- the daemon at both of Quad9's addresses, Unbound on the
module's configuration with the test's layer, the claim and its breaker --
and finds every answer authenticated, the forgery refused, and, not told the
authority, no answer believed (`crates/atomos-testd/tests/resolvers.rs`).

### The world's clock

The prober is the world's clock as well (Q-150): wherever it is the machine's
way out — on each network it hands the machine an address on, and beyond each
provider the machine dials — the time servers the world file's `clock` lines
name answer at their addresses, over NTS. A server named by its name stands
where the zone puts it: atomos's nine where they stand in the real world
(`ptbtime1.ptb.de` at `192.53.103.108`, `ptbtime4.ptb.de` at
`194.94.95.123`, `sth1.nts.netnod.se` at `194.58.207.69`,
`gbg1.nts.netnod.se` at `192.36.133.209`, `bevtime1.metrologie.at` at
`178.189.127.148`, `bevtime2.metrologie.at` at `178.189.127.149`,
`ntppool3.time.nl` at `145.102.0.156`, `ntppool4.time.nl` at
`145.102.0.154`, `time.cloudflare.com` at `162.159.200.1`, one of its
two), any other in the upper half of
RFC 2544's range for testing networks, from `198.19.0.1` on -- not in a
TEST-NET of the documentation's, whose addresses a machine's resolver
refuses as a rebinding; one named by its address at that address. The prober adds
each to the loopback of the namespace.

**The world's time servers are atomos's own**: `atomos-time serve`, the
program a router serves its networks' clock with ([`time`](../modules/time.md#the-server)),
run as a router runs it -- its sockets bound by systemd, its certificate
and key systemd's credentials. The daemon starts it in each namespace as a
transient service of systemd's with a transient socket, `systemd-run
--unit=atomos-world-clock-<namespace> --collect`, both in the namespace
(`NetworkNamespacePath=/run/netns/<namespace>` on the socket and on the
service, systemd.exec(5)): a datagram socket on 123 and a stream socket on
4460 for each address it serves (`ListenDatagram=`, `ListenStream=`), the
world's certificate and key as `nts.pem` and `nts.key`
(`LoadCredential=`), a user of the moment (`DynamicUser=yes`), and what it
says on the journal and the prober's console. It serves the record the
daemon writes for it, `atomos-time serve /run/atomos-probe/clock/status`,
in the time service's own form (`atomos_time_record`): synchronised, at
stratum 1, the reference ID the kind of the true clock (`QEMU` on the
virtual clock, `PHC` on the real one), a root delay of nought and a root
dispersion of 10 ms -- the bound the daemon keeps the prober's clock to --
updated at each setting, no leap second ahead. So the world's servers
answer at stratum 1, and a router that follows them answers its own
networks at stratum 2. No test asks another implementation of NTS: every
test of a machine's clock tests this server too.

On the real clock it listens at the servers' addresses itself. On the
virtual clock it listens at `127.0.0.123` alone, behind the daemon run again
as `serve-time`, which answers at every address of the world's time servers
in the namespace: it hands each time request on once the world's clock is
set, below, and each key exchange on 4460 as it is, and hands the answers
back. A request the world's clock could not be set for is left unanswered,
as a lost one, and said why on the prober's console: answered, it would
carry a time no world keeps.

**The world keeps the machine's clock** (decision 0132). The prober runs no
keeper of its own clock: the daemon stops its time service
(`atomos-time.service`, `atomos-time-steer.socket` and
`atomos-time-steer.service`), which would steer the clock as well, and
holds the prober's clock to a true clock itself, one way on either clock:
it steps it by how far the true clock is ahead of it, read against it,
at every time request `serve-time` hands on and every second besides
(`clock_adjtime(2)`'s `ADJ_SETOFFSET`) -- a length, which the kernel adds
to the clock as it is when the step is made, never a time read before, so
that a prober held off its processor after that reading is not left
behind by the hold (inferred, and not reproduced, to be the cause of the
clocked tests' step a poll late with 21 machines on a host, 2026-12-28;
M5.276) -- marks the kernel's clock
synchronised (`clock_adjtime(2)`: its status rewritten empty -- unsynchronised
no more, no leap second, its own discipline off -- no frequency correction,
its errors 10 ms), and writes the record anew. Which clock is true is the one thing that differs:

- **On the real clock**, the hypervisor's, `/dev/ptp_kvm`, read by the
  daemon's own reader (`PTP_SYS_OFFSET`, which every PTP clock answers, the
  narrowest of five readings taken: a window of microseconds, far inside
  the 10 ms the clock is kept to), each against the prober's clock in the
  one call: the host's, which the machine's follows too, its step whole
  however long the prober is held. Between two steps the prober's clock
  runs at the hypervisor's pace, and a flood's span is read off the
  prober's monotonic clock. The world serves the host's time from the
  daemon's first step on, with no keeper of the prober's to converge
  first.
- **On the virtual clock** no clock outside the machine keeps pace with its
  own, which leaps to its next timer whenever it idles and runs at its
  instructions' pace while it works
  ([measurement 0108](../measurements/0108-a-clock-no-world-keeps.md)): a
  claim judged against one is judged by the moment it is asked. There the
  world keeps the machine's time: the prober has a second port,
  `de.ts13.atomos.clock`, on which it asks `now` and a number, and `atomos test`
  answers the number and the nanoseconds since the Unix epoch -- a late
  answer to a question given up on is passed over by its number -- the
  host's wall clock less how far the machine's clock is behind it, as QEMU
  accounts for it (`x-query-jit`, its `Host - Guest clock`), which is the
  host's time when the machine started and the machine's own since -- or
  `!` and why it has none. The world's time servers serve the machine's
  time to the millisecond the harness reads it at, and whatever else the
  prober judges by its clock -- a certificate's dates, a signature's time --
  is behind the machine's by at most what the machine's clock runs in a
  second of the host's, under a second where it works and up to a minute
  where it idles
  ([measurement 0120](../measurements/0120-the-world-keeps-the-machine-s-clock.md)).
  The answer is read against the prober's clock as it comes, so the step
  mends a hold after that reading alone: a hold between the answer's coming
  and the reading still leaves the clock behind by it, as how late the
  answer came does (the harness's query of QEMU, up to 325 ms in
  measurement 0120).

On either, the time it steps to, records and answers is the true time moved by
the world file's `offset`, where a test hands one: one reading, so that the
prober's clock and the world's time servers never disagree.

The daemon keeps that clock and answers it at `/run/atomos-probe/time.sock`,
to itself run again in a namespace. A world that serves time on a prober
with no true clock -- neither the harness's port nor the hypervisor's clock
-- is refused, as its servers would serve a clock up to a second off; a
prober with neither, where the world serves no time, keeps its own clock as
every machine does.

It serves with a certificate `atomos test` makes for the run: every server's
name, or its address as an IP address, signed by the test world's authority —
Ed25519, from a seed in atomos's source as the zone's key is, and so the same
certificate at every run, its digest held by a test. The prober is handed the
certificate and its key as one more file, `clock`. A test image's time
service trusts the authority beside every authority the machine trusts, by
a drop-in of the test's over its unit,
`/etc/systemd/system/atomos-time.service.d/95-atomos-test-world.conf`, whose
`SSL_CERT_DIR` names `/usr/lib/atomos/test-world`, where the image carries
the authority, beside `/etc/ssl/certs` -- as for every other program of
atomos's that asks the world over TLS. An image that ships trusts none of
it. A time server on a network the machine runs is that network's, and the
prober does not stand for it there.

### The world's provider of the domain

Where the machine keeps its domain (`dyndns`, Q-135), the prober is the
provider too, on the side of the machine's way out, where it hands the machine
its address or stands beyond its provider -- the address the world sees the
machine at, which a provider keeps and would not keep a private one. A
network the internet reaches into that the prober hands an address by DHCP gets one of RFC 2544's
range for testing networks for it, `198.18.0.10`, the prober at `198.18.0.1`:
an internet provider's network, which nothing on the internet routes.

`atomos test` hands it the provider's terms as one more file, `provider`,
made from the world file's `dyndns` line and the secret the test's copy of
the vault holds for the entry it names (Q-170) -- a line each, the fields
apart by tabs:

```
domain	office.example.com
serve	update	ns1.example.net	853
rfc2136	example.com	office-update.example.net	<the key, hex>	ns1.example.net
```

`serve` names each place it is asked at, `update` or `address`, a host and a
port; the update is either `dyndns2`, its path and the `Authorization`
header's value the account sends -- `Basic` and the account and password,
base64 -- or `rfc2136`, the zone -- the domain's parent, or the domain
itself under a top-level one -- the key's name, its secret in hex and the
zone's primary. A host named by its name stands where the zone puts it, in
`198.19.0.0/16` as the world's time servers do, on the namespace's loopback; the
world's certificate names it as it names them.

- **Every place is asked over TLS**, and the program is told the world's
  authority for it whichever way it keeps the domain: a test image, in a
  drop-in of its own over the program's unit, `SSL_CERT_DIR`, beside every
  authority the machine trusts; an image that ships trusts none of it
  (Q-169).
- **dyndns2's update and `address_from`** are HTTPS: the daemon,
  `serve-provider [--address] <address:port> <directory>`, holds the TLS itself, with the certificate the world's
  clock is served with, as every server of atomos's speaks it to the outside
  -- the highest key exchange or the middle one, TLS 1.3 alone
  (D-20261227-1555-8) -- so a machine's client reaches it without a declared
  exception; each connection carries one request; `--address` where the provider says
  where a machine asks from. The update is taken from the account alone, answered as Dyn's
  Remote Access API documents -- `good`, `nochg`, `badauth` (and 401),
  `nohost`, `notfqdn`, `dnserr` -- and without `myip`, the address it came
  from. `address_from`'s answer is the address it was asked from.
- **RFC 2136** is the daemon again, `serve-update`, the zone's primary server
  over DNS over TLS alone (RFC 7858), holding the TLS itself under the
  certificate the world's clock is served with: a client that asks it in the
  clear is told nothing. It answers the zone's SOA for whoever finds the zone,
  the domain's address for whoever asks it, and an update signed with the key,
  its MAC computed by OpenSSL, which the daemon links for its TLS checker. An
  update of the domain's A records is taken; one of another name is REFUSED, one
  with prerequisites NOTIMP, one unsigned REFUSED, one signed with another key
  NOTAUTH with BADSIG or BADKEY, and one signed outside five minutes of its
  clock BADTIME. A message signed with the key is answered signed, as nsupdate
  believes no other answer.

What it was told it keeps in one file, the domain's addresses a line each,
which `kept` asks -- for fifteen seconds, as a program that just started is
still learning its address and keeping it. BIND's `nsupdate` and `dig`, and
atomos-dyndns's own clients, hold both servers to what they are
(`crates/atomos-testd/tests/provider.rs`).

### The world's pages

A page a test of the project asks a machine for over HTTPS (M1.7, `http`
with `machine` naming the machine that asks) is out in the world, and the prober stands
for its server, on every side it is the world on -- beyond the router a desk
goes out by too -- at the address the world's zone gives its host, in
`198.19.0.0/16` as the world's time servers stand, or the one it is written
as. The daemon, `serve-page`, holds the TLS itself, as `serve-provider`
does, with the certificate the world's clock is served with, which `atomos
test` makes for the page's host as it makes it for theirs, one listener for
every address and port; it answers each request with the page its request
line and its `Host` name, from the world file's `page` lines the prober wrote for it, with the
status the test asks for and the text it is to hold -- and 404 for anything
else. What is asked is then the machine's way to the page: its resolver, its
route out and its client's TLS. A page turned round is not served, and its
name is not in the world: nothing answers it so.

The claim's client trusts what OpenSSL trusts by default -- on Debian the
bundle of the machine's roots, which the default file is a link to, and the
directory beside it, which `SSL_CERT_DIR` names instead. A test image
whose world serves a page is told the world's authority in a drop-in of its
own over the daemon's unit, `SSL_CERT_DIR`, beside every authority the
machine trusts, as `atomos-dyndns` is told it for the world's provider; an
image that ships trusts none of it.

### The world's threat feeds

A machine that asks resolvers upstream fetches DNS threat feeds
([`threats`](../modules/threats.md), decision 0089) from their publishers'
hosts over HTTPS, and in a test the world is those hosts: each `feed` line
becomes a page of the world's, at the feed's host and path -- abuse.ch's key
in the path where the feed needs one, as the test's copy of the vault holds
it -- answering the world's list in the feed's format. Every list names one
thing, `listed.example`, by its name or by the address the world's zone
answers it with, `192.88.99.66`; the fetcher adds the feed's canary to what
it keeps. The project's TAXII 2.1 collection is served at its URL, one page
of two indicators, which the world asks no credentials for: the address,
and a name of its own, `collected.example`, which the world answers nothing
for. Unbound applies a name's trigger before an answer's, whichever zone
each is in, and a collection that listed `listed.example` by its name would
refuse it before Feodo Tracker's address could. The fetcher is told the world's authority as the daemon is for the
pages, in a drop-in of the test's own over its unit. A neighbour's feeds
that need no key are served beside the image's own; one that needs a key is
not, as its vault is not the test's to open.

### The world's receiver of the journal

A machine that ships its journal ([`telemetry`](../modules/telemetry.md),
roadmap M7.5) sends it to the receiver its project names, which nothing of
the prober's stands for: the acceptance test of the shipper stands up a
receiver of its own on the host, certified by the world's authority for the
address the guest reaches it at, and asking the machine for the certificate
its project's CA issued it. The shipper is told the world's authority as the
daemon is for the pages, in a drop-in of the test's own over its unit -- and
so is the shipper of its metrics where it ships them (roadmap M7.2); a
machine that ships nothing is told nothing.

### The backup hub of the machine

A machine a backup hub pulls (Q-454, [`backup`](../modules/backup.md)) is
tested with its hub booted beside it, as every other machine of its project
is, and a hub is tested with the machines it pulls booted beside it: nothing
stands for the hub. Its pull, its receiving account, its holds,
its thinning and its endpoint are the ones it ships with, on its own ZFS, and
its keys are its own vault's, which its project's test opens with the
passphrase the hub's build had.

A hub pulls on its own clock, once a day by its timer, and the machine's
`backup:restorable` and `backup:moment` ask what the hub holds of the moment
they just snapshotted the pool at: each fetches again, a few seconds apart,
until the hub holds that moment -- or one taken after it, as the names of
the two say, since the pool's own timer may have taken one since -- for four
minutes at most by the machine's clock (`HUB_CATCHES_UP`); a fetch that
finds nothing to fetch yet ends `NOTHING_TO_FETCH` (75) and is fetched
again, and one refused fails the claim at once.

A test does not wait a day for the timer: the hub has a line to its daemon,
and `atomos test` says `ask backup:pulled/<machine>` on it again and again
while the machine is tested, which starts the hub's own unit to pull the
machine. Where the machine under test is itself the hub of machines booted
beside it, each of those is asked of it in turn, on the machine's own line,
and each of those has a line of its own, while it says its round in its
transcript as every machine does ([its transcript](#its-transcript)).

One ask is under way at a time, and only while the hub's daemon reads its
line: the next is said five seconds after the last was answered, never
before. Asks said while the daemon still answers its own claims would queue
up on the line and start the pull back to back once it reads them, into
systemd's start limit (five starts in ten seconds, systemd's own for a unit
that sets none, as the pull does); an ask at a time starts it at most once
in five seconds. A hub beside the machine is asked once it has said its
round's summary, within the ten minutes a run gives a machine's round.

The machine under test shares its line with the run -- QEMU's port takes
one connection -- which lends it to the pulls once it has read the
machine's round, and takes it back, for good, once the prober and the
operators' tests are done with it and each machine beside it that it pulls
has said its own round's summary -- whose `backup:` claims wait for what
the pulls bring -- with a prober or without one, within the ten minutes a
run gives a round, in a step of its own, "Wait for the rounds of the
machines it pulls", where it pulls any. A summary said counts, whatever the
machine does after it. The run takes the line back before then at its own
next word on the line, its cables, its reset button, its pause or how it has
the machine reboot, waiting for the one ask under way to be answered first,
within an answer's ten minutes; a word said before the line was ever lent
takes nothing from the pulls. As the run stops the machine, having failed
meanwhile, it takes the line back at once, the ask under way given up, so
that the run's failure is said alone, not a pull's that saw the machine
stop. Nothing the run asks waits behind more than the one pull under way,
no pull's answer stands in what the run reads as its own, and nothing is
asked of a machine the run disturbs or restarts. A machine beside it that
stops or halts, or has not said its summary when those ten minutes are
over, fails the run, named as the run names its own machine's stop: how
QEMU ended and what it said last, or the kernel's halt. The machine under
test has no time of its own to read its line: the asking ends with the
run's own waits.

An ask is answered by the hub's `TESTD ok backup:pulled/<machine> [...]`,
or `TESTD failed` and why, in its transcript, within the ten minutes the run
gives an answer on a line; a hub that does not answer by then, or does not
read its line in its time, ends the asking, and the run fails saying so,
beside what the machine itself failed. Every hub is watched all along as
the machine under test is, each wait ended by what it waits for -- a
record in the hub's transcript, a line of its console, its QEMU's end, the
run's word that it lent or took back its line, the test's end -- or by its
bound, never by a look again after a pause: a passphrase a hub's vault
asks for at its console (`unlock: passphrase` or `tpm`) is typed, before
its line takes an ask as after; a line that cannot take an ask -- it does
not connect, or it broke -- or a transcript that does not read ends the
asking, and the run fails saying so; and a hub that stops, or halts as a
failed unit's `FailureAction=halt` halts it, ends the asking at once, and
the run fails saying so. Once the machine's boot is over, nothing more is
asked, and no answer is waited for.

A hub that hands an older snapshot back under a newer name -- `backup:moment`'s
breaker -- is made where the machine's snapshots are, since the breaking run
breaks the machine under test: each new snapshot replaced, as soon as it is
taken, by the oldest under its name, and every snapshot and bookmark between
destroyed but the oldest's bookmark, the machine's endpoint stopped from
before the snapshot to after the replay, so that no pull takes the new
snapshot first. The hub holds nothing to go on from, pulls what is left
whole as a generation of its own, and holds and lists it as the newest -- as
a hub that renamed an older snapshot would.

### What its pools hold

After each summary -- of a round, and of the breaking run -- a machine with
ZFS says on its console what its pools hold, a line each: `ZFS after <the
round or the breaking run>`, then `ZFS list` and every dataset, snapshot and
bookmark by its name, GUID, the transaction group it was made in and how
many holds it has (`zfs list -H -p -t all -o name,guid,createtxg,userrefs`),
and `ZFS holds` and every hold on a snapshot by its tag and time (`zfs holds
-H -p`), asked of the snapshots that listing says are held alone: an
unheld snapshot destroyed in between -- the thinning destroys only those --
never fails the listing of the rest. A listing that could not be read is
said with why. The
daemon's own tests look for a device no machine has, so that they never list
the pools of the host they run on. Nothing parses these lines: they are
evidence. A
run that failed keeps each machine's serial line, its journal on it, so
that what a backup was -- which generation a hub received, which snapshot
held it, which GUID a rename carried -- is read from the run itself, of
both machines, rather than guessed (Q-454). A machine without ZFS says
nothing of it.

### Its journal, as it is written

Two channels carry a test machine's journal to its harness, each for what
the other cannot carry. Its console -- the first serial line, or the
harness's line where its console is its screen, to which journald forwards
by `TTYPath=` (REQ-TESTIMAGE-14) -- carries the text the harness waits on,
beside the kernel's log, from a boot's first moment; a line there can be
torn by the kernel's, which writes the same line, and it ends with
journald. The port below carries every entry whole, with its fields, from
the boot's first entry to the stop's last, one writer's and no console's:
the stops are judged from it ([its stops](#its-stops)), and what the
machine refused (`atomos_testkit`'s `refused_nothing_in_the_journal`),
which fails where a boot's copy does not begin with the kernel's banner --
the console fills nothing in.

A machine whose harness gives it the port `de.ts13.atomos.journal` -- every
machine `atomos test` and the acceptance tests' harness start -- hands its
journal out on it as journald takes it. The test's layer carries a drop-in
of journald's,

```
[Journal]
ForwardToSocket=/run/atomos-test-journal.socket
```

by which journald hands every entry it takes, as it takes it, in its
export format -- every field of every entry, the ones the console's
forwarded lines leave out (`_PID`, `_SYSTEMD_UNIT`, `JOB_ID`, a message's
priority below `info`), the fields journald adds of the process and the
boot, and last each entry's time and its time since the boot, an empty line
after them -- to the socket of `atomos-test-journal.socket`; and a udev rule
that, as the port appears, starts that socket, bound to the port's device,
root's alone. An instance of `atomos-test-journal@.service` takes journald's
connection as its standard input and hands it onto the port,
`/dev/virtio-ports/de.ts13.atomos.journal`, its standard output: the test
daemon's `hand-journal` (`crates/atomos-testd/src/handed.rs`, row
8d6b2bf092), which writes the boot's entries journald forwarded to no one
before the first it forwards, and then every entry as it comes, each in
journald's forwarded form. Outside, QEMU appends what arrives to a file of the machine's
own, `journal.export` in its workspace (the harness's) or
`<machine>.journal.export` beside its console (`atomos test`'s), from its
every start: the file holds what the machine wrote up to the moment it,
QEMU or the test stopped, however that was -- a machine that hung, a test
that panicked, a run that was stopped or lost its machine. A port whose
end is a file is always taken from. A QEMU test reads it while the
machine runs only for what came before -- what its start said at
`warning` or worse (`Machine::journal`, roadmap M22.420): up to the
daemon's first line, or a desktop's up to the read, after its session's
units run --, read by the journal's one reader of the format
(`atomos_journal_export::forwarded`).

The harness gives this port and the daemon's ([its transcript](#its-transcript))
by one way: each a file in the machine's workspace that QEMU appends to,
where a test names no end of its own, and each read from where that file
ended as the machine started, since every machine of a workspace appends to
the same file (the test kit's `qemu::appended`). What travels on each stays
apart: its own writer on the machine -- journald's copier here, the daemon
there -- and its own reader, journald's export format
(`atomos_journal_export::forwarded`) and the transcript's records.

journald forwards an entry only where it can connect, and never waits for a
socket that is not there: it forwards a boot's entries from the moment the
socket listens, after udev has given the port its name, and what it took
before that it forwarded to no one and says nothing of (systemd 257,
`journald-socket.c`). So the copier reads the first entry journald
forwards, then the boot's journal as `journalctl` exports it, matched by
the boot's id that entry names -- journald writes an entry to its file as
soon as it has forwarded it, so a read finds it, three reads at most --,
and hands over every entry that stands there before that first one, each
once, then the first and the rest of the stream: the boot whole, without
a gap or an entry twice. journald started again in the boot connects
anew -- refused while the last connection's copier still runs, one
connection at a time --, and as a connection ends its copier keeps the
last entry it handed over in `/run/atomos-test-journal`, which a boot
begins empty: the next hands over what stands after that one, not the
boot from its first entry again. Where its journal holds no such first entry,
nothing but an entry of the copier's own is handed over before it, as
where it is handed over in part (below). The console is never the way the head is
filled in. journald holds nothing open on a file
system for it, and neither the socket, the copier nor the test's slices --
`atomos.slice` and `atomos-test.slice`, laid without systemd's default
dependencies -- are stopped by a stop of the machine: the hand-over runs
until the stop's last unit has ended, the unmounts and the target the stop
ends in included, as it does through a start in which the journal never
reaches a file system of its own, the first start of a machine whose
journal is kept on its pool. Setup's stand-in, whose reboot ends a first
start, waits for the socket to listen. The copier runs as root without
capabilities or a network, in a PID namespace of its own, and named
`@atomos-test-journal`: systemd-shutdown, which ends every process left at
the machine's last moment, spares a process of root's whose name begins
with `@` (systemd's "Storage Daemons for the Root File System"), so the
copier copies on while journald -- which drains what it was given before it
ends -- writes, until journald closes the connection or the machine ends;
ended with the rest, it lost the stop's last entries. It runs under
§12's baseline but for `ProcSubset=pid`, which hides the boot's id
`journalctl` reads for itself (the coordinator, 2026-12-27); it sees no
other process all the same (`ProtectProc=invisible`). Its `/tmp` is a file
system of its own that waits for no mount (`PrivateTmp=disconnected`), in
the test's slice, out of the out-of-memory killer's reach -- journald waits
for the connection it writes to --, and a shipped image carries neither the
drop-in, the rule, the socket nor the unit. The socket is bound to the
port's device: a machine without the port listens on nothing, and no
target's link wants the socket -- the rule starts it, and Setup's stand-in
asks for it by a `Wants=` of its own, whose start there would wait for the
device as long as systemd waits for one; every machine a test image runs on
is given the port.

A boot's journal is as long as the boot, and the copier runs beside the
attacks on the machine's memory, so it holds one entry back at a time (row
d16b2c2768): a read that finds the first entry writes nothing, and the
journal is read once more, each entry written as soon as the next has come,
so that one cut short is never written as whole. A read that breaks off is
gone on with from the last entry written, three reads at most, and ends at
any entry of the boot later than the first forwarded, which the stream
holds. What was written is compared with what the read before passed, by
the count of the entries and a digest of them. Where they differ -- a file
vacuumed, renamed or left out between the two --, or no read came to the
first entry, the copier writes an entry of its own where the stream begins
(`atomos_test_world::JOURNAL_LACKS`, a `_TRANSPORT` no process can give an
entry), says so on the kernel's log and fails; and the harness's judge
fails on that entry, whatever the copy begins with.

Every stop of the machine is judged from it as a start is from the
console ([its stops](#its-stops)).

A test that fails keeps every machine's journal in its record, every
secret withheld ([the CI's](../ci.md#where-a-qemu-tests-time-went)); a
test that passes keeps none.

### Its stops

A machine's stop is judged as its start is, from the journal it handed
out (`atomos_testkit::stops`), by the identities systemd gives its own
messages (`MESSAGE_ID`) and the job each names (`JOB_ID`, `JOB_TYPE`,
`JOB_RESULT`), never by their words. systemd stops a machine by one
transaction, anchored on the start of the target the stop ends in --
`reboot.target`, `poweroff.target`, `halt.target`, `kexec.target` or
`soft-reboot.target` --, which it says it reached once the stop's last
unit has ended: a boot whose journal holds that is a boot that stopped,
there its stop ends -- what a soft reboot starts after it, in the same
boot, is a start of its own, whose stop is the next --, and every job
numbered from the anchor's on is the stop's transaction's or made while it
ran; a start made in the stop by such a job is not judged, its number not
telling the stop's own from one asked of it. journald's last entries may still never reach the port -- the
machine may end before the copier wrote them --, so a boot that reached
`final.target`, which only
a stop reaches, stopped all the same: its stop is judged up to its last
entry handed over, anchored on the lowest job of the chain its final
target requires (its service, `shutdown.target`, `umount.target`,
`final.target`), which the transaction numbers first. After the stop's
first entry, nothing may fail -- no unit
enter its failed state (`SD_MESSAGE_UNIT_FAILURE_RESULT`), no job end
otherwise than done, cancelled or skipped -- and no start queued before
the stop be made in it (a start job numbered below the anchor,
`SD_MESSAGE_UNIT_STARTING` or `SD_MESSAGE_UNIT_STARTED`): the stop's
transaction cancels every start of a unit that conflicts with it, and one
it did not cancel runs with the machine half stopped, as the pool's import
once ran after the ESP was unmounted. A unit of the early boot that a
package lays without systemd's default dependencies is stopped with the
machine by a drop-in of the module that owns it, `Conflicts=` and
`Before=shutdown.target` as atomos's own early units have them
(`15-atomos-stopped.conf`; the hardening module's for
`systemd-bootctl.socket` and `systemd-sysext.socket`, the keyboard
module's for `console-setup.service` and `keyboard-setup.service`), so
that a stop cancels its start where it is still to come.

What the stop cut short is said apart by its unit, on the test's own
output, and is no finding. It is a unit a job of the stop stops, and
either its own signal ended a process of it -- `SIGTERM`, or `SIGKILL`, as
the process's exit says (`SD_MESSAGE_UNIT_PROCESS_EXIT`) -- and it failed
with the result `signal` (a oneshot's start under way, or a unit of root's
in a PID namespace of its own), or its start was under way as the stop
began and its stop job failed (a mount still mounting). Such a unit stands
as failed, never as a success, and its next start does its work again
(measurement 0358). These are named by that rule, not by each claim: a
claim says what a machine holds while it runs, and a stop's failures are
systemd's, of whichever unit the stop came upon (the coordinator's
ruling, 2026-12-29). A unit cut short in its start is said with the time
its start had been under way, from its job's start to its failure by
journald's times since the boot, so that a slow one of atomos's own is
seen -- every such unit, whatever its name, a pool's dataset's mount among
them; no verdict is made on it.

A stop is judged only where it was read whole: the hand-over's own start,
or its copier's, a job older than the stop, said before any entry of the
stop's. The acceptance tests' `nothing_failed_to_start` holds every stop
the journal holds up to then to this, and the machine's own part of the
journal -- from where the workspace's file ended as it started -- to hold
at least as many stops as its console shows ended (the kernel's
`reboot: Restarting system`, `reboot: Power down`, `reboot: System
halted`; `atomos_testkit::stops::every_stop_handed_over`): a journal cut
before a start's end is said cut, never judged as one in which nothing
went wrong. Its last start alone is read where a test reads the journal
of a machine still running, which its own part holds after every stop its
console shows ended (`atomos_testkit::stops::last_start`). A test that powers its machine off at its end judges that last
stop once the machine has stopped (`powered_off_and_judged`,
`powered_off_at_once`), unless the machine also restarted by no stop of
systemd's -- `atomos-init`'s, of a version on trial that failed --, whose
console then shows more stops than any journal holds. The journal judged is the workspace's: QEMU appends
every machine started in it to the one file, so the stops of a machine
whose own were not judged are judged with the next machine's of its
workspace; each machine's own part alone is counted against its console.

### A line made to warn

Handed the system credential `atomos.warned`, the daemon says what it
holds, trimmed, in the journal at `warning` as it begins -- before its
first line, `TESTD early-tasks`, and so inside the window a router's and a
server's start is read in -- as the message `testd-warned-as-handed`. It
is the breaker of the claim that a start says at `warning` only what its
list names (roadmap M22.420): the desktop's, the router's and the pooled
server's QEMU tests hand it at every start they hold to that claim, which
holds only where that line is the one said and listed nowhere -- the claim
shown failing on the machine, naming the line, in every start it judges.
`atomos test` hands it to the machine under test where it is told the
line with `--warn` (a development option), at every boot of the run --
so that a test that boots its machine through `atomos test` holds a
start to that claim too: the pooled router's start after its reboot
(`pools::a_router_on_a_pool_keeps_its_leases_and_its_threat_zones_through_a_reboot`).
A machine handed nothing says nothing, and `atomos test` told no line
hands it to none.

### What its sockets are
After each summary -- of a round, and of the breaking run -- the daemon says
on the serial line every socket of the machine and every name owned on its
system bus, a line each, after `SOCKET after <the round or the breaking
run>` (roadmap M3.170): what the machine held, kept
in every run's capture whether its claims held or not. It writes them to
the serial line the harness reads itself -- the first serial port
(`/dev/ttyS0`) where the kernel's command line names it a console, a virtual
machine's, and else the second (`/dev/ttyS1`), which a test image names for
the harness (`atomos_image_names::harness_tty`) -- not to its own console,
so that a machine whose console is a screen -- a kiosk's -- says them where
the harness reads them;
where the line cannot be written, why is said on the daemon's console and
journal. A serial console loses what it loses a block at a time: each line
is one record, written by a write of its own, and at most 1024 bytes -- a
longer one is cut and ends in `[cut]` --, so that a lost block is at most
a few records, and another writer's line falls between two. It reads, at one
moment: every socket of the machine's network namespace by the kernel's
sockets' diagnostics on atomos-netlink's one netlink layer (decision 0312)
-- TCP, UDP and raw sockets of IPv4 and IPv6, Unix and packet sockets, in
every state --; the control groups by their directories' inodes; the
processes that hold each socket, by their descriptors; the listen list of
every socket unit (`systemctl show --property=Listen`); the names owned on
the system bus and their owners' processes (`busctl list --acquired`); the
machine's links and addresses; the ephemeral ports' range. The groups and
the processes are read again after the rest, and a socket is held by
whoever held it at either reading, so that what started meanwhile is not
taken for no one's.
**Who owns a socket**, by these rules alone, never by a list of names:
1. An internet or raw socket is the unit's whose control group the kernel
   says it was made in (`INET_DIAG_CGROUP_ID`), while that group is there.
   A socket the kernel makes for an interface and no process holds is made
   in the group of whatever asked the kernel for it -- NFS's server, a
   VXLAN's configurer -- and is so attributed; but a UDP socket no process
   holds at the port of a `WireGuard` access or link the configuration
   declares (the fields of `sockets-attributed`) is that interface's,
   whichever process brought the interface up.
2. A Unix or packet socket, of which the kernel says no group, is the
   units' whose processes hold it.
3. A socket of PID 1's group, or one PID 1 holds, is the socket unit's
   whose listen list names its address -- socket activation --; one no
   socket unit names is the units' whose other processes hold it -- a
   connection a socket unit accepted and handed to its service's instance
   --, and else the service manager's own (`init.scope`).
4. A socket of a unit in the test's slice (`atomos-test.slice`) is the
   test harness's: the daemon's own listeners and clients and a breaker's,
   placed apart by where they run.
5. A connection the kernel keeps after its socket was closed (`TIME_WAIT`,
   or orphaned as it closes) is a closed connection's; one being accepted
   (`SYN_RECV`) is its listener's.
A unit is a group named as one of systemd's units that hold processes
(`.service`, `.scope`, `.socket`, `.mount`, `.swap`), read by the one reader
of a group's path (decision 0216); a slice, the root, a group of no unit and
a group that is gone name none. A bus name is the unit's whose process owns
it. **Its kind**: a listener (TCP in `LISTEN`; UDP bound and not
connected; a Unix stream listener, or a Unix datagram socket bound to a
name and not connected), a client's socket on a port of the ephemeral
range, a connection at a port outside it, a raw or a packet socket. **Its
key**: a listener and a bus name are each said as decision 0275's
vocabulary keys it -- `listen:` as roadmap M3.165 refines it,
`dbus:` -- the one spelling the declarations and the judging of what
overlaps use, from the leaf of owned objects both sides link
(atomos-objects); an internet listener's key names the
machine's own namespace and no shared port, which the kernel's
diagnostics do not say.
The lines, each field apart by a tab:
| Line | What it holds |
| --- | --- |
| `SOCKET inet/<tcp, udp or raw>`, `SOCKET inet6/...` | its kind, its local and remote ends, its state as the kernel names it, `device=` the device it is bound to or `-`, `v6only=`, `uid=`, `inode=`, `group=` the path of the group it was made in, `gone:<id>` for one that is gone, `-` where the kernel said none; `holders=` the processes holding it -- the first eight, and `+<n>` for the rest --, `kept-out=` the networks the machine serves that a TCP listener outside the harness reaches and whose openings do not open its port -- the firewall alone keeps it out there --, `-` for none, `key=` its `listen:` key or `-`, `owner=` |
| `SOCKET unix/<stream, dgram or seqpacket>` | its kind, its name -- a path, `@` and an abstract name, `-` for none --, `peer=<inode>` or `-`, its state, `uid=`, `inode=`, `holders=`, `key=`, `owner=`; a connection too, a line of its own (an accepted one carries its listener's name, and claims no key) |
| `SOCKET packet/<raw or dgram>` | its kind, `protocol=` its `ETH_P_*`, `device=` the device it is bound to, `any` for every one, `uid=`, `inode=`, `holders=`, `owner=` |
| `SOCKET bus` | the name, `pid=` its owner's process, `key=` its `dbus:` key or `-`, `owner=` |
An owner is said as `unit <units>`, `socket <socket unit> activating
<units>`, `manager init.scope`, `harness <units>`, `closed connection`,
`interface <wireguard/network or links/name>` or `unknown: <why>`. Nothing
parses these lines: they are evidence, and `sockets-attributed` and
`listeners-declared` are the claims asked of the same reading. The
daemon's own tests read processes and groups laid out in a test's
directory and the sockets of their own network namespace, never the host's.
### The world's disks

A pool of a machine that is not virtual is on disks of its own, which the
installer marks and the machine creates the pool on at its first start
(Q-370, [`storage`](../modules/storage.md)). The world file has a line for
each, `pool`, its name, how many disks it is, and the least bytes each
member's partition is -- what the installer holds every disk of the pool to
(`Config::least_member`): 512 MiB, and for the first pool the least whole
mebibytes whose room, as OpenZFS leaves it, keeps what the journal and the
device vault reserve there (Q-287):

```
pool	data	2	536870912
```

The prober reads past it too. `atomos test` makes a disk for each member the
image does not carry itself: a sparse file in the run's directory of 1 GiB,
or the least partition and its table where that is more, holding nothing but
a partition table with one partition, from the first mebibyte to the end, of
atomos's pool member type and named `<pool>:<n>` -- what the installer
writes on a disk beside the one that boots
(`atomos_image::disk::member_disk`) -- and hands it to the image after its
cards. The machine finds every member there and empty, creates the pool, and
its claims `storage:*` are answered on a real pool.

A virtual machine's pools are partitions of its own disk, which the installer
lays out and marks as members by GUIDs it draws as it writes (decision
0141, Q-543).
The world file has a line for each, `partition`, its name and its
partition's bytes -- its `capacity`, or the least a virtual machine's pool
is:

```
partition	data	1073741824
```

The prober reads past it. `atomos test` of a virtual machine's UKI lays out
the disk around it with a partition of that size for each, of atomos's pool
member type, named `<pool>:1` and listed on the ESP by a GUID of the run's
own, as the installer lays the machine's disk out; the machine creates each
pool there at its first start. A disk the installer wrote carries its
partitions already, and nothing is stood in for them.

A disk `atomos install` wrote carries its pool's member already, listed on
its own ESP by its GUID. Each member that list names whose partition the
disk's own table holds is the image's, and no disk is stood in for it; a
member it names on another disk is stood in as any other, and its line left
out. The list on the disk the machine starts from names each member once, as
the machine reads it: a member listed twice would make the whole list
unreadable, so that no pool is created (stage 3 at 6004d425). The `pool` line
carries the size since that fix; an image built before it is refused, as
every test builds its own image.

The machine the project's Management Plane runs on is held to 16 GiB of
memory and an NVMe disk of 256 GB (Q-513, amended by Q-622,
`atomos_config::requirements::floor`), and once it runs, `atomos-update
hardware` holds it to what its version needs (`updates:hardware`): booted
in what its UKI alone needs, on virtio disks alone, it would fail there. The
world file has a line for a machine held to such a floor, `floor`, its
memory in bytes and the least bytes its NVMe disk holds, `0` where it needs
none -- and none for any other machine:

```
floor	17179869184	256000000000
```

The prober reads past it. `atomos test` boots the machine in that memory,
in whole mebibytes, where it is more than its UKI needs (`--memory`, a size
such as `4GiB`, still says another), and hands it a blank NVMe disk of exactly those bytes after
every other disk: a sparse file in the run's directory, `<machine>.nvme.raw`,
answering with the serial number `atomos-test-nvme`, in the first PCI slot
free, so that no other disk and no card bound to a slot moves. It holds
nothing, and nothing the machine mounts or makes a pool on is found on it.
Every machine of the project booted beside the image is given its floor
the same way.

### A person's scanners

A machine with a desktop session finds the scanners of its person's network
by DNS-SD and speaks eSCL over TLS to them ([decision
0224](../decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md),
roadmap M22.96), and its acceptance stands them up itself, behind the
machine: a network namespace at the far end of a virtual wire whose near
end is the machine's own card, made by the test with `ip`, and in it
`serve-scanners <card> <address>/<prefix>[:held]...`, run there by `ip netns
exec`. Each scanner named puts its address on the card, speaks eSCL over TLS
at port 443 under a key of its own -- the scanner of
`atomos-escl-simulator`, which the scan service's own tests are held to --
with a UUID, a name and a page of its own, 512 KiB long, and scans one job
at a time: a new job is refused (503) while another is neither done nor
cancelled, as a device left busy by a client that went without telling it
to stop. One named `:held` holds each page in flight after its first 64
KiB, a page to cancel or to lose the network under. Every query is heard on
the mDNS port, joined to the group on the card, and each scanner answers it
as a device of its own does: from port 5353 of its own address, after a
delay of its own between 20 and 120 ms (RFC 6762 section 6), about itself
alone -- its instance of `_uscans._tcp`, its service, text and address
records beside the pointer, so that a browse has nothing left to ask, and
gathers ten answers as on a network of ten devices. A legacy unicast query
-- the service's browse, from a port of its own -- is answered to its source
with its identifier and questions echoed and no record kept longer than ten
seconds (RFC 6762 section 6.7), a querier's on port 5353 at the group.

What it says is one JSON object a line, each with `at`, the microseconds of
the machine's monotonic clock -- the clock systemd says its units' moments
in: each scanner as it stands (address, UUID, name, its key's fingerprints
as a person compares them, its page's length and SHA-256), the responder
listening once the group is joined and every scanner's socket made -- the
moment a test may ask --, every request each scanner hears, every query
heard and each scanner's answer to it (from where, to where, after which
delay), and each order done. Its orders come a line at a time on its standard
input: `move <scanner> <address>/<prefix>` moves a scanner, as a device that
took another lease -- the new address put on the card, the old one taken
off, its key, UUID and jobs kept, its answers from the new address saying
it --
and `link down` and `link up` set the card down and up, with `asked`, the
moment before. It ends with its input.

`ask-scanner [--more] [--close-after=<bytes>] <socket> <method>
[<parameters>]` is the app: one call of `de.ts13.atomos.Scanner` at the service's
socket, made over Varlink as an app makes it, and every reply said as it
comes, `at` beside it and `took` since the call. A reply that hands a page
over names its descriptor: the page is read from it to its end and said by
its length and SHA-256 -- or, with `--close-after`, to that many bytes,
and the connection then closed as an app ends a scan by going, the moment
said first (`closing`). systemd's `varlinkctl` takes no descriptor a reply
hands over, which is why the daemon is this client. An error reply is said
as any other; the program fails only where no conversation could be had.

The parts that decide -- the arguments and orders read, the records,
answers and delays of the responder, the client's conversation and its
pages -- are
covered by the daemon's tests, the answers read back by the browse's own
reader; the machine's own part -- the card changed, the sockets bound on a
booted machine -- by the acceptance that runs it.

## What reading the system costs

A measurement asks the daemon what reading the system from its slot costs
the machine ([measurement
0196](../measurements/0196-the-system-read-from-its-slot.md)): an operator's
test whose command is the daemon itself, run as root once the machine has
settled, as every such command is.

```
atomos-testd read-cost <under> <reads> <seed> <report> [<start>]...
```

Each `<start>` is a program started cold, and what its start is timed to:

| `<start>` | Timed to |
| --- | --- |
| `<program>[,<argument>]...` | its end: the program run with nothing to read or write, as `--version` and the like run |
| `service:<unit>` | the system service's readiness: the unit stopped, then `systemctl start` timed to its return -- the start job done, which is when the unit's type says the service is ready: `READY=1` for `Type=notify`, its name on the bus for `Type=dbus` |
| `window:<person>:<program>[,<argument>]...` | the first frame of its first window: the person's graphical session up (its service manager's `graphical-session.target` active, `systemd.special(7)`), and every app of it stopped -- the units named `app-*.service`, as systemd's integration of desktop environments names an app's unit and atomos's apps' units are named, and nothing else of the session: its bus, its sound server and the rest of `app.slice` stay -- so that the program starts as its first instance and no other app's mapping keeps pages; then the program started in that manager in `app.slice` as an app's unit, `app-atomos-read-cost-<n>-<round>.service` (`systemd-run --user --pipe`, as the person's account with its runtime directory, the account read from `/etc/passwd`), with libwayland's log of its messages on its standard error (`WAYLAND_DEBUG=client`), read as it is written; timed to the line that says the compositor is done with the frame callback of the first commit of a toplevel's surface with a buffer attached -- a surface `xdg_surface.get_toplevel` gave a window's role, its callbacks and buffer pending until its commit, as the Wayland protocol says; and the session's apps stopped again |

It waits for the target the machine starts into to be active (`systemctl
get-default`), and for the graphical session of each person a `window:`
start names to be up (the person's `graphical-session.target`, which a
desktop reaches after its default target, once the compositor serves),
five minutes at most, asked once a second -- not for the manager's
start-up to end, which holds the daemon's own unit; past the five minutes
it fails, `not settled after` and what was not up. Then it writes to
`<report>` -- the console,
where the harness reads the serial line -- every line at once after the last
time was taken, each a tab-separated record after `SLOT-READS`, in one
write of the whole: no getty hangs the line up while it is written
(D-20261226-1715). It says:

| Record | What it holds |
| --- | --- |
| `boot <property> <microseconds>` | systemd's `FirmwareTimestampMonotonic`, `LoaderTimestampMonotonic`, `InitRDTimestampMonotonic`, `UserspaceTimestampMonotonic` and `FinishTimestampMonotonic`, and the moments `multi-user.target` and `graphical.target` were entered, on the kernel's monotonic clock, `0` for a target never entered; and `boot default <target>`, the target waited for |
| `memory after-boot <key> <KiB>` | `MemTotal`, `MemFree`, `MemAvailable`, `Buffers`, `Cached`, `Shmem`, `Active(file)` and `Inactive(file)` of `/proc/meminfo` |
| `device after-boot <name> <reads> <sectors>` | every device the system is read through -- what holds the slot `/run/systemd/volatile-root` names, the dm-verity device, and its slaves, the slot and the verity partition -- with the reads and the sectors it has read since the kernel started (`Documentation/block/stat.rst`) |
| `start <program> <round> <nanoseconds> <exit> <devices>` | three rounds for each program run to its end: the page cache, dentries and inodes dropped (`3` to `/proc/sys/vm/drop_caches`), then the program run to its end with nothing to read or write, thirty seconds at most, timed from its start to within a tenth of a millisecond; `<exit>` is its status, `signalled`, `timed-out` where it had not ended by then (it is killed, and the boot's other answers are given), or `unstartable:` and why; `<devices>` what each device read meanwhile, `name=reads/sectors` |
| `ready service:<unit> <round> <nanoseconds> <outcome> <devices>` | three rounds for each service: stopped and found stopped -- `inactive` or `failed`, not started again by a socket, a path or a unit that wants it -- the caches dropped, and its start timed to its readiness, thirty seconds at most, to within a tenth of a millisecond; `<outcome>` is `ready`, `timed-out` where the start had not ended by then, or `failed:` and what the manager said; a service not found stopped is not started, with `0` nanoseconds and `-` for the devices: `failed:` and, quoted whole, `not stopped:` and what the manager said where it would not stop, `still <state> after its stop` where it was active again, or `its state not read after its stop:` and why; `<devices>` as above. What follows `failed:` is one quoted value (`Foreign::quoted`, CONTRIBUTING §6b): at most 240 bytes of it, cut at a character's boundary before it is quoted, its tabs, line ends and other controls escaped, read back by `unquoted` -- `failed: "Job for broken.service failed."` |
| `ready window:<person>:<program> <round> <nanoseconds> <outcome> <devices>` | three rounds for each window: the session's apps stopped, the caches dropped, and the program's start timed to its first window's first frame, thirty seconds at most; `<outcome>` is `ready`; `ended` where it ended before such a frame, with `:` and the last line it said that was no message of libwayland's where it said one, one quoted value as a service's `failed:` -- why it ended; a program that could not be executed ends having said nothing, as `systemd-run --quiet` says nothing of it; `timed-out` where none came (the program is left to the stop of the session's apps); `failed: the reader of its log ended without a word` where the reader of its standard error ended telling neither, which only its failure does; or `unstartable:` and why -- no such account, the person's graphical session not up, the session's apps not stopped, or the program not started, what the person's manager said of either one quoted value -- with `0` nanoseconds and `-` for the devices; the time is taken as the reader of its standard error tells the frame's line or its end, or as the thirty seconds end; a stop after the frame that failed is said after the outcome, `ready, not stopped:` and why |
| `reads <what> <value>` | the random reads: the regular files under `<under>` of the system's layer that no process maps and their pages (`files`, `pages`), every file a process of the machine maps (`mapped-files`), and how many files under `<under>` were of other layers (`other-layers-files`) -- an overlay gives each layer's files a device of its own, so the system's is the device most files are on, the writable layer holding a handful, the test's parts among them; how many reads were done and failed, the reading thread's processor time (`processor-ns`, from its `schedstat`), how much the page cache grew (`cache-grew-kB`) and what the devices read (`devices`), each over every read and the opening of its file |
| `read-ns <n>,<n>,...` | each read's time, sixty-four a line, in the order they were made |
| `read-summary <statistic> <nanoseconds>` | `min`, `mean`, `max` and the percentiles `p100`, `p500`, `p900`, `p990`, `p999`, each by Hyndman and Fan's eighth definition (`atomos_statistics::Sample::quantile`, decision 0343) to the nearest nanosecond |
| `uptime at-report <seconds>` | the first field of `/proc/uptime` as the report is written: the host's time to the report less this is the time before the kernel -- the firmware, the loader, and the unified kernel image's load |
| `end` | the last line |

The pages read are drawn uniformly over the 4 KiB pages of those files by
SplitMix64 from `<seed>`, mapped onto the pages by Lemire's multiplication,
over the files in the order of their paths -- so the same tree is asked the
same pages whatever packed it, where the same files are mapped: those left
out shift the draw -- and at most one in any aligned mebibyte of a file,
squashfs's largest block, so that no read finds what an earlier one
decompressed. Each file is opened before its time is taken; the cache is
dropped once before the first. What dropping it leaves: the pages of mapped
files, which are therefore never drawn; squashfs's own cache of three
fragment blocks and of its metadata; and dm-bufio's of the hash tree. The
hashing itself runs in a kernel worker, so `processor-ns` is the file
system's and the decompressor's.

## What wakes at a desktop's rest

The desktop session's QEMU test asks the daemon, as root over the secure
shell, what wakes and draws while nobody touches the desktop (roadmap
M22.456):

```
atomos-testd trace-rest <seconds> <person>
```

It records the kernel's trace through the project's one recorder
(`atomos_frametrace::tracefs`, decision 0225), with the events that name
every wakeup and its source -- `sched_waking` and `sched_process_fork`, the
high-resolution timers' arming and both kinds of timer's expiry, the
interrupts' handlers and the local timer's -- and the frame trace's probes,
the idle task's arming of its own ticks filtered out. The recorder takes
away the probes and filters a recording that did not stop left, and gives
the clock and the buffer back as it found them. Before the rest and after
it every process under `/proc` is read; between the two the daemon marks
the trace (`frametrace trigger rest`), sleeps `<seconds>` (an hour at
most), and the recorder's stop marks it again. Nothing is said in the rest
-- a line said would wake the shell that carries it -- and then every line
at once on standard output:

| Line | What it holds |
| --- | --- |
| `PERSON <uid>` | the user id of `<person>`'s account, whose processes are the session's |
| `BEFORE <seconds>` and `AFTER <seconds>` | the wall clock just before the rest's mark and just before its stop's, in seconds since 1970: the turns of the bar clock's minute are counted by it |
| `PROCESS <pid> <uid> <control group>` | each process, by both readings: its owner, and its `cgroup` file's line |
| `TASK <pid> <stat>` | each of its threads' `stat` |
| `TRACE` | the trace follows, whole, with the header that accounts for its events |

A trace that could not be read is said instead, and the daemon fails; a
teardown that failed is said after the trace.

## Which of the system's files are in memory

A test of the way to sleep asks the daemon which of the system's files grew
in memory while a lid closed and the machine woke ([decision
0400](../decisions/0400-the-way-to-sleep-and-back-held-in-memory.md), the QEMU
test `the_way_to_sleep_and_back_reads_no_disk`), as root over SSH:

```
atomos-testd resident-pages <snapshot>
```

Every regular file with a byte under `/usr` and `/etc` -- the system's, read
from its slot through the overlay -- is mapped and asked which of its pages
are in memory (`mincore(2)`); mapping a file reads none of it, and asking
brings no page in. Where `<snapshot>` does not exist, the counts are written
to it, a line `<pages in memory>\t<path>` a file. Where it does, the files
whose count grew are said on standard output, then the sum:

| Line | What it holds |
| --- | --- |
| `TESTD grown <before> <after> <path>` | a file with more pages in memory than the snapshot says, and how many before and now |
| `TESTD resident-pages <files> <pages>` | how many files grew, and by how many pages together |

Walking the trees reads their directories from the disk where they are not
in memory; their files' pages it reads not.

## The accessibility bus's name, held

The same test runs the daemon as the person, over the secure shell, to
hold the name a GTK program with AT-SPI asks its session bus for the
accessibility bus's address, `org.a11y.Bus`, which nothing of atomos owns
(D-20261226-1638) and any program of the person's may (attack-r62-1):

```
atomos-testd hold-accessibility-bus <seconds> [enabled]
```

It owns the name on the session bus its environment names, or fails at
once where the bus gives it to another; then, for `<seconds>` (an hour at
most), it refuses every call it is asked as a name nobody owns is refused
(`ServiceUnknown`), and says each as it comes, on standard output; a
connection that takes the name from it ends it, which it says, so that a
holder that no longer holds never passes for one asked nothing. Told
`enabled`, it answers what a launcher answers while a screen reader
runs: each property of `org.a11y.Status` read (`IsEnabled`,
`ScreenReaderEnabled`) is true, so that a program which asks first whether accessibility is on
(Chromium) goes on to ask for the address; every other call is still
refused.

| Line | What it holds |
| --- | --- |
| `holds org.a11y.Bus as process <pid>` | the name is the daemon's |
| `asked <interface>.<member> <path> [<word>...] by <sender> uid <uid> group <control group>` | a call, with its caller's user as the bus names it and its process's control group (the bus's pidfd of it, `GetConnectionCredentials`); `group unread: <why>` or `unknown: <why>` where it could not be told |
| `released org.a11y.Bus after <n> calls` | its time is over |
| `lost org.a11y.Bus after <n> calls` | another connection took the name (`NameLost`): the holder lets it be taken, and ends |

## Related

- [atomos-init](atomos-init.md) — what starts the machine this runs on
- [The schema](../schema/README.md) — where the claims come from
- [§7](../../CONTRIBUTING.md) — the level hierarchy, and why level one is never proof

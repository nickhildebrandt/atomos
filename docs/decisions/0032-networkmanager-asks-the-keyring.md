# 0032 — NetworkManager asks the keyring

**Date:** 2026-10-11 · **Status:** superseded in part; accepted; `zbus` and
its exception superseded 2026-10-19 by [0041](0041-libdbus.md): the keyring
answers through Debian's libdbus, synchronous, and §15.8 is withdrawn;
the secret agent itself stands until the atomos Network Manager's switch,
roadmap M21.27, which amends this record -- decision 0121, its netlink,
replaces nothing of it, and the keyring answers a request per network
secret in the agent's place (roadmap M21.25), built beside the agent
2026-12-31 (below) · **Questions:** Q-115, Q-120 · **Plan:** [the vault at
boot](../planning/the-vault-at-boot.md), piece 2 · **Superseded in part
by:** [0041](0041-libdbus.md) · **Amended by:** [0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)

**Amended 2026-12-23** by [decision
0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)
(Q-417): the keyring's identifier as NetworkManager's secret agent, now `de.ts13.atomos.vault` -- built from atomos's one namespace, `de.ts13.atomos`, and
the former name read nowhere (decision 0082).

## Context

A network's secret — a PPPoE password, a WLAN's passphrase — is a vault
reference in the configuration, and its profile leaves it to an agent
(`password-flags=1`, `psk-flags=1`), never holding it.
[Decision 0031](0031-the-vault-opened-at-boot.md) opened the vault at boot;
nothing yet answered NetworkManager when it asked for those secrets. The owner
decided how the keyring speaks to it (Q-120): D-Bus, through `zbus`, under a §14
exception as narrow as `atomos-oci`'s — "`zbus` and its executor, in the
secret agent alone, for the D-Bus traffic with NetworkManager alone".

## Decision

**What is whose is written where the profiles are.** The one function that
makes a machine's profiles — the build's, for a machine whose wiring it is
given, and the installer's on the machine — makes one more file beside them,
`/etc/atomos/secrets`, root's alone: a line for each secret a profile leaves to
an agent, holding the profile's uuid, the network's name, the setting and key
NetworkManager asks by, and the vault entry. Names, never a secret. The
profile's uuid is what NetworkManager holds unique, and derived from the
machine's name and the network's, it is the image's profile's before anything
else could make a connection with it — so no connection made later can ask for
this secret by taking its name.

**The keyring answers NetworkManager and nobody else.** Once the vault is open
and systemd told so, the keyring, with a table, connects to the system bus, serves
`org.freedesktop.NetworkManager.SecretAgent` at
`/org/freedesktop/NetworkManager/SecretAgent`, and registers with
NetworkManager's agent manager as `de.ts13.atomos.vault` — again whenever
NetworkManager comes back, as the bus says it does. `GetSecrets` is answered
only when it comes from the name NetworkManager holds at that moment
(`PermissionDenied` otherwise), only for a uuid and setting in the table
(`NoSecrets` otherwise), and with that setting's one secret. Asked again for a
new one — the one given was refused — it answers the same: the vault holds the
one there is, and how often a refused password is tried is NetworkManager's
retry policy. Saving and deleting secrets are refused: the vault is written
where the configuration is, not on the machine (piece 5). Without a table — no
profile leaves a secret to an agent — the keyring never touches the bus.

**Amended 2026-12-23** (block keyringagentbus, roadmap M4.142; the owner,
2026-12-23 07:20, every makeshift goes; the coordinator's ruling on its
review): the keyring registers with each holder of NetworkManager's name
once -- a holder the bus already named when it was asked is no new one when
the word of its arrival comes after the answer, which at boot it may. And it
asks the bus once: where the connection to the bus ends or fails -- its
daemon died, a message could not be read, an answer not sent -- the agent
has ended, and is not asked again. It says so once at error level, with what
answers NetworkManager again (the machine started anew), shows it as the
unit's status, and holds the vault for its other callers; nothing retries,
and the keyring does not exit, which would halt the machine
([decision 0031](0031-the-vault-opened-at-boot.md)). Its unit is ordered after
`dbus.service`, so that it stops before the bus and a machine that stops
never ends the agent; a bus its socket starts again after its daemon died
holds none of the names the machine's services held, and is a fault to warn
of, not to follow.

**Amended 2026-12-24** (the coordinator's ruling on the fold of 0258's
early opening, which cannot be ordered after the bus): the agent says only
what it knows itself. A bus that closed its connection between two whole
messages ended it in order -- whether it stopped before the keyring at a
machine's stop or its daemon died, which systemd says as `dbus.service`'s
own failure -- and the agent says so once at notice, with no error line;
the bus gone within a message, a message that could not be read or an
answer not sent are the agent's fault, said at error as above. Neither is
followed, and `SIGTERM`, before or after, ends the keyring as at any stop.

**Amended 2026-12-25** (the coordinator's ruling on the regression of
32f81dc4ca): a PPPoE session is not dialled before its password is there.
NetworkManager asks an agent for a PPPoE password only while the provider
waits for the CHAP response -- pppd's plugin asks -- and a question no agent
answers fails the session for `ppp-disconnect`, never for `no-secrets`: the
session is dialled again at once, and the autoconnect a newly registered
agent unblocks is never blocked. With the network no longer ordered after the
keyring (decision 0152 §7), the QEMU run of the pairwise variant v5 saw twenty
sessions refused at CHAP in a second and a half before the vault was open. So
a PPPoE profile is written with `autoconnect=false`, and the keyring, each
time NetworkManager took it, turns `connection.autoconnect` on for each PPPoE
profile its table names -- `GetSettings`, then `Update2` with the profile
whole and `NM_SETTINGS_UPDATE2_FLAG_IN_MEMORY`, the image's file untouched --
saying so as the journal's message `keyring-dial-let`, which names the
network. From then on NetworkManager dials it, and dials again whenever its line is gone, as
before. The claim `networks:pppoe_dials_with_its_password/<network>` holds it,
a test image holding the keyring back five seconds so that the vault opens
late.

This is NetworkManager's limit, and a detour around it: NetworkManager 1.52.1
has no way to hold a PPPoE dial until its secret is there. Its source says so
in three places -- `src/core/ppp/nm-ppp-manager.c` asks for the password only
when pppd's plugin asks at the CHAP challenge, `src/core/devices/nm-ppp-mgr.c`
fails the session for `ppp-disconnect` when no agent answered, and
`src/core/nm-policy.c` blocks autoconnect only for `no-secrets`. The network
manager of atomos's own holds a dial for its secret: its engine asks the
keyring for each network's secret and dials once it is answered (roadmap row
M21.25), and the switch (M21.27) removes the agent and this turn with it. Two
things stay open, both the coordinator's queue/02-dialrefused: a password the
provider refuses is dialled again and again by NetworkManager's retry policy,
and a restart of NetworkManager after the keyring took it may cost one refused
session before the keyring's next turn.

**Amended 2026-12-27** (block dialrefused, roadmap M4.246): a session the
provider refuses is dialled again only after a wait, by the one rule atomos
waits out a refusal by -- quirk Q-11, `atomos_pppoe::redial`'s numbers on
the one doubling backoff (`atomos_serving::Backoff`), which atomos's own PPPoE
client waits by too: half a minute, doubling with each refusal in a
row to five minutes, each wait spread by up to a fifth either way (so never
more than six). NetworkManager 1.52.1 would dial it again at once and for
ever: `autoconnect-retries=0` retries without a pause (`nm-policy.c`), and
the keyring hands the same password each time. Nor does it say a refusal on
its bus: pppd's exit 19 ("Authentication error") fails the session for
`ppp-disconnect` or `ppp-failed`, as every other end of pppd does
(`nm-ppp-manager.c`, `nm-ppp-mgr.c`). What the keyring sees is that NetworkManager asked it for
the password -- which it does only once the provider answered the dial and
waits for it -- and that the activation it was given it for ended without
coming up. That is taken as a refusal, its likeliest cause by far; an end
after the password was given and before the session came up -- the password
unanswered, IPCP refused -- is counted with it, and waited out likewise. So
is a line cut there, by the provider's hang-up or a line lost in the middle
of the address exchange: it waits 24 to 36 s where a line gone is dialled
again at once. Nothing NetworkManager says tells the two apart, so the
approximation holds until atomos's own PPPoE client, which tells a CHAP or PAP
refusal by its own failure, replaces NetworkManager: roadmap M4.246 names it,
and M21.25 takes the case as its acceptance. A NetworkManager that went while
a session was held back never tells of its activation's end: the session is
let dial after the wait its refusals state, the end not counted.

So the keyring lets a session dial one activation at a time. While
NetworkManager waits for the password -- the activation cannot end before the
provider had it -- the keyring finds the activation that asked for it
(`ActiveConnections`, each one's `Uuid`, and the one of the profile's whose
`State` is activating) and reads the profile; it answers, and then holds the
session back (`connection.autoconnect` off in NetworkManager's memory, as it
was turned on) by one write, which reaches NetworkManager right behind the
password. Never before the answer: NetworkManager gives no secret to an
activation whose profile changed since it began ("The connection was
modified since activation", `nm-settings-connection.c`). Nor later than one
write: NetworkManager dials a failed session again within a millisecond, and
the QEMU run of 2026-12-27 whose hold was three calls behind the password saw
that dial begin before the write, be given no secret for it, and send the
provider an empty CHAP response -- a refusal of its own. It follows
NetworkManager's `StateChanged` of the activations, from NetworkManager's
name alone, and where a stranger's flood made it let go of messages while it
waited on a call, it asks NetworkManager for the `State` of each activation
it waits for again: one NetworkManager no longer holds, or does not tell of,
is taken as ended, so that no session is held back for good:

- **It came up:** the session is let dial again at once, so that
  NetworkManager dials it again at once whenever its line is gone -- the
  provider's nightly hang-up of a German line waits for no wait. What the
  keyring adds to each dial, the activation looked up and the profile read
  before the password goes out, was measured at the provider of the vaulted
  machine's QEMU test, one run with this keyring and one with the keyring
  before it, 2026-12-28: from the dial's last look for the provider (PADI)
  to the provider's verdict, 26 to 46 ms over six dials against 26 to 47 ms
  over four; from the hang-up to the verdict on its dial, 58 ms against
  101 ms. Within the spread of a QEMU machine on a shared host, no slower;
  a bound is not stated.
- **It ended without coming up:** it is let dial again once its wait is over.
  The first of a row is said once, at error, with the vault's entry and
  `atomos vault set <entry>`; the keyring's status (`StatusText`, beside
  "NetworkManager asks it for its networks' secrets") says how many in a row,
  whether it waits and the entry's command, for as long as that lasts; and
  that it came up again is said at notice. A person sees the refusal in the
  journal, which `atomos-node` ships where the project has a receiver, and in
  `systemctl status atomos-keyring`; no dashboard reads it yet -- the
  keyring's metrics provider is roadmap M7.107. A dial by hand (`nmcli
  connection up`) is answered all the same, and counted; one that comes up
  ends a wait that runs.
- **A dial the provider never answers** asks for no password and is never
  held back: NetworkManager dials it again at once, as before, and so does a
  line gone after the session came up.

A changed password reaches a machine only in a new image, whose keyring
counts no refusal: it is dialled at once. The waits are the keyring's own,
on the boot's monotonic clock, and outlive NetworkManager's restarts.

**A restart of NetworkManager costs no refusal**, measured, not proven for
every timing. NetworkManager keeps a change made in its memory under `/run`
across its own restart: a session that came up is there with `autoconnect`
on, and the new NetworkManager dials it at its start, before the keyring is
registered with it; one waiting is held back. The dial asks for the password
only after pppd started and the provider answered its discovery and LCP --
tens of milliseconds at the least --, while the keyring registers as soon as
the bus says NetworkManager holds its name again, one call; and an agent
that registers while a question waits for one is asked it too
(`nm-agent-manager.c`, `request_add_agent`). The vaulted machine's QEMU
test restarts NetworkManager with the session up (`systemctl restart`) and
counts the provider's next verdict, a session taken (2026-12-27: the
keyring said it was registered 136 ms after NetworkManager said it was
starting, on the console's clock, and NetworkManager's first dial was given
the password). A NetworkManager that dials before any agent
is registered would cost one refused session, as before; the network
manager of atomos's own ends that (M21.25).

The vaulted machine's QEMU test is the proof: its provider hangs up and
refuses the account, refuses it again, then takes it again, and counts each
verdict at its own clock -- the first refusal follows the hang-up's dial in
less than 24 s (30 s less its fifth, the least a refusal's wait can be), the
second at least 24 s after it, and the account is taken at least 48 s after
that, each within a fifth over its wait and half a minute for dialling
(liveness on a QEMU machine). Once the keyring says the session came up, the
line goes dead and the provider hangs up: it counts the machine's looks for it
(PADIs), none of which reaches a password, and no gap between them reaches
24 s -- pppd looks again after 5 and 10 s, and the dial is given up after
30 s and the next made at once (looks 62 ms after the hang-up, then 5.0, 10.0,
15.4, 5.0, 10.0 and 15.0 s apart, 2026-12-28), where a dial waited out as a
refusal would leave 39 s at the least; the line back, the account is taken.
Once NetworkManager says the session came up, it is restarted, and the
provider takes the next session. The boot's journal holds the refusal said
once, the session's coming up after it once, and two waits over -- the line's
end and the dead line's dials were dialled again at once. The breaker, the
same test with the keyring of before this amendment, is refused again 99 ms
after the first refusal ("a wait of 98.564878ms where 30s is stated",
2026-12-28; 80 ms on 2026-12-27).

A table that is not one the profiles' maker writes, or one naming an entry the
vault does not hold, stops the keyring and so the machine, with the reason: the
build wrote it and checked the names, and anything else is a fault.

Each answer goes to the journal by network and setting — "NetworkManager was
given the secret of external, pppoe.password" — never with the secret. That
line is what the claim `networks:secret_from_vault/<name>` (L3) looks for,
derived where the vault opens at boot. Once NetworkManager accepted the keyring,
the keyring's status says so — "NetworkManager asks it for its networks'
secrets" — which is the claim `vault:known_to_networkmanager` (L3). The two are
apart because NetworkManager asks for a PPPoE password only when the session's
authentication needs it, after a server answered its discovery: a machine
whose provider is down knows the keyring and has been given nothing.

**The exception, as narrow as it was granted** — CONTRIBUTING §15.8. `zbus`
5.19 with no default features and its blocking API, its executor its own
(`async-io`), never tokio, in `atomos-keyring` alone; the keyring's own code
declares nothing `async`, and §14's check refuses `zbus` and its executor in
any other crate. The secret passes through zbus's buffers on its way to
NetworkManager, which the keyring cannot wipe, and is in NetworkManager's memory
afterwards anyway.

`zbus` brings two procedural macros still written against `syn` 2 beside the
workspace's `syn` 3 — enumflags2's derive, which has no release on `syn` 3, and
tracing's attributes, which zbus switches on. `deny.toml` skips that one second
version, and says why: a procedural macro runs inside the compiler and is in
no binary, so the two behaviours §4's rule keeps out of one binary cannot meet
in one. Any other duplicate still fails.

**A library beside the program**, as `atomos-init` has: the table and the
D-Bus agent are `atomos-keyring`'s library, so that a test can put the keyring on
a bus of its own; the program's paths are the image's, and only a file under
`tests/` may start a bus (§3).

**Amended 2026-12-28** (the coordinator's ruling on the flagship's red in
train S, its cause proven by QEMU: where the TPM opens the vault, the keyring
is ordered before `sysinit.target` (decision 0258 as amended 2026-12-23); its
agent asked the bus 11.70 s into the boot and was answered `ENOENT`, as
`dbus.socket` listened from 11.80 s; asking once, it never registered, no
PPPoE session was dialled, and every claim behind the way out failed): the
agent waits for the bus by its event before it asks it once. It opens the
system bus as systemd-networkd and systemd-resolved open theirs, which start
before the bus for the same reason: sd-bus's "watch bind"
(`sd_bus_set_watch_bind(3)`; `bus_socket_connect` and
`bus_socket_inotify_setup`, src/libsystemd/sd-bus/bus-socket.c:1072-1155 and
791-966 of systemd v257.13, the version the images run). Where connecting to
the socket fails with `ENOENT` -- it, or a directory above it, is not there --
or with `ECONNREFUSED` -- it is there and nothing listens, since systemd binds
the socket's file before it calls listen(2) --, the agent waits for an
inotify(7) event on the socket's path and the directories above it, and tries
again on that event alone; no clock. The watch is set before each try, so
that what makes the socket listen after a try's answer is told, and the
socket's file is watched for its metadata, which systemd touches right after
listen(2) for such waiters (`socket_address_listen`,
src/shared/socket-label.c:122-129 of v257.13). The capability is
`atomos-dbus`'s, once, for every program that starts before its bus
(`Connection::open_when_listening`); its inotify goes through
`atomos_syscall::fs::inotify`, the tree's one place for it. The keyring's
readiness never waits for the agent: it is ready before `sysinit.target`, and
the bus comes after it. "Asks once" stands: one connection, made when the bus
is there, and one registration with each holder of NetworkManager's name. The
agent says once at info that it waits, with why, and at info each time
NetworkManager took it. Two other ways were weighed and are worse: ordering
`dbus.socket` before the keyring moves systemd's own early boot for one
client, and an agent split off into a unit ordered after the bus would be a
second process holding the secrets NetworkManager is given.

**Amended 2026-12-31** (block netaround2, roadmap M21.25 part 2 of 3,
REQ-VAULT-138): the atomos Network Manager's request per network secret is
built beside the agent, which stays until the switch (M21.27) as the status
above says; the roadmap's table of what was replaced now says so too.

- **Who asks.** The reconciler, not the engine: the keyring tells who asks
  by the pidfd of the process on the other end and the unit of the system's
  manager it runs in (decision 0216), and an engine is an instance of a
  template started for each connection (`Accept=yes`), whose unit's name
  ties it to no network -- an engine that asked would be believed of
  whichever network it named. The Network Manager's unit,
  `atomos-network-manager.service`, is the one unit answered; anyone else
  is answered `PermissionDenied` before a byte of its call is read.
- **How.** Over Varlink (decision 0136), the keyring's one interface
  `de.ts13.atomos.Keyring` on `/run/atomos-keyring-networks/networks`, one
  call a connection: `NetworkSecret(network)`. The socket has a directory
  of its own, none of the keyring's other sockets': made at every start by
  systemd's tmpfiles as root's, its group the Network Manager's account's,
  `2750`, and shown to the keyring in its own `/run`; the socket is `0660`
  and takes the directory's group, so the accounts of the Network Manager's
  group reach it and no other account does (the coordinator's ruling of
  2026-12-31 on this block's review). That group is also the one a client
  of the Network Manager's model is given (`atomos_config::accounts`), so a
  client such as Settings reaches the socket too: the guard is the
  keyring's look at who asks, the pidfd's process in the Network Manager's
  own unit, which refuses it before a byte of its call is read
  (netaround2-review2, finding 5). Only where the image carries a
  network plan -- where the atomos Network Manager owns the links -- is
  the socket made at all. The keyring answers by the machine's
  network plan, the file the reconciler acts on, read by its one reader:
  `Plan::secret` says which secret a network comes up with -- a `PPPoE`
  session's password, a wireless network's passphrase, the private key of
  the `WireGuard` link it is on -- and which vault entry it is in, so a call
  is answered that network's own secret and never another's, nor an entry a
  caller names. The secret is in no message: the reply says what it is and
  carries one descriptor, a memory file sealed against every change, which
  the reconciler hands the line's engine unread at its slot `secret`; the
  engine reads it before it confines itself and closes it. Each answer is an
  audit record (`keyring-network-secret-answered`) naming the network and
  what its secret is; each refusal a warning
  (`keyring-network-secret-refused`).
- **When.** The keyring binds the socket before it opens the vault, so a
  call made meanwhile waits in the socket's queue; it answers the
  project's secrets -- the uplink's credential among them -- as soon as
  the vault is open, whatever the pool does, and never on the pool's
  event; its unit is not reordered. An entry the vault the image carries
  holds is taken from it without the device vault's lock, which a write to
  a pool that hangs holds: no project secret waits on the pool. An entry
  the device vault keeps is taken by the one rule every answer of the
  keyring's takes an entry by (`give::held`): only from the device vault
  on the pool, open at this start, never from one made in memory; refused
  as `Unheld` while the pool is pending or where its import failed, and
  the whole call as `VaultShut`, with the cause and the way back, where
  the vault stays shut (Q-499). The keyring answers at once and holds no
  refusal back: the reconciler asks again after its wait, by which a
  device vault its pool opened since is open -- but not a refusal that
  stands while the keyring runs, `VaultShut` and `NoSecret` (the plan,
  read once, names none): those hold the line, said once
  (`network-manager-line-secret-withheld`), and it is asked again only
  once the keyring's socket changes, as a keyring started anew changes it.
  Neither the socket nor the plan stops the keyring: one that cannot be
  had is said at error, and the vault held for everything else.
- **The dial waits for it.** No engine of a line is started until its
  secret is answered (decision 0145's line, its password now at the slot
  `secret` in place of the engine's credential): where the keyring's
  socket is not there yet or nothing listens, the reconciler waits for a
  change of the socket's file by atomos-event-loop's `FileWatch` (the one
  watch of the file system, decision 0149), in a loop of its own whose
  epoll descriptor the reconciler's loop polls, and asks on that change.
  The watch watches the socket's file through its directory,
  `/run/atomos-keyring-networks`, which tmpfiles makes at every start
  before either program runs; where that directory is not there, or not in
  the reconciler's view of `/run` (its unit's grant of it comes with the
  switch, M21.27), the watch cannot be made, and the line is held as a
  refusal that stands holds it: said once as a warning, with no restart
  due, and asked again only when the reconciler starts anew. No clock:
  the directory is absent only outside the reconciler's view, which no
  event changes while it runs (the coordinator's ruling of 2027-01-02 on
  ordersheld-r36-7).
  Unlike the synchronous client's wait, which follows a directory not
  there yet by its nearest ancestor, the loop's watch follows no directory
  above it that is not there yet (netaround2-interdiff1, finding 2).
  The watch bind of the 2026-12-28 amendment
  (`atomos_syscall::net::listening`) stays the synchronous D-Bus client's
  alone: a wrapper that hands a granted call on to a new caller widens the
  grant (the coordinator's ruling of 2026-12-31 on netaround2-review2).
  Where the keyring holds the call, it waits for the answer on the
  connection -- a passphrase a person types
  takes what it takes, and the keyring bounds each connection it took on
  its side. A refusal for now (`Unheld`: an entry that cannot be had, or a
  device vault's entry asked while another of the keyring's threads holds
  the device vault's lock -- a credential given, a keep, or a write to its
  pool, which may hang -- which the one answering thread never waits for,
  netaround2-review2 finding 1), or a connection that ends before
  its answer, ends the line's engine as an engine that ends does: said once
  as a warning, and asked again after its wait (1 s doubling to 30 s).
- **Not yet.** Only the `PPPoE` line's engine takes its secret this way:
  the Wi-Fi Personal station and the `WireGuard` writer are not wired into
  the reconciler, so the keyring answers their secrets with no asker yet
  (the Wi-Fi Personal station's, with its QEMU claim, 47-wifiengine's). The
  Network Manager's unit's view of `/run` and its AppArmor profile on the
  image, which must grant it the socket's directory, the router's claim
  that it dials its uplink with its pool's disk withheld and its breaker,
  and the claim `networks:pppoe_dials_with_its_password/<network>` with the
  real keyring are 12-netswitch2's, on its switched images (the preview
  refuses a `PPPoE` session until the switch).

## The dependency

| Crate | For | Why this one |
| --- | --- | --- |
| `zbus` | NetworkManager's secret agent protocol over D-Bus | Pure Rust, the ecosystem's D-Bus; its blocking API keeps the keyring synchronous. The alternative is the protocol by hand — the wire format, authentication, marshalling, signals — in the one process that holds the keys. Dropping it means writing that, or giving NetworkManager its secrets some other way it does not have |

## Alternatives

- **Match by the connection's name.** Anything allowed to add a connection
  could add one named `external`, its password left to an agent, and be
  handed the ISP's.
- **Write the secrets into the profiles at boot.** A secret on a file system,
  which `password-flags=1` exists to avoid.
- **Look the uuid up from the machine's name at boot** instead of a table. The
  keyring would compute what the build already computed, from a name it would
  have to read and trust, and the setting each secret is in would be the
  agent's knowledge of every kind of profile rather than the profiles'.

## What checks it

The table's reader refuses every malformed line by its number. The profiles'
maker writes the table with the profiles' own uuids, and none where nothing is
left to an agent. A test starts a bus on a socket of its own (`dbus-daemon`
when this was written, atomos's own broker since 2026-12-22) and plays
NetworkManager on it: the keyring registers once NetworkManager is there and
again when it comes back, answers the PPPoE password and the WLAN passphrase,
refuses a setting or profile the table does not name and an entry that is not
text, refuses saving and deleting, and refuses a stranger — which, with the
check taken out, gets the password. On a booted machine, the harness is the
provider: `atomos-testkit`'s concentrator answers the card QEMU hands it
through a datagram socket — PPPoE discovery, LCP, PAP, IPCP — and lets in the
fixture's account with the password the test put in the vault, and nothing
else. Both vault QEMU tests, by the hypervisor's credential and by the
passphrase, require every claim the image makes but the first boot's:
NetworkManager took the keyring, asked it for the password once the provider
answered, was given it, and the session came up with it — the public route
through it and the name servers it handed out with it — and the password never
reached the console. One machine negotiates its authentication and the other
chooses PAP.

That proof found a claim that had never held: `networks:pppoe_authentication`
expected `no:no:no`, where `nmcli -g` prints one value a line, and nothing at
all for a profile that negotiates — it writes no `[ppp]`, and NetworkManager
holds none. It asks for the profile's name and then exactly its refusals now,
as measured on both machines.

# atomos-keyring

The one process on a running machine that holds its vault open (Q-115), in the
image wherever the vault opens at boot. It starts before anything that needs a
secret, opens the vault the image carries the way the configuration says — a
passphrase asked through systemd's password agents, or the credential a
virtual machine's hypervisor passes (Q-123) — and tells systemd it is ready
only then. Nothing below it waits for it: it stands in the base's trust layer,
above the network, and NetworkManager asks it as its secret agent, so a
connection that needs a secret comes up once the agent is there and the
network itself never waits for a person at the console
([decision 0152](../decisions/0152-layer-isolation.md)). A vault that does
not open is never worked around: a wrong passphrase is asked again, and
anything else fails the unit with the reason on its console -- what needs a
secret does not start, the rest of the machine runs on, and a version on
trial starts the version before (decision 0067).

Once it is open, the keyring opens the device vault on the first pool
— or makes it, on a first boot — and answers: NetworkManager for the secrets
its profiles leave to an agent ([decision 0032](../decisions/0032-networkmanager-asks-the-keyring.md)),
systemd for the credentials of the units it starts — the SSH host key, which
the host key agent holds for `sshd`,
[`atomos-dyndns`](../modules/dyndns.md)'s secret — and the units that hand it
something to keep ([decision 0033](../decisions/0033-the-runtime-vault.md)) —
each as the tables the build wrote say, and nobody else.

## The machine's issuing intermediate

It issues the certificates the machine's servers show, from the
machine's own issuing intermediate (Q-485, roadmap M4.59,
[decision 0392](../decisions/0392-a-machine-s-issuing-intermediate-held-in-its-vault-for-ninety-days.md)). The project's CA
root is in no machine's vault: it is kept in the project's vault alone, in its
compartment `signing/ca_root`, which no machine's vault is made from, and a
build -- the root's ceremony, on the administrator's computer -- issues each
machine that serves such a certificate an intermediate of its own, named for
it, held to the instance's domain, lasting ninety days and never past the root,
kept as `ca_issuing_<machine>` in the project's vault and carried in that
machine's vault alone ([the CLI](../cli.md#atomos-build-config)). A build
issues another in its last sixty days, so every monthly build issues
another. Whoever is root on the machine can
sign names of the domain with it until it ends, and nothing more: never for
the root's ten years, never another machine's intermediate. Its key is a key
of the machine's vault, which its TPM opens at boot -- not born in the TPM.
That is a named debt against Q-343 and Q-489, no exception: it landed
because it took the root's own key off the machines, and roadmap M4.207
removes it, the key born in the machine's TPM and issued against its
attestation, once blocks 04-hostkeytpm1 and 47-attestation have landed.
Until then nothing new uses a vault-held intermediate: the time server's
NTS key exchange is its one user, and the test
`every_example_machine_s_vault_holds_intermediates_for_nts_alone_and_never_the_root`
holds that list. And the issuing is the keyring's
until atomos CA's host service takes it over where the project's plane runs
(roadmap M18.7). The code that issues is `atomos_pki::authority`, which the
build issues the intermediate with too. No unit is given an authority's
certificate or key: a table's `give` line that names an entry of the CA's
(`ca_`) is refused as malformed.

Where a table says `issue` -- a unit, the credential its certificate is,
the credential its key is, the vault entry of the machine's issuing
intermediate, and the names it is for, apart by commas -- the keyring issues
that unit a server's certificate at every start, from that intermediate: for
those names, which the intermediate lets be names under the instance's domain
alone, for its periods (a year as shipped) -- and never past the intermediate,
so for what is left of its ninety days --
and with a key of its own. The table takes as the intermediate only an entry
whose name begins with `ca_issuing_`: a line naming a root, a pair's
authority or any other entry is refused as malformed. A vault without the
intermediate is said in the journal, at error level, naming the build that
makes it, and the unit is given nothing; everything else is answered as ever.
The certificate is the chain a client is handed, the server's first and the
intermediate after it; a client that trusts the project's root verifies it
(`a_unit_the_table_names_is_given_a_server_s_certificate_for_its_names`).
The time service's server, `atomos-time-serve.service`, serves NTS's key
exchange with one, `nts.pem` and `nts.key` (Q-263,
[`time`](../modules/time.md#the-server)):

```text
issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw\tgw.office.example.com,gw.lan.office.example.com
```

It alone of the time service waits for the keyring, so a keyring that does
not start leaves the networks unserved and the machine's own clock kept.

**A machine not updated for ninety days** has an intermediate that has
ended. The keyring issues the time server no certificate and says so every
day as critical; the server says as critical that it has no certificate to
serve NTS with, answers NTP plain and NTS with the negative acknowledgement
alone, and closes each key exchange's connection at once, so that its
clients fall back to plain NTP at once (Q-263's fallback). The time is
served, without its authentication, until an image built since brings
another intermediate
(`a_server_whose_intermediate_ended_answers_ntp_plain_and_closes_key_exchanges_at_once`).

And where a table says `peer` -- a unit, the credentials its certificate,
its key and its authority's certificate are, the vault entry of a router
pair's authority, and the names it is for -- the keyring issues that unit a
member's certificate of the pair at every start
([decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md)):
it reads the pair's own root from the entry (`pair_<pair>`, which `atomos`
derives once in the project's vault -- today by `atomos key rotate
pair-authority`, and
by a build once a pair can be built (roadmap M21.11, M5.5) -- and carries in both
members'), issues from it
a fresh intermediate, `<instance> pair <pair> peers`, and from that the
certificate, with a key of its own, good for a server's and a client's end
of a connection alike (`serverAuth` and `clientAuth`), until the
intermediate ends; and it gives the unit the pair's root as the third
credential, the one trust anchor the partner's certificate must chain to.
A router pair's members' Kea are given theirs so
([`kea`](../modules/kea.md#a-router-pair)):

```text
peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\tpair_gw\tgw-a.office.example.com
```

The name is the member's own under the instance's domain; Kea checks no
name, so the pair's authority is what counts. The table takes as the
authority only an entry whose name begins with `pair_`: a line naming the
machine's issuing intermediate, or any other entry, is refused as malformed,
so that no table can have a member's certificate issued from the project's
CA.

No certificate of the project's CA is ever given as such a credential, and
none of the pair's chains to the project's root: Kea checks no name of
its partner's, so the anchor has to be one that nothing but the pair's two
members hold a certificate of. The expiry watch below watches the pair's
authority as it watches the machine's issuing intermediate. Held by the table's unit test
`a_table_says_which_pair_member_s_certificate_a_unit_is_issued_and_from_where`;
by `tests/device_vault.rs`'s
`a_pair_member_is_given_its_certificate_and_its_pair_s_authority_alone`,
`what_is_issued_from_two_authorities_is_valid_within_both`,
`a_pair_member_s_certificate_is_not_issued_from_an_authority_the_vault_has_not`,
`a_pair_member_is_given_the_certificate_kept_from_its_last_issue_where_another_cannot_be`
and `what_is_issued_names_the_authority_that_ends_first`; by `tests/watch.rs`'s
`a_pair_member_given_a_kept_certificate_is_issued_another_at_the_next_look_and_restarted`
and the watch's unit test
`a_router_pair_s_authority_is_said_to_end_by_its_own_entry`;
and by `atomos-pki`'s
`a_pair_member_s_certificate_is_its_chain_from_the_peers_intermediate` and
its oracle `openssl_verifies_a_pair_member_as_client_and_server_against_its_pair_alone`.
`atomos` makes the authority once, beside the project's keys, for both
members (`a_pair_s_members_need_its_authority_made_once_beside_the_keys`).
A router pair is refused where it would be built until roadmap M21.11 and
M5.5, so no image carries such a line yet.

**Each part on its own, and a member's certificate kept** (F11,
[decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md#decision)).
The servers' certificates and each pair member's are issued independently
(`issue::issued_or_kept`): a vault without the machine's issuing
intermediate, or one that does not issue, is said at error and the servers'
certificates are given to nobody, while a
member's certificate is issued all the same -- and the other way round. A
member's certificate, its key and its authority's certificate are the one
thing issued that is also kept: in the device vault
([decision 0033](../decisions/0033-the-runtime-vault.md)), each time they
are issued, each as `peer_` and the entry's name, every letter, digit and
hyphen as it is and anything else as an underscore and its two hex digits
(`issue::kept_as`). Where they cannot be issued -- the vault lacks
`pair_<pair>`, or it does not issue -- the ones kept from the last issue
are given in their place, said as critical:

```text
atomos-kea@lan.service is given the certificate for its router pair kept from when it was last issued, as another could not be: <why>. Its partner refuses it once it has ended; another is issued at the keyring's next look
```

Where nothing is kept, nothing is given, said as critical too: "`<unit>` is
given no certificate for its router pair: none could be issued (`<why>`), and
none is kept from before. Its partner serves alone; the pair's primary
serves without its partner, its standby not at all" -- which the member's
Kea, wanting the keyring and given its credentials empty, decides
([`kea`](../modules/kea.md#a-router-pair)). A certificate issued that
cannot be kept is said at warning, as an older one is given where a later
one cannot be issued. On a pool the device vault keeps them across a
boot; kept in memory, on a machine without one, for that boot alone. The
device vault opens with a key derived from the vault, so nothing is kept
or given where the vault does not open; that machine runs on without what
needs it (decision 0152, on every machine alike, the part of roadmap M7.34
that replaced decision 0031's halt).

## The expiry watch

Where it issues, the keyring watches what it issued for as long as it runs
(Q-162, Q-202): at start, and again as each thing comes due. What it watches
comes with the wall clock -- the day an authority begins to be said to end,
the moment a certificate is to be renewed -- so it waits for the earliest of
them on a timer of the kernel's, set to that moment of `CLOCK_REALTIME`, and
looks at nothing in between; the timer is cancelled as the clock is set
(`TFD_TIMER_CANCEL_ON_SET`, `timerfd_create(2)`), which wakes the watch at
once to judge what is due by the clock as it is then. Only what stands is
looked at again a day later: an authority that ends, said again, and what
did not succeed, tried again. The timers are made at start, before the keyring
serves anything: where the kernel makes none, the keyring does not start,
as with any other part of its start. After that only their moment is set.
A timer that fails later is said as an error and both are made anew, once;
where those fail too before they kept a wait, or none can be made, the
watch says so as critical and ends, and looks again when the keyring
starts.

- **The authorities** -- the machine's issuing intermediate and a router
  pair's authority -- are renewed where the project's vault is: a build
  issues the machine another intermediate in its last sixty days, which an
  update delivers, and `atomos key rotate pair-authority --of pair_<pair>`
  makes a pair's anew. From thirty days before the intermediate ends -- a month after a
  build issued another, which no update delivered -- and sixty days before
  a pair's authority does, the keyring says so every day as
  critical, which its unit puts on the console as well as in the journal --
  the date it ends, how many days are left, and what to do: "this machine's
  issuing intermediate ca_issuing_<machine> ends on ...: a build of the
  machine where the project's vault is issues another, and an update
  delivers it -- where the project's CA root ends with it, after `atomos
  key rotate ca-root`, before then" (Q-485: "the risk analysis when
  devices lag"); for a pair's, "the router pair's authority pair_<pair> ends
  on ...: `atomos key rotate pair-authority --of pair_<pair>` makes another
  where the configuration is, and both members are to be built with it", and once it
  has ended, that neither member takes the other's certificate. It names the
  one that ends first by its own entry. The intermediate never outlives the
  root, so the root's end is said with it. The root's own warning is the
  claim `trust:root_lasts` ([trust](../modules/trust.md)), which fails on
  every machine that trusts the root from sixty days before it ends
  (`atomos_config::project::Trust::WARNED_DAYS`, Q-162): a number of the
  configuration's, not the keyring's, which no longer holds the root.
- **A server's certificate** lasts a year from the start it was issued at
  and never past its intermediate. On a machine up for longer, thirty days
  before it ends the keyring issues another, gives it from then on, and asks
  systemd over the system bus (`TryRestartUnit`) to restart the units given
  it, which take it as they start: `atomos-time-serve.service`. A unit
  systemd did not restart is said as critical, with the date the certificate
  it still serves ends, and asked for again the next day. Not where its
  authority ends first, as another would end with it: the authority's line
  is the one to heed then. Nothing is renewed by hand.
- **Nor is a kept certificate given for longer than it must be.** While a
  pair member is given the certificate kept from before, the watch issues
  again at every look, keeps what it issued in the device vault in its
  place, says "issued a router pair member's certificate again, as the one
  before was the one kept, given as another could not be issued", and asks
  systemd to restart the member's Kea, which takes it as it starts. Where
  it still cannot issue, it says so as critical at every look.
- **Nor is one served that has not begun.** Every certificate the keyring
  issues begins an hour before the clock it
  was issued by, so that a client whose clock is a little behind takes it. A
  clock that ran further ahead -- the virtual clock of the long run between
  two starts of the clock's keeper
  ([measurement 0108](../measurements/0108-a-clock-no-world-keeps.md)) --
  and was set back since finds it not yet valid, as every client does. The
  step wakes the watch, and the keyring issues another by the clock as it is,
  says so, and restarts the units given it as above -- so a hardware clock
  more than an hour ahead at boot, which the time service sets back after the
  keyring issued, leaves the machine's certificates not yet valid only for
  as long as the units take to restart.

That the keyring, root without a capability, may restart a unit over the bus
was asked of a booted image under its confinement: systemd grants a caller of
its own user, as the bus reports no capabilities: the unit asked then, a web
server since removed, was restarted in about fifty milliseconds.

**Short, in the long run** ([Q-266](../planning/the-long-run.md)): where its
configuration, `/etc/atomos/keyring.yaml`, says `periods: short`, every
certificate it issues ends an hour after it is issued, another is issued
five minutes before, and what stands is looked at again every minute -- so
that the eight or so hours of a machine's time on the virtual clock renew it
several times. Only the test fitting writes that file, into the image of a machine under
test on the virtual clock, by the keyring's own writer: an image as built
carries none, and keeps the shipped periods (one build, the difference made
by configuration alone: [decision
0318](../decisions/0318-one-build-for-every-image.md)). A file that is
there and is not the keyring's -- a key it does not know, periods by a word
it does not, a key said twice -- stops its start, as a table it cannot read
does; a file that says nothing, empty or a comment alone, keeps the shipped
periods, as no file does. The
configuration is read once, before the vault opens, and handed to what
issues and to the watch; the start says which periods it keeps in one entry
of the journal's catalogue, `keyring-periods`, its field `ATOMOS_PERIODS`
`shipped` or `short`, the latter at notice: a machine keeping the long
run's periods is seen to.

## The early key

On a machine whose first pool is encrypted, the keyring is started once more
before it opens the vault, as `atomos-keyring early <way> <sealed>`, by
`atomos-early-unlock.service` (Q-399): it opens the machine's early key, which
the pool keeps sealed in its property `atomos:early-key`, the way the vault
opens — the passphrase asked through the password agents, asked again where
it is wrong, or the hypervisor's credential tried once — and tells systemd it
is ready. Then it answers at `/run/atomos-early/give`:
`atomos-early-key.service` alone is given the key, as the credential `key`
its `LoadCredential=` names, and the key sealed, as `sealed`, and
`atomos-keyring.service` alone the
passphrase a person typed, which the keyring opens the vault with rather than
asking again — trying it once, and asking where it does not open the vault.
Each is given once; it ends when both are, or after five minutes, saying what
was not taken. A key that does not open halts the machine with the reason on
its console, as a vault that does not open does. Its unit is the keyring's,
confined the same way, with `/dev/zfs` to read the property through, held
under the same ceiling. Where the TPM opens the vault, the installer writes
what opens the early key (M8.4).

At the machine's first start the pool is new and keeps no early key: `zfs
get` says `-` (Q-370). The early unit then makes one -- 32 random bytes --
once the passphrase opens the vault the image carries, `/usr/lib/atomos/vault`
(asked again where it does not, as for the vault; the hypervisor's credential
tried once), seals it with that passphrase, and gives it and the key sealed
as it gives a key it opened. `atomos-early-key.service` keeps the sealed key
in the pool's property before it makes a dataset with the key, so that a
start cut short in between opens the same key at the next.

## Its unit

`/etc/systemd/system/atomos-keyring.service`, written by the keyring module
([keyring](../modules/keyring.md)) through the unit builder: root — what
it reads and writes is root's, the vault, the device vault and the
credentials systemd keeps — with nothing a root process could otherwise do.

| What | Why |
| --- | --- |
| `CapabilityBoundingSet=`, `NoNewPrivileges=yes` | Root without capabilities: it reads and writes files root owns, and nothing else root could |
| `RestrictAddressFamilies=AF_UNIX`, `PrivateNetwork=yes`, `IPAddressDeny=any` | The system bus and its own sockets are all it talks over: NetworkManager, and systemd where the watch restarts a unit |
| `ProtectSystem=strict`, `ReadWritePaths=` the password agents' directory or the device vault alone | It writes where its way of opening and keeping needs, and nowhere else |
| `ProcSubset=pid` | Of `/proc`, the processes alone: it reads a caller's cgroup there to know which unit asks |
| `SystemCallFilter=@system-service`, without `@privileged` and `@resources` | |
| `MemoryDenyWriteExecute=yes`, `LockPersonality=yes`, `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, the kernel and the clock protected, private devices and `/tmp` | The rest of the baseline every unit of atomos's carries |
| `UMask=0077`, `LimitCORE=0`, its runtime directory at 0700 | Nothing it writes, and no core of it, is anybody else's to read |
| `OnFailure=atomos-update-fallback.service` where an administrator signs the machine's versions, `TimeoutStartSec=infinity`, no `Before=` but, where it asks at the console, `Before=getty-pre.target systemd-ask-password-wall.service` | A vault that does not open stops what needs a secret and nothing else, and, where an administrator signs its versions, a version on trial whose vault does not open starts the version before; a person at the console may be a while, and only what needs a secret waits -- and the console's login prompts, and the agent that would stop the console's agent once logins are allowed ([decision 0152](../decisions/0152-layer-isolation.md)) |
| `Slice=base-trust.slice` | The base's trust layer, under the base's floor of memory |
| `After=dbus.service` | After the system bus, so that at shutdown it stops before the bus does (systemd.unit(5): stopping is ordered in reverse) and a machine that stops never ends its NetworkManager agent. The agent asks the bus once; where the connection to the bus ends or fails -- its daemon died, a message could not be read, an answer not sent -- the agent has ended: a fault, as Debian's `dbus.service` names no `Restart=` and a daemon its socket starts again holds none of the names the machine's services held. It is warned of once at error level with what answers NetworkManager again -- the machine started anew -- and shown as the unit's status (`NetworkManager is no longer answered: ...`), never mended by the keyring itself, the vault held for its other callers all the same ([decision 0032](../decisions/0032-networkmanager-asks-the-keyring.md), amended 2026-12-23) |

## Cut to atomos

**Checked:** 2026-10-18

A program of atomos's own, so there is no package's unit to lay a drop-in over:
the unit is written confined. What was read: `systemd.exec(5)` as Debian 13's
systemd 257 ships it, and what `systemd-analyze security` scores the unit at,
offline.

| For | Decision | Why |
| --- | --- | --- |
| Security | `IPAddressDeny=any`, `ProcSubset=pid` added | It has no network to deny and reads no `/proc` file but a caller's: both cost nothing, and say so where systemd measures |
| Security | Not `ProtectProc=` | `hidepid=` hides from a process every one whose capabilities it does not hold (ptrace's access check, proc(5)), root's included: the keyring, which has none, would be shown none of the units that ask it, and read which unit asks from `/proc/<pid>`. The unit builder leaves it out for every root case that reads the machine's processes by number (2026-12-22); `ProcSubset=pid` stays |
| Security | `PrivateTmp=disconnected`, `RemoveIPC=yes`, `SystemCallErrorNumber=EPERM`, `TemporaryFileSystem=/dev/shm`, `DevicePolicy=closed`, `MemorySwapMax=0`, `MemoryZSwapMax=0` | The baseline and the unswapped secret every unit of atomos's that holds a key carries, written by the unit builder since 2026-12-22: no `/tmp` shared with anything, a refused call an error rather than the end of the process, no device beyond the private `/dev`, no key in swap |
| Security | Not `PrivateUsers=` | Every caller but root would read as `nobody` inside its namespace, and who asks is what it checks |
| Security | Root, not a user of its own | What it reads and writes is root's; another user would be a change to the vault's design ([decision 0031](../decisions/0031-the-vault-opened-at-boot.md)), not to its unit |
| Speed | Nothing to change | It waits on its sockets and answers a handful of requests at boot |

`systemd-analyze security` scores it **0.9** ("SAFE"), as the unit builder
writes it (2026-12-22) as the build wrote it before: 1.1 before the two
additions. The ceiling is **1.2**, `KEYRING_EXPOSURE`, the room a systemd update
moving a weight needs, as the other daemons' ceilings have. An oracle scores
the unit as each way of opening writes it, offline, in the mechanism stage.

## Claims

| Claim | Level | What is asked |
| --- | --- | --- |
| `vault:held_open/<way>` | L3 | The keyring says the vault is open ([decision 0031](../decisions/0031-the-vault-opened-at-boot.md)) |
| `vault:opened_by/<way>` | L2 | Its unit opens it the configured way |
| `vault:not_opened_stops_itself/<way>` | L2 | A vault that does not open stops what needs a secret and nothing else: the unit has no `FailureAction=` ([decision 0152](../decisions/0152-layer-isolation.md), which replaced the halt of decision 0031). Broken by `FailureAction=halt` |
| `vault:not_opened_falls_back/<way>` | L2 | Where the version is on trial, a vault that does not open starts the version before: `OnFailure=` names `atomos-update-fallback.service` (decision 0067). Broken by the unit's `OnFailure=` line taken out of it (a drop-in cannot take a dependency away), and the unit put back |
| `vault:network_never_waits/<way>` | L2 | The network never waits for a person at the console: the unit is ordered before none of the units the network is up by (decision 0152). Broken by `Before=NetworkManager.service` |
| `vault:ordered_after_the_bus` | L2 | `systemctl show --property=After atomos-keyring.service` holds `dbus.service`: the order in force as the machine's systemd loaded the unit, so that the keyring stops before the bus. Not broken: a drop-in adds to `After=` and takes nothing from it |
| `vault:holds/<entry>` | L1 | The vault the image carries, `/usr/lib/atomos/vault`, holds each entry the configuration refers to: `grep -qP '^<entry>\t'`, the names being in the clear. From the field that refers to it. Broken by taking the entry's line out of the file for a moment |
| `vault:holds_only` | L1 | For a machine of a project, whose vault is its own: the entries it holds are those it refers to and no other -- no other machine's secret is in it. Broken by adding one |
| `hardening:confined/atomos-keyring.service` | L3 | `systemd-analyze security --threshold=12 atomos-keyring.service` passes on the running machine |
| `hardening:running/atomos-keyring.service` | L3 | `systemctl show --property=ActiveState` says `ActiveState=active` |

## A secret reaches only its consumer

What the keyring gives, it gives to the one process the build named for it
([decision 0032](../decisions/0032-networkmanager-asks-the-keyring.md),
[decision 0033](../decisions/0033-the-runtime-vault.md)), and nowhere else:
not into the journal, not onto the console, not onto a disk. A secret there
is one every reader of it has, and cannot be taken back. That is an absence,
and the absence is the property, so it is observed on a booted machine rather
than argued: a security invariant of class S ([decision
0279](../decisions/0279-the-rules-and-checks-of-the-test-strategy.md)).

The vaulted machine's acceptance test,
`a_virtual_machine_opens_its_vault_from_its_hypervisor`, searches four places
for every secret its vault holds -- each entry of the vault the image carries,
opened with the machine's own passphrase, with that passphrase and the
administrator's -- each as its bytes, in base64 wherever it lies against the
encoding's groups of three bytes in what was encoded, and in hexadecimal of
either case; each place as it is and with its line ends taken out, so that
base64 wrapped into lines, as PEM writes it at 64 characters and MIME at 76,
is seen across them; and for a control beside them that must be found there:

| Place | How it is read | Its control |
| --- | --- | --- |
| The console | What the machine said from power-on | The machine ID `atomos-init` says |
| The boot's journal | `journalctl --boot --output=export` as root over SSH: every field of every record, the command lines (`_CMDLINE`) among them | The keyring's record of giving NetworkManager the PPPoE password |
| The disk the machine left | Its overlay over what the build wrote, the machine powered off, read whole as `qemu-img` reads it, where it holds data -- on this machine, which keeps its state in memory, the ESP and the build's layout | The machine ID, which `atomos-init` keeps on the ESP |
| The system its image carries | Every file of the squashfs, read whole by `unsquashfs -pf`: the squashfs compresses what a search of its bytes would miss | The carried vault's line of the password's entry, whose name it keeps in the clear |

A control not found fails the test: a place read as empty is no pass, as in
the Secret Service's test ([decision
0242](../decisions/0242-atomos-s-own-secret-service.md)). A secret found is
said by its entry's name and its form, never by its value; the search
itself -- a needle across two reads, every stretch of a disk's data past its
holes, base64 across a line's end, the message of a secret found -- is
proven on files of the test's own. Outside what it
sees: a form only the consumer derives (a key it decodes from base64); a
secret split by a hole's edge on the disk, which only zeros would border;
the
keys the keyring derives and hands nobody (the device vault's); what the
machine makes as it runs and the keyring keeps (its SSH host key, in the
device vault, in memory on this machine); and the consumer's memory, which
is where a secret given is meant to be. Its requirements are REQ-VAULT-66,
REQ-VAULT-73 and REQ-VAULT-132, which the vault's page of the specification
defines once that page lands (roadmap M4.161 lands after it).

## Related

- [the vault at boot](../planning/the-vault-at-boot.md) — how it came to be
- [atomos-init](atomos-init.md) — what runs before it

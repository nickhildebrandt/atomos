# atomos-keyring

The one process on a running machine that holds its vault open (Q-115), in the
image wherever the vault opens at boot. It starts before anything that needs a
secret, opens the vault the image carries the way the configuration says — the
unlock key its TPM keeps, which the early unit opens from the seal on the ESP
and hands to it, the keyring never opening the seal itself
([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)
as amended 2026-12-29), a passphrase asked through systemd's password agents,
or the credential a virtual machine's hypervisor passes (Q-123) — and tells
systemd it is ready only then. Nothing below it waits for it: it stands in the base's trust layer,
above the network, and NetworkManager asks it as its secret agent, so a
connection that needs a secret comes up once the agent is there and the
network itself never waits for a person at the console
([decision 0152](../decisions/0152-layer-isolation.md)). A vault that does
not open is never worked around -- a wrong passphrase is asked again -- and
never takes the machine down (Q-499; decision 0152 §7 as amended
2026-12-26): see [a vault that does not open](#a-vault-that-does-not-open).

Its command line names what runs: `atomos-keyring [--keyboard=LAYOUT]
tpm|passphrase|hypervisor [KEPT-IN]`, the keyring itself, the vault opened
the way the command names and the device vault in `KEPT-IN`;
`atomos-keyring [--keyboard=LAYOUT] early WAY`, the early unit
([below](#the-early-key)); `atomos-keyring keep ENTRY FILE`, a file handed
over to keep; and `atomos-keyring opened` and `atomos-keyring kept`, the
gates' steps. It is read by its tree as every program of atomos reads its
own, GNU's way: it answers `--help` and `--version`, and refuses any other
line with status 2 before it opens anything -- a unit's wrong line is a
refusal, never a vault that does not open.

Once it is open, the keyring answers the vault the image carries at once, and
the device vault on the first pool once that is placed: it waits for no
mount of the device vault
(the coordinator's K3 of 2026-12-30, roadmap M5.284). Where a pool keeps the
device vault, the keyring starts with it not placed and opens it where it is
at the first question of the start's two units -- `atomos-device-vault-record.service`
and the device vault's gate, `atomos-device-vault-kept.service`, each ordered
after the job of the device vault's mount, which ends once its dataset is
mounted or its pool's import failed (`decided::placed`, `Kept::placed`). On
its pool it is opened, or left to the record's word where its file is not
there; off it -- a pool that did not appear -- it is refused as not open,
never kept in memory in its place, and what takes from it is held, the SSH
server among it: no start makes a new SSH host key where one was kept
(D-20261230-0055). Before it is placed, nothing it would hold is given or
kept, a router pair member's certificate not issued at this start among
it. Only a machine with no pool at all keeps it in memory, from the start
(Q-114). The keyring's unit still follows systemd's tmpfiles, which make
the bus's directory it binds and run after `local-fs.target`, so after the
pool's mounts. That order stays while NetworkManager and its bus are
there and falls away with them, once atomos's own network manager replaces
both (roadmap M21.27; the coordinator's ruling (C) of 2026-12-30); an
early unit of the keyring's is earlywindow's.
Then it answers: NetworkManager for the secrets
its profiles leave to an agent ([decision 0032](../decisions/0032-networkmanager-asks-the-keyring.md)),
systemd for the credentials of the units it starts — the SSH host key, which
the host key agent holds for `sshd`,
[`atomos-dyndns`](../modules/dyndns.md)'s secret — and the units that hand it
something to keep ([decision 0033](../decisions/0033-the-runtime-vault.md)) —
each as the tables the build wrote say, and nobody else.

### A device vault made once, and never made anew

The device vault's file is made once, where the record of what its pool
was given holds it planned ([decision 0033](../decisions/0033-the-runtime-vault.md)
as amended 2026-12-27, as ported 2026-12-29; the owner's
D-20261225-0413-3, "never created empty"). That record -- the user property
`atomos:made` of the pool's root, `atomos_pools_model::datasets` -- is
atomos's one record of what was made; its entry for the device vault is a
thing made in its dataset, `<pool>/atomos-keyring#vault`, planned by the
pool's creation itself, in the same property it writes the pool's own entry
with, and on the pool that keeps the device vault alone. Where the file is
not there as the keyring starts, the keyring neither opens nor makes it,
and holds back every give and keep that reaches it until the start says
which it is. The record is ZFS's to read, and the keyring neither links ZFS
nor holds a power of it, so two units ask it on a socket of its own,
`/run/atomos-keyring/device`, each told apart by the unit its process runs
in (`atomos-peer`), as the keyring's other sockets tell who asks -- never by
what it says:

- **`atomos-device-vault-record.service`** runs `atomos-pools vault <pool>
  <dataset>`, the pool's program, root in the machine's user namespace
  where ZFS answers (`Root::DeviceVaultRecord`, a case of its own: shown
  the keyring's one socket of `/run`, a PID namespace of its own,
  refused the calls that need a capability and those that change what the
  kernel grants it, as the keyring's units are,
  [decision 0327](../decisions/0327-who-acts-on-the-service-manager.md)
  as amended 2026-12-27; `systemd-analyze security` scores it 1.2, under
  its ceiling of 1.5, `DEVICE_VAULT_RECORD_EXPOSURE`). It reads the record and says one of two words:
  `make`, where the entry is planned -- the keyring makes the device vault
  then, empty, said at the info level as `keyring-device-vault-made`, and
  the act records the entry made once the keyring answers it made or kept --
  and `lost`, where the entry is made or found, or is absent on a pool that
  has a record. A record that cannot be read, or does not read as one, is
  said by the act at the error level, and nothing is asked. A start cut
  after the pool's creation and before the making finds the entry planned
  and makes the device vault, said once; one cut after the making and
  before the record finds the file there and the entry planned: the keyring
  opens it, answers it kept, and the entry is recorded made, nothing made.
  The keyring never makes the device vault where a file is there, readable
  or not, and leaves that file as it is.
- **`atomos-device-vault-kept.service`**, the device vault's gate, runs
  `atomos-keyring kept` once the other had its turn: it ends well where the
  keyring keeps the device vault, with 69 -- declared its success, as the
  vault's gate's measured state is -- where it is refused, and fails only
  where the keyring does not answer. The keyring's verdict, each said once
  at the error level on the console and in the journal as its own message
  of the catalogue, which the alert and the keyring's status name:
  - **lost** (`keyring-device-vault-lost`), only where the record's act
    said `lost`: what it kept -- the SSH host key, the router pair's
    certificates -- is gone, and nothing written in its directory;
  - **not open** (`keyring-device-vault-not-open`), where the directory
    configured for it is not on its pool at this start -- the pool not
    imported, the dataset not mounted --, as the device vault is placed,
    once its mount's job has ended: nothing is lost, and no device vault is
    ever kept in memory in its place;
  - **unopened** (`keyring-device-vault-unopened`), where it is on its pool
    and its file there does not open as it is placed -- made by another
    vault, changed since it was written, unreadable, or holding a name the
    vault the image carries holds too: nothing is written over it, and the
    record's act is answered the refusal, never `lost`;
  - **not made** (`keyring-device-vault-not-made`), where the making failed
    at this start: the record still holds it planned, and the next start
    makes it;
  - **not known** (`keyring-device-vault-not-known`), otherwise: the
    record's act failed, was not started, ran out of its time or could not
    reach the keyring, so the machine's storage gave no answer; said naming
    `atomos-device-vault-record.service`, whose journal says why, and never
    taken for a loss.
  - **behind** (`keyring-device-vault-behind`), where the file is behind
    its anchor in the TPM (REQ-VAULT-363, decision 0019 as amended
    2026-12-31) -- an older copy put back, the TPM cleared, or the counter
    raised from another system --, or carries a count while the counter was
    never begun, its index laid again or the machine set back to its first
    start: the counter is begun only by the act that makes the device
    vault, never over a file that is there. The file carries, under its
    seal, the count it asked the counter at `0x01A70012` to reach as it was
    last written; the keyring opens it only at the counter's count or one
    above it -- a raise cut off, done then -- and writes each copy with the
    next count, synced, before it raises the counter. Refused and never
    repaired;
  - **unanchored** (`keyring-device-vault-unanchored`), where the anchor
    does not read: its index missing or another's, or the TPM refusing.

A machine with no pool at all keeps the device vault in memory, as Q-114
has it, and says so (`keyring-device-vault-in-memory`).

Every unit that hands the keyring something to keep, and the SSH host key's
agent, requires the gate, starts after it and starts only where the keyring
holds the device vault open -- its marks' directory,
`/run/atomos-keyring/kept`, is there exactly then
(`ConditionPathIsDirectory=`): made as the keyring opens or makes it, and
gone with the keyring's runtime directory when the keyring ends; the socket
that gives secrets would not do, as it is there wherever the vault is open
-- by the unit module's rule for what hands over and the SSH module's
agent; and `ssh.service` asks the same of a drop-in of its conditions,
beside its package's own: where the device vault is refused, no host key is
made anew (`sshd-keygen.service` is not started) and the SSH server does
not start -- skipped, never failed, and no dependency failed -- while the
keyring and everything else run. The server is a check of the boot's
assessment (Q-383): skipped, it holds no version on trial back for the
machine's state, which is never the version's, and `boot-complete.target`
is reached; a server that fails for any other cause holds it back as
before. A give of an entry a unit keeps is refused with the same cause. A
router pair member's certificate is issued at every start from the pair's
authority in the vault (decision 0128) and given; only its keeping fails,
said as a warning.

The ways back: where the device vault is not open, the pool brought back and
the machine started again; where it is not made, what the entry names mended
and the machine started again; where it is not known, what the record unit's
journal names. Where it is behind or unanchored, the device vault kept anew
by the act that recovers the machine under the administrator's key, which
names its cause -- the machine's own chip cleared, or a new one -- and is
said as `keyring-device-vault-kept-anew` (the acts are 05-recovervault's and
06-recoverchip's). Where it is lost, no backup puts it back: a device vault
is never sent to the site's backup hub, and `atomos restore` puts back the
datasets of the pool's key, never the early key's, so what an earlier image
sent of it is never restored (D-20261230-0900). Where it is behind or lost,
a new installation on the same TPM makes a device vault that is refused as
behind (`keyring-device-vault-behind`); where it is unanchored, the new
installation's device vault is refused as unanchored
(`keyring-device-vault-unanchored`), as its first start lays nothing beside
the indices it finds; in both, while the earlier installation's anchors
stand, until installing renews them under the TPM's owner authorization
(REQ-VAULT-374; 06-tpmownerauth, roadmap M4.64). Each refusal says on the
console the device vault's file or directory, that the SSH server is held
and why, and its way back.

Until the SSH host key is born in the TPM (block 04-hostkeytpm1), a pooled
machine keeps its host key in the device vault alone, so a machine whose
device vault is refused serves no SSH: the console stays the way in, and
Setup. Its tests read such a start at its console, and ask what needs a
shell of a start whose pool is let go while it runs, where the same lines
of each act run.

A `PPPoE` session NetworkManager dials is paced by it too, one activation at
a time ([decision 0032](../decisions/0032-networkmanager-asks-the-keyring.md),
amended 2026-12-27): let dial once NetworkManager took the keyring, held back
once its password was given, let dial again at once where the activation came
up -- a line gone after it came up is dialled again at once -- and, where it
ended without coming up, only after quirk Q-11's wait: half a minute, doubling
with each one in a row to five minutes, each spread by up to a fifth. A line
cut after the password and before the session came up is waited out as a
refusal too: nothing NetworkManager says tells the two apart (roadmap M4.246,
until M21.25). The first of a row is said once at error, with the vault's
entry and `atomos vault set <entry>`; the unit's status says how many in a
row, whether it waits and the entry's command, beside "NetworkManager asks it
for its networks' secrets", for as long as it lasts. That is where a person
sees it: the journal, which `atomos-node` ships where the project has a
receiver, and `systemctl status atomos-keyring`; no metric says it yet
(roadmap M7.107). A wrong password is tried about every five minutes from
then on, never about every tenth of a second, as NetworkManager alone tries
it.

The unit's status has two parts, each with one writer: first what the vault
and its device vault say (`The vault is open, 3 entries, and 0 kept on this
machine`), which the start's word on a device vault not there may change
while the keyring runs, then, once its agent said anything, what the agent
says. Every change of either tells systemd both, so that a device vault the
start made after NetworkManager took the keyring -- a pool imported late --
leaves "NetworkManager asks it for its networks' secrets" standing (roadmap
M0.758).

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
machine's vault alone ([the CLI](../../manual/src/concepts/what-a-build-delivers.md)). A build
issues another in its last sixty days, so every monthly build issues
another. Whoever is root on the machine can
sign names of the domain with it until it ends, and nothing more: never for
the root's ten years, never another machine's intermediate. Its key is a key
of the machine's vault, which its TPM opens at boot -- not born in the TPM.
That is a named debt against Q-343 and Q-489, no exception: it landed
because it took the root's own key off the machines, and roadmap M4.207
removes it, the key born in the machine's TPM and issued against its
attestation, once blocks 04-hostkeytpm1 and 47-attestation have landed.
Until then nothing new uses a vault-held intermediate: its users are the
time server's NTS key exchange and, on a machine that carries one for that
already, the resolver's front for DNS over TLS -- no machine is issued one
for the front alone, and one that would serve DNS over TLS and carries none
is refused by `atomos validate` (decision 0392 point 2, as amended
2027-01-01; REQ-VAULT-365). Both keep the debt and its one end, the key
born in the TPM (block 06-issuingkey, roadmap M4.207). The test
`every_example_machine_s_vault_holds_intermediates_for_nts_and_dns_over_tls_alone_and_never_the_root`
holds that list over every example machine, and no third (REQ-VAULT-364).
The issuing stays the keyring's where the site authority issues on the
project's plane (roadmap M18.7): the machine's own services
below the plane -- NTS, DNS over TLS -- take their certificates from the
machine's own intermediate (roadmap M4.207), and the site authority reads
[decision 0415](../decisions/0415-one-revocation-list-on-every-machine-and-one-check-for-every-program.md)'s
table of standing before it issues or renews, so a revoked subject gets
nothing. The code that issues is `atomos_pki::authority`, which the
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
not start leaves the networks unserved and the machine's own clock kept. The
resolver's service of DNS over TLS, `atomos-resolver-tls.service`, is issued
`dns.pem` and `dns.key` the same way and serves port 853 with them in front
of Unbound (Q-634,
[`unbound`](../modules/unbound.md#the-front-atomos-resolver-tls)): it alone
waits for the keyring, and Unbound answers on port 53 without it.

**A machine not updated for ninety days** has an intermediate that has
ended. The keyring issues the time server no certificate and says so every
day as critical; the server, started with its certificate not given,
serves as one whose vault did not open (Q-499): NTP plain, NTS with the
negative acknowledgement alone, and the key exchange refused at once, so
that its clients fall back to plain NTP at once (Q-263's fallback). The
time is served, without its authentication, until an image built since
brings another intermediate
(`a_machine_started_with_an_intermediate_that_ended_says_so_every_day`).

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
(`issue::issued_at_start`, then `issue::kept_as_placed` once the device vault
is placed): a vault without the machine's issuing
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
one cannot be issued: a member's certificate, key and anchor are kept in one
write, and the device vault changes only once the file is replaced whole,
so a write that fails leaves the set kept before held and on the pool,
whole. A failure after that -- the directory not flushed to the disk, a
mark not made -- leaves it kept, and is said so. On
a pool the device vault keeps them across a
boot; kept in memory, on a machine without one, for that boot alone. The
device vault opens with a key derived from the vault, so nothing is kept
or given where the vault does not open: that machine runs without its
secrets ([below](#a-vault-that-does-not-open)), and the member's Kea, given
its credentials empty, decides as above.

## A vault that does not open

Q-499 (the owner, 2026-12-16; roadmap M7.34): failure is local. Where the
vault does not open -- no seal that reads, a seal refused, another TPM or
Secure Boot state, a credential that does not open it, nobody to ask -- the
keyring's outcome is `Degraded` with its cause (`atomos_keyring::state`),
never a halt:

- **The alarm.** It says the operational finding
  [`vault-not-opened`](../warnings/vault-not-opened.md) at the critical
  priority, on the console and in the journal, with the cause and the way
  back its cause has -- atomos Setup's recovery of the vault, planned
  (M8.24), where the TPM opened nothing, as the vault is never asked for on
  such a machine (Q-484), or where what keeps the vault is damaged; the
  right passphrase at the next start where it was missing or wrong -- at
  every start until it opens. Its status says the same.
- **Up, and typed.** It tells systemd it is ready, and answers every
  question with "not opened": a hand-over to keep is refused, saying why;
  NetworkManager is answered `NoSecrets`, with the cause, for every network
  the table names -- so exactly the networks that need a secret stay down.
  It makes no socket that gives a credential (`/run/atomos-keyring/give`):
  systemd gives a credential a unit starts without its default -- the
  words "not given: its source gave nothing at this start", as systemd 257
  takes no empty one -- as a router pair member's Kea and chrony are given
  them (decision 0128).
- **The gate.** `atomos-vault-opened.service` runs `atomos-keyring opened`
  once the keyring is ready. It ends well where the keyring made its socket
  that gives secrets -- there exactly where the vault opened. Where the
  machine's measured state keeps the vault shut -- the one cause that is
  never the version's -- the keyring leaves an empty mark,
  `/run/atomos-keyring/measured-state-changed`, before it is ready, and the
  gate ends with 69 (`EX_UNAVAILABLE`), which its unit declares its success
  (`SuccessExitStatus=69`). For every other cause it fails. It wants the
  keyring, never requires it, and gives its verdict once a boot. Every unit
  given a credential by the keyring that it cannot start without --
  WireGuard's and PPPoE's are NetworkManager's, above; an encrypted pool's
  key, the updater's receiver, the backups', `atomos-dyndns`, the SSH host
  key's agent, the journal's shipper -- and every unit that hands it
  something to keep -- the SSH host key's maker -- requires the gate, starts
  after it and only where the giving socket is there
  (`ConditionPathExists=/run/atomos-keyring/give`), by the unit module's one
  rule, never by a module naming it: such a unit does not start -- a
  dependency failed where the gate failed, a condition unmet where it ended
  with 69 -- and everything else -- the LAN, DHCP, DNS, routing, the
  firewall, the clock -- runs. A credential a unit says it starts without
  is no such need: chrony keeps the clock from its NTS servers, and serves
  no NTS of its own while its certificate is not given (the coordinator's
  ruling of 2026-12-24 on Q-499).
- **A version on trial** (decision 0067). The gate's failure starts
  `atomos-update-fallback.service` at once (its `OnFailure=`, where an
  administrator signs the machine's versions, names
  `atomos-update-check-failed.target`, which wants the fallback; decision
  0152 §7 as amended 2026-12-26), which counts a try off and starts the machine again, so a
  version on trial whose vault does not open falls back to the one before -- which may
  well open it, where the machine is reachable only at its console while
  the vault is shut. The one exception is the machine's measured state:
  another PCR 7 is a firmware update or a certificate enrolled, never the
  version's doing, and with the gate ended as declared and every unit that
  needs the vault skipped, no unit fails, the trial is marked good, and
  atomos Setup's `recover-vault` is reached from it (the coordinator's
  ruling of 2026-12-24 05:35). The keyring tells it apart by the PCR 7 the
  seal records ([what atomos keeps in the TPM](tpm.md#the-vaults-seal)):
  only where the seal's policy is this start's worked out under that PCR 7
  -- the same image's key and reference -- is it the machine's change; a
  seal made for another image's key, or one whose record is not what its
  policy was made for, is refused as no seal of this moment, and the trial
  falls back. Not yet told apart: a version signed under another db
  certificate than the one the seal was made under, which moves PCR 7 too
  (open; draft brief `vaultcertificate`).
- **The early key** (Q-399) has an outcome of its own: one that does not
  open is said the same way, and its unit ends without giving it and fails
  as the vault's gate does -- a version on trial falls back to the one
  before, one that ran well runs on without what the key opens -- as an
  early key given that does not load does: never a halt (decision 0152 §7
  as amended 2026-12-30, citing Q-499). The one exception is the
  machine's measured state, where the early unit says it is ready and ends
  with 69, declared its success -- ready first, by the keyring's one way
  out with that status, since systemd fails a notify unit `protocol` whose
  process ends before it said so (attack-r20-1) -- and fails nothing: the
  device vault's and the journal's datasets stay shut -- no device vault
  held, and the journal in `/run` for that start, the alarm on the
  console and in that journal -- as `atomos-early-key.service` starts only
  where the early unit's socket is there
  (`ConditionPathExists=/run/atomos-early/give`).
  Its datasets wait for the early unit alone, never for the gate, which
  needs them first. Their mounts are skipped, never failed, where the key
  was not loaded -- each conditioned on the start of the act that loads it
  ([storage](../modules/storage.md)) -- and what keeps its state there is
  skipped where its dataset is not mounted, by the unit module's one rule,
  but Kea and the threat feeds' fetcher, which run on in memory for that
  start; the journal stays in `/run`.

What fails once the vault is open -- the device vault, a table, a socket --
ends the keyring with its reason at the critical priority. At boot the gate,
which runs once the keyring started or failed, finds no socket that gives,
the keyring's runtime directory gone with it, and fails: what needs the
vault does not start, and nothing else stops. A keyring that ends later
takes nothing down that already has its secret.

## The expiry watch

Where it issues, the keyring watches what it issued for as long as it runs
(Q-162, Q-202): at start, and again as each thing comes due. What it watches
comes with the wall clock -- the day an authority begins to be said to end,
the moment a certificate is to be issued again -- so it waits for the earliest
of them on atomos-event-loop's `WallTimer`, the one timer of the wall clock,
armed for that moment of `CLOCK_REALTIME`, and looks at nothing in between;
the timer is woken as the clock is set (`TFD_TIMER_CANCEL_ON_SET`), which
wakes the watch at once to judge what is due by the clock as it is then. Only
what stands is looked at again a day later: an authority that ends, said
again, and what did not succeed, tried again; so is a device vault not
placed yet, whose placement may give a router pair member the certificate
kept from before, which the watch issues again at its next look. The timers are made at start,
before the keyring serves anything: where the kernel makes none, the keyring
does not start, as with any other part of its start. After that only their
moment is set.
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
  it, which take it as they start: `atomos-time-serve.service` and
  `atomos-resolver-tls.service`. A unit systemd did not restart is said as critical, with the date the certificate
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
several times.
Only the test fitting writes that file, into the image of a machine under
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

## What a person is asked

Where the vault opens with a passphrase, the keyring writes one question for
systemd's password agents, the console's and the serial line's, which every
agent shows as it is: one line, as the agents' protocol has one
(`Message=` of the question's file, which systemd 257's agent reads as it
stands). It names the keyboard layout the passphrase is typed in, by the
configuration's code, before it asks, and the machine by its name:

```text
Keyboard layout: de (on a serial line, the terminal's). Enter the passphrase of the vault of intranet:
```

The layout is told the keyring by its unit, before its other arguments
(`atomos-keyring --keyboard de passphrase`, `atomos-keyring --keyboard de
early passphrase`), from the same `keyboard` the console's keymap
is loaded from ([keyboard](../modules/keyboard.md)); a unit that names none
asks nobody, and says why. On a serial line no keymap of the machine's
applies: the terminal at its other end sends what its own layout types,
which the question says, since every agent shows the one question. The
early key is opened with the vault's passphrase, so its question is the
vault's.

What follows the question on the row is systemd's agent's own: ` (press TAB
for no echo)`, then a mark for each character typed (`ask_password_tty`,
systemd 257). The question asks with `Echo=0` and no `Silent=`, so that a
person sees that each key arrives -- what tells a keyboard that types nothing
from one that types another layout -- and may still press TAB to show
nothing at all, where somebody beside them could count.

Every unit that asks and every agent that reads the answer starts after the
console's keymap is loaded, by an edge the unit builder writes
([systemd-unit](../modules/systemd-unit.md), "What is typed at a console"):
never by timing alone.

## The early key

On a machine whose first pool is encrypted, and on every machine whose TPM
opens the vault, the keyring is started once more before it opens the
vault, as `atomos-keyring early <way>` (with the layout before it where a
person is asked, as above), by `atomos-early-unlock.service` (Q-399;
roadmap M4.60): it opens the vault the image carries,
`/usr/lib/atomos/vault`, the way the vault opens -- the unlock key it opens
from the TPM's seal, before any pool is read (below); the
passphrase asked through the password agents, asked again where it is
wrong; or the hypervisor's credential tried once -- derives the machine's
early key from the unlock key that opened it (HKDF-SHA256 under the label
`"atomos early key"`), and tells systemd it is ready. Nothing of the early key
is kept anywhere: the pool holds no line of it, and the same key is derived
at every start, the first included (Q-370), where `atomos-early-key.service`
makes the datasets with it. Then it answers at `/run/atomos-early/give`:
`atomos-early-key.service` alone is given the key, as the credential `key`
its `LoadCredential=` names, and `atomos-keyring.service` alone the
device's own key a passphrase reached -- a person's, or the hypervisor's
([below](#where-a-passphrase-opens-the-vault)) -- which the keyring
opens the vault with rather than asking or deriving again: a start derives
from a passphrase once, and where the TPM opens the vault, never (decision
0258, as amended 2026-12-23). Where the TPM opens it, the early unit hands
the keyring the unlock key it opened from the seal, and the keyring opens
the vault with it and the master wrap beside the seal, never asking the TPM
(decision 0258 as amended 2026-12-29); where no dataset is the early key's
-- no pool, or a first pool that is not encrypted -- the early unit runs as
`atomos-keyring early tpm without-early-key`, gives no early key, and holds
the unlock key for the keyring alone. An unlock key handed over that does
not open the vault is said and passed over for the way's own means: the
hypervisor's credential read, the passphrase asked, or the TPM asked, which
says the cause it keeps the seal shut for.
Each is given once; it ends when both are, or when the keyring has taken
the unlock key: the keyring starts after `systemd-tmpfiles-setup.service`,
so after the local filesystems, and the device vault's mount among them
waits for the early key, so an early key still held then is asked for by nobody,
and is said given to nobody. No clock ends it (the coordinator's ruling of
2026-12-30 on block earlywindow): the unlock key is held until the keyring
takes it or the keyring's unit has ended without it, however long a first
start takes to create and import its pools -- on the TPM's way the seal is
opened once a start, and a key given up by a timer would leave the vault
shut until the next. The early unit is bound to the keyring
(`BindsTo=atomos-keyring.service`, systemd.unit(5)): a keyring that runs
and then fails or is stopped, or whose own start fails, stops it at once,
the key with it. A keyring whose start ends with its state unchanged --
cut short by a unit it needs, its job cancelled, or skipped by a
condition -- stops nothing so: `atomos-early-handed.target`, which
`multi-user.target` wants, requires the keyring running (`Requisite=`) and
fails then, and its failure starts `atomos-early-ended.target`, which
conflicts with the early unit and stops it (archreview-r173 R173-7 (c)).
The emergency target conflicts with it too: a start whose local
filesystems failed reaches it with those jobs cancelled. Stopped, the
early unit ends by `SIGTERM`'s default action, and the kernel zeroes the
pages of its keys as it frees them (`init_on_free=1`). The keyring starts
after the early unit on every way that writes one, never beside a key it
still holds. A boot that never reaches `multi-user.target` --
`rescue.target` -- starts no early unit where nothing else asks for it,
as on a machine whose TPM opens the vault and whose first pool is not
encrypted, and the vault stays shut there: that is wanted, as no console
of any machine offers a login (D-20261226-1715). The way
the early unit holds the unlock key on is the way the keyring's unit is
shown its socket and the way it is bound: on every way. A key that does not open is said as a vault that does
not open is, and ends its unit without giving it, which keeps shut the
datasets it opens and nothing else (Q-499). Its unit is the keyring's, confined the same way,
with no device but the TPM where the TPM opens the vault, held under the
same ceiling.

## Where the TPM opens the vault

atomos Setup seals the vault's unlock key K once, at installation -- 32
bytes, from which the vault's wrapping key and the early key are derived by
HKDF, so that no start derives anything from a passphrase (decision 0258 as
amended 2026-12-23) -- on every ESP of the boot set, as `EFI/ATOMOS/vault/vault.tpm`
([what atomos keeps in the TPM](tpm.md#the-vaults-seal)); nothing on the
machine seals it again. The early unit opens it, once a start, before any
pool is read, and hands the unlock key to the keyring; the keyring never
opens it: where the early unit handed nothing, it loads the seal and holds
it to this start's moment to say the cause it stays shut for as it stands,
unsealing nothing. The early unit: the seal read from the ESP
(`/efi/EFI/ATOMOS/vault/vault.tpm`), loaded under the TPM's storage key, held
to the vault's seal -- its kind, its attributes, its policy for this start --
and unsealed in a policy session with the image's signature of PCR 11
(`/run/systemd/tpm2-pcr-signature.json`) and its public key
(`/run/systemd/tpm2-pcr-public-key.pem`). A seal that is not the vault's, or
that the TPM does not open, is refused with its reason, and a place of the
boot set that keeps no seal which reads is said as a warning. The unlock key
stays in the memory of the processes that hold it: no file under `/run`
carries it; the early unit hands it to the keyring over its socket alone.

**K is the device's own** (decision 0258 as amended 2026-12-24): Setup makes
it at random as it installs the machine, from the kernel's and the TPM's
random bytes, and wraps the image's vault's master key under it, beside the
seal, as `EFI/ATOMOS/vault/master`. Beside the seal it opened, the keyring
reads that wrap -- 0 to 108 bytes of text, a place without one, or with one
that does not read, refused as no master wrap with the reason -- and opens
the vault the image carries with the master key from it; the device
vault's key and each pool's are derived from K, so two installations of one
image share none, and it says the key's fingerprint (`the vault is opened
with this device's own key, its fingerprint ...`), never the key. A wrap
that K does not open is said as the TPM having opened no unlock key of the
vault, its way back atomos Setup; a vault the image carries that does not
hold under the wrap's master key -- one made anew -- is said as sealed under
another master key than the one this device keeps, its way back installing
the machine again, and the vault's gate fails, so that a version on trial
falls back. Setup also escrows K to the project's
recovery key beside the seal (`EFI/ATOMOS/vault/escrow`), which the keyring
never reads: it is for recovery without the TPM.

The signed value of PCR 11 holds only until the first phase word is
measured into it -- on a machine with a pool `atomos-pools`, by
`atomos-pcrphase-pools.service` before any pool is created or imported,
otherwise `sysinit` (decision 0065 as amended 2026-12-29) -- so for the
TPM's way both units run without default dependencies, after `tpm2.target`
and systemd's early TPM and PCR units (`systemd-tpm2-setup-early`, which
makes the storage key the seal loads under, `systemd-pcrmachine`,
`systemd-pcrfs-root`; the keyring after `systemd-tpm2-setup` too, which
only copies the storage key's public half to `/var/lib/systemd` and
measures nothing, so the early unit and the barrier do not wait for it --
systemd 257's `tpm2-setup.c`, read for decision 0065's amendment), before
`sysinit.target`, given `/dev/tpmrm0` and the group `tss` through the TPM
role `VaultOpener`; the early unit is ordered after nothing of a pool's
and before the barrier, and the keyring after the early unit, which it
wants. Once the claims are asked, `atomos-keyring shut` asks the TPM for
the seal as root, and the claim `vault:seal_shut/tpm` holds where the TPM
refuses it for its policy.
The program links the TPM Software Stack on every image (decision 0074 as
amended 2026-12-23). A passphrase is never asked for on such a machine
(Q-484): where nothing opens, the keyring says that the vault is recovered
through atomos Setup, and the machine runs without it ([a vault that does not
open](#a-vault-that-does-not-open)). The seal records the PCR 7 it was made
for, after its two halves: where its policy is not this start's, the keyring
works it out again under that PCR 7, and where that is the policy the TPM
loaded, the seal is this image's, made under another Secure Boot state -- the
machine's measured state changed -- and said as that.

## Where a passphrase opens the vault

**K is the device's own on this way too** (decision 0258 as amended
2026-12-27): the installation makes it as the TPM's way does, and keeps it
on every ESP of the boot set beside the master wrap and the escrow, as
`EFI/ATOMOS/vault/unlock` -- the key wrap: K sealed under a key derived by
HKDF-SHA256 from the image's unlock key, under the label `"atomos device
key wrapping"`. The passphrase -- typed, or the hypervisor's credential -- is
derived once by Argon2id at the cost and salt of the vault's header to the
image's unlock key, which opens the key wrap and nothing else. The key wrap
gives K, K opens the master wrap beside it, and the device vault's key, each
pool's and the early key are derived from K, so two installations of one
image share none; the keyring says the key's fingerprint, as on the TPM's
way. Each place of the boot set that keeps no key wrap or master wrap that
reads -- 0 to 106 bytes of text for the key wrap, to 108 for the master
wrap -- is said as a warning, with the reason.

A passphrase that opens no key wrap is asked again, the derivation being
the delay (decision 0031). Where it is the image's -- it opens the vault the
image carries -- and still no key wrap the boot set keeps opens to a K its
master wrap opens with, the device's installation was cut short or its files
were changed: the keyring says so ([a vault that does not
open](#a-vault-that-does-not-open)), its way back installing the machine
again with atomos Setup or recovering its key from the escrow. Where key
wraps are there and none opens with the image's key at all, two causes look
alike -- the vault made anew since the device was installed, which the
version before opens, or key wraps that were changed -- and the keyring says
both, each with its way back. The key wrap lives as long as a passphrase
opens the vault at boot (roadmap M20.4).

## Its unit

`/etc/systemd/system/atomos-keyring.service`, written by the keyring module
([keyring](../modules/keyring.md)) through the unit builder: root — what
it reads and writes is root's, the vault, the device vault and the
credentials systemd keeps — with nothing a root process could otherwise do.

| What | Why |
| --- | --- |
| `CapabilityBoundingSet=`, `NoNewPrivileges=yes` | Root without capabilities: it reads and writes files root owns, and nothing else root could |
| `RestrictAddressFamilies=AF_UNIX`, `PrivateNetwork=yes`, `IPAddressDeny=any` | The system bus and its own sockets are all it talks over: NetworkManager, and systemd where the watch restarts a unit |
| `ProtectSystem=strict`, `ReadWritePaths=` the device vault alone | It writes where its way of keeping needs, and nowhere else |
| `TemporaryFileSystem=/run`, `BindReadOnlyPaths=` the notify socket and `/run/dbus` -- never left out: a bind is made once, as the unit starts, and the directory is there before it, made by the keyring module's `tmpfiles.d` rule ([decision 0327](../decisions/0327-who-acts-on-the-service-manager.md) as amended 2026-12-28) -- and for a passphrase `-/run/atomos-early`, for the TPM the image's signed PCR policy, `-/run/systemd/tpm2-pcr-public-key.pem` and `-/run/systemd/tpm2-pcr-signature.json` -- `BindPaths=` the password agents' directory, `X-AtomosManagerByBus=` | Of `/run`, what it needs alone: systemd's private socket and its Varlink services, which take root for an administrator, are not there ([decision 0327](../decisions/0327-who-acts-on-the-service-manager.md)); the bus is, said why |
| `PrivateUsers=yes` | Root to all it reaches, but no other process's root, working directory or descriptors open to it through `/proc/<pid>` |
| `ProcSubset=pid` | Of `/proc`, the processes alone: it reads a caller's cgroup there to know which unit asks |
| `SystemCallFilter=@system-service memfd_secret`, without `@privileged` and `@resources` | `memfd_secret(2)` for the secret memory every key it holds lies in, which the kernel itself does not map ([decision 0156](../decisions/0156-simplification-audit-first-measured-cuts.md) as amended 2026-12-27) |
| `MemoryDenyWriteExecute=yes`, `LockPersonality=yes`, `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, the kernel and the clock protected, private devices and `/tmp` | The rest of the baseline every unit of atomos's carries |
| `UMask=0077`, `LimitCORE=0`, its runtime directory at 0700 | Nothing it writes, and no core of it, is anybody else's to read |
| `StandardError=journal+console`, `TimeoutStartSec=infinity`, no `Before=` but, where it asks at the console, `Before=systemd-ask-password-wall.service` | Why a vault does not open is said where a person at the console reads it, and the machine runs on as it is (Q-499); a person at the console may be a while, and only what needs a secret waits -- behind the vault's gate, `atomos-vault-opened.service`, which fails in the keyring's place, and, where an administrator signs its versions, starts the version before on a version on trial -- and the agent that would stop the console's agent once logins are allowed; no console has a login prompt (D-20261226-1715) ([decision 0152](../decisions/0152-layer-isolation.md) §7 as amended 2026-12-26) |
| `OnFailure=atomos-keyring-ended.service`, no `Restart=`, no `FailureAction=` | A keyring that ends after its start -- killed, or ended otherwise than by its own said stop (`keyring-stopped`, exit status 1) -- is not started again, and its end is said once, critical, on the console and in the journal (`keyring-ended`): what ended, the units the keyring's tables give a secret to as systemd starts them, which do not start again, the units whose own program keeps what it took -- the SSH host key agent, whose restarts serve the key from its unit's descriptor store -- and the way back, the machine's next start, naming the runtime catalogue's `unit-failed`. `atomos-keyring ended` says it, from systemd's `$MONITOR_*` and the units the build names on its command line from the keyring's tables (`given` the units given a secret, `keeping` those whose program keeps what it took; fix round 1 2026-12-31, the coordinator's ruling on the review's decision 1 (c)), as a user of the moment (`DynamicUser=yes`) that reads nothing of the vault's, with no socket, no device, no credential and no vault ([decision 0152](../decisions/0152-layer-isolation.md) §7 as amended 2026-12-31) |
| `Slice=base-trust.slice` | The base's trust layer, under the base's floor of memory |
| `After=systemd-tmpfiles-setup.service`, `Wants=` it | Whichever way the vault opens: the bus's directory, `/run/dbus`, which its `/run` of its own binds as it starts, is made by `/etc/tmpfiles.d/atomos-keyring.conf` (`d /run/dbus 0755 root root -`, as `dbus.socket` would make it) before it -- where the TPM opens the vault the keyring starts before `sysinit.target` and `dbus.socket` makes the directory only after it, and a bind left out would leave the agent a `/run` in which the bus never appears. systemd's tmpfiles run after `local-fs.target`, and nothing `local-fs.target` waits for waits for the keyring ([decision 0327](../decisions/0327-who-acts-on-the-service-manager.md) as amended 2026-12-28) |
| `Wants=` and `After=keyboard-setup.service`, where it asks at the console | The unit builder's edge: what a person types is read once the console's keymap is loaded, or a passphrase typed on a German keyboard is another string under the kernel's US map ([systemd-unit](../modules/systemd-unit.md), "What is typed at a console") |
| `After=dbus.service` | After the system bus -- but where the TPM opens the vault, before `sysinit.target`, which the bus comes after: there both orders would be a cycle -- so that at shutdown it stops before the bus does (systemd.unit(5): stopping is ordered in reverse) and a machine that stops never ends its NetworkManager agent. The agent asks the bus once; where the connection to the bus ends or fails the agent has ended, never followed, as Debian's `dbus.service` names no `Restart=` and a daemon its socket starts again holds none of the names the machine's services held. A bus that ended the connection between two whole messages ended it in order -- it stopped first, or died, which systemd says as `dbus.service`'s failure -- said once at notice; a message that could not be read, an answer not sent or the bus gone within a message is a fault, warned of once at error level with what answers NetworkManager again -- the machine started anew -- and shown as the unit's status (`NetworkManager is no longer answered: ...`), never mended by the keyring itself, the vault held for its other callers all the same ([decision 0032](../decisions/0032-networkmanager-asks-the-keyring.md), amended 2026-12-23) |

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
additions. Its ceiling is that score, derived by the unit builder from the
unit's directives and written into it (`X-AtomosExposure=`), as every unit
of atomos's own says its own; the oracle that scores every example's units
holds the derivation to `systemd-analyze security`, offline, in the
mechanism stage.

## Claims

| Claim | Level | What is asked |
| --- | --- | --- |
| `vault:held_open/<way>` | L3 | The keyring says the vault is open ([decision 0031](../decisions/0031-the-vault-opened-at-boot.md)) |
| `vault:opened_by/<way>` | L2 | Its unit opens it the configured way, told the keyboard layout first where a person is asked |
| `vault:not_opened_stops_itself/<way>` | L2 | A vault that does not open stops what needs a secret and nothing else: the keyring's unit has no `FailureAction=`, systemd's default `none` ([decision 0152](../decisions/0152-layer-isolation.md), which replaced the halt of decision 0031; Q-499). Broken by `FailureAction=halt` |
| `vault:not_opened_falls_back/<way>` | L2 | Where the version is on trial, a vault that does not open for a cause of the version's starts the version before: the vault's gate's `OnFailure=` names `atomos-update-check-failed.target`, which wants `atomos-update-fallback.service` (decision 0067; decision 0152 §7 as amended 2026-12-26). Broken by the gate's `OnFailure=` line taken out of its unit (a drop-in cannot take a dependency away), and the unit put back |
| `vault:network_never_waits/<way>` | L2 | The network never waits for a person at the console: the unit is ordered before none of the units the network is up by: what owns the links -- `NetworkManager.service`, or `atomos-network-manager.service` on an image of the preview (decision 0338) -- and the network's targets (decision 0152). Broken by `Before=` that unit |
| `vault:serves_without/<unit>` | L2 | What needs no secret runs whether the vault opened or not (Q-499): what owns the links (`NetworkManager.service`, or `atomos-network-manager.service` on an image of the preview, decision 0338) and `nftables.service` where the machine has networks, `unbound.service` where it serves one -- `systemctl show --property=Requires --property=After` names no `atomos-vault-opened.service`; broken by a drop-in that puts the unit behind it |
| `vault:asked_on_the_serial_line/passphrase` | L3 | On a machine a person opens by its passphrase whose kernel's console is its screen -- every target but a virtual machine, whose console is the serial line (Q-075) -- the path unit `atomos-ask-password-serial.path`, which starts systemd's agent of the first serial line while a question is there, watches for the keyring's question for as long as the machine runs: `systemctl show --property=ActiveState` says `ActiveState=active` -- or, where the machine has no first serial line, `/dev/ttyS0` absent, the path unit was skipped by its own condition (`ConditionResult=no`, the condition evaluated: `ConditionTimestamp=` set); skipped although the line is there, or never tried, fails ([decision 0031](../decisions/0031-the-vault-opened-at-boot.md), Q-115). A test asks it of the machine as it ships, its first serial line its own (archreview-r9 item 3), and types the passphrase there. Broken by stopping the path unit |
| `vault:ordered_after_the_bus` | L2 | Where the vault is not the TPM's: `systemctl show --property=After atomos-keyring.service` holds `dbus.service`: the order in force as the machine's systemd loaded the unit, so that the keyring stops before the bus. Not broken: a drop-in adds to `After=` and takes nothing from it |
| `vault:sealed/tpm` | L3 | Where the TPM opens the vault: the ESP the machine started from keeps the vault's seal, not empty (`test -s /efi/EFI/ATOMOS/vault/vault.tpm`), which the keyring opened the vault from ([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md) as amended 2026-12-23). Broken by setting the seal aside |
| `vault:sealed_moment_closed` | L3 | Where the TPM opens the vault and no sealed SSH host key claims it already: decision 0065's barrier taken by systemd's manager as written |
| `vault:seal_shut/tpm` | L3 | Where the TPM opens the vault: once the claims are asked -- after the pools were read -- root asks the TPM for the vault's seal as the keyring asks it, `/usr/lib/atomos/atomos-keyring shut`, and every seal of the boot set is refused for its policy -- by the TPM, the moment over, or as made for another Secure Boot state, which no moment of this one opens (roadmap M4.60, REQ-VAULT-113); a seal that opens, one refused for another cause -- one that is not atomos's -- or none asked at all fails it, said. Not broken on the machine: nothing there opens the moment again once a phase word is measured; the keyring's tests and its TPM's oracle (`crates/atomos-keyring/tests/sealed.rs`) ask a seal in the moment and after it |
| `vault:closed_before_the_pools` | L3 | Where the machine keeps its device vault on a pool, whichever way the vault opens: the barrier before the pools, `atomos-pcrphase-pools.service`, taken by systemd's manager as written -- `FailureAction=halt` (or `reboot` on a version on trial), every pool's creation and import among the units after it and, where the TPM opens the vault, `atomos-early-unlock.service` among those before it -- `atomos-pools` in systemd's record of its measurements, and PCR 12 noughts (roadmap M4.60, REQ-BOOT-124; [decision 0065](../decisions/0065-the-signed-pcr-policy.md) as amended 2026-12-29). Each reason said. Broken by a drop-in under `/run` that takes the halt back (`FailureAction=none`) |
| `vault:holds/<entry>` | L1 | The vault the image carries, `/usr/lib/atomos/vault`, holds each entry the configuration refers to: `grep -qP '^<entry>\t'`, the names being in the clear. From the field that refers to it. Broken by taking the entry's line out of the file for a moment |
| `vault:holds_only` | L1 | For a machine of a project, whose vault is its own: the entries it holds are those it refers to and no other -- no other machine's secret is in it. Broken by adding one |
| `hardening:confined/atomos-keyring.service` | L3 | `systemd-analyze security --threshold=` the ceiling the unit says -- the last `X-AtomosExposure=` `systemctl cat atomos-keyring.service` shows, which the unit builder derives from its walls -- passes for `atomos-keyring.service` on the running machine |
| `hardening:running/atomos-keyring.service` | L3 | its manager says it `active` ([`unit-active`](../boot/testd.md#the-file-it-reads)) |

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

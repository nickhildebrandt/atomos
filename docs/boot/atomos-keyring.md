# atomos-keyring

The one process on a running machine that holds its vault open (Q-115), in the
image wherever the vault opens at boot. It starts before anything that needs a
secret, opens the vault the image carries the way the configuration says — a
passphrase asked through systemd's password agents, or the credential a
virtual machine's hypervisor passes (Q-123) — and tells systemd it is ready
only then. A vault that does not open is never worked around: a wrong
passphrase is asked again, anything else halts the machine with the reason on
its console.

Once it is open, the keyring opens the machine's runtime vault on the first pool
— or makes it, on a first boot — and answers: NetworkManager for the secrets
its profiles leave to an agent ([decision 0032](../decisions/0032-networkmanager-asks-the-keyring.md)),
systemd for the credentials of the units it starts — the SSH host key, which
the host key agent holds for `sshd`,
[`atomos-dyndns`](../modules/dyndns.md)'s secret — and the units that hand it
something to keep ([decision 0033](../decisions/0033-the-runtime-vault.md)) —
each as the tables the build wrote say, and nobody else.

And it is the internal CA on the machine (Q-201). Where a table gives a unit one
of the CA's names — `ca_root_certificate`, `ca_servers_certificate`,
`ca_servers_key` — the keyring reads the root from the vault's `ca_root` when
it starts and issues the servers' intermediate from it afresh: a year at most
and never past the root, a new key at every start, nothing stored and nothing
renewed by hand. A vault with no root is said in the journal, at error level,
naming the build that makes it, and the unit asking for those names is given
nothing; everything else is answered as ever. The code that issues is the
vault crate's (`atomos_vault::authority`), which the build makes the root with
too ([the CLI](../cli.md#atomos-build-config)).

And where a table says `issue` — a unit, the credential its certificate is,
the credential its key is, and the names it is for, apart by commas — the
keyring issues that unit a server's certificate at every start, from the
intermediate it issued with it: for those names, which the root lets be names
under the instance's domain alone, until the intermediate ends, and with a
key of its own. The certificate is the chain a client is handed, the server's
first and the intermediate after it. chrony serves NTS with one (Q-263,
[`time`](../modules/time.md)).

## The expiry watch

Where it issues, the keyring watches what it issued for as long as it runs
(Q-162, Q-202): at start, and every day after.

- **The root** lasts ten years and is renewed by hand: `atomos vault rotate
  ca_root` where the configuration is, an image built with the vault it
  changed, and the new root given to every device that trusts the old one.
  From sixty days before it ends, the keyring says so every day as critical,
  which its unit puts on the console as well as in the journal — the date it
  ends, how many days are left, and what to do. The claim `trust:root_lasts`
  fails from the same day on every machine that trusts the root
  ([trust](../modules/trust.md)), one number held to by the keyring's tests.
- **The intermediate** lasts a year from the start it was issued at. On a
  machine up for longer, thirty days before it ends the keyring issues
  another, gives it from then on, and asks systemd over the system bus
  (`TryRestartUnit`) to restart the units given it, which take it as they
  start: chrony, whose certificate is issued from it anew.
  A unit systemd did not restart is
  said as critical, with the date the intermediate it still serves ends, and
  asked for again the next day. Not where the root ends first, as another
  would end with it: the root's line is the one to heed then. Nothing is
  renewed by hand.
- **Nor is one served that has not begun.** The intermediate, and every
  server's certificate issued from it, begins an hour before the clock it
  was issued by, so that a client whose clock is a little behind takes it. A
  clock that ran further ahead -- the virtual clock of the long run between
  two of chrony's starts
  ([measurement 0108](../measurements/0108-a-clock-no-world-keeps.md)) --
  and was set back since finds it not yet valid, as every client does. At its
  next look the keyring issues another by the clock as it is, says so, and
  restarts the units given it as above. Not before its next look, a minute in
  the long run and a day as shipped: a clock step does not wake the watch. So
  a hardware clock more than an hour ahead at boot, which chrony sets back
  after the keyring issued, leaves the machine's certificates not yet valid
  for that much less an hour, as far as a day.

That the keyring, root without a capability, may restart a unit over the bus
was asked of a booted image under its confinement: systemd grants a caller of
its own user, as the bus reports no capabilities: the unit asked then, a web
server since removed, was restarted in about fifty milliseconds.

**Short, in the long run** ([Q-266](../planning/the-long-run.md)): where its
environment says `ATOMOS_PERIODS=short`, the intermediate it issues ends an
hour after it is issued, another is issued five minutes before, and the watch
looks every minute -- so that the eight or so hours of a machine's time on
the virtual clock renew it several times. systemd gives every unit that
variable where the kernel's command line says
`systemd.setenv=ATOMOS_PERIODS=short`, which only the test fitting writes, on
a machine under test on the virtual clock: an image as built never has it.
It is not read off `/proc/cmdline`, which `ProcSubset=pid` does not show the
keyring.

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

## The journal's verification key

`atomos-keyring escrow <recipients> <journal> <sealing>` is the other end of
the pipe `journalctl --setup-keys` prints the journal's verification key into,
at the first start of a machine whose journal is sealed ([the
journal](../modules/journal.md#sealed), Q-439). It runs in
`atomos-journal-seal.service`, as root, and needs no open vault: it reads the
one line; moves the sealing key `fss` from the journal's directory
`<journal>` into `<sealing>`, the dataset of its own that nothing snapshots
or backs up, written whole and `0600`, and leaves a link in its place, which
journald follows; encrypts the line to every key `<recipients>` lists -- the
administrators the project admits and its recovery key -- and writes the
escrow `verification-key.vault` beside the journal, last, whole or not at
all; and wipes the key. What it says is at the journal's notice level, with
the escrow's SHA-256, which the unit puts on the console to be recorded off
the machine; never the key. Whatever fails, it takes away all it made -- the
sealing key in either place, its link, the escrow and any file written
beside one -- and says so at the critical level, so that journald seals with
no key nobody can verify with, and the next start makes a new pair. The
format and its reader are `atomos_vault::sealing`.

## Its unit

`/etc/systemd/system/atomos-keyring.service`, written by the build: root — what
it reads and writes is root's, the vault, the runtime vault and the
credentials systemd keeps — with nothing a root process could otherwise do.

| What | Why |
| --- | --- |
| `CapabilityBoundingSet=`, `NoNewPrivileges=yes` | Root without capabilities: it reads and writes files root owns, and nothing else root could |
| `RestrictAddressFamilies=AF_UNIX`, `PrivateNetwork=yes`, `IPAddressDeny=any` | The system bus and its own sockets are all it talks over: NetworkManager, and systemd where the watch restarts a unit |
| `ProtectSystem=strict`, `ReadWritePaths=` the password agents' directory or the runtime vault alone | It writes where its way of opening and keeping needs, and nowhere else |
| `ProcSubset=pid` | Of `/proc`, the processes alone: it reads a caller's cgroup there to know which unit asks |
| `SystemCallFilter=@system-service`, without `@privileged` and `@resources` | |
| `MemoryDenyWriteExecute=yes`, `LockPersonality=yes`, `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, the kernel and the clock protected, private devices and `/tmp` | The rest of the baseline every unit of atomos's carries |
| `UMask=0077`, `LimitCORE=0`, its runtime directory at 0700 | Nothing it writes, and no core of it, is anybody else's to read |
| `FailureAction=halt`, `TimeoutStartSec=infinity` | No machine runs on without its vault; a person at the console may be a while |

## Cut to atomos

**Checked:** 2026-10-18

A program of atomos's own, so there is no package's unit to lay a drop-in over:
the unit is written confined. What was read: `systemd.exec(5)` as Debian 13's
systemd 257 ships it, and what `systemd-analyze security` scores the unit at,
offline.

| For | Decision | Why |
| --- | --- | --- |
| Security | `IPAddressDeny=any`, `ProcSubset=pid` added | It has no network to deny and reads no `/proc` file but a caller's: both cost nothing, and say so where systemd measures |
| Security | Not `ProtectProc=` | `systemd.exec(5)`: "the root user is unaffected by this option" — it would raise the score and protect nothing |
| Security | Not `PrivateUsers=` | Every caller but root would read as `nobody` inside its namespace, and who asks is what it checks |
| Security | Root, not a user of its own | What it reads and writes is root's; another user would be a change to the vault's design ([decision 0031](../decisions/0031-the-vault-opened-at-boot.md)), not to its unit |
| Speed | Nothing to change | It waits on its sockets and answers a handful of requests at boot |

`systemd-analyze security` scores it **0.9** ("SAFE"): 1.1 before the two
additions. The ceiling is **1.2**, `KEYRING_EXPOSURE`, the room a systemd update
moving a weight needs, as the other daemons' ceilings have. An oracle scores
the unit as each way of opening writes it, offline, in the mechanism stage.

## Claims

| Claim | Level | What is asked |
| --- | --- | --- |
| `vault:held_open/<way>` | L3 | The keyring says the vault is open ([decision 0031](../decisions/0031-the-vault-opened-at-boot.md)) |
| `vault:opened_by/<way>`, `vault:not_opened_halts/<way>` | L2 | Its unit opens it the configured way, and a vault that does not open halts the machine |
| `vault:holds/<entry>` | L1 | The vault the image carries, `/usr/lib/atomos/vault`, holds each entry the configuration refers to: `grep -qP '^<entry>\t'`, the names being in the clear. From the field that refers to it. Broken by taking the entry's line out of the file for a moment |
| `vault:holds_only` | L1 | For a machine of a project, whose vault is its own: the entries it holds are those it refers to and no other -- no other machine's secret is in it. Broken by adding one |
| `hardening:confined/atomos-keyring.service` | L3 | `systemd-analyze security --threshold=12 atomos-keyring.service` passes on the running machine |
| `hardening:running/atomos-keyring.service` | L3 | `systemctl show --property=ActiveState` says `ActiveState=active` |

## Related

- [the vault at boot](../planning/the-vault-at-boot.md) — how it came to be
- [atomos-init](atomos-init.md) — what runs before it

# 0031 — The vault, opened at boot

**Date:** 2026-10-11 · **Status:** superseded in part; accepted ·
**Questions:** Q-115, Q-120, Q-123 · **Plan:** [the vault at
boot](../planning/the-vault-at-boot.md), piece 1 · **Superseded in part
by:** [0063](0063-one-machine-type.md); Q-499 (2026-12-16: its halt; the
image runs on without secrets, with an alarm) · **Amended by:**
[0152](0152-layer-isolation.md) (2026-12-20: the halt goes on every machine,
not only one that serves networks);
[0327](0327-who-acts-on-the-service-manager.md) (2026-12-23: the keyring's
units see a `/run` of their own, its question answered beside it); the
owner's decision D-20261226-1715 (2026-12-26 17:15: no text login on any
console, so none to order the keyring before); the coordinator's ruling on
speed-r15 D-1 (a) (2026-12-31: the keyring's end after its start said, and
the SSH host key kept across its agent's restarts)

> **Superseded in part 2026-12-13** ([decision 0063](0063-one-machine-type.md),
> Q-405): the vault opens by the TPM, on every machine and every virtual
> machine through its vTPM. The `hypervisor` way goes, and the `passphrase`
> way stays only as the recovery path -- the recovery key (Q-384, M18.28) --
> never as the regular way a machine starts; the QEMU tests below move to
> swtpm (roadmap M20.4). The unit, its confinement and the halt stand.

> **Superseded in part 2026-12-16** (Q-499; marked 2026-12-20,
> reconciliation R-51): **the halt no longer stands.** The owner, voice
> 2026-12-16: "Failure is local: hardware failure never takes everything
> down" -- when the vault or the TPM does not unseal, the verified image
> keeps running without secrets (LAN, DHCP, DNS and the firewall working;
> WireGuard, credentialed PPPoE and encrypted pools off) and raises a loud
> alarm; this replaces the `FailureAction=halt` below, and the degraded
> mode is held stable by claims and breakers in QEMU. The unit and its
> confinement stand.
>
> **Superseded in part 2026-12-20** ([decision 0152](0152-layer-isolation.md),
> roadmap M7.34, Q-499): the halt goes, on every machine. A vault that does
> not open fails its unit, what needs a secret does not start, and the rest
> of the machine runs on; where an administrator signs its versions, a
> version on trial falls back. Nothing the network is up by waits for the
> keyring: it is ordered before ~~the console's logins and~~ the agent that
> would stop the console's, where it asks a person there, and before
> nothing else (**amended 2026-12-27**, D-20261226-1715: no console has a
> login).
>
> **Built 2026-12-26** (block vaultdegraded, roadmap M7.34, Q-499; decision
> 0152 §7 as amended 2026-12-26): the keyring stays up without the vault,
> says the operational finding `vault-not-opened`, and every unit that
> declares a secret of the vault requires `atomos-vault-opened.service`,
> which fails in the keyring's place -- and ends as declared, failing
> nothing, where the machine's measured Secure Boot state kept it shut.

> **Amended 2026-12-31** (block keyringend, roadmap M7.34, decision 0152 §7
> as amended that day; the coordinator's ruling on speed-r15 D-1 (a)): **the
> keyring is not started again, and its end is said.** A keyring that ends
> after its start -- killed, or ended otherwise than by the stop it says
> itself, `keyring-stopped` -- is said once, critical, on the console and in
> the journal (`keyring-ended`, naming the runtime catalogue's `unit-failed`
> and the units that do not start again) by `atomos-keyring-ended.service`,
> which its unit names as it fails (`OnFailure=`): no socket, no device, no
> credential, no vault. The way back is the machine's next start, where the
> vault opens: on the TPM's way, a keyring started by hand opens no vault,
> as the PCR policy opens the seal before `sysinit.target` alone (decision
> 0065; speed-r16-3 measured TPM error `0x1c4`). Where the device vault
> keeps the SSH host key, the agent takes it from the keyring at its unit's
> first start of a boot and keeps it, with the boot, in secret memory in its
> unit's descriptor store: its restarts ask no keyring, and logins go on.

> **Amended 2026-12-23** ([decision 0327](0327-who-acts-on-the-service-manager.md),
> roadmap M4.132): **the keyring, its early half and the serial agent see
> a `/run` of their own.** In it what each needs alone -- the notify
> socket, the password agents' directory, what the TPM opened, the early
> key's runtime directory for the keyring that asks it for what the person
> typed, and for the keyring the bus, on which it restarts a unit whose
> credential it renewed -- and never systemd's private socket or a Varlink
> service of the manager's, which take root for an administrator. The
> answer to a question now comes to a socket beside the question, in the
> password agents' directory, as systemd's own askers put it, root's alone
> (mode 0600) before the question names it: the agent sees that directory
> and nothing else of `/run`. The keyring and the agent run in a user
> namespace of their own; the early key, whose start reads a pool's
> property, does not.

## Context

The owner decided how a machine opens its vault (Q-115): an early unit of
atomos's asks, `atomos-keyring` holds the open vault, a seal that does not open
stops the machine and says why. A virtual machine may open it from a
credential its hypervisor passes, holding the passphrase (Q-120, Q-123). The
vault's file and cryptography were built ([0012](0012-the-vault-format.md),
[0019](0019-the-vault-sealed-whole.md)); nothing on a machine was.

## Decision

**The image carries the vault file as it is**, at `/usr/lib/atomos/vault`,
root's alone, whenever the configuration's vault opens at boot. Every entry:
the build cannot open the vault — nobody types a passphrase at a build — so it
cannot carry less, and a stolen image holds what a stolen vault holds, the
names and entries sealed under a key it does not have. A build without the
vault beside its configuration is refused before anything is fetched: the
machine would stop at its first boot.

**`atomos-keyring` is shipped as `atomos-init` and `atomos-testd` are**, a static
binary found beside `atomos` or named by `--program atomos-keyring=<path>`, put in at
`/usr/lib/atomos/atomos-keyring` by a stage of its own after the kernel is
taken out and before the tree is audited. It opens the vault the one way its
unit names and tells systemd it is ready only then:

- `passphrase`: it asks systemd's password agents itself — a question file in
  `/run/systemd/ask-password` and a datagram socket for the answer — because
  §3 forbids our code to call `systemd-ask-password`. The answer comes to a
  socket only root may write to (since 0327: beside the question, mode
  0600; before, in the keyring's runtime directory), so nothing else can
  hand it a passphrase to try. The console's agent asks where
  the kernel's console is; an image whose console is not the serial line runs
  systemd's own agent on `ttyS0` as well (Q-115 names both). A wrong
  passphrase is asked again: the derivation is the delay.
- `hypervisor`: systemd imports the credential `atomos.vault` from SMBIOS
  type 11 and hands it to the keyring alone (`ImportCredential=`). One line
  break at its end is not part of the passphrase, which nobody types with one.
- `tpm`: not yet. The installer seals the key, and is not built; until then
  the image does not carry the keyring, and the summary says the vault is not
  opened at boot.

**The unit is written by hand, as `atomos-testd`'s is**: the keyring runs as
root (Q-120), and the unit module offers no root service, on purpose (§12).
*Amended 2026-12-22 (roadmap M4.103):* the unit module offers root services
of a closed list of argued cases since M19.5, and the keyring's units are
the keyring module's, written by it as `Root::Vault`, `Root::EarlyKey` and
`Root::PasswordAgent`, confined as described here and by the baseline
besides. It
is confined by what it is written with — no capability, `AF_UNIX` alone, the
file system read-only but for the one directory a question goes in, no new
privileges, a system call filter, no core dump — ordered before NetworkManager,
`Type=notify`, and **`FailureAction=halt`**: a vault that does not open stops
the machine with the reason on its console, and so does a keyring that dies
holding it. No retry by another way, and no restart that could ask a person
again behind a machine that already came up without its secrets.

**Its claims**: the keyring says the vault is open (L3), its unit opens it the
configured way and no other (L2), and a failure halts (L2). `vault.unlock` is
no longer a field the image cannot assert.

## Alternatives

- **Unseal a subset at build time** — carry only the entries the image uses.
  Needs the passphrase at every build, on the build machine, which is exactly
  the place a vault keeps it from.
- **Run `systemd-ask-password` from the unit** (`ExecStartPre=`) and hand the
  passphrase over a file or a pipe. A secret on a file system, or a second
  process holding it; and the keyring speaking the protocol is a page of code.
- **Restart the keyring on failure.** A crash after the vault opened would bring
  back a prompt nobody is at, or a credential that has not changed; halting
  says what happened.
- **The unit module's `Service`, extended by a root user.** Its reason for not
  having one stands; one unit written by hand and tested line by line is the
  narrower door.

## What checks it

The keyring's own tests play a password agent against the protocol and a
credential directory against the reader. The engine's tests hold the unit to
its lines for each way and the stage to its place. On a booted machine, the
QEMU test `a_virtual_machine_opens_its_vault_from_its_hypervisor` builds a VM
with a vault, hands it its passphrase as a credential, and requires every
claim to hold; then the same disk with a wrong credential halts with the
reason on its console and answers nothing. And
`a_machine_asks_for_its_vault_s_passphrase_until_it_is_the_one` builds the
same VM opening by its passphrase: the harness, which types on the serial line,
answers the console's password agent first with a wrong passphrase, which is
asked again, then with the right one. That proof found what the keyring's own
tests had not: systemd's agents end every passphrase with a NUL.

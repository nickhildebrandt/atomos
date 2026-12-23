# 0080 -- How physically secured a device is, and the PIN as an option

**Date:** 2026-12-14 · **Status:** amended; accepted 2026-12-14, by the
owner's voice (Q-431, Q-432); the three levels are the owner's, their
spellings and the meaning of an absent field the builder's, under the
rulebook; not built (roadmap M8.21) · **Amends:** the owner's F36 of
2026-12-13 ("no PIN") and roadmap M8.13 and
[0065](0065-the-signed-pcr-policy.md), which struck the PIN;
[0063](0063-one-machine-type.md) (TPM and PIN an unlock option, never the
default) · **Research:** atomos-coordination
`research/config-language-audit.md` §5 · **Paragraphs:** §12, §14 ·
**Amended by:** Q-585 (2026-12-20: the PIN follows the place; an absent
`physical_access` refused)

> **Amended 2026-12-20** (reconciliation R-38; Q-585): **the PIN follows
> the place.** The owner, voice, the night of 2026-12-18, read back and
> confirmed ("Unlocking FINAL"): "The PIN follows exposure. `open` devices
> (laptops, publicly reachable) get TPM + PIN; `restricted`/`controlled`
> devices (server room, office with access control) use TPM alone.
> Running an open device without the PIN needs an acknowledgement" -- and
> the place is the user's to set for every device, servers included, as
> `physical_access` in the image's entry; machines at different places are
> different images. Each person's data opens at that person's login; the
> machine's data opens with the TPM, and the PIN where the place is
> `open`. So, below: "never the default" no longer holds -- TPM and PIN is
> the standard where `open`, never written, and going without it is the
> one written weakening `vault.pin: false`, acknowledged
> (`vault-opens-without-pin`); the choice `unlock: tpm | tpm_and_pin` goes;
> **an absent `physical_access` is refused**, not "assumed open", and
> `atomos init` asks for it (storage-design §17.2 question 3c, answered as
> recommended 2026-12-18 about 18:50); a foreign hypervisor's image at an
> `open` place gets the PIN as the standard, which reinterprets Q-432's
> "offered, never required". Dropped the same night: the field router's
> degraded path at the prompt, the one-shot restart unlock (a PIN machine
> needs the PIN typed at every start; its updates are staged for a
> person's restart), and FIDO2 for persons' data. A remote restart of a PIN
> machine is a signed act only with the acknowledgement
> `restart-awaits-pin` (question 3a). The design is research
> `storage-design.md` §7; roadmap M8.21 builds it.

> **Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of
> machine cannot be known and nothing is built on it): `physical_access`
> says which protection is in force -- who can physically reach the
> machine --, never where it stands or what kind of machine it is. The
> owner's quotation above stands as he said it; read with this decision,
> "laptops, publicly reachable" is a device anyone can reach (`open`), and
> "server room, office with access control" a device only the persons an
> access control admits can reach (`restricted`, `controlled`). "Servers
> included" is every device; "the place is the user's to set" is the
> protection the user declares; "machines at different places are
> different images" is machines under different protections; "the field
> router's degraded path" is that of a machine that serves networks. The
> table below, the context, "for servers above all", "whoever holds a
> laptop" and "the field, transit" are restated by the protection.
> Whether `atomos init` asks for the field and whether an absent field
> stays refused are unchanged here.

## Context

Every machine's vault opens by its TPM (decision 0063), so a machine starts
by itself, which is why F36 said "no PIN" on
2026-12-13. A TPM alone protects against a disk taken out of the machine,
not against the machine taken whole: whoever holds the machine starts it,
and reaches its login screen with the vault open. Whether that matters
depends on who can physically reach the device, and atomos's risk analysis
(Q-338) had no fact to weigh it by.

## Decision

**TPM and PIN is an unlock option for every device --
never the default.** The vault's unlock is a choice with a convenient
default: `tpm`, or `tpm_and_pin`.

**A machine's entry in the project says which physical-access protection
is in force for it** -- who can physically reach it --, a fact of the world
in three levels, written beside its `site`:

| Value | Who can physically reach the device |
| --- | --- |
| `restricted` | only the few persons an access control admits to it by name |
| `controlled` | only the persons an access control admits, such as everyone who works on the premises |
| `open` | anyone: no access control is in force |

**The risk analysis decides by it.** `open` with `unlock: tpm` raises a
warning that recommends the PIN, names both remedies (the PIN, or
declaring the protection in force) and can be acknowledged. `restricted` and
`controlled` raise nothing. A machine is described by the protection in
force for it, whatever it runs, and the analysis follows.

**The builder's, under the rulebook (§11b):** the three spellings above,
and that an absent field means `open` -- the conservative assumption, said
in the warning as "absent: assumed open". The owner decided the three
levels and what the analysis does with them; the spellings and the default
follow the rulebook like any other key of the language.

**Virtual machines.** A guest of atomos's own cluster starts without a
PIN, since the platform is trusted; its physical access is its host's. An
image built for a foreign hypervisor offers the PIN as an option, never
required, at the cost that such a VM cannot start unattended.

## Alternatives

- **No PIN anywhere** (F36 as first said): a stolen machine starts and
  shows its login with the vault open.
- **A PIN by device class** ("laptops get a PIN"): Q-344 forbids device
  classes; the declared protection is the fact, whatever the device is.
- **A PIN always required on `open`**: a refusal where a warning
  suffices; Q-338 says the analysis warns, never forbids by blanket rule.
- **A numeric scale or more levels**: three are what the owner named, and
  each reads as English after "physical access:".

## Consequences

- One new fact field and one new unlock value; the analysis gains its
  first physical criterion.
- `systemd-creds` seals without a PIN, so the PIN needs a sealing path of
  its own (a TPM policy with an authorization value), measured on the
  laptop in stage 3; dictionary-attack lockout is the TPM's.
- A machine with a PIN needs a person at every start; the documentation
  says so beside the option, with the principle explained (decision
  [0087](0087-the-documentation-explains-the-principles.md)).

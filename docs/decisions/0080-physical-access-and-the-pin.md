# 0080 -- How physically secured a device is, and the PIN as an option

**Date:** 2026-12-14 · **Status:** accepted 2026-12-14, by the owner's voice
(Q-431, Q-432); the three levels are the owner's, their spellings and the
meaning of an absent field the builder's, under the rulebook; not built (roadmap
M8.21) · **Amends:** the owner's F36 of 2026-12-13 ("no PIN") and roadmap
M8.13 and [0065](0065-the-signed-pcr-policy.md), which struck the PIN ·
**Research:** atomos-coordination `research/config-language-audit.md` §5 ·
**Paragraphs:** §12, §14

## Context

Every machine's vault opens by its TPM (decision 0063), so a machine starts
by itself -- for servers above all, which is why F36 said "no PIN" on
2026-12-13. A TPM alone protects against a disk taken out of the machine,
not against the machine taken whole: whoever holds a laptop starts it, and
reaches its login screen with the vault open. Whether that matters depends
on where the device stands, and atomos's risk analysis (Q-338) had no fact
to weigh it by.

## Decision

**TPM and PIN is an unlock option for every device, servers included --
never the default.** The vault's unlock is a choice with a convenient
default: `tpm`, or `tpm_and_pin`.

**A machine's entry in the project says how physically secured it is**, a
fact of the world in three levels, written beside its `site`:

| Value | Where the device stands |
| --- | --- |
| `restricted` | a server room or a data centre |
| `controlled` | an access-controlled office |
| `open` | anywhere anyone can reach it: a laptop, the field, transit, a public place |

**The risk analysis decides by it.** `open` with `unlock: tpm` raises a
warning that recommends the PIN, names both remedies (the PIN, or saying
where the device stands) and can be acknowledged. `restricted` and
`controlled` raise nothing. A server standing in an office is described as
such, and the analysis follows.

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

- **No PIN anywhere** (F36 as first said): a stolen laptop starts and
  shows its login with the vault open.
- **A PIN by device class** ("laptops get a PIN"): Q-344 forbids device
  classes; where the device stands is the fact, whatever it is.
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

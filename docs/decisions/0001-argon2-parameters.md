# 0001 — Argon2 parameters for the vault

**Date:** 2026-09-20 · **Status:** superseded in part; accepted; `m` lowered
to 128 MiB on 2026-10-28 by the owner's answer to Q-245, as this decision
provides for a machine that cannot afford the gibibyte ([measurement
0071](../measurements/0071-the-vault-at-128-mib.md)); since 2026-10-19
derived by OpenSSL ([0040](0040-openssl-everywhere.md)), which takes 1.40 s
at the default rather than about a second: the parameters stay, since
lowering `m` weakens the derivation and §4 changes a strength only by a
decision ([measurement 0048](../measurements/0048-openssls-argon2id.md)) ·
**Paragraphs:** §12, §13; master prompt section 20 · **Superseded in part
by:** [0057](0057-the-administrators-trust-model.md)

## Context

`atomos-vault` derives its encryption key from a passphrase. The v1 parameters
were too low for 2026, and a key-derivation cost baked into the binary ages
badly in the other direction too: it cannot be raised without invalidating every
vault created before the change.

Two forces pull against each other. The cost should be as high as possible,
because it is the only thing standing between a stolen vault file and its
contents. But the derivation runs where the vault is opened, which includes
early boot on the smallest machine this project claims to support, and a
parameter that does not fit there turns a security setting into an outage.

## Decision

**Argon2id (RFC 9106)**, with the parameters stored next to the ciphertext
rather than compiled in.

| Parameter | Value |
| --- | --- |
| Variant | Argon2id |
| Lanes `p` | 4 |
| Salt | 128 bit, system CSPRNG, unique per vault |
| Tag | 256 bit |
| Memory `m` | 128 MiB (Q-245); 1 GiB until 2026-10-28 |
| Passes `t` | 3 |

### The parameters live in the vault header

In PHC string form — `$argon2id$v=19$m=…,t=…,p=…$…` — and they are **read from
there on unlock, never assumed**. This is what makes the cost raisable later
without breaking existing vaults, and it lets an old vault be re-wrapped at the
new cost on its next successful unlock.

*As built (2026-10-05):* nothing re-wraps yet. A vault keeps the cost it was made
with, which is still read from its header and still held to the floor — and, so
that a damaged or rewritten header cannot hold a command for hours, to a ceiling
of four times the default's memory, ten times its passes and sixteen times its
lanes.

### Hard floor

RFC 9106's second recommended option: `m` = 64 MiB, `t` = 3, `p` = 4. Anything
below it is **rejected** — including values read from a vault header, because a
header is an input like any other and an attacker who can rewrite it could
otherwise downgrade the derivation to nothing. Reject, do not warn.

### Calibration, not guessing

The shipped default is chosen by measuring on the target class of machine and
landing the derivation at roughly **one second** of wall clock. One second is
the budget, `m` is the knob, `t` stays at 3. The measurement is recorded in
`docs/measurements/` as §13 requires.

The memory bound is a real constraint, not a formality. If the smallest
supported machine cannot afford 1 GiB with headroom, the default drops to what
it can afford, down to the floor above — and **the reason is recorded**, so that
the number is not later mistaken for an arbitrary choice and quietly "fixed".

*The reason, recorded (Q-245):* a machine of 1 GiB could not open a vault made
at the gibibyte — at boot the kernel, out of memory, killed the keyring, and the
machine stopped; every acceptance test had run with 2 GiB, so nothing had shown
it. The default is 128 MiB since, twice the floor, about a fifth of a second
([measurement 0071](../measurements/0071-the-vault-at-128-mib.md)). A vault made
before keeps its gibibyte: the header says it, and the ceiling still allows it.

### Test parameters

Fast, insecure parameters exist only behind `#[cfg(test)]` and must be
unreachable from a release build. The type holds this, and its tests hold
the type: `atomos_cryptography::password::derive` refuses a cost below the
floor in any parameter, in a test as in a build, before any work, and
`password.rs`'s tests hold the floor to the RFC's numbers, written there as
the RFC writes them, and each parameter one below it to a refusal.

*Amended (2026-12-20):* until then a text check of the `contract` stage was
said to hold this. It looked for `m_cost`, `t_cost` and `p_cost`, names the
code never had (`Cost { memory, passes, lanes }`), and discarded its own
errors, so it passed whatever the code said (CI research of 2026-12-20,
finding D1). The typed test replaced it; one way, not two.

*As built (2026-10-05):* there are none. The floor is refused in tests as it is
everywhere, so the vault's tests derive at the floor's cost, and there is
nothing a release build could reach.

## Alternatives

| Alternative | Why not |
| --- | --- |
| Argon2i | Weaker against time-memory trade-off attacks; Argon2id is the hybrid RFC 9106 recommends for password hashing |
| Argon2d | No side-channel resistance on the first pass; the vault is unlocked on a machine an attacker may share |
| scrypt / PBKDF2 | Both predate Argon2 and are recommended only where Argon2 is unavailable |
| Parameters compiled in | Cannot be raised without invalidating existing vaults; the cost would be frozen at whatever was reasonable on the day it was written |
| RFC 9106 first option (`m` = 2 GiB, `t` = 1) | More memory than the smallest supported machine can spare during early boot |

## Consequences

- Unlock takes about a fifth of a second at 128 MiB, and a vault made at the
  gibibyte before Q-245 about a second and a half. That is deliberate and is not
  a bug report.
- A vault written by a future version with higher parameters is readable by this
  version, provided the parameters clear the floor — the header carries them.
- Raising the default is a one-line change plus a measurement document; it does
  not touch existing vaults until each is re-wrapped on unlock.
- The floor means a hand-edited header cannot weaken a vault. It also means a
  vault deliberately created with low parameters for a test is not loadable by a
  release build, which is the intended outcome.

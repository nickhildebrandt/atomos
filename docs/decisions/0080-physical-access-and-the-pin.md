# 0080 -- No start PIN, and no field of physical access

**Date:** 2026-12-14 · **Status:** amended; accepted 2026-12-14, by the
owner's voice (Q-431, Q-432), as a PIN an option of every device and a
field of physical access in three levels; amended 2026-12-20 (Q-585) to a
PIN by that field; **amended 2026-12-30** by the owner's D-20261230-0009
(no machine has a start PIN) and the coordinator's D-20261230-0026
(`physical_access` goes whole with it), which make this record the record of
the PIN's end; built by roadmap M8.66 · **Amends:**
[0065](0065-the-signed-pcr-policy.md) (no PIN in the sealing policy, as it
decided first) and [0063](0063-one-machine-type.md) (every machine's vault
opened by its TPM, with no PIN beside it) · **Research:**
atomos-coordination `research/config-language-audit.md` §5 ·
**Paragraphs:** §12, §14 · **Amended by:** Q-585 (2026-12-20: the PIN
followed the place; that part superseded 2026-12-30), D-20261230-0009 (the owner,
2026-12-30 00:09: no machine has a start PIN), D-20261230-0026 (the
coordinator, 2026-12-30 00:26: `physical_access` goes whole with the PIN)

> **Amended 2026-12-30** (D-20261230-0009, D-20261230-0026; roadmap
> M8.66): **no machine has a start PIN.** The owner, 2026-12-30 00:09: "we
> leave the PIN out, because then the data stays closed anyway." A
> machine's start never asks for a PIN, and no setting turns one on: the
> data stays closed without it, as a person's data opens only with that
> person's sign-in. This replaces the PIN this record decided on
> 2026-12-14, the PIN by place of its amendment of 2026-12-20 (Q-585),
> the PIN's changeability (D-20261229-1348-2), a PIN machine's links kept
> down after a power cut (D-20261224-0100), and the PIN of an image for a
> foreign hypervisor (Q-432). **`physical_access` goes whole with it**
> (the coordinator, D-20261230-0026): it was the PIN's fact -- the risk
> analysis read it for the PIN's warning alone, and nothing else of atomos
> ever read it -- so the field, its question in `atomos init` and its
> refusal where absent go too, and a file that writes either key is refused
> at its line, naming this record. What still stands: every machine's
> vault opens by its TPM and the machine starts by itself (decision 0063);
> each person's data is opened at that person's sign-in (roadmap M6.27);
> pools are encrypted by default (Q-585). What atomos claims against a
> stolen machine is decision
> [0258](0258-the-vault-sealed-to-the-tpm-at-installation.md)'s, as
> amended the same day.

## Context

Every machine's vault opens by its TPM (decision 0063), so a machine starts
by itself. A TPM alone holds a disk taken out of its machine closed, not the
machine taken whole: whoever holds the machine starts it, and the measured
start opens what the chip opens. On 2026-12-14 this record answered that
with a PIN, an option of every device beside a fact of who can physically
reach it (`physical_access`: `restricted`, `controlled` or `open`), the risk
analysis warning where an `open` machine had none. On 2026-12-20 (Q-585)
the PIN followed that fact: the standard where `open`, a written weakening
(`vault.pin: false`, acknowledged as `vault-opens-without-pin`) to go
without it, a PIN machine's updates staged for a person's restart. None of
it was built (roadmap M8.21 and M9.65, both dropped 2026-12-30).

What the PIN guarded is guarded otherwise. A person's data opens only at
that person's sign-in (M6.27), so a whole stolen machine, started, opens
the machine's own datasets and none of its persons'. The PIN cost what the
owner's machines cannot pay: a person at every start, an update that waits
for one, a machine that stays down after a power cut.

## Decision

**No machine has a start PIN.** A machine's start asks for nothing: its
vault opens by its TPM, and it starts by itself. No setting makes a start
ask for a PIN -- `vault.pin` is no key of the language, refused at its line
with any value.

**No field of physical access.** Who can physically reach a machine is no
fact of the project's: `physical_access` is refused at its line, `atomos
init` asks nothing of it, and the risk analysis follows no physical fact.
What atomos claims against a stolen machine holds wherever the machine
stands, and decision 0258 says it.

## Alternatives

- **A PIN as an option of every device** (this record, 2026-12-14): a
  setting that makes a start wait for a person, for data the person's own
  sign-in already keeps closed.
- **A PIN by place** (Q-585, 2026-12-20): the same, made the standard where
  anyone can reach the machine -- laptops above all -- with a written
  weakening to go without it and an update staged for a person's restart.
- **`physical_access` kept for the risk analysis alone**: it had no other
  use (D-20261230-0026); a fact nobody acts on is a field to fill in for
  nothing.

## Consequences

- A machine starts by itself after a power cut and after every update, a
  laptop and a server alike: no update waits for a person's restart, and
  no machine keeps its links down for one.
- The data that matters is the persons' and the services' datasets: a
  person's opens at that person's sign-in (M6.27), a machine's and a
  service's by the TPM (decision 0258). The system is public, signed and
  checked, and is not encrypted.
- A whole stolen machine opens what its TPM opens; decision 0258 says
  exactly what atomos claims against theft, and no other wall is claimed.
- Reversing it would bring back a sealing object of atomos's own with an
  authorization value, a person at every start, and a fact field the
  analysis follows.

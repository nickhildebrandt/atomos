# 0347 -- Approvals are signed statements each CA server verifies itself

**Date:** 2026-12-24 · **Status:** accepted 2026-12-12 by the owner
(voice, Q-345), recorded 2026-12-24 (pkiprofiles); amended 2026-12-16 by
the owner (Q-484, Q-485, Q-491: admission by a personal key, the approval
list in the project ledger's format) · **Paragraphs:** roadmap M18.1,
M18.8 · [Q-345](../QUESTIONS.md#settled),
[Q-484](../QUESTIONS.md#settled), [Q-485](../QUESTIONS.md#settled),
[Q-491](../QUESTIONS.md#settled) · decision
[0307](0307-atomos-ledger-the-one-log-engine.md) (the ledger)

## Context

A CA issues because someone approved the subject: a device admitted to
the project, a service declared, an external client allowed. Where there
are several CA servers -- two where two suitable hosts exist (Q-345) --
they must agree on what is approved. The usual way is a replicated
database with consensus, which brings a cluster into the CA's
foundation: the CA would need a quorum to issue, in exactly the cold
start where it must stand alone.

## Decision

The owner, 2026-12-12 (Q-345), as amended 2026-12-16:

1. **An approval is a signed statement.** Admitting a device, revoking
   it, allowing a client: each is a statement signed by an administrator
   the project admits, by their personal key (Q-484, Q-349), never a code,
   a token or a grant file.
2. **Each CA server verifies every statement itself** against the
   administrators the project admits, and issues only for what a statement
   it verified allows. **No consensus** is needed: a CA server that holds
   a statement can act on it; two CA servers holding the same statements
   act the same; a CA server missing one issues less, never more.
3. **Each CA server is independent and not clustered**: its own issuing
   key in its own TPM and an intermediate of its own under the project's
   one offline root (Q-485), and a full replica of the approval list.
4. **The list is the project ledger's** (Q-491, decision 0307): approvals
   are entries of the one log engine, signed, chained and checkpointed, so
   that a CA server proves which statements it acted on.

## Consequences

- The CA stands with one server in a cold start or a disaster; a second
  server adds availability, not a quorum to lose.
- A forged or altered approval is refused by every CA server alone; an
  approval withheld from one CA server makes it issue less.
- The approval list's format is the ledger's (M18.8), not one of the CA's
  own.

## Alternatives not taken

- **A replicated store with consensus** (Raft, PostgreSQL): a quorum in
  the CA's foundation, and PostgreSQL authenticates its clients with the
  CA's certificates (Q-345); refused.
- **Enrolment tokens**: dropped by the owner (Q-484) for admission by a
  personal key.

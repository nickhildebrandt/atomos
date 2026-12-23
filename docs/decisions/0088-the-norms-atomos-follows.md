# 0088 -- The norms atomos follows

**Date:** 2026-12-14 · **Status:** amended; accepted 2026-12-14, by the
owner's voice (Q-451), a standing rule for atomos as a whole; the mapping
not built (roadmap M4.8) · **Research:** atomos-coordination
`research/incident-assistant.md` §1, `research/continuity-model.md` §1,
`research/backup-strategy-2.md` §8 · **Paragraphs:** §10, §12, §16 ·
**Amended by:** the owner's answer of 2026-12-15 to the gap audit's Q11,
recorded by reconciliation R-11 (2026-12-20: the Cyber Resilience Act
answered)

> **Amended 2026-12-20** (reconciliation R-11): **the Cyber Resilience Act
> is answered.** The owner, voice, 2026-12-15 about 23:55 (gap-audit
> question Q11): no research and no compliance milestone for it; atomos is
> an open-source project offered as is, with "absolutely no warranty", like
> Debian; the CRA's free-software exemption and its light regime for
> open-source stewards fit that; whoever deploys atomos commercially
> carries the manufacturer's duties; roadmap M4.8 is not extended. The
> Consequences' last bullet -- the maker's reporting obligations and "a
> legal question for the owner" -- is so answered; the CRA stays in the
> list below as a norm the mapping may cite, not as duties atomos's maker
> takes on.

## Context

Roadmap M4.8 planned a mapping to ISO/IEC 27001 and IEC 62443, the EU's
Cyber Resilience Act, a threat model and a reporting process, as one
block. Designing the incident assistant (decision
[0083](0083-the-incident-assistant.md)) showed that the norms reach every
part of atomos, not one feature: how it is developed, what each component
must do, how an operator runs it, and what its maker must report. The owner
said: "that we comply with them and follow them ... globally for atomos".

## Decision

**atomos as a whole follows these norms**:

| Norm | What it governs for atomos |
| --- | --- |
| ISO/IEC 27001:2022 | the controls an operator's management system needs, Annex A among them, carried by atomos's features |
| ISO/IEC 27035 (parts 1 to 3) | incident management: plan, detect, assess, respond, learn |
| IEC 62443, 4-1 and 4-2 included | 4-1 the secure development process atomos is built by; 4-2 the requirements on its components; 3-3 and 2-1 the system and the operator's programme |
| NIST SP 800-61r3 | incident response as a CSF 2.0 profile |
| NIS2 (Directive (EU) 2022/2555) | an operator's risk measures and reporting deadlines (24 hours, 72 hours, one month) |
| EU Cyber Resilience Act (Regulation (EU) 2024/2847) | the duties of a manufacturer of a product with digital elements: atomos's maker, and an operator who sells appliances built on it |

**Roadmap M4.8 is the anchor, and it becomes a continuous compliance
mapping**: every requirement of these norms that atomos can carry is mapped
to the decision, the rule, the code and the test that carry it, and the
mapping is **kept current by every block**, as the rulebook is. A block
that adds or changes what a requirement rests on updates its line; a
requirement with no line is a gap, listed, never silent. The mapping also
names what stays the operator's -- policy, training, the management body's
accountability -- so that nobody reads compliance into a tool.

Further norms are added where they apply (BSI 200-2 and 200-4 and ISO 22301
for continuity, decision [0084](0084-the-continuity-model.md); BSI's
IT-Grundschutz modules where a feature touches them), each in the same
mapping.

## Alternatives

- **A one-time mapping before 1.0** (M4.8 as planned): stale by the next
  block.
- **A certification of atomos itself**: a matter for its maker, not a
  property of the code; the mapping is what makes one possible.

## Consequences

- Each block's review asks which requirements it touches; the mapping's
  check runs where the rulebook's does.
- The IEC texts are paid; their clause titles come from the published
  tables of contents, and the mapping says where a clause was read only by
  its title.
- The CRA's reporting obligations for atomos's maker start before 1.0
  (manufacturers' reporting applies from 11 September 2026); which role the
  maker holds is a legal question for the owner, not a technical one.

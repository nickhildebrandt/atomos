# external-administrator

**An administrator is none of the organisation's staff.** · Category:
security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding), the
project's file, naming the administrator as its subject.

## What it says

An entry of the project's administrator list says `external: true`: the
person it names works for another organisation -- a contractor, a service
provider's helpdesk, a consultant -- and was admitted to rights of this one
([decision 0096](../decisions/0096-the-administrators-rights.md)). Said once
for each such administrator, at their `external` line, naming them; the
administrator's name is the finding's subject.

## Why it is held

Whatever rights an administrator holds, the organisation answers for what is
done with them, and it reaches its own staff by its own means: their
contracts, their training, the day they leave and their keys go with them. A
person of another organisation is reached only through that organisation:
when they leave it, nobody here may be told; their key lives on machines this
organisation does not run; and what they did is asked of a firm, not of a
colleague. ISO/IEC 27001:2022 Annex A 5.19 to 5.22 and BSI IT-Grundschutz
OPS.2.3 treat access by suppliers as a risk of its own for these reasons,
which no right narrow enough takes away -- it only makes it smaller.

The flag is written by the owner who admits the person, and is part of what
the admission signs: no administrator can say of themselves that they are
staff, and taking the flag off is an admission anew.

## What to do

Give the person only the rights their contract needs, in the scope it covers:
`diagnostics` to look, `lock` where they keep watch -- never `full`, which
would put the project's signing and its vault in another organisation's
hands. Write the contract's end into the key's expiry, so the key stops by
itself where nobody remembers to remove it. Then acknowledge the warning with
who the person works for and why, naming them:

```yaml
acknowledge:
  - warning: external-administrator
    subject: dora
    digest: <the digest its refusal says>
    because: dora's firm runs the night helpdesk under contract, with diagnostics and lock alone
```

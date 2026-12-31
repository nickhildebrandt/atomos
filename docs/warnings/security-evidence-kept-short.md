# security-evidence-kept-short

**The project keeps its security evidence for fewer days than
recommended.** · Category: security · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), the project's file.

## What it says

The project's `retention` writes how long its security evidence is kept --
the journal of every machine, incidents, containment acts, the audit trail
of administrators' acts and the ledgers' records
([decision 0160](../decisions/0160-three-retention-classes.md)) -- and
writes fewer days than the ninety atomos recommends. The period is the
project's choice (Q-518, [decision 0100](../decisions/0100-no-implicit-choices.md)):
the owner made every period the project's to set, because works councils
differ. A shorter one is a weakening the project states, as leaving a
threat feed out is, and every machine of the project raises it at the
project's line until the project's `acknowledge` names it with the reason.

## Why it is held

An attack is commonly found weeks after it began. The journal that would
show how it began, which account it used and what it reached is gone by
then if it is kept for less: the BSI's minimum standard for logging and
detecting cyber attacks (version 2.1, 2024) asks that what detection needs
be kept for ninety days, which is why atomos recommends them. A machine's
journal is its security evidence, so a shorter period shortens it on every
machine of the project at once. The hub's copies of the journal are not
shortened by it yet: until the hub's thinning ages each dataset by its
class ([roadmap M10.12](../planning/roadmap.md)), it keeps a journal's
copy for the backups' period, `retention.backups`. Where that is longer,
this warning says so on every machine the hub pulls, with the days, so
that a works agreement is not believed kept where it is not, and the
backups' days are among the facts it is acknowledged by: an
acknowledgement given while the hub kept no longer lapses once it keeps
longer. Write the backups' period no longer than the agreement allows,
or acknowledge knowing it. A security evidence of ninety days or more
raises no warning, and nothing says the hub keeps its copies longer
until M10.12 lands.

## What to do

Keep the security evidence for ninety days or longer. Where a works
agreement or another duty sets a shorter period, write that period and
acknowledge the warning in the project's file with the agreement as the
reason; a period written anew is asked anew, the backups' too where the
hub keeps them longer:

```yaml
retention:
  security_evidence: 30d  # the works agreement of 2026: thirty days
acknowledge:
  - warning: security-evidence-kept-short
    digest: <the digest its refusal says>
    because: the works agreement of 2026 keeps the journal for thirty days
```

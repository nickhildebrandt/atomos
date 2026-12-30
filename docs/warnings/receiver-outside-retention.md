# receiver-outside-retention

**The security receiver keeps what it is sent beyond the project's retention.**
· Category: security · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding);
`validate` and `build` stop until the security receiver is taken out or the
warning is acknowledged.

## What it says

The project names a security receiver, `telemetry.security`, and every
machine that ships its journal sends it its security events: the entries
atomos classes as the Open Cybersecurity Schema Framework does -- a person
logged on, a session ended, an authentication that failed -- each with its
OCSF class ([`telemetry`](../modules/telemetry.md#the-security-receiver);
[decision 0356](../decisions/0356-security-events-classed-by-ocsf-over-otlp.md),
the owner's answer Q6 (a)). Such a receiver is a system of its own -- a
security information and event management system (SIEM) -- which keeps what
it is sent by its own rules.

Those events are **security evidence**, one of the project's three classes
of data ([decision 0160](../decisions/0160-three-retention-classes.md)),
which the project keeps for its `retention.security_evidence`. atomos sets
that period where it keeps the data -- a machine's journal, and the
project's own stores, which the journal's receiver is (decision 0122) -- and
cannot set it where another system keeps it: the receiver may keep the
events longer, a person's account names and logons among them. The
warning names the receiver and the period.

## Why it is held

Decision 0160's rule is that nothing keeps data longer than its class's
period, because the period is what the project agreed -- with its works
council, under data protection's storage limitation (GDPR Art. 5(1)(e)).
A consumer atomos builds that would outlive its class is refused
(`retention-outlived`); a receiver outside the project's control is
neither refused nor silent: the project says, once, that it knows, and
why the receiver's own retention is right.

The finding is raised for the receiver and the period together: an
acknowledgement answers those, and lapses when either changes.

## What to do

Set the receiver's own retention to the period the warning names -- or the
one the project's agreement allows the SIEM -- and acknowledge the warning
with that reason:

```yaml
acknowledge:
  - warning: receiver-outside-retention
    digest: <the digest validate says>
    because: the SIEM keeps security events for 90 days, as our works agreement sets
```

Where the project needs no system beside its own stores, take
`telemetry.security` out: the journal's receiver is sent every security
event already, with its OCSF class.

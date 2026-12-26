# metrics-bearer-token

**A workload's metrics are read with a bearer token.** · Category:
security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

A workload's `metrics.bearer_token` names a vault entry the collector
presents to the workload's endpoint, as RFC 6750's bearer token
([decision 0278](../decisions/0278-every-workload-observed-by-declaration.md),
section 1). It is raised at `metrics.bearer_token`, once per workload,
about the workload, which the acknowledgement names as its `subject`.

## Why it is held

A bearer token is a credential the collector presents across the
network: whoever holds it is let in, with whatever rights the account it
belongs to has. The rulebook asks for a certificate across the network,
never a password (Q-264); a token is a password by another name.

## What to do

Give the token to an account of its own with the least rights the
application offers -- for Home Assistant, a user that is no
administrator, whose long-lived token reads and changes nothing else --
keep it in the vault, and acknowledge it with that reason:

```yaml
acknowledge:
  - warning: metrics-bearer-token
    subject: home
    digest: <the digest its refusal says>
    because: the token is a long-lived token of a Home Assistant user that is no administrator, made for the collector alone
```

# metrics-bypasses-login

**A workload's metrics are read past its login.** · Category: security ·
Kind: [held until acknowledged](README.md#four-kinds) -- [acknowledged in
the configuration](README.md#acknowledging-a-finding).

## What it says

A workload's `metrics.port` is the port people reach it on through its
login (`forward_auth`, roadmap M5.95). The collector reads its metrics
there, and on that port it reaches the whole application, past the login
that guards it for everybody else
([decision 0278](../decisions/0278-every-workload-observed-by-declaration.md),
section 1). It is raised at `metrics.port`, once per workload, about the
workload, which the acknowledgement names as its `subject`.

No block of the configuration says a workload's login yet: the finding is
raised once it does.

## Why it is held

The collector is one of atomos's own, and reaches the port from the
plane; but whoever controls a component the collector's path crosses
reaches the application as the collector does, with no login asked. A
login that guards everything but one port guards less than it says.

## What to do

Serve the metrics on a port of their own, which the login does not guard
and nothing else answers on, and write that port. Where the application
serves its metrics on its one port alone -- Home Assistant does --
acknowledge it with that reason:

```yaml
acknowledge:
  - warning: metrics-bypasses-login
    subject: home
    digest: <the digest its refusal says>
    because: Home Assistant serves its metrics on its one port; its endpoint asks for a token of a user that is no administrator
```

---
type: how-to
area: services
---

# Expose a service

Make a service of the project's reachable from the networks you name and
from no other. Two fields of the service's entry in the machine's file do
it: `speaks` and `reachable_from`. Whether a program of your own runs as
a workload from an image in the site's cluster or as a native service of a
machine is the subject of [Choose where a program of your own
runs](choose-where-a-program-runs.md) and of [Workloads and the entries
that keep their data](../../concepts/workloads.md).

## Before you begin

- A project whose machine is on the networks the service is to answer on,
  as [Define networks and VLANs](../networking/define-networks-and-vlans.md)
  describes.
- Why a machine answers nothing that its configuration does not open is
  explained in [Closed by default](../../concepts/closed-by-default.md).

## Say what it speaks

`speaks` names the protocols the service answers in, such as `http`. Each
protocol's standard gives its port, 80 for HTTP. A program that listens on
another port says it after a slash, `http/8080`. Software that atomos's
catalogue of protocols does not describe, such as a program of your own,
says its transport and its port, `tcp/9123` or `udp/9123`.

## Decide from where it is reached

What a service speaks opens nothing by itself: the firewall opens its port
on each network `reachable_from` names, and on no other. A network the
machine is on but the service does not name reaches nothing of it.

A network the internet reaches into, named in `reachable_from`, makes the
service public. For a service that speaks what belongs on the internet --
HTTPS, mail -- that is all. For one that speaks what does not -- a
database, DNS, an administration interface -- or what atomos cannot judge,
`atomos validate` raises the warning `reached-from-the-internet`, which holds
the build until the configuration acknowledges it.

A port is the machine's for one thing: a service on a port another service,
SSH or atomos's own uses, on any network, is refused.

## Verify

`atomos validate --expectations` lists the claims the configuration
implies: for each network `reachable_from` names, that the service's port
answers there at the machine's address, and for each other network the
machine is on, that it does not. `atomos test` asks them of the running
machine from another machine, which it starts beside it on each network;
[Test your project](../testing/test-your-project.md) runs them.

## Related

- [Closed by default](../../concepts/closed-by-default.md)
- [Workloads and the entries that keep their data](../../concepts/workloads.md)
- [Acknowledge a warning](../projects/acknowledge-a-warning.md)
- `atomos validate`

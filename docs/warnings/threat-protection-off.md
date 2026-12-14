# threat-protection-off

**The resolver refuses nothing the DNS threat feeds list.** · Category:
security · Acknowledgeable: Yes, with a reason in the project's file, and a
build error until it is — [settings that weaken the
machine](README.md#settings-that-weaken-the-machine).

## How much it weighs here

Never weighed away: turning the protection off is a risk accepted, as a MAC
authentication bypass is ([decision 0085](../decisions/0085-atomos-as-a-switch.md)),
and every machine of the project that asks upstream raises it until the
project's `acknowledge` names it with the reason.

## What it says

The project's file writes `dns.threat_protection: false`
([decision 0089](../decisions/0089-dns-threat-feeds.md)). Every machine of
the project that would refuse what the threat feeds list — a machine whose
resolver asks upstream — refuses nothing: no feed is fetched, and no zone of
them is read.

## Why it warns

The feeds are the one place where a connection to a known botnet
controller, a phishing site or a malware download is refused for every
device of a network at once — the printer and the camera as much as the
laptop. Without them each device is on its own.

The protection is narrow by design: security lists alone, every version
held to bounds before it replaces the last, a version withdrawn rather than
kept past belief, and the names atomos needs never refused. A name it
refuses wrongly is let through by an allowance, for the clients that need
it, with the reason — `dns.allowances`, in the machine's file or the
project's. `atomos dns why <name>` says which feed refuses a name and the
lines that let it through.

## What to do

Let the names through that the protection refuses wrongly, and drop
`threat_protection: false`. Where the whole protection has to be off — a
network whose resolver is somebody else's filter already, an emergency
while a feed is wrong — acknowledge the warning in the project's file with
that reason, and take the acknowledgement out with the line once the
reason is gone:

```yaml
dns:
  threat_protection: false
acknowledge:
  - warning: threat-protection-off
    because: the plant's network filters names upstream already, at its own resolver
```

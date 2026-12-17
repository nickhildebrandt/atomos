# threat-feed-left-out

**A free threat feed is left out of the project's threats.** · Category:
security · Acknowledgeable: Yes, with a reason in the project's file, and a
build error until it is — [settings that weaken the
machine](README.md#settings-that-weaken-the-machine).

## How much it weighs here

Never weighed away: leaving a feed out is a risk accepted, as a MAC
authentication bypass is ([decision 0085](../decisions/0085-atomos-as-a-switch.md)),
and every machine of the project that would take the feed raises it until
the project's `acknowledge` names it with the reason.

## What it says

The project's `threats` lists the threat feeds its machines take
([decisions 0089](../decisions/0089-dns-threat-feeds.md) and
[0092](../decisions/0092-ip-reputation-and-country-narrowing.md), decision
0100): a resolver that asks upstream refuses the names the feeds of names
list, and a machine a route crosses drops the addresses and networks the
feeds of addresses list. The list leaves out a feed free for any use that
such a machine of the project would take -- or is written empty,
`threats: []`, and leaves out every one.

The feeds abuse.ch publishes under a key -- URLhaus and ThreatFox -- are not
free for every use: a project takes them where its terms allow, by naming
them with the vault entry of the key, and leaving them out is no weakening.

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

Let through what a feed refuses wrongly, and add the feed to `threats`.
Where a feed has to stay out — a network whose resolver is somebody else's
filter already, an emergency while a feed is wrong — acknowledge the
warning in the project's file with that reason, and take the acknowledgement
out once the reason is gone:

```yaml
threats:
  - feed: feodo   # botnet controllers, by address
acknowledge:
  - warning: threat-feed-left-out
    because: the plant's network filters names upstream already, at its own resolver
```

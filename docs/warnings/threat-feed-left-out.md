# threat-feed-left-out

**A free threat feed is left out of the project's threats.** · Category:
security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding), the
project's file.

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

Leaving a free feed out is a risk accepted, as a MAC authentication bypass
is ([decision 0085](../decisions/0085-atomos-as-a-switch.md)): every machine
of the project that would take the feed raises it until the project's
`acknowledge` names it with the reason.

## Why it is held

The feeds are the one place where a connection to a known botnet
controller, a phishing site or a malware download is refused for every
device of a network at once — the printer and the camera as much as the
laptop. Without them each device is on its own.

The protection is narrow by design: security lists, which atomos
recommends -- any other category is to be opt-in and never recommended
(Q-569) --; every version held to bounds before it replaces the last, a
version withdrawn rather than kept past belief, and the names atomos needs
never refused. A name it refuses wrongly is let through by an allowance,
for the clients that need it, with the reason — the project's
`allowances`, the one place a name is let through. The machine's journal
says which feed refuses a name: each refusal is logged under the feed's
word.

## What to do

Let through what a feed refuses wrongly, and add the feed to `threats`.
Where a feed has to stay out — a network whose resolver is somebody else's
filter already, an emergency while a feed is wrong — acknowledge the
warning in the project's file with that reason, and take the acknowledgement
out once the reason is gone:

```yaml
threats:
  - feed: feodo  # abuse.ch Feodo Tracker, CC0: the addresses of botnets' command-and-control servers
acknowledge:
  - warning: threat-feed-left-out
    digest: <the digest its refusal says>
    because: the plant's network filters names upstream already, at its own resolver
```

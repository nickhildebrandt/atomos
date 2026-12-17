# dns-in-the-clear

**The resolvers upstream are asked in the clear.** · Category: security ·
Acknowledgeable: Yes, with a reason, and a build error until it is —
[settings that weaken the machine](README.md#settings-that-weaken-the-machine).

## How much it weighs here

Weighed by the factors on its own path (Q-338, M3.30), as
[`dns-without-dnssec`](dns-without-dnssec.md) is, never by the machine's
level: whether the machine resolves for others -- a network it serves, one
-- and how it is reached: a service the internet reaches two, WireGuard
alone one. Where they add up to two or more, it is a build error until it is
acknowledged; below, a warning. It says which, by which factors -- and an
acknowledgement the weighing no longer asks for is said to be no longer
needed.

## What it says

The machine's file writes `dns.tls_name: none`: every question its resolver
forwards goes to the resolvers in `dns.upstream` on port 53, unencrypted
(RFC 1035), rather than over TLS on port 853 (RFC 7858).

Nothing else asks in the clear. Over TLS is atomos's standard: where every
resolver `dns.upstream` names is one atomos knows -- Quad9's, Cloudflare's,
DNS4EU's, Google's -- the name their certificates prove follows from their
addresses; for any other resolver the file writes that name, or `validate`
refuses it ([M3.55](../planning/roadmap.md), decision 0100).

## Why it warns

A question in the clear is read by everybody on the way: the network it
leaves by, the access provider, every router between. Together the
questions say which sites every client of the machine visits, and when. And
an answer in the clear can be changed on the way: whoever answers first, in
the resolvers' place, is believed for every name whose zone is not signed --
DNSSEC protects the signed ones alone, and most are not.

Over TLS the resolver proves the name it is asked under, and nobody between
reads or changes a question or its answer.

## What to do

Ask resolvers that answer over TLS, and drop `tls_name: none`: name the ones
atomos knows, or write the name your own resolvers prove. Where only a
resolver in the clear can be had -- a provider's network that forwards
nothing else, a resolver inside a network you trust as a whole --
acknowledge the warning with that reason:

```yaml
dns:
  upstream: [192.0.2.53, 192.0.2.54]
  tls_name: none
acknowledge:
  - warning: dns-in-the-clear
    because: the plant's network lets no question out but to its own resolvers, on port 53
```

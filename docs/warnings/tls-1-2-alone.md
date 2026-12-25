# tls-1-2-alone

**An outside service the machine asks speaks TLS 1.2 alone.** · Category:
security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding),
naming the service's host as its subject, with a review day.

## What it says

The `dyndns` block writes a `dyndns2` update URL whose host atomos measured
speaking TLS 1.2 and refusing TLS 1.3, and every client of atomos's speaks
TLS 1.3 alone (D-20261222-2056-2, [decision
0066](../decisions/0066-post-quantum-key-exchange.md)). Until the
configuration acknowledges it, every update to that provider fails at its
handshake. It is said at `dyndns.dyndns2`, naming the host, once for the
service.

The services atomos measured so are one table,
`atomos_cryptography::policy::TLS_1_2_ALONE`, each with the day it was
measured (decision 0066, amended 2026-12-25):

| Host | Whose | Measured |
| --- | --- | --- |
| `dynupdate.no-ip.com` | No-IP's update host | 2026-12-25 |
| `www.duckdns.org` | DuckDNS | 2026-12-25 |
| `duckdns.org` | DuckDNS | 2026-12-25 |
| `carol.selfhost.de` | selfhost.de's update host | 2026-12-25 |

Every other provider measured speaks TLS 1.3: Dyn, Strato, dynv6, deSEC,
afraid.org, Cloudflare, INWX, all-inkl, ipv64, Namecheap, Dynu, spdyn and
1blu. OVH is no row either way: its older `www.ovh.com` speaks TLS 1.2 alone
and its `dns.eu.ovhapis.com` TLS 1.3, and both take an update only with a
`system=dyndns` the program does not send ([the module's
pitfalls](../modules/dyndns.md)). A service is never guessed: one that answers TLS 1.3
when it is measured again leaves the table, and an acknowledgement of it is
then refused as needless.

## Why it is held

TLS 1.2 is atomos's exception, never its standard (the owner's F8 and F45,
(b)): a connection of TLS 1.2 agrees its key by ECDHE in X25519, P-384 or
P-256 alone, which a quantum computer may one day read back from what was
recorded today -- and the account's password crosses it. It lacks TLS 1.3's
encrypted handshake and its protection against being pushed down to an older
version by somebody between. A person decides that the provider is worth
that, with a reason, and says again within a year whether it still is.

## What to do

First, keep the domain with a provider of TLS 1.3, where that is a choice.

Where the provider is the one to keep, acknowledge the warning in the
configuration, naming the host as its subject, with the digest and the
review day the refusal says -- `expires`, at most a year ahead
([Q-412](../QUESTIONS.md#settled)), an earlier day where the review is to
come sooner -- and the reason:

```yaml
acknowledge:
  - warning: tls-1-2-alone
    subject: dynupdate.no-ip.com
    digest: dd65aebb2b7f5a85dc4d2f2e9dcc4c415d78f9e8eb1700faa537c059af59cc68
    expires: 2027-06-30
    because: the domain has been No-IP's for years, and it has no update host of TLS 1.3
```

Acknowledged, the build tells `atomos-dyndns` the one host it speaks TLS
1.2 with (`tls_1_2` in `/etc/atomos/dyndns`), and the program says so as it
starts (`dyndns:reads/tls_1_2`). That one connection then:

- offers TLS 1.3 first all the same, so a provider that learns it is spoken
  to in it, and a connection pushed down to TLS 1.2 by somebody between is
  refused (RFC 8446 section 4.1.3);
- takes TLS 1.2 by ECDHE with AES-256-GCM alone --
  `ECDHE-ECDSA-AES256-GCM-SHA384` and `ECDHE-RSA-AES256-GCM-SHA384` (RFC
  5289, recommended by RFC 9325) -- and no other suite;
- checks the certificate against the machine's own trust store, for the
  host's name, as every other connection does.

Every other connection of the machine stays TLS 1.3's: the client that
speaks TLS 1.2 is made for that host alone and begins no handshake with any
other, a redirect's among them; `address_from` is asked by the program's
client of TLS 1.3 alone, whatever its host speaks.

The acknowledgement answers the facts it names -- the host, and the suites
the connection takes -- and lapses when atomos changes either, or on its
last day: from the day after, the build is held again until it is renewed,
while a machine built before keeps what it was built with.

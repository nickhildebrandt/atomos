# public-site

**A site is reachable from the internet.** · Category: security ·
Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

The exposure block names a site (Q-132): `<name>.<domain>` is served by Caddy
on 443 to the public network, 80 redirecting there, besides the networks its
`reachable_from` names. Said once for each such site, naming the block's
line.

## Why it warns

What the internet reaches, everybody can try: every address on it is asked
for every flaw a site might have, all day, by machines nobody watches. Caddy
in front of the site keeps the protocol honest -- TLS 1.3, a size and time
limit on what a client may send, a limit on how many connections one address
starts -- but what the site does with a request it accepts is the site's own,
and no proxy can vouch for it ([the owner's
line](../../CONTRIBUTING.md#forbidden-or-warned): a public site warns).

## What to do

Expose only what has to be reached from anywhere: a site the office's own
devices use reaches them on its internal networks, and from elsewhere through
WireGuard, which the internet cannot ask anything. Where a site is meant for
the world -- a shop, a page for customers -- keep it updated, acknowledge the
warning with what it is for, and give it a certificate every browser trusts
rather than the internal CA's, which the next step of [the
plan](../planning/reverse-proxy.md) builds.

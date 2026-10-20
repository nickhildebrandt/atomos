# certificate-not-kept

**A site's certificate is asked for again at every boot.** · Category:
configuration sense · Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

A site says `certificate: public` (Q-202): Caddy asks Let's Encrypt for a
certificate every browser trusts, by ACME. On a machine with no pool, Caddy
keeps what it is given in memory, under `/run/caddy`, and so asks again at
every boot. Said once for each such site, naming its line; a machine with a
pool keeps it there, and is not warned.

## Why it warns

Let's Encrypt gives the same set of names five certificates a week, and
refuses a sixth until the week is over: a machine that boots more often than
that -- a test bench, a gateway brought up by hand -- serves the site with no
certificate at all for the rest of the week, and browsers refuse it. Every
boot also asks Let's Encrypt's servers for what the machine was given the
boot before.

## What to do

Give the machine a pool: Caddy keeps the certificates on the first one, and
a boot finds what the last one was given. Where it has none, boot it as
seldom as a router is booted, or give the site the internal CA's certificate
until it runs for good -- and acknowledge the warning with how often it
boots.

# caa-refuses-lets-encrypt

**A CAA record keeps Let's Encrypt from issuing a site's certificate.** ·
Category: configuration sense · Acknowledgeable: Yes, with a reason —
[acknowledging a warning](README.md#acknowledging-a-warning).

## What it says

A site says `certificate: public` (Q-202), and the CAA record public DNS
holds for its name -- at the name, or at the nearest name above it that has
one -- names who may issue certificates for it, and Let's Encrypt is not
among them (RFC 8659). Said once for each such site, naming the name the
record is at and the site's line.

## Why it warns

Let's Encrypt checks that record before it issues, and refuses: the site
never gets a certificate, and browsers refuse it.

## What to do

Add `CAA 0 issue "letsencrypt.org"` to the set at that name, beside the
authorities it names already; or give the site the internal CA's
certificate.

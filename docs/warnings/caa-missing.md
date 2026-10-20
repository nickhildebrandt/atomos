# caa-missing

**No CAA record says who may issue a site's certificate.** · Category:
security · Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

A site says `certificate: public` (Q-202), and public DNS, asked from the
build machine as the build ran, has no CAA record at the site's name or at any
name above it under its top-level domain (RFC 8659). Said once for each such
site, naming its line.

## Why it warns

A CAA record names the certificate authorities that may issue for a name,
and every authority checks it before it issues. Without one, every authority
there is may give a certificate for the site to whoever convinces it --
one mistake at any of them is a certificate for the site in somebody else's
hands ([the owner's line](../../CONTRIBUTING.md#forbidden-or-warned): a
missing CAA record warns).

## What to do

Publish one at the domain: `CAA 0 issue "letsencrypt.org"`, which keeps
every other authority from issuing for it and every name below it. Where the
domain's DNS cannot carry one, acknowledge the warning with why.

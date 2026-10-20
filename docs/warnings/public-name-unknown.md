# public-name-unknown

**A site of Let's Encrypt's has no address in public DNS.** · Category:
configuration sense · Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

A site says `certificate: public` (Q-202), and the resolver the build machine
asks found no address -- of either family -- for its name, `<name>.<domain>`,
as the build ran. Said once for each such site, naming its line. Names under
the domains reserved for examples and tests are never asked about.

## Why it warns

Let's Encrypt gives a certificate to a name it can find: it looks the name up
in public DNS and asks the address it finds for the challenge. A name public
DNS does not have is a site that never gets a certificate, and browsers
refuse it.

## What to do

Give the name an address in public DNS -- the machine's public one, or a
wildcard under the domain; [`dyndns`](../modules/dyndns.md) keeps the
domain's own record pointing at the machine -- or acknowledge the warning
where the record is made only once the machine runs, which the build machine
cannot see yet.

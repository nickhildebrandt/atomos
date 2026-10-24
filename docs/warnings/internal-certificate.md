# internal-certificate

**A site is served with a certificate of the internal CA.** · Category:
security · Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

A service on a port is a site (Q-161), served by Caddy as `<name>.<domain>`
on 443 with a certificate the internal CA signed: the root `atomos vault ca`
made, which the vault holds, and the intermediate the keyring issues from it
at every boot. Said once for each site, naming its line.

## Why it warns

A browser trusts a certificate when it trusts the authority that signed it,
and nobody's browser trusts this machine's own: until a device is told to
trust the root, it warns its user at every visit -- and a user who learns to
click a warning away clicks away the one that matters as well. Every device
that is to reach the site has to be given the root, once
([the owner's line](../../CONTRIBUTING.md#forbidden-or-warned): a
self-signed or internal certificate warns).

## What to do

Give every device that reaches the site the root's certificate,
`ca-root.crt`, which `atomos vault ca` writes beside the configuration's keys
-- by the devices' management where there is one, by hand where there is not
-- and acknowledge the warning with how they are given it. Or serve the site
with a certificate of Let's Encrypt's, which every device already trusts:
`certificate: public` on the site ([`caddy`](../modules/caddy.md)).

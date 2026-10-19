# The reverse proxy and the internal CA — how they are built

What the owner decided — Debian's Caddy, a proxied thing named
`<name>.<domain>`, a public certificate by ACME for what is exposed and the
internal CA's for everything else (Q-133); the CA a root and two
intermediates, made once by `atomos vault ca` (Q-134); the exposure block
naming what is not WireGuard (Q-132 2a); Caddy's hardening (master prompt §13)
— and how it is built, step by step. Asked and not yet answered: what a
service's `reachable_from` means once the proxy is there (Q-161).

## The order it is built in

1. **The internal CA** (Q-134) — the command built, with
   [decision 0036](../decisions/0036-rcgen.md). `atomos vault ca
   <configuration>` makes a root and two intermediates, ECDSA over P-384 (Q-202), for
   names under the instance's `domain` and no others (name constraints on the
   root and the servers' intermediate): the root's key into the keys
   directory alone, the servers' intermediate's key into the vault as
   `ca_servers`, the clients' intermediate's key into the keys directory, and
   the three certificates beside them. How long each lives is Q-162, built as
   its b until answered. The build's half comes with step 2, the first that
   needs the CA: it carries the three certificates into the image and nothing
   private, and stops, naming the command, where the vault has no
   `ca_servers`.
2. **Caddy, cut to atomos** (§12e). Debian's package, a Caddyfile the build
   writes, the server intermediate's key handed to Caddy as a credential by the
   keyring (decision 0033), the unit confined as every unit is, and §13's
   defaults: rate limits — the firewall's, per client, before Caddy sees a
   request — size limits, timeouts against slow clients, modern TLS, security
   headers, no directory listing, no version banner.
   *Read so far:* Caddy's `pki` option takes a root and an intermediate as
   files, and signs with the intermediate alone when one is given
   ([the Caddyfile's global options](https://caddyserver.com/docs/caddyfile/options));
   in 2.6.2, Debian's, a configured key pair is read whole —
   `KeyPair.Load` reads the key file of the root as well
   ([`modules/caddypki/crypto.go` at v2.6.2](https://github.com/caddyserver/caddy/blob/v2.6.2/modules/caddypki/crypto.go)) —
   while the root's key never leaves the keys directory. The page's own
   advice is to point the root's `key` at the intermediate's, which Caddy reads
   and does not sign with; whether 2.6.2 accepts that is the first thing to
   ask of a booted machine.
3. **What is proxied**, as Q-161 answers: each `<name>.<domain>` on 443 from
   the networks it is reachable from, with the internal CA's certificate.
4. **Client certificates** (Q-134): `clients: certificate` and the persons in a
   `reachable_from` entry; the build signs each person's certificate with the
   client intermediate and hands it over beside the other keys.
5. **Exposure and ACME** (Q-132 2a, Q-133): the exposure block, a publicly
   trusted certificate for what it names by TLS-ALPN-01 on 443 — HTTP-01 on 80
   where 443 is not reachable from outside — and an ACME server of the
   harness's own in the acceptance tests (§7: simulators are ours).
6. **The claims**: the certificate chain each name is served with, the
   headers and limits, the client certificate required where it is — and from
   outside, by the prober, `testssl.sh` against every name it can reach.

## Not here

DynDNS (Q-135) keeps the instance's domain pointing at the public address; it
is a service of its own, `atomos-dyndns`, and comes beside this rather than
inside it.

# Caddy, ACME and the internal CA — how they are built

**Superseded in part ([round 16](round-16.md), [decision 0047](../decisions/0047-k3s-and-the-cluster-stack.md)):** Caddy is
removed; ingress and certificates are Traefik with cert-manager. The internal
CA and the keyring's certificates stay. This plan says what is built until then.

What the owner decided (Q-133, Q-134 as Q-201 changed it, Q-161, Q-180,
Q-181, Q-200, Q-202, and the rules of 2026-10-18,
[decided](decided.md#certificates-and-acme)) and the order it is built in —
[round 14's W5](round-14.md#w5--caddy-acme-and-the-internal-ca). Each step is
a commit, or a few, with its claims, its oracle and its acceptance test.

**In short:** Debian's Caddy is the one ACME client, for every service, also
those without a web page. A web service is `<name>.<domain>` on 443 through
Caddy, 80 a mere redirect, its own port closed. Each service's certificate is
Let's Encrypt's or the internal CA's, said per service; an internal or
self-signed one warns. The internal CA's root lives in the vault on the
machine, and the keyring issues the intermediates from it at every boot.

## The order it is built in

1. **The internal CA, as Q-201 says.** *Built.* `atomos vault ca <project>`
   makes the root alone — ECDSA over P-384 with SHA-384 (Q-202), ten years,
   for names under the instance's domain and no others (name constraints),
   one level of intermediates below it — and puts its certificate and key into
   the vault as one entry, `ca_root`; its certificate also goes into the keys
   directory, for the devices that are to trust it. `--renew` makes a new one
   before the old one ends. `atomos-keyring` issues the servers' intermediate
   from it at every boot — a year at most, nothing stored, nothing renewed by
   hand — and gives it, and the root's certificate, to the units the build
   says may have them, as it gives any credential (decision 0033). The code
   that makes and issues is the vault crate's, which the command and the
   keyring both link; the build side's own copy goes. **Superseded
   2026-12-25 by Q-485** (caroot): the root's key leaves the machine for the
   administrators' vault's compartment `signing/ca_root`; the keyring issues
   from the machine's own issuing intermediate, `ca_issuing_<machine>`,
   which the root issues at the build; the code is atomos-pki's.
2. **Caddy, cut to atomos (§12e), with no site yet.** *Built, with step 3,
   in one: Caddy with no site serves nothing, and is not installed until
   there is one.* Debian's package, a
   Caddyfile the build writes, the unit confined as every unit is, the
   internal issuer configured from the keyring's credentials, TLS 1.3 only,
   and §13's defaults: limits per client in the firewall before Caddy sees a
   request, size limits, timeouts against slow clients, security headers, no
   directory listing, no version banner. Its oracle is `caddy validate` on
   the build machine; its claims, the unit confined and running, the admin
   endpoint closed to everybody but root.
3. **Sites** (Q-161): a service with a port is `<name>.<domain>` on 443 from
   the networks it is reachable from, Caddy proxying to its port on the
   loopback, 80 redirecting, the service's own port closed; `proxied: false`
   for a service that does not speak HTTP, which keeps its port and warns where
   the internet can reach it (Q-200). The machine's own resolver answers the
   name on every network it serves. Claims: the chain each name is served with
   ends at the root, TLS below 1.3 is refused, the redirect, the headers, the
   service's own port closed — and from outside, by the prober, a TLS audit
   against every name it can reach. *Built, the audit among it (the claim
   `sites:audited`, the daemon's own checker since Q-249), but for the warning where the internet reaches a
   `proxied: false` port, which no configuration can say yet
   (`caddy`). The firewall's
   limits per client are what stands before Caddy; size limits on a request
   are each service's to know.*
4. **Each service's certificate, and ACME** (Q-202). *Begun: the exposure
   block (Q-132), which opens a site or a port to the internet and says so
   among the decisions, each warned of, Caddy letting a site the internet
   does not reach take its own networks' clients alone; `certificate:
   public` per site, by Let's Encrypt alone, its challenge on 80 opened by
   atomos itself, proven against Pebble in two namespaces and on a booted
   gateway, whose prober is Let's Encrypt and asks whether the world trusts
   what it issued; public DNS and CAA asked at build time, each warned of.
   The certificates kept on the first pool where there is one. Left:
   ZeroSSL (Q-247), self-signed (Q-246).* `certificate:` per
   service — the internal CA's where nothing is said, which warns, as does a
   self-signed one; Let's Encrypt's by TLS-ALPN-01 on 443, HTTP-01 on 80 where
   443 is not reachable from outside. **Pebble is the world's ACME server in
   every test** (Debian's package, in the prober, its root trusted by a test
   image alone, at Let's Encrypt's own name): no test reaches the real Let's
   Encrypt. ZeroSSL is the second issuer. The build checks the name's public
   DNS and its CAA record, and warns where either is missing.
5. **Certificates for what is not a site**: Caddy obtains them for names no
   site serves — PostgreSQL's, NTS's for a machine that serves time — and
   hands them to the service, which reloads when Caddy renews them. NTS to
   the networks a machine serves comes with this (Q-190). *Built for NTS
   another way: the keyring issues chrony its certificate at every start,
   from the servers' intermediate, and restarts it with a new one (Q-263) --
   no Caddy in between. PostgreSQL's waits on how a client of it from
   outside is written (Q-264, W9).* *Measured with
   Debian's Caddy 2.6.2: a site bound to a unix socket under `/run/caddy`,
   which no network reaches, has Caddy obtain and renew its name's
   certificate -- the internal CA's, with a lifetime of its own (`issuer
   internal { lifetime 30d }`, within the machine's ninety-day intermediate)
   -- under its data directory, `certificates/local/<name>/`, its own and
   `0600`; systemd's `LoadCredential=` reads it for the service as root, and
   a path unit restarts the service when Caddy renews it. Its first two
   consumers wait on the owner: what serving NTS needs (Q-263) and how a
   client of PostgreSQL from outside is written (Q-264).*
6. **Client certificates per site** (Q-180, Q-181): a site that wants them
   names the client intermediate it accepts — an app's own, issued by the
   keyring like the servers' — and Caddy passes the verified certificate on
   as headers, removing any a client sent itself. A test proves ACME's
   challenges never meet a request for one. *Built: `clients: <app>`, the
   app's intermediate its key derived from the root's (Q-279), Caddy's
   `client_auth` with `strict_sni_host`, the two headers; proven in
   namespaces -- Pebble certifying such sites by both challenges -- and on
   the vaulted machine, refused from the office without a certificate.
   Certificates atomos makes for devices, from the vault: not yet.*
7. **The expiry watch**: a certificate not renewed in time, or a root sixty
   days from its end, says so loudly before it is too late. *Built for the
   internal CA: the keyring says the root's end every day from sixty days
   before, as critical, and issues the intermediate again thirty days before
   it ends, restarting the units given it over the system bus; the claim
   `sites:root_lasts` fails from the same day. Who watches Let's Encrypt's
   certificates, which Caddy renews itself, asks Q-248.*

## Not here

DynDNS (Q-135) keeps the instance's domain pointing at the public address; it
is a service of its own, `atomos-dyndns`, and comes beside this rather than
inside it. Apps (W8) are sites like any service, with their build
environments; the client intermediate an app issues with is step 6's.

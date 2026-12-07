# caddy

**Superseded ([round 16](../planning/round-16.md), [decision 0047](../decisions/0047-k3s-and-the-cluster-stack.md)):** Caddy is removed; ingress and
certificates are Traefik as k3s ships it, with cert-manager for ACME and the
project's CA. This page says what is built until then.

## Summary

The sites ([Q-161](../planning/decided.md#certificates-and-acme)): every
service on a port is taken to speak HTTP, and is served as `<name>.<domain>` on 443, by
Debian's Caddy, to the networks it may be reached from -- Caddy proxying to the
service's port on the loopback, which no network reaches itself, and port 80
sending every client to 443. A service that does not speak HTTP says
`proxied: false` beside its port ([`apps`](apps.md)), and is no site.

Each site's certificate is the internal CA's (Q-201) unless it says
`certificate: public`: the root `atomos vault ca` made and put in the vault,
the servers' intermediate the keyring issues from it at every boot, and a
certificate for each site that Caddy signs with that intermediate and renews
itself. A device that is to reach a site without a warning trusts the root,
which `atomos vault ca` writes beside the configuration's keys as
`ca-root.crt`; every build says so of every such site
(`internal-certificate`). A site that says `certificate: public` is served
with one of Let's Encrypt's, which every browser trusts (Q-202): Caddy asks
for it by ACME and renews it, the challenge answered from the internet -- on
443 or 80 where the internet reaches the site, on 80 alone where it does not,
which atomos opens for it all the same (§11d).

A site whose clients are to show a certificate says whose: `clients: <app>`,
an app under `apps` -- the site's own, or another -- that issues them (Q-180,
Q-181). The keyring gives that app a client intermediate of its own, signed
by the instance's root, its key derived from the root's so that it is the same
at every boot (Q-279): a device's certificate from one boot verifies at the
next. Caddy refuses a client that shows no certificate the intermediate
signed, and hands the app what a client showed, verified, as two headers --
`X-Client-Subject`, the certificate's subject as RFC 2253 writes a name, and
`X-Client-Fingerprint`, its SHA-256 in hex -- set by Caddy, so that one a
client sent itself is gone. Issuing, renewing and revoking are the app's, and
so is how the first device gets its certificate: atomos opens no path for it.
Certificates of about thirty days, renewed by the device automatically, are
what the app is meant to issue.

What the build writes for it:

- **Debian's `caddy`**, installed and enabled, its unit the package's
  ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)).
- **The Caddyfile**, `/etc/caddy/Caddyfile`, whole: what every site shares,
  then each site, kept to its own networks.
- **A drop-in**, `caddy.service.d/20-atomos-ca.conf`: Caddy requires the
  keyring and starts after it, and systemd asks the keyring for the root's
  certificate and the servers' intermediate into Caddy's own credential
  directory -- `ca_root.pem`, `ca_servers.pem`, `ca_servers.key` -- in memory,
  at every start; and Caddy keeps what it makes of them under `/run/caddy`
  (`XDG_DATA_HOME`, `XDG_CONFIG_HOME`).
- **The keyring's table** for it, `/etc/atomos/credentials.d/caddy`: Caddy
  may be given those three, issued at every start rather than kept, and
  nothing else -- but, where a site's clients show a certificate, the
  certificate of the issuing app's client intermediate, `clients_<app>.pem`,
  which its drop-in asks for as well.
- **Where a site's clients show a certificate**, for each app that issues
  them: a drop-in, `<app>.service.d/20-atomos-clients.conf`, which has
  systemd ask the keyring for its client intermediate -- `clients.pem` and
  `clients.key` in its credential directory -- and the keyring's table that
  lets it, `/etc/atomos/credentials.d/clients`.
- **The hardening drop-in** every daemon of Debian's runs under (Q-091).

Elsewhere, from the same facts: the [firewall](firewall.md) opens 443 and 80
once on each network a site may be reached from, and no site's own port; the
machine's resolver ([`dnsmasq`](dnsmasq.md)) answers each site's name with the
address this machine has on each network that may reach it.

## Parameters

None of its own. It reads:

| Field | What it decides |
| --- | --- |
| `domain` | The name every site is served under: `<name>.<domain>` |
| `apps[].port` | That the service is a site, and the port Caddy proxies to on the loopback |
| `apps[].proxied` | `false`: not a site. Absent or `true`: a site |
| `apps[].certificate` | `public`: Let's Encrypt's, by ACME, and ZeroSSL's where Let's Encrypt does not issue. Absent or `internal`: the internal CA's |
| `acme.email` | The address both issuers are told, as Caddy's global `email` (Q-247): needed where a site's certificate is `public`, and refused where none is. Caddy makes the ZeroSSL account from it itself |
| `apps[].clients` | The app whose client intermediate signs the certificates the site's clients show (Q-180, Q-181): Caddy refuses a client that shows none, and hands the app what one showed. The app named is given the intermediate's key. Absent: no client shows one. As written for an app, so for a container and a pod |
| `apps[].reachable_from` | The networks the site is served to; a network 443 is open on for another site and not for this one is refused by its clients' addresses |
| `exposure.apps` | The sites the internet reaches too, on 443 from the public network (Q-132). A site it does not name, where it names another, lets in its own networks' clients by their ranges and the machine itself, and nobody else |
| `vault` | Where the internal CA's root is; a site without one is refused |

## Prerequisites

- **A domain**, one label per site: a site with no `domain` is refused, and so
  is one whose name is longer than the 63 characters a label of a DNS name may
  be.
- **A vault with the internal CA's root in it**: the site's port refers to the
  vault entry `ca_root`, so a configuration with a site and no `vault` block is
  refused, and a build whose vault holds no root says to make one with `atomos
  vault ca <configuration>`.
- **The networks' addresses, where sites are kept apart**: Caddy refuses a
  site's clients from a network 443 is open on for another site by the
  network's range, so a network whose addresses somebody else hands out -- a
  `consumer` network by DHCP -- cannot be one, and the configuration is
  refused naming both sites. Where the internet reaches another site and not
  this one, Caddy lets this one's own networks in by their ranges instead,
  which every one of them then needs to have.
- **Ports of their own**: 443 and 80 are Caddy's wherever there is a site, and
  a service on either is refused.
- It declares [`system-file`](system-file.md), [`systemd-unit`](systemd-unit.md)
  and [`apt`](apt.md), the conventions it writes through; where its step runs
  among the others is worked out from what each reads and writes (Q-106).

## Declared ports

| Port | Opened on | Limit, per client |
| --- | --- | --- |
| 443/tcp | The interface of each network a site may be reached from -- the public network's where the exposure block names a site -- once however many sites | 300 new connections a second, a burst of 50, by source address |
| 80/tcp | The same | The same, in a set of its own |

This module declares nothing itself: [`firewall`](firewall.md) derives both
openings from the services, and writes each with its reason -- "the sites,
through Caddy", "the sites' redirect to 443". A site's own port is opened
nowhere. Caddy does not listen for HTTP/3, whose UDP the firewall does not
open.

## Hardening

**The daemon runs confined** (Q-091). Debian's unit runs Caddy as the account
`caddy`, with `CAP_NET_BIND_SERVICE` as its one ambient capability, and
`systemd-analyze security` scores it 8.8. A drop-in of atomos's,
`/etc/systemd/system/caddy.service.d/90-atomos-hardening.conf`, takes it to the
baseline every unit of atomos's carries, keeping what serving the sites takes:

- **binding 443 and 80**, the one capability;
- **a directory under `/run`**, `/run/caddy`, which systemd makes for it and
  where it keeps the certificates it signs and renews and its copy of its
  configuration -- in memory, as the intermediate they come from is made anew
  at every boot; its home it writes only where it is a pool's subvolume, for
  the certificates Let's Encrypt gives it;
- **`AF_UNIX`, `AF_INET`, `AF_INET6`**, and no device.

That scores 1.6 under a ceiling of 2.0: room for a systemd update moving a
weight. An oracle holds Debian's unit with the drop-in under it offline, and
the running machine is asked the same.

## Cut to atomos

**Checked:** 2026-10-20

What was read:

- Caddy 2.6.2's documentation of the
  [Caddyfile's global options](https://caddyserver.com/docs/caddyfile/options),
  [`tls`](https://caddyserver.com/docs/caddyfile/directives/tls),
  [`header`](https://caddyserver.com/docs/caddyfile/directives/header),
  [`reverse_proxy`](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
  and the [`remote_ip` matcher](https://caddyserver.com/docs/caddyfile/matchers#remote-ip),
  and the source of its `pki` app (`modules/caddypki`) as Debian 13 ships it
  (`2.6.2-12+deb13u1`);
- Debian's unit and its default Caddyfile.

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | `admin off` | The administrator's endpoint on the loopback lets every account on the machine reconfigure the server in front of every site; the file is the configuration |
| Security | `skip_install_trust` | The root is the devices' to trust, not this machine's trust store's: Caddy would otherwise try to install it there at every start |
| Security | The internal CA given, not made: `pki { ca local { root, intermediate } }` from Caddy's credential directory | Q-201: the root is the vault's, and its key never leaves it. Caddy 2.6.2 reads a root's key with its certificate and signs with the intermediate alone, so the root's `key` names the intermediate's |
| Security | `protocols tls1.3`, for every site | Q-202 |
| Security | Let's Encrypt by ACME, `issuer acme`, and ZeroSSL's after it, `issuer zerossl`, where a site says `certificate: public`; the TLS-ALPN challenge off at both where the internet does not reach the site | Q-202, Q-247: Caddy is the one ACME client; ZeroSSL is asked only where Let's Encrypt does not issue, under the account the address makes; a challenge on 443, which only the exposed sites' clients reach, would only ever fail |
| Stability | Let's Encrypt's directory as the default of `ATOMOS_ACME_DIRECTORY`, which nothing on a machine sets | A test's world answers at Let's Encrypt's name with Pebble, whose directory is `/dir` where Let's Encrypt's is `/directory`: the test's layer sets the variable, beside the authority it trusts, and the Caddyfile is the one that ships |
| Security | `@elsewhere remote_ip …` and `abort` in a site kept from a network 443 is open on for another | Each site to its own networks; the firewall's arrival rule and the kernel's reverse-path filter keep a client's address honest |
| Security | `header -Server`, `Strict-Transport-Security "max-age=31536000"`, `X-Content-Type-Options nosniff` | No word of what serves the site; a browser that has been here does not come back over plain HTTP, and does not guess what a file is |
| Security | `servers { timeouts { read_header 10s, idle 5m } }` | A client that sends its request's headers slowly holds a connection open for nothing; Caddy's own defaults wait for ever |
| Security | `client_auth { mode require_and_verify; trusted_ca_cert_file … }` in a site whose clients show a certificate, its `tls` block the site's own -- the snippet's lines and these -- as Caddy takes no second block beside an imported one; `strict_sni_host on` among the servers' options wherever one does | Q-180: Caddy asks a client for its certificate by the name its handshake gives and serves a site by the name its request does -- held to be the same, or a client could be asked by another site's name and served this one's without showing anything. Caddy 2.6.2 reads the intermediate's certificate as it reads the file, so it is given it before it starts |
| Security | `header_up X-Client-Subject {http.request.tls.client.subject}`, `header_up X-Client-Fingerprint {http.request.tls.client.fingerprint}` in such a site's proxy | Q-180: what the client showed, verified, handed the app -- set, so that a header of the client's own of either name is gone |
| Stability | `servers { protocols h1 h2 }` | No HTTP/3: the firewall opens no UDP for it, and a client told it could use it would try in vain |
| Speed | Nothing to change | Caddy is ready about a tenth of a second after it starts, holds 39 MB at rest and 45 MB after a thousand TLS connections, and a new connection's handshake takes about three milliseconds ([measurement 0054](../measurements/0054-what-a-site-costs.md)) |

Debian's own Caddyfile, which serves a page of its own on 80, is replaced
whole. Debian's package depends on `libnss3-tools`, which Caddy uses to
install its root into a browser's store -- what `skip_install_trust` turns off
-- and it comes with the package all the same (§12a). What a site costs
against a port opened as it is: sixteen megabytes of image, forty of memory,
and three milliseconds for each new connection
([measurement 0054](../measurements/0054-what-a-site-costs.md)).

## Tests

| Claim | Level | What is asked |
| --- | --- | --- |
| `sites:serves/<service>` | L4 | A request for the site's name, over TLS to 443 and checked against the vault's root from Caddy's credential directory, is answered with a status that is not 502, 503 or 504 -- what Caddy says where the service behind it does not answer. Broken by stopping the service |
| `sites:headers/<service>` | L3 | The answer has `Strict-Transport-Security: max-age=31536000` and `X-Content-Type-Options: nosniff`, and no `Server` header. Broken by a Caddyfile that sets one |
| `sites:tls13_only/<service>` | L3 | TLS 1.3 is answered, TLS 1.2 refused. Broken by a Caddyfile that allows both |
| `sites:asked_under` | L1 | The Caddyfile tells its issuers the address `acme.email` gives, once, among its global options (Q-247). Only where it gives one |
| `sites:redirects/<service>` | L3 | Port 80 sends the client to `https://<name>/`. Broken by a Caddyfile that disables the redirects |
| `sites:admin_closed` | L3 | Nothing listens on 2019, the administrator's endpoint. Broken by a listener there |
| `sites:no_http3` | L3 | Nothing listens on UDP 443. Broken by a Caddyfile that offers HTTP/3 |
| `sites:root_lasts` | L3 | The internal CA's root, as Caddy is given it, is good for more than sixty days: what fails when [the keyring's watch](../boot/atomos-keyring.md#the-expiry-watch) begins to say it ends, while there is time to renew it (Q-162). Broken by laying a root that ends in thirty days over Caddy's |
| `sites:certified/<service>` | L3 | For a site of Let's Encrypt's: the certificate it is served with names it, and is not the internal CA's. Asked as it is, as the root every browser trusts it by is not the machine's to have. Broken by giving the site the internal CA's snippet |
| `sites:challenge/from/<network>` | L4 | Where a site is of Let's Encrypt's: 80 answers from the public network, where the challenge comes from |
| `sites:kept`, `sites:kept_noexec` | L3 | Where a site is of Let's Encrypt's and the machine has a pool: the pool's subvolume `atomos-caddy` mounted at `/var/lib/caddy`, and nothing there that runs. Not built where the installer makes the pool |
| `sites:audited/<service>/from/<network>` | L4 | Asked by the prober from where `sites:trusted` is asked, for every site: the daemon's own TLS checker (Q-249) against it on 443 finds TLS 1.3 alone agreed, no suite with a short tag nor a group under 128 bits, a certificate for the name within its lifetime, of a key strong enough and signed with neither SHA-1 nor MD5, and Strict-Transport-Security for a year at least; and the chain to the root its clients trust, the instance's where the test had a keys directory to hand the prober it -- `sites:serves` checks it against the vault's either way ([the checks](../boot/testd.md#a-tls-server-audited)). Broken by serving the site with a certificate that ended in 2020 |
| `sites:trusted/<service>/from/<network>` | L4 | For every site, asked by the prober from the internet where the site is exposed, else from the first network it is reached from: it is served with a certificate for its name that chains to the root its clients trust. For a site of Let's Encrypt's, the world's -- in a test, the root the world's ACME server, Pebble, issues under -- broken by giving the site the internal CA's snippet; for one of the internal CA's, the instance's root from the keys directory, `ca-root.crt`, as a device that was given it trusts it (Q-198) -- not asked where `atomos test` found none -- broken by serving the site with a certificate of its own making |
| `sites:clients_refused/<service>/from/<network>` | L4 | Where a site's clients show a certificate (Q-180), asked by the prober from where `sites:trusted` is: a client that shows none makes its handshake and is refused at its first request, with TLS's alert that a certificate is required. Broken by a Caddyfile that lets in a client without one |
| `sites:issues/<app>` | L3 | Each app that issues what a site's clients show holds its client intermediate as it runs: the certificate, for clients, and the key that is the certificate's. Broken by stopping the app |
| `sites:reaches/<site>` | L4 | On every other machine of the project on a network the site is reachable from, where it trusts the instance's root: the site reached by its name and its certificate verified ([`trust`](trust.md#reaching-the-others-sites)) |
| `apps:reachable/<service>/from/<network>` | L4 | 443 answers from each network the site may be reached from -- the public one where the exposure block names it |
| `apps:closed/<service>/from/<network>` | L4 | 443 does not answer from a network no site may be reached from |
| `apps:port_closed/<service>/from/<network>` | L4 | The site's own port answers from no network |
| `hardening:confined/caddy.service`, `hardening:running/caddy.service` | L3 | Caddy runs, under the ceiling |

Where a site's clients show a certificate (Q-180), every claim above that
asks the site on the machine asks it with one: made by the claim itself, as a
device's is, and signed with the client intermediate the issuing app holds
in its credential directory. From outside, the prober holds none: it asks
whether the site's own certificate is trusted, judged at the handshake, which
the site refuses the prober after; audits it without its page, whose
headers `sites:headers` asks on the machine; and asks that it is refused
(`sites:clients_refused`). The breakers that give a site another snippet
change the site's own `tls` block instead, and put the file back whole.

`openssl` is on every machine: `ca-certificates` depends on it, which the
clock's NTS needs ([`time`](time.md)). Where the vault opens by the TPM, which
the installer seals and is not built, the claims about Caddy serving are said
to be not built rather than failed -- and so on an installation whose sites of
Let's Encrypt's keep their certificates on the first pool, which the installer
makes: Caddy starts once it is mounted. Its ports are then not asked to answer
in `firewall:answers`.

The module's tests, `crates/atomos-modules/tests/caddy.rs`:

- **The Caddyfile**: each site served from its own networks, kept from the
  clients of a network 443 is open on for another site, a port with
  `proxied: false` nowhere in it, and a machine with no site has no Caddy;
  where the internet reaches another site, one it does not reach lets in its
  own networks and the machine alone.
- **The keyring reads the table** the build wrote, and gives Caddy the three
  credentials its drop-in asks for by the names its Caddyfile reads; and
  issues each from a root a vault holds.
- **The oracle**,
  `caddy_serves_every_site_as_its_claims_say_and_each_breaker_breaks_its_claim`:
  Caddy runs with the Caddyfile the build wrote and the credentials the
  keyring issued from the table the build wrote, in a user, network and pid
  namespace of its own, with a service behind each site; every claim above is
  asked, broken by its own breaker, asked again -- it fails -- mended, and
  asked a third time. And `caddy_keeps_each_site_to_the_clients_it_is_for`:
  one site for the private network, one for the lab and the internet, each
  asked from an address of the private network, of the lab, of the internet
  and of the machine itself -- answered where it is for, cut off without an
  answer everywhere else. And `caddy_obtains_certificates_every_browser_trusts_by_acme`:
  the machine and the world in two network namespaces, a pair of cards
  between them; the world runs Pebble, Let's Encrypt's own test server, at
  Let's Encrypt's name and address, and the resolver Pebble asks for the
  sites' names. The machine's Caddy, told as a test image tells it where
  Pebble's directory is and trusting the world's authority for its
  certificate, is given a certificate for a site the internet reaches and for
  one it does not,
  each trusted by the world by Pebble's root; the first is answered to the
  world, the second cut off from it, both to the machine itself -- and every
  claim of theirs is held, broken and mended. And, for a site whose clients show a certificate (Q-180):
  `caddy_lets_in_a_client_whose_certificate_the_app_issued_and_hands_on_what_it_showed`
  -- refused without a certificate and with one another CA signed, let in
  with one the issuing app's intermediate signed, the app handed its subject
  and fingerprint and a header of the client's own gone, and a request for it
  by another site's name in its handshake refused as misdirected (421);
  `caddy_serves_a_site_whose_clients_show_a_certificate_as_its_claims_say`,
  every claim asked with a certificate the claim makes itself, held, broken
  and mended; and `acme_s_challenges_never_meet_a_request_for_a_client_s_certificate`
  -- Pebble certifies both sites of Let's Encrypt's, by TLS-ALPN-01 and by
  HTTP-01, where each asks its clients for a certificate. The `mechanism`
  stage runs all six.

On a booted machine, the prober's gateway serves a site the internet
reaches with a certificate of Let's Encrypt's: the prober stands for Let's
Encrypt as well ([the world's ACME server](../boot/testd.md#the-worlds-acme-server)),
the gateway's Caddy is given its certificate by the prober's Pebble, and the
prober finds it trusted from the uplink.

The golden copy is `tests/golden/caddy/`; the hardened score is
`hardened.rs`'s; the firewall's openings are `firewall.rs`'s, and nftables
reads a ruleset with sites in it.

## Pitfalls

**A site is a site of the internal CA's** unless it says `certificate: public`:
a device that has not been told to trust `ca-root.crt` warns its user at
every visit.

**A certificate of Let's Encrypt's is kept on the first pool**, where the
machine has one: a subvolume of Caddy's own, `atomos-caddy`, mounted at its
home, `/var/lib/caddy`, with the account it asks with; a boot finds what the
last one was given. On a machine with no pool it is in memory, and asked for
again at every boot: Let's Encrypt gives the same name five a week, and a
machine that boots more often goes without one until the week is over
([`certificate-not-kept`](../warnings/certificate-not-kept.md)).
And Let's Encrypt only gives a certificate to a name it reaches: the name in
public DNS, pointing at the machine, with no CAA record that names other
authorities alone. The build asks public DNS for both, from the resolver the
build machine asks, and says what it found
([`public-name-unknown`](../warnings/public-name-unknown.md),
[`caa-missing`](../warnings/caa-missing.md),
[`caa-refuses-lets-encrypt`](../warnings/caa-refuses-lets-encrypt.md)) --
never for a name under the domains reserved for examples and tests.

**A site can be a minute late with its certificate after a boot.** Debian's
Caddy 2.6.2 cleans its storage as it starts, in step with obtaining every
site's certificate, and its storage (certmagic 0.17.2) saves a certificate by
making the site's directory and then writing into it: a cleaning that finds
the directory empty in between removes it ("Deleting
certificates/local/<site> because key is empty"), the save fails with "no such
file or directory", and Caddy tries again a minute later. Seen once in about
fifteen boots of a machine with two sites, under load; until the try a
minute later, the site answers TLS with an alert. Caddy is Debian's
([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)), so the
machine waits for the try, and the [test daemon](../boot/testd.md) gives a
machine ninety seconds to settle so that a test does too.

**A site kept from another's network by address** is only as kept as the
addresses are honest; the firewall's arrival rule drops a packet for this
machine's address on another network's interface, and the kernel's
reverse-path filter one whose source belongs elsewhere.

## Example

A wiki for the office and a page for the lab, the wiki kept from the lab's
clients:

```yaml
# gw01.atomos.yaml
networks:
  - name: private
    role: provider
  - name: lab
    role: provider
  - name: external
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
apps:
  - name: wiki
    description: The office's wiki
    command: [/usr/bin/busybox, httpd, -f, -p, "8080", -h, /srv/wiki]
    isolated: false
    port: 8080
    reachable_from: [private]
  - name: lab
    description: The lab's page
    command: [/usr/bin/busybox, httpd, -f, -p, "8081", -h, /srv/lab]
    isolated: false
    port: 8081
    reachable_from: [private, lab]
packages:
  - busybox
vault:
  unlock: passphrase
```

Then `atomos vault init` and `atomos vault ca` before the first build.

## See also

- [`apps`](apps.md) -- what a service is, and `proxied`
- [`firewall`](firewall.md) -- the openings for 443 and 80
- [`keyring`](keyring.md) -- what gives Caddy the internal CA
- [The plan](../planning/reverse-proxy.md) -- what comes next: a certificate
  per service, ACME

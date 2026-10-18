# atomos — follow-up: network, firewall, vault, testability

22 September 2026 · @Nick

## Assignment

This prompt extends the master prompt with the network and security layer.
Everything here is decided; none of it is open. Where a point contradicts an
existing paragraph, **name the contradiction rather than resolving it
silently**.

State before this prompt: nine schema blocks, 24 coherence checks, 138 tests,
51 expectations from the example. Q-013 is decided and closed (see the check
step). There are no open questions left in the inventory.

Working method unchanged: accumulate questions, work through independently, do
not ask after every step.

## The network model

The network model is the basis for everything else: firewall zones, DNS and
DHCP hang off the network definition, not the other way round.

atomos covers the whole span — from a point-of-sale system and a mobile laptop
to a large central server. Depending on the configuration it is an internet
consumer (part of an existing network behind somebody else's router, possibly
bound to internal networks across several interfaces or VLANs) or an internet
provider (a router itself, with its own networks and VLANs).

- IPv6 is disabled completely and is not supported.
- A network can always be a VLAN, ideally as a matter of course — so that a
  switch can be attached. Several networks over one physical interface are
  possible through VLANs. The check step prevents duplicate VLAN ids.
- Per network it is configurable whether it is addressed statically or by DHCP.
  For DHCP networks atomos provides the DHCP server and DNS resolution itself,
  with the domain that applies to that network.
- A client may also sit in several networks (a development machine, say). The
  flexibility is retained.
- **The role decides what is permissible at all**: a pure consumer has no
  forwarding, no DHCP server, and a practically empty network-to-network
  matrix. The check step must prevent that from accidentally becoming a router.

The entire network configuration runs through NetworkManager — no
`/etc/network/interfaces`, no ifconfig-style handling, no hand-written interface
files. NetworkManager handles interfaces, addresses, VLANs and WLAN connections
(needed for mobile laptop images). DHCP server and DNS remain separate services.

Start ordering is not a topic of its own: systemd handles it, and services wait
on the network through a target.

## Domain, public IP and ACME

There is **exactly one domain per atomos instance**. It applies to every
interface and to DNS, it is the name of the instance itself, and it is
reachable from every network. The public and internal domain are identical —
either a local FQDN or a public domain when the server is publicly reachable.
Every subnet may have its own subdomain; these are written out explicitly,
never derived from the network name.

The public IP comes either from the PPPoE interface or from an interface marked
as the public internet interface. There are two arrangements for address
changes:

| Situation | Where the public IP comes from | Update |
| --- | --- | --- |
| atomos is itself the NAT / the router | directly, over PPPoE or the internet interface | sees the change immediately, adapts automatically |
| atomos sits behind somebody else's NAT | through an external service | periodic check, interval configurable |

The small tool that determines and updates the address is written in Rust
ourselves, although finished solutions exist — a third-party dynamic DNS client
would be an external command at runtime and therefore inadmissible under §3. If
the external service is unreachable: keep the last known address and report it
loudly.

**ACME: the DNS challenge is dropped entirely.** It is not implemented, not
made configurable and not documented. Certificates go exclusively through the
HTTP challenge — which requires the port to be reachable, and exactly that is
expressed explicitly in the configuration. If port 443 is open for the reverse
proxy anyway, TLS-ALPN-01 is the better variant, because then no additional
port is needed at all.

ACME is not rebuilt. Caddy is already a dependency of the project as the
reverse proxy; atomos merely configures Caddy. Certificate management including
renewal is handled entirely by Caddy — the wheel is not reinvented here.
Accordingly: no DNS provider APIs, no delegated zone, no `_acme-challenge`
CNAME, no ACME client of our own. The earlier challenge-alias route is dropped.

On the port: Caddy cannot open an nftables rule for itself for the duration of
a challenge, so the port stays open permanently. That is acceptable because
Caddy on port 80 serves only `/.well-known/acme-challenge` by default and
redirects everything else to HTTPS — the attack surface is the challenge path.
Opening the port dynamically only during validation is desirable if it can be
done cleanly, but is not a condition. The check step must report the
contradiction when a public certificate is required while exposure is set to
"exclusively over WireGuard": no challenge can get through then.

## Firewall

Default configuration: inbound denied, outbound allowed, inbound replies to
previously outbound packets allowed (needed manually with nftables; other
systems do it automatically). ICMP from outside, no. TCP and UDP are fine,
everything else is forbidden in principle — and between networks nothing is
allowed by default either.

We do not model the full complexity of nftables, but it must be extensively
configurable: which network may talk to which network, individual permitted
clients, security groups with clients by IP address and where applicable MAC
address, plus access control lists.

**Precedence between the layers:** network-to-network is the upper bound. ACLs
and security groups can only narrow further within a permitted path, never
widen. That keeps "default deny" readable everywhere and means nobody has to
reconcile two rule sets while debugging.

MAC addresses are only visible within the same layer 2 segment. A security
group that defines MAC rules across network boundaries is reported by the check
step as an error — otherwise nothing would silently be enforced.

Rate limits must be applicable at every level: per rule, per security group,
per client. Where several apply, each level counts independently and the
strictest limit bites first. They are not summed.

Rules never bake in a concrete public IP; they refer symbolically to the
internet interface. That way an address change opens no window with stale
rules. Since NetworkManager manages the interfaces, rules bind to stable
connection names rather than to device names like `eth0`.

## Kernel hardening

Tied to the role: `ip_forward` only when atomos is a router. Always on:
`tcp_syncookies`, `rp_filter` and `arp_filter` (both `default` and `all`).

To be added as well, because they cost nothing: neither accept nor send ICMP
redirects, source routing off, log martian packets, ASLR, restricted visibility
of kernel pointers and `dmesg`, and locking kernel modules after boot — an
image with fixed content needs no module loading. Further sensible hardening is
welcome as long as it does not constrain operation or performance badly.

Careful with `rp_filter`: in strict mode it breaks asymmetric routing, and that
arises easily when WireGuard and a normal network run in parallel. So: loose
mode for WireGuard interfaces.

## WireGuard and external exposure

Principle: making something reachable from outside is always configured
explicitly — with or without WireGuard. Internal is the default. Nothing is
opened outward as a side effect.

External exposure is a global configuration with two variants:

1. **Services exclusively over WireGuard** — the VPN server is then the only
   point opened outward.
2. **WireGuard plus individual, each explicitly enabled services.**

Variant 1 is the recommendation and is stated clearly as such in the
documentation. Both must be expressible simply and understandably — it must not
be a collection of rules that has to be combined correctly by hand.

The WireGuard network is either its own network, created beforehand like any
other, or it joins an existing one. Example: internet network, client network,
WireGuard goes into the client network — the clients are then bridged in. On
joining, that network's access limits apply: everything internally available
there is available over the VPN too. As its own network it needs explicit rules
in the network-to-network matrix. atomos handles this completely.

Several users and several WireGuard endpoints are possible, but only one
WireGuard access per network.

## Keys

For WireGuard as for SSH: atomos can generate keys itself, or existing ones are
supplied. For WireGuard there are two routes — generation at compile time with
storage, or fully client-side management where atomos creates the keys only in
the image.

Private keys never enter the image and are always secured in the vault; the
server always obtains its private key from there on first start, never by
generating it at boot. For peers the public key suffices.

## Socket interface

atomos provides an interface written in Rust over a local Unix socket — not
TCP, secured through file permissions and a clearly named group. Through it,
existing WireGuard profiles, networks and access can be read and written;
without write access, "add a new peer" would mean rebuilding the image every
time, which is unrealistic for a VPN.

A later management interface uses this socket, but is explicitly not part of
atomos.

## Vault

This means the existing atomos vault in the project, not an external service
like HashiCorp Vault. It is local, strongly encrypted, and is unlocked at start
by entering a device password — there is no other way. It is edited through a
command-line tool. In operation the user should have to unlock the vault and
nothing else.

Clear rule: the build-time vault is exclusively for secrets that are fixed at
build time. Everything that arises dynamically belongs in the runtime vault.

| | Build-time vault | Runtime vault |
| --- | --- | --- |
| Content | secrets fixed at build time | everything arising dynamically |
| Location | at the build | its own partition or subvolume, not part of the image |
| Change | command-line tool | Unix socket, not TCP |

The runtime vault depends cryptographically on the build-time vault, but has
its own master key which the build-time vault merely wraps. On an image upgrade
only that wrapper is rewritten — the content is untouched. Without this
wrapping principle the runtime vault would after every build be bound to
something that no longer exists.

Because the vault lies on its own partition and is not inside the image, an
upgrade replaces only the immutable image. No copying, no migrating, no moment
in which keys travel across the build machine.

Further binding points:

- The same entry name in both vaults is an error — no silent precedence.
- The YAML contains only references to vault entries, never secrets in clear
  text. That includes WLAN passwords. The check step detects a clear-text
  secret and aborts rather than letting it into the image.
- So that the check step can establish the existence of entries without anybody
  typing the device password during a build: alongside the encrypted content,
  keep an unencrypted list of entry names. Names reveal nothing and suffice for
  the check.

## The `files` module

For files copied into the image, user, group, mode and the like must be
settable.

- The mode is supported octally **and symbolically**. Symbolically, only the
  absolute form (`rw-r--r--`) is permitted; relative forms such as `u+x` are an
  error, because they would need a starting value.
- Without an entry, the filesystem's default applies. There is no global
  default block in the YAML and no mandatory entry — overridable per file,
  otherwise inherited.
- **Exception:** setuid and setgid bits are never inherited silently from the
  source file. Copying such a file without an explicit mode entry is an error.
  That is the one case where the inherited default really becomes dangerous.
- Where a user or group name stands in the configuration, the coherence check
  verifies whether it exists in the image at all — as with the SSH user.
  Numeric ids cannot be cross-checked and are passed through.

## The check step — Q-013 decided

Q-013 is decided: the check step checks source paths and other resources
against the filesystem. Missing files are an error. **There is no switch to
disable this check — not even a loudly reporting one.**

The check step therefore has three parts: syntax, coherence, then inputs. The
third part resolves every source and stats it. The same part later also checks
that a `web_apps.source` directory exists and that a declared CA file is
readable — all three otherwise fail late, from the wrong module, about a path
nobody thinks of any more.

`atomos validate` is thereby deliberately no longer a pure text check; it
answers the question whether this build would run through here and now.

The boundary that remains: `parse()` and `derive()` stay pure and touch no
filesystem. The check step may. §23 requires a byte-identical expectation set
from the same configuration — so derivation may only expect of a key that an
identity is present, never its value. Keys from the vault differ per instance;
if their value entered the expectation set, reproducibility would be gone.

Because the vault is a hard precondition at start time, the check step requires
an entry for every declared identity — otherwise it fails only at boot.

## Testability and simulators

The goal is a fully testable operating system build. **Complete tests at every
level are the single most important thing.**

Tests run in QEMU with virtual machines in which the image is actually started
and everything around it is simulated. Preferably unprivileged — containers can
do network namespaces and the like, so whether this can be solved completely
unprivileged is to be investigated. That would be the nicer variant.

For external resources and security lines, our own test software is written in
Rust that simulates providers and services: PPPoE, DNS provider, ACME / Let's
Encrypt, external DHCP, plus simulated access for testing the firewall. The
simulators should be simple, but must behave like the original — otherwise the
test is worthless.

Every simulator must also model the ugly cases: ACME with rate limits and nonce
errors, DHCP with lease expiry, PPPoE with connection loss and a new address.
That is exactly what they exist for. **A simulator that behaves more nicely
than the original produces green tests and false confidence.**

Simulators are pure test code and do not belong in the shipped binary. §3
applies to what is shipped.

### Test classes

Per commit, the smaller, most sensible tests run. The full checks run on merge.
That is necessary because the complete history run with booting QEMU images
would otherwise slow the session down — exactly the friction §11a ranks second.

On branch strategy: only once the project is stable and all requirements are
implemented will each feature be developed in its own branch and merged back
into the main branch. Until then work continues in a single branch. So: no
feature branches yet.

## New paragraphs for CONTRIBUTING.md

These points are non-negotiable and belong in CONTRIBUTING.md:

1. A **fully testable operating system build** as a principle, including the
   simulators for external resources and the requirement that every simulator
   also models the failure cases.
2. **No silent behaviour.** When in doubt, fail and give an error message, so
   that the user has to express themselves explicitly. Never guess, never slip
   in a default where the intent is unclear.
3. Every module is **fully documented in its own module documentation with very
   many examples**. So that this does not stay an expression of intent, it is
   made checkable: the examples are real YAML blocks that the test extracts
   from the documentation and sends through the check step. If an example goes
   stale, the build fails. Additionally it is checked that every module
   parameter appears in the documentation and has at least one example.
4. **Branch strategy:** feature branches with a merge into the main branch only
   once the project is stable and all requirements are implemented. Until then,
   a single branch.

## Notes for implementation

The old Ansible playbooks (PPPoE or DHCP on the WAN, `resolv.conf`, dnsmasq,
ddclient, iptables v4/v6, sysctl hardening) say what has to be covered — not
how. They write interface files throughout; that is exactly what we do through
NetworkManager. dnsmasq shows that DNS resolution and the DHCP server for the
internal network belong together.

What the keyring should watch for of its own accord:

- A simulator that is friendlier than the original is worse than no test.
- With every new check: does it report the error where the user wrote it, or
  three modules further on?
- Search systematically for contradictions across all modules and configuration
  variations — particularly where role, exposure and challenge type interact.

Not yet conclusively settled and to be kept in mind during implementation: how
far the port release for the HTTP challenge can be limited to the duration of
validation, and how the Caddy configuration is generated from the atomos
configuration (see the ACME section).

# dyndns

## Summary

The instance's one `domain` kept pointing at this machine's public address
([Q-019](../QUESTIONS.md#settled), [Q-135](../QUESTIONS.md#settled)),
by `atomos-dyndns` — a program of atomos's own, on the machine, that makes
outbound requests and answers nothing
([decision 0038](../decisions/0038-the-dyndns-program.md)). Two protocols:

- **dyndns2** — the `nic/update` request of DynDNS and the providers that took
  it up: HTTPS, an account and its password, in TLS 1.3 as every client of
  atomos's speaks it. A provider atomos measured speaking TLS 1.2 alone --
  No-IP's `dynupdate.no-ip.com`, DuckDNS and selfhost.de's
  `carol.selfhost.de` (measured 2026-12-25,
  [decision 0066](../decisions/0066-post-quantum-key-exchange.md)) -- holds
  the build with [`tls-1-2-alone`](../warnings/tls-1-2-alone.md) until the
  project acknowledges it for that host, with a review day at most a year
  ahead (Q-412): then that one connection takes TLS 1.2 by ECDHE with
  AES-256-GCM, its certificate checked as every other is, and every other
  connection of the machine stays TLS 1.3's (D-20261222-2056-2).
- **RFC 2136** — a DNS UPDATE to the zone's primary server, signed with the
  key the two share (TSIG, HMAC-SHA256, RFC 8945), over DNS over TLS (RFC 7858,
  port 853 where the block names none): the server is asked by the name or the
  IPv4 address the block gives it, and its certificate must prove that name or
  address to the machine's trust store (RFC 8310's strict profile). Nothing
  leaves the machine in the clear (STD-SEC-59): TSIG makes the update the key's,
  TLS keeps it and the question before it private. The zone is found as
  `nsupdate` finds it, by asking the server, over the same TLS, for the domain's
  SOA -- the question signed with the same key and the answer believed only
  where the key signed it, so that nobody between names the zone an update goes
  to. The zone is kept for the updates after it; where the server answers one of
  them NOTZONE, the zone is asked for once more and the update sent there, and
  only NOTZONE for a zone just asked for stops the keeping. A primary that
  speaks no TLS is told nothing: the program says so, and what the server needs
  -- in BIND, a `tls` block and `listen-on port 853 tls`.

The address is the exposed network's own — read from its interface, and read
again the moment the kernel announces a change, which is how a PPPoE session's
new address is noticed when it is there — or, behind somebody else's NAT, what
`address_from` answers, asked every five minutes. The record is updated when the
address differs from the one last kept, never otherwise, and never twice
within a minute — what the record lives: a provider counts updates, and
blocks a name that has too many.

What the build writes for it:

- **Its settings**, `/etc/atomos/dyndns`: the protocol, the server, the account
  or the key's name, the domain, the one provider it speaks TLS 1.2 with
  where the project acknowledges one (`tls_1_2`), and where the address
  comes from. Names only, never a secret.
- **Its unit**, `atomos-dyndns.service`, through [`systemd-unit`](systemd-unit.md)
  and so under the baseline every unit carries -- started once there is a way
  out, once the provider's name can be asked (`nss-lookup.target`, which the
  machine's resolver is up before) and once the keyring answers: an update
  asked before the resolver is there fails, and the next is a minute later.
- **The keyring's table** for it, `/etc/atomos/credentials.d/dyndns`: the unit's
  credential `secret` is the vault entry the block names — the password, or the
  key — and nothing else is given it.
- **Debian's OpenSSL** (`libssl3t64`), which the program is linked against for
  its TLS, its HMAC, its randomness and its base64, and **Debian's
  certificates** (`ca-certificates`), which every server it asks is checked
  against — it speaks TLS alone: HTTPS to a dyndns2 provider and to
  `address_from`, DNS over TLS to a zone's primary — in a step of their own,
  so a provider changed is not a package installed again.

The program is one atomos ships beside `atomos-keyring`, and the build puts it
into the image with the vault it needs — beside the `atomos` binary in a
release, or in the directory `atomos build --programs` names
([the CLI](../../manual/src/reference/commands.md)).

## Parameters

The block is the schema's
([DynDNS keeps the domain pointing at the machine](../schema/README.md#dyndns-keeps-the-domain-pointing-at-the-machine)):

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `dyndns.dyndns2` | string | this or `rfc2136` | The record kept by dyndns2, at this update URL: `https://…/nic/update`. The kind is the field's name (Q-337) |
| `dyndns.rfc2136` | string | this or `dyndns2` | The record kept by a DNS UPDATE (RFC 2136) over DNS over TLS (RFC 7858) to the zone's primary server: a name or an IPv4 address in full, which its certificate proves as a DNS name or an address name, and `:port` where it is not 853 -- never 53, DNS's port in the clear |
| `dyndns.username` | string | with `dyndns2` | The account |
| `dyndns.password` | `vault:<entry>` | with `dyndns2` | The account's password |
| `dyndns.key_name` | DNS name | with `rfc2136` | The name the key has on the server |
| `dyndns.key` | `vault:<entry>` | with `rfc2136` | The key, base64, as `tsig-keygen` prints its secret |
| `dyndns.address_from` | `https://` URL | none | Behind somebody else's NAT: where to ask what the public address is; the answer is the address alone |

Decided here and not offered:

- **The name kept is the instance's `domain`**, one name, and no field.
- **A record lives a minute** (`TTL 60`) under RFC 2136, so a changed address
  reaches whoever asks within one. A dyndns2 provider decides its own.
- **At most one update a minute.** An address that changes again within a
  minute of the last update — a link that comes and goes — is kept when the
  minute is over, as the address it is then: however often it changed, the
  provider is asked once.
- **The address is never guessed.** A private address on the exposed network —
  this machine behind somebody else's NAT, with no `address_from` — is said in
  the journal, loudly, and nothing is updated with it. A provider that cannot
  be reached, or a DNS server that fails in itself (SERVFAIL), is asked again a
  minute later, and the record stays as it was.
- **A provider that says stop is not asked again** until the service starts
  anew: `badauth`, `nohost`, `abuse` and the others that need somebody to change
  something (Dyn's return codes), or a server that refuses the key. One that
  says wait (`dnserr`, `911`, or HTTP 429) is waited for, thirty minutes.
- **HTTPS is checked against the machine's own certificates**, with no
  exception for a provider and no switch to turn it off.
- **TLS 1.3 to every provider, and TLS 1.2 to none but one acknowledged.**
  The table of providers of TLS 1.2 alone is atomos's, each measured with
  its day (`atomos_cryptography::policy::TLS_1_2_ALONE`); no field names a
  provider into it, and an acknowledgement of a provider that speaks TLS 1.3
  is refused as needless. The client that speaks TLS 1.2 is made for that
  provider's host alone and asks no other: `address_from` is asked in TLS 1.3
  however its host speaks.

## Prerequisites

- **Declares** [`system-file`](system-file.md), [`systemd-unit`](systemd-unit.md)
  and [`apt`](apt.md).
- **Needs** the instance's `domain`, a `internet: exposed` network or `address_from`,
  and a `vault:` — the keyring gives the program its secret; the check refuses
  the block without them.
- **Nothing** without a `dyndns` block: no step, no package, no file. The
  vault opens at boot however it opens -- by the TPM too
  ([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)) -- and the keyring gives the program its secret.

## Declared ports

None. The program answers nothing: it asks the provider, `address_from` and
the kernel, and the firewall lets out what the machine starts.

## Hardening

- **Its own unit under the baseline**, as every unit of atomos's: a user
  systemd makes up for it, no capability, the file system read-only, no
  privilege to gain, the pseudo devices and no other. `systemd-analyze
  security` scores it 1.7 watching the interface and 1.6 asking
  `address_from`; it is held under 2.0
  (`hardening:confined/atomos-dyndns.service`).
- **The secret on no disk.** systemd asks the keyring for it as the unit
  starts, into the unit's own credential directory, in memory; the keyring gives
  it to that unit alone, by the table.
- **The sockets it needs and no others**: the internet for the provider, local
  sockets, and netlink only where it watches the interface.
- **Nothing in the clear, every answer believed only where it can be**: an RFC
  2136 answer only over TLS from a server the certificates vouch for by the name
  or address the block gives it, and only when it is signed with the key over
  the request it answers, within five minutes of this machine's clock; an HTTPS
  answer only from a server the certificates vouch for.

## Cut to atomos

**Checked:** 2026-10-18

A program of atomos's own, so the cut is what it was written to: RFC 2136 and
RFC 8945 (the update, and TSIG with HMAC-SHA256, the algorithm §6 says every
implementation must have), and Dyn's Remote Access API for dyndns2 — its update
request and its return codes, which say whether to go on, wait or stop.

| For | Decision | Why |
| --- | --- | --- |
| Security | The secret a credential the keyring gives the unit | No file on the machine holds it, and no other unit can ask for it |
| Security | An answer believed only when signed over the request, the zone's SOA as much as the update's | An unsigned "refused" is as much anybody's as an unsigned "done", and an unsigned SOA would send every update after it to a zone of the forger's choosing |
| Security | RFC 2136 over DNS over TLS alone (RFC 7858), the primary proved by the name or address the block gives it, and no setting for the clear | TSIG makes an update the key's but says it in the clear -- the domain, the address, the key's name and the question that finds the zone -- and nothing leaves the machine in the clear (STD-SEC-59); BIND's `nsupdate` sends updates over TLS (`-S`; 9.20, Debian 13's, as the oracles prove) |
| Security | A message id from the system's randomness | Nobody between can make an answer that matches |
| Stability | Updated only when the address changed, and at most once a minute | A provider counts repeated updates as abuse and blocks the name; a link that flaps would otherwise be an update each time |
| Stability | Stop on the answers that need a person; wait on the ones that need time, and on an answer the client does not know | Asking again does not mend a wrong password, and makes `abuse` likelier; an answer not understood is no proof that only a person mends it |
| Speed | Woken by the kernel's announcement, not a poll | A new address is noticed when it is there; the interface is asked again every ten minutes besides, for an announcement missed |
| Speed | A 2.0 MB static program, one process, no interpreter: 1.3 MiB resident, no processor time and no wakeup at rest ([measurement 0044](../measurements/0044-dyndns.md)) | What one request every few minutes costs |

## Tests

**The program** (`crates/atomos-dyndns`): the update held to BIND's `nsupdate`
over DNS over TLS (`nsupdate -S`) — the signed update byte for byte, an answer
nsupdate refuses refused too — what it says first to a primary a TLS handshake,
for the zone's question and the update alike, a primary whose certificate proves
another name or comes from an authority not trusted told nothing and said with
what the server needs, a primary asked by its address answered under a
certificate that names the address and refused under one that names another, a
connection cut inside the handshake said as out of reach, the dyndns2 request
and every return code against a server on the loopback, a
provider of TLS 1.2 alone (`openssl s_server -tls1_2`) updated where the
settings name it and refused at its handshake where they do not, the
same server asked by its address refused by the keeper's agent of TLS 1.2
before a handshake (it speaks with the named host alone) and by the
program's agent of TLS 1.3 at its handshake, the `tls_1_2` line
read for the update URL's own host alone (a property test), the kernel asked for the
loopback's address, property tests and an afl target over what a server answers
([decision 0038](../decisions/0038-the-dyndns-program.md)); and the program
itself in a network namespace of its own: two changes and a flood of six
thousand announcements within a minute of an update kept once, as the address
they ended with, when the minute is over ([measurement
0044](../measurements/0044-dyndns.md)).

**Mechanism (L1).** `crates/atomos-modules/tests/dyndns.rs`:

| Assertion | Why it is there |
| --- | --- |
| The settings the build writes are read by the program's own reader, and every claim of what the program read is in what it says it read — and none of another configuration's | What the build writes is what the program does, and a claim that held whatever it read would prove nothing |
| The provider of TLS 1.2 alone the project acknowledges is written as `tls_1_2`, read by the program as that provider's alone, and claimed in the words it says; a provider of TLS 1.3 has neither | The one exception is the build's to grant and the program's to say, and nothing else has it |
| The claim of the address learned asks the journal for the line the program says it with | Two halves of one sentence, held together |
| The unit runs the program, is given the secret from the keyring's socket, reaches the internet, and netlink only where it watches the interface | What it needs, and only where it needs it |
| The keyring's table gives the unit the block's entry and nothing else, root's alone | The one secret, to the one unit |
| `libssl3t64` and `ca-certificates` come with every block | The program is linked against the one, and checks every server it asks over TLS -- HTTPS, and DNS over TLS -- against the other |
| A machine that keeps no domain has none of it; a step that says nowhere the address comes from, or a protocol the program does not speak, is refused | Nothing without the block, and nothing the planner does not produce |
| `systemd_analyze_scores_the_unit_under_its_ceiling` (oracle) | Both shapes of the unit under 2.0 |
| The record's breaker waits for the line the program says once it kept the other address, and has it learn the address from the loopback whatever it learnt it from | A breaker that waited for words the program never says would never be done, and one that did not wait would have the record asked before it was broken |

**The provider the prober stands for** (`crates/atomos-testd/tests/provider.rs`,
oracles): its zone server, over DNS over TLS with the world's certificate,
held to BIND's `nsupdate -S` and `dig +tls` -- an update nsupdate signs taken
and its answer signed so that nsupdate believes it, one another key signs
refused as BADSIG, dig answered the address -- and to this
program's own client, a name the key does not keep refused and an update
signed an hour ago told the clocks are apart; its dyndns2 update over socat's
TLS, with the world's certificate, to this program's own client: kept, then no
change, another password and another name refused, and the address asked for
the one asked from.

**Derived claims**, asked on the running machine:

| Claim | Level | What is asked |
| --- | --- | --- |
| `dyndns:reads/protocol`, `dyndns:reads/server`, `dyndns:reads/username` or `dyndns:reads/key_name` | L3 | What the program says it read as it starts, in its journal: the domain and the protocol, the server, the account or the key's name — as `sshd -T` is asked for SSH's |
| `dyndns:reads/tls_1_2` | L3 | Where the project acknowledges a provider of TLS 1.2 alone: the program says it speaks TLS 1.2 with that host alone |
| `dyndns:reads/interface` | L3 | The address is the exposed network's own, as the kernel announces it |
| `dyndns:learns/<network>` | L3 | And what the program learned there is the address the interface has — what `ip` answers, a PPPoE session's included — said once each time it changes |
| `dyndns:reads/address_from`, `dyndns:reads/every` | L3 | Or what `address_from` answers, asked every five minutes |
| `dyndns:given` | L3 | The unit holds a secret in its credential directory — which only the keyring can have given it |
| `hardening:confined/atomos-dyndns.service`, `hardening:running/atomos-dyndns.service` | L3 | It runs, under its ceiling |
| `dyndns:kept` | L4 | Asked of the provider, which [the prober](../planning/the-prober.md) stands for in a test: it holds the domain at the machine's public address, as the world sees it, and at nothing else -- put there by an update it took, which only the right password or key makes. Broken by having the program learn another address -- one of the documentation's on the loopback -- and keep it; mended by the settings it had and a start anew |

**In a test**, the prober is the provider, on the side of the exposed network
([the world's provider of the domain](../boot/testd.md#the-worlds-provider-of-the-domain)):
dyndns2's update and `address_from` over HTTPS, with a certificate of the test
world's authority that only a test image trusts (Q-169) -- the test's layer
names it to the program in a drop-in of its own -- and the zone's primary
server for RFC 2136, over DNS over TLS alone with a certificate of the same
authority, which believes an update signed with the key and signs its
answers with it; a question in the clear it answers with nothing, and the
machine's `traffic:encrypted` claim finds any. The password or the key is the
one the test's copy of the vault holds for the machine (Q-170): a provider
that took any would pass every claim.

## Pitfalls

**A private address is not kept.** A machine behind somebody else's router
whose exposed network has a private address says so in its journal on every
check; `address_from` is how it learns the public one.

**The key is base64**, as `tsig-keygen` prints its `secret`; anything else
stops the program as it starts, saying so.

**The primary takes updates over TLS.** The check refuses a primary written with
port 53, DNS's in the clear. A server that answers on port 53 alone is told
nothing: the journal says it refused the connection on 853, or, where something
else answers there, that it held no TLS that proves it -- each with what the
server needs. A connection that times out or is cut inside the handshake is said
as out of reach, with what the system said, never as a server without TLS. In
BIND, the primary is given DNS over TLS by a `tls` block naming the server's
certificate and key and `listen-on port 853 tls <name> { any; };`; the oracles
here prove only the client's side, BIND 9.20's `nsupdate -S` (Debian 13's), not
a `named`. The certificate names the server as the block writes it -- its DNS
name, or, for an address, among its address names (RFC 5280 section 4.2.1.6) --
and an authority the machine trusts issued it. Where the zone's provider takes
no update over TLS, the domain is kept by `dyndns2` over HTTPS where the
provider offers that, or with a provider that takes updates over TLS. Whether a
primary without TLS may be allowed in the clear is the owner's open question;
until it is answered, there is no such setting.

**OVH's DynHost is not kept.** OVH asks for `system=dyndns` in the update's
query, which the update URL may not carry (no query is taken) and the
program does not add: both of its hosts answer such an update with 400
(measured 2026-12-25). Its API host `dns.eu.ovhapis.com` speaks TLS 1.3, so
no TLS exception is needed for it once the program sends the parameter with
every DynDNS v2 update, which is planned (roadmap M21.53); the update URL
stays without a query.

**A stopped provider stays stopped** until the service starts anew: change the
password in the vault or the account at the provider, rebuild, and the service
starts with it.

## Example

Kept by RFC 2136, the address the exposed network's own:

```yaml
# gw01.atomos.yaml
networks:
  - network: uplink
    socket: pci-0000:00:10.0
    tagged: false

vault:
  unlock: passphrase

dyndns:
  rfc2136: ns1.example.net
  key_name: office-update.example.net
  key: vault:tsig
```

Before the build: `atomos vault set gw01.atomos.yaml tsig`, with the key's
secret as `tsig-keygen` prints it.

Kept by dyndns2, behind somebody else's NAT:

```yaml
# gw01.atomos.yaml
networks:
  - network: office
    socket: pci-0000:00:10.0
    tagged: false

vault:
  unlock: passphrase

dyndns:
  dyndns2: https://dyndns.example.net/nic/update
  username: office
  password: vault:dyndns
  address_from: https://checkip.example.net
```

## See also

- [the plan](../planning/dyndns.md) — how it is built, step by step
- [decision 0038](../decisions/0038-the-dyndns-program.md) — the program, and what it is held to
- [atomos-keyring](../boot/atomos-keyring.md) — what gives it its secret
- [systemd-unit](systemd-unit.md) — the baseline its unit is written under
- [the prober](../planning/the-prober.md) — which stands for the provider in a test (Q-169, Q-170)

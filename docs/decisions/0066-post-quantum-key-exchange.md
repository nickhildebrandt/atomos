# 0066 -- Post-quantum key exchange, and Ed25519 the one signature

**Date:** 2026-12-13 · **Status:** superseded in part; accepted 2026-12-13
by the owner (the hybrid key exchange now, Ed25519 the one signature
standard with three named exceptions, post-quantum signatures later); how
and where it is built the builder's. **Amended 2026-12-13 by the owner's
cryptography standard and [0074](0074-the-cryptography-crate.md):** the
key-exchange half stands -- it is what the code does today, TLS 1.2 by ECDHE
still taken by the agent -- and the standard will tighten it (TLS 1.3 alone,
hybrid groups alone on atomos's servers: phase 2, item 10, roadmap M4.23);
**the signature half is superseded** -- see
[Signatures](#signatures-superseded) -- and the constants it names live in
`atomos-cryptography` · **Paragraphs:** §4 ("Cryptography"), §12 ("What is
exposed is encrypted") · Q-202, Q-204, Q-237, Q-249; extends
[0040](0040-openssl-everywhere.md) · **Superseded in part by:**
[0074](0074-the-cryptography-crate.md) · **Amended by:** the reconciliation
of 2026-12-20 (the WireGuard preshared key decided 2026-12-13, M4.22;
chrony's NTS exceptions leave with chrony, Q-632); the owner's
D-20261227-1555-8 and D-20261227-2253-12 of 2026-12-27 -- the highest
level everywhere, anything older only by a named, acknowledged exception
([amendment of 2026-12-28](#amendment-2026-12-28-block-highestexchange-the-highest-level-everywhere));
the owner's answer of 2026-12-29 to he-1 -- what atomos itself fetches is
approved in the product, no exception, and a category none of whose
recommended servers has the strict level has a minimum of its own
([amendment of 2026-12-29](#amendment-2026-12-29-block-highestexchange-what-atomos-itself-fetches-approved-in-the-product));
[0291](0291-one-device-identity-admitted-once-proven-at-every-contact.md) (2026-12-24, D-20261224-1337, recorded 2026-12-30:
a second named TLS profile, the link profile, for the link between two
atomos devices alone);
the coordinator's ruling of 2026-12-29 16:17 on norms-r1 (D1) -- atomos's
TLS profile is the application profile RFC 9846 section 9.1 allows, so no
`TLS_AES_128_GCM_SHA256` and no `secp256r1` where it serves
([amendment of 2026-12-30](#amendment-2026-12-30-block-normeditions2-the-edition-of-rfc-9846-and-the-application-profile));
01-wireguardpeers of 2026-12-31 (an external peer's preshared key kept by
`atomos vpn add`, R-50's sentence below);
the block sshclientfile of 2026-12-30 (D-20261229-0227,
roadmap M4.317) -- an exception says its protocol, and one over SSH
widens the machine's SSH client towards that server alone
([amendment of 2026-12-30](#amendment-2026-12-30-block-sshclientfile-an-exception-over-ssh))

**Amended 2026-12-22 ([decision 0207](0207-the-time-service.md), roadmap M5.155), in what it says of chrony:** chrony is in no image and no test. Its two rows below -- the NTS key exchange held to X25519 and the NTS client a named exception, both for GnuTLS without ML-KEM -- end: the time service's NTS client (`tls::NtsClient`) and server (`tls::NtsServer`) are OpenSSL's, offer and agree the hybrid X25519MLKEM768 first, and `time:nts_audited` holds the server to it as every TLS server of atomos's is held. The rows stay as the record of 2026-12-13; the one exception left outside OpenSSL is the kiosk's Chromium.

**Superseded 2026-12-16 (owner, voice), in what it says of PostgreSQL:** the native PostgreSQL module is removed; PostgreSQL runs only through CloudNativePG in k3s (Q-362, roadmap M5.9).

## Context

A key agreed today in X25519 or an elliptic curve of NIST's can be
recorded today and recovered by a quantum computer later: whatever was sent
under it is then read. A signature is not exposed that way -- forging one
needs the quantum computer at the moment it is checked. So key exchange is
the half that has to move first, and the standard for it is settled: the
hybrid **X25519MLKEM768** (IANA's TLS group 0x11EC,
draft-ietf-tls-ecdhe-mlkem) -- X25519 and ML-KEM-768 (FIPS 203) together,
as strong as the stronger of the two. OpenSSL offers it first by default
from 3.5, Chromium from 131, Firefox from 132, Go from 1.24, OpenSSH (as
`mlkem768x25519-sha256`) from 10.0.

The owner decided on 2026-12-13: the cryptographic improvements are applied
now, the hybrid key exchange first, and **Ed25519 is the one signature
standard wherever atomos chooses**; post-quantum signatures wait, because
`ssh-keygen` has none yet.

### Every TLS endpoint, as it was found

Measured on Debian 13 at the archive's state of 2026-12-13: OpenSSL
3.5.10, GnuTLS 3.8.9, PostgreSQL 17.12, chrony 4.6.1, curl 8.14.1, socat
1.8.0.3.

| Endpoint | Side | Library | The hybrid by default? | Configured before | Now |
| --- | --- | --- | --- | --- | --- |
| `atomos-https`'s agent: `atomos-oci` (registries, the archive's signed files, snapshot.debian.org, OpenZFS's release) and `atomos-dyndns` (a dyndns2 provider, `address_from`; *since 2026-12-23* also a zone's primary over DNS over TLS for RFC 2136, through the same `tls::Client`, [0038](0038-the-dyndns-program.md) amended) | client | OpenSSL 3.5, Debian's | yes -- OpenSSL's own list, which also holds `ffdhe2048` and may change with a release | TLS 1.2 at the least; groups and TLS 1.2's suites left to OpenSSL, which agreed a key carried under the server's RSA key (`AES128-GCM-SHA256`, no forward secrecy) and DHE of 2048 bits | **`GROUPS`, said; TLS 1.2's suites ECDHE with an AEAD alone** |
| The test daemon's TLS checker (`audit-tls`, Q-249) | client | OpenSSL 3.5 | yes | groups left to OpenSSL | **`Offer::tls13()` offers `GROUPS`; the group agreed is read and judged; what is to be refused is offered with OpenSSL's own groups** |
| The project's tests a machine asks of another (`tests.port`, `tests.tls`, `tests.http`: `openssl s_client` in a script, on every image; *amended 2026-12-30*, block httpleftovers: `tests.http` is asked by the test daemon's `ask-https` through `atomos-https`'s agent, the first row's client, which offers `GROUPS` itself; *amended 2027-01-01*, block nocnfallback: `tests.tls` is asked by the test daemon's `ask-certificate`, OpenSSL's client told `GROUPS` as the prober tells it) | client | OpenSSL 3.5 | yes | groups left to OpenSSL | **`-groups` and `GROUPS`, the script held to the constant by a test; `tests.http` by the agent's own `GROUPS`, `tests.tls` by the daemon's** |
| The prober's `openssl s_client` (`tls`, `encrypted`) and its `curl` (`http`), test side | client | OpenSSL 3.5; curl on OpenSSL | yes | groups left to OpenSSL | **`-groups`, `--curves`: `GROUPS`** |
| PostgreSQL 17, direct TLS on 5432 | server | OpenSSL 3.5 | **no, and cannot**: `ssl_ecdh_curve` names one curve, which PostgreSQL sets with `SSL_CTX_set_tmp_ecdh` as the only group; `X25519` refused at start ("could not create key"), `X25519MLKEM768` refused as an unknown curve. A client offering X25519 alone is refused | `ssl_min_protocol_version = 'TLSv1.3'`; the curve left at P-256 | **`ssl_ecdh_curve = 'secp384r1'`: the strongest curve every client has; held to P-384 by its claim** |
| chrony's NTS key exchange on 4460, and its NTS client ([time](../modules/time.md)) | server and client | GnuTLS 3.8.9 | **no, and cannot**: Debian builds GnuTLS without liboqs or leancrypto, so it knows no ML-KEM group (`+GROUP-X25519-MLKEM768` is a syntax error to it) | `ffdhe2048` refused (Q-249) | **unchanged; the server held to X25519, which it agrees from what a hybrid client shares; the client a named exception below** |
| The kiosk's Chromium | client | BoringSSL, bundled in Debian's `chromium` | yes, and always: the policy `PostQuantumKeyAgreementEnabled` was removed in Chromium 147 | -- | nothing to say: a named exception below |
| SSH ([ssh](../modules/ssh.md)) | both | OpenSSH | not TLS | `mlkem768x25519-sha256` first, post-quantum hybrids alone | unchanged |
| WireGuard ([wireguard](../modules/wireguard.md)) | both | the kernel | not TLS: Noise IK over X25519, no post-quantum exchange | no preshared key | unchanged; see *What is left* |
| The test world's provider (`socat`, test side only) | server | OpenSSL 3.5 | no: socat sets P-256 as the only group, as PostgreSQL does | -- | unchanged: why the client keeps P-256 |
| Caddy, the apps' sites | -- | -- | -- | gone with F12 | -- |
| The Management Server (M9), Identity (written new, M6, Q-346 as changed 2026-12-22; on OpenSSL by Q-363), k3s, Traefik and cert-manager (decision 0047) | server | OpenSSL 3.5; Go's `crypto/tls` | -- | not built | built to this decision |

So, on 2026-12-13: **every TLS client atomos configures offers the hybrid
from the one list**, and the two that cannot be configured are named below;
**no server an image runs today can agree it** -- the two it has are of
Debian 13's, and neither library can be told to.

## Decision

### Key exchange

1. **Every client of atomos's offers the groups `*X25519MLKEM768:*X25519:
   secp384r1:secp256r1`, said, never left to a default**
   ([`atomos_cryptography::tls::GROUPS`](../../crates/atomos-cryptography/src/tls/mod.rs)):
   the hybrid first; X25519 as the fallback for a server without it, a share
   of each sent in the first flight, so that a server with either answers
   without a second round trip; then P-384 and P-256, the stronger first,
   for the server that has neither -- PostgreSQL 17 and socat among them, so
   leaving them out would break the claims of `postgres-connects` and of a
   dyndns2 provider -- at the price of one retry. Nothing under 128 bits: no
   `ffdhe2048`, which OpenSSL's own list holds. The agent, the checker, the
   prober's `openssl s_client` and `curl`, and the scripts every image asks
   other machines with all say the one list; the scripts, which are text,
   are held to the constant by a test.
2. **TLS 1.2, where a client takes it, agrees its key by ECDHE alone**: the
   agent's suites are `ECDHE+AESGCM:ECDHE+CHACHA20`, so its 1.2 key is
   agreed in X25519, P-384 or P-256 with forward secrecy -- never carried
   under the server's RSA key, never in a finite field of the server's
   choosing (2048 bits is 112 bits of strength).
3. **Every server atomos configures agrees the hybrid first and X25519 for
   a client without it** wherever its software can say so: in the
   configuration it reads (PostgreSQL 18's `ssl_groups`, OpenSSL's
   `Groups`), or in the code (`set_groups_list`) -- no field for it (§11b),
   since there is nothing an operator should choose here. It is said as
   OpenSSL 3.5's tuples, **`X25519MLKEM768 / X25519:secp384r1:secp256r1`**:
   the hybrid alone in the first, so that a client that lists the hybrid but
   sent a share of X25519 alone is asked again for the hybrid's rather than
   given the classical key -- in one tuple, the server takes the share it
   was sent (measured with `s_server` and `s_client`). Where the software
   cannot, its server is **held to the group it agrees instead**, named
   here with why, so that the day it can is seen rather than missed.
   (**Amended 2026-12-25**, M0.129 fix round 1, the review's pair 5: "X25519
   for a client without it" is superseded by Q-411 and roadmap M4.23, the
   owner's voice of 2026-12-13, as this record's header already says --
   what atomos provides is served only in its strongest form, the hybrid
   alone, and a client that cannot do it does not connect; the classical
   groups are served until M4.23.)
4. **What is agreed is verified, not assumed -- and the handshake is
   OpenSSL's to agree alone.** (**Amended 2026-12-23**: the group is
   OpenSSL's own `SSL_get0_group_name` now, through the binding atomos
   holds since decision
   [0261](0261-atomos-openssl-the-one-openssl-boundary.md); the reader
   below, its recording and its fuzz target are gone -- 0261's second
   amendment.) Until then the `openssl` crate had no safe accessor for the
   group a handshake agreed, and its C function was out of reach without
   `unsafe` (§3), so the group was read from the wire:
   `atomos_cryptography::tls::hello::read` read the records a server sends
   before its first encrypted one, the handshake across them, a
   `HelloRetryRequest` passed over -- one only where its random is the
   retry's and it selects TLS 1.3 (RFC 8446 section 4.1.4) -- and the
   hello's `key_share`. It passed over what OpenSSL's client passes over,
   and no more: an alert of the level `warning` before the hello (OpenSSL
   holds a client to TLS 1.3's stricter rule only once a hello has chosen
   it, so it takes one under 1.3 as under 1.2) and an empty
   `HelloRequest`. It was read only where TLS 1.3 was agreed, and what it
   could not read was said beside the handshake (`Met::group`, a
   `Result`), never as no handshake: a server that sends something unusual
   before its hello must not make an older version it agrees look refused.
   It was fuzzed as `read_server_hello`, property-tested for any cut of
   the records with what OpenSSL passes over between them, and tested
   against `s_server` behind a relay that sends a warning, a
   `HelloRequest`, or 80 KiB of them before its hello -- the relay's tests
   stand, now of OpenSSL's reading.
5. **Every TLS server's claim holds its group** (`tls-audited`, every NTS
   port and every PostgreSQL): asked as a hybrid client asks, the key is
   agreed in X25519MLKEM768; a client that lists the hybrid but shares
   X25519 alone agrees it too; a client offering X25519 alone is still
   served -- but where the software is one of the two below, each held to
   its own. Which server a claim audits is the claim's to say (`nts`,
   `postgresql`), not the port's; an operator's `audit` test names the
   machine's own server by its port, as it names PostgreSQL by 5432. A
   server of atomos's that agrees X25519 though it has the hybrid, prefers
   X25519 to it, turns a client without it away, or whose hello cannot be
   read, is a finding. The claim's breaker is the one it had: the port
   refused. (**Amended 2026-12-25**, M0.129 fix round 1, the review's pair
   5: "a client offering X25519 alone is still served" is superseded by
   Q-411 and roadmap M4.23, the owner's voice of 2026-12-13: from M4.23 such
   a client is refused, and the claim holds the hybrid alone.)

| Server | Held to | Why | What it takes |
| --- | --- | --- | --- |
| PostgreSQL 17 | `secp384r1` | `ssl_ecdh_curve` sets one curve as the only group. P-384 rather than P-256 (Q-202's reasoning for the CA: the stronger, where nothing breaks): libpq, JDBC, pgx, rustls, .NET and `GROUPS` all offer it -- P-521 not, which rustls lacks. Measured on 17.12 here: it starts with `secp384r1` and agrees it with `GROUPS` | PostgreSQL 18, whose `ssl_groups` takes a list: then `ssl_groups = 'X25519MLKEM768 / X25519:secp384r1:secp256r1'`, and its claim moved to the hybrid. It is in Debian's unstable alone (18.7); not in trixie or its backports |
| chrony's NTS key exchange | `x25519` | GnuTLS 3.8.9, built without an ML-KEM provider | GnuTLS built with leancrypto (3.8.9 and later) or liboqs; Debian's forky has GnuTLS 3.8.14, which links neither by its dependencies. Low risk meanwhile: NTS authenticates time, which is no secret, and a forgery needs the key while the cookie lives, not years later |

### Clients that cannot be told: the named exceptions

| Client | Why it cannot say `GROUPS` | What it offers |
| --- | --- | --- |
| chrony's NTS client (the machine's clock asking its servers) | GnuTLS, not OpenSSL, and built without ML-KEM: no group list GnuTLS has holds the hybrid; chrony has no word for groups at all, only GnuTLS's priority file, which atomos already points at its own (`ffdhe2048` refused) | X25519 and the curves of NIST, as the server it asks agrees; low risk, as for its server above |
| The kiosk's Chromium | BoringSSL, bundled; no flag or policy names groups since 147 | the hybrid first, always -- what `GROUPS` asks, by its own default |

Both are also outside OpenSSL, which §4 (Q-204) makes the one library for
every TLS connection of every program in an image; that is older than this
decision, recorded here, and the owner's to rule on.

### Protocol versions, service by service

| Where | Minimum | Why |
| --- | --- | --- |
| Every server atomos writes the TLS of -- PostgreSQL, NTS, every one to come | TLS 1.3 | Forbidden below it (§12); the hybrid exists only in 1.3 |
| `atomos-https`'s agent | TLS 1.2 | Its peers are the world's -- an operator's mirror, a private registry, a DynDNS provider -- some of which answer 1.2 alone (Q-237). Its 1.2 keys are agreed by ECDHE alone, in X25519, P-384 or P-256 (decision 2 above); every peer that speaks 1.3 gets the hybrid |
| The test daemon's checker | TLS 1.3 for what it asks, each older version offered alone to be refused | It audits servers held to 1.3 |

### Signatures (superseded)

**Superseded on 2026-12-13** by the owner's cryptography standard (its O4,
3.2, 3.6 and EX-1 to EX-4), recorded with
[0074](0074-the-cryptography-crate.md), which makes `atomos-cryptography`
the one place an algorithm is chosen:

- **Every signature atomos makes is RFC 10073's
  `COMPSIG-MLDSA87-ECDSA-P384-SHA512`**: ML-DSA-87 and ECDSA P-384 with
  RFC 6979 nonces, both required -- releases, update manifests,
  administrators' signatures, the vault's signing pair (phase 2, items 2,
  4 and 5). P-384 is atomos's one classical curve. Ed25519 stays only where
  a protocol fixes it: SSH's host, user and CA keys (EX-4).
- **Secure Boot is RSA-4096**, RSA-3072 for a machine whose firmware
  refuses 4096, never RSA-2048 (EX-1; item 13) -- not the RSA-2048 below.
- **The internal CA and every browser-facing chain are ECDSA P-384 with
  SHA-384** (EX-2), the root ending by 2035-12-31 (item 18) -- not Ed25519,
  and not the browser's P-256 below; roadmap M4.13 is amended to it.
- **A key inside a TPM** stays what the TPM offers (EX-3); the PCR policy
  key is RSA-2048, rotated at every update (EX-3b).

What follows is the decision as it was taken, kept for its record.

**Ed25519 is the one signature algorithm wherever atomos chooses** -- keys it
makes, certificates it issues, signatures it writes. An exception exists only
where an external standard dictates the algorithm, and there are three:

| Exception | Algorithm | The standard that dictates it |
| --- | --- | --- |
| Secure Boot's db key | RSA-2048 | UEFI obliges firmware to RSA-2048 only, and a larger key can keep a machine from booting (Q-202) |
| A TLS certificate a browser is shown, and the chain above it | ECDSA P-256 | No browser accepts Ed25519 in a certificate; CA/Browser Forum's rules name RSA and ECDSA |
| A key that lives inside a TPM | what the TPM offers: ECC P-256 or RSA | TPM 2.0's algorithms as the TPMs machines have implement them; Ed25519 is not among them |

What already holds it: SSH's host and users' keys, the administrators' keys
([0060](0060-the-administrators-keys.md)), the test world's authority. What
does not yet: **the internal CA, P-384 by Q-202**, which is none of the
three exceptions -- roadmap M4.13; whether it becomes Ed25519, or P-256
because a browser-facing certificate (the Management Server's) will chain
to it, is the owner's question. Post-quantum signatures (ML-DSA, FIPS 204)
wait for OpenSSH and the browsers.

## The alternatives

- **Leave the groups to OpenSSL's default**: the hybrid is there today, but
  the list also holds `ffdhe2048`, and a later release or a system-wide
  `openssl.cnf` changes it unseen: a property nobody said is one nobody
  checks.
- **`X25519MLKEM768:X25519` alone on the client**: the strictest reading,
  and it breaks every peer of the curves of NIST alone -- PostgreSQL 17 and
  the test world's provider among them, FIPS-bound appliances beyond.
- **The stronger hybrid, `SecP384r1MLKEM1024`** (ML-KEM-1024, NIST's
  category 5; CNSA 2.0's choice): ML-KEM-768 is category 3, already above
  the 128 bits every other step of atomos's TLS holds -- X25519, AES-128-GCM
  are agreed -- so 1024 would raise one step alone, for a share half again
  as large, and no client or server atomos meets prefers it: Chromium,
  Firefox, Go and OpenSSL's defaults are X25519MLKEM768. Not offered; a
  server of atomos's that must meet CNSA 2.0 is a decision of its own.
- **Asking OpenSSL for the group** (`SSL_get0_group_name`): exact, but
  `unsafe` outside `atomos-init` (§3); reading the hello from the wire is
  what any client on the wire sees, and needs no exception.
- **A hello the reader cannot read refusing the handshake**: the first
  build did, and so a server of TLS 1.2 that sent a warning or a
  `HelloRequest` before its hello -- both of which OpenSSL takes -- read as
  refusing TLS 1.2, which the audit exists to find. The reader decides
  nothing about whether a handshake happened.
- **Holding every server to the hybrid now**: both servers an image has
  would fail their claims until Debian 14 -- a red stage 3 nobody can mend.
- **A proxy that holds the TLS in front of PostgreSQL or chrony**: a new
  daemon on every machine, ahead of PostgreSQL's client certificates and
  NTS's exported keys, for a gap that closes with the next Debian.

## What it costs

- One parser more (`hello::read`) and its fuzz target; a kilobyte more in
  each client's first flight, the hybrid's share of a key; on the server
  side nothing until it has the hybrid.
- A retry for a server of a curve of NIST's alone: one round trip.
- A peer of TLS 1.2 that offers only RSA key transport or DHE is no longer
  reached by the agent: an operator's mirror or registry that old is the
  operator's to update, as one without TLS 1.2 already was (Q-237).
- P-384 for PostgreSQL: its share and its arithmetic cost a few times
  P-256's, once per connection.
- The port to Debian 14 ([0044](0044-one-debian-trixie.md)) gains two items:
  PostgreSQL 18's `ssl_groups` with its claim moved to the hybrid (chrony's
  item ended with chrony, 2026-12-22).

## What is left

*Amended 2026-12-20 (reconciliation R-110, Q-632): chrony goes -- the owner, voice
2026-12-20 about 22:12, adopts ntpd-rs as atomos's own time service
([decision 0047](0047-k3s-and-the-cluster-stack.md) as amended). chrony's
NTS key exchange and client, named below as exceptions waiting for an
ML-KEM provider in GnuTLS, leave with it; how the adopted service's NTS
meets this record's groups is for the adoption's roadmap row to settle.*

- PostgreSQL, as above (chrony's ended with chrony, 2026-12-22).
- WireGuard has no post-quantum key exchange. A preshared key per peer --
  32 random bytes, in the file each peer is handed -- makes a recorded
  tunnel unreadable to a quantum computer later, as WireGuard's paper
  intends; whether atomos makes one is the owner's question.
  *Amended 2026-12-20 (reconciliation R-50): answered -- atomos makes
  one, decided 2026-12-13 under the owner's central cryptography policy
  (F34, "hybrid everywhere"): a random preshared key per pair of peers,
  through the vault, in both peers' files and an external peer's, built
  by roadmap M4.22.*
  *Amended 2026-12-31 (01-wireguardpeers; D-20261229-2152-19,
  D-20261222-2218): no peer has a file any build writes. An external
  peer's preshared key is made by `atomos vpn add` with the device's
  configuration -- or read from a file or standard input where the
  device's side made it, never an argument -- kept in the project's vault
  as `wireguard_preshared_<network>_<device>`, shown once in the
  configuration and nowhere else, and given to NetworkManager by the
  keyring's secret agent (`preshared-key-flags=1`, decision 0032): in no
  image, build record or profile in the clear. Between atomos devices the
  vault holds none: their pair's key is derived from the link
  attestation (D-20261222-2218). Roadmap M21.25 moves its delivery with
  the agent.*
- The internal CA's algorithm (M4.13).

## What checks it

`atomos-https`'s tests against `openssl s_server`: a server of the hybrid
alone answers, its page saying the client offered exactly `GROUPS` in
that order; servers of X25519, P-256, P-384 and TLS 1.2 answer; one of
`ffdhe2048` alone is refused, and so are servers of TLS 1.2 whose only
suite is RSA key transport or DHE, where one of ECDHE answers. The
handshake's tests: the group read from OpenSSL's server as X25519MLKEM768,
from one of X25519 as `x25519`, from one of P-256 alone after its retry as
`secp256r1`, none under TLS 1.2; and behind a relay that sends a warning or
a `HelloRequest` first, TLS 1.2 agreed and the hybrid read under 1.3; 80
KiB of `HelloRequest`s agreed and said unread. The checker's tests: a
server preferring X25519 to the hybrid it has, one of the hybrid and X25519
in one tuple, one of the hybrid alone, a PostgreSQL or chrony that has
moved, each found out; a server that sends what OpenSSL passes over before
its hello found agreeing TLS 1.2, not refusing it. The scripts' test: each
`openssl s_client` told `GROUPS`, and the scripts run against real servers
by atomos-modules' oracles. On a running machine, the `tls-audited` claim
of every NTS port and every PostgreSQL, its breaker the port refused, and
`postgres:tls_only` asking for `ssl_ecdh_curve = 'secp384r1'`.

## Amendment (2026-12-23, block tonightrecords): Identity written new

The table's row of servers named Identity "Kanidm adopted" (Q-596). The
owner decided on 2026-12-22 at about 21:43 (evening item 15.8 Q1) that atomos
Identity is Apache-2.0 and written new from the standards, Kanidm studied and
never copied ([Q-346](../QUESTIONS.md#settled) as changed); the row says so.
Its key exchange is this decision's, as before.

## Amendment (2026-12-24, block quicprovider): the link profile

The alternatives left a server of atomos's that must meet CNSA 2.0 "a
decision of its own". The owner made it on 2026-12-24 (D-20261224-1337; the
link attestation, roadmap M4.189): the one link between two atomos
devices agrees `SecP384r1MLKEM1024` alone with `TLS_AES_256_GCM_SHA384`
alone, in TLS 1.3's external-PSK mode `psk_dhe_ke` alone, the PSK derived
from the project's contact key, no certificate, no early data, no tickets --
the hybrid BSI TR-02102-2 recommends, ML-KEM-1024 and AES-256 as CNSA 2.0
requires, and P-384, the one classical curve. It is a profile of its own
beside `tls::GROUPS`, `atomos_cryptography::policy::LINK`, read by the QUIC
provider's handshake, which serves no foreign peer; `GROUPS` and the client
rule above are unchanged. Its tests: the handshake completing with the
group and suite read back from OpenSSL; ends that allow `psk_ke` agreeing no
group, which the profile's check refuses; a key not the project's failing
its binder; a server answering with a certificate refused by the client;
each departure from the profile a failure with its alert.

## Amendment (2026-12-24, block standardscrypto): the client speaks TLS 1.3 alone

The owner's F8 was answered (b), delegated to the coordinator on 2026-12-22
at 20:56 (D-20261222-2056-2): TLS 1.3 everywhere, TLS 1.2 only as an
acknowledged exception for a named service, and none granted. The table's
row of `atomos-https`'s agent ("TLS 1.2 ... some of which answer 1.2
alone", Q-237) is withdrawn: every client of atomos's -- `tls::Client`, the
devices' and NTS's -- speaks TLS 1.3 alone, one value in
`atomos_cryptography::tls` that each reads. No client offers TLS 1.2 to
anybody: the acknowledged exception is a project's acknowledgement of the
one shape (`atomos-config`'s `acknowledge`, findingsmodel), which carries
none for a TLS service yet; until it does, no exception exists, as none is
granted (the exception's form came with [the amendment of
2026-12-28](#amendment-2026-12-28-block-highestexchange-the-highest-level-everywhere)). "What checks it" changes with it: a server of TLS 1.2 alone is
refused with `protocol_version`, ECDHE's suites or not, as one of 1.0 or 1.1
is.

**The peers, measured** on 2026-12-24 from atomos-build12 with
`curl --tlsv1.3`: every service host the build and the machines are written
to reach spoke TLS 1.3 -- Debian's archive, security archive, snapshot and
security tracker, Rust's and crates.io's, GitHub and its objects,
freedesktop's GitLab, kernel.org, sourceware.org, the registries of Docker
Hub, GHCR and Quay, MET Norway, DB-IP, abuse.ch's three feeds, Spamhaus,
BeaconDB, OSV, NVD, CISA, FIRST and EPSS, Let's Encrypt's and ZeroSSL's
ACME -- and so did most DynDNS providers (Dyn, Strato, dynv6, deSEC,
afraid.org, Cloudflare, INWX, all-inkl, ipv64, Namecheap, Dynu, spdyn,
1blu). Four answered TLS 1.2 and refused TLS 1.3: No-IP's update host,
DuckDNS, OVH's DynHost and selfhost.de; an update to one of them is refused
at its handshake, saying so. Not measured: the project's own host, which
did not resolve from there, and the devices of a local network (scanners and
printers, decision 0224), whose TLS is the device client's.

## Amendment (2026-12-28, block highestexchange): the highest level everywhere

The owner decided on 2026-12-27 (D-20261227-1555-8, D-20261227-2253-12;
both amend [Q-411](../QUESTIONS.md#settled), and
[Q-412](../QUESTIONS.md#settled) rules TLS 1.2): **the highest level is
always asked for, everywhere.** Between atomos's machines that level alone;
towards the outside the middle level as well. Anything older only by an
exception named for one server or one site, acknowledged. Items 1 to 3 of
the decision above are replaced, in
[`atomos_cryptography::policy`](../../crates/atomos-cryptography/src/policy/mod.rs)
alone, which every client and server of atomos's reads
(`tls::spoken`; `Peer::tls()`):

| Who meets whom | Profile | Groups, as OpenSSL is told them | Versions and suites |
| --- | --- | --- | --- |
| atomos's machines with each other -- the receiver of a push and the administrator's client (`Receiver`, `Pinned`), a cluster's members, the telemetry receiver of the project's domain, the clock of a machine that runs a network this one is on (`nearby`), the site links (`LINK`, 2026-12-24) | `TLS_OWN` | `*SecP384r1MLKEM1024` -- that group alone, its share sent | TLS 1.3, `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` |
| A server of atomos's serving the outside -- `atomos-time serve`, a site | `TLS_SERVING` | `SecP384r1MLKEM1024:X25519MLKEM768` -- one tuple: a visitor that sent the middle level's share alone is served with it and never sent back for another; one that asks for the highest gets it | the same |
| A client of atomos's asking a server that is not atomos's -- NTS servers, registries, the archive, DynDNS providers, the feeds, the forecasts, the location services, the outside telemetry receiver, a scanner | `TLS_FOREIGN` (`tls::GROUPS`) | `SecP384r1MLKEM1024:*X25519MLKEM768` -- the highest listed without a share, the middle level's sent: one round trip where the server has the middle level, which every server measured on 2026-12-28 that has a post-quantum exchange has | the same; no classical group, no TLS 1.2 |

A peer that offers nothing its profile agrees is **refused, never answered
by a fallback**: `tls::Error::Unoffered` says the server -- or the site a
visitor asked for -- what it offered (TLS 1.2 or older alone, or none of
the key exchanges asked of it, read from OpenSSL's own reason and alert:
`atomos_openssl::ssl::Unshared`), and the field that would let it in.

**The exception** is one form for both directions, the project's
`cryptographic_exceptions`: `server: <host>` for a server the machines
ask, `served: <name>` for a name they serve, and `allows:` --
`classical_key_agreement` (X25519, P-384 or P-256 after the hybrids, under
TLS 1.3 and its 256-bit suites) or `tls_1_2` (TLS 1.2 as well, ECDHE under
a 256-bit AEAD suite: Q-412's declared exception, the same form -- for a
server alone, as no server of atomos's speaks TLS 1.2: NTS's key exchange,
today the one server of atomos's serving the outside that reads a site's
exception, is TLS 1.3's alone, RFC 8915 section 3). One host each, by its
name or, for a device reached by its address, its IPv4 address: no
wildcard, network, machine or "every server". Each is
held until the project acknowledges it for its name,
[`older-cryptography-excepted`](../warnings/older-cryptography-excepted.md),
whose finding says the cost in plain words. The build writes them into the
machine's file, `/etc/atomos/cryptographic-exceptions`
(`tls::Exceptions`, read and written by `atomos-cryptography` alone, its
fuzz target `read_cryptographic_exceptions`), which every client of the
machine's (`tls::Client::machine`, `tls::Device::new`) and the NTS
server read: no program keeps a list of its own. A refusal under `handshake_failure` reads as no post-quantum exchange
where the client asked strictly, and as TLS 1.2 alone where it offered the
classical groups already -- a server that does not read TLS 1.3's offer of
versions answers both the same -- so a second refusal names the next
exception; an NTS peer of TLS 1.2 alone is refused with no exception named
(`tls::Error::Unspoken`). Where no exception changes how this end asks -- a
client of atomos's own machines, or a server that reads no site's
exception (every one but the clock's key exchange) -- the refusal names
none and says why (`tls::Error::Unexceptable`); and where the exception in
force already allows what the peer lacked, no exception is named twice. EX-8 of the cryptography
standard's register names them.

**What atomos ships** was measured on 2026-12-28 (the block's report holds
the table); since 2026-12-29 what of it is below the strict level is
approved in the product, no exception: [the amendment of
2026-12-29](#amendment-2026-12-29-block-highestexchange-what-atomos-itself-fetches-approved-in-the-product).

**The test world** speaks as the outside should: socat, which held the TLS
of the world's provider and its pages, sets P-256 as its only group (it
calls `SSL_CTX_set_tmp_ecdh`, measured on 2026-12-28: every other group is
answered `handshake_failure`) and has no option to say others, so
`atomos-testd` holds that TLS itself, as `serve-provider` and `serve-page`,
in `TLS_SERVING` -- a machine's strict client reaches the world's servers
as it reaches a server of the outside that has the middle level, with no
exception (the table's "test world's provider" row above is so replaced).

**WireGuard** is to stand by its preshared key (M4.22, planned and not
built: the cryptography standard's row for it is `Planned`): 32 random bytes
per peer pair mixed into Noise IK's key, which a quantum computer breaking
X25519 does not recover. Until M4.22 is built, **the site links and every
other WireGuard tunnel have no post-quantum protection**: their keys are
agreed in X25519 alone, and traffic recorded today is open to a quantum
computer later. **SSH's** lists are the block `sshalgorithms`'s (roadmap
M4.24), not this one's. **k3s** (EX-6) agrees `X25519MLKEM768` between a
cluster's members, its Go `crypto/tls` told nothing of groups and
preferring it; atomos's own clients of k3s and its etcd -- a member's
cluster checks, `atomos-etcd`, `atomos-kubernetes` -- ask for
`SecP384r1MLKEM1024` alone. The pinned k3s (v1.37.4+k3s1) is built with
Go 1.26.12 and carries the group and its `tlssecpmlkem` switch (read from
the release's binary on 2026-12-28), Go 1.26 enabling it by default; no
handshake with a running k3s was made here, so a member's claim of its
listeners now asks each for it, and a booted cluster proves it.

The cost, measured on 2026-12-28 on a build machine (OpenSSL 3.5.10,
`openssl s_client -msg` and `s_time` against `s_server` on the loopback, a
P-384 certificate, `TLS_AES_256_GCM_SHA384`, no tickets; the block's report
holds the runs): the foreign form's ClientHello is 1,472 bytes -- 3,141
with both hybrids' shares, 1,919 with the highest's alone, 1,516 for the
former `*X25519MLKEM768:*X25519` -- and agrees the middle level in one
round trip with every server that has it; a server of the highest alone
asks it once more (a second ClientHello of 1,921 bytes), which only a
server of atomos's does, and atomos's clients ask those in the highest's
form. A server's handshake costs 0.43 ms of a core in `X25519MLKEM768` and
0.93 ms in `SecP384r1MLKEM1024` -- 2.2 times, as r95 measured; about 2,300
and 1,080 handshakes a second for each core at full load -- and a client's
0.77 ms and 1.30 ms. The [performance log](../planning/performance.md) has
the row "TLS between atomos machines: SecP384r1MLKEM1024".

## Amendment (2026-12-29, block highestexchange): what atomos itself fetches, approved in the product

The owner's answer to he-1 (02:41 and 02:45): what atomos ships and needs
itself is approved by atomos and is no exception -- no row in a project's
file, no warning, nothing a person is asked about or could take out -- but
a constant of the product where the connection is made, its reason beside
it, in one registry the documentation is made from,
[`atomos_cryptography::approved`](../../crates/atomos-cryptography/src/approved.rs)
([its table](../downloads.md#what-atomos-approves-below-the-strict-key-exchange)).
Every default server was measured on 2026-12-28 (the block's report holds
the table), and those below the strict level are its entries, each with
what atomos fetches there, what holds it and the measurement: for a
build's fetches (`Need::Build`, the registry's and the archive's policies
in `atomos-https`) github.com, codeload.github.com, ftp.gnu.org and
gnupg.org (X25519 alone), SourceForge's download mirrors under
dl.sourceforge.net, to which downloads.sourceforge.net redirects each
request (X25519 alone, each of the ten measured on 2026-12-29: one entry
for the domain, as the mirror is picked per request), www.mpfr.org and
Docker Hub's blob CDN (TLS 1.2 alone), ghcr.io and quay.io (X25519 alone); for the threat feeds
(`Need::Feeds`) URLhaus's API; for certificates of the public's trust
(`Need::Certificates`) Let's Encrypt, which no client of atomos's asks
yet. A client fetching for a need (`tls::Client::machine_for`) asks each
server approved for it as approved, and as a declared exception of the
machine's allows where that is less still; every other server strictly.
Where the same publisher serves the same files from a host that agrees
X25519MLKEM768, the base line fetches from there, the pinned digest the
proof of what was fetched: the kernel's sources from www.kernel.org and
GMP's from gmplib.org (the coordinator's ruling of 2026-12-28). DNS4EU
leaves the defaults until it offers ML-KEM, and a project that names it is
refused with the reason. A category in which none of the servers atomos
recommends has the strict level has its own minimum, set in the product
with the reason, the measurement and the date (`approved::PUBLIC_TIME`):
the time servers asked by NTS -- a name does not tell a public one from
another -- asked as `classical_key_agreement`, the post-quantum groups
first still, by `tls::NtsClient`, which reads no exception any more, and
an exception naming a time server, or a server atomos approves, is
refused by `validate`; measured 2026-12-29 and 2026-12-31, the nine defaults and 19 more
public NTS servers agree X25519 alone, two run by private persons agree
SecP384r1MLKEM1024. A check of the CI's
(`crates/atomos-cryptography/tests/public_time.rs`, behind `network`)
asks the nine again and fails the day the first agrees a post-quantum
exchange: then the minimum rises. An exception stays what a person adds
-- a printer, a foreign S3, a provider of their own -- with a reason and
an end, shown, and theirs to take out (decision 7 of the coordinator's
rulings); atomos's services among each other have no exception at all.
What atomos's own CI fetches by atomos's clients -- a build's sources and
images -- is what a project's build fetches, which the registry covers, so
the CI's configuration holds no exception of its own today; its scripts'
own downloads (apt, rustup, cargo, curl) are not made by atomos's TLS.

## Amendment (2026-12-30, block opensslpolicy): programs outside atomos under the same policy

The machine's one OpenSSL configuration (`openssl.cnf`, the
[openssl module](../modules/openssl.md)) holds every program of a machine
that speaks TLS through OpenSSL and says nothing of its own -- programs
atomos did not write among them, Unbound asking its resolvers first -- to
the policy atomos's own clients speak towards servers not atomos's
(`TLS_FOREIGN`): TLS 1.3 alone, its suites of 256 bits, the groups
`SecP384r1MLKEM1024:*X25519MLKEM768`, no classical group. No profile of
their own and no silent fallback: a classical group or TLS 1.2 for a
program not atomos's would be the exception without a name (the
coordinator's ruling of 2026-12-30). The file carries no section for a
host: an exception is for one server and lives with the client that has
it -- atomos's clients read the project's `cryptographic_exceptions`; a
program that is not atomos's says its own version or groups for that
server in its own configuration. The resolver program asks every
resolver at one level, in one TLS context, and reads no exception, so an
exception for a resolver a machine asks over TLS is refused where the
project's file is read (`atomos_config::schema::cryptography::for_a_resolver`).
Measured on 2026-12-30 from a build VM, one handshake each: every resolver
atomos knows (`atomos_config::schema::dns::KNOWN`, Quad9's, Cloudflare's
and Google's fourteen addresses) agrees `X25519MLKEM768` and none
`SecP384r1MLKEM1024`; DNS4EU's agree neither, and stay refused.


## Amendment (2026-12-30, block normeditions2): the edition of RFC 9846, and the application profile

**The edition.** RFC 9846 (July 2026) obsoletes RFC 8446 as TLS 1.3's
specification, and atomos cites the newest edition (block normeditions).
This record cites RFC 8446 by its section once: item 4's "RFC 8446 section
4.1.4" (the `HelloRetryRequest`) is RFC 9846 section 4.2.4, "Hello Retry
Request". The citation is left as written: it describes the reader of the
wire that is gone since 2026-12-23 (item 4's own note), so the move
changes nothing built.

**The application profile, RFC 9846 section 9.1.** Unless a standard
profiling the application says otherwise, section 9.1 asks every
TLS-compliant application to implement the suite `TLS_AES_128_GCM_SHA256`,
to support signatures with `rsa_pkcs1_sha256`, `rsa_pss_rsae_sha256` and
`ecdsa_secp256r1_sha256`, and to support key exchange with `secp256r1`
(NIST P-256). By the coordinator's ruling of 2026-12-29 16:17 on norms-r1
(D1), atomos's TLS profile is the application profile the clause allows:
[Q-411](../QUESTIONS.md#settled) (D-20261213-0000-11) as amended by
D-20261227-1555-8 and D-20261227-2253-12 (the amendment of 2026-12-28
above), with EX-2 of the cryptography standard and REQ-SIGN-93 for the
certificates. This was decided before; it is now written against the
clause, and no code changes.

- **Where atomos serves** (`TLS_OWN`, `TLS_SERVING`, and the site links'
  `LINK`): TLS 1.3 alone; `SecP384r1MLKEM1024` and `X25519MLKEM768` alone;
  the 256-bit suites alone, `TLS_AES_256_GCM_SHA384` and
  `TLS_CHACHA20_POLY1305_SHA256` (`policy::TLS13_SUITES`; the link
  `TLS_AES_256_GCM_SHA384` alone); certificates of ECDSA P-384 signed with
  SHA-384. So a server of atomos's agrees neither `TLS_AES_128_GCM_SHA256`
  nor `secp256r1`, and signs with none of `rsa_pkcs1_sha256`,
  `rsa_pss_rsae_sha256` and `ecdsa_secp256r1_sha256`. The one way
  `secp256r1` is agreed is a site's declared exception,
  `classical_key_agreement` (or `tls_1_2`, which holds it), which lists it
  after the hybrids.
- **Where atomos asks** (`TLS_FOREIGN`, since the amendment of
  2026-12-28): the same suites and the hybrids alone, so a client of
  atomos's offers neither `TLS_AES_128_GCM_SHA256` nor `secp256r1`, but
  where a declared exception or the product's approval (`approved`)
  allows a classical key agreement, which lists `secp256r1` after the
  hybrids. The signature schemes the clients offer are still OpenSSL's
  defaults, which hold all three of section 9.1's; they are not part of
  this departure.

What it costs: a device whose TLS speaks only AES-128, such as an old
phone, cannot reach any service a project serves.

## Amendment (2026-12-30, block sshclientfile): an exception over SSH

The machine's own OpenSSH client is told by the file atomos writes whole
in every image, `/etc/ssh/ssh_config`
([the SSH module](../modules/ssh.md#the-machines-own-client),
D-20261229-0227): every server outside the project is asked for SSH's
register's key exchange alone, `mlkem768x25519-sha256`, and its cipher and
MAC. A server without them is reached only by the exception above, in the
same form -- never a second grammar (D-20261227-2253-12) -- with a field
for the protocol (the coordinator's ruling of 2026-12-31): `protocol: tls` or
`protocol: ssh`, or the address's scheme, `https://` or `ssh://`; a server's
exception whose address has no scheme is refused until it says one, and a
site's is TLS. An exception for a server's HTTPS never opens its SSH, nor
the other way: the build hands the clients of TLS the exceptions over TLS
alone, and the finding of one over SSH is its own, by the subject
`ssh://<host>` and `protocol: ssh` among its facts. Over SSH, `allows:
classical_key_agreement` alone -- SSH has no TLS 1.2 -- gives that host,
and no other, after the register's lists (`Peer::ssh_key_exchange`,
`ssh_ciphers`, `ssh_macs`):

- the key exchanges `curve25519-sha256`, `ecdh-sha2-nistp384` and
  `ecdh-sha2-nistp256` -- the classical TLS groups', X25519, P-384 and
  P-256, in their order; P-521 is left out as it is for TLS -- and
  `diffie-hellman-group16-sha512`, the one finite-field group BSI
  TR-02102-4 (2026-01) section 3.3 recommends for servers without an
  elliptic curve;
- the ciphers `aes128-gcm@openssh.com`, `aes256-ctr` and `aes128-ctr`, and
  the MAC `hmac-sha2-256-etm@openssh.com` (the TR's Tables 3 and 4): CTR
  only beside a MAC over what it sealed, no `umac-64` and no `hmac-sha1`;
- no group exchange: OpenSSH's client asks for a modulus of 2048 bits at
  the least (`SSH2_MSG_KEX_DH_GEX_REQUEST(2048<8192<8192)`, measured with
  OpenSSH 10.0p2 on 2026-12-30), below the 3000 of the TR's section 3.3,
  remark 1, and no client setting raises it;
- no group 14 and nothing over SHA-1 (RFC 9142 section 5).

A server the project's own patterns take is a machine of the project's to
the client, whose `Host` block comes first: an exception over SSH for it
writes no block. EX-8 of the cryptography standard's register names SSH's
place.

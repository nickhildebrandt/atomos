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
chrony's NTS exceptions leave with chrony, Q-632)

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
| The project's tests a machine asks of another (`tests.port`, `tests.tls`, `tests.http`: `openssl s_client` in a script, on every image) | client | OpenSSL 3.5 | yes | groups left to OpenSSL | **`-groups` and `GROUPS`, the scripts held to the constant by a test** |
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
granted. "What checks it" changes with it: a server of TLS 1.2 alone is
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

## Amendment (2026-12-25, block declaredtls12): TLS 1.2 by acknowledgement, for one named service

The acknowledged exception of D-20261222-2056-2 is built: a project
acknowledges [`tls-1-2-alone`](../warnings/tls-1-2-alone.md) -- the one
acknowledgement of its configuration (decision 0154), named by the service's
host as its subject, bound to its facts by their digest, and with a review
day at most a year ahead ([Q-412](../QUESTIONS.md#settled)) -- for an outside
service atomos measured speaking TLS 1.2 alone, and that one connection then
takes TLS 1.2 by ECDHE with AES-256-GCM (`ECDHE-ECDSA-AES256-GCM-SHA384`,
`ECDHE-RSA-AES256-GCM-SHA384`; `policy::TLS_1_2_ACKNOWLEDGED`), TLS 1.3
offered first all the same, its certificate checked as every other is. The
client that speaks it (`tls::Client::machine_speaking_tls_1_2_with`) is made
for that host and begins no handshake with any other; every other
client stays TLS 1.3's. No profile gains a version: the TLS client's stays
TLS 1.3 alone, and the exception is the acknowledgement's.

**The peers, measured again** on 2026-12-25 at 17:29, 17:32 and 18:20 UTC
from atomos-build18, atomos-build8 and atomos-build14 with `openssl
s_client` of OpenSSL 3.5.10, each host asked with `-tls1_3`, with
`-tls1_2` and the two suites above alone, and with the offer the
acknowledged client makes -- TLS 1.3 and 1.2, the groups
`*X25519MLKEM768:*X25519:secp384r1:secp256r1` and their two key shares,
the two suites -- the certificate verified for the name. TLS 1.2 alone, the
rows of `policy::TLS_1_2_ALONE`: No-IP's `dynupdate.no-ip.com` (TLS 1.3
reset; the client's offer agreed `ECDHE-RSA-AES256-GCM-SHA384` in P-384),
DuckDNS's `www.duckdns.org` and `duckdns.org` (no answer to TLS 1.3;
`ECDHE-RSA-AES256-GCM-SHA384` in P-256; its `/nic/update` asks for Basic
authentication), selfhost.de's `carol.selfhost.de` (`handshake_failure`;
`ECDHE-RSA-AES256-GCM-SHA384` in P-256). OVH's `www.ovh.com` speaks TLS 1.2
alone (`protocol_version`) and is no row: OVH serves the same `/nic/update`
at its API host `dns.eu.ovhapis.com` in TLS 1.3, which agreed
X25519MLKEM768, so it is no service that cannot -- and both hosts answer an
update without `system=dyndns` with 400, which `atomos-dyndns` does not
send. TLS 1.3: Dyn, Strato, dynv6, deSEC, afraid.org (`freedns` and
`sync`), Cloudflare, INWX, all-inkl, ipv64, Namecheap, Dynu, spdyn, 1blu.
No-IP's `dynupdate6.no-ip.com` has no IPv4 address and was not measured.

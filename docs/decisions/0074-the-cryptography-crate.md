# 0074 -- One crate chooses cryptography: `atomos-cryptography`

**Date:** 2026-12-13 · **Status:** amended; accepted 2026-12-13: the owner accepted
the cryptography standard the same day, whose phase-2 plan makes this crate
its first item; how it is cut and built the builder's · **Amends:**
[§4](../../CONTRIBUTING.md#4-dependencies) (the one cryptography crate),
[§5](../../CONTRIBUTING.md#5-workspace-and-dependency-direction) (a crate,
thirty), roadmap M4.13 · **Paragraphs:** §4, §5, §5d · Q-204, Q-205, Q-236,
Q-237, Q-249; [0001](0001-argon2-parameters.md),
[0040](0040-openssl-everywhere.md),
[0066](0066-post-quantum-key-exchange.md) · **Supersedes in part:**
[0066](0066-post-quantum-key-exchange.md) (its signature half);
[0060](0060-the-administrators-keys.md) (the administrator's Ed25519 key,
its OpenSSH signatures and the vault's X25519 recipients: the composite
signature, HPKE and the seed file, roadmap M4.16, M4.18, M4.19; noted
2026-12-24) · **Amended by:**
archreview-r1 (2026-12-22, the coordinator's call: the wiping box and its
aliases moved to the leaf crate `atomos-secret`; `secret::equal` stays),
[0261](0261-atomos-openssl-the-one-openssl-boundary.md) (the checker's
handshake, and who may link OpenSSL),
[0254](0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
(one standing exception for PDF signatures, written by M22.207),
[0336](0336-one-reader-of-http-heads.md) (the test daemon's library holds
no HTTP reader),
[0280](0280-atomos-identity-written-new-from-the-standards.md) (2026-12-22:
EX-5 names the verification an authenticator's protocol dictates --
TOTP's HMAC-SHA-1, WebAuthn's ES256, EdDSA and RS256 -- verification only)

The standard's section 3.0 cites "decision 0067" for the one-policy rule;
its section 3 says that number stands for the next free one. This is that
record: 0067 went to the updater's record, and 0070 to 0073 to the
manual's.

## Context

The owner's standard of 2026-12-13 (O1-O3: only modern, strong
cryptography; one uniform standard, written once and enforced by tests)
found atomos's choices of algorithm in many places: AES-256-GCM-SIV and
Argon2id in the vault, HKDF-SHA-256 in the vault and the engine, SHA-256
through `openssl::sha` in eleven crates, randomness from OpenSSL in six and
from `/dev/urandom` in two more, HMAC-SHA-256 in the DynDNS client and the
test world's DNS server, the TLS client's groups and suites in
`atomos-https`. Every one went through OpenSSL, as Q-204 asks -- but
"through OpenSSL" is no place: twenty crates could name any algorithm
OpenSSL has, and a change of the standard meant finding every call.

## Decision

**`atomos-cryptography` is the one place atomos's own code chooses
cryptography.** It depends on `openssl` (and, for EX-7's legacy read,
`chacha20poly1305`) and on nothing of this project. Every other crate asks
it; one that still names an algorithm itself is a row of the list below,
with what ends it.

*Amended 2026-12-20:* EX-7's vault read is gone, and `chacha20poly1305`
with it, under the owner's rule of 2026-12-14 -- no compatibility before
1.0: a vault sealed before Q-236 is refused by the size of its wrapped
key, before any passphrase is tried
([0082](0082-no-compatibility-before-1-0.md)), and the crate depends on
`openssl` alone.

*Amended 2026-12-23* (roadmap M18.4, the coordinator's ruling of the same
day): the TPM is reached from here too. `tss-esapi` 7.7.0, without its
default features -- none of which pulls RustCrypto at this version
(decision 0040, Q-363) -- and under it `tss-esapi-sys` 0.6.0, which links
Debian's TPM Software Stack (`libtss2-esys`, `-sys`, `-tctildr`, `-mu`,
found by pkg-config, CONTRIBUTING §3), are dependencies of this crate alone,
behind its feature `tpm`, so that only a program that asks for the TPM links
libtss2. The module `tpm` holds the binding -- a context on the kernel's
resource manager, sessions, objects, the policy commands, a signature -- and
hands no type of `tss-esapi`'s on; `atomos-tpm` holds what it means for
atomos (the storage key taken, the moment's policy, the anchor key) and does
no cryptography itself. The module is written once for its known users --
the anchor key now, NV indices and Setup's seals next -- and builds only
what the first uses. Their rows are in `ci/cryptography-crates.tsv`, with
`oid`, which `tss-esapi`'s ASN.1 types bring. The binding wipes its own
buffers with `zeroize`, which `deny.toml` therefore lets `tss-esapi` and
its `picky-asn1-der` depend on beside `atomos-secret` -- no crate of
atomos's but that one still can, so decision 0156's one secret type holds
for atomos's code -- and its build script brings `target-lexicon` 0.12
beside the workspace's 0.13, in no binary. A new module `public_key`
holds what a TPM's public area becomes in OpenSSL's terms: an ECC point as
a `SubjectPublicKeyInfo`, ECDSA's `r` and `s` as DER, a verification, and an
RSA public key's fingerprint as systemd reads `.pcrpkey`.

*Amended 2026-12-23* (D-20261223-0242, decision 0258 as amended the same
day): `atomos-keyring` links libtss2 too -- ESAPI, its marshalling, the
response codes, the loader of TCTIs and the device's TCTI -- since it opens
the vault's seal itself, through `atomos-tpm`'s `vault` module, in its own
units before `sysinit.target`; no other program opens it and hands it on.
The rule stands as it reads: only a program that asks the TPM links it,
and the device signer and the keyring are those programs today. The
keyring is one build for every way a vault opens, so the keyring module
installs Debian's packages of those libraries on every image that carries
it, not only where the TPM opens the vault. The module `tpm` gained what
the seal needs: a sealed data object's template and creation, a trial
session whose digest the TPM reports (`TPM2_PolicyGetDigest`), and a
policy reference in `PolicyAuthorize`.

*Amended 2026-12-28* (the coordinator's ruling of that day, decision 0078
as amended 2026-12-26): `atomos-update` links libtss2 too, since it reads,
counts and writes the minimum version's counter, the record of the last
version marked good and the brake ledger's anchor through `atomos-tpm`
itself, where a shell with `tpm2-tools` acted on the same device. The rule
stands as it reads -- only a program that asks the TPM links it -- and the
programs of a machine's image that ask it today are the device signer, the
keyring and the update. `atomos test`'s stand-in for atomos Setup,
`atomos-test-setup`, links it as well to seal a test machine's vault; the
test lays it in a test's layer alone, and no machine's image carries it.

| Module | Holds | Moved from |
| --- | --- | --- |
| `policy` | the standard as data: each purpose's row (algorithm, parameters, sources, the standing exception it is, and where the code stands -- `Held` with the profile the code reads, `Planned` with the plan item and what the code does today, `Delegated` to the software that chooses, or `Unbuilt`), the standing exceptions EX-1 to EX-9 with their constraint and their end, and the typed profiles the modules read: `SEAL`, `PASSWORD`, `KEY_DERIVATION`, `MAC`, `TLS_CLIENT`, and `TLS_SERVER` (added 2026-12-14 by the scan's block: the standard's server rows, still `Planned`, read by the test server alone) | new |
| `digest` | SHA-256, at once and streamed (`io::Write`), for formats and identifiers | `openssl::sha` in cli, config, engine, image, modules, oci, pools, settings, vault |
| `random` | `private` (OpenSSL's private generator) for what stays secret, `public` for salts, nonces and identifiers *(amended 2026-12-27, kernelonce: what is not secret -- an identifier, a name, the seed of a stream that guards nothing -- is drawn by `atomos_syscall_process::random`, `getrandom(2)` without flags, the kernel's randomness asked one way, whether or not the program links OpenSSL; no device path, the typed `random::Source` reading the kernel's randomness, and no `RandomState` made to be hashed for its bits, CONTRIBUTING §5d rule 28, C-HELPERS-3; the one secret drawn there is the CI driver's passphrase for a bench run's own operated copies, a throwaway of the run, since the driver links nothing of the product ([0200](0200-the-ci-in-rust.md)), the coordinator's ruling in the brief kernelonce; every other secret, a test's key too, is `private`'s)* | vault, engine, dyndns, pppoe; `/dev/urandom` in cli and testd |
| `secret` | the 256-bit `Key` and `Bytes` of any length in a wiping box, and `equal`, the one constant-time comparison *(amended 2026-12-22: the box and its aliases moved to the leaf crate `atomos-secret`, [0156](0156-simplification-audit-first-measured-cuts.md); `equal` stays, OpenSSL's `CRYPTO_memcmp`)* | vault, dyndns |
| `seal` | AES-256-GCM-SIV, nonce, tag and binding as the vault had them; XChaCha20-Poly1305 read-only (EX-7) until 2026-12-20, removed by [0082](0082-no-compatibility-before-1-0.md) | `atomos-vault/src/seal.rs` |
| `object` | *(added 2026-12-24 by objectseal, archreview-r28 R28-10)* the one seal of an object too large to hold at once, for every object atomos stores sealed -- a database's archive before the hub (M10.15), a blob of the S3 gateway (M23.8): the STREAM construction over AES-256-GCM in 64 KiB segments, each nonce the segment's number and its final-segment flag, under a key drawn for the object alone and wrapped by `seal`; the policy's `OBJECT_SEAL` row, its AEAD and segment measured ([measurement 0335](../measurements/0335-the-object-seal-s-cipher-and-segment.md)) | new |
| `password` | Argon2id with `Cost`'s floor, default and ceiling, a `Salt` that is one, and its PHC name and version | vault |
| `derive` | HKDF-SHA-256, extract and expand, no salt, a label per use (`subkey`) | vault, engine |
| `mac` | HMAC-SHA-256 for the protocols that fix it, its key in `atomos_secret::Bytes`, verified in constant time | dyndns, testd |
| `base64` | OpenSSL's encoder (Q-205), and `decode_secret` into `atomos_secret::Bytes`: an encoding, here because this crate links OpenSSL | dyndns, engine, image, vault |
| `tls` | the client's groups (`GROUPS`), TLS 1.2 suites and floor, the one `Client` and its `Stream`; the machine's trust store (`trust`); the hello reader (`hello`); and (2026-12-14) `Server`, a TLS server of `TLS_SERVER` under a certificate of its own, which a test stands up for atomos's clients to ask -- the testkit's HTTPS publisher takes it, so that no test fixture chooses TLS itself | `atomos-https`; `Server` new; *since 2026-12-23* `atomos-dyndns`'s DNS over TLS, and the test world's zone server (`Server`) ([0038](0038-the-dyndns-program.md) amended) |
| `Refused` | what OpenSSL said, as words: the one form an error of the library's leaves the crate in | new |
| `key`, `certificate`, `kem`, `tls::audit` | *added 2026-12-22 by [0261](0261-atomos-openssl-the-one-openssl-boundary.md):* keys of the policy's kinds, each signing in its one scheme; certificates read, said, issued and verified; ML-KEM-1024; the TLS checker's handshake | engine, vault, testd, modules, oci, keyring and cli |

**Moved, not rewritten.** Each function keeps its calls and their order, so
every byte is what it was. A vault, a runtime vault and an early key written
by the vault at `f5fd66de`, before the move, are fixtures the vault's tests
open (`tests/fixtures/move/`), with the pool and members keys derived then;
the vault of 2026-10-19 still converts (*the conversion removed 2026-12-20 by
[0082](0082-no-compatibility-before-1-0.md); the files of `f5fd66de`, in
the format written today, kept as the vault's known answers,
`tests/fixtures/known/`, with an anchored project vault beside them*);
Argon2id, HKDF and HMAC are held to
the `openssl` command's own answers and to RFC 4231 and RFC 5869, and
(2026-12-24, roadmap M4.161) the seal to every case of RFC 8452's Appendix
C.2 and C.3, through the one function that lays out the nonce, the sealed
bytes and the tag -- what a round trip cannot tell from another AEAD of the
same lengths; and the TLS
client and the checker's handshake keep their tests against `openssl
s_server`. Two things
changed on purpose: a client given roots that hold no certificate is refused
(`Error::Rootless`) rather than made to refuse every server, and private
material is drawn from OpenSSL's private generator, as the standard's 3.7
asks of the one random module.

**The table drives the code.** What the crate implements it reads from
`policy`: the seal's cipher, nonce and tag, Argon2's version, salt, floor,
default and ceiling, HKDF's and HMAC's digest, the TLS client's groups,
suites and oldest version are typed values there, and the modules' constants
are those values -- a seal of another cipher's key length does not build. A
row is `Held` only with the profile its code reads, and a test holds the
row's words to the profile's rendering, so that a change of either is seen.
A row the code does not meet yet says what the code does today: the TLS
client's TLS 1.2 and P-256, the HKDF without the P-384 scalar (items 3 and
18; `administrator/recipient.rs` still calls HKDF itself), the MAC without
a floor for its key (item 25). Randomness is `Held` because no crate but
this one calls OpenSSL's generator, which a test of the crate holds by
reading the workspace; so are the password derivation and the seal.

**`atomos-https` keeps HTTP.** The agent, the resolver asked again, and the
transport over `tls::Client`; it depends on `atomos-cryptography` and
`ureq` alone.

**The checker's handshake is the test daemon's.** It offers what the policy
refuses -- OpenSSL's security level nought, any version, any suite -- to
ask a server whether it still takes it (Q-249). The standard's section 5.1
asks for it to be "a type production code cannot name"; a module of the
crate every crate depends on is the opposite. It lives in `atomos-testd`'s
program (`src/handshake.rs`), which has no library a crate could link but
the HTTP head reader its fuzz target reads (`atomos_testd::head`), so that
nothing that ships for a connection can reach it. *(Amended 2026-12-24,
[decision 0336](0336-one-reader-of-http-heads.md): the head reader is
`atomos-http`'s; the library holds the readers its other fuzz targets
read.)*

*Amended 2026-12-22 by [0261](0261-atomos-openssl-the-one-openssl-boundary.md):*
only this crate may link OpenSSL now -- through `atomos-openssl`, the
adopted binding -- so the handshake moved here, as `tls::audit`, compiled
only with the crate's feature `audit`. The fence this paragraph wanted
stays, held by the `contract` stage instead of by the crate graph: a
member but `atomos-testd` that enables the feature or names the module
fails. The fence is that check, not a compile-time one: Cargo unifies
features, so a build of the whole workspace compiles `tls::audit` into
`atomos-cryptography` -- but only a crate that names it links it, and none
but `atomos-testd` may.

**What still names cryptography elsewhere is a list, and the list only
shrinks.** The `contract` stage's `check_cryptography_dependents`
(`ci/cryptography.py`, CONTRIBUTING §4; *amended 2026-12-23*, decision
0200's slice CI-5c: the driver's job `contract/cryptography`, the audit
`atomos_conformance::cryptography`, ported finding for finding) holds the
rule on what `cargo metadata --all-features` resolved for the workspace
and for `fuzz/`: every cryptography package of either lock -- by its
category, its `links` or the lexicon -- is a row of
`ci/cryptography-crates.tsv` with its kind; every edge into one that is
not a secret's memory, from a member or from a crate that does no
cryptography itself (a transitive pull), is a row of
`ci/cryptography-dependents.tsv` admitting its kind; and in a member with
such an edge, every file that names the package, read as tokens, is a row
admitting its scope -- test code, code, or a public API that hands the
package's type on. Each row ends with an item of the phase-2 plan, a
standing exception `policy/mod.rs` defines, `test`, `audit` or `non-security`.
A row of atomos's own code that the `affected` stage's base has not, or
that admits more, fails; a row that matches nothing fails. The audit's
tests (`atomos-conformance`'s `cryptography`) hold a case for each way
around the rule: a
target's section, a workspace rename, an absolute path, code in a file
listed for its tests, a dependency's kind widened, a crate known by its
category alone, a transitive pull, a new row, the policy's own API handing
an OpenSSL type on, and an end that is none.

*Proposed 2026-12-24 (lane foldfleft) -- a **proposal awaiting the
owner**, not decided; nothing of it is in force:* **the kernel's SHA-256
stays the one digest of the programs that link the C library alone.**
The lane's brief asked that the `AF_ALG` SHA-256 in `atomos-syscall`
(`atomos_syscall::net::alg::sha256`) go, its callers hashing through
`atomos-openssl` or the workspace's one hash, unless a caller may not link
it. Neither of its two callers may:

- `atomos-init`, PID 1, hashes the verity partition's top block with its
  salt against the root hash (`machine_id.rs`). It runs from the
  initramfs, which carries only what its `DT_NEEDED` names, and needs the
  C library alone ([0039](0039-linked-against-debian.md)); this record's
  own consequences keep PID 1 free of OpenSSL.
- `atomos-hardware-harness` names a firmware file by its digest in its
  record (`capture/firmware.rs`). It is one file that runs on any Debian
  13 machine, linking the C library's own parts alone at run time, which
  its tests hold ([0263](0263-the-hardware-test-harness.md), which moved
  the kernel's SHA-256 from PID 1 into `atomos-syscall` for both).
- Only `atomos-cryptography` may link `atomos-openssl`
  ([0261](0261-atomos-openssl-the-one-openssl-boundary.md)), and it
  brings OpenSSL's library with it, so neither program can ask it either.
- The workspace has no other hash to offer: `atomos_cryptography::digest`
  is OpenSSL's, no SHA-256 is written in atomos's own code, and the one
  SHA-256 in Rust the lock resolves, `sha2`, is mdBook's, pulled by
  `atomos-manual-build` for the manual's cache names, never shipped, and
  admitted as `non-security` in `ci/cryptography-crates.tsv`.

So the brief's condition holds, and the lane proposes rather than
changes. The reasons for the kernel's digest: it is the implementation
the kernel already runs on every atomos machine to hold the system to
dm-verity, so it adds none to the machine; it writes no SHA-256 in
atomos's own code and links no second library beside OpenSSL (§4, "never
our own"); and it chooses no algorithm -- SHA-256 is the one the formats
it serves fix (dm-verity's root hash; the harness's record), EX-9's case,
and `atomos_syscall::net::alg` offers no other. Accepting it would make
it a standing exception of this record and of §4's rule that every hash
goes through OpenSSL: the kernel's crypto API, SHA-256 alone, for PID 1 and
the hardware harness alone -- written as a row of `policy`'s standing
exceptions or of `ci/cryptography-dependents.tsv`, whichever the owner
prefers. Either row needs the `contract` stage's check taught to see it:
it reads cryptography packages, and a call into the kernel through
`atomos-syscall` names none. The alternative is a SHA-256 crate in Rust
(`sha2`, say) compiled into both programs: it links nothing at run time,
but it is a second implementation of SHA-256 in what atomos ships, beside
OpenSSL's, which §4 rules out ("no second implementation sits beside
it"); OpenSSL linked statically into both would keep the one
implementation but break 0261's one boundary and leave a copy that
OpenSSL's security updates do not reach.

## Alternatives

- **A module of `atomos-vault`**: the vault is a format and the machine's
  secrets; the DynDNS client, the image writer and PID 1's neighbours would
  inherit it, and §5 keeps the target side small.
- **Each crate keeps OpenSSL, a lint forbids names**: a lint on names is
  what the standard's item 21 adds as a second net; a dependency a crate
  does not have is a name it cannot write, and Cargo enforces that.
- **The audit behind a cargo feature of this crate**: Cargo unifies a
  feature across a build, so a crate built beside the test daemon would
  compile against the audit too; only a crate no one can link keeps it out.
- **The manifests read as text**: a target's section, a rename in the
  workspace's table, an optional dependency and a crate pulled in by
  another all escape a reader of `[dependencies]`; Cargo's resolution
  sees each.
- **Rewriting while moving** (SHA-512 types, the composite, profiles): every
  byte would change at once and no test could tell a move from a change.
  The plan's later items change behaviour, each against these tests.

## Consequences

- §5 has thirty crates; the crate is a leaf every crate but `atomos-init`
  may reach (PID 1 stays free of OpenSSL).
- `atomos_https::tls` is `atomos_cryptography::tls`; the fuzz target
  `read_server_hello` read it there (until 2026-12-23, when the group came
  to be OpenSSL's to name and the reader went: decision
  [0261](0261-atomos-openssl-the-one-openssl-boundary.md)'s second
  amendment), and `read_https_head` reads `atomos_testd::head::read`. *Amended 2026-12-24 ([decision
  0336](0336-one-reader-of-http-heads.md)): the head is read by
  `atomos-http`, fuzzed as `read_http_head`; the test daemon's library
  holds no HTTP reader.*
- The standard's Git SHA-1, which `atomos-revision` read from atomos's own
  repository at build time, was EX-7's (a read of what was written), not
  EX-9's (SHA-256 where a format fixes it). Since decision 0068's
  amendment of 2026-12-20 Git itself hashes atomos's repository, in the
  tooling, and no crate of atomos's links a SHA-1 for it. *Amended
  2026-12-20 by [0082](0082-no-compatibility-before-1-0.md): EX-7 is Git's
  SHA-1 object names alone now -- atomos's own repository and a project's
  commits -- ending when the repositories move to Git's SHA-256 object
  format; the reads of what atomos itself wrote before are gone.*
- The standard's later items each shrink the list: the composite signature
  and the seed (2, 4, 5), HPKE (3), keys (9, 13, 14), the CA's scalar (18),
  the md5sums (24); item 21 adds the lexicon of algorithm names in string
  literals and configuration, which this list does not see.

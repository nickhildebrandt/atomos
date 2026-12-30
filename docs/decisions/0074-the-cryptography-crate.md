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
[0422](0422-one-standard-for-binding-a-c-library.md) (the TPM through
atomos's own binding, `atomos-tss2`, 2026-12-29),
[0336](0336-one-reader-of-http-heads.md) (the test daemon's library holds
no HTTP reader),
[0280](0280-atomos-identity-written-new-from-the-standards.md) (2026-12-22:
EX-5 names the verification an authenticator's protocol dictates --
TOTP's HMAC-SHA-1, WebAuthn's ES256, EdDSA and RS256 -- verification only),
[0368](0368-one-cms-atomos-cryptography-cms.md) (a module, `cms`, and the
crate's private `der`),
the block codecowners (2026-12-25, archreview-r2, r25 and r56: SSH's wire
encoding, the key formats' one owner, `ssh::wire`),
[0291](0291-one-device-identity-admitted-once-proven-at-every-contact.md) (2026-12-24, D-20261224-1337, recorded 2026-12-30:
a standing exception, the dual signature of a device's attestation, a bare
ML-DSA-87 signature beside the TPM's),
and the block macroute (2026-12-29, archreview-r71 R71-12: `mac` the one
route of every HMAC a protocol names, HKDF's own HMACs left to HKDF,
keyed once and duplicated per message, roadmap M4.293),
and the block macfloor (2026-12-30, the coordinator's ruling of that day:
a key of atomos's own 256 bits by type, `atomos_secret::Key`; a length a
protocol fixes through `Key::over`, a TSIG secret held to 32 bytes where it
is read, REQ-CRYPTO-166, roadmap M4.39)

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

*Amended 2026-12-29* (10-tssbinding, roadmap M3.309; the owner's rule of
2026-12-22, D-20261222-2036, and [decision
0422](0422-one-standard-for-binding-a-c-library.md); it replaces the
binding sentence of the amendment of 2026-12-23 above, the coordinator's
ruling, which the owner's rule does not let stand): the TPM is reached
through `atomos-tss2`, atomos's own binding of tpm2-tss, generated by
`cargo xtask binding` from its headers (`libtss2-esys`, `-mu`, `-rc`,
`-tctildr`), the one crate whose `unsafe` touches the stack and which this
crate alone depends on, behind its feature `tpm`. `tss-esapi`,
`tss-esapi-sys` and the crates they alone brought -- `picky-asn1`,
`picky-asn1-der`, `picky-asn1-x509` (a second ASN.1 and X.509 reader beside
OpenSSL's), `oid`, `mbox`, `bitfield`, `enumflags2`, `num-derive`,
`hostname-validator`, `serde_bytes`, `zeroize_derive` and `target-lexicon`
0.12 -- left both locks with it, and with them `zeroize`'s grant to a
third party: decision 0156's one secret type holds without exception.
TPM 2.0's structures are marshalled by tpm2-tss's own `libtss2-mu`, so an
attestation is handed on as the TPM's bytes, never a parse marshalled again;
the module `tpm` keeps its API, and hands no type of the binding's on.

*Amended 2027-01-01* (the brief tpmtransport, roadmap M3.425, REQ-TPM-40;
the coordinator's of 2027-01-01 on foldtrainb73's hung tests): tpm2-tss's
loader of transmission interfaces, `libtss2-tctildr`, and the interfaces
it loaded leave the binding, which reaches the TPM over its own interface
instead: a descriptor it opens itself, closed when the process executes a
program from the moment it is opened -- `/dev/tpmrm0`, and a test's
emulator -- handed to `Esys_Initialize` as a context of tpm2-tss's own
layout. The loaded interfaces opened theirs without that flag, so that a
program another thread started during a command held the TPM. The binding
links `libtss2-esys`, `-mu` and `-rc` alone.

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

| Module | Holds | Moved from |
| --- | --- | --- |
| `policy` | the standard as data: each purpose's row (algorithm, parameters, sources, the standing exception it is, and where the code stands -- `Held` with the profile the code reads, `Planned` with the plan item and what the code does today, `Delegated` to the software that chooses, or `Unbuilt`), the standing exceptions EX-1 to EX-10 with their constraint and their end (EX-10, PDF's security handlers -- the older ciphers a document names, for decryption alone, AES-256 written -- added 2026-12-27 by roadmap M22.189, granted by the owner, D-20261223-0640), and the typed profiles the modules read: `SEAL`, `PASSWORD`, `KEY_DERIVATION`, `MAC`, `TLS_CLIENT`, and `TLS_SERVER` (added 2026-12-14 by the scan's block: the standard's server rows, still `Planned`, read by the test server alone); *since 2026-12-28* `TLS_CLIENT` and `TLS_SERVER` are gone, the three profiles `TLS_OWN`, `TLS_SERVING` and `TLS_FOREIGN` in their place, with the declared exceptions' profiles, each `Held` ([0066 amended](0066-post-quantum-key-exchange.md#amendment-2026-12-28-block-highestexchange-the-highest-level-everywhere)) | new |
| `digest` | SHA-256, at once and streamed (`io::Write`), for formats and identifiers | `openssl::sha` in cli, config, engine, image, modules, oci, pools, settings, vault |
| `random` | `private` (OpenSSL's private generator) for what stays secret, `public` for salts, nonces and identifiers *(amended 2026-12-27, kernelonce: what is not secret -- an identifier, a name, the seed of a stream that guards nothing -- is drawn by `atomos_syscall_process::random`, `getrandom(2)` without flags, the kernel's randomness asked one way, whether or not the program links OpenSSL; no device path, the typed `random::Source` reading the kernel's randomness, and no `RandomState` made to be hashed for its bits, CONTRIBUTING §5d rule 28, C-HELPERS-3; the one secret drawn there is the CI driver's passphrase for a bench run's own operated copies, a throwaway of the run, since the driver links nothing of the product ([0200](0200-the-ci-in-rust.md)), the coordinator's ruling in the brief kernelonce; every other secret, a test's key too, is `private`'s)* | vault, engine, dyndns, pppoe; `/dev/urandom` in cli and testd |
| `secret` | the 256-bit `Key` and `Bytes` of any length in a wiping box, and `equal`, the one constant-time comparison *(amended 2026-12-22: the box and its aliases moved to the leaf crate `atomos-secret`, [0156](0156-simplification-audit-first-measured-cuts.md); `equal` stays, OpenSSL's `CRYPTO_memcmp`)* | vault, dyndns |
| `seal` | AES-256-GCM-SIV, nonce, tag and binding as the vault had them; XChaCha20-Poly1305 read-only (EX-7) until 2026-12-20, removed by [0082](0082-no-compatibility-before-1-0.md) | `atomos-vault/src/seal.rs` |
| `object` | *(added 2026-12-24 by objectseal, archreview-r28 R28-10)* the one seal of an object too large to hold at once, for every object atomos stores sealed -- a database's archive before the hub (M10.15), a blob of the S3 gateway (M23.8): the STREAM construction over AES-256-GCM in 64 KiB segments, each nonce the segment's number and its final-segment flag, under a key drawn for the object alone and wrapped by `seal`; the policy's `OBJECT_SEAL` row, its AEAD and segment measured ([measurement 0335](../measurements/0335-the-object-seal-s-cipher-and-segment.md)) | new |
| `password` | Argon2id with `Cost`'s floor, default and ceiling, a `Salt` that is one, and its PHC name and version | vault |
| `derive` | HKDF-SHA-256, extract and expand, no salt, a label per use (`subkey`) | vault, engine |
| `mac` | HMAC-SHA-256 for the protocols that fix it, verified in constant time *(amended 2026-12-30 by macfloor: a key of atomos's own is `atomos_secret::Key`, 32 bytes by type, `mac::Key::new`; a length a protocol fixes is keyed by `mac::Key::over`, and a TSIG secret is held to 32 bytes where it is first read, roadmap M4.39)* *(amended 2026-12-29 by macroute, archreview-r71 R71-12: the one route of every HMAC a protocol names, the HMAC inside HKDF left to HKDF -- an OpenSSL `EVP_MAC` context keyed once and duplicated for each message, the tag written into the caller's array of its protocol's length, whole or truncated, and HMAC-SHA-384 and -512 where a protocol names that digest, roadmap M4.293)* | dyndns, testd; s3, quic, acme, the TPM credential |
| `base64` | OpenSSL's encoder (Q-205), and `decode_secret` into `atomos_secret::Bytes`: an encoding, here because this crate links OpenSSL | dyndns, engine, image, vault |
| `tls` | the client's groups (`GROUPS`), TLS 1.2 suites and floor, the one `Client` and its `Stream`; the machine's trust store (`trust`); the hello reader (`hello`); and (2026-12-14) `Server`, a TLS server of `TLS_SERVER` (*since 2026-12-28* of `TLS_SERVING`) under a certificate of its own, which a test stands up for atomos's clients to ask -- the testkit's HTTPS publisher takes it, so that no test fixture chooses TLS itself | `atomos-https`; `Server` new; *since 2026-12-23* `atomos-dyndns`'s DNS over TLS, and the test world's zone server (`Server`) ([0038](0038-the-dyndns-program.md) amended) |
| `Refused` | what OpenSSL said, as words: the one form an error of the library's leaves the crate in | new |
| `key`, `certificate`, `kem`, `tls::audit` | *added 2026-12-22 by [0261](0261-atomos-openssl-the-one-openssl-boundary.md):* keys of the policy's kinds, each signing in its one scheme; certificates read, said, issued and verified; ML-KEM-1024; the TLS checker's handshake | engine, vault, testd, modules, oci, keyring and cli |
| `ssh::wire` | *added 2026-12-25 by block codecowners:* SSH's wire encoding (RFC 4251, section 5), the one `Writer` and the one `Reader` every SSH structure of atomos's is written and read with -- a `string`'s bytes taken only as `Bounded`, an array or bytes held to what its `uint32` counts, refused by the field's name beyond it, so that no length that does not match what follows is written -- and a public key's blob (RFC 4253, section 6.6; RFC 8709, section 4), read as `KeyBlob` and written for Ed25519 | `atomos-vault/src/wire.rs` (administrators' keys and signatures, host certificates, revocation lists), the engine's OpenSSH key file (`material.rs`), the Ed25519 blob of `age`, and the RSA key reader of the configuration's `users` |
| `cms` | *added 2026-12-25 by [0368](0368-one-cms-atomos-cryptography-cms.md):* RFC 5652's `SignedData` read, verified and written, its algorithms `policy::CMS`'s rows -- RSA, ECDSA P-384, ML-DSA and the composite read, RSA and ECDSA P-384 written until the owner's switch | `atomos-engine/src/secure_boot.rs`'s writers |
| `der` (private) | *added 2026-12-25 by [0368](0368-one-cms-atomos-cryptography-cms.md):* the DER the crate writes and reads itself, strict, for `cms` and a key's PKCS #1 form | `atomos-engine/src/der.rs` |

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

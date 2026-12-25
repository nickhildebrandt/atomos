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
[0066](0066-post-quantum-key-exchange.md) (its signature half) · **Amended by:**
archreview-r1 (2026-12-22, the coordinator's call: the wiping box and its
aliases moved to the leaf crate `atomos-secret`; `secret::equal` stays),
[0261](0261-atomos-openssl-the-one-openssl-boundary.md) (the checker's
handshake, and who may link OpenSSL),
[0254](0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
(one standing exception for PDF signatures, written by M22.207),
[0336](0336-one-reader-of-http-heads.md) (the test daemon's library holds
no HTTP reader)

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

| Module | Holds | Moved from |
| --- | --- | --- |
| `policy` | the standard as data: each purpose's row (algorithm, parameters, sources, the standing exception it is, and where the code stands -- `Held` with the profile the code reads, `Planned` with the plan item and what the code does today, `Delegated` to the software that chooses, or `Unbuilt`), the standing exceptions EX-1 to EX-9 with their constraint and their end, and the typed profiles the modules read: `SEAL`, `PASSWORD`, `KEY_DERIVATION`, `MAC`, `TLS_CLIENT`, and `TLS_SERVER` (added 2026-12-14 by the scan's block: the standard's server rows, still `Planned`, read by the test server alone) | new |
| `digest` | SHA-256, at once and streamed (`io::Write`), for formats and identifiers | `openssl::sha` in cli, config, engine, image, modules, oci, pools, settings, vault |
| `random` | `private` (OpenSSL's private generator) for what stays secret, `public` for salts, nonces and identifiers | vault, engine, dyndns, pppoe; `/dev/urandom` in cli and testd |
| `secret` | the 256-bit `Key` and `Bytes` of any length in a wiping box, and `equal`, the one constant-time comparison *(amended 2026-12-22: the box and its aliases moved to the leaf crate `atomos-secret`, [0156](0156-simplification-audit-first-measured-cuts.md); `equal` stays, OpenSSL's `CRYPTO_memcmp`)* | vault, dyndns |
| `seal` | AES-256-GCM-SIV, nonce, tag and binding as the vault had them; XChaCha20-Poly1305 read-only (EX-7) until 2026-12-20, removed by [0082](0082-no-compatibility-before-1-0.md) | `atomos-vault/src/seal.rs` |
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
the `openssl` command's own answers and to RFC 4231 and RFC 5869; and the TLS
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

**Amended 2026-12-24** (smallcrates, dependency audit D9): `ureq` is
`atomos-https`'s alone. Twelve crates beside it named `ureq` themselves --
its agent, its builder of a configuration, its errors -- since the agent
`atomos-https` made was `ureq`'s own type; now `atomos-https` offers types
of its own and none of `ureq`'s: a `Client` (made by `Client::new`,
`resolving`, `through`, `trusting_only`, `trusting_only_presenting`,
`for_device` and `over`, where `agent`, `agent_resolving`,
`agent_through`, `agent_trusting_only`, `agent_trusting_only_presenting`,
`agent_for_device` and `agent_over` stood), its `Configuration` of only
the knobs its callers set, a `Request`, a `Response` whose body is read to
the most its caller says and no further, an `Address`, a `Resolver` for a
caller that finds addresses itself -- the resolver asked again is the
client's own, no longer offered -- and one `Error` of every distinction a
caller acts on, which says no address and so took the place of `Failure`:
a response cut short is `Error::Incomplete` or one the framing ended
early, both told by `Error::cut_short` where decision 0261's amendment of
2026-12-23 named `atomos_https::cut_short`, and a device gone from its
links is told by `Error::device_gone`. An answer with a body -- to no
`HEAD`, of no 1xx, 204 or 304 -- that is framed in more than one way or
in none the client reads -- `Transfer-Encoding` beside `Content-Length`,
a `Transfer-Encoding` other than one field of `chunked` alone or one in
HTTP/1.0, lengths that differ -- is refused before a byte of its body
is read (`Error::Unframed`, RFC 9112 section 6.3) and never kept for
the next request -- its connection closed, or, over a device's link,
which never closes, the link drained by its framing or reset -- and a
status is taken for an error only after (the coordinator, 2026-12-24;
roadmap M3.261 for the rest of `atomos-http`'s strictness). Over a
device's link an answer whose end its framing cannot know is the same
refusal (`Unframed::Unended`), the link reset. The refusal holds for
devices too (the coordinator, 2026-12-24): no recording of a device's
answers holds both fields -- the one recording, the LiDE 400's
capabilities, is a body without its head -- and sane-airscan 0.99.35, the
eSCL client of Linux, reads answers with http_parser 2.9.4 never set
lenient, which refuses `Transfer-Encoding` beside `Content-Length`, so a
scanner that sent both scans with neither; it takes `chunked` in
HTTP/1.0, which atomos refuses, as no device of atomos's tests sends. The strict closure stays the
constructor's (decision 0261): a client trusting only a pinned
certificate or the internal authority takes no end without
`close_notify`. Every client names the system, `atomos/<version>`, as its
user agent; a request names its program by its own header. It is held by
construction: the owner table (`ci/owners.tsv`, decision 0259 §14) bans
`ureq` and `ureq-proto` in every crate but `atomos-https` (a wrapper, as
`zeroize` is `atomos-secret`'s), so that no other crate can make an agent
of `ureq`'s own -- one that reads its socket bare, takes a proxy from the
environment or speaks TLS outside this crate -- and grants `ureq`'s
refused functions and types to `atomos-https`'s own files alone.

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
standing exception `policy.rs` defines, `test`, `audit` or `non-security`.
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

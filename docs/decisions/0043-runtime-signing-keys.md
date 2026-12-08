# 0043 — The keys atomos trusts a runtime's release by

**Date:** 2026-10-29 · **Status:** withdrawn on 2026-12-08 with the apps
module (F12): atomos builds no app on a runtime of its own any more, and
carries none of these keys; the record stays as what was decided then ·
**Paragraphs:** §12, §13, §14 · Q-168, Q-206, Q-212, Q-283

## Context

An app is built and run on a runtime atomos fetches -- Bun, Node, Rust's
toolchain -- from its project, not from Debian, whose versions are too old
for them (Q-206, Q-212). What comes from the internet is trusted only once a
key atomos already holds is shown to have signed it (§13), as the archive's
packages are. Q-168 decided **each runtime's signing key fingerprint is fixed
in atomos and recorded here, changed only by a commit that says why; a key
change stops the build.**

## Decision

| Runtime | Signed | Key | Fingerprint |
| --- | --- | --- | --- |
| Bun | `SHASUMS256.txt.asc` of each release, clear-signed; the archive `bun-linux-x64.zip` held to the SHA-256 it names | "Robobun <robobun@oven.sh>", Ed25519, as keys.openpgp.org serves it for that verified address (2023-01-25) | `F3DC C08A 8572 C074 9B3E 1888 8EAB 4D40 A7B2 2B59` |
| Node | `SHASUMS256.txt.asc` of each release, clear-signed by whichever of its releasers made it; the archive `node-v<version>-linux-x64.tar.xz` held to the SHA-256 it names | The keys of the releasers Node's README lists as releasing now, as the project's `nodejs/release-keys` repository keeps them, one file each | `108F 52B4 8DB5 7BB0 CC43 9B29 97B0 1419 BD92 F80A`, `5BE8 A3F6 C8A5 C01D 106C 0AD8 20B1 A390 B168 D356`, `655F 3B5C 1FB3 FA8D 1A0C A6BD E4A7 D232 B936 D2FD`, `890C 08DB 8579 162F EE0D F9DB 8BEA B4DF CF55 5EF4`, `A363 A499 291C BBC9 40DD 62E4 1F10 027A F002 F8B0`, `C82F A3AE 1CBE DC6B E46B 9360 C43C EC45 C17A B93C`, `CC68 F5A3 106F F448 322E 48ED 27F5 E38D 5B0A 215F`, `DD79 2F59 73C6 DE52 C432 CBDA C77A BFA0 0DDB F2B7` |
| Rust | `channel-rust-<version>.toml.asc`, a detached signature over the release's manifest, which names each component's archive and its SHA-256; `rustc`, `cargo` and `rust-std` for `x86_64-unknown-linux-gnu`, fetched from `static.rust-lang.org` alone and held to those, are the toolchain | "Rust Language (Tag and Release Signing Key)", RSA 4096, as `static.rust-lang.org/rust-key.gpg.ascii` serves it; its primary signs. Its own signatures are SHA-1, which count for nothing, so it is **anchored by its fingerprint** (Q-283) | `108F 6620 5EAE B0AA A8DD 5E1C 85AB 96E6 FA1B E5FE` |

- **The key file is in the source**, `crates/atomos-engine/keys/<runtime>.asc`
  -- a project of several releasers, `keys/<runtime>/<fingerprint>.asc`, one
  each -- as the project publishes it, and **the fingerprint beside it in the
  code**:
  a signature counts only where the key that made it is that one. A key file
  replaced by another that also verifies is a change the fingerprint test
  catches, and a release signed by another key is refused, naming both.
- **Verified by atomos's own OpenPGP reading** -- the archive's (Q-083),
  OpenSSL's Ed25519 and RSA -- before a byte of the release is used.
- **The newest is today's**: Rust's stable manifest says the day it was
  made, under its signature, and one more than ninety days old -- a release
  comes every six weeks -- is refused, as an old release served as the
  newest would otherwise be pinned on a genuine signature.
- **Pinned in the lock file** once fetched: the version and the digest of
  the archive -- for Rust, of the manifest, which holds the components'
  digests (Q-168); a pin whose release was replaced since is refused
  before the archive is fetched again.

## The alternatives

- **The key fetched with the release**, from the project's own page: trusting
  a signature by whatever key the same server hands over proves only that
  the server is consistent. Ruled out by Q-168.
- **Only the checksum, over HTTPS**: TLS says who served the file, not who
  made it; a release replaced on the server would be taken.

## What it costs

A project that rotates its key stops every build until a commit here takes the
new one, saying why -- for Node, a releaser who joins it, until a commit takes
theirs. That is the point (Q-168): the moment a key changes is the
moment somebody should look.

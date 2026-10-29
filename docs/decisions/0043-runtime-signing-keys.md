# 0043 — The keys atomos trusts a runtime's release by

**Date:** 2026-10-29 · **Status:** accepted, being built — Bun's key carried
and held to its fingerprint; Node's and Rust's follow with them ·
**Paragraphs:** §12, §13, §14 · Q-168, Q-206, Q-212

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

- **The key file is in the source**, `crates/atomos-engine/keys/<runtime>.asc`,
  as the project publishes it, and **the fingerprint beside it in the code**:
  a signature counts only where the key that made it is that one. A key file
  replaced by another that also verifies is a change the fingerprint test
  catches, and a release signed by another key is refused, naming both.
- **Verified by atomos's own OpenPGP reading** -- the archive's (Q-083),
  OpenSSL's Ed25519 and RSA -- before a byte of the release is used.
- **Pinned in the lock file** once fetched: the version and the digest of
  the archive (Q-168); a pin whose release was replaced since is refused
  before the archive is fetched again.

## The alternatives

- **The key fetched with the release**, from the project's own page: trusting
  a signature by whatever key the same server hands over proves only that
  the server is consistent. Ruled out by Q-168.
- **Only the checksum, over HTTPS**: TLS says who served the file, not who
  made it; a release replaced on the server would be taken.

## What it costs

A project that rotates its key stops every build until a commit here takes the
new one, saying why. That is the point (Q-168): the moment a key changes is the
moment somebody should look.

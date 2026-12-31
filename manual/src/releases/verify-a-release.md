---
type: how-to
area: security
---

# Verify a release

Check a release against the hybrid release key and its fingerprints before
you install it. A release carries two signatures of its list of sums, one by
the key's Ed25519 half and one by its ML-DSA-87 half, and it is a release
only where both hold.

## Before you begin

- Every file of the release, from the download page.
- The release key's fingerprints, from the project's repository, where
  `docs/releases.md` lists them in its section on the release key, rather
  than from the download page: the page is plain HTTP, and the
  fingerprints are what make that harmless.

## Check the release

These are the steps the project's page of releases gives, as it gives them:

{{#release checks}}

## Verify

Every preceding step printed what it says it must: then the files are the
release the project signed, and you install it with
`sudo apt install ./atomos_<version>_amd64.deb`.

## Related

- [Post-quantum cryptography](../foundations/cryptography/post-quantum.md)
  -- why the release key has two halves
- [Digital signatures](../foundations/cryptography/signatures.md) -- what a
  signature proves
- [Release notes](release-notes.md)

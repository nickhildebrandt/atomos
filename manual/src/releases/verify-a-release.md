---
type: how-to
area: security
---

# Verify a release

Check a release against the release key and its fingerprint before you
install it. The release key is a composite of an ML-DSA-87 and an ECDSA
P-384 half, and a release is one only where its signatures hold by both.

## Before you begin

- Every file of the release, from the download page.
- The release key's fingerprint, from the project's repository, where
  `docs/releases.md` gives it in its section on the release key, rather
  than from the download page: the page is plain HTTP, and the
  fingerprint is what makes that harmless.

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

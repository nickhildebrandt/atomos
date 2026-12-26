# 0391 -- An organisation's authority, held to the project's domain by a cross-certified anchor

**Date:** 2026-12-25 · **Status:** proposed 2026-12-25 (projectroots), for
the coordinator's intake; amended 2026-12-26 after its review (the
coordinator's rulings 1 to 8) · **Paragraphs:** §3 (cryptography's one crate),
§11b (the surface is curated) · roadmap M18.50 · the owner's
D-20261223-0652-4 and D-20261224-1413-11,
[Q-568](../QUESTIONS.md#settled), decisions
[0040](0040-openssl-everywhere.md),
[0074](0074-the-cryptography-crate.md),
[0261](0261-atomos-openssl-the-one-openssl-boundary.md),
[0282](0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md),
[0346](0346-certificate-profiles-one-encoder-the-profile-chosen-by-purpose.md)

## Context

A project may name its organisation's own certificate authorities, which
every machine of it is to trust (the owner, 2026-12-23, D-20261223-0652-4)
-- for the project's own domain alone, whatever the certificate's own name
constraints say or leave out (D-20261224-1413-11). An organisation's own
root rarely carries name constraints; many are made with none. atomos
cannot add a constraint to a certificate it did not sign, and a verifier
reads only the constraints of the certificates on the chain it built.

Debian's Chromium (156) verifies by Chrome's own root store and the
person's NSS database and reads no file of `/etc/ssl`; it takes a trusted
authority with constraints of the administrator's by its managed policy
`CACertificatesWithConstraints` (`permitted_dns_names`). OpenSSL 3.5,
GnuTLS 3.8, NSS 3.110, Go and webpki apply the name constraints of every
certificate on a chain, the trust anchor's included where it carries them
(measured on 2026-12-25 for the first three; by their sources for the
rest). GnuTLS -- and NSS through p11-kit -- take the first trusted
certificate on the way up as the anchor: given the bundle, that is the
cross-certificate, whose own constraints are then all that holds a chain.
Java does not apply the constraints a certificate of its keystore carries:
measured on 2026-12-26 (OpenJDK 21.0.13 and `ca-certificates-java`
20240118, Debian 13), it takes the cross-certificate as a root and accepts
a server outside the domain.

atomos's own fetches -- updates, feeds, ACME -- validate against the public
roots alone and never a customer's (Q-568).

## Decision

1. **Read once, refused with a sentence.** `authorities` in the project
   file, each the certificate in PEM, is read by `atomos-pki`'s reader of
   an organisation's authority (`atomos_pki::organisation`), through
   OpenSSL alone (0040): one certificate, no private key beside it, an
   authority (`X509_check_ca`), not ended, its key of 128 bits of security
   at least (the cryptography policy's floor, NIST SP 800-57; whether an
   organisation's own authority keeps that floor or takes 112 bits, which
   admits RSA-2048, awaits the owner's answer -- pr-1 -- and 128 stands
   until then). A project that names one has a `domain`, which it counts
   for. The plan says each one's name, SHA-256 fingerprint, end and the
   names it counts for, and that the organisation can read their encrypted
   traffic.
2. **Held to the domain by an anchor of atomos's own** (RFC 4158 1.5.1):
   the first build that needs it makes a self-signed constraint anchor
   that permits the domain alone, issues under it a cross-certificate of
   the authority's own subject, key, key identifier and path length, and
   drops the anchor's key. The cross-certificate always carries the
   domain's subtree itself -- intersected with the authority's own
   permitted subtrees where those are narrower, everything the authority
   excludes kept (`atomos_pki::domain::ProjectDomain::held`) -- so that a
   verifier that stops at it holds the chain there too; an authority whose
   own constraints leave nothing of the domain is refused at `validate`. The two are kept
   beside the project's keys, `authorities/<stem>.<domain>.pem`, made once,
   read back and held to the authority and domain at every build, so that
   every build of every machine ships the same two; the pair read back is
   held to the authority, the domain and the name constraints the profiles
   write, and refused otherwise. The authority itself is never laid among
   the roots.
3. **The people trust it, atomos never.** The trust module lays the
   anchor and the cross-certificate among the machine's own roots and
   writes the people's bundle and links with them; on every image it
   writes atomos's own store, `/etc/atomos/roots.pem`, of the same roots
   without them. `atomos_cryptography::tls::trust` takes that store alone
   on an atomos machine -- by the program being atomos's, not by a flag --
   and Unbound's DNS over TLS is given it too. Java's keystore never gets
   the pair: Java would trust the authority for every name.
4. **The browser by its policy**: where the image carries Chromium and the
   project has a domain, `/etc/chromium/policies/managed/atomos-authorities.json`
   names the instance's root and every authority under
   `CACertificatesWithConstraints`, each with the names it counts for (point
   2) permitted and no address permitted (`0.0.0.0/32`, `::/128`): a constraint of
   names alone leaves a certificate for an address unconstrained.
5. **Containers and development environments by one way, to come**: the
   machine's own roots, `/usr/local/share/ca-certificates`, bound
   read-only at `/run/atomos/trust-anchors/`, each a PEM file of one
   certificate, taken into the container's own store by its
   distribution's tools and never into a Java keystore -- roadmap M18.53,
   its own row with its owners and its claim. Until it is built, no
   container gets the authority.

## Consequences

- A verifier that ignores the constraints of the certificate it takes as
  its anchor would take the authority for every name. Of those measured,
  Java alone does: the pair stays out of its keystore -- an image with
  `ca-certificates-java`'s hook is refused by the trust module, and nothing
  else writes the keystore -- and the plan and the manual say so.
- The anchor's key is gone: a second pair for the same authority and
  domain is a new pair, which every machine ships after its next build. A
  pair kept is refused, naming its file, where it is not the authority's
  and domain's.
- The organisation can read the encrypted traffic of the names it counts
  for on these machines, and of no other names. The plan says so; the
  warning `authority-ending` names it sixty days before it ends, as the
  claim `trust:authority_lasts` fails then on the machine; the sentence on
  the Settings page is roadmap M22.438, with the block that builds that
  page.

# 0391 -- An organisation's authority, held to the project's domain by a cross-certified anchor

**Date:** 2026-12-25 · **Status:** proposed 2026-12-25 (projectroots), for
the coordinator's intake; amended 2026-12-26 after its review (the
coordinator's rulings 1 to 8); amended 2027-01-01 (projectroots2: every form
of name a constraint holds, and what none holds) · **Paragraphs:** §3
(cryptography's one crate), §11b (the surface is curated) · roadmap M18.50 ·
the owner's D-20261223-0652-4 and D-20261224-1413-11,
[Q-568](../QUESTIONS.md#settled), decisions
[0040](0040-openssl-everywhere.md), [0074](0074-the-cryptography-crate.md),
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
  for on these machines, and, in every form of name a constraint holds, of
  no other names; what no constraint holds -- a common name without a dot
  in OpenSSL's programs, the subject's own name, an SRV-ID or another
  `otherName`, a URI or an `SmtpUTF8Mailbox` in GnuTLS's -- the amendment
  of 2027-01-01 names. The plan says so; the warning `authority-ending`
  names it sixty days before it ends, as the claim `trust:authority_lasts`
  fails then on the machine; the sentence on the Settings page is roadmap
  M22.438, with the block that builds that page.

## Amendment (2027-01-01, block projectroots2): every form of name a constraint holds, and what none holds

A constraint holds only the forms of name it lists (RFC 5280, 4.2.1.10;
RFC 9525, 7.6), and the pair listed DNS names, the one host of a URI and
no address: OpenSSL took a mailbox outside the domain, and refused a URI
of a host below it that the DNS subtree permits (norms-r31, 2026-12-31).
The anchor and the cross-certificate now permit the domain in every form
of name OpenSSL 3.5 or GnuTLS 3.8 holds to a subtree, each the same set of
names: its DNS subtree; the hosts of URIs and of mailboxes (`rfc822Name`)
at the domain and below it, each written as the domain and, with a leading
dot, the hosts below it; and no address. The authority's own constraints
narrow each form apart (`atomos_pki::domain::ProjectDomain::held`); one of
its own subtrees that a verifier matches no name under -- a maximum or a
minimum other than nought (OpenSSL's `nc_minmax_valid`: a minimum of
nought is matched as if left out, which a subtree of it holds alike; GnuTLS
reads neither), a host written with a final dot, an empty URI or mailbox
-- holds nothing in common. `atomos-pki` writes the constraint of every
certificate its profiles issue, and the encoder carries it as given; the
project's own root keeps decision 0346's, a URI of its one host, the
SPIFFE trust domain.

Measured form by form on 2027-01-01 (OpenSSL 3.5.10, GnuTLS 3.8.9; the
tables are `atomos-pki`'s tests of the pair, `tests/organisation.rs`):

- **Held by both:** DNS names; a common name with a dot written as a host's
  name where no DNS name stands beside it; addresses; a mailbox in the
  alternative names and in the subject's `emailAddress`. Not every common
  name with a dot: one with no alternative name beside it and written as a
  wildcard, `CN=*.evil.com`, is taken below the pair by OpenSSL 3.5.10 and
  curl 8.14.1 and refused by GnuTLS (attentionlanes, 2027-01-02).
- **Held by OpenSSL alone:** a URI's host; an `SmtpUTF8Mailbox`, which it
  holds to the mailbox subtrees (RFC 8398, 6). GnuTLS holds neither to any
  subtree.
- **Held by GnuTLS alone:** a common name without a dot (`CN=intranet`),
  which GnuTLS holds to the DNS subtree and OpenSSL takes for a host's
  name unconstrained where no DNS name stands beside it. Whether a program
  takes a common name for a host's name at all is its own call to OpenSSL
  (`X509_CHECK_FLAG_NEVER_CHECK_SUBJECT`): no command of OpenSSL's
  configuration file sets it (SSL_CONF_cmd(3); libssl 3.5.10 knows
  `VerifyMode`, `VerifyCAFile`, `VerifyCAPath`, `VerifyCAStore` and no
  other of verification), so no configuration of the machine's closes it.
- **Held by neither:** the subject's own name (`directoryName`), which a
  subtree could hold only by naming the organisation's own naming of its
  people and machines, refusing every other subject; an SRV-ID, which a
  subtree of its own (RFC 4985) makes OpenSSL refuse within the domain too,
  as a form it does not support; and every other `otherName`, XMPP's
  `XmppAddr` among them. A program that trusts a certificate by one of
  these trusts the authority's for whatever it names, as Java does for
  every name.
- **Refused within:** GnuTLS refuses a certificate whose common name is no
  name of the domain and that carries no DNS name -- a person's, for mail
  -- holding that common name to the DNS subtree; OpenSSL refuses a URI of
  no host (`urn:`, `mailto:`) under any URI subtree, as the pair before
  did; and webpki, by its source (rustls-webpki 0.103, `subject_name`),
  refuses every certificate that carries a URI or a mailbox under a
  subtree of that form, which it does not support -- a certificate with a
  mailbox among its names included, where the pair before held no mailbox.

The plan and the trust module's page say each. What a constraint cannot
hold is no refusal: a name without a dot is no name of the project's
domain, and the authority's certificates are the organisation's.

## Amendment (2027-01-02, the coordinator's ruling of 07:51): refused until the gap is closed

`atomos validate` and `atomos build` refuse a project that names
`authorities`, at the first one's line, with one sentence: a program that
checks a certificate by OpenSSL, curl among them, would accept a name
outside the project's domain below this authority, so it is not trusted
until that is closed (272a52b452d3; open row d7e2dca92a). No image carries
an organisation's authority meanwhile; reading the project still reads and
judges each as above, and 00-organisationname takes the refusal out.

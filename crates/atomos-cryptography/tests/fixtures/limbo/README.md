# x509-limbo, the cases `certificate::verify` answers

`limbo-subset.json` holds 55 test cases of C2SP's x509-limbo, a suite of
X.509 path validation cases with their expected verdicts, for the
differential test `tests/certificate.rs` (REQ-CRYPTO-264).

- **Source:** `limbo.json` of <https://github.com/C2SP/x509-limbo> at
  commit `815c1fbd1e84768bfb7d4b830f358a3e234a0901` (the repository's
  `HEAD` on 2026-12-27), fetched from
  <https://raw.githubusercontent.com/C2SP/x509-limbo/815c1fbd1e84768bfb7d4b830f358a3e234a0901/limbo.json>
  on 2026-12-27: 9,810 cases, SHA-256
  `5251fb2c621b3d3e46fb2ed618ee4a93097751479eb2d234306d487d99fac540`.
- **Licence:** Apache-2.0, as x509-limbo's `LICENSE` says; its text is
  `LICENSES/Apache-2.0.txt` of this repository. x509-limbo has no
  `NOTICE` file.
- **Form:** each case object is as limbo writes it, in limbo's order,
  but for its `peer_certificate_key`, the leaf's private key, which a
  verification never reads: it is written `null`, as limbo's schema
  allows, so that the repository holds no private key, as its secrets
  scan asks. Under limbo's own top level (`version`, `testcases`),
  written as limbo writes its file: JSON indented by two spaces, a line
  feed at the end. The cases taken hold ASCII alone.
- **Counts:** 55 cases, 21 whose verdict is `SUCCESS` and 34 `FAILURE`:
  8 of `pathlen::`, 38 of `rfc5280::nc::` and 9 of `rfc5280::validity::`.
- **Pin:** `SHA256SUMS` beside it; the test checks it before it reads a
  case.

## The selection rule

`atomos_cryptography::certificate::verify` checks a chain's signatures,
its times, `basicConstraints`, path lengths and name constraints, at
OpenSSL's security level 2, to the anchors the caller names; it asks no
purpose of the leaf, no peer name, and no system store. A case is taken
where its verdict rests on that alone -- every one of these holds:

1. its `id` begins with `pathlen::`, `rfc5280::nc::` or
   `rfc5280::validity::`: the namespaces of path lengths, name
   constraints and validity periods;
2. its `validation_kind` is `SERVER` or `CLIENT`;
3. its `extended_key_usage`, `key_usage`, `signature_algorithms` and
   `crls` are empty, and its `max_chain_depth` is `null`;
4. its `features` name nothing but `name-constraint-dn` (none of
   `pedantic-*`, `has-crl`, `has-mldsa`, `max-chain-depth`,
   `has-policy-constraints`, `denial-of-service`,
   `rfc5280-incompatible-with-webpki`);
5. its `validation_time` is `null` or a whole second;
6. its `expected_peer_name` is `null`, or the leaf's `subjectAltName`
   holds it exactly -- a `dNSName` of the same text, ASCII case aside, or
   an `iPAddress` of the same address -- so that the peer name a limbo
   harness asks cannot change the verdict;
7. no certificate of the case (the leaf, an intermediate, a root) has an
   `extendedKeyUsage` without the validation kind's purpose (`serverAuth`
   for `SERVER`, `clientAuth` for `CLIENT`), so that the purpose a limbo
   harness asks cannot change it either.

Rules 1 to 5 are read from the case; rules 6 and 7 from its certificates,
as `openssl x509 -noout -ext subjectAltName` and `-ext extendedKeyUsage`
(OpenSSL 3.5.10) print them. The test holds rules 1 to 5 of every case
again. Every certificate of a case validated now (`validation_time` `null`)
is valid until 2969.

## How it was made

With Python 3.13 (`python3 -I`), outside the repository: `limbo.json` read
with `json.load`; the cases kept, in their order, for which rules 1 to 7
hold; each kept case's `peer_certificate_key` set to `None`; the result
written with `json.dump(..., indent=2, ensure_ascii=False)` and a line
feed -- which writes `limbo.json` itself byte for byte from its own
reading, so each case is limbo's text but for that member. No
program is kept: the rule above makes the same file again from the same
`limbo.json`.

## Where OpenSSL's verdict is not limbo's

Seven cases, named in the test with OpenSSL's documented behaviour that
explains each, which the test holds to disagree so that the list cannot
outlive the disagreement. Four fail open, OpenSSL accepting a chain
limbo refuses: `rfc5280::nc::not-allowed-in-ee-noncritical`,
`rfc5280::nc::not-allowed-in-ee-critical`,
`rfc5280::nc::nc-permits-invalid-dns-san` and
`rfc5280::nc::invalid-dnsname-leading-period`. Three fail closed,
OpenSSL refusing a chain limbo accepts:
`rfc5280::validity::notafter-exact`,
`rfc5280::nc::nc-forbids-alternate-chain-ica` and
`rfc5280::nc::nc-forbids-same-chain-ica`.

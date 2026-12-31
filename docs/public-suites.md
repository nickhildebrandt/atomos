# Public test collections

Every official or commonly recognised public collection of cases or
vectors for something atomos's own code parses, speaks, signs, compresses
or draws, and whether atomos runs it ([decision 0442](decisions/0442-public-test-collections-pinned-laid-and-watched.md);
the owner, D-20261229-1109). A collection atomos runs is a row of
`crates/atomos-suites/data/suites.tsv`: pinned at a version by its
archive's SHA-256 and size, laid before the tests by
`cargo xtask setup corpora` and read by them offline, and read daily by the
upstream watch for a newer version, which it tries and proposes with its
tests' verdict. This page is the list of all of them, run or not; the
table holds those that run.

**How to read the versions.** A row of the table names the version it is
pinned at and its digest, measured. The other versions below are the
newest this page's authors knew on 2026-12-29 without reading the
publishers' pages (the lane that wrote it had no web access); each is read
by the watch from its first day as a row, and a row's version is the one
that counts.

**Terms.** "Redistributable" means the terms let atomos commit the files to
its repository; a collection that is not is fetched where a gate reads it
and never committed. A collection behind an account, a payment, or terms
somebody must accept or ask leave for is listed and not fetched: the owner
is asked first.

**Order.** The rows are grouped in the order of what they protect --
cryptography and certificates, network protocols, documents and data
formats, media, the platform -- which is also the order the follow-up
blocks take them in (`brief` names each block's brief).

## Cryptography and certificates

| Collection | Publisher | Terms | Version known | What of ours it judges | Run today | What it would find | Brief |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Project Wycheproof | C2SP (formerly Google) | Apache-2.0, redistributable | the repository's default branch; its vectors in `testvectors_v1/` | `atomos-cryptography` (AEADs, ECDSA, EdDSA, X25519, ML-KEM, ML-DSA, HKDF, RSA where present), `atomos-openssl` | three AES-SIV-CMAC cases written inline in `atomos-cryptography/src/nts.rs` | edge cases of signature malleability, invalid curve points, nonce and tag lengths, DER laxity in every primitive atomos wraps | `suitewycheproof` |
| NIST CAVP known-answer vectors | NIST CMVP | US government work, public domain | the "Cryptographic Algorithm Validation Program" response files per algorithm | `atomos-cryptography` (SHA-2, SHA-3, AES modes, HMAC, KDFs, DRBG) | none | a digest or mode wrong on lengths the tests do not try (bit-length messages, AES-GCM's IV lengths) | `suiteacvp` |
| NIST ACVP server's sample vectors (`usnistgov/ACVP-Server`, `gen-val/json-files`) | NIST | public domain | the repository's default branch | `atomos-cryptography` (ML-KEM, ML-DSA, SLH-DSA, the FIPS 203/204/205 algorithms beside the classical ones) | none | the post-quantum algorithms against their standard's own vectors (decision 0261's hybrids) | `suiteacvp` |
| x509-limbo | C2SP (Trail of Bits) | Apache-2.0 | the repository's `limbo.json`, its default branch | `atomos-identity`, `atomos-signer`, `atomos-device-signer`, every chain atomos builds or checks | none | path building and RFC 5280 / CA/B Forum profile checks: name constraints, critical extensions, validity, key usage | `suitex509` |
| NIST PKITS (Public Key Interoperability Test Suite) | NIST | public domain | version 1.0.1 | the same path validation | none | the 200-odd path validation cases RFC 5280 implementations are judged by | `suitex509` |
| BetterTLS | Netflix | Apache-2.0 | the repository's default branch | atomos's TLS client's name constraints and path building (`atomos-https` on `atomos-openssl`) | none | name-constraint and path-building faults a TLS client meets on the Internet | `suitex509` |
| RFC printed vectors (RFC 8032, 7748, 5869, 8439, 9001, 8452, 6979, 9180) | IETF | the IETF Trust's licence, code components BSD | each RFC as published | `atomos-cryptography`, `atomos-openssl`, `atomos-quic` | yes, each inline or as fixtures (`tests/fixtures/rfc9001`, `hpke-pq`) | -- (run; a vector from an erratum is the only change, which the watch cannot see: an RFC is never re-issued) | -- |

## Network protocols

| Collection | Publisher | Terms | Version known | What of ours it judges | Run today | What it would find | Brief |
| --- | --- | --- | --- | --- | --- | --- | --- |
| h2spec | Moto Ishizawa | MIT | 2.6.0 | `atomos-http`'s HTTP/2 (adopted from h2), where a server of atomos's serves it | none | the requirements of RFC 9113 and 7541 a server is held to -- frames, streams, flow control, the errors it must send -- by a program that drives a server over the network, not a corpus | listed |
| hpack-test-case | the http2jp project | MIT | commit d1a9b403, as h2 carries it | `atomos-http`'s HPACK (adopted from h2) | yes, the 382 stories h2 tests, converted to lines and committed (`tests/fixtures/hpack/`), every gate; no row, not watched | a newer commit's stories | `suiterows` |
| h3spec | Kazu Yamamoto | BSD-3-Clause | the repository's default branch | `atomos-quic` (adopted from quinn-proto) with HTTP/3 where atomos serves it | none | QUIC and HTTP/3 framing and error codes a server must send | `suitequic` |
| QUIC Interop Runner | the QUIC working group's implementers (Marten Seemann) | Apache-2.0 | the repository's default branch | `atomos-quic` | none | handshake, retry, resumption, 0-RTT, key update and migration against other implementations: a run of containers, not a corpus -- needs the runner's network simulator on a build VM | `suitequic` |
| TLS-Anvil | the Ruhr University Bochum's TLS-Attacker team | Apache-2.0 | 1.x | atomos's TLS servers and clients (`atomos-https`, `atomos-openssl`) | none | RFC 8446 and 5246 requirements tested by combinatorial handshakes; needs a JVM on a build VM, which `ci/host-setup.sh` does not carry | `suitetls` |
| tlsfuzzer | Hubert Kario (Red Hat) | LGPL-2.1 | the repository's default branch | the same | none | the same field, script by script | `suitetls` |
| CUPS ipptool's standard tests (`ipp-1.1.test` and others) | OpenPrinting | Apache-2.0 | as Debian's `cups-ipp-utils` installs them | `atomos-ipp`, `atomos-printd` | yes, an oracle test of the mechanism stage (`atomos-printd/tests/ipptool.rs`), unpinned | -- (run; its version is Debian's, which the oracle lock pins) | -- |
| ippsample's IPP Everywhere tests | the Printer Working Group | Apache-2.0 | the repository's default branch | `atomos-printd` | `ipp-everywhere.test` left out of the oracle run | the IPP Everywhere attributes and operations a printer of the self-certification is held to | `suiteipp` |
| DNS: RFC 1035 and 8945 examples; no official corpus | IETF | IETF Trust | -- | `atomos-dns` | inline | -- | -- |
| OCI distribution-spec conformance | the Open Container Initiative | Apache-2.0 | the conformance suite of distribution-spec 1.1 | `atomos-oci` as a client (the suite judges a registry: it applies where atomos serves one) | none | -- until atomos serves a registry; the image-spec's schema examples judge `atomos-oci`'s reading of manifests and indexes | `suiteoci` |

## Documents and data formats

| Collection | Publisher | Terms | Version known | What of ours it judges | Run today | What it would find | Brief |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **W3C XML Conformance Test Suite** | the W3C XML Core Working Group; cases by James Clark, Sun, OASIS, IBM, Fuji Xerox, the University of Edinburgh | the W3C's over the whole; Edinburgh's cases redistributable, the others not | 20130923 (`xmlts20130923.tar.gz`, 641,522 bytes) | `atomos-xml` | **a row of the table** (`w3c-xml`): the whole release in stage 3 and in stage 2 where `atomos-xml` is reached (`tests/w3c_suite.rs`); the Edinburgh cases in every gate (`tests/conformance.rs`) | found on its first run (2026-12-29), of 2,585 cases: a document of version 1.7 refused where XML 1.0's fifth edition reads every 1.x as 1.0 -- mended; one invalid case refused for its root element's type, a validity constraint a processor may report (section 1.2) -- stands; 584 cases judge another processor (other editions, XML 1.1) and are counted, not judged. Each ending's count in `tests/w3c_suite.rs` | publicsuites |
| W3C XML Signature and Canonical XML test cases | W3C | W3C Software and Document Licence | the interoperability reports' files (2002, 2008, 2013) | `atomos-xml`'s exclusive canonicalisation (`canonical`) and `atomos-trusted-list`'s enveloped `XAdES` signatures on it | three outputs of the exclusive canonicalisation case `merlin-exc-c14n-one` (the working group's archive of 2002-01-14) and the Recommendation's section 2.2 examples committed in `atomos-xml`'s `tests/fixtures/canonical/` (`tests/canonical.rs`), by hand, no row of the table and not watched | the other exclusive canonicalisation and signature interoperability cases: transforms, `InclusiveNamespaces`, enveloped signatures as other implementations made them | `suitexmldsig` |
| W3C SVG test suite / resvg's tests | W3C; the resvg project | W3C; MIT | SVG 1.1 second edition's suite; resvg's repository | atomos writes SVG (`atomos-diagram`) and reads a subset in OpenRaster (`atomos-openraster`); no SVG renderer of atomos's | none | -- until atomos draws SVG | listed |
| CSS and web-platform-tests | W3C and WHATWG | BSD-3-Clause | the repository's default branch | none: atomos has no CSS parser, HTML parser or URL parser of the WHATWG standard | none | -- | listed |
| WHATWG URL's `urltestdata.json` (in web-platform-tests) | WHATWG | BSD-3-Clause | web-platform-tests' default branch | `atomos-uri` where it reads what a browser would (`atomos-http-agent`) -- atomos reads RFC 3986, not the WHATWG URL | none | the differences between RFC 3986 and the WHATWG parser that a URL from a page meets | `suiteuri` |
| JSONTestSuite | Nicolas Seriot | MIT | commit 1ef36fa0 | `atomos-json` | yes, `test_parsing/` whole, committed with its digest (`tests/json_test_suite.rs`), every gate; no row, not watched | a newer commit's cases | `suiterows` |
| JSON Schema Test Suite | the JSON Schema organisation | MIT | tag Test-JSON-Schema-Acceptance-1.041 | `atomos-cyclonedx`'s checker | yes, the 2020-12 keywords it uses, committed (`tests/suite.rs`); no row | a newer tag's cases | `suiterows` |
| JSONPath Compliance Test Suite | the IETF JSONPath working group | BSD-2-Clause | commit 9c3681e0 | `atomos-jsonpath` | yes, all 753 cases committed (`tests/compliance.rs`); no row | a newer commit's cases | `suiterows` |
| RFC 8785 test data (cyberphone's `json-canonicalization`) | Anders Rundgren | Apache-2.0 | commit 32a48195 | `atomos-json`'s canonical form | four of six cases committed (`tests/canonical.rs`) | the other two, and a newer commit's | `suiterows` |
| yaml-test-suite | the YAML project | MIT | its `data-` tags | `atomos-yaml` | none (the corpus test compares against serde-saphyr's readings) | the YAML 1.2 cases every parser is judged by: flow and block scalars, anchors, tags, the errors | `suiteyaml` |
| toml-test | the TOML project (BurntSushi's, now toml-lang) | MIT | its tags (1.x) | none of atomos's: TOML is read by the foreign `toml` crate in the tools only (decision 0437) | none | -- | listed |
| CommonMark spec tests | the CommonMark project | CC-BY-SA 4.0 (the spec), BSD-2 (the tests' code) | 0.31.2 | none of atomos's: Markdown is read by `pulldown-cmark` in the manual's build | none | -- | listed |
| Unicode's test files (NormalizationTest, GraphemeBreakTest, WordBreakTest, LineBreakTest, BidiTest, BidiCharacterTest, IdnaTestV2) | the Unicode Consortium | the Unicode licence v3, redistributable | the files of the release the tables are generated from (18.0.0) | `atomos-terminal-text`'s widths and breaks, `atomos-matching`'s folding, `atomos-font`'s shaping where it segments | none: only the UCD's data files, each held to its digest | the break and normalisation rules atomos implements, case by case | `suiteunicode` |
| CLDR's test data | the Unicode Consortium | the Unicode licence v3 | release 48 | `atomos-desktop-testkit` reads its plural rules | its plural rules (`data/cldr/plurals.xml`), not its tests | the plural forms' samples of each locale | `suiteunicode` |
| CBOR test vectors (`cbor/test-vectors`) | the CBOR working group's implementers | Apache-2.0-style, redistributable | the repository's default branch | `atomos-cbor` | RFC 8949's Appendix A inline | the same appendix, and the cases decoders disagree on | `suiterows` |
| protobuf conformance | Google | BSD-3-Clause | the protobuf repository's `conformance/` | `atomos-protobuf` | none | proto3 binary and JSON edge cases -- its runner speaks a protocol of its own to a testee program, which atomos would build | `suiteprotobuf` |
| PDF: the veraPDF corpus, Isartor, pdf.js, PDFBox, PDFium, hayro, the PDF Association's PDF 2.0 examples, pdf-differences and SafeDocs files, GovDocs1, Bochum's attack files, the ECI's Altona pages | see `crates/atomos-pdf-lab/data/sources.tsv` | per source, `terms.tsv` | per source, pinned | `atomos-pdf-syntax`, `-font`, `-image` | yes, through the PDF lab's own table and store (decision 0254 section 8) | -- (run) | -- |
| The Ghent Workgroup's PDF Output Suite; the full Altona Test Suite 2.0 | the Ghent Workgroup; the bvdm | permission asked to reproduce; sold | -- | the PDF engine | **not fetched**: terms to ask leave for, a payment | -- | asked of the owner (gp-1) |
| ISO/OASIS ODF and OOXML test documents | OASIS; Ecma | each its own | -- | none: atomos reads neither | none | -- | listed |
| libarchive's test archives | libarchive | BSD-2-Clause | v3.8.12 | `atomos-archive-read` | its RAR archives, committed | the tar, cpio, ZIP and 7-Zip cases of `libarchive/test/` where atomos reads the format | `suitearchives` |
| The zlib, xz and zstd projects' test files | each project | each its own, redistributable | each its release | `atomos-archive-decoder` (gzip on the system's zlib, xz and zstd where atomos decodes them) | none | malformed and boundary streams | `suitearchives` |
| The public suffix list's `test_psl.txt` | Mozilla | MPL-2.0 | the list's repository | `atomos-publicsuffix` | Debian's installed list, not its tests | the registrable-domain cases the list's own tests give | `suiterows` |
| CRC RevEng's catalogue of parametrised CRC algorithms | Greg Cook | its own, quoted check values | -- | `atomos-crc` | the check value of "123456789", inline | the catalogue's parameters of the CRCs atomos computes, each against its check | `suiterows` |

## Media

| Collection | Publisher | Terms | Version known | What of ours it judges | Run today | What it would find | Brief |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PngSuite | Willem van Schaik | free to use and redistribute | 2017 | `atomos-png` (framing), `atomos-picture-loader` (pixels) | none (property tests) | every colour type, depth, interlace and ancillary chunk, and the corrupt files a decoder must refuse | `suitemedia` |
| The JPEG committee's conformance streams (ITU-T T.83 / ISO/IEC 10918-2) | ITU-T | ITU's terms: copying for implementation allowed, redistribution not stated | the T.83 test data | `atomos-jpeg` (on zune-jpeg) | none (Pillow's pictures) | baseline, progressive and lossless streams against their reference decodes | `suitemedia` |
| libjpeg-turbo's `testimages/` | libjpeg-turbo | BSD-3 / IJG | its releases | `atomos-jpeg` | none | the same field, as a widely used decoder's own corpus | `suitemedia` |
| JPEG 2000 conformance (ITU-T T.803) and OpenJPEG's `openjpeg-data` | ITU-T; the OpenJPEG project | ITU's terms; BSD-2 | T.803; the data repository's default branch | `atomos-jpeg2000` | hayro's generated streams | the codestreams of the conformance classes with their reference decodes | `suitemedia` |
| JBIG2 (ITU-T T.88's Annex H) and the CCITT fax test files | ITU-T | ITU's terms | -- | `atomos-jbig2`, `atomos-ccitt` | hayro's streams and Annex H.2's sequence | -- | `suitemedia` |
| AV1 Argon conformance streams; AOM's test vectors | the Alliance for Open Media | AOM's patent licence, terms to accept | -- | none of atomos's: decoding is GStreamer's | none | -- (not fetched: terms to accept) | listed |
| VP9 test vectors, Opus test vectors (RFC 8251), FLAC's test files | Google; the IETF; Xiph.Org | each redistributable | -- | none of atomos's: decoding is GStreamer's | none | -- until atomos's own media engine (decision 0399 as amended) decodes them | listed |
| OpenType test fonts (Unicode's and the HarfBuzz project's `test/shape/data`) | the HarfBuzz project | MIT and each font's own | its releases | `atomos-font` (on skrifa and harfrust) | none (faces held to their releases' digests) | shaping results against HarfBuzz's expected glyph runs | `suitefonts` |

## The platform

| Collection | Publisher | Terms | Version known | What of ours it judges | Run today | What it would find | Brief |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Wayland's own test suite, and Mir's wlcs | freedesktop.org; Canonical | MIT; GPL-3.0 | wayland 1.24; wlcs' releases | `atomos-wayland` (adopted from Smithay), the compositor | none: A-3 reads them as a model (CONTRIBUTING §5d rule 47); whether D-20261229-1109 reaches a harness of a whole compositor is asked (pq-1) | protocol behaviour of a compositor client by client | asked (pq-1) |
| The D-Bus specification's test suite (dbus' `test/`) | freedesktop.org | AFL-2.1 or GPL-2.0 | the dbus releases | `atomos-dbus`, `atomos-bus` | `dbus-daemon` as the oracle | the marshalling and validation cases of the specification | `suitedbus` |
| pjdfstest | the pjdfstest project | BSD-2-Clause | the repository's default branch | the finished system's file systems: an official public collection runs always, also against the finished system (D-20261229-2346, from D-20261229-1109) | none yet | the POSIX file-system calls' answers on the pools' datasets of an image, as a person's programs meet them | to be laid: the publicsuites lane's brief (D-20261229-2346) |
| POSIX shell suites (the Open Group's VSC, modernish's) | the Open Group; modernish | the VSC sold; modernish ISC | -- | none of atomos's: the shells are foreign (aosh is fish adopted, and fish is no POSIX shell) | none | -- | listed |
| The Kubernetes conformance tests (sonobuoy) | the CNCF | Apache-2.0 | each Kubernetes release | the cluster atomos sets up, judged on the finished system: an official public collection runs always (D-20261229-2346, from D-20261229-1109) | none yet | where the cluster an image sets up departs from the Kubernetes API's conformance | to be laid: the publicsuites lane's brief (D-20261229-2346) |
| Ceph's s3-tests | the Ceph project | MIT | its default branch | `atomos-s3` as a client (the suite judges a server) | AWS's printed SigV4 example | -- until atomos serves S3 | listed |
| OpenID and FIDO conformance suites | the OpenID Foundation; the FIDO Alliance | accounts and terms to accept | -- | `atomos-identity` (decision 0280 plans them for stage 3) | none | **not fetched**: accounts | asked (decision 0280's row) |

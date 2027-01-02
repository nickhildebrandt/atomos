# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| s3s | git+https://github.com/s3s-project/s3s | 81dccd0cef5784cb437f72ebc7ac5e773434571b | 81dccd0cef5784cb437f72ebc7ac5e773434571b | Apache-2.0 |
| s3s-sigv4 | git+https://github.com/s3s-project/s3s | 81dccd0cef5784cb437f72ebc7ac5e773434571b | 81dccd0cef5784cb437f72ebc7ac5e773434571b | Apache-2.0 |
| s3s-rfc2047 | git+https://github.com/s3s-project/s3s | 81dccd0cef5784cb437f72ebc7ac5e773434571b | 81dccd0cef5784cb437f72ebc7ac5e773434571b | Apache-2.0 |
| s3s-chunked | git+https://github.com/s3s-project/s3s | 81dccd0cef5784cb437f72ebc7ac5e773434571b | 81dccd0cef5784cb437f72ebc7ac5e773434571b | Apache-2.0 |

This crate, the S3 protocol as atomos serves it, is adopted code: the
crates **s3s**, **s3s-sigv4**, **s3s-rfc2047** and **s3s-chunked** of the
s3s repository (<https://github.com/s3s-project/s3s>) by the s3s Authors,
at commit `81dccd0cef5784cb437f72ebc7ac5e773434571b` of its `main`, taken
in, restructured and held to atomos's rules, as decision 0348 and roadmap
row M23.1 record. It reads and verifies everything of a request that needs
no input or output -- `SigV4` in a header or a presigned query, an
`aws-chunked` body pushed through a bounded decoder, `Range`, entity tags,
a request's bucket and key, a metadata value's RFC 2047 words and the five
XML bodies atomos reads -- and routes a request to the operations generated
from AWS's model by `atomos-s3-generator`, every operation atomos does not
serve refused by name.

The manifest declares the four crates as one repository's, at that commit,
in its `[package.metadata.atomos.origin]`. s3s, s3s-sigv4 and s3s-rfc2047
publish their crates on crates.io: the release nearest below the commit is
0.17.0 (tag `v0.17.0`, commit `b21ba206155fcf9697bca977297ae6bc6c7b6445`, from
which the three `.crate` files were packaged), declared as `published`
with each `.crate`'s SHA-256 -- s3s
`030a43692a1fd97bbd2c594eeaad8f5c1e452a9d29ad6a3eebce1650937c4a77`,
s3s-sigv4
`330996b9a24804b3df4ad37e62e7817968857d99cf6029c21512b6b64b97f645`,
s3s-rfc2047
`918b207c39474baef4774355100e712dfea46020e3289ddd5b4bc6e21927b826` -- so that
an advisory naming a release is judged against the code. s3s-chunked has
no release below the commit: its one crates.io release, 0.18.0-alpha.1, is
a placeholder packaged from commit `85177d0f9e1a`, which is not in the
history of the commit followed and holds none of the files followed. The
upstream files followed are kept by their SHA-256 at the commit in
`ci/adopted/s3s.sha256`, `ci/adopted/s3s-sigv4.sha256`,
`ci/adopted/s3s-rfc2047.sha256` and `ci/adopted/s3s-chunked.sha256`, which
stage 1's conformance rule C-ORIGIN-1 holds equal; s3s's are kept beside
those `atomos-s3-generator` follows, its generator's.

## Licence

s3s, s3s-sigv4, s3s-rfc2047 and s3s-chunked are licensed under the
**Apache License, Version 2.0**, atomos's own licence (the text is in
`LICENSES/Apache-2.0.txt`). The s3s project's `NOTICE`, word for word and
whole, the same at release 0.17.0's tag and at the commit followed:

    s3s
    Copyright 2023-2026 The s3s Authors

    This product includes software developed by the s3s project,
    licensed under the Apache License, Version 2.0.

    --------------------------------------------------------------------------------

    This product redistributes portions of the AWS SDK for Rust
    (https://github.com/awslabs/aws-sdk-rust), licensed under the
    Apache License, Version 2.0.

    Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.

      - data/s3.json
      - data/sts.json

    This product includes data derived from the AWS S3 API documentation
    (https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html):

      - data/s3_error_codes.json

Of these, this crate carries `data/s3.json` (as `model/s3.json`) and
`data/s3_error_codes.json` (as `model/s3_error_codes.json`); `data/sts.json`
is not taken. The data `model/` carries, and their licences:

- `model/s3.json`: AWS's Smithy model of S3, from the **AWS SDK for Rust**
  (<https://github.com/awslabs/aws-sdk-rust>) at commit
  `db89911ca6d038dd370d843a515a813c1aa47e9d`, `aws-models/s3.json` -- the
  same file, byte for byte, as s3s's `data/s3.json` at the commit followed.
  Apache License 2.0, **Copyright Amazon.com, Inc. or its affiliates. All
  Rights Reserved.**
- `model/s3_error_codes.json`: S3's documented error codes, as s3s derived
  them from the **AWS S3 API documentation**
  (<https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html>), s3s's
  `data/s3_error_codes.json` at the commit followed; data derived from
  Amazon's documentation, under s3s's Apache License 2.0 and its `NOTICE`
  above.
- `model/s3_extra_error_codes.json`: the codes S3 answers without
  documenting them, as the s3s Authors listed them, s3s's
  `data/s3_extra_error_codes.json` at the commit followed, Apache License
  2.0, Copyright 2023-2026 The s3s Authors.

The changes are atomos's, licensed Apache-2.0.

## What atomos changed

The code is atomos's own: held to every rule of atomos's, compatible with
nothing upstream, offered back nowhere. Upstream is watched all the same:
the CI driver (`cargo xtask __adopted`) fails the `deps` stage where an
advisory names a version followed, and the upstream watch
(`upstream-watch`, decision 0125 §6) reads each commit of s3s's `main`
after the one followed that changes a file named under `## Files`, and
each later release. No release of s3s, s3s-sigv4 or s3s-rfc2047 comes after
0.17.0, and `main` holds no commit after the one followed.

What the crate guarantees beyond s3s, each where it is made:

- **No input or output.** The crate reads a request's head as atomos-http's
  `Request` -- its line and its fields, the one model of HTTP's messages
  (D-20261226-1648) -- and a body pushed to it in pieces; the service layer above
  it (roadmap row M23.1, part 2) chooses how bytes arrive. s3s's service,
  its asynchronous streams and its hooks are not taken (`## Not taken`).
- **Nothing to switch.** What s3s lets a service switch off -- `SigV2`,
  POST policy, an unsigned `Host`, an allow-list of unsigned `x-amz-*`
  headers, a configurable presigned validity -- atomos never serves or
  always refuses: a repeated `Authorization`, an unsigned `Host` or
  `x-amz-*` header, `SigV2`, POST policy, `SigV4a` and session tokens are
  refused; one region; fifteen minutes of clock skew; a presigned URL
  valid for a week at most (`signature`).
- **A signed chunk held to its bound and released only after its
  signature held**: 8 MiB by default, 16 MiB at most, checked at its size
  line before a byte of it is held; the declared length exact; the trailer
  exactly the headers `x-amz-trailer` declares; fail-stop (`chunked`).
- **Every parser refuses what is not its grammar's**, each held by a
  partition of its refusals in its tests and fuzzed: the presigned query,
  `AmzDate`, the credential, `Range`, entity tags and their lists, path and
  host, RFC 2047 words, the `aws-chunked` framing and the five XML bodies
  (the afl targets `fuzz/targets/read_s3_*.rs`, `verify_s3_request.rs` and
  `decode_s3_chunked.rs`).
- **One cryptography**: HMAC-SHA-256, SHA-256 and the constant-time
  comparison through `atomos-cryptography` (decision 0074), where s3s uses
  RustCrypto's `hmac`, `sha2` and `subtle`; the secret access key held in
  `atomos-secret`'s wiped box (decision 0156), and the chain's intermediate
  keys never outside a wiped buffer.
- **No key where a request is read.** The reader of a request works out
  what was signed and asks a `Signer` whether the claimed signature holds;
  only the signer derives and holds a key -- the crate's one signer over
  the access keys (`signature/signer.rs`), or the holder's behind a socket
  pair, `atomos-s3-keys`, by the seam's records (`signature/seam.rs`) --
  and an aws-chunked body's chain is handed the signer, never a key: the
  process that reads what a client sends holds no secret (CONTRIBUTING
  §11d). s3s derives the key where it reads the request.
- **The operations generated from AWS's model, pinned**: `model/` holds the
  files the `operation` module is generated from by `atomos-s3-generator`
  (`cargo xtask build generated s3`), each byte for byte as it was published and
  pinned by its SHA-256 and its address in `model/pins.yaml`; the code
  generated from them, `src/operation/bindings.rs`, `catalogue.rs`,
  `codes.rs` and `enumerations.rs`, says in its header where it comes from;
  one description of `s3_error_codes.json` is amended in `model/pins.yaml`,
  with why, and the file itself is kept as published.

The point followed is the commit, not the release: s3s 0.17.0 lacks the
fixes of its `main` this crate needs (the `## Changes taken` lines), and
s3s-chunked, the decoder `src/chunked/` follows, exists in no release.
At release 0.17.0 the `aws-chunked` decoder is s3s's own
`src/stream/aws_chunked_stream.rs`; at the commit followed that file is an
adapter of s3s-chunked's stream to s3s's service and its error codes, and
the decoding, the signing chain, the size line and the trailer are
s3s-chunked's `decoder.rs`, `sign.rs`, `meta.rs` and `trailer.rs`, which
`src/chunked/` follows. The constant-time digest of 0.17.0's
`src/utils/crypto.rs` (`Sha256Sum`) is s3s-sigv4's `src/sha256_sum.rs` at
the commit, which `src/signature/key.rs` follows; s3s's `src/crypto.rs`
holds the protocol's checksum and hash primitives, which this crate takes
from `atomos-cryptography` (`## Not taken`).
The Smithy reader `atomos-s3-generator` follows is `codegen/src/v2/smithy.rs`
at the commit (its record).

It is adopted ahead of the code that will call it: no product crate
depends on it but `atomos-s3-keys`, which nothing calls yet, and its fuzz
targets link it. ci/dependency-direction.tsv's
row of `atomos-s3` admits it ("The S3 protocol, adopted from s3s (decision
0348): SigV4 through the one cryptography crate and the secret key in its
wiped box, the XML bodies through the one XML reader; no input or output,
and nothing of the service that will serve it."); the code that will call
it is the synchronous service layer of roadmap row M23.1, part 2, and the
gateway of roadmap row M23.7 that serves it.

## Changes taken

Each change of s3s's `main` after release 0.17.0 that touches what this
crate keeps; every one is within the commit followed, and each is atomos's
own code, rewritten as the files' relations say.

- `s3s` pull request 895, commit `47d5cc94de7db873627dcfc377510c09e1911b5a` -> `src/chunked/mod.rs`, `src/chunked/tests.rs` -- the signed chunk's buffer bounded by its declared size, held to the limit at its size line, so that a chunk sent a byte at a time cannot grow it
- `s3s` pull request 904, commit `8568a219d52de0dabe31fc1a36a16e862703e16d` -> `src/address.rs` -- an object's key of 1,024 bytes read and of 1,025 refused
- `s3s` pull request 905, commit `2b0195f0ccf9385fbedf2c8c33e578d8f27f1852` -> `src/signature/mod.rs`, `src/signature/tests.rs` -- `host` required in the signed headers, here always
- `s3s` pull request 906, commit `9ac1b55185915090b7e821c6e780984ceeff3575` -> `src/signature/mod.rs`, `src/signature/presigned.rs` -- a presigned URL's validity bounded, here to `SigV4`'s week
- `s3s` pull request 923, commit `59b6d952542164d5a2489d77d1a4dcc2af4a33de` -> `src/signature/mod.rs`, `src/signature/canonical.rs`, `src/signature/tests.rs` -- a presigned request's payload line taken from its `x-amz-content-sha256` where it carries one, `UNSIGNED-PAYLOAD` where not
- `s3s` pull request 924, commit `3db7c50359930fd283a77fb19574804c45705e36` -> `src/signature/mod.rs` -- a streaming form behind a presigned URL refused
- `s3s` pull request 934, commit `86f8f85c82a92b55b0e9992e7732f7c8345c0f0d` -> `src/signature/mod.rs`, `src/signature/tests.rs` -- a repeated `Authorization` refused, never served anonymously
- `s3s` pull request 942, commit `a966d56eb9832ad2d8c645314611e533d19c6f1f` -> `src/address.rs`, `src/signature/mod.rs`, `src/signature/tests.rs` -- a repeated `Host` refused
- `s3s` pull request 946, commit `6b7343784aaa934fae4f3fbb144209311e724225` -> `src/etag.rs` -- a condition read as a list of entity tags
- `s3s` pull request 953, commit `ea0821be2b7e9c8367cb8ab925eccf64d254ae59` -> `src/chunked/mod.rs`, `src/signature/mod.rs`, `src/signature/tests.rs` -- an anonymous request's `STREAMING-UNSIGNED-PAYLOAD-TRAILER` body decoded
- `s3s` pull request 955, commit `a50ce0997b448c6d286e9d92da1ba2dec034ba4c` -> `src/chunked/mod.rs` -- the completion chunk required, a body shorter than declared refused at it
- `s3s` pull request 965, commit `5d0820d7d59965b6fef59513cc940c52f6815ec3` -> `src/signature/mod.rs` -- a credential scope of another region refused for each way a request is signed
- `s3s` advisory GHSA-94jf-pgr5-43m6 -> `src/signature/mod.rs`, `src/signature/tests.rs` -- an `x-amz-*` header the signature does not cover refused (s3s pull requests 818 and 830, in release 0.17.0 already)

## Upstream tests

The tests of the files this crate follows, and of upstream's test files,
each with the atomos test that ports it or why it is not ported; the
crate's own tests stand beside them (AWS's documented examples as known
answers, a partition of every refusal, properties over any input).

- `s3s:crates/s3s/src/access/context.rs` -- not ported: the access hooks' request context (`## Not taken`: `s3s:crates/s3s/src/access/`)
- `s3s:crates/s3s/src/auth/secret_key.rs` -- not ported: s3s's secret-key type; the key comes from the caller as atomos-secret's `SecretString` (`## Not taken`: `s3s:crates/s3s/src/auth/`)
- `s3s:crates/s3s/src/auth/signature.rs` `from_hex_accepts_canonical` -> `src/signature/key.rs` `a_signature_is_read_from_its_64_lower_case_digits_alone`
- `s3s:crates/s3s/src/auth/signature.rs` `from_hex_rejects_uppercase` -> `src/signature/key.rs` `a_signature_is_read_from_its_64_lower_case_digits_alone`
- `s3s:crates/s3s/src/auth/signature.rs` `from_hex_rejects_wrong_length` -> `src/signature/key.rs` `a_signature_is_read_from_its_64_lower_case_digits_alone`
- `s3s:crates/s3s/src/auth/signature.rs` `from_hex_rejects_non_hex_chars` -> `src/signature/key.rs` `a_signature_is_read_from_its_64_lower_case_digits_alone`
- `s3s:crates/s3s/src/auth/signature.rs` `from_base64_accepts_canonical` -- not ported: a SigV2 signature's Base64 form; SigV2 is refused, held by `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` (`## Not taken`: `s3s:crates/s3s/src/auth/`)
- `s3s:crates/s3s/src/auth/signature.rs` `from_base64_accepts_plus_and_slash` -- not ported: a SigV2 signature's Base64 form; SigV2 is refused, held by `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` (`## Not taken`: `s3s:crates/s3s/src/auth/`)
- `s3s:crates/s3s/src/auth/signature.rs` `from_base64_rejects_non_base64_alphabet` -- not ported: a SigV2 signature's Base64 form; SigV2 is refused, held by `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` (`## Not taken`: `s3s:crates/s3s/src/auth/`)
- `s3s:crates/s3s/src/auth/signature.rs` `from_base64_rejects_missing_padding` -- not ported: a SigV2 signature's Base64 form; SigV2 is refused, held by `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` (`## Not taken`: `s3s:crates/s3s/src/auth/`)
- `s3s:crates/s3s/src/auth/signature.rs` `from_base64_rejects_non_20_byte_payload` -- not ported: a SigV2 signature's Base64 form; SigV2 is refused, held by `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` (`## Not taken`: `s3s:crates/s3s/src/auth/`)
- `s3s:crates/s3s/src/auth/signature.rs` `from_computed_round_trip` -- not ported: wraps a computed signature's text unchecked; atomos's key signs to a `Signature` value (`src/signature/key.rs`), there is no text to wrap
- `s3s:crates/s3s/src/auth/signature.rs` `ct_eq_matches_equal_values` -> `src/signature/key.rs` `a_signature_matches_itself_and_no_other` -- its `==` is the constant-time comparison
- `s3s:crates/s3s/src/auth/signature.rs` `ct_eq_reports_mismatch` -> `src/signature/key.rs` `a_signature_matches_itself_and_no_other` -- its `==` is the constant-time comparison
- `s3s:crates/s3s/src/auth/signature.rs` `ct_eq_cross_encoding_is_always_unequal` -- not ported: a SigV4 signature against a SigV2 one; SigV2 is refused, held by `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` (`## Not taken`: `s3s:crates/s3s/src/auth/`)
- `s3s:crates/s3s/src/auth/signature.rs` `compare_reports_match_and_mismatch` -> `src/signature/key.rs` `a_signature_matches_itself_and_no_other` -- the SigV2 case aside, SigV2 being refused
- `s3s:crates/s3s/src/auth/signature.rs` `debug_prints_plaintext_value` -> `src/signature/key.rs` `a_signature_is_read_from_its_64_lower_case_digits_alone` -- its Debug shows the digits
- `s3s:crates/s3s/src/auth/simple_auth.rs` -- not ported: s3s's in-memory store of secret keys; the caller hands the key through `Keys` (`## Not taken`: `s3s:crates/s3s/src/auth/`)
- `s3s:crates/s3s/src/checksum.rs` -- not ported: an object's checksums computed over its body, the storing service's (M23.2) (`## Not taken`: `s3s:crates/s3s/src/checksum.rs`)
- `s3s:crates/s3s/src/config.rs` -- not ported: s3s's service configuration and its providers; the crate has nothing to switch (`## Not taken`: `s3s:crates/s3s/src/config.rs`)
- `s3s:crates/s3s/src/crypto.rs` -- not ported: the checksum and hash primitives and their known values, atomos-cryptography's (`## Not taken`: `s3s:crates/s3s/src/crypto.rs`)
- `s3s:crates/s3s/src/dto/build_error.rs` -- not ported: the error of a generated structure's builder, which the crate does not follow; atomos generates bindings, not structures (`src/operation/bindings.rs`)
- `s3s:crates/s3s/src/dto/copy_source.rs` -- not ported: the reading of `x-amz-copy-source` (bucket, key, version, access point and Outposts ARNs), which the crate does not follow; the service layer reads it (M23.1 part 2)
- `s3s:crates/s3s/src/dto/etag.rs` `strong_value_and_header_ok` -> `src/etag.rs` `tags_and_conditions_are_written_as_their_headers_write_them`
- `s3s:crates/s3s/src/dto/etag.rs` `weak_value_and_header_ok` -> `src/etag.rs` `tags_and_conditions_are_written_as_their_headers_write_them`
- `s3s:crates/s3s/src/dto/etag.rs` `strong_empty_header_ok` -> `src/etag.rs` -- the property `a_tag_written_reads_as_itself`, whose tags include the empty one, strong and weak
- `s3s:crates/s3s/src/dto/etag.rs` `weak_empty_header_ok` -> `src/etag.rs` -- the property `a_tag_written_reads_as_itself`, whose tags include the empty one, strong and weak
- `s3s:crates/s3s/src/dto/etag.rs` `header_invalid_when_contains_newline` -> `src/etag.rs` `values_of_no_tag_s_form_or_with_a_character_no_tag_holds_are_refused` -- a tag holding a control character cannot be made, so writing one never fails
- `s3s:crates/s3s/src/dto/etag.rs` `parse_strong_ok` -> `src/etag.rs` `a_strong_a_weak_and_an_unquoted_tag_read_as_what_they_name`
- `s3s:crates/s3s/src/dto/etag.rs` `parse_weak_ok` -> `src/etag.rs` `a_strong_a_weak_and_an_unquoted_tag_read_as_what_they_name`
- `s3s:crates/s3s/src/dto/etag.rs` `parse_empty_ok` -> `src/etag.rs` `a_strong_a_weak_and_an_unquoted_tag_read_as_what_they_name`, `src/etag.rs` -- the empty weak tag by the property `a_tag_written_reads_as_itself`
- `s3s:crates/s3s/src/dto/etag.rs` `parse_allows_tab` -> `src/etag.rs` `values_of_no_tag_s_form_or_with_a_character_no_tag_holds_are_refused` -- a tab is refused, being no etagc, where upstream reads it
- `s3s:crates/s3s/src/dto/etag.rs` `parse_invalid_format_cases` -> `src/etag.rs` `values_of_no_tag_s_form_or_with_a_character_no_tag_holds_are_refused`
- `s3s:crates/s3s/src/dto/etag.rs` `parse_unquoted_strong_etag` -> `src/etag.rs` `a_strong_a_weak_and_an_unquoted_tag_read_as_what_they_name`
- `s3s:crates/s3s/src/dto/etag.rs` `parse_invalid_char_cases` -> `src/etag.rs` `values_of_no_tag_s_form_or_with_a_character_no_tag_holds_are_refused`
- `s3s:crates/s3s/src/dto/etag.rs` `to_header_allows_tab` -> `src/etag.rs` `values_of_no_tag_s_form_or_with_a_character_no_tag_holds_are_refused` -- a tag holding a tab cannot be made, where upstream writes it
- `s3s:crates/s3s/src/dto/etag.rs` `header_invalid_when_contains_del_127` -> `src/etag.rs` `the_edges_of_the_tag_character_set_are_held_and_their_neighbours_refused` -- a tag holding DEL cannot be made, so writing one never fails
- `s3s:crates/s3s/src/dto/etag.rs` `parse_and_header_roundtrip` -> `src/etag.rs`, `src/etag.rs` `values_of_no_tag_s_form_or_with_a_character_no_tag_holds_are_refused` -- the property `a_tag_written_reads_as_itself` over every etagc; space and tab, which upstream round-trips, are refused
- `s3s:crates/s3s/src/dto/etag.rs` `from_str_trait` -> `src/etag.rs` `a_strong_a_weak_and_an_unquoted_tag_read_as_what_they_name` -- read by the function `read`, no FromStr
- `s3s:crates/s3s/src/dto/etag.rs` `strong_cmp_both_strong_same_value` -> `src/etag.rs` `the_comparisons_follow_rfc_9110_s_table`
- `s3s:crates/s3s/src/dto/etag.rs` `strong_cmp_both_strong_diff_value` -> `src/etag.rs` `if_match_compares_strongly_and_if_none_match_weakly` -- two strong tags of different text compared through a condition's list
- `s3s:crates/s3s/src/dto/etag.rs` `strong_cmp_weak_never_matches` -> `src/etag.rs` `the_comparisons_follow_rfc_9110_s_table`
- `s3s:crates/s3s/src/dto/etag.rs` `weak_cmp_same_value` -> `src/etag.rs` `the_comparisons_follow_rfc_9110_s_table`
- `s3s:crates/s3s/src/dto/etag.rs` `weak_cmp_diff_value` -> `src/etag.rs` `the_comparisons_follow_rfc_9110_s_table`
- `s3s:crates/s3s/src/dto/etag.rs` `compare_strong_match` -> `src/etag.rs` `the_comparisons_follow_rfc_9110_s_table` -- the strong and the weak comparison, no three-valued compare
- `s3s:crates/s3s/src/dto/etag.rs` `compare_weak_match` -> `src/etag.rs` `the_comparisons_follow_rfc_9110_s_table` -- the strong and the weak comparison, no three-valued compare
- `s3s:crates/s3s/src/dto/etag.rs` `compare_not_equal` -> `src/etag.rs` `the_comparisons_follow_rfc_9110_s_table` -- the strong and the weak comparison, no three-valued compare
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_wildcard` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_strong_etag` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_weak_etag` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `to_header_wildcard` -> `src/etag.rs` `tags_and_conditions_are_written_as_their_headers_write_them`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `to_header_strong_etag` -> `src/etag.rs` `tags_and_conditions_are_written_as_their_headers_write_them`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `to_header_weak_etag` -> `src/etag.rs` `tags_and_conditions_are_written_as_their_headers_write_them`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_and_header_roundtrip` -> `src/etag.rs` -- the properties `a_condition_written_reads_as_itself` and `any_condition_read_is_written_as_one_that_reads_the_same`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `from_str_trait` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags` -- read by `Condition::read`, no FromStr
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_invalid` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags`, `src/etag.rs` `a_condition_of_no_tag_of_a_star_among_tags_or_of_a_bad_tag_is_refused`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_unquoted_values` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags`, `src/etag.rs` `a_strong_a_weak_and_an_unquoted_tag_read_as_what_they_name`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `comma_separated_list_is_not_one_opaque_tag` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `list_header_rejects_an_invalid_tag` -> `src/etag.rs` `values_of_no_tag_s_form_or_with_a_character_no_tag_holds_are_refused` -- a tag holding a control character cannot be made, so a list is always written
- `s3s:crates/s3s/src/dto/etag_condition.rs` `single_tag_condition_matches_strong_and_weak` -> `src/etag.rs` `if_match_compares_strongly_and_if_none_match_weakly`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_list_of_strong_etags` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_list_allows_ows_between_tags` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_list_of_three_tags` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_single_tag_with_ows_stays_single_variant` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags` -- one tag is a list of one, no variant of its own
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_list_longer_than_the_inline_buffer` -> `src/etag.rs` -- the property `a_condition_written_reads_as_itself`, over lists of up to seven tags in a Vec
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_single_tag_may_contain_comma` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_wildcard_mixed_into_a_list_is_the_wildcard` -> `src/etag.rs` `a_condition_of_no_tag_of_a_star_among_tags_or_of_a_bad_tag_is_refused` -- `*` among tags is refused, as RFC 9110's grammar has it, where upstream reads the whole as `*`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `parse_list_rejects_invalid_forms` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags`, `src/etag.rs` `a_condition_of_no_tag_of_a_star_among_tags_or_of_a_bad_tag_is_refused` -- a list's empty elements are passed over (RFC 9110 section 5.6.1), where upstream refuses them; the other forms are refused
- `s3s:crates/s3s/src/dto/etag_condition.rs` `list_header_roundtrip` -> `src/etag.rs` `tags_and_conditions_are_written_as_their_headers_write_them`, `src/etag.rs` -- read back by the property `a_condition_written_reads_as_itself`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `list_matching_uses_strong_or_weak_comparison` -> `src/etag.rs` `if_match_compares_strongly_and_if_none_match_weakly`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `single_etag_condition_accessors` -> `src/etag.rs` `if_match_compares_strongly_and_if_none_match_weakly` -- the matching; the condition is an enum its caller matches, no accessors
- `s3s:crates/s3s/src/dto/event.rs` -- not ported: the type of a bucket notification's event name, which the crate does not follow; notifications are the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/dto/event_stream.rs` -- not ported: the event stream of a `SelectObjectContent` answer, which the crate does not follow; answers are the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/dto/generated.rs` -- not ported: derived `Default` and `Clone` of the generated input and output structures and a replication filter's tag matching, which the crate does not follow; atomos generates bindings, not structures
- `s3s:crates/s3s/src/dto/post_response.rs` -- not ported: the XML answer to a POST object upload, which the crate does not follow; POST object is refused
- `s3s:crates/s3s/src/dto/range.rs` `byte_range` -> `src/range.rs` `each_form_of_a_byte_range_reads_as_the_range_it_names`, `src/range.rs` `values_that_are_no_one_range_of_bytes_are_refused_with_their_reason`, `src/range.rs` `a_position_past_sixty_four_bits_is_read_as_the_largest` -- one reader: space after the range is passed over and a suffix past 64 bits read as the largest, where upstream's strict reader refuses both
- `s3s:crates/s3s/src/dto/range.rs` `satisfiable` -> `src/range.rs` `a_range_resolves_to_the_bytes_rfc_9110_s_examples_name`, `src/range.rs` `an_object_of_no_bytes_satisfies_no_range` -- an object of no bytes satisfies no suffix range, as S3 answers, where upstream serves it empty
- `s3s:crates/s3s/src/dto/range.rs` `to_header_string_int_inclusive` -> `src/range.rs` `each_form_is_written_as_rfc_9110_writes_it_and_read_back`
- `s3s:crates/s3s/src/dto/range.rs` `to_header_string_int_from` -> `src/range.rs` `each_form_is_written_as_rfc_9110_writes_it_and_read_back`
- `s3s:crates/s3s/src/dto/range.rs` `to_header_string_suffix` -> `src/range.rs` `each_form_is_written_as_rfc_9110_writes_it_and_read_back`
- `s3s:crates/s3s/src/dto/range.rs` `to_header_string_roundtrip` -> `src/range.rs` `each_form_is_written_as_rfc_9110_writes_it_and_read_back`
- `s3s:crates/s3s/src/dto/range.rs` `try_from_header_value` -> `src/range.rs` `each_form_of_a_byte_range_reads_as_the_range_it_names` -- read from the value's text, which the caller hands on
- `s3s:crates/s3s/src/dto/range.rs` `range_not_satisfiable_to_s3_error` -- not ported: the conversion into s3s's S3Error (`## Not taken`: `s3s:crates/s3s/src/error/`); the service layer answers `Unsatisfiable` with InvalidRange, roadmap row M23.1 part 2
- `s3s:crates/s3s/src/dto/range.rs` `parse_first_exceeds_i64_max` -> `src/range.rs` -- read, as every 64-bit position is by the property `a_range_written_reads_as_itself`, where upstream's strict reader refuses a position past i64
- `s3s:crates/s3s/src/dto/range.rs` `parse_last_exceeds_i64_max` -> `src/range.rs` -- read, as every 64-bit position is by the property `a_range_written_reads_as_itself`, where upstream's strict reader refuses a position past i64
- `s3s:crates/s3s/src/dto/range.rs` `parse_first_greater_than_last` -> `src/range.rs` `values_that_are_no_one_range_of_bytes_are_refused_with_their_reason`
- `s3s:crates/s3s/src/dto/range.rs` `strict_parse_rejects_an_empty_suffix_length` -> `src/range.rs` `values_that_are_no_one_range_of_bytes_are_refused_with_their_reason`
- `s3s:crates/s3s/src/dto/range.rs` `strict_parse_still_rejects_overflow` -> `src/range.rs` `a_position_past_sixty_four_bits_is_read_as_the_largest` -- one reader, which reads such a position as the largest, where upstream's strict reader refuses it
- `s3s:crates/s3s/src/dto/range.rs` `lenient_accepts_a_single_byte_range` -> `src/range.rs` `each_form_of_a_byte_range_reads_as_the_range_it_names`, `src/range.rs` `the_unit_is_read_in_any_case_and_a_list_s_empty_elements_are_passed_over`
- `s3s:crates/s3s/src/dto/range.rs` `lenient_ignores_unsupported_range_fields` -> `src/range.rs` `values_that_are_no_one_range_of_bytes_are_refused_with_their_reason` -- each refused with its reason, the whole object answered; space after `=` or after the range is passed over, where upstream ignores the value
- `s3s:crates/s3s/src/dto/range.rs` `lenient_saturates_overflowing_numerals` -> `src/range.rs` `a_position_past_sixty_four_bits_is_read_as_the_largest`, `src/range.rs` `a_range_resolves_to_the_bytes_rfc_9110_s_examples_name` -- an overflowing last position is read as the largest, where upstream reads none; both resolve to the object's end
- `s3s:crates/s3s/src/dto/streaming_blob.rs` -- not ported: the asynchronous streaming body type, which the crate does not follow; atomos-s3 does no I/O and no async (CONTRIBUTING section 14)
- `s3s:crates/s3s/src/error/default_message_tests.rs` -- not ported: `S3Error`'s default messages and its XML body; codes are generated by atomos-s3-generator, error bodies are the service layer's (`## Not taken`: `s3s:crates/s3s/src/error/`)
- `s3s:crates/s3s/src/error/from_bytes_tests.rs` -- not ported: an error code read back from its text without regard to case; atomos's generated codes are only written (`## Not taken`: `s3s:crates/s3s/src/error/`)
- `s3s:crates/s3s/src/error/mod.rs` -- not ported: the display of `S3Error` (`## Not taken`: `s3s:crates/s3s/src/error/`)
- `s3s:crates/s3s/src/host.rs` `single_domain_new` -> `src/address.rs` `a_domain_is_a_host_name_kept_in_lower_case` -- a domain with a port is refused, where upstream takes it
- `s3s:crates/s3s/src/host.rs` `multi_domain_new` -> `src/address.rs` `of_two_nested_domains_the_longer_one_is_meant`, `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style` -- nested domains are taken and the longer meant, where upstream refuses overlapping ones; a shared suffix without a label's boundary is no match
- `s3s:crates/s3s/src/host.rs` `multi_domain_parse_shared_suffix` -> `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style` -- a host sharing a domain's suffix without a label's boundary is no bucket under it
- `s3s:crates/s3s/src/host.rs` `multi_domain_parse` -> `src/address.rs` `a_virtual_hosted_request_takes_its_bucket_from_the_host`, `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style` -- a host under no domain addresses path-style, where upstream takes it for a bucket; a host ending in a dot, which upstream refuses, is read and held by no test here
- `s3s:crates/s3s/src/host.rs` `multi_domain_parse_with_port` -> `src/address.rs` `a_virtual_hosted_request_takes_its_bucket_from_the_host`
- `s3s:crates/s3s/src/host.rs` `single_domain_parse_with_port` -> `src/address.rs` `a_virtual_hosted_request_takes_its_bucket_from_the_host`
- `s3s:crates/s3s/src/host.rs` `base_domain_with_port_matches_requests` -> `src/address.rs` `a_domain_is_a_host_name_kept_in_lower_case` -- a domain with a port is refused, where upstream takes it and matches without ports
- `s3s:crates/s3s/src/host.rs` `parse_with_malformed_ports_falls_back` -> `src/address.rs` `broken_escapes_keys_not_utf_8_bad_hosts_and_bad_paths_are_refused` -- an empty or non-numeric port is refused; a numeric one past 65535 is passed over, where upstream refuses it
- `s3s:crates/s3s/src/host.rs` `parse_without_false_strip` -> `src/address.rs` `broken_escapes_keys_not_utf_8_bad_hosts_and_bad_paths_are_refused` -- a colon not before a port is no host, where upstream reads a bucket holding it
- `s3s:crates/s3s/src/host.rs` `multi_domain_new_overlap_ignores_ports` -> `src/address.rs` `a_domain_is_a_host_name_kept_in_lower_case`, `src/address.rs` `of_two_nested_domains_the_longer_one_is_meant` -- a domain with a port is refused, nested domains taken
- `s3s:crates/s3s/src/host.rs` `parse_with_port_and_bracketed_ipv6_stays_rejected` -> `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style` -- a bracketed IPv6 host addresses path-style, where upstream refuses it
- `s3s:crates/s3s/src/host.rs` `single_domain_parse_cname_fallback` -> `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style` -- no CNAME reading: a host under no domain addresses path-style, where upstream takes it for a bucket; a host ending in a dot, which upstream refuses, is read and held by no test here
- `s3s:crates/s3s/src/host.rs` `single_domain_disable_cname_fallback` -> `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style` -- always so, nothing to switch; a host ending in a dot, which upstream refuses, is read and held by no test here
- `s3s:crates/s3s/src/host.rs` `multi_domain_parse_cname_fallback` -> `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style` -- no CNAME reading: a host under no domain addresses path-style, where upstream takes it for a bucket; a host ending in a dot, which upstream refuses, is read and held by no test here
- `s3s:crates/s3s/src/host.rs` `multi_domain_path_style_hosts` -> `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style` -- every host under no domain is path-style, with no set of hosts to configure; a host ending in a dot, which upstream refuses, is read and held by no test here
- `s3s:crates/s3s/src/host.rs` `virtual_host_builder` -- not ported: the builder of s3s's VirtualHost, with a region, handed to its service; `read` gives an Address, and the region is the credential's scope (`## Not taken`: `s3s:crates/s3s/src/region.rs`)
- `s3s:crates/s3s/src/http/body.rs` -- not ported: s3s's HTTP body type, its bounded collection and streaming, which the crate does not follow; atomos-s3 does no I/O, a body is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/http/de.rs` -- not ported: its tests read headers, the query, metadata, bodies and POST form fields into s3s's generated operation inputs, which atomos-s3 does not take (its bindings are data for the service layer, roadmap row M23.1 part 2); none tests the reading of Range for a GET, the one part it follows
- `s3s:crates/s3s/src/http/etag.rs` `etag_try_from_header_value` -> `src/etag.rs` `a_strong_a_weak_and_an_unquoted_tag_read_as_what_they_name` -- read from the header's text
- `s3s:crates/s3s/src/http/etag.rs` `etag_try_into_header_value` -> `src/etag.rs` `tags_and_conditions_are_written_as_their_headers_write_them`
- `s3s:crates/s3s/src/http/etag.rs` `etag_condition_try_from_header_value` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags` -- one tag reads as a list of one
- `s3s:crates/s3s/src/http/etag.rs` `etag_condition_try_into_header_value` -> `src/etag.rs` `tags_and_conditions_are_written_as_their_headers_write_them`
- `s3s:crates/s3s/src/http/etag.rs` `etag_roundtrip_via_header_value` -> `src/etag.rs` -- the properties `a_tag_written_reads_as_itself` and `a_condition_written_reads_as_itself`
- `s3s:crates/s3s/src/http/etag.rs` `etag_condition_try_from_header_value_list` -> `src/etag.rs` `a_condition_reads_as_any_or_as_its_list_of_tags`
- `s3s:crates/s3s/src/http/etag.rs` `etag_condition_try_into_header_value_list` -> `src/etag.rs` `tags_and_conditions_are_written_as_their_headers_write_them`
- `s3s:crates/s3s/src/http/keep_alive_body.rs` -- not ported: white space sent while a slow answer is made, which the crate does not follow; the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/http/mod.rs` `get_unique_header_str_rejects_duplicates` -> `src/signature/tests.rs` `a_header_signed_request_without_its_parts_is_refused` -- `x-amz-date` given twice is refused, not read as absent
- `s3s:crates/s3s/src/http/mod.rs` `get_unique_header_str_returns_single_value` -> `src/address.rs` `a_request_s_host_is_its_one_host_header`
- `s3s:crates/s3s/src/http/multipart.rs` -- not ported: the multipart form of a POST object upload, which the crate does not follow; POST object is refused
- `s3s:crates/s3s/src/http/ordered_qs.rs` `tag` -> `src/signature/canonical.rs` `a_query_reads_names_values_and_bare_names` -- a bare name reads as an empty value; a parameter given twice where one is meant is refused by its reader
- `s3s:crates/s3s/src/http/response.rs` -- not ported: the building of an HTTP answer, which the crate does not follow; the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/http/ser.rs` -- not ported: the writing of an answer's headers and XML body, which the crate does not follow; the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/benches/get_object.rs` -- not ported: micro-benchmarks of s3s's GetObject answer, which the crate does not follow; the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/benches/route.rs` -- not ported: ignored micro-benchmarks of s3s's dispatch (`ops/mod.rs`), which the crate does not follow; atomos's router is `src/operation/mod.rs`
- `s3s:crates/s3s/src/ops/generated/oir.rs` `every_registered_name_resolves_to_itself` -- not ported: the generated lookup of an operation by its `x-id` alone, which the crate does not follow; atomos's router reads `x-id` only to choose among the rules a request holds (`src/operation/mod.rs`)
- `s3s:crates/s3s/src/ops/generated/oir.rs` `resolved_operation_always_matches_the_input_name` -- not ported: the generated lookup of an operation by its `x-id` alone, which the crate does not follow; atomos's router reads `x-id` only to choose among the rules a request holds (`src/operation/mod.rs`)
- `s3s:crates/s3s/src/ops/generated/oir.rs` `wrong_shape_is_rejected` -> `src/operation/tests.rs` `a_shared_tag_is_told_apart_by_its_member_and_x_id_breaks_the_rest` -- an `x-id` naming an operation of another path is routed by the rules, never to that operation
- `s3s:crates/s3s/src/ops/generated/oir.rs` `unknown_names_are_rejected` -- not ported: the generated lookup of an operation by its `x-id` alone, which the crate does not follow; atomos's router reads `x-id` only to choose among the rules a request holds (`src/operation/mod.rs`)
- `s3s:crates/s3s/src/ops/get_object.rs` -- not ported: GetObject's overridden response headers and their framing, which the crate does not follow; the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/multipart.rs` -- not ported: the writing of CompleteMultipartUpload's answer, which the crate does not follow; the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/payload_length.rs` -- not ported: s3s's own `x-s3s-payload-length` extension, which the crate does not follow; atomos carries no such header and has nothing to switch
- `s3s:crates/s3s/src/ops/post_object.rs` -- not ported: POST object's answer and redirect, which the crate does not follow; POST object is refused
- `s3s:crates/s3s/src/ops/tests/access.rs` -- not ported: the access hooks a request is checked through, anonymous or signed (`## Not taken`: `s3s:crates/s3s/src/access/`)
- `s3s:crates/s3s/src/ops/tests/anonymous_streaming.rs` `anonymous_unsigned_trailer_put_reaches_the_implementation_decoded` -> `src/signature/tests.rs` `a_request_signed_in_no_way_is_anonymous`, `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- read as an unsigned aws-chunked body and decoded with no trailer declared; reaching PutObject is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/anonymous_streaming.rs` `anonymous_unsigned_trailer_without_a_wire_length_is_not_length_required` -> `src/signature/tests.rs` `a_request_signed_in_no_way_is_anonymous` -- `verify` reads no Content-Length; a length required is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/anonymous_streaming.rs` `anonymous_plain_put_reaches_the_implementation_unchanged` -> `src/signature/tests.rs` `a_request_signed_in_no_way_is_anonymous`
- `s3s:crates/s3s/src/ops/tests/anonymous_streaming.rs` `signed_unsigned_trailer_put_is_still_decoded` -> `src/chunked/tests.rs` `the_last_empty_line_may_be_left_out_at_the_input_s_end`, `src/chunked/tests.rs` `a_form_is_decoded_along_a_chain_exactly_where_it_is_signed` -- the decoding of the form along no chain; no atomos test header-signs this form
- `s3s:crates/s3s/src/ops/tests/anonymous_streaming.rs` `anonymous_declared_trailer_is_exposed_to_the_implementation` -> `src/signature/tests.rs` `a_request_signed_in_no_way_is_anonymous`, `src/chunked/tests.rs` `the_last_empty_line_may_be_left_out_at_the_input_s_end` -- the declared names read from `x-amz-trailer`, the trailer given out at the end
- `s3s:crates/s3s/src/ops/tests/anonymous_streaming.rs` `anonymous_declared_trailer_without_a_trailer_block_fails` -> `src/chunked/tests.rs` `the_last_empty_line_may_be_left_out_at_the_input_s_end` -- refused as missing its declared trailer; S3's MalformedTrailerError answer is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/anonymous_streaming.rs` `anonymous_declared_trailer_with_an_empty_block_is_malformed` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- refused as missing its declared trailer; S3's code is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/anonymous_streaming.rs` `signed_declared_trailer_without_a_trailer_block_reports_the_same_code` -> `src/chunked/tests.rs` `the_last_empty_line_may_be_left_out_at_the_input_s_end` -- one decoder, whoever signed the head
- `s3s:crates/s3s/src/ops/tests/anonymous_streaming.rs` `anonymous_truncated_body_still_maps_to_incomplete_body` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- refused as shorter than declared; S3's IncompleteBody answer is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/anonymous_streaming.rs` `anonymous_unsigned_trailer_requires_decoded_content_length` -> `src/signature/tests.rs` `an_aws_chunked_body_is_bound_to_the_length_and_trailer_it_declares`, `src/signature/tests.rs` `a_target_in_absolute_form_is_refused` -- answered InvalidRequest, not 411 MissingContentLength
- `s3s:crates/s3s/src/ops/tests/anonymous_streaming.rs` `anonymous_request_with_an_unparsable_payload_hash_is_an_invalid_request` -> `src/signature/tests.rs` `a_request_signed_in_no_way_is_anonymous`, `src/signature/tests.rs` `every_refusal_is_answered_with_s3_s_code_for_it`
- `s3s:crates/s3s/src/ops/tests/budget.rs` -- not ported: the sizes of s3s's asynchronous dispatch futures; atomos-s3 has no asynchronous type (CONTRIBUTING section 14)
- `s3s:crates/s3s/src/ops/tests/content_length.rs` `signed_bodyless_operations_accept_missing_content_length` -- not ported: the service's `Content-Length` requirement and backfill in s3s's dispatch (`ops/mod.rs`), which the crate does not follow; a body's length is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/content_length.rs` `signed_upload_operations_still_reject_missing_content_length` -- not ported: the service's `Content-Length` requirement and backfill in s3s's dispatch (`ops/mod.rs`), which the crate does not follow; a body's length is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/content_length.rs` `backfills_known_content_length_for_zero_length_put` -- not ported: the service's `Content-Length` requirement and backfill in s3s's dispatch (`ops/mod.rs`), which the crate does not follow; a body's length is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/content_length.rs` `ordinary_signed_put_ignores_unrelated_decoded_content_length` -- not ported: the service's `Content-Length` requirement and backfill in s3s's dispatch (`ops/mod.rs`), which the crate does not follow; a body's length is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/content_length.rs` `default_config_rejects_put_without_content_length_or_transfer_encoding` -- not ported: the service's `Content-Length` requirement and backfill in s3s's dispatch (`ops/mod.rs`), which the crate does not follow; a body's length is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/content_length.rs` `default_config_accepts_put_with_explicit_content_length` -- not ported: the service's `Content-Length` requirement and backfill in s3s's dispatch (`ops/mod.rs`), which the crate does not follow; a body's length is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/content_length.rs` `chunked_transfer_encoding_reports_length_required` -- not ported: the service's `Content-Length` requirement and backfill in s3s's dispatch (`ops/mod.rs`), which the crate does not follow; a body's length is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/content_length.rs` `signed_bodyless_operations_reject_invalid_content_length` -- not ported: the service's `Content-Length` requirement and backfill in s3s's dispatch (`ops/mod.rs`), which the crate does not follow; a body's length is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/content_length.rs` `signed_bodyless_operations_reject_modified_signature` -> `src/signature/tests.rs` `a_signature_of_another_request_or_key_is_refused` -- a signature not the request's is refused whatever the body
- `s3s:crates/s3s/src/ops/tests/content_length.rs` `signed_bodyless_operations_reject_non_empty_payload_hash` -- not ported: the service's `Content-Length` requirement and backfill in s3s's dispatch (`ops/mod.rs`), which the crate does not follow; a body's length is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/content_length.rs` `multipart_post_without_content_length_streams_the_file` -- not ported: a POST object form's file streamed (`http/multipart.rs`, which the crate does not follow); POST object is refused
- `s3s:crates/s3s/src/ops/tests/custom_route.rs` -- not ported: custom routes beside S3's, and their precedence over the path's refusals (`## Not taken`: `s3s:crates/s3s/src/route.rs`)
- `s3s:crates/s3s/src/ops/tests/custom_route_body_limit.rs` -- not ported: the body limits of custom routes beside those of S3's operations (`## Not taken`: `s3s:crates/s3s/src/route.rs`); a body's limit is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/decoded_content_length.rs` `missing_header_returns_none` -> `src/signature/tests.rs` `an_aws_chunked_body_is_bound_to_the_length_and_trailer_it_declares` -- atomos reads it only for an aws-chunked body, where a missing one is refused
- `s3s:crates/s3s/src/ops/tests/decoded_content_length.rs` `valid_integer_returns_some` -> `src/signature/tests.rs` `aws_s_streaming_example_is_signed_and_hands_its_chain_on`
- `s3s:crates/s3s/src/ops/tests/decoded_content_length.rs` `zero_returns_some` -> `src/signature/tests.rs` `an_aws_chunked_body_is_bound_to_the_length_and_trailer_it_declares`
- `s3s:crates/s3s/src/ops/tests/decoded_content_length.rs` `non_numeric_value_returns_error` -> `src/signature/tests.rs` `an_aws_chunked_body_is_bound_to_the_length_and_trailer_it_declares`
- `s3s:crates/s3s/src/ops/tests/decoded_content_length.rs` `empty_value_returns_error` -> `src/signature/tests.rs` `an_aws_chunked_body_is_bound_to_the_length_and_trailer_it_declares`
- `s3s:crates/s3s/src/ops/tests/decoded_content_length.rs` `negative_value_returns_error` -> `src/signature/tests.rs` `an_aws_chunked_body_is_bound_to_the_length_and_trailer_it_declares`
- `s3s:crates/s3s/src/ops/tests/decoded_content_length.rs` `large_value_within_usize` -- not ported: no atomos test reads the largest 64-bit length; one past it is refused, held by `src/signature/tests.rs` `an_aws_chunked_body_is_bound_to_the_length_and_trailer_it_declares`
- `s3s:crates/s3s/src/ops/tests/decoded_content_length.rs` `u64_max_exceeds_usize_on_32bit` -- not ported: atomos reads the length as a u64 on every platform, and no test reads u64's largest; one past it is refused, held by `src/signature/tests.rs` `an_aws_chunked_body_is_bound_to_the_length_and_trailer_it_declares`
- `s3s:crates/s3s/src/ops/tests/error_response.rs` -- not ported: the HTTP answer to an `S3Error`, its body, status and request id (`## Not taken`: `s3s:crates/s3s/src/error/`); answers are the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/fixtures/` -- not ported: the frozen answers of s3s's generated router, which `routing_fixtures.rs` reads (`ops/generated/`, which the crate does not follow); atomos's router is held to S3's documented requests (`src/operation/tests.rs`)
- `s3s:crates/s3s/src/ops/tests/generated_ops.rs` `create_session_route_resolved` -> `src/operation/tests.rs` `an_operation_atomos_does_not_serve_is_refused_by_its_name` -- routed, CreateSession of directory buckets is refused by its name; held there with ListDirectoryBuckets
- `s3s:crates/s3s/src/ops/tests/generated_ops.rs` `create_session_deserialize_http` -- not ported: an operation's input read from the request and its answer written, by s3s's generated operations (`ops/generated/`), which the crate does not follow; that is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/generated_ops.rs` `create_session_serialize_http` -- not ported: an operation's input read from the request and its answer written, by s3s's generated operations (`ops/generated/`), which the crate does not follow; that is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/generated_ops.rs` `list_directory_buckets_route_resolved` -> `src/operation/tests.rs` `an_operation_atomos_does_not_serve_is_refused_by_its_name` -- refused by its name
- `s3s:crates/s3s/src/ops/tests/generated_ops.rs` `list_buckets_route_still_default` -> `src/operation/tests.rs` `a_shared_tag_is_told_apart_by_its_member_and_x_id_breaks_the_rest`, `src/operation/tests.rs` `every_served_operation_s_documented_request_is_routed_to_it`
- `s3s:crates/s3s/src/ops/tests/generated_ops.rs` `list_directory_buckets_deserialize_http` -- not ported: an operation's input read from the request and its answer written, by s3s's generated operations (`ops/generated/`), which the crate does not follow; that is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/generated_ops.rs` `list_directory_buckets_serialize_http` -- not ported: an operation's input read from the request and its answer written, by s3s's generated operations (`ops/generated/`), which the crate does not follow; that is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/generated_ops.rs` `get_object_ignores_invalid_conditional_dates` -- not ported: an operation's input read from the request and its answer written, by s3s's generated operations (`ops/generated/`), which the crate does not follow; that is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/generated_ops.rs` `head_object_ignores_invalid_conditional_dates` -- not ported: an operation's input read from the request and its answer written, by s3s's generated operations (`ops/generated/`), which the crate does not follow; that is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/generated_ops.rs` `get_object_parses_valid_conditional_dates` -- not ported: an operation's input read from the request and its answer written, by s3s's generated operations (`ops/generated/`), which the crate does not follow; that is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/generated_ops.rs` `copy_object_ignores_invalid_copy_source_conditional_dates` -- not ported: an operation's input read from the request and its answer written, by s3s's generated operations (`ops/generated/`), which the crate does not follow; that is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/generated_ops.rs` `copy_object_parses_valid_copy_source_conditional_dates` -- not ported: an operation's input read from the request and its answer written, by s3s's generated operations (`ops/generated/`), which the crate does not follow; that is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/generated_ops.rs` `rename_object_ignores_invalid_rename_source_conditional_date` -- not ported: an operation's input read from the request and its answer written, by s3s's generated operations (`ops/generated/`), which the crate does not follow; that is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/header_validation.rs` -- not ported: the service's checks of `x-amz-checksum-*` headers and an empty `x-amz-expected-bucket-owner` before dispatch (`http/mod.rs`, which the crate does not follow); a header's value read into its member is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/host.rs` `anonymous_request_clears_region_and_service` -- not ported: stale region and service in s3s's per-request state; atomos keeps none, `verify` answers a value (`Verified::Anonymous` carries no region)
- `s3s:crates/s3s/src/ops/tests/host.rs` `vh_region_fallback_for_anonymous_request` -- not ported: a region read from the host by s3s's `S3Host`; atomos has one region, and the host gives a bucket alone (`src/address.rs`)
- `s3s:crates/s3s/src/ops/tests/host.rs` `extract_host_rejects_duplicate_host_header` -> `src/address.rs` `a_request_s_host_is_its_one_host_header`, `src/signature/tests.rs` `an_unsigned_or_repeated_host_is_refused`
- `s3s:crates/s3s/src/ops/tests/host.rs` `extract_host_accepts_single_value_and_authority` -> `src/address.rs` `a_request_s_host_is_its_one_host_header` -- atomos reads Host alone, never an HTTP/2 authority
- `s3s:crates/s3s/src/ops/tests/host.rs` `host_fallback_path_style_and_cname` -> `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style` -- atomos reads no CNAME bucket: a host under no configured domain is path-style, with or without a port
- `s3s:crates/s3s/src/ops/tests/host.rs` `vhost_with_port_routes_bucket` -> `src/address.rs` `a_virtual_hosted_request_takes_its_bucket_from_the_host` -- atomos reads Host alone, never an HTTP/2 authority
- `s3s:crates/s3s/src/ops/tests/host.rs` `vhost_with_port_unconfigured_domain_falls_back_to_path_style` -> `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style`
- `s3s:crates/s3s/src/ops/tests/host.rs` `host_path_style_rule_is_path_style` -> `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style` -- the crate has nothing to switch; a host under no configured domain is always path-style
- `s3s:crates/s3s/src/ops/tests/host.rs` `single_domain_fallback_disabled_is_path_style` -> `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style` -- the crate has nothing to switch; it always takes the strict side, reading no CNAME bucket
- `s3s:crates/s3s/src/ops/tests/host.rs` `extract_host_from_uri` -> `src/address.rs` `a_request_s_host_is_its_one_host_header` -- atomos reads Host alone, never an HTTP/2 or HTTP/3 authority
- `s3s:crates/s3s/src/ops/tests/host.rs` `http2_authority_injected_as_host_header` -- not ported: an HTTP/2 authority taken as Host; atomos reads Host alone and refuses a target in absolute form (`src/signature/tests.rs` `a_target_in_absolute_form_is_refused`)
- `s3s:crates/s3s/src/ops/tests/host.rs` `http1_absolute_uri_no_host_injection` -> `src/signature/tests.rs` `a_target_in_absolute_form_is_refused` -- atomos refuses the absolute target, which s3s passes on without a Host
- `s3s:crates/s3s/src/ops/tests/host.rs` `http1_host_header_not_overwritten` -> `src/address.rs` `a_request_s_host_is_its_one_host_header`
- `s3s:crates/s3s/src/ops/tests/host.rs` `presigned_url_with_port_and_vhost_routes_bucket` -> `src/address.rs` `a_virtual_hosted_request_takes_its_bucket_from_the_host` -- the bucket and key read; the call reaching GetObject is the service layer's (M23.1 part 2), and no atomos test signs a Host with a port
- `s3s:crates/s3s/src/ops/tests/key_length.rs` `request_target_key_at_the_byte_limit_is_dispatched` -> `src/address.rs` `a_key_of_the_longest_length_is_read_and_one_byte_more_is_refused` -- the dispatch to GetObject is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/key_length.rs` `request_target_key_over_the_byte_limit_is_rejected_before_dispatch` -> `src/address.rs` `a_key_of_the_longest_length_is_read_and_one_byte_more_is_refused` -- S3's KeyTooLongError answer is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/listen_bucket_notification.rs` -- not ported: MinIO's ListenBucketNotification, routed and read under s3s's `minio` feature; atomos routes AWS's model alone, MinIO's extensions not taken
- `s3s:crates/s3s/src/ops/tests/oir.rs` `x_id_oir_get_object` -> `src/operation/tests.rs` `a_shared_tag_is_told_apart_by_its_member_and_x_id_breaks_the_rest`
- `s3s:crates/s3s/src/ops/tests/oir.rs` `x_id_deep_probing_analytics_get` -> `src/operation/tests.rs` `a_shared_tag_is_told_apart_by_its_member_and_x_id_breaks_the_rest` -- the rules choose it, the member `id` telling it apart; atomos refuses it by its name
- `s3s:crates/s3s/src/ops/tests/oir.rs` `unknown_operation_rejected` -> `src/operation/tests.rs` `a_shared_tag_is_told_apart_by_its_member_and_x_id_breaks_the_rest` -- atomos routes by the request's shape, an `x-id` naming no rule it holds changing nothing, where s3s refuses it
- `s3s:crates/s3s/src/ops/tests/oir.rs` `wrong_method_rejected` -> `src/operation/tests.rs` `a_shared_tag_is_told_apart_by_its_member_and_x_id_breaks_the_rest` -- atomos routes by the request's shape, an `x-id` naming no rule it holds changing nothing, where s3s refuses it
- `s3s:crates/s3s/src/ops/tests/oir.rs` `missing_required_query_deferred_to_deserialize` -- not ported: s3s's `x-id` routing, which adopts the operation named over the request's shape; atomos's `x-id` only chooses among the rules the request holds alike, held by `src/operation/tests.rs` `a_shared_tag_is_told_apart_by_its_member_and_x_id_breaks_the_rest`
- `s3s:crates/s3s/src/ops/tests/oir.rs` `duplicate_x_id_rejected` -> `src/operation/tests.rs` `a_shared_tag_is_told_apart_by_its_member_and_x_id_breaks_the_rest` -- atomos reads an `x-id` given twice as none, where s3s refuses it
- `s3s:crates/s3s/src/ops/tests/oir.rs` `required_header_deferred_to_deserialize` -- not ported: s3s's `x-id` routing, which adopts the operation named over the request's shape; atomos's `x-id` only chooses among the rules the request holds alike, held by `src/operation/tests.rs` `a_shared_tag_is_told_apart_by_its_member_and_x_id_breaks_the_rest`
- `s3s:crates/s3s/src/ops/tests/oir.rs` `config_disabled_falls_back_to_normal_routing` -> `src/operation/tests.rs` `a_shared_tag_is_told_apart_by_its_member_and_x_id_breaks_the_rest` -- the crate has nothing to switch; an `x-id` naming no rule the request holds always changes nothing
- `s3s:crates/s3s/src/ops/tests/oir.rs` `no_signal_uses_normal_routing` -> `src/operation/tests.rs` `every_served_operation_s_documented_request_is_routed_to_it`
- `s3s:crates/s3s/src/ops/tests/oir.rs` `minio_only_operation_resolves_via_x_id` -- not ported: MinIO's ListenBucketNotification under s3s's `minio` feature; atomos routes AWS's model alone, MinIO's extensions not taken
- `s3s:crates/s3s/src/ops/tests/oir.rs` `minio_only_operation_without_x_id_routes_normally` -- not ported: MinIO's ListenBucketNotification under s3s's `minio` feature; atomos routes AWS's model alone, MinIO's extensions not taken
- `s3s:crates/s3s/src/ops/tests/post_object.rs` -- not ported: POST object, its form, policy and signature (`## Not taken`: `s3s:crates/s3s/src/post_policy.rs`); refused by name, held by `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`
- `s3s:crates/s3s/src/ops/tests/put_object_max_size.rs` -- not ported: the service's upload size limits, checked before dispatch and while a body is read (s3s's dispatch, `ops/mod.rs`, which the crate does not follow); a body's limit is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/routing_fixtures.rs` -- not ported: the frozen answers of s3s's generated router (`ops/generated/`, which the crate does not follow); atomos's router is held to S3's documented requests (`src/operation/tests.rs` `every_served_operation_s_documented_request_is_routed_to_it`)
- `s3s:crates/s3s/src/ops/tests/signature_config_gates.rs` `sig_v4_region_validation_is_optional_and_reports_mismatch` -> `src/signature/tests.rs` `a_scope_or_a_time_that_is_not_the_request_s_is_refused` -- the crate has nothing to switch; it always takes the strict side, its one region us-east-1
- `s3s:crates/s3s/src/ops/tests/signature_config_gates.rs` `sig_v4_region_rejections_name_the_path` -> `src/signature/tests.rs` `a_scope_or_a_time_that_is_not_the_request_s_is_refused`, `src/signature/tests.rs` `every_refusal_is_answered_with_s3_s_code_for_it`, `src/signature/credential.rs` `each_part_that_is_not_sigv4_s_is_named` -- a region not us-east-1 is AuthorizationHeaderMalformed on either path, an upper-case one a malformed credential; POST policy is refused
- `s3s:crates/s3s/src/ops/tests/signature_config_gates.rs` `sig_v4_region_rejects_empty_region` -> `src/signature/credential.rs` `each_part_that_is_not_sigv4_s_is_named` -- refused as a malformed credential
- `s3s:crates/s3s/src/ops/tests/signature_config_gates.rs` `sig_v4_region_accepts_empty_region_when_configured` -- not ported: the crate has nothing to switch; it always takes the strict side, held by `src/signature/credential.rs` `each_part_that_is_not_sigv4_s_is_named`
- `s3s:crates/s3s/src/ops/tests/signature_config_gates.rs` `sig_v4_service_validation_uses_configured_allowlist` -> `src/signature/tests.rs` `a_scope_or_a_time_that_is_not_the_request_s_is_refused` -- the crate has nothing to switch; it always takes the strict side, serving s3 alone and refusing sts too
- `s3s:crates/s3s/src/ops/tests/signature_config_gates.rs` `sig_v4_region_validation_bounds_the_region_length_in_bytes` -> `src/signature/credential.rs` `the_longest_access_key_and_names_are_read`, `src/signature/credential.rs` `each_part_that_is_not_sigv4_s_is_named` -- atomos's bound is 32 bytes and not configurable
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `presigned_url_expires_0_should_be_expired` -> `src/signature/presigned.rs` `each_way_the_parameters_are_not_sigv4_s_is_named` -- refused as a validity outside one second to a week, AuthorizationQueryParametersError, not AccessDenied
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `the_declaration_header_must_be_signed_unless_allowlisted` -- not ported: s3s's own `x-s3s-payload-length` extension and its allow-list; atomos carries no such header and has nothing to switch
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `disabling_the_extension_leaves_the_declaration_header_unread` -- not ported: s3s's own `x-s3s-payload-length` extension and its switch; atomos carries no such header and has nothing to switch
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `a_declaration_that_disagrees_with_the_framing_is_refused` -- not ported: s3s's own `x-s3s-payload-length` extension; atomos carries no such header, a body's framing is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `unsigned_copy_source_is_rejected_on_header_signed_requests` -> `src/signature/tests.rs` `an_unsigned_amz_header_is_refused` -- the signed copy reaching CopyObject is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `unsigned_copy_source_is_rejected_on_presigned_requests` -> `src/signature/tests.rs` `an_unsigned_amz_header_is_refused`, `src/signature/tests.rs` `an_aws_chunked_body_is_bound_to_the_length_and_trailer_it_declares` -- behind a presigned URL the rule is held with `x-amz-trailer`
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `unsigned_acl_is_rejected_and_not_parsed` -> `src/signature/tests.rs` `an_unsigned_amz_header_is_refused` -- refused before anything of the request is read
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `unsigned_content_sha256_is_still_accepted_on_presigned_requests` -> `src/signature/tests.rs` `a_presigned_request_with_a_digest_checks_its_body_against_it` -- the header's value is the payload line, there a digest
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `presigned_content_sha256_that_is_not_the_payload_line_is_rejected` -> `src/signature/tests.rs` `a_presigned_url_binds_the_content_header_it_comes_with`
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `unsigned_request_metadata_is_rejected` -> `src/signature/tests.rs` `an_unsigned_amz_header_is_refused`, `src/signature/tests.rs` `an_aws_chunked_body_is_bound_to_the_length_and_trailer_it_declares` -- every `x-amz-*` name is held alike; behind a presigned URL with `x-amz-trailer`
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `signed_request_metadata_is_accepted` -> `src/signature/tests.rs` `aws_s_streaming_example_is_signed_and_hands_its_chain_on`, `src/signature/tests.rs` `an_aws_chunked_body_is_bound_to_the_length_and_trailer_it_declares` -- atomos refuses `x-amz-trailer` beside a body in no aws-chunked form, signed or not
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `configured_allowlist_permits_unsigned_request_metadata` -- not ported: the crate has nothing to switch; it always takes the strict side, held by `src/signature/tests.rs` `an_unsigned_amz_header_is_refused`
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `configured_allowlist_permits_the_named_unsigned_header` -- not ported: the crate has nothing to switch; it always takes the strict side, held by `src/signature/tests.rs` `an_unsigned_amz_header_is_refused`
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `allowlist_entry_is_matched_case_sensitively` -> `src/signature/tests.rs` `an_unsigned_amz_header_is_refused` -- the crate has nothing to switch; it always takes the strict side
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `presigned_url_is_rejected_when_the_path_is_disabled` -- not ported: a switch that turns presigned URLs off; the crate has nothing to switch and always serves them (`src/signature/tests.rs` `aws_s_presigned_url_example_is_signed_and_its_body_unsigned`)
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `disabling_presigned_urls_leaves_header_auth_working` -- not ported: a switch that turns presigned URLs off; the crate has nothing to switch, header signing held by `src/signature/tests.rs` `aws_s_get_object_example_is_signed_by_its_key`
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `signed_post_form_is_rejected_when_the_path_is_disabled` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- the crate has nothing to switch; it always takes the strict side, a POST form refused as NotImplemented
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `disabling_post_signatures_leaves_anonymous_forms_untouched` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- atomos refuses an unsigned form too, POST object not being served
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `unsigned_content_sha256_is_still_accepted_on_header_auth` -- not ported: no atomos test leaves `x-amz-content-sha256` out of SignedHeaders; `verify` exempts it, its value being the payload line
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `changed_content_sha256_is_rejected_on_header_auth` -- not ported: no atomos test leaves `x-amz-content-sha256` out of SignedHeaders; `verify` exempts it, its value being the payload line
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `presigned_content_sha256_is_bound_when_listed_in_signed_headers` -> `src/signature/tests.rs` `a_presigned_request_with_a_digest_checks_its_body_against_it`, `src/signature/tests.rs` `a_presigned_url_binds_the_content_header_it_comes_with`, `src/signature/tests.rs` `a_header_signed_request_without_its_parts_is_refused` -- there unlisted: the value is the payload line either way, a listed header missing refused
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `presigned_content_sha256_listed_but_not_the_payload_line_is_rejected` -> `src/signature/tests.rs` `a_presigned_url_binds_the_content_header_it_comes_with` -- there unlisted: the value is the payload line either way
- `s3s:crates/s3s/src/ops/tests/signature_coverage.rs` `unsigned_unsigned_payload_marker_is_accepted_on_header_auth` -- not ported: no atomos test leaves `x-amz-content-sha256` out of SignedHeaders; `verify` exempts it, its value being the payload line (signed, held by `src/signature/tests.rs` `a_header_signed_request_that_commits_to_no_body_reads_its_body_unsigned`)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `raw_path_fallback_rejects_missing_or_mismatched_signatures` -- not ported: s3s's second try with the raw path's canonical request; atomos makes one canonical path, by SigV4's UriEncode (`src/signature/canonical.rs` `a_path_is_decoded_and_encoded_again_as_uri_encode_does`)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `sig_v2_header_auth_rejected_when_disabled` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- the crate has nothing to switch; it always takes the strict side, answering NotImplemented where s3s answers AccessDenied
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `sig_v2_passes_gate_when_enabled` -- not ported: the crate has nothing to switch; it always takes the strict side, held by `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `sig_v2_header_auth_accepts_fresh_date` -- not ported: SigV2's verification; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `sig_v2_header_auth_rejects_stale_date` -- not ported: SigV2's verification; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `sig_v2_rejects_an_appended_unsigned_amz_header` -- not ported: SigV2's verification; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `sig_v2_header_auth_rejects_future_date` -- not ported: SigV2's verification; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `sig_v2_header_auth_rejects_invalid_date_format` -- not ported: SigV2's verification; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `sig_v2_header_auth_prefers_x_amz_date` -- not ported: SigV2's verification; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `v4_header_auth_with_port_in_signed_host` -- not ported: no atomos test signs a Host with a port; `verify` signs Host's value as it is, port and all
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `v4_header_auth_rejects_wrong_region` -> `src/signature/tests.rs` `a_scope_or_a_time_that_is_not_the_request_s_is_refused` -- the region expected is always us-east-1
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `v4_header_auth_rejects_empty_region_before_key_lookup` -> `src/signature/credential.rs` `each_part_that_is_not_sigv4_s_is_named`, `src/signature/tests.rs` `every_refusal_is_answered_with_s3_s_code_for_it` -- refused as a malformed credential, read before any key is asked for
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `v4_header_auth_rejects_unsupported_algorithm` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`, `src/signature/authorization.rs` `each_way_a_header_is_not_sigv4_s_is_named` -- SigV4a's ECDSA is NotImplemented; another token is a malformed header, AuthorizationHeaderMalformed
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `v4_header_auth_accepts_configured_service` -- not ported: the crate has nothing to switch; it always takes the strict side, held by `src/signature/tests.rs` `a_scope_or_a_time_that_is_not_the_request_s_is_refused`
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `v4_header_auth_accepts_standard_and_raw_uri_path_signatures` -- not ported: a path signed with its reserved characters raw, which s3s accepts by a second canonical request; atomos makes one, by SigV4's UriEncode (`src/signature/canonical.rs` `a_path_is_decoded_and_encoded_again_as_uri_encode_does`)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `v4_header_auth_accepts_rest_base64_content_sha256` -> `src/signature/payload.rs` `a_value_of_no_form_is_refused` -- atomos refuses a Base64 digest, S3 Tables' REST form not being served
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `v4_header_auth_uses_http2_authority_for_signed_host` -- not ported: a signed host read from the URI's authority where Host is missing; atomos reads Host alone and refuses a target in absolute form (`src/signature/tests.rs` `a_target_in_absolute_form_is_refused`)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `v4_header_auth_raw_uri_path_signature_seeds_streaming_body` -- not ported: a raw path's signature seeding a chunked body, which s3s accepts by a second canonical request; atomos makes one, by SigV4's UriEncode (`src/signature/canonical.rs` `a_path_is_decoded_and_encoded_again_as_uri_encode_does`)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `v2_header_auth_returns_no_region` -- not ported: SigV2's verification; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `v4_header_auth_rejects_stale_request_time` -> `src/signature/tests.rs` `a_scope_or_a_time_that_is_not_the_request_s_is_refused`
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `repeated_authorization_is_rejected_by_v2_check` -> `src/signature/tests.rs` `an_authorization_header_given_twice_is_refused_never_anonymous`, `src/signature/tests.rs` `every_refusal_is_answered_with_s3_s_code_for_it` -- refused before any value is read, SigV2's or SigV4's
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `repeated_authorization_is_rejected_by_v4_check` -> `src/signature/tests.rs` `an_authorization_header_given_twice_is_refused_never_anonymous`, `src/signature/tests.rs` `every_refusal_is_answered_with_s3_s_code_for_it`
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `non_utf8_authorization_is_rejected_by_v4_check` -> `src/signature/tests.rs` `a_header_signed_request_without_its_parts_is_refused`, `src/signature/tests.rs` `every_refusal_is_answered_with_s3_s_code_for_it`
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `presigned_with_repeated_authorization_is_rejected_as_two_mechanisms` -> `src/signature/tests.rs` `an_authorization_header_given_twice_is_refused_never_anonymous`, `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- the repeated header is refused first, NotImplemented; one header beside a presigned query is InvalidArgument
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `presigned_with_single_authorization_is_rejected_as_two_mechanisms` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`, `src/signature/tests.rs` `every_refusal_is_answered_with_s3_s_code_for_it`
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `dispatcher_answers_presigned_with_repeated_authorization_as_two_mechanisms` -> `src/signature/tests.rs` `an_authorization_header_given_twice_is_refused_never_anonymous`, `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- the repeated header is refused first, NotImplemented; one header beside a presigned query is InvalidArgument
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `presigned_v2_with_authorization_is_rejected_as_two_mechanisms` -- not ported: SigV2's presigned query beside a header; SigV2 is not served and is refused before the ways are counted (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `absent_authorization_is_not_rejected` -> `src/signature/tests.rs` `a_request_signed_in_no_way_is_anonymous`
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `repeated_authorization_is_not_served_as_anonymous` -> `src/signature/tests.rs` `an_authorization_header_given_twice_is_refused_never_anonymous`, `src/signature/tests.rs` `a_request_signed_in_no_way_is_anonymous` -- the handler that is never reached is the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `v4_header_auth_rejects_a_region_longer_than_64_bytes` -> `src/signature/credential.rs` `each_part_that_is_not_sigv4_s_is_named` -- atomos's bound is 32 bytes
- `s3s:crates/s3s/src/ops/tests/signature_header_auth.rs` `v4_header_auth_accepts_a_64_byte_region_when_the_signature_matches` -> `src/signature/credential.rs` `each_part_that_is_not_sigv4_s_is_named`, `src/signature/tests.rs` `a_scope_or_a_time_that_is_not_the_request_s_is_refused` -- atomos refuses it: a region is at most 32 bytes, and us-east-1
- `s3s:crates/s3s/src/ops/tests/signature_parsing.rs` `sig_v2_headers_rejects_non_utf8_amz_header` -- not ported: SigV2's string to sign; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_parsing.rs` `extract_authorization_v4_rejects_invalid_signature_with_signature_error` -> `src/signature/authorization.rs` `each_way_a_header_is_not_sigv4_s_is_named` -- a signature not of 64 lower-case digits is a malformed header, AuthorizationHeaderMalformed, not SignatureDoesNotMatch
- `s3s:crates/s3s/src/ops/tests/signature_parsing.rs` `extract_authorization_v4_rejects_malformed_header_with_invalid_request` -> `src/signature/tests.rs` `a_header_signed_request_without_its_parts_is_refused`, `src/signature/tests.rs` `every_refusal_is_answered_with_s3_s_code_for_it` -- answered AuthorizationHeaderMalformed, as S3 answers, not InvalidRequest
- `s3s:crates/s3s/src/ops/tests/signature_parsing.rs` `sig_v2_headers_skips_non_utf8_non_amz_header` -- not ported: SigV2's string to sign; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_parsing.rs` `test_extract_amz_content_sha256_missing` -> `src/signature/tests.rs` `a_request_signed_in_no_way_is_anonymous`, `src/signature/tests.rs` `a_header_signed_request_without_its_parts_is_refused` -- missing, an anonymous body is unsigned and a header-signed request refused
- `s3s:crates/s3s/src/ops/tests/signature_parsing.rs` `test_extract_amz_content_sha256_present` -> `src/signature/payload.rs` `every_value_sigv4_names_is_read_to_what_it_says`
- `s3s:crates/s3s/src/ops/tests/signature_parsing.rs` `test_extract_amz_content_sha256_invalid` -> `src/signature/payload.rs` `a_value_of_no_form_is_refused`
- `s3s:crates/s3s/src/ops/tests/signature_parsing.rs` `collect_signed_headers_preserves_duplicate_arrival_order` -> `src/signature/canonical.rs` `a_header_s_values_are_trimmed_collapsed_and_joined` -- a header's values joined in the order they came
- `s3s:crates/s3s/src/ops/tests/signature_parsing.rs` `collect_signed_headers_rejects_missing_header` -> `src/signature/tests.rs` `a_header_signed_request_without_its_parts_is_refused`
- `s3s:crates/s3s/src/ops/tests/signature_parsing.rs` `collect_signed_headers_rejects_non_utf8_values` -> `src/signature/tests.rs` `a_header_signed_request_without_its_parts_is_refused`
- `s3s:crates/s3s/src/ops/tests/signature_parsing.rs` `collect_signed_headers_uses_missing_header_fallback` -- not ported: a missing Host taken from the URI's authority; atomos reads Host alone and refuses a target in absolute form (`src/signature/tests.rs` `a_target_in_absolute_form_is_refused`)
- `s3s:crates/s3s/src/ops/tests/signature_post_signature.rs` -- not ported: the POST policy's form and signature (`## Not taken`: `s3s-sigv4:crates/s3s-sigv4/src/post_signature.rs`, `s3s:crates/s3s/src/post_policy.rs`); a POST form is refused by name, held by `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `v4_presigned_url_rejects_invalid_expires_as_authorization_query_error` -> `src/signature/tests.rs` `a_presigned_url_past_its_validity_or_from_the_future_is_refused`, `src/signature/tests.rs` `every_refusal_is_answered_with_s3_s_code_for_it`
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `v4_presigned_url_accepts_expires_beyond_aws_default_when_configured` -- not ported: the crate has nothing to switch; it always takes the strict side, held by `src/signature/tests.rs` `a_presigned_url_past_its_validity_or_from_the_future_is_refused`
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `x_amz_expires_limit_applies_only_to_presigned_query_auth` -> `src/signature/presigned.rs` `a_presigned_url_s_parameters_without_its_algorithm_are_refused`, `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- atomos refuses `X-Amz-Expires` without `X-Amz-Algorithm` rather than read the request as unsigned; beside a header it is two ways, InvalidArgument
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `sig_v2_presigned_url_rejected_when_disabled` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- the crate has nothing to switch; it always takes the strict side, answering NotImplemented where s3s answers AccessDenied
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `v4_presigned_url_rejects_unknown_service` -> `src/signature/tests.rs` `a_scope_or_a_time_that_is_not_the_request_s_is_refused` -- held in a header; atomos answers another service with AuthorizationHeaderMalformed on either path, s3s with NotImplemented
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `v4_presigned_url_rejects_wrong_region` -> `src/signature/tests.rs` `a_scope_or_a_time_that_is_not_the_request_s_is_refused` -- held in a header; atomos answers a region not us-east-1 with AuthorizationHeaderMalformed on either path, where S3 answers a presigned URL with AuthorizationQueryParametersError
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `v4_presigned_url_rejects_empty_region_as_query_error` -> `src/signature/presigned.rs` `each_way_the_parameters_are_not_sigv4_s_is_named`, `src/signature/credential.rs` `each_part_that_is_not_sigv4_s_is_named` -- a malformed credential in the query, AuthorizationQueryParametersError
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `v4_presigned_url_accepts_standard_and_raw_uri_path_signatures` -- not ported: a path signed with its reserved characters raw, which s3s accepts by a second canonical request; atomos makes one, by SigV4's UriEncode (`src/signature/canonical.rs` `a_path_is_decoded_and_encoded_again_as_uri_encode_does`)
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `v4_presigned_url_uses_http2_authority_for_signed_host` -- not ported: a signed host read from the URI's authority where Host is missing; atomos reads Host alone and refuses a target in absolute form (`src/signature/tests.rs` `a_target_in_absolute_form_is_refused`)
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `v4_presigned_url_with_port_in_signed_host` -- not ported: no atomos test signs a Host with a port; `verify` signs Host's value as it is, port and all
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `sig_v2_vhost_presigned_url_with_port_uses_wire_host` -- not ported: SigV2's presigned URL; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `v4_presigned_url_put_with_valid_content_sha256` -> `src/signature/tests.rs` `a_presigned_request_with_a_digest_checks_its_body_against_it`
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `v4_presigned_url_put_rejects_an_unsigned_streaming_marker` -> `src/signature/tests.rs` `a_presigned_url_binds_the_content_header_it_comes_with` -- refused as a streaming form behind a presigned URL, NotImplemented, before the signature is checked
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `v4_presigned_url_put_rejects_a_signed_streaming_marker` -> `src/signature/tests.rs` `a_presigned_url_binds_the_content_header_it_comes_with`
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `sig_v2_presigned_url_rejects_expiration_beyond_max_expires` -- not ported: SigV2's presigned URL; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `sig_v2_presigned_url_accepts_expiration_within_max_expires` -- not ported: SigV2's presigned URL; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `sig_v2_presigned_url_rejects_expired_request_with_access_denied` -- not ported: SigV2's presigned URL; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `sig_v2_presigned_url_accepts_expiration_equal_to_max_expires` -- not ported: SigV2's presigned URL; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `sig_v2_presigned_url_accepts_far_future_expiration_when_limit_is_zero` -- not ported: SigV2's presigned URL; SigV2 is not served, refused by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `v4_presigned_url_accepts_expires_beyond_default_when_limit_is_zero` -- not ported: the crate has nothing to switch; it always takes the strict side, held by `src/signature/tests.rs` `a_presigned_url_past_its_validity_or_from_the_future_is_refused`
- `s3s:crates/s3s/src/ops/tests/signature_presigned_url.rs` `v4_presigned_url_rejects_an_unsigned_declaration` -- not ported: s3s's own `x-s3s-payload-length` extension; atomos carries no such header
- `s3s:crates/s3s/src/ops/tests/signature_signed_host.rs` `unsigned_host_is_rejected_by_default_and_the_check_can_be_disabled` -> `src/signature/tests.rs` `an_unsigned_or_repeated_host_is_refused`, `src/signature/canonical.rs` `signed_headers_are_lower_case_ascending_and_each_once` -- the crate has nothing to switch; it always takes the strict side, and a signed list naming `Host` in capitals is refused as malformed
- `s3s:crates/s3s/src/ops/tests/signature_signed_host.rs` `unsigned_host_is_rejected_by_default_on_header_auth` -> `src/signature/tests.rs` `an_unsigned_or_repeated_host_is_refused`
- `s3s:crates/s3s/src/ops/tests/signature_signed_host.rs` `unsigned_host_is_accepted_when_the_check_is_disabled_on_header_auth` -- not ported: the crate has nothing to switch; it always takes the strict side, held by `src/signature/tests.rs` `an_unsigned_or_repeated_host_is_refused`
- `s3s:crates/s3s/src/ops/tests/signature_signed_host.rs` `signed_host_is_accepted_when_required_on_header_auth` -> `src/signature/tests.rs` `aws_s_get_object_example_is_signed_by_its_key` -- the crate has nothing to switch; Host is always required signed
- `s3s:crates/s3s/src/ops/tests/signature_signed_host.rs` `unsigned_host_is_rejected_by_default_on_presigned_url` -> `src/signature/tests.rs` `an_unsigned_or_repeated_host_is_refused`
- `s3s:crates/s3s/src/ops/tests/signature_signed_host.rs` `unsigned_host_is_accepted_when_the_check_is_disabled_on_presigned_url` -- not ported: the crate has nothing to switch; it always takes the strict side, held by `src/signature/tests.rs` `an_unsigned_or_repeated_host_is_refused`
- `s3s:crates/s3s/src/ops/tests/signature_signed_host.rs` `signed_host_is_accepted_when_required_on_presigned_url` -> `src/signature/tests.rs` `aws_s_presigned_url_example_is_signed_and_its_body_unsigned` -- the crate has nothing to switch; Host is always required signed
- `s3s:crates/s3s/src/ops/tests/signature_sts.rs` -- not ported: STS requests signed over their body, served on s3s's STS route (`## Not taken`: `s3s:crates/s3s/src/route.rs`); atomos serves S3 alone, `sts` refused as a credential's service
- `s3s:crates/s3s/src/ops/tests/virtual_hosted_style_hint.rs` `actionable_501_for_virtual_hosted_style_without_s3_host` -- not ported: the hint an error body gives where s3s has no `S3Host`; atomos's domains are always given, and error bodies are the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/virtual_hosted_style_hint.rs` `get_virtual_hosted_style_without_s3_host_passes_through` -> `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style`, `src/operation/tests.rs` `every_served_operation_s_documented_request_is_routed_to_it` -- read path-style, `GET /` is ListBuckets
- `s3s:crates/s3s/src/ops/tests/virtual_hosted_style_hint.rs` `no_hint_for_non_virtual_hosted_style_hosts` -- not ported: the hint an error body gives where s3s has no `S3Host`; atomos's domains are always given, and error bodies are the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/ops/tests/virtual_hosted_style_hint.rs` `put_virtual_hosted_style_with_s3_host_passes` -> `src/address.rs` `a_virtual_hosted_request_takes_its_bucket_from_the_host`, `src/operation/tests.rs` `every_served_operation_s_documented_request_is_routed_to_it` -- the bucket from the host, `PUT` of a bucket CreateBucket
- `s3s:crates/s3s/src/ops/tests/virtual_hosted_style_hint.rs` `virtual_hosted_style_hint_does_not_expose_internal_api` -- not ported: the hint an error body gives where s3s has no `S3Host`; atomos's domains are always given, and error bodies are the service layer's (M23.1 part 2)
- `s3s:crates/s3s/src/path.rs` `bucket_naming_rules` -> `src/address.rs` `a_bucket_s_name_is_held_to_every_one_of_s3_s_rules`
- `s3s:crates/s3s/src/path.rs` `path_style` -> `src/address.rs` `a_path_style_request_addresses_the_service_a_bucket_or_an_object`, `src/address.rs` `broken_escapes_keys_not_utf_8_bad_hosts_and_bad_paths_are_refused`, `src/address.rs` `a_bucket_s_name_is_held_to_every_one_of_s3_s_rules`, `src/address.rs` `a_key_of_the_longest_length_is_read_and_one_byte_more_is_refused`
- `s3s:crates/s3s/src/path.rs` `virtual_hosted_style` -> `src/address.rs` `a_virtual_hosted_request_takes_its_bucket_from_the_host`, `src/address.rs` `a_path_style_request_addresses_the_service_a_bucket_or_an_object`, `src/address.rs` `a_host_under_no_configured_domain_addresses_path_style` -- a host under no domain addresses path-style, where upstream takes it for the bucket
- `s3s:crates/s3s/src/path.rs` `test_path_style_with_custom_validation` -> `src/address.rs` `a_bucket_s_name_is_held_to_every_one_of_s3_s_rules` -- always refused: one reader, no validator to relax
- `s3s:crates/s3s/src/path.rs` `test_virtual_hosted_style_with_custom_validation` -> `src/address.rs` `a_virtual_hosted_request_takes_its_bucket_from_the_host`, `src/address.rs` `a_bucket_s_name_is_held_to_every_one_of_s3_s_rules` -- a host is read in lower case, a host name having no case, and its bucket held to the same rules; no validator to relax
- `s3s:crates/s3s/src/path.rs` `test_path_style_validation_fallback` -- not ported: that the plain reader uses the default of s3s's pluggable bucket-name validator (`## Not taken`: `s3s:crates/s3s/src/validation.rs`); atomos has one reader
- `s3s:crates/s3s/src/path.rs` `test_virtual_hosted_style_validation_fallback` -- not ported: that the plain reader uses the default of s3s's pluggable bucket-name validator (`## Not taken`: `s3s:crates/s3s/src/validation.rs`); atomos has one reader
- `s3s:crates/s3s/src/path.rs` `test_path_style_normalize_forward_slash` -> `src/address.rs` `the_key_is_decoded_once_and_an_encoded_slash_never_ends_the_bucket` -- a key's slashes are kept as written, where upstream, switched to, collapses its leading ones
- `s3s:crates/s3s/src/path.rs` `test_virtual_hosted_style_normalize_forward_slash` -> `src/address.rs` `the_key_is_decoded_once_and_an_encoded_slash_never_ends_the_bucket` -- a key's slashes are kept as written, in either style by the one reader, where upstream, switched to, collapses its leading ones
- `s3s:crates/s3s/src/path.rs` `s3path_root_accessors` -- not ported: accessors of s3s's S3Path; atomos's Address is an enum its caller matches
- `s3s:crates/s3s/src/path.rs` `s3path_bucket_accessors` -- not ported: accessors of s3s's S3Path; atomos's Address is an enum its caller matches
- `s3s:crates/s3s/src/path.rs` `s3path_object_accessors` -- not ported: accessors of s3s's S3Path; atomos's Address is an enum its caller matches
- `s3s:crates/s3s/src/path.rs` `check_key_boundary` -> `src/address.rs` `a_key_of_the_longest_length_is_read_and_one_byte_more_is_refused`
- `s3s:crates/s3s/src/path.rs` `virtual_hosted_no_bucket_fallback` -> `src/address.rs` `a_path_style_request_addresses_the_service_a_bucket_or_an_object`
- `s3s:crates/s3s/src/path.rs` `virtual_hosted_invalid_path` -> `src/address.rs` `broken_escapes_keys_not_utf_8_bad_hosts_and_bad_paths_are_refused` -- the path's leading slash is held before the host is looked at, in either style
- `s3s:crates/s3s/src/path.rs` `virtual_hosted_key_too_long` -> `src/address.rs` `a_key_of_the_longest_length_is_read_and_one_byte_more_is_refused` -- one bound for either style
- `s3s:crates/s3s/src/path.rs` `bucket_name_edge_cases` -> `src/address.rs` `a_bucket_s_name_is_held_to_every_one_of_s3_s_rules`
- `s3s:crates/s3s/src/path.rs` `parse_s3_path_error_display` -> `src/address.rs` `names_are_written_as_they_are_and_errors_say_their_reason`
- `s3s:crates/s3s/src/path.rs` `key_name_normalize_forward_slash` -- not ported: s3s's helper collapsing a key's leading and repeated slashes, which atomos does not have: a key is kept as written (`src/address.rs` `the_key_is_decoded_once_and_an_encoded_slash_never_ends_the_bucket`)
- `s3s:crates/s3s/src/post_policy.rs` -- not ported: the POST policy document and its conditions (`## Not taken`: `s3s:crates/s3s/src/post_policy.rs`)
- `s3s:crates/s3s/src/protocol.rs` -- not ported: the HTTP request, response, error and trailer handle types of s3s's asynchronous service (`## Not taken`: `s3s:crates/s3s/src/protocol.rs`)
- `s3s:crates/s3s/src/region.rs` -- not ported: the typed region; the region is the credential's scope, read by `src/signature/credential.rs` (`## Not taken`: `s3s:crates/s3s/src/region.rs`)
- `s3s:crates/s3s/src/route.rs` -- not ported: custom routes beside S3's, an STS AssumeRole route among them (`## Not taken`: `s3s:crates/s3s/src/route.rs`)
- `s3s:crates/s3s/src/s3_op.rs` -- not ported: the operation's name handed to hooks (`## Not taken`: `s3s:crates/s3s/src/s3_op.rs`)
- `s3s:crates/s3s/src/service.rs` -- not ported: the service, its builder and its request log (`## Not taken`: `s3s:crates/s3s/src/service.rs`)
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `to_s3_error_code_maps_all_variants` -- not ported: the S3 codes of the adapter's errors, in a file the crate does not follow; the code a refused body is answered with is the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `message_is_shape_specific` -- not ported: the S3 messages of the adapter's errors, in a file the crate does not follow; the answer to a refused body is the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `unsigned_chunk_streams_fragments_incrementally` -> `src/chunked/tests.rs` -- the property `any_fragmentation_decodes_as_one_push` pushes unsigned pieces down to a byte; no test asserts a piece is delivered before its chunk ends
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `unsigned_chunk_streams_crlf_split_across_fragments` -> `src/chunked/tests.rs` -- the property `any_fragmentation_decodes_as_one_push`, any split, a chunk's CRLF included
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `unsigned_chunk_streaming_error_paths` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- its malformed CRLF; the underlying-error cases have no counterpart, atomos reads no stream
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `signed_chunk_propagates_underlying_error` -- not ported: an error of the polled body stream, in a file the crate does not follow; atomos's decoder does no input or output
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `signed_chunk_rejects_oversized_declaration` -> `src/chunked/tests.rs` `a_signed_chunk_of_the_limit_is_decoded_and_one_byte_more_refused_at_its_size_line` -- refused at its size line with nothing held
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `unsigned_chunk_accepts_oversized_declaration` -> `src/chunked/tests.rs` `a_signed_chunk_of_the_limit_is_decoded_and_one_byte_more_refused_at_its_size_line` -- held for signed chunks only; no test pushes an unsigned chunk above the limit
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `unsigned_chunk_overrun_rejected_when_declaration_exceeded` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- atomos refuses the chunk at its size line
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `unsigned_chunk_shortfall_rejected_when_declaration_not_met` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- refused at the completion chunk as shorter than declared
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `example_put_object_chunked_stream` -> `src/chunked/tests.rs` `aws_s_streaming_example_is_decoded_whole_and_a_byte_at_a_time`, `tests/request.rs` `aws_s_streaming_example_is_verified_and_its_body_decoded_along_its_chain` -- AWS's streaming example
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `example_put_object_chunked_stream_with_trailers` -> `src/chunked/tests.rs` `aws_s_example_with_a_trailer_is_decoded_and_its_checksum_given_out` -- AWS's example with its last line's CRLF and the empty line; atomos refuses a trailer line cut before its CRLF
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `signed_missing_trailer_block_has_its_own_error` -> `src/chunked/tests.rs` `the_last_empty_line_may_be_left_out_at_the_input_s_end` -- held there for an unsigned body only, refused as the declared header missing; its S3 code is the service layer's
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `signed_empty_trailer_block_still_maps_to_incomplete_body` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- held there for an unsigned body only, refused as the declared header missing; its S3 code is the service layer's
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `unsigned_body_without_the_completion_chunk_is_incomplete` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- the refusal; its S3 code and message are the service layer's
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `signed_body_without_the_completion_chunk_is_incomplete` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- held there for an unsigned body only; its S3 code and message are the service layer's
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `unsigned_payload_with_trailer_minimal` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- a trailer signature in an unsigned body is refused
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `unsigned_payload_with_trailer_no_signature` -> `src/chunked/trailer.rs` `names_are_folded_values_trimmed_and_the_canonical_form_sorted`, `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- two headers read with their values trimmed; atomos refuses the upstream body's last line, cut before its CRLF, as incomplete
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_format_error_invalid_chunk_size` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/line.rs` `a_line_outside_the_grammar_is_refused`
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_format_error_missing_crlf` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- the input ending inside a size line is incomplete
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_signature_mismatch` -> `src/chunked/tests.rs` `a_chain_broken_at_any_chunk_is_refused_before_that_chunk_is_delivered`
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_incomplete_stream` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- the input ending inside a chunk
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_incomplete_stream_signed` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- held there for an unsigned body only; a signed chunk cut short is held and never delivered
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_underlying_error` -- not ported: an error of the polled body stream and its source, in a file the crate does not follow; atomos's decoder does no input or output
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_signed_mode_requires_signature` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal`
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_trailer_signature_in_unsigned_mode_is_rejected` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- a trailer signature in an unsigned body; atomos ends the body at the first empty line
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_trailer_format_error_invalid_header` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- a trailer line without a colon; atomos ends the body at the first empty line
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_limits_constants_exist` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/tests.rs` `a_declaration_outside_the_form_or_the_names_is_refused_before_a_byte_is_read`, `src/chunked/line.rs` `sixteen_digits_are_read_and_seventeen_are_refused` -- atomos's bounds pinned by their refusals: 4 KiB, eight headers, the longest size line
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_normal_sized_trailers_work` -> `src/chunked/tests.rs` `a_declaration_outside_the_form_or_the_names_is_refused_before_a_byte_is_read` -- atomos holds a trailer to eight declared headers; fifty are refused at the declaration
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_chunk_meta_too_large` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- a size line past its longest; its S3 code is the service layer's
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_trailers_too_large` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- a section past atomos's 4 KiB bound
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `test_too_many_trailer_headers` -> `src/chunked/tests.rs` `a_declaration_outside_the_form_or_the_names_is_refused_before_a_byte_is_read`, `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- more than eight names refused at the declaration, an undeclared header in the body
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `propagates_pending_from_the_body` -- not ported: Pending from the polled body stream, in a file the crate does not follow; atomos's decoder is pushed bytes, no async
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `forwards_the_exact_remaining_length` -- not ported: the adapter's remaining length for s3s's ByteStream, in a file the crate does not follow; the caller of atomos's decoder knows the length it declared
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `debug_reports_the_adapter_and_the_handle` -- not ported: the Debug of the adapter and of s3s's TrailingHeaders, in a file the crate does not follow; atomos's decoder derives its Debug
- `s3s:crates/s3s/src/stream/aws_chunked_stream.rs` `required_trailers_reach_the_decoder` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- the declared names reach the decoder through its constructor; refused as the declared header missing
- `s3s:crates/s3s/src/stream/mod.rs` -- not ported: the asynchronous byte stream and its remaining length, which the crate does not follow; atomos's decoder is pushed bytes, no async (CONTRIBUTING section 14)
- `s3s:crates/s3s/src/stream/upload_stream.rs` `to_s3_error_code_maps_all_variants` -- not ported: the S3 codes of the stream's errors; DigestCheck answers Mismatch, and the code it is answered with is the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/src/stream/upload_stream.rs` `single_chunk_success` -> `src/signature/payload.rs` `a_body_is_the_one_signed_only_with_every_byte`, `src/signature/tests.rs` `aws_s_put_object_example_is_signed_and_its_body_checked`
- `s3s:crates/s3s/src/stream/upload_stream.rs` `sha256_mismatch` -> `src/signature/payload.rs` `a_body_is_the_one_signed_only_with_every_byte` -- refused at `finish`, once the body has come
- `s3s:crates/s3s/src/stream/upload_stream.rs` `length_mismatch_extra_bytes` -- not ported: bytes past the declared length whose digest is the signed one; DigestCheck checks the digest alone, the body's length is the HTTP binding's, the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/src/stream/upload_stream.rs` `incomplete_stream` -> `src/signature/payload.rs` `a_body_is_the_one_signed_only_with_every_byte` -- a body cut short is refused as a mismatch at `finish`
- `s3s:crates/s3s/src/stream/upload_stream.rs` `zero_length_success` -> `src/signature/tests.rs` `aws_s_get_object_example_is_signed_by_its_key` -- an empty body checked against the SHA-256 of nothing
- `s3s:crates/s3s/src/stream/upload_stream.rs` `extra_payload_after_completion` -- not ported: bytes after the declared length; the body's length is the HTTP binding's, the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/src/stream/upload_stream.rs` `propagate_underlying_error` -- not ported: an error of the polled body stream and its source; DigestCheck is fed bytes and does no input or output
- `s3s:crates/s3s/src/time.rs` -- not ported: the clock wrapper; the time a request is judged at is its caller's (`## Not taken`: `s3s:crates/s3s/src/time.rs`)
- `s3s:crates/s3s/src/timer.rs` -- not ported: periodic ticks of an async runtime (`## Not taken`: `s3s:crates/s3s/src/timer.rs`)
- `s3s:crates/s3s/src/utils/format.rs` -- not ported: s3s's formatting of header values (`## Not taken`: `s3s:crates/s3s/src/utils/`)
- `s3s:crates/s3s/src/validation.rs` `test_default_validation` -> `src/address.rs` `a_bucket_s_name_is_held_to_every_one_of_s3_s_rules`
- `s3s:crates/s3s/src/validation.rs` `test_relaxed_validation` -- not ported: the crate has nothing to switch; it always takes the strict side, held by `src/address.rs` `a_bucket_s_name_is_held_to_every_one_of_s3_s_rules`
- `s3s:crates/s3s/src/xml/mod.rs` `etag_xml_serialization_uses_literal_quotes_not_entities` -- not ported: XML serialisation (crates/s3s/src/xml/ser.rs, which the crate does not follow); atomos-s3 writes no XML, answers being the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/src/xml/mod.rs` `etag_xml_serialization_long_value_uses_literal_quotes` -- not ported: XML serialisation (crates/s3s/src/xml/ser.rs, which the crate does not follow); atomos-s3 writes no XML, answers being the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/src/xml/mod.rs` `etag_deserialize_rejects_control_chars_in_fallback` -> `src/bodies/completion.rs` `completions_that_do_not_read_are_refused_by_name`, `src/etag.rs` `values_of_no_tag_s_form_or_with_a_character_no_tag_holds_are_refused`
- `s3s:crates/s3s/src/xml/mod.rs` `etag_deserialize_rejects_non_ascii_in_fallback` -> `src/bodies/completion.rs` `completions_that_do_not_read_are_refused_by_name`, `src/etag.rs` `values_of_no_tag_s_form_or_with_a_character_no_tag_holds_are_refused`
- `s3s:crates/s3s/src/xml/mod.rs` `etag_deserialize_fallback_accepts_roundtrippable_values` -> `src/bodies/deletion.rs` `deletes_atomos_cannot_serve_as_written_are_refused_by_name`, `src/etag.rs` `values_of_no_tag_s_form_or_with_a_character_no_tag_holds_are_refused` -- an unquoted tag holding a space, a quote or a tab is refused, where upstream reads it
- `s3s:crates/s3s/src/xml/mod.rs` `completed_multipart_upload_rejects_fuzz_crash_input` -> `src/bodies/completion.rs` `completions_that_do_not_read_are_refused_by_name`
- `s3s:crates/s3s/src/xml/mod.rs` `create_session_output_xml_serialization` -- not ported: XML serialisation of CreateSession's answer (crates/s3s/src/xml/ser.rs, which the crate does not follow); atomos-s3 writes no XML, and CreateSession is a directory bucket's, refused by name
- `s3s:crates/s3s/src/xml/mod.rs` `deser_plain_text` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_empty_element` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_quot_entity` -> `src/bodies/completion.rs` `s3_s_example_reads_as_its_parts` -- an ETag written with `&quot;`
- `s3s:crates/s3s/src/xml/mod.rs` `deser_amp_entity` -> `src/bodies/deletion.rs` `s3_s_example_reads_in_its_namespace_and_in_none` -- a key written `a&amp;b`
- `s3s:crates/s3s/src/xml/mod.rs` `deser_lt_entity` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_gt_entity` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_apos_entity` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_all_entities_sequence` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_mixed_text_and_entities` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_entity_at_start` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_entity_at_end` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_only_entity` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_unknown_entity_returns_error` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_consecutive_entities` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_entity_with_leading_trailing_text` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `text_direct_plain` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `text_direct_eof_no_content` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `text_direct_eof_after_text` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `text_direct_start_event_immediate` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `text_direct_start_event_inside_content` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `text_direct_only_entity` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `text_direct_multiple_entities` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `text_direct_text_across_multiple_events` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `text_direct_leading_entity` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `text_direct_trailing_entity` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_preserves_whitespace` -> `src/bodies/deletion.rs` `s3_s_example_reads_in_its_namespace_and_in_none` -- a key's leading and trailing spaces kept
- `s3s:crates/s3s/src/xml/mod.rs` `deser_preserves_newlines` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_tab_characters` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_numeric_char_ref_resolved` -- not ported: the text reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_xml_declaration_is_ignored` -> `src/bodies/deletion.rs` `s3_s_example_reads_in_its_namespace_and_in_none` -- S3's example begins with its declaration
- `s3s:crates/s3s/src/xml/mod.rs` `deser_empty_element_tag` -> `src/bodies/bucket_configuration.rs` `a_configuration_reads_as_the_region_it_asks_for` -- `<LocationConstraint/>` reads as no region
- `s3s:crates/s3s/src/xml/mod.rs` `deser_s3_etag_roundtrip_like` -> `src/bodies/completion.rs` `s3_s_example_reads_as_its_parts` -- an ETag written with `&quot;` read; atomos-s3 writes no XML
- `s3s:crates/s3s/src/xml/mod.rs` `named_element_any_matches_first_candidate` -- not ported: an element of one of several names (`named_element_any` of crates/s3s/src/xml/de.rs); each of the five bodies atomos-s3 reads has one root, read by `src/bodies/mod.rs`
- `s3s:crates/s3s/src/xml/mod.rs` `named_element_any_matches_second_candidate` -- not ported: an element of one of several names (`named_element_any` of crates/s3s/src/xml/de.rs); each of the five bodies atomos-s3 reads has one root, read by `src/bodies/mod.rs`
- `s3s:crates/s3s/src/xml/mod.rs` `named_element_any_rejects_unexpected_name` -> `src/bodies/mod.rs` `a_body_s_common_refusals_name_what_they_refuse` -- a root other than the body's is refused
- `s3s:crates/s3s/src/xml/mod.rs` `named_element_any_rejects_mismatched_end_tag` -- not ported: the well-formedness of the event reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/src/xml/mod.rs` `named_element_any_with_empty_content` -- not ported: an element of one of several names (`named_element_any` of crates/s3s/src/xml/de.rs); each of the five bodies atomos-s3 reads has one root, read by `src/bodies/mod.rs`
- `s3s:crates/s3s/src/xml/mod.rs` `named_element_any_single_candidate` -- not ported: an element of one of several names (`named_element_any` of crates/s3s/src/xml/de.rs); each of the five bodies atomos-s3 reads has one root, read by `src/bodies/mod.rs`
- `s3s:crates/s3s/src/xml/mod.rs` `named_element_any_duplicate_candidates` -- not ported: an element of one of several names (`named_element_any` of crates/s3s/src/xml/de.rs); each of the five bodies atomos-s3 reads has one root, read by `src/bodies/mod.rs`
- `s3s:crates/s3s/src/xml/mod.rs` `named_element_any_real_world_tag_names` -- not ported: the lifecycle configuration's two root names; PutBucketLifecycleConfiguration is refused by name (`src/operation/tests.rs` `an_operation_atomos_does_not_serve_is_refused_by_its_name`), its body never read
- `s3s:crates/s3s/src/xml/mod.rs` `deser_top_level_ignores_unknown_element` -> `src/bodies/mod.rs` `a_body_s_common_refusals_name_what_they_refuse`, `src/bodies/deletion.rs` `deletes_atomos_cannot_serve_as_written_are_refused_by_name` -- an element the body's shape does not have is refused, where upstream passes over one in a body's root
- `s3s:crates/s3s/src/xml/mod.rs` `deser_top_level_ignores_unknown_element_before_known` -> `src/bodies/mod.rs` `a_body_s_common_refusals_name_what_they_refuse`, `src/bodies/deletion.rs` `deletes_atomos_cannot_serve_as_written_are_refused_by_name` -- an element the body's shape does not have is refused, where upstream passes over one in a body's root
- `s3s:crates/s3s/src/xml/mod.rs` `deser_top_level_ignores_nested_unknown_element` -> `src/bodies/mod.rs` `a_body_s_common_refusals_name_what_they_refuse`, `src/bodies/deletion.rs` `deletes_atomos_cannot_serve_as_written_are_refused_by_name` -- an element the body's shape does not have is refused, where upstream passes over one in a body's root
- `s3s:crates/s3s/src/xml/mod.rs` `deser_top_level_ignores_empty_unknown_element` -> `src/bodies/mod.rs` `a_body_s_common_refusals_name_what_they_refuse`, `src/bodies/deletion.rs` `deletes_atomos_cannot_serve_as_written_are_refused_by_name` -- an element the body's shape does not have is refused, where upstream passes over one in a body's root
- `s3s:crates/s3s/src/xml/mod.rs` `deser_list_ignores_unknown_element` -> `src/bodies/tagging.rs` `tags_s3_does_not_allow_are_refused` -- an element a tag set does not have is refused, where upstream passes over it
- `s3s:crates/s3s/src/xml/mod.rs` `deser_top_level_ignores_multiple_unknown_elements` -> `src/bodies/mod.rs` `a_body_s_common_refusals_name_what_they_refuse`, `src/bodies/deletion.rs` `deletes_atomos_cannot_serve_as_written_are_refused_by_name` -- an element the body's shape does not have is refused, where upstream passes over one in a body's root
- `s3s:crates/s3s/src/xml/mod.rs` `deser_top_level_ignores_known_name_nested_in_unknown_parent` -> `src/bodies/mod.rs` `a_body_s_common_refusals_name_what_they_refuse`, `src/bodies/deletion.rs` `deletes_atomos_cannot_serve_as_written_are_refused_by_name` -- an element the body's shape does not have is refused, whatever it holds, where upstream passes over it in a body's root
- `s3s:crates/s3s/src/xml/mod.rs` `deser_nested_rejects_unknown_element` -> `src/bodies/tagging.rs` `tags_s3_does_not_allow_are_refused`, `src/bodies/deletion.rs` `deletes_atomos_cannot_serve_as_written_are_refused_by_name`
- `s3s:crates/s3s/src/xml/mod.rs` `object_user_metadata_roundtrip` -- not ported: MinIO's user metadata map, a MinIO extension of the model that atomos-s3-generator does not generate (its `## Not taken`: `s3s:codegen/src/v1/minio.rs`); atomos-s3 writes no XML
- `s3s:crates/s3s/tests/acp_idempotent.rs` -- not ported: that serialising a read AccessControlPolicy and reading it again gives it back (crates/s3s/src/xml/ser.rs, which the crate does not follow); atomos-s3 writes no XML, and reads only the grants of its two canned ACLs (`src/bodies/access_control_policy.rs`)
- `s3s:crates/s3s/tests/bodyless_http2.rs` -- not ported: s3s's service over a real HTTP/2 connection (`## Not taken`: `s3s:crates/s3s/src/service.rs`); atomos-s3 does no input or output, the service layer being roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `list_objects_input_converts_to_v2` -- not ported: a conversion between s3s's generated input structures (crates/s3s/src/dto/generated.rs, which the crate does not follow); atomos generates bindings, not structures
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `s3_error_setters_and_getters` -- not ported: s3s's S3Error (`## Not taken`: `s3s:crates/s3s/src/error/`); atomos's codes are generated and tested in `src/operation/tests.rs`
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `s3_error_internal_error_keeps_source` -- not ported: s3s's S3Error (`## Not taken`: `s3s:crates/s3s/src/error/`); atomos's codes are generated and tested in `src/operation/tests.rs`
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `s3_error_display_includes_optional_fields` -- not ported: s3s's S3Error (`## Not taken`: `s3s:crates/s3s/src/error/`); atomos's codes are generated and tested in `src/operation/tests.rs`
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `s3_error_to_http_response_writes_request_id` -- not ported: s3s's S3Error written as an answer (`## Not taken`: `s3s:crates/s3s/src/error/`); error bodies are the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `s3_error_code_from_str_round_trips` -- not ported: s3s's S3ErrorCode, custom codes among them (`## Not taken`: `s3s:crates/s3s/src/error/`); atomos's codes are generated and tested in `src/operation/tests.rs`
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `etag_accessors_cover_every_variant` -> `src/etag.rs` `the_comparisons_follow_rfc_9110_s_table` -- a tag's text and weakness by `opaque` and `is_weak`, no accessor per variant
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `etag_condition_into_etag_covers_both_variants` -- not ported: an accessor of s3s's single-tag variant; atomos's Condition is `*` or a list, matched by its caller
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `range_check_rejects_inconsistent_range` -> `src/range.rs` `a_range_resolves_to_the_bytes_rfc_9110_s_examples_name`
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `range_parse_rejects_non_numeric_bound` -> `src/range.rs` `values_that_are_no_one_range_of_bytes_are_refused_with_their_reason`, `src/range.rs` `each_form_of_a_byte_range_reads_as_the_range_it_names`
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `region_as_ref_returns_the_name` -- not ported: s3s's typed region (`## Not taken`: `s3s:crates/s3s/src/region.rs`)
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `check_bucket_name_rejects_leading_dash` -> `src/address.rs` `a_bucket_s_name_is_held_to_every_one_of_s3_s_rules`
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `copy_source_outpost_with_version_id_formats` -- not ported: x-amz-copy-source's Outpost form (crates/s3s/src/dto/copy_source.rs, which the crate does not follow); the header is the service layer's to read, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `xml_deserializer_expect_eof_rejects_events` -- not ported: the event reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `xml_deserializer_named_element_reports_start_errors` -> `src/bodies/mod.rs` `a_body_s_common_refusals_name_what_they_refuse` -- a missing element, another root and no XML, each refused by name
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `xml_deserializer_named_element_any_reports_start_errors` -- not ported: an element of one of several names (`named_element_any` of crates/s3s/src/xml/de.rs); each of the five bodies atomos-s3 reads has one root, read by `src/bodies/mod.rs`
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `xml_deserializer_element_rejects_end_and_eof` -- not ported: the event reading of s3s's Deserializer (crates/s3s/src/xml/de.rs); atomos-s3 reads XML whole through atomos-xml, the one XML reader, which holds its own tests of it
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `xml_list_content_skips_unknown_elements` -> `src/bodies/tagging.rs` `tags_s3_does_not_allow_are_refused` -- an element a list does not have is refused, where upstream passes over it
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `xml_list_content_reports_unexpected_eof_inside_unknown_element` -> `src/bodies/mod.rs` `a_body_s_common_refusals_name_what_they_refuse` -- a document cut short is no XML
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `xml_deserializer_debug_is_non_exhaustive` -- not ported: the Debug of s3s's Deserializer, which atomos-s3 does not have
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `xml_serializer_debug_and_str_content` -- not ported: XML serialisation (crates/s3s/src/xml/ser.rs, which the crate does not follow); atomos-s3 writes no XML, answers being the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `get_bucket_location_output_rejects_duplicate_and_unknown_fields` -- not ported: GetBucketLocation's answer, read and written (crates/s3s/src/xml/mod.rs and ser.rs, which the crate does not follow); atomos-s3 reads no answers and writes no XML
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `streaming_blob_size_hint_of_once_variant` -- not ported: the size hint of s3s's async StreamingBlob; atomos-s3 has no streams, a body being pushed to it as bytes (CONTRIBUTING section 14)
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `streaming_blob_wrapper_delegates_size_hint_and_remaining_length` -- not ported: the size hint of s3s's async StreamingBlob; atomos-s3 has no streams, a body being pushed to it as bytes (CONTRIBUTING section 14)
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `aws_chunked_stream_size_hint_is_unknown` -- not ported: the size hint of the async AwsChunkedStream (crates/s3s/src/stream/aws_chunked_stream.rs, which the crate does not follow); `src/chunked/` is pushed bytes, with no stream (CONTRIBUTING section 14)
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `byte_stream_default_remaining_length_is_unknown` -- not ported: the default of s3s's async ByteStream trait; atomos-s3 has no streams, a body being pushed to it as bytes (CONTRIBUTING section 14)
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `upload_stream_debug_and_size_hint` -- not ported: the Debug and size hint of the async UploadStream; DigestCheck is a value fed bytes, with no stream (CONTRIBUTING section 14)
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `upload_stream_finishes_an_empty_verified_payload` -> `src/signature/payload.rs` -- the property `any_split_of_a_body_checks_as_the_whole`, over bodies of no bytes too
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `upload_stream_reports_hash_mismatch_on_empty_payload` -> `src/signature/payload.rs` `a_body_is_the_one_signed_only_with_every_byte` -- a body other than the one signed is a mismatch, held with one cut short
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `upload_stream_reports_underlying_error` -- not ported: an error of the async stream an UploadStream reads; DigestCheck is fed bytes, and a failed read is its caller's
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `upload_stream_reports_incomplete_payload` -> `src/signature/payload.rs` `a_body_is_the_one_signed_only_with_every_byte` -- a body cut short is a mismatch; its declared length is the service layer's to hold, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `upload_stream_is_pending_while_reading` -- not ported: the polling of the async UploadStream; DigestCheck is a value fed bytes, with no stream (CONTRIBUTING section 14)
- `s3s:crates/s3s/tests/coverage_tail_api.rs` `upload_stream_skips_empty_chunks_and_finishes` -> `src/signature/payload.rs` -- the property `any_split_of_a_body_checks_as_the_whole`, whose split at either end feeds an empty piece; no stream's end to poll again
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `tower_service_accepts_a_generic_body` -- not ported: s3s's service as a tower service (`## Not taken`: `s3s:crates/s3s/src/service.rs`); atomos-s3 does no input or output
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `request_with_an_asterisk_path_reports_invalid_uri` -> `src/address.rs` `broken_escapes_keys_not_utf_8_bad_hosts_and_bad_paths_are_refused` -- a path without its leading slash is refused
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `empty_content_type_header_is_ignored` -- not ported: the dispatch of s3s's service (crates/s3s/src/ops/mod.rs, which the crate does not follow); the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `invalid_optional_header_value_reports_invalid_argument` -- not ported: a header's value read into s3s's generated input (crates/s3s/src/http/de.rs's header readers, which atomos-s3 does not take); its bindings are data for the service layer, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `non_utf8_string_header_reports_invalid_argument` -- not ported: a header's value read into s3s's generated input (crates/s3s/src/http/de.rs's header readers, which atomos-s3 does not take); its bindings are data for the service layer, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `malformed_xml_body_reports_malformed_xml` -> `src/bodies/mod.rs` `a_body_s_common_refusals_name_what_they_refuse` -- a document cut short is no XML; MalformedXML is the service layer's answer
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `malformed_optional_xml_body_reports_malformed_xml` -> `src/bodies/mod.rs` `a_body_s_common_refusals_name_what_they_refuse` -- a body that is no XML is refused; MalformedXML is the service layer's answer
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `empty_optional_xml_body_is_accepted` -- not ported: whether an empty body stands for an optional one left out is the service layer's to judge, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `malformed_body_literal_requests_report_malformed_xml` -> `src/operation/tests.rs` `an_operation_atomos_does_not_serve_is_refused_by_its_name` -- PutBucketVersioning and PutObjectLockConfiguration are refused by name, their bodies never read
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `streaming_full_body_is_read_and_validated` -- not ported: the collection of a body from s3s's async stream; the service layer hands a body to `src/bodies/` whole, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `streaming_full_body_without_content_length_is_rejected` -- not ported: a body's Content-Length held by s3s's service; the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `streaming_full_body_with_mismatched_content_length_is_rejected` -- not ported: a body's Content-Length held by s3s's service; the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `streaming_full_body_above_the_limit_is_reported_as_internal_error` -- not ported: s3s's configured limit of an XML body (`## Not taken`: `s3s:crates/s3s/src/config.rs`); each body's bounds are fixed in `src/bodies/`, nothing to configure
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `streaming_full_body_with_zero_bytes_reaches_the_operation` -- not ported: the collection of a body from s3s's async stream and its operation's answer to none; the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `streaming_full_body_failure_is_an_internal_error` -- not ported: an error of the async stream a body is collected from; the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `malformed_multipart_post_reports_malformed_post_request` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- a POST form is refused by name before its parts are read
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `complete_multipart_upload_future_error_is_surfaced_by_the_body` -- not ported: an error of an answer s3s's service writes later (`## Not taken`: `s3s:crates/s3s/src/service.rs`); answers are the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_pipeline.rs` `credential_region_differing_from_the_host_region_is_accepted` -- not ported: a region read from the host beside the credential's (s3s's S3Host with a region); atomos reads no region from a host, and holds the credential's scope to its one region (`src/signature/tests.rs` `a_scope_or_a_time_that_is_not_the_request_s_is_refused`)
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v2_header_auth_is_rejected_when_disabled` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- SigV2 is always refused, with nothing to enable
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v2_header_auth_without_a_date_is_rejected` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- refused as SigV2 before its date is looked at
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v2_presigned_url_with_a_bad_signature_is_rejected` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- refused as SigV2 before its signature is looked at
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v2_post_signature_reports_invalid_policy` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- a POST form is refused by name before its policy is read
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v2_post_signature_with_a_bad_signature_is_rejected` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- a POST form is refused by name before its signature is looked at
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v2_post_signature_is_accepted` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- a POST form is refused by name, where upstream accepts its signature
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v4_header_auth_without_a_date_is_rejected` -> `src/signature/tests.rs` `a_header_signed_request_without_its_parts_is_refused`
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v4_header_auth_with_an_invalid_date_is_rejected` -> `src/signature/tests.rs` `a_header_signed_request_without_its_parts_is_refused`
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v4_header_auth_with_a_non_hex_signature_is_rejected` -> `src/signature/authorization.rs` `each_way_a_header_is_not_sigv4_s_is_named`, `src/signature/key.rs` `a_signature_is_read_from_its_64_lower_case_digits_alone` -- refused as a malformed header, where upstream answers SignatureDoesNotMatch
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v4_streaming_header_auth_without_decoded_length_is_rejected` -> `src/signature/tests.rs` `an_aws_chunked_body_is_bound_to_the_length_and_trailer_it_declares` -- refused with InvalidRequest, where upstream answers 411
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `presigned_url_with_another_algorithm_is_not_implemented` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- held with SigV4a's algorithm in the query
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `presigned_url_with_a_mismatched_credential_date_is_rejected` -> `src/signature/tests.rs` `a_scope_or_a_time_that_is_not_the_request_s_is_refused` -- one check of the scope's day for either way of signing, held on the header-signed example
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `presigned_url_from_the_future_is_rejected` -> `src/signature/tests.rs` `a_presigned_url_past_its_validity_or_from_the_future_is_refused`
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `presigned_url_without_content_length_is_rejected_for_a_streaming_body` -- not ported: a body's Content-Length held by s3s's service; a digest-checked body is fed to DigestCheck, its length the service layer's to hold, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v4_header_auth_with_a_missing_signed_header_is_rejected` -> `src/signature/tests.rs` `a_header_signed_request_without_its_parts_is_refused`
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `multipart_post_without_a_boundary_is_rejected` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- a POST form, its boundary given or not, is refused by name
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v4_post_signature_reports_a_non_base64_policy` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- a POST form is refused by name before its policy is read
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v4_post_signature_reports_another_algorithm` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- a POST form is refused by name before its fields are read
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v4_post_signature_reports_a_policy_date_mismatch` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- a POST form is refused by name before its policy is read
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v4_post_signature_reports_a_policy_credential_mismatch` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- a POST form is refused by name before its policy is read
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v4_post_signature_reports_a_policy_algorithm_mismatch` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- a POST form is refused by name before its policy is read
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v4_post_signature_reports_a_credential_scope_date_mismatch` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- a POST form is refused by name before its fields are read
- `s3s:crates/s3s/tests/coverage_tail_signature.rs` `sig_v4_post_signature_mismatch_is_rejected` -> `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- a POST form is refused by name before its signature is looked at
- `s3s:crates/s3s/tests/coverage_tail_transport.rs` -- not ported: s3s's service on a real HTTP/1 connection (`## Not taken`: `s3s:crates/s3s/src/service.rs`); atomos-s3 does no input or output, the service layer being roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/dto.rs` -- not ported: builders, Default, Clone and serde of s3s's generated input and output structures (crates/s3s/src/dto/generated.rs, which the crate does not follow); atomos generates bindings, not structures
- `s3s:crates/s3s/tests/fixtures/` -- not ported: botocore's captures of requests to a custom Iceberg route and to S3 paths, signed over single- and double-encoded paths, read by sigv4_path_encoding.rs; atomos's signature tests hold AWS's published examples and its SigV4 test suite
- `s3s:crates/s3s/tests/generated/debug.rs` -- not ported: generated by codegen's gen_tests (`## Not taken` of atomos-s3-generator: `s3s:codegen/src/v1/gen_tests/`), the Debug output of every generated structure, which atomos does not generate
- `s3s:crates/s3s/tests/generated/dto.rs` -- not ported: generated by codegen's gen_tests (`## Not taken` of atomos-s3-generator: `s3s:codegen/src/v1/gen_tests/`), the string enumerations, builders, defaults and DtoExt of every generated structure; atomos generates enums and bindings, its enumerations tested in `src/operation/tests.rs`
- `s3s:crates/s3s/tests/generated/main.rs` -- not ported: the module root of the generated tests, holding none of its own
- `s3s:crates/s3s/tests/generated/ops.rs` -- not ported: generated by codegen's gen_tests (`## Not taken` of atomos-s3-generator: `s3s:codegen/src/v1/gen_tests/`), every operation driven through s3s's service and S3 trait, its answer written and every error code resolved; atomos has no service (roadmap row M23.1 part 2), and `src/operation/tests.rs` routes AWS's documented requests and holds the codes to AWS's table
- `s3s:crates/s3s/tests/generated/xml.rs` -- not ported: generated by codegen's gen_tests (`## Not taken` of atomos-s3-generator: `s3s:codegen/src/v1/gen_tests/`), round trips, minimal forms and error paths of s3s's generated XML readers and writers of every shape; atomos-s3 reads five bodies, each tested in `src/bodies/`, and writes no XML
- `s3s:crates/s3s/tests/head_error_bodyless.rs` -- not ported: the bodies of answers to HEAD written by s3s's service (`## Not taken`: `s3s:crates/s3s/src/service.rs`); answers are the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/post_object_wire.rs` -- not ported: POST Object through s3s's service, its policy, statuses and redirects (`## Not taken`: `s3s:crates/s3s/src/post_policy.rs`); atomos refuses a POST form by name (`src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name`)
- `s3s:crates/s3s/tests/range_header.rs` `range_field_through_the_pipeline` -> `src/range.rs` `each_form_of_a_byte_range_reads_as_the_range_it_names`, `src/range.rs` `the_unit_is_read_in_any_case_and_a_list_s_empty_elements_are_passed_over`, `src/range.rs` `values_that_are_no_one_range_of_bytes_are_refused_with_their_reason`, `src/range.rs` `a_range_resolves_to_the_bytes_rfc_9110_s_examples_name`, `src/range.rs` `an_answer_s_content_range_is_written_as_rfc_9110_writes_it` -- read and resolved here, the 200, 206 and 416 the service layer's (M23.1 part 2); space after `=` or after the range is passed over, where upstream ignores the value
- `s3s:crates/s3s/tests/range_header.rs` `duplicate_range_field_lines_use_the_first_line` -- not ported: which line of a repeated Range the service hands on, and its answer, are the service layer's, roadmap row M23.1 part 2; `range::read` is given one value
- `s3s:crates/s3s/tests/range_header.rs` `a_non_utf8_range_value_is_ignored` -- not ported: a Range that is no text is passed over by the service before any reading, the service layer's, roadmap row M23.1 part 2; `range::read` is given text
- `s3s:crates/s3s/tests/range_header.rs` `range_on_a_method_without_range_handling_is_ignored` -- not ported: which operation's Range is read is the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/range_header.rs` `head_object_shares_the_range_handling` -- not ported: which operation's Range is read is the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/range_header.rs` `part_number_combined_with_range_is_rejected` -- not ported: partNumber beside Range judged by s3s's service; the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/range_header.rs` `head_object_rejects_part_number_combined_with_range` -- not ported: partNumber beside Range judged by s3s's service; the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/range_header.rs` `part_number_alone_is_passed_to_the_implementation` -- not ported: partNumber handed to s3s's S3 trait (`## Not taken`: `s3s:crates/s3s/src/s3_trait.rs`); the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/range_header.rs` `overflowing_numerals_follow_the_rfc` -> `src/range.rs` `a_position_past_sixty_four_bits_is_read_as_the_largest`, `src/range.rs` `a_range_resolves_to_the_bytes_rfc_9110_s_examples_name` -- an overflowing last position is read as the largest, where upstream reads none; both resolve to the object's end, the 206 and 416 the service layer's
- `s3s:crates/s3s/tests/sigv4_path_encoding.rs` `metadata_table_probe_accepts_double_encoded_signature` -- not ported: a custom route's double-encoded canonical path (`## Not taken`: `s3s:crates/s3s/src/route.rs`); atomos serves no route beside S3's
- `s3s:crates/s3s/tests/sigv4_path_encoding.rs` `encoding_modes_verify_only_the_selected_canonical_uri` -- not ported: a custom route's choice of path encoding (`## Not taken`: `s3s:crates/s3s/src/route.rs` and `s3s:crates/s3s/src/auth/`); atomos serves no route beside S3's
- `s3s:crates/s3s/tests/sigv4_path_encoding.rs` `unmatched_routes_keep_native_s3_encoding` -> `src/signature/canonical.rs` `a_path_is_decoded_and_encoded_again_as_uri_encode_does` -- an S3 path is signed in S3's one encoding, with no other to choose
- `s3s:crates/s3s/tests/sigv4_path_encoding.rs` `double_encoded_mode_preserves_payload_verification` -- not ported: a custom route's double-encoded canonical path with its body's checks (`## Not taken`: `s3s:crates/s3s/src/route.rs`); atomos serves no route beside S3's
- `s3s:crates/s3s/tests/status_override.rs` -- not ported: an implementation's status reaching the answer of s3s's service (`## Not taken`: `s3s:crates/s3s/src/s3_trait.rs` and `s3s:crates/s3s/src/service.rs`); answers are the service layer's, roadmap row M23.1 part 2
- `s3s:crates/s3s/tests/timestamp.rs` -- not ported: s3s's re-export of s3s-time's timestamps through its dto (crates/s3s/src/dto/, which the crate does not follow here); an HTTP date is the service layer's to read (M23.1 part 2), and x-amz-date is read and tested in `src/signature/date.rs`
- `s3s:crates/s3s/tests/xml.rs` `completed_multipart_upload` -> `src/bodies/completion.rs` `s3_s_example_reads_as_its_parts` -- read only; atomos-s3 writes no XML
- `s3s:crates/s3s/tests/xml.rs` `select_object_content_request` -- not ported: the body of SelectObjectContent, refused by name (`src/operation/tests.rs` `an_operation_atomos_does_not_serve_is_refused_by_its_name`); atomos-s3 reads five bodies
- `s3s:crates/s3s/tests/xml.rs` `select_object_content_request_accepts_exact_root_aliases` -- not ported: the body of SelectObjectContent, refused by name (`src/operation/tests.rs` `an_operation_atomos_does_not_serve_is_refused_by_its_name`); atomos-s3 reads five bodies
- `s3s:crates/s3s/tests/xml.rs` `tagging` -> `src/bodies/tagging.rs` `tags_s3_allows_are_read_in_their_order` -- read only; atomos-s3 writes no XML
- `s3s:crates/s3s/tests/xml.rs` `lifecycle_expiration` -- not ported: the lifecycle configuration's XML, PutBucketLifecycleConfiguration being refused by name (`src/operation/tests.rs` `an_operation_atomos_does_not_serve_is_refused_by_its_name`); atomos-s3 writes no XML
- `s3s:crates/s3s/tests/xml.rs` `bucket_lifecycle_configuration_dual_root` -- not ported: MinIO's second root of the lifecycle configuration, a MinIO extension atomos-s3-generator does not generate (its `## Not taken`: `s3s:codegen/src/v1/minio.rs`); lifecycle is refused by name
- `s3s:crates/s3s/tests/xml.rs` `minio_lifecycle_extension_fields` -- not ported: MinIO's lifecycle fields, a MinIO extension atomos-s3-generator does not generate (its `## Not taken`: `s3s:codegen/src/v1/minio.rs`); lifecycle is refused by name
- `s3s:crates/s3s/tests/xml.rs` `get_bucket_location_output` -- not ported: GetBucketLocation's answer written and read (crates/s3s/src/xml/mod.rs and ser.rs, which the crate does not follow); atomos-s3 reads no answers and writes no XML
- `s3s:crates/s3s/tests/xml.rs` `get_bucket_notification_configuration_output` -- not ported: a notification configuration's XML, an operation atomos refuses by name; atomos-s3 reads five bodies and writes no XML
- `s3s:crates/s3s/tests/xml.rs` `assume_role_output` -- not ported: STS's AssumeRole answer, which atomos-s3-generator does not generate (its `## Not taken`: `s3s:codegen/src/v1/sts.rs`); atomos-s3 reads no answers and writes no XML
- `s3s:crates/s3s/tests/xml.rs` `minio_versioning_configuration` -- not ported: MinIO's versioning fields, a MinIO extension atomos-s3-generator does not generate (its `## Not taken`: `s3s:codegen/src/v1/minio.rs`); versioning is refused by name
- `s3s:crates/s3s/tests/xml.rs` `minio_delete_replication` -- not ported: MinIO's replication fields, a MinIO extension atomos-s3-generator does not generate (its `## Not taken`: `s3s:codegen/src/v1/minio.rs`); replication is refused by name
- `s3s:crates/s3s/tests/xml.rs` `xmlns_xsi` -> `src/bodies/access_control_policy.rs` `grants_beyond_the_two_canned_acls_are_refused`, `src/bodies/access_control_policy.rs` `the_grants_of_private_and_public_read_read_as_those_acls` -- grants to the log delivery group, an address or another user are refused, where upstream reads every grant
- `s3s:crates/s3s/tests/xml.rs` `test_str_enum_optimization_functional` -> `src/operation/tests.rs` `every_value_of_every_enumeration_is_read_back_from_its_word` -- a word that is no value is refused, where upstream keeps it as text
- `s3s:crates/s3s/tests/xml.rs` `test_static_vs_from_static` -- not ported: the sharing of a string enumeration's static text by pointer; atomos's enumerations are enums holding no text (`src/operation/enumerations.rs`)
- `s3s:crates/s3s/tests/xml.rs` `test_xml_deserialization_with_various_enum_types` -> `src/operation/tests.rs` `every_value_of_every_enumeration_is_read_back_from_its_word` -- ChecksumAlgorithm; BucketAccelerateStatus belongs to no served operation and is not generated
- `s3s:crates/s3s/tests/xml.rs` `select_object_content_with_char_refs` -- not ported: the body of SelectObjectContent, refused by name (`src/operation/tests.rs` `an_operation_atomos_does_not_serve_is_refused_by_its_name`); character references are atomos-xml's, which holds its own tests of them
- `s3s:crates/s3s/tests/xml.rs` `select_object_content_with_tab_char` -- not ported: the body of SelectObjectContent, refused by name (`src/operation/tests.rs` `an_operation_atomos_does_not_serve_is_refused_by_its_name`); character references are atomos-xml's, which holds its own tests of them
- `s3s:crates/s3s/tests/xml.rs` `select_object_content_with_hex_char_ref` -- not ported: the body of SelectObjectContent, refused by name (`src/operation/tests.rs` `an_operation_atomos_does_not_serve_is_refused_by_its_name`); character references are atomos-xml's, which holds its own tests of them
- `s3s:crates/s3s/tests/xml.rs` `analytics_configuration_filters` -- not ported: an analytics configuration's XML, an operation atomos refuses by name; atomos-s3 reads five bodies and writes no XML
- `s3s:crates/s3s/tests/xml.rs` `bucket_logging_status_target_grants` -- not ported: a bucket's logging status XML, an operation atomos refuses by name; atomos-s3 reads five bodies and writes no XML
- `s3s:crates/s3s/tests/xml.rs` `text_accumulation_multiple_segments` -> `src/bodies/deletion.rs` `s3_s_example_reads_in_its_namespace_and_in_none` -- a key written `a&amp;b`
- `s3s:crates/s3s/tests/xml.rs` `named_element_wrong_start_tag` -> `src/bodies/mod.rs` `a_body_s_common_refusals_name_what_they_refuse` -- a root other than the body's is refused
- `s3s:crates/s3s/tests/xml.rs` `named_element_unexpected_nested_start` -> `src/bodies/mod.rs` `a_body_s_common_refusals_name_what_they_refuse` -- a document left open is no XML
- `s3s:crates/s3s/tests/xml.rs` `deserialize_structural_errors` -> `src/bodies/deletion.rs` `deletes_atomos_cannot_serve_as_written_are_refused_by_name` -- an unknown child and an element given twice, held on the Delete body; analytics and logging bodies are not read
- `s3s:crates/s3s/tests/xml.rs` `update_object_encryption_union_root` -- not ported: the body of UpdateObjectEncryption, an operation atomos refuses by name; atomos-s3 reads five bodies and writes no XML
- `s3s:crates/s3s/tests/xml.rs` `minio_grantee_type_child_element` -- not ported: MinIO's grantee type element, a MinIO extension atomos-s3-generator does not generate (its `## Not taken`: `s3s:codegen/src/v1/minio.rs`); atomos-s3 writes no XML
- `s3s:crates/s3s/tests/xml.rs` `minio_grantee_type_element_sources` -- not ported: MinIO's grantee type element, a MinIO extension atomos-s3-generator does not generate (its `## Not taken`: `s3s:codegen/src/v1/minio.rs`)
- `s3s:crates/s3s/tests/xml.rs` `grantee_type_child_element_requires_minio` -> `src/bodies/access_control_policy.rs` `grants_beyond_the_two_canned_acls_are_refused` -- an element a grantee does not have is refused (held with a `<URI>` beside its `<ID>`); atomos-s3 writes no XML
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `parse_single_chunk` -> `src/signature/payload.rs` `every_value_sigv4_names_is_read_to_what_it_says`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `parse_single_chunk_base64` -- not ported: atomos reads the digest only as 64 lower-case hexadecimal digits, as SigV4 writes it; there is no base64 reading to test
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `reject_base64_with_wrong_decoded_length` -- not ported: atomos reads the digest only as 64 lower-case hexadecimal digits, as SigV4 writes it; there is no base64 reading to test
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `reject_base64_with_invalid_alphabet_at_length_32` -- not ported: atomos reads the digest only as 64 lower-case hexadecimal digits, as SigV4 writes it; there is no base64 reading to test
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `parse_unsigned_payload` -> `src/signature/payload.rs` `every_value_sigv4_names_is_read_to_what_it_says`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `parse_streaming_unsigned_payload_trailer` -> `src/signature/payload.rs` `every_value_sigv4_names_is_read_to_what_it_says`, `src/signature/payload.rs` `each_form_says_whether_it_is_signed_and_trailed`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `parse_streaming_aws4_hmac_sha256_payload` -> `src/signature/payload.rs` `every_value_sigv4_names_is_read_to_what_it_says`, `src/signature/payload.rs` `each_form_says_whether_it_is_signed_and_trailed`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `parse_streaming_aws4_hmac_sha256_payload_trailer` -> `src/signature/payload.rs` `every_value_sigv4_names_is_read_to_what_it_says`, `src/signature/payload.rs` `each_form_says_whether_it_is_signed_and_trailed`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `parse_streaming_aws4_ecdsa_p256_sha256_payload` -> `src/signature/payload.rs` `every_value_sigv4_names_is_read_to_what_it_says`, `src/signature/tests.rs` `ways_atomos_does_not_serve_are_refused_by_name` -- read as `Ecdsa`, then refused as not served
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `parse_streaming_aws4_ecdsa_p256_sha256_payload_trailer` -> `src/signature/payload.rs` `every_value_sigv4_names_is_read_to_what_it_says` -- read as `Ecdsa`, then refused as not served
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `parse_unknown_variant` -> `src/signature/payload.rs` `a_value_of_no_form_is_refused`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_date.rs` `parse_and_fmt` -> `src/signature/date.rs` `aws_s_example_date_is_the_instant_it_names`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_date.rs` `to_time` -> `src/signature/date.rs` `aws_s_example_date_is_the_instant_it_names`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_date.rs` `parse_rejects_invalid_input` -> `src/signature/date.rs` `a_date_of_another_shape_is_refused`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_date.rs` `parse_rejects_wrong_separators` -> `src/signature/date.rs` `a_date_of_another_shape_is_refused`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_date.rs` `parse_rejects_non_digit_fields` -> `src/signature/date.rs` `a_date_of_another_shape_is_refused`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_date.rs` `to_time_rejects_out_of_range_values` -> `src/signature/date.rs` `a_date_that_is_no_instant_of_the_calendar_is_refused` -- refused where it is read, where upstream reads it and its to_time fails
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `auth_header` -> `src/signature/authorization.rs` `aws_s_example_header_is_read_into_its_parts`, `src/signature/credential.rs` `each_part_that_is_not_sigv4_s_is_named` -- atomos takes spaces, not line breaks, between the parts; a day of no calendar date is refused as upstream's 20200931 is
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `credential_with_non_digit_date_does_not_panic` -> `src/signature/credential.rs` `each_part_that_is_not_sigv4_s_is_named`, `src/signature/date.rs` `a_date_of_another_shape_is_refused` -- the day is read by AmzDate's reader, whose test refuses a non-digit
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `parse_rejects_missing_parts` -> `src/signature/authorization.rs` `each_way_a_header_is_not_sigv4_s_is_named`
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `parse_rejects_empty_or_whitespace_input` -> `src/signature/authorization.rs` `each_way_a_header_is_not_sigv4_s_is_named`, `src/signature/tests.rs` `a_header_signed_request_without_its_parts_is_refused` -- an algorithm without parts is shown as `AWS4-HMAC-SHA256 nothing`
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `parse_rejects_invalid_signature_formats` -> `src/signature/authorization.rs` `each_way_a_header_is_not_sigv4_s_is_named`, `src/signature/key.rs` `a_signature_is_read_from_its_64_lower_case_digits_alone`
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `parse_distinguishes_invalid_signature_from_malformed` -> `src/signature/authorization.rs` `each_way_a_header_is_not_sigv4_s_is_named` -- each refusal is named: the shape, the credential, the signed headers, the signature
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `parse_credential_rejects_invalid_scope` -> `src/signature/credential.rs` `aws_s_example_credential_is_read_into_its_parts`, `src/signature/credential.rs` `each_part_that_is_not_sigv4_s_is_named`
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `parse_credential_rejects_invalid_date` -> `src/signature/credential.rs` `each_part_that_is_not_sigv4_s_is_named`, `src/signature/date.rs` `a_date_of_another_shape_is_refused` -- the day is read by AmzDate's reader, whose test refuses a non-digit
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `special_20200921` -> `src/signature/authorization.rs` `aws_s_example_header_is_read_into_its_parts` -- parts apart by bare commas
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `special_20230204` -> `src/signature/credential.rs` `each_part_that_is_not_sigv4_s_is_named` -- an empty access key is refused, where upstream reads it
- `s3s-sigv4:crates/s3s-sigv4/src/crypto.rs` `accepts_lowercase_hex` -> `src/signature/key.rs` `a_signature_is_read_from_its_64_lower_case_digits_alone`, `src/signature/payload.rs` `every_value_sigv4_names_is_read_to_what_it_says`
- `s3s-sigv4:crates/s3s-sigv4/src/crypto.rs` `rejects_non_canonical_input` -> `src/signature/key.rs` `a_signature_is_read_from_its_64_lower_case_digits_alone`, `src/signature/payload.rs` `a_value_of_no_form_is_refused`
- `s3s-sigv4:crates/s3s-sigv4/src/crypto.rs` `sha256_helpers_produce_canonical_hashes` -> `src/signature/payload.rs` `every_value_sigv4_names_is_read_to_what_it_says`, `src/signature/tests.rs` `aws_s_put_object_example_is_signed_and_its_body_checked`, `src/signature/signer.rs` `aws_s_signing_key_example_signs_as_aws_documents` -- atomos-cryptography's SHA-256 and HMAC held to AWS's documented values
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `write_helpers_match_the_allocating_variants` -- not ported: atomos formats each string to sign once (src/signature/canonical.rs `string_to_sign`); there is no allocating twin of a writer to compare
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `write_chunk_string_to_sign_matches_the_documented_layout` -> `src/chunked/tests.rs` `aws_s_streaming_example_is_decoded_whole_and_a_byte_at_a_time` -- the layout is held by the chunk signatures AWS documents
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `write_trailer_string_to_sign_matches_the_documented_layout` -> `src/chunked/tests.rs` `aws_s_example_with_a_trailer_is_decoded_and_its_checksum_given_out` -- the layout is held by the trailer signature AWS documents
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `writers_propagate_write_failures` -- not ported: atomos formats a string to sign into a String (src/signature/canonical.rs `string_to_sign`), with no fmt::Write that can fail
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `example_get_object` -> `src/signature/canonical.rs` `aws_s_get_object_example_is_canonicalised_as_aws_documents`, `src/signature/signer.rs` `aws_s_signing_key_example_signs_as_aws_documents`, `src/signature/tests.rs` `aws_s_get_object_example_is_signed_by_its_key`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `example_put_object_single_chunk` -> `src/signature/tests.rs` `aws_s_put_object_example_is_signed_and_its_body_checked` -- the whole request verified against AWS's signature
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `example_put_object_multiple_chunks_seed_signature` -> `src/signature/tests.rs` `aws_s_streaming_example_is_signed_and_hands_its_chain_on`, `tests/request.rs` `aws_s_streaming_example_is_verified_and_its_body_decoded_along_its_chain`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `example_put_object_multiple_chunks_chunk_signature` -> `src/chunked/tests.rs` `aws_s_streaming_example_is_decoded_whole_and_a_byte_at_a_time`, `tests/request.rs` `aws_s_streaming_example_is_verified_and_its_body_decoded_along_its_chain`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `calculate_signature_with_key_matches_calculate_signature` -- not ported: atomos signs only through a derived SigningKey (src/signature/signer.rs); there is no second way of signing to compare
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `example_put_object_multiple_chunks_with_trailer_seed_signature` -- not ported: no atomos test verifies the head of AWS's trailer example; the decoder's tests take its seed signature as the chain's start
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `example_put_object_unsigned_multiple_chunks_with_trailer_seed_signature` -- not ported: no atomos test verifies a header-signed head of STREAMING-UNSIGNED-PAYLOAD-TRAILER; upstream's asserts its canonical request and no signature
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `example_put_object_multiple_chunks_with_trailer_chunk_signature` -> `src/chunked/tests.rs` `aws_s_example_with_a_trailer_is_decoded_and_its_checksum_given_out`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `example_put_object_multiple_chunks_with_trailer_trailer_signature` -> `src/chunked/tests.rs` `aws_s_example_with_a_trailer_is_decoded_and_its_checksum_given_out`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `example_get_bucket_lifecycle_configuration` -> `src/signature/tests.rs` `aws_s_bucket_examples_with_a_query_are_signed`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `example_list_objects` -> `src/signature/tests.rs` `aws_s_bucket_examples_with_a_query_are_signed`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `example_presigned_url` -> `src/signature/tests.rs` `aws_s_presigned_url_example_is_signed_and_its_body_unsigned`, `src/signature/presigned.rs` `aws_s_example_presigned_url_is_read_into_its_parameters`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `presigned_canonical_request_payload_line_is_explicit` -> `src/signature/tests.rs` `aws_s_presigned_url_example_is_signed_and_its_body_unsigned`, `src/signature/tests.rs` `a_presigned_request_with_a_digest_checks_its_body_against_it` -- UNSIGNED-PAYLOAD without x-amz-content-sha256, its value with it; atomos has no raw-path variant
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `special_20230204` -> `src/signature/canonical.rs` `the_query_is_sorted_by_name_and_then_by_value` -- atomos sorts a repeated name by value as SigV4 says, so upstream's vector, signed in arrival order, does not verify in atomos
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `special_20250414` -> `src/signature/tests.rs` `a_scope_or_a_time_that_is_not_the_request_s_is_refused` -- an STS request in region cn-east-1 is refused for its scope, where upstream signs it
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `normalize_header_value_no_internal_whitespace` -> `src/signature/canonical.rs` `a_header_s_values_are_trimmed_collapsed_and_joined`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `normalize_header_value_collapse_whitespace` -> `src/signature/canonical.rs` `a_header_s_values_are_trimmed_collapsed_and_joined` -- spaces and tabs collapse; a header value holds no line break
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `normalize_header_value_only_spaces` -> `src/signature/canonical.rs` `a_header_s_values_are_trimmed_collapsed_and_joined` -- its blank case is the empty value
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `example_put_presigned_url` -> `src/signature/tests.rs` `a_presigned_request_with_a_digest_checks_its_body_against_it` -- a PUT presigned URL signed as a client signs, with a digest as its payload line
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `example_put_presigned_url_with_content_type` -- not ported: no atomos test signs a presigned URL covering a header beside host
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `multi_value_headers_combined_with_comma` -> `src/signature/canonical.rs` `a_header_s_values_are_trimmed_collapsed_and_joined`, `src/signature/canonical.rs` `signed_headers_are_lower_case_ascending_and_each_once`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `multi_value_headers_presigned_url` -> `src/signature/canonical.rs` `a_header_s_values_are_trimmed_collapsed_and_joined`, `src/signature/canonical.rs` `signed_headers_are_lower_case_ascending_and_each_once` -- one canonical request serves the header and the presigned form
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `multi_value_headers_with_whitespace_normalization` -> `src/signature/canonical.rs` `a_header_s_values_are_trimmed_collapsed_and_joined`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `raw_uri_path_canonical_requests` -- not ported: atomos has no raw-path variant: the path is always decoded and encoded again, as canonical.rs `a_path_is_decoded_and_encoded_again_as_uri_encode_does` holds
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `authorization_header_is_skipped` -> `src/signature/tests.rs` `aws_s_get_object_example_is_signed_by_its_key` -- only the headers SignedHeaders lists are canonical, so the Authorization beside them never is
- `s3s-sigv4:crates/s3s-sigv4/src/parser.rs` -- not ported: digit readers of the nom grammars, replaced (`## Not taken`: `s3s-sigv4:crates/s3s-sigv4/src/parser.rs`); atomos's date reader takes its digits itself
- `s3s-sigv4:crates/s3s-sigv4/src/post_signature.rs` -- not ported: the POST policy's signature, refused (`## Not taken`: `s3s-sigv4:crates/s3s-sigv4/src/post_signature.rs`)
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `parse_extracts_presigned_url_fields` -> `src/signature/presigned.rs` `aws_s_example_presigned_url_is_read_into_its_parameters`
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `parse_rejects_missing_query_fields` -> `src/signature/presigned.rs` `each_way_the_parameters_are_not_sigv4_s_is_named` -- a missing parameter is shown by X-Amz-Expires
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `parse_rejects_missing_each_field` -> `src/signature/presigned.rs` `each_way_the_parameters_are_not_sigv4_s_is_named`, `src/signature/presigned.rs` `a_presigned_url_s_parameters_without_its_algorithm_are_refused` -- X-Amz-Algorithm and X-Amz-Expires missing; the others are read by the same `required`
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `parse_rejects_non_ascii_signed_headers` -> `src/signature/presigned.rs` `each_way_the_parameters_are_not_sigv4_s_is_named`, `src/signature/canonical.rs` `signed_headers_are_lower_case_ascending_and_each_once` -- a byte no lower-case header name holds, shown by upper case and a space
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `parse_rejects_invalid_credential` -> `src/signature/presigned.rs` `each_way_the_parameters_are_not_sigv4_s_is_named`
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `parse_rejects_invalid_date` -> `src/signature/presigned.rs` `each_way_the_parameters_are_not_sigv4_s_is_named`
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `parse_rejects_invalid_signature` -> `src/signature/presigned.rs` `each_way_the_parameters_are_not_sigv4_s_is_named`
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `parse_rejects_invalid_expires` -> `src/signature/presigned.rs` `each_way_the_parameters_are_not_sigv4_s_is_named`
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `parse_accepts_expires_boundaries` -> `src/signature/presigned.rs` `a_validity_of_one_second_and_of_a_week_is_read`, `src/signature/presigned.rs` `each_way_the_parameters_are_not_sigv4_s_is_named` -- a validity of 0 seconds is refused, where upstream reads it
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `parse_respects_custom_max_expires` -- not ported: no configuration: the bound is SigV4's week, `LONGEST_VALIDITY`, with nothing to switch
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `parse_rejects_duplicate_expires` -> `src/signature/presigned.rs` `each_way_the_parameters_are_not_sigv4_s_is_named` -- a repeated parameter is shown by X-Amz-Date and X-Amz-Algorithm
- `s3s-sigv4:crates/s3s-sigv4/src/sha256_sum.rs` `sha256_sum_parses_lowercase_hex` -> `src/signature/key.rs` `a_signature_is_read_from_its_64_lower_case_digits_alone` -- Sha256Sum is atomos's Signature
- `s3s-sigv4:crates/s3s-sigv4/src/sha256_sum.rs` `sha256_sum_rejects_noncanonical_or_wrong_length_encodings` -> `src/signature/key.rs` `a_signature_is_read_from_its_64_lower_case_digits_alone`
- `s3s-sigv4:crates/s3s-sigv4/src/sha256_sum.rs` `sha256_sum_round_trips_through_hex` -> `src/signature/key.rs` -- the property `every_signature_written_reads_back_to_itself`
- `s3s-sigv4:crates/s3s-sigv4/src/sha256_sum.rs` `sha256_sum_compares_in_constant_time` -> `src/signature/key.rs` `a_signature_matches_itself_and_no_other` -- its `==` is the one comparison, in constant time
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_ascii` -> `src/encoded_words.rs` `printable_ascii_is_written_as_it_is`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_non_ascii` -> `src/encoded_words.rs` `what_a_header_cannot_carry_as_it_is_is_written_as_words`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_control_characters` -> `src/encoded_words.rs` `what_a_header_cannot_carry_as_it_is_is_written_as_words` -- a NUL is written as a word
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_del_character` -> `src/encoded_words.rs` `what_a_header_cannot_carry_as_it_is_is_written_as_words` -- DEL is written as a word
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_empty_string` -> `src/encoded_words.rs` `printable_ascii_is_written_as_it_is`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_mixed_content` -> `src/encoded_words.rs` `what_a_header_cannot_carry_as_it_is_is_written_as_words` -- a character past ASCII makes the value words, ASCII beside it or not
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_respects_75_char_limit` -> `src/encoded_words.rs` `long_values_are_split_into_words_of_at_most_seventy_five_characters`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_short_string_single_word` -> `src/encoded_words.rs` `what_a_header_cannot_carry_as_it_is_is_written_as_words` -- a short value past ASCII is one word
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_long_string_multiple_words` -> `src/encoded_words.rs` `long_values_are_split_into_words_of_at_most_seventy_five_characters`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_split_respects_utf8_boundary` -> `src/encoded_words.rs` `long_values_are_split_into_words_of_at_most_seventy_five_characters` -- 44 bytes of ASCII and a two-byte character put the 45-byte split inside it
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_roundtrip_long_string` -> `src/encoded_words.rs` `long_values_are_split_into_words_of_at_most_seventy_five_characters`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_ascii_returns_borrowed` -> `src/encoded_words.rs` `printable_ascii_is_written_as_it_is`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_input_too_large` -- not ported: `encoded` takes a value of any length and has no error; the bound is `read`'s, `LONGEST`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_plain` -> `src/encoded_words.rs` `a_value_without_words_reads_as_itself`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_input_too_large` -> `src/encoded_words.rs` `a_value_of_the_longest_length_is_read_and_one_byte_more_is_refused` -- the bound is 8 KiB, where upstream's is 1 MiB
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_plain_returns_borrowed` -- not ported: `read` returns an owned String, never a borrow, so there is no borrowed answer to check
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_single_word_with_question_equals_in_content` -> `src/encoded_words.rs` -- the property `a_value_written_reads_back_as_itself` writes and reads values holding `?=`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_base64` -> `src/encoded_words.rs` `b_and_q_words_read_as_the_text_they_encode`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_quoted_printable` -> `src/encoded_words.rs` `b_and_q_words_read_as_the_text_they_encode`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_underscore_as_space` -> `src/encoded_words.rs` `b_and_q_words_read_as_the_text_they_encode`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_lowercase_encoding` -> `src/encoded_words.rs` `b_and_q_words_read_as_the_text_they_encode` -- lower case is shown on a Q word's charset and encoding
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_lowercase_q_encoding` -> `src/encoded_words.rs` `b_and_q_words_read_as_the_text_they_encode`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_multiple_encoded_words` -> `src/encoded_words.rs` `white_space_between_two_words_is_dropped_and_kept_beside_text`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_multiple_encoded_words_with_tabs` -> `src/encoded_words.rs` `white_space_between_two_words_is_dropped_and_kept_beside_text` -- a tab within the white space between two words
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_multiple_encoded_words_with_mixed_whitespace` -> `src/encoded_words.rs` `white_space_between_two_words_is_dropped_and_kept_beside_text`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_multiple_words_skips_plain_parts` -> `src/encoded_words.rs` `white_space_between_two_words_is_dropped_and_kept_beside_text` -- atomos keeps the text between words, where upstream drops it
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_multiple_words_all_empty_parts_invalid` -> `src/encoded_words.rs` `b_and_q_words_read_as_the_text_they_encode` -- a word of no text reads as empty text, where upstream refuses words that are all empty
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_malformed_multiple_words_no_valid_parts` -> `src/encoded_words.rs` `a_value_without_words_reads_as_itself` -- parts short of a word's shape are text and read as themselves, where upstream refuses
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_with_whitespace_trim` -> `src/encoded_words.rs` `white_space_between_two_words_is_dropped_and_kept_beside_text` -- outer white space is kept, where upstream trims it
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_utf8_charset_variant` -> `src/encoded_words.rs` `words_of_another_charset_encoding_or_alphabet_are_refused` -- atomos refuses every charset but UTF-8, the spelling UTF8 among them, where upstream reads any as UTF-8
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_other_charset_as_utf8` -> `src/encoded_words.rs` `words_of_another_charset_encoding_or_alphabet_are_refused` -- ISO-8859-1 is refused, where upstream reads its bytes as UTF-8
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_roundtrip` -> `src/encoded_words.rs` -- the property `a_value_written_reads_back_as_itself`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_roundtrip_ascii` -> `src/encoded_words.rs` -- the property `a_value_written_reads_back_as_itself`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_roundtrip_emoji` -> `src/encoded_words.rs` `long_values_are_split_into_words_of_at_most_seventy_five_characters` -- four-byte characters written and read back
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_invalid_base64` -> `src/encoded_words.rs` `words_of_another_charset_encoding_or_alphabet_are_refused` -- answered `Error::Text`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_unsupported_encoding` -> `src/encoded_words.rs` `words_of_another_charset_encoding_or_alphabet_are_refused`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_missing_encoding_part` -> `src/encoded_words.rs` `a_value_without_words_reads_as_itself` -- a shape short of a word's parts is text and reads as itself, where upstream refuses
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_missing_encoded_text` -> `src/encoded_words.rs` `a_value_without_words_reads_as_itself` -- a shape short of a word's parts is text and reads as itself, where upstream refuses
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_qp_non_ascii_rejected` -> `src/encoded_words.rs` `words_of_another_charset_encoding_or_alphabet_are_refused` -- answered `Error::Text`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_qp_incomplete_hex_one_char` -> `src/encoded_words.rs` `words_of_another_charset_encoding_or_alphabet_are_refused`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_qp_incomplete_hex_no_chars` -> `src/encoded_words.rs` `words_of_another_charset_encoding_or_alphabet_are_refused` -- too few digits after `=` is shown with one digit
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_qp_invalid_hex` -> `src/encoded_words.rs` `words_of_another_charset_encoding_or_alphabet_are_refused`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_invalid_utf8_bytes` -> `src/encoded_words.rs` `words_of_another_charset_encoding_or_alphabet_are_refused` -- bytes that are no UTF-8 are shown by a Q word
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_not_starting_with_marker` -> `src/encoded_words.rs` `a_value_without_words_reads_as_itself`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_not_ending_with_marker` -> `src/encoded_words.rs` `a_value_without_words_reads_as_itself`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_error_display_invalid_format` -- not ported: atomos has no such refusal, a part not shaped as a word reads as text; the Display is thiserror's, derived
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_error_display_base64_error` -- not ported: a derived trait impl, thiserror's Display of a fixed message (atomos's `Error::Text` likewise)
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_error_display_invalid_hex` -- not ported: a derived trait impl, thiserror's Display of a fixed message (atomos's `Error::Text` likewise)
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_error_display_invalid_utf8` -- not ported: a derived trait impl, thiserror's Display of a fixed message (atomos's `Error::Utf8` likewise)
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_error_display_unsupported_encoding` -- not ported: a derived trait impl, thiserror's Display of a fixed message (atomos's `Error::Encoding` likewise)
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_error_display_input_too_large` -- not ported: a derived trait impl, thiserror's Display of a fixed message (atomos's `Error::Long` likewise)
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_error_is_error` -- not ported: a derived trait impl, thiserror's Error without a source
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_error_debug` -- not ported: a derived trait impl, Debug
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_error_clone` -- not ported: a derived trait impl, Clone and PartialEq
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_decode_error_eq` -- not ported: a derived trait impl, PartialEq
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_error_display_input_too_large` -- not ported: `encoded` has no error type: it writes any value, so there is no encode error to display
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_error_display_invalid_utf8_boundary` -- not ported: `encoded` has no error type: it writes any value, so there is no encode error to display
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_error_is_error` -- not ported: `encoded` has no error type: it writes any value, so there is no encode error to check
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_error_debug` -- not ported: `encoded` has no error type: it writes any value, so there is no encode error to check
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_error_clone` -- not ported: `encoded` has no error type: it writes any value, so there is no encode error to check
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `test_encode_error_eq` -- not ported: `encoded` has no error type: it writes any value, so there is no encode error to check
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `verify_without_buffered_state_fails_closed` -- not ported: forces upstream's Verify phase without its buffered signature; atomos has no Verify phase, a signed chunk's signature travels in the phase with its data and is checked at its CRLF, so the state cannot be built
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `emitting_without_a_sign_state_fails_closed` -- not ported: forces upstream's Emitting phase without a signing state; atomos has no Emitting phase, a verified chunk is handed to the callback in the step that verifies it
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `a_flood_of_empty_fragments_is_rejected` -- not ported: bounds a poll loop over a body stream that yields only empty fragments; atomos's decoder is pushed bytes, no async, and an empty push returns at once
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `empty_fragments_before_data_are_fine` -- not ported: empty fragments of the polled body stream before its data; atomos's decoder is pushed bytes, no async, and reads no stream
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `a_missing_trailer_block_is_rejected_when_required` -> `src/chunked/tests.rs` `the_last_empty_line_may_be_left_out_at_the_input_s_end` -- the same input; atomos refuses it as the declared header missing
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `an_empty_trailer_block_in_an_unsigned_stream_is_malformed` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- refused as the declared header missing
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `an_empty_trailer_block_in_a_signed_stream_is_a_short_body` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- held there for an unsigned body only; atomos answers either form with the declared header missing, no short-body kind
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `a_body_without_the_completion_chunk_is_incomplete` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- the input ending before the completion chunk
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `a_signed_body_without_the_completion_chunk_is_incomplete` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- held there for an unsigned body only; a signed one ends in the same phase
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `a_body_truncated_inside_a_chunk_is_incomplete` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- the input ending inside a chunk
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `a_declared_length_longer_than_the_payload_is_incomplete` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- atomos refuses it at the completion chunk as shorter than declared
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `a_missing_trailer_block_is_fine_by_default` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- a trailer form whose request declares none ends at its completion chunk
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `a_short_payload_publishes_no_trailers` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- atomos refuses at the completion chunk, before the trailer is read, and a refusal gives out no headers
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `a_complete_payload_publishes_trailers` -> `src/chunked/tests.rs` `aws_s_example_with_a_trailer_is_decoded_and_its_checksum_given_out`, `src/chunked/tests.rs` `the_last_empty_line_may_be_left_out_at_the_input_s_end` -- the trailer is the `Fields` `finish` returns once the body holds
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` `the_empty_fragment_limit_is_a_boundary` -- not ported: the bound on empty fragments of a polled body stream; atomos's decoder is pushed bytes, no async, and has no such bound
- `s3s-chunked:crates/s3s-chunked/src/error.rs` `display_messages_are_stable` -> `src/chunked/tests.rs` `every_refusal_of_a_chunk_says_what_it_refused`, `src/chunked/tests.rs` `every_refusal_of_a_trailer_says_what_it_refused` -- atomos's own refusals, each a sentence
- `s3s-chunked:crates/s3s-chunked/src/error.rs` `underlying_error_keeps_its_source` -- not ported: the error of the polled body stream; atomos's decoder does no input or output and has no underlying stream to fail
- `s3s-chunked:crates/s3s-chunked/src/limits.rs` `default_limits_match_the_historical_constants` -> `src/chunked/tests.rs` `a_signed_chunk_of_the_limit_is_decoded_and_one_byte_more_refused_at_its_size_line`, `src/chunked/tests.rs` `a_limit_of_none_or_past_the_most_is_refused` -- atomos's defaults differ: 8 MiB a signed chunk, at most 16 MiB, a size line held to its longest form
- `s3s-chunked:crates/s3s-chunked/src/meta.rs` `parses_bare_and_signed_lines` -> `src/chunked/line.rs` `a_bare_size_and_a_signed_size_are_read_in_either_case_of_digit`
- `s3s-chunked:crates/s3s-chunked/src/meta.rs` `parses_uppercase_hex_sizes` -> `src/chunked/line.rs` `a_bare_size_and_a_signed_size_are_read_in_either_case_of_digit`
- `s3s-chunked:crates/s3s-chunked/src/meta.rs` `rejects_malformed_lines` -> `src/chunked/line.rs` `a_line_outside_the_grammar_is_refused`, `src/chunked/line.rs` `sixteen_digits_are_read_and_seventeen_are_refused` -- atomos reads a size of up to sixteen digits, so nine digits are a size and seventeen are refused
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` `sign_matches_a_manually_derived_key` -> `src/signature/signer.rs` `aws_s_signing_key_example_signs_as_aws_documents` -- against AWS's documented signature in place of a second derivation
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` `debug_redacts_the_signing_key` -> `src/signature/signer.rs` `a_table_of_keys_names_each_id_once_and_says_nothing_of_a_secret` -- the keys are held by AccessKeys alone, whose Debug names the access key IDs and nothing of a secret; the derived SigningKey has no Debug
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` `keeps_whole_fragments_as_delivered` -- not ported: upstream's zero-copy list of fragments; atomos holds a signed chunk in one buffer of its declared size and hands bytes to a callback
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` `coalesces_tiny_fragments` -> `src/chunked/tests.rs` `chunks_sent_a_byte_at_a_time_hold_no_more_than_the_declared_chunk` -- one-byte pieces held in one buffer no larger than the declared chunk
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` `coalesces_beyond_the_fragment_cap` -- not ported: the cap of 64 on upstream's fragment list; atomos keeps no fragment list, its one buffer is bounded by the declared chunk
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` `clears_between_chunks` -> `src/chunked/tests.rs` `chunks_sent_a_byte_at_a_time_hold_no_more_than_the_declared_chunk` -- four signed chunks delivered exactly once each only where the buffer is emptied between them
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` `whole_fragments_and_a_small_tail_stay_copy_free` -- not ported: upstream's choice between zero-copy fragments and coalescing; atomos copies a signed chunk into its one buffer
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` `a_run_of_tiny_fragments_is_coalesced_and_bounded` -> `src/chunked/tests.rs` `chunks_sent_a_byte_at_a_time_hold_no_more_than_the_declared_chunk` -- memory bounded by the declared chunk, not by the number of pieces
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` `the_fragment_bound_is_exactly_sixty_four` -- not ported: the bound of upstream's fragment list; atomos keeps no fragment list
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` `fragments_are_emitted_without_copying` -- not ported: zero-copy emission of the buffer that arrived; atomos hands borrowed bytes to a callback and owns no buffer of the caller's
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `decodes_a_simple_body` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- an unsigned body whose request declares no trailer
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `decodes_with_arbitrary_fragmentation` -> `src/chunked/tests.rs` -- the property `any_fragmentation_decodes_as_one_push`
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `accepts_an_empty_trailer_block` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- both inputs, with and without the closing empty line
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `exposes_trailing_headers_one_shot` -> `src/chunked/tests.rs` `the_last_empty_line_may_be_left_out_at_the_input_s_end` -- the trailer is the `Fields` `finish` returns, once, as it takes the decoder; no handle
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `preserves_duplicate_trailer_names` -> `src/chunked/trailer.rs` `a_name_given_twice_is_refused` -- atomos refuses a name given twice
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `rejects_a_trailer_signature_in_unsigned_mode` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal`
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `reports_malformed_framing` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/line.rs` `a_line_outside_the_grammar_is_refused` -- each a refusal of its own
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `reports_eof_inside_the_trailing_crlf` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal`
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `reports_incomplete_chunk_data` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal`
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `reports_decoded_length_overrun` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- atomos refuses the chunk at its size line, before a byte of it is delivered
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `reports_a_short_decoded_length` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- the two tests of this name, the unsigned and the signed modules': refused at the completion chunk as shorter than declared, held there for an unsigned body only, the length being checked before the form
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `eof_at_a_chunk_boundary_is_incomplete` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- the input ending after a chunk, before the completion chunk
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `enforces_the_metadata_limit` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/line.rs` `sixteen_digits_are_read_and_seventeen_are_refused` -- atomos's bound is the size line's longest form, not a setting
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `accepts_the_metadata_limit_at_the_boundary` -> `src/chunked/line.rs` `sixteen_digits_are_read_and_seventeen_are_refused` -- the longest line is read, one digit more refused
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `enforces_the_trailer_limits` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/tests.rs` `a_declaration_outside_the_form_or_the_names_is_refused_before_a_byte_is_read` -- fixed bounds of 4 KiB and eight headers, the count held at the declaration
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `accepts_the_trailer_limit_at_the_boundary` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/tests.rs` `a_declaration_outside_the_form_or_the_names_is_refused_before_a_byte_is_read` -- eight declared headers taken and nine refused; the section's byte bound is held past it only
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `propagates_pending_between_fragments` -- not ported: Pending from the polled body stream (`## Not taken`: `s3s-chunked:crates/s3s-chunked/src/stream.rs`); atomos's decoder is pushed bytes, no async
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `reports_underlying_stream_errors_in_every_phase` -- not ported: errors of the polled body stream (`## Not taken`: `s3s-chunked:crates/s3s-chunked/src/stream.rs`); atomos's decoder does no input or output
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `trims_whitespace_around_trailer_values` -> `src/chunked/trailer.rs` `names_are_folded_values_trimmed_and_the_canonical_form_sorted`
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `enforces_the_metadata_limit_while_flushing_a_partial_line` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- a line past its longest without a line feed is refused as its bytes come
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `reports_eof_before_the_terminal_chunk` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- the input ending before the completion chunk
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `accepts_a_trailer_block_without_a_trailing_newline` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- atomos refuses a trailer line cut before its CRLF as incomplete; only the closing empty line may be left out
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `rejects_a_chunk_signature_in_unsigned_mode` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal`
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `reports_underlying_stream_errors` -- not ported: an error of the polled body stream (`## Not taken`: `s3s-chunked:crates/s3s-chunked/src/stream.rs`); atomos's decoder does no input or output
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `exposes_length_and_size_hint` -- not ported: the two tests of this name, the unsigned and the signed modules': the stream's remaining length and size hint (`## Not taken`: `s3s-chunked:crates/s3s-chunked/src/stream.rs`), and atomos's decoder is no stream
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `into_inner_returns_the_input_stream` -- not ported: the two tests of this name, the unsigned and the tests modules': they unwrap the input stream (`## Not taken`: `s3s-chunked:crates/s3s-chunked/src/stream.rs`), and atomos's decoder wraps none
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `decodes_a_signed_body_with_arbitrary_fragmentation` -> `src/chunked/tests.rs` `aws_s_streaming_example_is_decoded_whole_and_a_byte_at_a_time` -- and the property `any_fragmentation_decodes_as_one_push`, signed or not
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `requires_chunk_signatures` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal`
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `verifies_before_yielding` -> `src/chunked/tests.rs` `a_chain_broken_at_any_chunk_is_refused_before_that_chunk_is_delivered`
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `requires_the_trailer_signature` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal`
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `trims_whitespace_before_verifying_the_trailer_signature` -> `src/chunked/trailer.rs` `names_are_folded_values_trimmed_and_the_canonical_form_sorted` -- the canonical form the chain checks the signature over holds the trimmed value
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `verifies_the_trailer_signature` -> `src/chunked/tests.rs` `aws_s_example_with_a_trailer_is_decoded_and_its_checksum_given_out` -- AWS's example, the signature not among the headers given out
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `rejects_a_tampered_trailer_signature` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- a trailer whose signature does not hold
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `enforces_the_signed_chunk_limit` -> `src/chunked/tests.rs` `a_signed_chunk_of_the_limit_is_decoded_and_one_byte_more_refused_at_its_size_line` -- at atomos's limits of 8 and 16 MiB
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `accepts_the_signed_chunk_limit_at_the_boundary` -> `src/chunked/tests.rs` `a_signed_chunk_of_the_limit_is_decoded_and_one_byte_more_refused_at_its_size_line` -- at atomos's limits of 8 and 16 MiB
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `reports_an_overrun_decoded_length` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- held there for an unsigned body only; atomos refuses the chunk at its size line
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` `dispatches_unsigned_and_signed_modes` -> `src/chunked/tests.rs` `a_form_is_decoded_along_a_chain_exactly_where_it_is_signed` -- the form and its seed choose the mode; no remaining length is exposed
- `s3s-chunked:crates/s3s-chunked/src/trailer.rs` `empty_handle_is_not_ready` -- not ported: upstream's shared TrailerHandle; atomos's `finish` takes the decoder and returns the trailer's `Fields`, there is no handle to be ready
- `s3s-chunked:crates/s3s-chunked/src/trailer.rs` `ready_handle_is_one_shot` -- not ported: upstream's shared TrailerHandle; `finish` takes the decoder, so the trailer's `Fields` are given once by its type
- `s3s-chunked:crates/s3s-chunked/src/trailer.rs` `clone_shares_the_slot` -- not ported: the shared slot of upstream's TrailerHandle; atomos's `finish` returns the trailer's `Fields`, nothing is shared
- `s3s-chunked:crates/s3s-chunked/src/trailer.rs` `canonical_size_is_enforced_by_the_parser` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- atomos bounds the section as it arrives, its CRLF counted, at a fixed 4 KiB
- `s3s-chunked:crates/s3s-chunked/src/trailer.rs` `debug_reports_readiness_only` -- not ported: the Debug of upstream's TrailerHandle; atomos has no handle
- `s3s-chunked:crates/s3s-chunked/tests/differential_fixtures.rs` `frozen_legacy_expectations_hold` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/tests.rs` `aws_s_streaming_example_is_decoded_whole_and_a_byte_at_a_time`, `src/chunked/trailer.rs` `a_name_given_twice_is_refused` -- the table's inputs; atomos refuses duplicate names and exposes no remaining length
- `s3s-chunked:crates/s3s-chunked/tests/differential_fixtures.rs` `unsigned_declaration_rejects_signatures` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal`
- `s3s-chunked:crates/s3s-chunked/tests/differential_fixtures.rs` `frozen_legacy_errors_hold` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- each a refusal of its own; no remaining length is exposed
- `s3s-chunked:crates/s3s-chunked/tests/differential_fixtures.rs` `signed_bodies_are_verified_and_pinned` -> `src/chunked/tests.rs` `aws_s_streaming_example_is_decoded_whole_and_a_byte_at_a_time`, `src/chunked/tests.rs` `a_chain_broken_at_any_chunk_is_refused_before_that_chunk_is_delivered`
- `s3s-chunked:crates/s3s-chunked/tests/differential_fixtures.rs` `signed_trailers_are_verified_and_published` -> `src/chunked/tests.rs` `aws_s_example_with_a_trailer_is_decoded_and_its_checksum_given_out`, `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- a refusal gives out no headers
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `framing_is_fragment_independent` -> `src/chunked/tests.rs` `aws_s_streaming_example_is_decoded_whole_and_a_byte_at_a_time` -- and the property `any_fragmentation_decodes_as_one_push`, signed or not
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `empty_fragments_are_skipped` -- not ported: empty fragments of the polled body stream (`## Not taken`: `s3s-chunked:crates/s3s-chunked/src/stream.rs`); atomos's decoder is pushed bytes, no async
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `eof_after_the_completion_chunk_is_accepted` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- both inputs, with and without the closing empty line
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `eof_inside_the_completion_chunk_is_incomplete` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- a size line cut before its CRLF
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `limits_are_configurable` -> `src/chunked/tests.rs` `a_limit_of_none_or_past_the_most_is_refused`, `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/tests.rs` `a_declaration_outside_the_form_or_the_names_is_refused_before_a_byte_is_read` -- only the signed chunk's limit is set in atomos; the size line and the trailer have fixed bounds
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `limits_are_inclusive_at_the_boundary` -> `src/chunked/line.rs` `sixteen_digits_are_read_and_seventeen_are_refused`, `src/chunked/tests.rs` `a_signed_chunk_of_the_limit_is_decoded_and_one_byte_more_refused_at_its_size_line` -- the size line and the signed chunk at their bounds; the trailer's byte bound is held past it only
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `partial_meta_at_the_limit_reports_eof_not_size` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- a size line cut short is incomplete; held for a short line, not one at its longest
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `extra_carriage_returns_are_rejected` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- a chunk's data not followed by exactly CRLF
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `trailer_signature_without_signature_support_is_rejected` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal`
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `the_stream_is_fail_stop` -> `src/chunked/tests.rs` `a_byte_after_the_end_is_refused_and_a_refusal_is_final`
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `error_classification_is_pinned` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal`, `src/chunked/line.rs` `a_line_outside_the_grammar_is_refused` -- each case a refusal of its own
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `pending_fragments_are_propagated` -- not ported: Pending from the polled body stream in every phase (`## Not taken`: `s3s-chunked:crates/s3s-chunked/src/stream.rs`); atomos's decoder is pushed bytes, no async
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `underlying_errors_are_propagated_from_every_phase` -- not ported: errors of the polled body stream (`## Not taken`: `s3s-chunked:crates/s3s-chunked/src/stream.rs`); atomos's decoder does no input or output
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `eof_at_a_chunk_boundary_with_remaining_length_is_incomplete` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- the input ending after a chunk, before the completion chunk
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `oversized_meta_split_across_fragments_is_rejected` -> `src/chunked/tests.rs` `a_body_outside_its_form_is_refused_by_its_own_refusal` -- a line past its longest; atomos holds a size line across pushes in one array of that length
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `meta_signature_with_trailing_garbage_is_rejected` -> `src/chunked/line.rs` `a_line_outside_the_grammar_is_refused`
- `s3s-chunked:crates/s3s-chunked/tests/protocol/format.rs` `trailer_entries_are_exposed_and_verified` -> `src/chunked/tests.rs` `aws_s_example_with_a_trailer_is_decoded_and_its_checksum_given_out`, `src/chunked/trailer.rs` `names_are_folded_values_trimmed_and_the_canonical_form_sorted` -- a signed trailer given out once verified, two headers in the canonical form's order
- `s3s-chunked:crates/s3s-chunked/tests/protocol/linear.rs` -- not ported: counts the polls of the body stream as the body grows (`## Not taken`: `s3s-chunked:crates/s3s-chunked/src/stream.rs`); atomos's decoder is pushed bytes, no async
- `s3s-chunked:crates/s3s-chunked/tests/protocol/shapes.rs` `signed_64kib_chunk` -> `src/chunked/tests.rs` `aws_s_streaming_example_is_decoded_whole_and_a_byte_at_a_time` -- AWS's example, a signed chunk of 64 KiB
- `s3s-chunked:crates/s3s-chunked/tests/protocol/shapes.rs` `signed_1mib_chunk` -> `src/chunked/tests.rs` `a_signed_chunk_of_the_limit_is_decoded_and_one_byte_more_refused_at_its_size_line` -- signed chunks of 8 and 16 MiB, atomos's limits
- `s3s-chunked:crates/s3s-chunked/tests/protocol/shapes.rs` `signed_small_chunks_with_signed_trailers` -> `src/chunked/tests.rs` `aws_s_example_with_a_trailer_is_decoded_and_its_checksum_given_out` -- and the property `any_fragmentation_decodes_as_one_push`, signed chunks and a signed checksum trailer
- `s3s-chunked:crates/s3s-chunked/tests/protocol/shapes.rs` `unsigned_https_trailer_shape` -> `src/chunked/tests.rs` -- the property `any_fragmentation_decodes_as_one_push`, unsigned chunks and an x-amz-checksum-sha256 trailer
- `s3s-chunked:crates/s3s-chunked/tests/protocol/trailer_handle.rs` `handle_becomes_ready_after_consumption` -> `src/chunked/tests.rs` `the_last_empty_line_may_be_left_out_at_the_input_s_end` -- the trailer is the `Fields` `finish` returns, once, as it takes the decoder
- `s3s-chunked:crates/s3s-chunked/tests/protocol/trailer_handle.rs` `handle_stays_empty_without_trailers` -> `src/chunked/tests.rs` `a_trailer_outside_its_form_is_refused_by_its_own_refusal` -- `finish` returns empty `Fields` where the request declares no trailer
- `s3s-chunked:crates/s3s-chunked/tests/protocol/trailer_handle.rs` `duplicate_trailer_names_are_preserved` -> `src/chunked/trailer.rs` `a_name_given_twice_is_refused` -- atomos refuses a name given twice
- `s3s-chunked:crates/s3s-chunked/tests/protocol/trailer_handle.rs` `trailer_values_are_trimmed` -> `src/chunked/trailer.rs` `names_are_folded_values_trimmed_and_the_canonical_form_sorted`
- `s3s-chunked:crates/s3s-chunked/tests/protocol/trailer_handle.rs` `signed_trailer_handle_is_exposed_after_verification` -> `src/chunked/tests.rs` `aws_s_example_with_a_trailer_is_decoded_and_its_checksum_given_out` -- given out by `finish` once its signature held
- `s3s-chunked:crates/s3s-chunked/tests/protocol/types.rs` `accessors_report_the_documented_values` -- not ported: the stream's remaining length, size hint and handle (`## Not taken`: `s3s-chunked:crates/s3s-chunked/src/stream.rs`); atomos's decoder is no stream and its trailer comes from `finish`
- `s3s-chunked:crates/s3s-chunked/tests/protocol/types.rs` `limits_are_forwarded_to_the_unsigned_decoder` -- not ported: a size-line limit set through the unsigned constructor; atomos has one decoder for every form and no size-line setting, its bound is the line's longest form
- `s3s-chunked:crates/s3s-chunked/tests/protocol/types.rs` `digest_accessors_are_public` -> `src/signature/key.rs` `a_signature_matches_itself_and_no_other` -- Sha256Sum is atomos's Signature, compared in constant time
- `s3s-chunked:crates/s3s-chunked/tests/protocol/types.rs` `into_inner_returns_the_input` -- not ported: unwraps the input stream (`## Not taken`: `s3s-chunked:crates/s3s-chunked/src/stream.rs`); atomos's decoder wraps none
- `s3s` documentation examples: 2 -- `VirtualHost::with_bucket`'s and `VirtualHost::with_region`'s in `crates/s3s/src/host.rs`, not ported: the crate keeps no `VirtualHost` builder, and a host's bucket is read by `address::read`, which `src/address.rs`'s tests hold
- `s3s-sigv4` documentation examples: 0 -- the two fenced blocks of `crates/s3s-sigv4/src/methods.rs` are the layouts of a chunk's and a trailer's string to sign as text; `src/chunked/chain.rs` writes them, and `src/chunked/tests.rs` holds them to AWS's examples
- `s3s-rfc2047` documentation examples: 0 -- the file carries none
- `s3s-chunked` documentation examples: 0 -- the one fenced block of `crates/s3s-chunked/src/decoder.rs` is its states drawn as text

The conformance suite of S3 servers, Ceph's s3-tests, is read as a model
and never run (decision D-20261225-0414-8): its case names at ceph/ceph
commit `f921dafe19f640bc1f8d7e66423f2f13046e9cce`
(`src/test/rgw/s3-tests/s3tests/functional/`, where the suite lives since
it moved from <https://github.com/ceph/s3-tests>) are listed in
`tests/fixtures/s3-tests/cases.tsv`, each with the atomos test that holds
it, `not served` and why, or the roadmap row whose code will serve it.

## Names

Each public or crate-visible item whose name differs from the upstream
item it follows.

- `s3s:crates/s3s/src/host.rs` `SingleDomain` -> `src/address.rs` `Domain` -- one domain, of which `read` takes several, as `MultiDomain` does
- `s3s:crates/s3s/src/path.rs` `S3Path` -> `src/address.rs` `Address`
- `s3s:crates/s3s/src/path.rs` `S3Path::Root` -> `src/address.rs` `Address::Service`
- `s3s:crates/s3s/src/path.rs` `ParseS3PathError` -> `src/address.rs` `Error`
- `s3s:crates/s3s/src/path.rs` `parse_path_style` -> `src/address.rs` `read` -- one reader for both styles, given the request's host
- `s3s:crates/s3s/src/path.rs` `parse_virtual_hosted_style` -> `src/address.rs` `read`
- `s3s:crates/s3s/src/path.rs` `check_bucket_name` -> `src/address.rs` `Bucket::from_str`
- `s3s:crates/s3s/src/path.rs` `check_key` -> `src/address.rs` `Key::from_str`
- `s3s:crates/s3s/src/xml/de.rs` `DeError` -> `src/bodies/mod.rs` `Error`
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` `SignState` -> `src/chunked/chain.rs` `Links`
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` `SignState::verify_chunk` -> `src/chunked/chain.rs` `Links::chunk`
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` `SignState::verify_trailers` -> `src/chunked/chain.rs` `Links::trailer`
- `s3s-chunked:crates/s3s-chunked/src/meta.rs` `ChunkMeta` -> `src/chunked/line.rs` `SizeLine`
- `s3s-chunked:crates/s3s-chunked/src/meta.rs` `parse_chunk_meta` -> `src/chunked/line.rs` `read`
- `s3s-chunked:crates/s3s-chunked/src/limits.rs` `Limits::max_signed_chunk_size` -> `src/chunked/mod.rs` `Limits::signed_chunk`
- `s3s-chunked:crates/s3s-chunked/src/limits.rs` `Limits::max_trailers_size` -> `src/chunked/mod.rs` `Limits::trailer_bytes`
- `s3s-chunked:crates/s3s-chunked/src/limits.rs` `Limits::max_trailer_headers` -> `src/chunked/mod.rs` `Limits::trailer_headers`
- `s3s-chunked:crates/s3s-chunked/src/error.rs` `Error::SignatureMismatch` -> `src/chunked/mod.rs` `Error::ChunkSignature` -- and `Error::TrailerSignature` for the trailer's
- `s3s-chunked:crates/s3s-chunked/src/error.rs` `Error::LengthMismatch` -> `src/chunked/mod.rs` `Error::Longer`
- `s3s-chunked:crates/s3s-chunked/src/error.rs` `Error::ChunkDataTooLarge` -> `src/chunked/mod.rs` `Error::ChunkSize`
- `s3s-chunked:crates/s3s-chunked/src/error.rs` `Error::TrailersMissing` -> `src/chunked/mod.rs` `Error::MissingTrailer`
- `s3s-chunked:crates/s3s-chunked/src/error.rs` `Error::TrailersTooLarge` -> `src/chunked/mod.rs` `Error::TrailerSize`
- `s3s-chunked:crates/s3s-chunked/src/error.rs` `Error::TooManyTrailerHeaders` -> `src/chunked/mod.rs` `Error::TrailerHeaders`
- `s3s-chunked:crates/s3s-chunked/src/trailer.rs` `ParsedTrailers` -> `src/chunked/trailer.rs` `Section`
- `s3s-chunked:crates/s3s-chunked/src/trailer.rs` `parse_trailers` -> `src/chunked/trailer.rs` `read`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `decode` -> `src/encoded_words.rs` `read`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `encode` -> `src/encoded_words.rs` `encoded`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `DecodeError` -> `src/encoded_words.rs` `Error`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `DecodeError::InputTooLarge` -> `src/encoded_words.rs` `Error::Long`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `DecodeError::UnsupportedEncoding` -> `src/encoded_words.rs` `Error::Encoding`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `DecodeError::InvalidUtf8` -> `src/encoded_words.rs` `Error::Utf8`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `MAX_INPUT_LEN` -> `src/encoded_words.rs` `LONGEST` -- 8 KiB, where upstream allows a mebibyte
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `MAX_ENCODED_WORD_LEN` -> `src/encoded_words.rs` `LONGEST_WORD`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `PREFIX` -> `src/encoded_words.rs` `OPENING`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `SUFFIX` -> `src/encoded_words.rs` `CLOSING`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `decode_single_word` -> `src/encoded_words.rs` `word`
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` `decode_quoted_printable` -> `src/encoded_words.rs` `quoted`
- `s3s:crates/s3s/src/dto/etag.rs` `ETag` -> `src/etag.rs` `EntityTag` -- an opaque text and whether it is weak, where upstream's is an enumeration of a strong and a weak tag
- `s3s:crates/s3s/src/dto/etag.rs` `ETag::value` -> `src/etag.rs` `EntityTag::opaque`
- `s3s:crates/s3s/src/dto/etag.rs` `ETag::strong_cmp` -> `src/etag.rs` `EntityTag::matches_strongly`
- `s3s:crates/s3s/src/dto/etag.rs` `ETag::weak_cmp` -> `src/etag.rs` `EntityTag::matches_weakly`
- `s3s:crates/s3s/src/dto/etag.rs` `ETag::parse_http_header` -> `src/etag.rs` `read`
- `s3s:crates/s3s/src/dto/etag.rs` `ParseETagError` -> `src/etag.rs` `Error`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `ETagCondition` -> `src/etag.rs` `Condition`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `ETagCondition::List` -> `src/etag.rs` `Condition::Tags`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `ETagCondition::parse_http_header` -> `src/etag.rs` `Condition::read`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `ETagCondition::matches_strong` -> `src/etag.rs` `Condition::matches_strongly`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `ETagCondition::matches_weak` -> `src/etag.rs` `Condition::matches_weakly`
- `s3s:crates/s3s/src/dto/etag_condition.rs` `ParseETagConditionError` -> `src/etag.rs` `Error` -- one error for a tag and a condition
- `s3s:crates/s3s/src/dto/range.rs` `Range::Int` -> `src/range.rs` `Range::From`
- `s3s:crates/s3s/src/dto/range.rs` `Range::parse` -> `src/range.rs` `read`
- `s3s:crates/s3s/src/dto/range.rs` `Range::check` -> `src/range.rs` `Range::resolve`
- `s3s:crates/s3s/src/dto/range.rs` `ParseRangeError` -> `src/range.rs` `Error`
- `s3s:crates/s3s/src/dto/range.rs` `RangeNotSatisfiable` -> `src/range.rs` `Unsatisfiable`
- `s3s:crates/s3s/src/http/de.rs` `parse_opt_range_header` -> `src/range.rs` `read`
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `AuthorizationV4` -> `src/signature/authorization.rs` `Authorization`
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `AuthorizationV4::parse` -> `src/signature/authorization.rs` `Authorization::read`
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `ParseAuthorizationError` -> `src/signature/authorization.rs` `Malformed`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `create_canonical_request` -> `src/signature/canonical.rs` `canonical_request`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `create_presigned_canonical_request` -> `src/signature/canonical.rs` `canonical_request` -- one function for the header and the presigned form
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `create_string_to_sign` -> `src/signature/canonical.rs` `string_to_sign`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `uri_encode` -> `src/signature/canonical.rs` `uri_encoded`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `normalize_header_value` -> `src/signature/canonical.rs` `header_line`
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `CredentialV4` -> `src/signature/credential.rs` `Credential`
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `CredentialV4::parse` -> `src/signature/credential.rs` `Credential::read`
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` `ParseCredentialError` -> `src/signature/credential.rs` `Malformed`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_date.rs` `AmzDate::parse` -> `src/signature/date.rs` `AmzDate::read`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_date.rs` `AmzDate::to_time` -> `src/signature/date.rs` `AmzDate::instant`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_date.rs` `AmzDate::fmt_date` -> `src/signature/date.rs` `AmzDate::day`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_date.rs` `ParseAmzDateError` -> `src/signature/date.rs` `Malformed`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `derive_signing_key` -> `src/signature/signer.rs` `SigningKey::derive`
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` `calculate_signature` -> `src/signature/signer.rs` `SigningKey::sign`
- `s3s-sigv4:crates/s3s-sigv4/src/sha256_sum.rs` `Sha256Sum` -> `src/signature/key.rs` `Signature`
- `s3s-sigv4:crates/s3s-sigv4/src/sha256_sum.rs` `Sha256Sum::from_hex` -> `src/signature/key.rs` `Signature::read` -- 64 lower-case digits alone
- `s3s-sigv4:crates/s3s-sigv4/src/sha256_sum.rs` `Sha256Sum::ct_equal` -> `src/signature/key.rs` `Signature::eq` -- the one comparison of a signature
- `s3s:crates/s3s/src/ops/signature.rs` `SignatureContext::check` -> `src/signature/mod.rs` `verify`
- `s3s:crates/s3s/src/ops/signature.rs` `CredentialsExt` -> `src/signature/mod.rs` `Verified` -- who signed, or that no one did, and how the body is read
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `AmzContentSha256` -> `src/signature/payload.rs` `ContentSha256`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `AmzContentSha256::parse` -> `src/signature/payload.rs` `ContentSha256::read`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `AmzContentSha256::SingleChunk` -> `src/signature/payload.rs` `ContentSha256::Digest`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `AmzContentSha256::UnsignedPayload` -> `src/signature/payload.rs` `ContentSha256::Unsigned`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `AmzContentSha256::StreamingAws4HmacSha256Payload` -> `src/signature/payload.rs` `Streaming::SignedChunks`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `AmzContentSha256::StreamingAws4HmacSha256PayloadTrailer` -> `src/signature/payload.rs` `Streaming::SignedChunksAndTrailer`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `AmzContentSha256::StreamingUnsignedPayloadTrailer` -> `src/signature/payload.rs` `Streaming::UnsignedChunksAndTrailer`
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `AmzContentSha256::StreamingAws4EcdsaP256Sha256Payload` -> `src/signature/payload.rs` `ContentSha256::Ecdsa` -- both ECDSA forms one variant, refused as not served
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` `ParseAmzContentSha256Error` -> `src/signature/payload.rs` `Malformed`
- `s3s:crates/s3s/src/stream/upload_stream.rs` `UploadStream` -> `src/signature/payload.rs` `DigestCheck` -- a value fed bytes, no stream
- `s3s:crates/s3s/src/stream/upload_stream.rs` `UploadStreamError` -> `src/signature/payload.rs` `Mismatch`
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `PresignedUrlV4` -> `src/signature/presigned.rs` `Presigned`
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `PresignedUrlV4::parse` -> `src/signature/presigned.rs` `Presigned::read`
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` `ParsePresignedUrlError` -> `src/signature/presigned.rs` `Malformed`

## Not taken

Each unit of an upstream no file of which is followed, and why; the units
are those `ci/adopted/s3s.units`, `ci/adopted/s3s-sigv4.units`,
`ci/adopted/s3s-rfc2047.units` and `ci/adopted/s3s-chunked.units` record,
the files and directories of each crate's `src/` (s3s's `codegen/` units
are `atomos-s3-generator`'s). The service layer is roadmap M23.1's second
part.

- `s3s:crates/s3s/src/access/` -- the access hooks a service is asked through; atomos decides access in its own service layer (roadmap M23.1, part 2), not by a trait's callbacks
- `s3s:crates/s3s/src/auth/` -- the secret-key store and the `S3Auth` trait; the signature is checked by `signature`, the key given by its caller through `signature::Keys`
- `s3s:crates/s3s/src/checksum.rs` -- the object checksums' computation, which belongs to the service that stores the object (roadmap M23.2)
- `s3s:crates/s3s/src/config.rs` -- the service's configuration; what s3s lets a service switch off is refused here, never switched
- `s3s:crates/s3s/src/crypto.rs` -- the protocol's checksum and hash primitives (CRC32, CRC32C, CRC64NVME, SHA-1, SHA-256, SHA-512, MD5, xxHash) behind a `Checksum` trait; the protocol's checksums are roadmap M23.2's, through `atomos-cryptography` (decision 0074), and the one digest this crate computes, SHA-256, is `atomos-cryptography`'s
- `s3s:crates/s3s/src/error/` -- s3s's error type and its generated codes; the codes are generated by `atomos-s3-generator` (`operation::Code`), each refusal typed where it is made
- `s3s:crates/s3s/src/header/` -- the generated header names, which the operations' bindings carry
- `s3s:crates/s3s/src/lib.rs` -- the crate's root and its re-exports; the crate's root is atomos's own
- `s3s:crates/s3s/src/post_policy.rs` -- POST policy, which atomos refuses (`SigV2` and browser uploads are not served, roadmap M23.5)
- `s3s:crates/s3s/src/protocol.rs` -- the HTTP request and response types of s3s's asynchronous service; the crate reads atomos-http's `Request` (decision 0348, amended 2026-12-30)
- `s3s:crates/s3s/src/region.rs` -- the typed region; the region is the credential's scope (`signature`, one region) and the bucket's configuration (`bodies`)
- `s3s:crates/s3s/src/route.rs` -- custom routes beside S3's, which atomos never serves: what is not S3 is refused (own-s3-gateway Part I section 2)
- `s3s:crates/s3s/src/s3_op.rs` -- the operation's name handed to s3s's hooks; the operations are `operation`'s, generated
- `s3s:crates/s3s/src/s3_trait.rs` -- the generated `S3` trait of every operation; the operations served are the service layer's (roadmap M23.1, part 2)
- `s3s:crates/s3s/src/service.rs` -- the service and its builder, roadmap M23.1's second part
- `s3s:crates/s3s/src/time.rs` -- a clock wrapper; the time a request is judged at is its caller's (`signature::verify`'s `now`)
- `s3s:crates/s3s/src/timer.rs` -- the periodic ticks of an asynchronous runtime; the crate does no input or output and keeps no time of its own
- `s3s:crates/s3s/src/utils/` -- s3s's helpers for formatting, parsing and hashing; each is written where it is used, the hashes `atomos-cryptography`'s
- `s3s:crates/s3s/src/validation.rs` -- a pluggable validator of bucket names; a bucket's name is read by one reader (`address`), to S3's rules in full
- `s3s-sigv4:crates/s3s-sigv4/src/lib.rs` -- the crate's root and its re-exports; `signature`'s root is atomos's own
- `s3s-sigv4:crates/s3s-sigv4/src/parser.rs` -- the digit readers of its nom grammars, which `signature`'s readers replace
- `s3s-sigv4:crates/s3s-sigv4/src/post_signature.rs` -- the POST policy's signature, which atomos refuses (roadmap M23.5)
- `s3s-chunked:crates/s3s-chunked/src/lib.rs` -- the crate's root and its re-exports; `chunked`'s root is `src/chunked/mod.rs`
- `s3s-chunked:crates/s3s-chunked/src/stream.rs` -- the asynchronous `ChunkedStream` over a stream of byte buffers; atomos's decoder is pushed bytes by its caller and does no input or output (CONTRIBUTING §14 allows no asynchronous service outside `atomos-oci`)
- `s3s-chunked:crates/s3s-chunked/src/test_utils.rs` -- the decoder's test helpers; `src/chunked/tests.rs` builds its bodies itself
- `s3s-chunked:crates/s3s-chunked/src/utils.rs` -- a re-export of s3s-sigv4's digest and a trim of spaces and tabs; the signature is `signature::Signature`, and `src/chunked/trailer.rs` trims a value itself

## Files

Each file of the crate, and the upstream file it follows or that it is
atomos's own.

- `s3s:crates/s3s/src/host.rs` -> `src/address.rs` -- a host under no configured domain addresses path-style, where `SingleDomain` takes it for a bucket's name, and the host is read from the request's one `Host`: a bucket is never chosen by whatever name a client or a resolver put in `Host`
- `s3s:crates/s3s/src/path.rs` -> `src/address.rs` -- the path split before it is decoded and the key decoded once, a bucket's name held to S3's rules with its reserved prefixes and suffixes, and a key not UTF-8 or with a broken escape refused: s3s parses the path its service decoded whole, so that an encoded slash moves a bucket's end, and the key addressed must be the bytes the signed path decodes to; not-forwarded: waits for the owner
- `s3s:crates/s3s/src/xml/generated.rs` -> `src/bodies/access_control_policy.rs` -- the reader of `AccessControlPolicy`, `Owner`, `Grant` and `Grantee` written on `atomos-xml` and held to the grants of the canned `private` and `public-read`, every other grant refused by name: atomos keeps no other grant (roadmap M23.5), and an ACL accepted and not kept would leave an object readable its owner believes closed
- `s3s:crates/s3s/src/xml/generated.rs` -> `src/bodies/bucket_configuration.rs` -- the reader of `CreateBucketConfiguration` written on `atomos-xml`, a region's name bounded, and a directory bucket's `Location` and `Bucket` and a new bucket's `Tags` refused: atomos makes general purpose buckets alone and tags none on creation
- `s3s:crates/s3s/src/xml/generated.rs` -> `src/bodies/completion.rs` -- the reader of `CompletedMultipartUpload` and `CompletedPart` written on `atomos-xml`, a part's number held to 1 to 10,000 and the body bounded to 10,000 parts: S3's own bounds, so that a body costs at most what S3 takes
- `s3s:crates/s3s/src/xml/de.rs` -> `src/bodies/mod.rs` -- the reading on `atomos-xml` under bounds sized from the largest body S3 takes, an element the shape does not have refused where s3s passes over it: atomos reads XML with its one reader, and what is not implemented is refused, never passed over (own-s3-gateway Part I section 2)
- `s3s:crates/s3s/src/xml/generated.rs` -> `src/bodies/mod.rs` -- the five shapes atomos reads of the generated readers' many, an unknown or unserved one refused by name: atomos serves those bodies alone
- `s3s:crates/s3s/src/xml/generated.rs` -> `src/bodies/deletion.rs` -- the reader of `Delete` and `ObjectIdentifier` written on `atomos-xml`, at most a thousand objects, and an object's version and its `LastModifiedTime` and `Size` refused: atomos keeps no versions (S3 Q10) and has no directory buckets
- `s3s:crates/s3s/src/xml/generated.rs` -> `src/bodies/tagging.rs` -- the reader of `Tagging`, `TagSet` and `Tag` written on `atomos-xml` and bounded by S3's bounds (ten tags, a key of 1 to 128 characters and a value of 256 of S3's characters, no key twice, none beginning `aws:`), where s3s bounds none: S3 refuses what breaks them, and a store holds no tags S3 would not
- `s3s-chunked:crates/s3s-chunked/src/sign.rs` -> `src/chunked/chain.rs` -- the chain's signing context and its moves kept, the chunk's bytes hashed whole by the decoder where s3s keeps their fragments, the signature compared through `atomos-cryptography`: the decoder holds a signed chunk in one buffer, and atomos has one cryptography (decision 0074)
- `s3s-chunked:crates/s3s-chunked/src/meta.rs` -> `src/chunked/line.rs` -- a size of up to sixteen hexadecimal digits where s3s-chunked takes 32 bits, the line ended by CRLF exactly, and a signature in lower-case hexadecimal alone: a size reads without overflow, the line has a longest length the decoder holds in a fixed array, and a signer writes lower case
- `s3s-chunked:crates/s3s-chunked/src/decoder.rs` -> `src/chunked/mod.rs` -- a decoder pushed bytes and handing the body's own bytes to its caller where s3s-chunked's polls a stream, the trailer exactly the headers `x-amz-trailer` declares, and the empty line that ends the body optional at the input's end alone: atomos does no input or output here (CONTRIBUTING §14), and no trailer header is bound to nothing the request signed
- `s3s-chunked:crates/s3s-chunked/src/limits.rs` -> `src/chunked/mod.rs` -- a signed chunk of 8 MiB by default and 16 MiB at most where s3s-chunked allows 256 MiB, a trailer of 4 KiB and eight headers, the size line's bound its grammar's: roadmap row M23.1 sets the chunk's range, and a trailer carries a checksum
- `s3s-chunked:crates/s3s-chunked/src/error.rs` -> `src/chunked/mod.rs` -- one variant for each refusal where s3s-chunked has a format error for many, each saying what it holds: a refusal says why
- own -> `src/chunked/tests.rs` -- the decoder's tests, AWS's documented examples as known answers
- `s3s-chunked:crates/s3s-chunked/src/trailer.rs` -> `src/chunked/trailer.rs` -- a name an HTTP token folded to lower case, a value of visible ASCII, a name given twice refused and `x-amz-trailer-signature` taken out at most once: a checksum given twice is two answers to one question
- `s3s-rfc2047:crates/s3s-rfc2047/src/lib.rs` -> `src/encoded_words.rs` -- text and white space between words kept and the white space between two words dropped (RFC 2047 section 6.2), the charset read and held to UTF-8, a value bounded to 8 KiB, and base64 `atomos-cryptography`'s: s3s-rfc2047 drops every part of a value of several words but the words, reads any charset as UTF-8 and trims the value, so that what it writes need not read back; not-forwarded: waits for the owner
- `s3s:crates/s3s/src/dto/etag.rs` -> `src/etag.rs` -- an opaque tag held to RFC 9110's `etagc`, bytes past ASCII refused, an unquoted tag of letters, digits and `-` read as strong and written quoted: s3s takes any byte from space up but DEL, so that a tag it read cannot be written back; not-forwarded: waits for the owner
- `s3s:crates/s3s/src/dto/etag_condition.rs` -> `src/etag.rs` -- a list's empty elements passed over where s3s refuses them, and `*` among other elements refused where s3s reads the whole list as `*`: RFC 9110 section 5.6.1 asks a list's reader to pass over empty elements, and its grammar `"*" / #entity-tag` has no `*` in a list
- own -> `src/lib.rs` -- the crate's root
- own -> `src/operation/bindings.rs` -- generated by `atomos-s3-generator` from `model/`
- own -> `src/operation/catalogue.rs` -- generated by `atomos-s3-generator` from `model/`
- own -> `src/operation/codes.rs` -- generated by `atomos-s3-generator` from `model/`
- own -> `src/operation/enumerations.rs` -- generated by `atomos-s3-generator` from `model/`
- own -> `src/operation/mod.rs` -- the choice among the catalogue's rules, written by hand as the router s3s's generator writes makes it (`codegen/src/v1/fvr.rs`, which `atomos-s3-generator` follows)
- own -> `src/operation/tests.rs` -- the operations' tests
- `s3s:crates/s3s/src/dto/range.rs` -> `src/range.rs` -- one reader where s3s has a strict and a lenient one, a first position past 64 bits read as the largest, and an object of no bytes satisfying no range: the strict reader serves nothing a request reaches, and S3 answers such ranges `416`
- `s3s:crates/s3s/src/http/de.rs` -> `src/range.rs` -- of the file only its lenient reading of `Range` for a GET, the unit read without regard to case and a list's empty elements passed over: the crate reads a header's value, and the service layer the rest of a request (roadmap M23.1, part 2)
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` -> `src/signature/authorization.rs` -- the header read without nom, its three parts in the order every SDK writes them, each by its own reader: what is accepted is exactly what is verified
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` -> `src/signature/canonical.rs` -- one function for the header and the presigned form, the query sorted by name and then by value where s3s sorts by name alone, a path's `%` without two hexadecimal digits refused, and the signed headers' list held to lower case, ascending, each once: `SigV4` sorts the query so, and nothing is signed that is not read
- `s3s-sigv4:crates/s3s-sigv4/src/authorization.rs` -> `src/signature/credential.rs` -- `CredentialV4` rewritten as `Credential`, each part read to what it is (the access key a bounded token, the day a date of the calendar, the region and the service lower-case names) where s3s-sigv4 takes any text between the slashes: nothing a client writes there reaches a string to sign unread
- `s3s-sigv4:crates/s3s-sigv4/src/amz_date.rs` -> `src/signature/date.rs` -- the date read without its nom grammar, a date that is no instant of the calendar refused where it is read, where s3s-sigv4 leaves the calendar to a `to_time` that can fail: a value of the type always is a time
- `s3s-sigv4:crates/s3s-sigv4/src/sha256_sum.rs` -> `src/signature/key.rs` -- the digest's constant-time equality made through `atomos-cryptography` where s3s-sigv4's is `subtle`'s, and the type kept to a signature's reading, writing and equality: atomos has one cryptography (decision 0074), and no comparison of a signature can tell how much of it was right
- `s3s:crates/s3s/src/ops/signature.rs` -> `src/signature/mod.rs` -- the verification of a request head rewritten without configuration, without asynchrony and without s3s's authentication provider, every refusal of the `## Changes taken` lines always on: what s3s lets a service switch off atomos never serves, so there is nothing to switch
- `s3s-sigv4:crates/s3s-sigv4/src/amz_content_sha256.rs` -> `src/signature/payload.rs` -- the digest read as 64 lower-case hexadecimal digits alone where s3s-sigv4 also reads base64, and the two ECDSA forms one value, refused as not served: `SigV4` writes the digest in hexadecimal, and `SigV4a` is not served
- `s3s:crates/s3s/src/stream/upload_stream.rs` -> `src/signature/payload.rs` -- the digest a body is checked against at its end, a value fed bytes and asked once, with no stream of its own: the crate does no input or output
- `s3s-sigv4:crates/s3s-sigv4/src/presigned_url.rs` -> `src/signature/presigned.rs` -- each refusal naming its parameter where s3s-sigv4 answers one error, the other parameters refused without `X-Amz-Algorithm`, a validity of one second to a week read where s3s-sigv4 takes the service's bound and a validity of none, and the signed headers held to lower case, ascending, each once: a refusal says why, `SigV4` bounds a presigned URL to a week, and nothing is signed that is not read
- own -> `src/signature/seam.rs` -- the records of a claim and a verdict, by which a signer in another process is asked: s3s holds its keys in the process that reads the request
- `s3s-sigv4:crates/s3s-sigv4/src/crypto.rs` -> `src/signature/signer.rs` -- HMAC-SHA-256 OpenSSL's through `atomos-cryptography` where s3s-sigv4's is RustCrypto's: atomos has one cryptography (decision 0074)
- `s3s-sigv4:crates/s3s-sigv4/src/methods.rs` -> `src/signature/signer.rs` -- the signing key's chain (`derive_signing_key`) and the signature (`calculate_signature`) made through `atomos-cryptography`, the chain's intermediate keys in wiped buffers, derived for each claim by the one signer that holds the secret access keys, behind a seam the reader of a request asks for a verdict alone: a key is a secret (decision 0156), held apart from the process that reads what a client sends (CONTRIBUTING §11d)
- own -> `src/signature/tests.rs` -- the signature's tests, AWS's documented examples as known answers

# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| s3s | crates.io | 0.17.0 | 0.17.0 | Apache-2.0 |

This crate, the generator of the S3 operations' Rust code that `atomos-s3`
checks in, is adopted from **s3s's generator**, `codegen/` of the s3s
repository (<https://github.com/s3s-project/s3s>) at commit
`81dccd0cef5784cb437f72ebc7ac5e773434571b` (`main` of 2026-12, after
release 0.17.0), restructured, trimmed to what atomos serves and held to
atomos's standard, as roadmap row M23.1 and decision 0348 record. s3s's
generator is no published crate (`s3s-codegen`, `publish = false`); the
files it was taken from are named below at that commit, and the code is
atomos's own, held to every rule of atomos's and compatible with nothing
upstream.

It is watched all the same, as the release of s3s whose commit it is read
at (decision 0348): the crate's manifest declares s3s 0.17.0 in its
`[package.metadata.atomos.origin]`, as `atomos-s3`'s does, and
`ci/adopted/s3s.sha256` holds the files of `codegen/src/` named below as
release 0.17.0's tag has them (commit `b21ba20`, the one s3s's `.crate`
was packaged from; `v2/smithy.rs` came after it, on `main`, and is no file
of that release), by their paths from s3s's crate in its repository,
`../../codegen/src/...`, beside the files of s3s's crate `atomos-s3`
follows; stage 1's conformance rule C-ORIGIN-1 holds them equal, and
the upstream watch (`upstream-watch`, decision 0125 §6) reads them at each
later release's commit, so that a release that changes them is a dated
work item.

## Licence

s3s, its generator included, is licensed under the Apache License 2.0, as
is this crate; the licence's text is the workspace's own
(`LICENSES/Apache-2.0.txt`), and s3s's `LICENSE` differs from it only in
its appendix's example line, which reads `Copyright 2023-2026 The s3s
Authors`. s3s's `NOTICE`, word for word:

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

The crate as a whole is atomos's, under the workspace's Apache-2.0; the
code it generates says in its header that its notices are here.

## The inputs

`atomos-s3`'s `model/` holds the files the code is generated from, each
pinned by its SHA-256 in `model/pins.yaml`:

- `s3.json`: AWS's Smithy model of S3, from the AWS SDK for Rust at commit
  `db89911ca6d038dd370d843a515a813c1aa47e9d` (`aws-models/s3.json`),
  Apache-2.0, Copyright Amazon.com, Inc. or its affiliates -- the same file,
  byte for byte, as s3s's `data/s3.json` at the commit above.
- `s3_error_codes.json` and `s3_extra_error_codes.json`: S3's documented
  error codes, as s3s derived them from the AWS S3 API documentation, and
  the codes S3 answers without documenting them, from s3s's `data/` at the
  commit above.

## Files

Each file of the crate, and the upstream file of `codegen/src/` it follows
-- by its path from s3s's crate, `../../codegen/src/...` -- or that it is
atomos's own.

- `s3s:../../codegen/src/v1/dto.rs` -> `src/bindings.rs` -- each served operation's members as a request carries them, read or refused
- `s3s:../../codegen/src/v1/ops.rs` -> `src/bindings.rs` -- `required_headers`, `required_query_strings`
- `s3s:../../codegen/src/v1/fvr.rs` -> `src/catalogue.rs` -- the conditions of s3s's bit-parallel dispatch, here each operation's rule as data, interpreted by `atomos-s3`'s `operation` module
- `s3s:../../codegen/src/v1/ops.rs` -> `src/catalogue.rs` -- `collect_operations`, `PathPattern`, `collect_routes`
- `s3s:../../codegen/src/v1/error.rs` -> `src/codes.rs` -- the error codes from AWS's documented table alone, where s3s also reads the model's prose
- `s3s:../../codegen/src/v1/dto.rs` -> `src/documentation.rs` -- the model's prose written as documentation, here as plain text
- `s3s:../../codegen/src/v1/postprocess.rs` -> `src/documentation.rs` -- the documentation's clean-up after writing
- `s3s:../../codegen/src/v1/dto.rs` -> `src/enumerations.rs` -- `collect_rust_types` and its `StringEnum`s; a word the model does not name refused, where s3s keeps it as a value of its own
- `s3s:../../codegen/src/v1/mod.rs` -> `src/file.rs` -- the writing of a generated file, tokens formatted by prettyplease where s3s writes text and runs rustfmt
- own -> `src/lib.rs` -- the crate's root and the generation's steps
- `s3s:../../codegen/src/v1/smithy.rs` -> `src/model.rs` -- the model read, its members in the document's order without `serde_json`'s `preserve_order`; `v2/smithy.rs`, after the release, was read too
- `s3s:../../codegen/src/v1/rust.rs` -> `src/naming.rs` -- the Rust names of the model's shapes and members
- `s3s:../../codegen/src/v1/utils.rs` -> `src/naming.rs` -- the one conversion of `heck`'s the generator needs
- own -> `src/pins.rs` -- the pins of the model's files and the operations served

Not taken: the generation of the operations' structures and their XML,
the operation trait, the access checks, the conversions to AWS's SDK, the
proxy, the MinIO model's patches, the STS model's reduction, the POST
object's synthetic operation (`v2/post_object.rs`, POST policy is refused,
roadmap M23.1) and the generated tests.

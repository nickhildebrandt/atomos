# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| s3s | git+https://github.com/s3s-project/s3s | 81dccd0cef5784cb437f72ebc7ac5e773434571b | 81dccd0cef5784cb437f72ebc7ac5e773434571b | Apache-2.0 |

This crate, the generator of the S3 operations' Rust code that `atomos-s3`
checks in, is adopted from **s3s's generator**, `codegen/` of the s3s
repository (<https://github.com/s3s-project/s3s>) at commit
`81dccd0cef5784cb437f72ebc7ac5e773434571b` of its `main`, restructured,
trimmed to what atomos serves and held to atomos's standard, as roadmap
row M23.1 and decision 0348 record. s3s's generator is no published crate
(`s3s-codegen`, `publish = false`); the code is atomos's own, held to every
rule of atomos's and compatible with nothing upstream.

The manifest declares the upstream s3s as `atomos-s3`'s manifest declares
it, the one repository at the one commit, its release nearest below the
commit, 0.17.0, as `published` with its `.crate`'s SHA-256
(`030a43692a1fd97bbd2c594eeaad8f5c1e452a9d29ad6a3eebce1650937c4a77`).
`ci/adopted/s3s.sha256` keeps the files of `codegen/src/` this crate
follows by their paths from the repository's root, at the commit, beside
the files of s3s's crate `atomos-s3` follows; stage 1's conformance rule
C-ORIGIN-1 holds them equal.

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
code it generates says in its header that its notices are here. The
inputs it reads, `atomos-s3`'s `data/model/`, each pinned by its SHA-256 in
`data/model/pins.yaml`, and their licences:

- `s3.json`: AWS's Smithy model of S3, from the AWS SDK for Rust at commit
  `db89911ca6d038dd370d843a515a813c1aa47e9d` (`aws-models/s3.json`),
  Apache-2.0, Copyright Amazon.com, Inc. or its affiliates -- the same file,
  byte for byte, as s3s's `data/s3.json` at the commit followed.
- `s3_error_codes.json` and `s3_extra_error_codes.json`: S3's documented
  error codes, as s3s derived them from the AWS S3 API documentation, and
  the codes S3 answers without documenting them, from s3s's `data/` at the
  commit followed.

## What atomos changed

The generator runs once, by `cargo xtask build generated s3`, never at build time,
and writes readable files that are never edited by hand; what it changes
against s3s's generator, each where it is made (the crate's module
documentation): the inputs are pinned and held to their SHA-256 before
they are read; every operation of the model has its rule, and one the pins
do not serve is refused by name; the router is a table of rules where s3s
generates a bit-parallel dispatch; a word the model does not name is
refused where s3s keeps it as a value of its own; a model the generator
cannot read is an error where s3s's generator asserts; tokens formatted by
prettyplease where s3s writes text and runs rustfmt; and each served
operation's members are data the service layer reads, each read or refused
by the pins, where s3s generates a structure and the code that fills it.

What s3s generates and atomos does not: the operations' input and output
structures and their XML, the operation trait, the access checks, the
conversions to AWS's SDK and to MinIO's model, the proxy, the MinIO
model's patches, the STS model's reduction, the POST object's synthetic
operation (POST policy is refused, roadmap M23.1) and the generated tests
(`## Not taken`). The service layer (roadmap M23.1, part 2) reads requests
by the rules and bindings it writes.

The point followed is the commit `atomos-s3` follows: the generator files
are read there, and the release 0.17.0, which carries no `codegen/` in its
`.crate`, is its `published` point alone. At the commit, s3s's Smithy model
reader is `codegen/src/v2/smithy.rs`, which `codegen/src/v1/smithy.rs`
re-exports, and `src/model.rs` follows it. The upstream watch
(`upstream-watch`, decision 0125 §6) reads each commit after the one
followed that changes a file named under `## Files`; `main` holds none.

It is adopted ahead of the code that will call what it generates: only
`atomos-manual-build` links it, which runs `cargo xtask build generated s3`, as
ci/dependency-direction.tsv's row of `atomos-manual-build` admits ("the S3
operations' code generated from AWS's pinned model (decision 0348)") and
its own row describes ("The S3 operations' code, generated from AWS's model
held to its SHA-256 (decision 0348): s3s's generator adopted, its pins read
as every YAML file of the project is, run by cargo xtask through
atomos-manual-build, never at build time."); the code that will call what
it writes, `atomos-s3`'s `operation` module, is the service layer of
roadmap row M23.1, part 2.

## Changes taken

None.

## Upstream tests

The tests of the generator's files and of its test generator, each with
the atomos test that ports it or why it is not ported; the crate's own
tests hold each generated file to its golden file (`tests/generate.rs`)
and each module to its partitions.

- `s3s:codegen/src/v1/dto.rs` `test_default` -- not ported: the test the file writes into the generated `dto/generated.rs` requires `Default` of every operation's output structure; the crate generates bindings, not the operations' structures, and a derived trait impl needs no test
- `s3s:codegen/src/v1/dto.rs` `test_clone` -- not ported: the test the file writes into the generated `dto/generated.rs` requires `Clone` of the operations' input and output structures; the crate generates bindings, not the operations' structures, and a derived trait impl needs no test
- `s3s:codegen/src/v1/gen_tests/debug.rs` -- not ported: generated `Debug` tests of the operations' structures, which the crate does not generate (`## Not taken`: `s3s:codegen/src/v1/gen_tests/`)
- `s3s:codegen/src/v1/gen_tests/dto.rs` -- not ported: generated tests of the operations' structures, their builders, string enums and MinIO tag cache, which the crate does not generate (`## Not taken`: `s3s:codegen/src/v1/gen_tests/`)
- `s3s:codegen/src/v1/gen_tests/ops.rs` -- not ported: generated tests of s3s's service dispatching each operation to its `S3` trait handler and serialising its output, the service layer's (roadmap M23.1 part 2) (`## Not taken`: `s3s:codegen/src/v1/gen_tests/`)
- `s3s:codegen/src/v1/gen_tests/xml.rs` -- not ported: generated XML round trips and error paths of the operations' structures, whose XML the crate does not generate; atomos-s3's five bodies are read by hand (`## Not taken`: `s3s:codegen/src/v1/gen_tests/`)
- `s3s:codegen/src/v1/minio.rs` -- not ported: the test it writes holds the tag cache of MinIO's replication filter, a MinIO model patch (`## Not taken`: `s3s:codegen/src/v1/minio.rs`)
- `s3s:codegen/src/v1/oir.rs` -- not ported: generated tests of the perfect-hash lookup of an operation by its id, which the crate does not generate (`## Not taken`: `s3s:codegen/src/v1/oir.rs`)
- `s3s:codegen/src/v2/post_object.rs` -- not ported: the generated test of the synthetic POST object operation, refused (`## Not taken`: `s3s:codegen/src/v2/post_object.rs`)
- `s3s` documentation examples: 0 -- the files followed carry no example; the one fenced block of `codegen/src/v1/fvr.rs` is the dispatch's formula as text, which no test runs

## Names

- `s3s:codegen/src/v1/ops.rs` `Operation` -> `src/catalogue.rs` `Bound` -- an operation with its HTTP binding
- `s3s:codegen/src/v1/ops.rs` `collect_operations` -> `src/catalogue.rs` `operations`
- `s3s:codegen/src/v1/ops.rs` `PathPattern` -> `src/catalogue.rs` `Path`
- `s3s:codegen/src/v1/ops.rs` `codegen_router` -> `src/catalogue.rs` `generated` -- the rules as data, where s3s writes the router
- `s3s:codegen/src/v1/error.rs` `Error` -> `src/codes.rs` `Documented` -- a code of the documented table
- `s3s:codegen/src/v1/error.rs` `load_json_desc` -> `src/codes.rs` `read`
- `s3s:codegen/src/v1/error.rs` `codegen` -> `src/codes.rs` `generated`
- `s3s:codegen/src/v1/rust.rs` `codegen_doc` -> `src/documentation.rs` `outer`
- `s3s:codegen/src/v1/dto.rs` `collect_rust_types` -> `src/enumerations.rs` `reached` -- the enumerations the served operations reach, of the types s3s collects
- `s3s:codegen/src/v1/mod.rs` `write_file` -> `src/file.rs` `text` -- the file's text, which `cargo xtask` writes
- `s3s:codegen/src/v1/utils.rs` `declare_codegen` -> `src/file.rs` `OPENING_COMMENT`
- `s3s:codegen/src/v2/smithy.rs` `StructureMember` -> `src/model.rs` `Member`

## Not taken

Each unit of `codegen/src/` no file of which is followed, and why; the
units are those `ci/adopted/s3s.units` records of `codegen/` (s3s's crate's
are `atomos-s3`'s).

- `s3s:codegen/src/main.rs` -- the generator's program, which runs both of its generations; atomos's generation is the library `src/lib.rs`, run by `cargo xtask build generated s3` through `atomos-manual-build`, never at build time
- `s3s:codegen/src/v1/access.rs` -- the access-check trait generated for every operation; atomos decides access in its service layer (roadmap M23.1, part 2), not by generated hooks
- `s3s:codegen/src/v1/aws_conv.rs` -- the conversions between s3s's types and AWS's SDK's; atomos generates no structures to convert and links no AWS SDK
- `s3s:codegen/src/v1/aws_proxy.rs` -- a proxy to S3 through AWS's SDK; atomos serves S3 itself and proxies nothing
- `s3s:codegen/src/v1/gen_tests/` -- the generator of s3s's generated test suite; atomos's tests of the generated code are written by hand (`atomos-s3`'s `src/operation/tests.rs`), and the generator is held to its golden files (`tests/generate.rs`)
- `s3s:codegen/src/v1/headers.rs` -- the header names' constants; each binding carries its header's name as data (`src/bindings.rs`)
- `s3s:codegen/src/v1/minio.rs` -- MinIO's patches to the model and its extensions; atomos reads AWS's model alone, pinned
- `s3s:codegen/src/v1/oir.rs` -- the lookup of an operation by the query's `x-id`; atomos's router reads `x-id` only to choose among rules nothing else tells apart, an identifier `src/catalogue.rs` writes into each rule
- `s3s:codegen/src/v1/order.rs` -- the order of some structures' members for serialisation; atomos generates no structures, and the bindings keep the model's order
- `s3s:codegen/src/v1/postprocess.rs` -- the merge of the files generated from AWS's model and from MinIO's into one under `cfg` gates; atomos generates from AWS's model alone
- `s3s:codegen/src/v1/s3_trait.rs` -- the `S3` trait of every operation; the operations served are the service layer's (roadmap M23.1, part 2)
- `s3s:codegen/src/v1/smithy.rs` -- a re-export of `codegen/src/v2/smithy.rs`, which `src/model.rs` follows
- `s3s:codegen/src/v1/sts.rs` -- the STS model's reduction; atomos serves no STS: it issues no session tokens, and a request with one is refused (`atomos-s3`'s `signature`)
- `s3s:codegen/src/v1/xml.rs` -- the operations' XML serialisation and deserialisation; `atomos-s3` reads its five bodies with `atomos-xml` (its `bodies`), and the service layer writes the answers (roadmap M23.1, part 2)
- `s3s:codegen/src/v2/mod.rs` -- the root of s3s's second generation; atomos's one generation is `src/lib.rs`
- `s3s:codegen/src/v2/post_object.rs` -- the POST object's synthetic operation; POST policy is refused (roadmap M23.1)

## Files

Each file of the crate, and the upstream file of `codegen/src/` it
follows, or that it is atomos's own.

- `s3s:codegen/src/v1/dto.rs` -> `src/bindings.rs` -- each served operation's input members written as data, each read or refused by the pins, where `dto.rs` generates each input as a structure: the service layer reads requests by the bindings, and a member the pins refuse is refused by the data itself, so that no operation can read one by forgetting it
- `s3s:codegen/src/v1/ops.rs` -> `src/bindings.rs` -- a member's binding to a label, a query parameter, a header, a prefix of headers or the body written as data where `ops.rs` writes the code that reads it, and `required_headers` and `required_query_strings` kept as what the binding says: the service layer reads the request, by the bindings (roadmap M23.1, part 2)
- `s3s:codegen/src/v1/fvr.rs` -> `src/catalogue.rs` -- the conditions of s3s's bit-parallel dispatch written as each operation's rule, which `atomos-s3`'s `operation` module interprets: a person can check each rule against the model, and the choice among them is written once, by hand, where its tests are
- `s3s:codegen/src/v1/ops.rs` -> `src/catalogue.rs` -- `collect_operations`, `PathPattern` and `collect_routes` kept as the catalogue's reading, every operation of the model given its rule and one the pins do not serve refused by its name, where s3s generates every operation's code: what atomos does not serve is refused, never accepted and ignored
- `s3s:codegen/src/v1/error.rs` -> `src/codes.rs` -- the codes read from AWS's documented table alone where s3s also reads the model's prose, the groups of S3 and its tagging alone, no code that is no identifier and none without an HTTP status, and a description in ASCII or amended by the pins: the table is AWS's current list where the model's prose is older and HTML
- `s3s:codegen/src/v1/dto.rs` -> `src/documentation.rs` -- the documentation each generated item carries, the prose of AWS's error table kept and the model's HTML not copied: nothing of another's prose is read as Markdown or as a link
- `s3s:codegen/src/v1/rust.rs` -> `src/documentation.rs` -- `codegen_doc` rewritten as attributes of prose set apart as plain text, in ASCII, a character outside printable ASCII refused for the pins to amend, where s3s writes the model's HTML as it is and mends some of its words: documentation is written in ASCII, and no text is dropped
- `s3s:codegen/src/v1/dto.rs` -> `src/enumerations.rs` -- the string enumerations `collect_rust_types` writes, generated for the shapes the served operations reach, a word the model does not name refused where s3s keeps it as a value of its own: a value no code of atomos's knows is never stored or acted on as if it were one
- `s3s:codegen/src/v1/mod.rs` -> `src/file.rs` -- the writing of a generated file as tokens formatted by prettyplease, with the blank lines a person writes, where s3s writes text that `cargo fmt` formats afterwards: generating runs no program (CONTRIBUTING §3), and what is checked in is byte for byte what the generator writes
- `s3s:codegen/src/v1/utils.rs` -> `src/file.rs` -- the opening comment every generated file carries, marked `@generated` and naming where its notices are, where `declare_codegen` writes the SPDX lines and the generating function's name: ci/generated.tsv's rule reads the mark (C-GENERATED-1)
- own -> `src/lib.rs` -- the crate's root and the generation's steps
- `s3s:codegen/src/v2/smithy.rs` -> `src/model.rs` -- only the shapes, members and traits the generator walks typed, every other trait kept as JSON and refused by nothing, a shape's members kept in the document's order by `Ordered` without `serde_json`'s `preserve_order`: the model is held to its pin before it is read
- `s3s:codegen/src/v1/dto.rs` -> `src/naming.rs` -- a type and a variant named in upper camel case by a conversion of its own, where `dto.rs` names a variant in shouty snake case with `heck`: Rust's naming, and one conversion needs no crate
- own -> `src/pins.rs` -- the pins of the model's files and the operations served

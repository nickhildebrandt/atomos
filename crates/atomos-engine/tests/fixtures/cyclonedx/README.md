# CycloneDX's JSON schema

The bill of materials a build writes is held to these files by
`the_sbom_is_valid_cyclonedx` in `tests/index.rs` ([decision
0046](../../../../../docs/decisions/0046-cyclonedx-only.md)). They are CycloneDX's
own, unchanged: the `schema/` directory of
<https://github.com/CycloneDX/specification> at the tag `1.7.2`, Apache-2.0.
`bom-1.7.schema.json` refers to the other three by name.

`SHA256SUMS` holds each file's hash, and the test refuses a file that does not
match it: a schema edited here would hold the writer to something that is not
the specification. A newer release replaces all four and the sums together,
with `SPEC_VERSION` in `src/sbom.rs`.

// SPDX-License-Identifier: Apache-2.0

//! A bill of materials held to CycloneDX's own JSON Schema: the schema as
//! CycloneDX published it, and the part of JSON Schema draft 7 it uses,
//! read too in 2020-12, the dialect of the release document's schema
//! ([decision 0314](../../../docs/decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md)),
//! every other keyword refused ([decision
//! 0119](../../../docs/decisions/0119-cyclonedx-held-to-its-schema-by-atomos-s-own-checker.md)).
//!
//! `atomos build` writes an image's bill of materials in CycloneDX
//! ([decision 0046](../../../docs/decisions/0046-cyclonedx-only.md)), and the
//! tests hold every document it writes to the specification's own schema
//! (CONTRIBUTING.md §7: the tool that reads a file says whether it is
//! valid). This crate is that check, and nothing more: no general JSON
//! Schema validator, but exactly the keywords, formats and patterns
//! CycloneDX's four schema files use, each with draft 7's meaning.
//!
//! The release document's schema, `atomos.doc/1`, is published in JSON
//! Schema 2020-12, and its tests hold every model they generate to it with
//! a checker independent of the code that wrote both. This is that
//! checker too: a document whose `$schema` names 2020-12 is read in it,
//! the same keywords with 2020-12's meaning -- its definitions under
//! `$defs`, `definitions` refused; `items` one schema, the one form read
//! in draft 7 too; a `$ref` applied beside the keywords next to it, where
//! draft 7 applies it in their place; and `format`, an annotation in
//! 2020-12 that this checker would assert, refused. A document that names
//! no dialect is read in the first document's, and a first that names
//! none, in draft 7.
//!
//! - **The schema** is in `data/`: `bom-1.7.schema.json`,
//!   `spdx.schema.json`, `jsf-0.82.schema.json` and
//!   `cryptography-defs.schema.json`, the `schema/` directory of
//!   <https://github.com/CycloneDX/specification> at the tag `1.7.2`,
//!   unchanged (Apache-2.0), and `SHA256SUMS`, their hashes, which a test
//!   holds them to. [`published`] reads them.
//! - **Keywords:** `$schema`, `$id`, `$ref`, `definitions` (`$defs` in
//!   2020-12), `type`, `enum`, `const`, `properties`,
//!   `additionalProperties`, `required`, `items`, `minItems`,
//!   `uniqueItems`, `minLength`, `maxLength`, `pattern`, `minimum`,
//!   `maximum`, `format` (in draft 7 alone), `allOf`, `anyOf`, `oneOf`,
//!   `not`, `if`, `then` and `else`; the annotations `$comment`, `title`,
//!   `description`, `default`, `examples`, `deprecated` and CycloneDX's
//!   `meta:enum`. Any other keyword is refused where it stands, whether a
//!   check would reach it or not: a schema that asked for more than this
//!   checker does would otherwise be held to less than it says.
//! - **Formats** assert in draft 7, as the checker before this one was
//!   told to: RFC 3339's `date-time` and `date`, RFC 3986's `uri`, RFC
//!   3987's `iri-reference` and RFC 6531's `idn-email`.
//! - **Patterns** are ECMA-262's, as both dialects ask, read in Unicode
//!   mode by the workspace's one matcher of them,
//!   `atomos-ecmascript-pattern`, and matched by an automaton that never
//!   backtracks.
//!
//! Whether it is right is not argued from a second implementation but from
//! CycloneDX's own: the specification's examples of valid and invalid
//! documents of 1.7, all 90 of them, pinned by their hashes in
//! `data/examples/`, each held to its verdict
//! (`tests/published.rs`). A check that never ends cannot be written: a
//! chain of schemas applied in place is bounded when the schema is read
//! ([`DEPTH`]), and a check by the steps it may take: [`PER_VALUE`] for
//! each value of the document, and at least [`BUDGET`] ([`budget`]).
//!
//! A library for the tests alone: only ever a development dependency.

#![forbid(unsafe_code)]

mod format;
mod reading;
mod schema;

pub use reading::{DEPTH, Error, read};
pub use schema::{BUDGET, Checked, Exhausted, PER_VALUE, Schema, Unjudged, Violation, budget};

/// The version of CycloneDX the schema in `data/` is.
pub const VERSION: &str = "1.7";

/// The schema files in `data/`, each by the name the main one refers to it
/// by, the main one first.
pub const FILES: [(&str, &str); 4] = [
    (
        "bom-1.7.schema.json",
        include_str!("../data/bom-1.7.schema.json"),
    ),
    ("spdx.schema.json", include_str!("../data/spdx.schema.json")),
    (
        "jsf-0.82.schema.json",
        include_str!("../data/jsf-0.82.schema.json"),
    ),
    (
        "cryptography-defs.schema.json",
        include_str!("../data/cryptography-defs.schema.json"),
    ),
];

/// CycloneDX's schema of [`VERSION`], as published, read.
///
/// # Errors
///
/// [`Error`] where the files in `data/` hold something this checker does
/// not -- a newer schema put there with a keyword it has never read.
pub fn published() -> Result<Schema, Error> {
    let [(_, root), (_, spdx), (_, signature), (_, cryptography)] = FILES;
    read(root, &[spdx, signature, cryptography])
}

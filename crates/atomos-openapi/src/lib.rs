// SPDX-License-Identifier: Apache-2.0

//! An `OpenAPI` 3.2 document of the atomos API Standard's profile, read
//! ([the standard](../../../docs/api/standard.md), the owner's Q-354 and
//! Q-418).
//!
//! Every native API of atomos is described by one `OpenAPI` 3.2 document in
//! JSON (the standard's API-010), and the standard's checks read it: the
//! lint (`atomos-conformance`'s `Q-355 lint`), the breaking-change diff and
//! the requests generated from it. This crate is their one reader, and
//! holds the document to the profile that makes a rule a construction
//! where it can be one:
//!
//! - **The text** is I-JSON (RFC 7493), read by the workspace's JSON reader
//!   through a visitor of [`json`]'s that refuses an object naming a member
//!   twice, its members kept in their written order.
//! - **The model** ([`document`]) is the specification's objects and the
//!   JSON Schema 2020-12 keywords the standard's rules use, typed, each
//!   object with the JSON Pointer it was read at. What the standard forbids
//!   has no field to be written in: `webhooks` and `callbacks` (API-829),
//!   `put` (API-106) and the methods outside the standard ones (API-105),
//!   `discriminator` (API-022), a security scheme other than a client
//!   certificate, a bound token or SCIM's client-credentials grant
//!   (API-023), `format: duration` (API-020), an extension the standard
//!   does not name (API-012), and a `pattern` that is no ECMA-262 pattern
//!   the workspace's one matcher, `atomos-ecmascript-pattern`, reads
//!   (API-010). A native API's parameter named for what the standard
//!   forbids -- offset paging (API-704), a selection (API-708), a version
//!   (API-1001), a soft delete's records (API-144) -- is refused as `put`
//!   is.
//! - **The reader** ([`read`]) refuses every member and value the profile
//!   has no place for, all of them at once, each at its pointer and with the
//!   rule that excludes it ([`Refusal`]); what it accepts, the lint judges.
//!
//! [`read`] is a pure function over bytes, fuzzed by `read_openapi_document`.

#![forbid(unsafe_code)]

pub mod document;
pub mod json;
mod reading;

pub use reading::{Error, Refusal, VERSIONS, read};

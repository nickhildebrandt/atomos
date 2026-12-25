// SPDX-License-Identifier: Apache-2.0

//! NIST's Open Security Controls Assessment Language (OSCAL), version 1:
//! the one reader of its documents in atomos (decision 0088, roadmap
//! M14.30). OSCAL is how a framework's publisher hands out its
//! requirements as data -- the BSI publishes Grundschutz++'s user
//! catalogue as an OSCAL catalogue -- and how an assessment's results are
//! handed to another tool (roadmap M14.26, M17.30).
//!
//! - [`catalogue`]: a catalogue, read from its JSON form: its metadata and
//!   every control, a group's and an enhancement's among them, in the
//!   order the document gives them.
//!
//! Only JSON is read: the publishers atomos reads publish it, and OSCAL's
//! XML and YAML forms say the same model. A model this crate does not read
//! yet -- a profile, a system security plan, assessment results -- is a
//! module of its own when a block needs it.
//!
//! ```
//! let text = r#"{"catalog": {
//!     "uuid": "5ad6c0f5-0d27-4b2e-9a4a-5b6f3c2f1e00",
//!     "metadata": {"title": "An example", "last-modified": "2026-12-18T06:16:05Z",
//!                  "version": "1", "oscal-version": "1.2.3"},
//!     "groups": [{"id": "op", "title": "Operation", "controls": [
//!         {"id": "op-1", "title": "Patching",
//!          "props": [{"name": "label", "value": "OP.1"}]}]}]}}"#;
//! let catalogue = atomos_oscal::catalogue::read(text)?;
//! assert_eq!(catalogue.metadata.oscal_version, "1.2.3");
//! assert_eq!(catalogue.controls[0].property("label"), Some("OP.1"));
//! # Ok::<(), atomos_oscal::catalogue::Error>(())
//! ```

#![forbid(unsafe_code)]

pub mod catalogue;

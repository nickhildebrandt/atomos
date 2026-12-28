// SPDX-License-Identifier: Apache-2.0

//! The crate's integration tests, one program: each module is a topic that
//! was a program of its own, its tests named by their module's path
//! (`schema::networks::...`), so that an edit below the crate links one
//! program, not one a topic (roadmap M0.563, the pilot of one program a
//! crate). No test here changes what the process shares -- its environment,
//! its directory, its limits, its signals' dispositions -- so none needs a
//! process of its own.

// The crate's shared helpers (section 5d rule 30), in `tests/common/`,
// beside this program's directory.
#[path = "../common/mod.rs"]
mod common;

mod accounts;
mod backup;
mod brake;
mod breakers;
mod choices;
mod coherence;
mod commands;
mod configurations;
mod country;
mod coverage;
mod cryptography;
mod decisions;
mod defaults;
mod documented;
mod expectations;
mod field_kinds;
mod glossary;
mod inputs;
mod journal;
mod kept;
mod layout;
mod location;
mod machine;
mod memory;
mod observation;
mod parameter_tables;
mod passwords;
mod program_behaviour;
mod project;
mod properties;
mod proprietary;
mod protection;
mod reading;
mod recommended;
mod reference;
mod reflection;
mod reputation;
mod retention;
mod roles;
mod schema;
mod schema_fields;
mod services;
mod spellings;
mod substitution;
mod threats;
mod toolkit;
mod traffic;
mod unbuilt;
mod warnings;
mod workloads;

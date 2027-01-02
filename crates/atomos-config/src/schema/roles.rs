// SPDX-License-Identifier: Apache-2.0

//! `roles`: what the project's people may use, declared once in the
//! project's file (Q-356, roadmap M3.34).
//!
//! ```yaml
//! roles:
//!   - name: household
//!     description: The people who run the house's automation
//! ```
//!
//! Permissions arise only in configuration (Q-356): a role is
//! configuration, and an Identity group is runtime data, which permits
//! nothing until it is assigned a role. So the organisation's people and
//! their groups are never written here (Q-356, Q-392); who holds a role is
//! to be atomos Identity's assignment of it to a group at run time
//! (roadmap M6.10). What a role permits is to be written with it, each kind
//! of thing a person may use by the block that builds that thing (the
//! owner, 2026-12-22: which dashboards, which applications' data, metrics
//! or logs).
//!
//! A role is never an administrator's right. The rights are atomos's fixed
//! catalogue in the signed administrator list (Q-482, decision 0096), the
//! control plane's, which Identity never grants (Q-392); a role is the
//! operational plane's, so it is named with no right's word.
//!
//! Nothing holds a role yet -- no Identity assigns one, and no kind of thing
//! a role permits is built -- so a written `roles` is the held finding
//! `unbuilt-roles` ([`crate::unbuilt`]), acknowledged once in the project's
//! file.

use atomos_brake::kept::NAME;
use atomos_vault::administrator::rights::Right;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::text::TextField;
use super::units::named;
use super::{at, once, one_line};
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// One role.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    /// Described in [`Self::BLOCK`] as `name`.
    pub name: Spanned<String>,

    /// Described in [`Self::BLOCK`] as `description`.
    #[serde(default)]
    pub description: Option<Spanned<String>>,
}

impl Described for Role {
    const BLOCK: &'static Block = {
        let (name, description) = match None::<&Self> {
            Some(Self { name, description }) => (Some(name), Some(description)),
            None => (None, None),
        };
        &Block {
            name: "Role",
            help: "A role: a name for what some of the project's people may use.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("nothing names the role otherwise"),
                    "What the role is called, in the project's file and in every assignment of \
                        it; never a word of the administrators' rights.",
                )
                .naming("a role's name"),
                Field::of(
                    description,
                    "description",
                    Kind::Fact,
                    Absence::Nothing("none: the role is known by its name alone"),
                    "What the role is for, in one line, for whoever assigns it.",
                )
                .naming("a line of text"),
            ],
        }
    };
}

/// Check the project's roles on their own terms: each named by the one
/// grammar and by no right's word, its description one line; then each
/// name once.
///
/// # Errors
///
/// [`Error::Invalid`] at the first field refused, in the order the file
/// writes them.
pub(crate) fn validate(path: &str, roles: &[Role]) -> Result<(), Error> {
    for role in roles {
        named(
            path,
            "roles.name",
            &role.name,
            NAME,
            "names what people may use, and every assignment of it names it",
        )?;
        no_right_s_word(path, &role.name)?;
        if let Some(description) = &role.description {
            one_line(
                path,
                TextField::RoleDescription,
                description,
                "it says what the role is for to whoever assigns it; write it on one line",
            )?;
        }
    }
    let names: Vec<Spanned<String>> = roles.iter().map(|role| role.name.clone()).collect();
    once(path, &names, "roles.name", "role")
}

/// A role named with no word of the administrators' rights: the two planes
/// are apart (Q-392), and a role never reads as a right (Q-482).
fn no_right_s_word(path: &str, name: &Spanned<String>) -> Result<(), Error> {
    let Some(right) = Right::read(&name.value) else {
        return Ok(());
    };
    let words: Vec<&str> = Right::ALL.iter().map(|right| right.word()).collect();
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "roles.name".to_owned(),
        problem: format!(
            "the word of the administrators' right `{}`, which no role is",
            right.word()
        ),
        expected: format!(
            "a name that is none of the rights' words: {}",
            words.join(", ")
        ),
        found: format!("{:?}", name.value),
        remedy: "an administrator's right is atomos's, held in the signed administrator list, \
                 and Identity never grants one (Q-482, Q-392); name the role for its people or \
                 for what they use, `household` or `diagnostics-readers`, say"
            .to_owned(),
    }
    .at())
}

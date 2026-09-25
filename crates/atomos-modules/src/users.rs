// SPDX-License-Identifier: Apache-2.0

//! `users` — the people who may log in.
//!
//! [§5b]'s small face on [`crate::account`]. The block says a name, the groups
//! it joins, the keys that may log in as it and — if the default is wrong — a
//! shell. Everything else about an account is decided once, in the module this
//! calls: no password, a group of its own, a home nobody else can read, and
//! `authorized_keys` at the mode OpenSSH insists on.
//!
//! There is no password field and there will not be one (master prompt section
//! 20). Keys go into the image at build time, because the root filesystem is
//! immutable — which is not a limitation to work around but the thing that
//! makes slipping a key in afterwards impossible.
//!
//! [§5b]: ../../../CONTRIBUTING.md

use atomos_config::Config;
use atomos_modulekit::{Build, Error, Module, Step};

use crate::account::{self, Account};

/// The name the configuration and the build log use.
pub const ID: &str = "users";

/// What separates the groups in a step's inputs.
///
/// A group name cannot contain a comma — the group file is comma-separated
/// and would not survive one — so this cannot collide with a name.
const GROUP_SEPARATOR: char = ',';

/// The module.
#[derive(Debug)]
pub struct Users;

impl Module for Users {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // The account module has to be registered, or "these accounts are
        // created through it" is only a comment.
        &[account::ID]
    }

    fn steps(&self, config: &Config) -> Result<Vec<Step>, Error> {
        Ok(config
            .users
            .iter()
            .map(|user| {
                // Everything that decides the account, and nothing else. The
                // keys are in here because a key that changed is an account
                // that changed: leaving them out would let a build serve an
                // image whose `authorized_keys` is the previous one (§13).
                Step::new(ID, format!("create the account {}", user.name.value))
                    .with("name", &user.name.value)
                    .with("shell", user.shell_or_default())
                    .with(
                        "groups",
                        user.groups
                            .iter()
                            .map(|group| group.value.as_str())
                            .collect::<Vec<_>>()
                            .join(&GROUP_SEPARATOR.to_string()),
                    )
                    .with(
                        "keys",
                        user.ssh_keys
                            .iter()
                            .map(|key| key.value.trim())
                            .collect::<Vec<_>>()
                            .join("\n"),
                    )
            })
            .collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let rootfs = &mut *build.image;

        let missing = |what: &str| Error::Unsupported {
            module: ID,
            problem: format!("a step with no {what} in it, which the planner does not produce"),
        };
        let name = step.inputs.get("name").ok_or_else(|| missing("name"))?;
        let shell = step.inputs.get("shell").ok_or_else(|| missing("shell"))?;

        let groups = step
            .inputs
            .get("groups")
            .map(String::as_str)
            .unwrap_or_default();
        let keys = step
            .inputs
            .get("keys")
            .map(String::as_str)
            .unwrap_or_default();

        let account = Account::person(name.clone())
            .with_shell(shell.clone())
            .in_groups(split(groups, GROUP_SEPARATOR))
            .with_keys(split(keys, '\n'));

        account::install(rootfs, &account).map(|_| ())
    }
}

/// The parts of a joined input, with nothing for an empty one.
///
/// `"".split(c)` yields one empty piece, which would become an account in a
/// group with no name.
fn split(value: &str, separator: char) -> Vec<String> {
    value
        .split(separator)
        .filter(|part| !part.trim().is_empty())
        .map(|part| part.trim().to_owned())
        .collect()
}

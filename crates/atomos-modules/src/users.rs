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
//! read-only and what is written on top of it lives in memory — which is not a
//! limitation to work around but the thing that makes a key slipped in
//! afterwards gone at the next boot.
//!
//! ## Two kinds of account, one call each
//!
//! A person's account and a **service user** are the same mechanism and
//! different decisions, and the marker in the configuration picks which
//! ([§12b]): a service user gets a system id, a group of its own, no password,
//! no shell, no home and nothing that could log in — six things that come from
//! one call rather than from six fields nobody can keep straight.
//!
//! [§12b]: ../../../CONTRIBUTING.md
//!
//! ## A key the configuration does not contain
//!
//! `ssh.users.keys: generate` means the pair is made by the build and the
//! private half goes to the operator, so the public half is not in the YAML —
//! it arrives as generated material and is put into the step like any other
//! key. That is what keeps the cache honest: an account whose key changed is a
//! step that changed (§13).
//!
//! The account does not decide *whether* it may log in. It is the `ssh` block
//! that grants access, and this module only reads it to find out where the
//! account's key comes from.
//!
//! [§5b]: ../../../CONTRIBUTING.md

use atomos_config::Config;
use atomos_config::schema::KeySource;
use atomos_config::schema::at;
use atomos_modulekit::{Build, Error, Generated, Module, Step};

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

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // The account module has to be registered, or "these accounts are
        // created through it" is only a comment.
        &[account::ID]
    }

    fn steps(&self, config: &Config, generated: &Generated) -> Result<Vec<Step>, Error> {
        config
            .users
            .iter()
            .map(|user| {
                // Everything that decides the account, and nothing else. The
                // keys are in here because a key that changed is an account
                // that changed: leaving them out would let a build serve an
                // image whose `authorized_keys` is the previous one (§13).
                Ok(Step::new(
                    ID,
                    format!(
                        "create the {} {}",
                        if user.is_a_service() {
                            "service user"
                        } else {
                            "account"
                        },
                        user.name.value
                    ),
                )
                .with("name", &user.name.value)
                // What kind of account it is, because it decides six things at
                // once (§12b) and a step that looked the same for both would be
                // one the cache could answer with the wrong one.
                .with(
                    "kind",
                    if user.is_a_service() {
                        "service"
                    } else {
                        "person"
                    },
                )
                .with("shell", user.shell_or_default())
                .with(
                    "groups",
                    user.groups
                        .iter()
                        .map(|group| group.value.as_str())
                        .collect::<Vec<_>>()
                        .join(&GROUP_SEPARATOR.to_string()),
                )
                .with("keys", keys_for(config, user, generated)?)
                .declared("users", at(&user.name)))
            })
            .collect()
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

        let kind = step.inputs.get("kind").ok_or_else(|| missing("kind"))?;
        let account = match kind.as_str() {
            // Six things decided in one call rather than assembled here (§12b):
            // a system id, a group of its own, no password, no shell, no home,
            // and nothing that could log in.
            "service" => Account::service(name.clone()),
            "person" => Account::person(name.clone())
                .with_shell(shell.clone())
                .with_keys(split(keys, '\n')),
            other => {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a step for an account of kind {other:?}, which the planner does not \
                         produce -- an account is a person's or a service's"
                    ),
                });
            }
        }
        .in_groups(split(groups, GROUP_SEPARATOR));

        account::install(rootfs, &account).map(|_| ())
    }
}

/// Every public key that may log in as this account, one per line.
///
/// Either what the configuration declared or what the build generated, never
/// both: `keys: generate` beside a declared key is a contradiction the check
/// step refuses, so there is nothing to merge here.
///
/// An account no `ssh` block mentions keeps its declared keys. They let nobody
/// in — `sshd` is told which accounts may log in and this is not one of them —
/// and removing them here would be this module deciding something the `ssh`
/// block decides.
fn keys_for(
    config: &Config,
    user: &atomos_config::schema::User,
    generated: &Generated,
) -> Result<String, Error> {
    let declared = || {
        user.ssh_keys
            .iter()
            .map(|key| key.value.trim())
            .collect::<Vec<_>>()
            .join("\n")
    };

    let asked_to_generate = config.ssh.as_ref().is_some_and(|ssh| {
        ssh.users.value.iter().any(|granted| {
            granted.name.value == user.name.value && granted.keys.value == KeySource::Generate
        })
    });
    if !asked_to_generate {
        return Ok(declared());
    }

    let name = material_name(&user.name.value);
    match generated.public(&name) {
        Some(public) => Ok(public.trim().to_owned()),
        // A plan derived without material at all: `atomos validate`, which
        // makes no key because validating is not supposed to leave one behind.
        // The account is planned without a key, which is a plan nobody builds
        // from.
        None if !generated.produced() => Ok(String::new()),
        // But a build that produced material and not this: the account would
        // be created with no key, `sshd` would let it in, and nobody could get
        // in with anything. A build that cannot do what the file says stops
        // (§6a).
        None => Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{:?} is granted access with a generated key and this build produced none \
                 under {name:?}",
                user.name.value
            ),
        }),
    }
}

/// What this account's generated material is called.
///
/// The same word the engine stores it under and the operator sees on disk. It
/// is spelled here rather than imported because a module may not depend on the
/// engine (§5), and a name two crates agree on in one line each is the price of
/// that direction.
fn material_name(account: &str) -> String {
    format!("ssh-{account}")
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

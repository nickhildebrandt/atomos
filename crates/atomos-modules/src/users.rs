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
use atomos_modulekit::{Build, Error, Generated, Module, Place, Step};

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

/// The accounts in an order they can be made in: one that joins the group of
/// another declared account after that account, whose group it is -- and
/// otherwise as declared.
///
/// By how deep each is in the chain of groups: one joining nobody's is first,
/// one joining its group second, and so on. Worked out as many times as there
/// are accounts, which is as long as a chain can be; a circle, refused before
/// the build, stops growing there.
fn in_order(users: &[atomos_config::schema::User]) -> Vec<&atomos_config::schema::User> {
    let position = |name: &str| users.iter().position(|user| user.name.value == name);
    let mut depth = vec![0usize; users.len()];
    for _ in 0..users.len() {
        for (at, user) in users.iter().enumerate() {
            for group in &user.groups {
                if let Some(theirs) = position(&group.value).filter(|theirs| *theirs != at) {
                    depth[at] = depth[at].max(depth[theirs] + 1).min(users.len());
                }
            }
        }
    }
    let mut order: Vec<usize> = (0..users.len()).collect();
    // Stable: among accounts as deep as each other, as declared.
    order.sort_by_key(|at| depth[*at]);
    order.into_iter().map(|at| &users[at]).collect()
}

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
        // Every account first, and then the keys, each a step of its own: a
        // key is what an operator changes most about an account, and on its
        // own it is a step the plan can put last, where changing it runs
        // nothing else again (Q-106).
        // Every account's id, from its name and the names of the others
        // (Q-125): in the step, because a different id is a different account.
        let planned = atomos_config::accounts::planned(&config.users);
        let mut steps: Vec<Step> = in_order(&config.users)
            .into_iter()
            .map(|user| {
                let step = Step::new(
                    ID,
                    format!(
                        "Create {}: {}",
                        if user.is_a_service() {
                            "service account"
                        } else {
                            "user account"
                        },
                        user.name.value
                    ),
                );
                // The four account files it reads to choose its ids and
                // writes its lines into, and a person's home.
                let step = account::DATABASES.iter().fold(step, |step, file| {
                    step.reads(Place::path(file)).writes(Place::path(file))
                });
                let step = if user.is_a_service() {
                    step
                } else {
                    step.writes(Place::path(home_of(&user.name.value)))
                };
                // Everything that decides the account, and nothing else.
                step.with("name", &user.name.value)
                    // What kind of account it is, because it decides six
                    // things at once (§12b) and a step that looked the same
                    // for both would be one the cache could answer with the
                    // wrong one.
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
                        "id",
                        planned
                            .get(&user.name.value)
                            .map_or_else(String::new, u32::to_string),
                    )
                    .with(
                        "groups",
                        user.groups
                            .iter()
                            .map(|group| group.value.as_str())
                            .collect::<Vec<_>>()
                            .join(&GROUP_SEPARATOR.to_string()),
                    )
                    .declared("users", at(&user.name))
            })
            .collect();

        for user in config.users.iter().filter(|user| !user.is_a_service()) {
            // The keys are in the step because a key that changed is a step
            // that changed: leaving them out would let a build serve an image
            // whose `authorized_keys` is the previous one (§13).
            let keys = keys_for(config, user, generated)?;
            let count = keys.lines().filter(|line| !line.is_empty()).count();
            if count == 0 {
                continue;
            }
            let name = &user.name.value;
            let home = home_of(name);
            steps.push(
                Step::new(
                    ID,
                    format!(
                        "Authorize SSH keys for {name}: {}",
                        if count == 1 {
                            "1 key".to_owned()
                        } else {
                            format!("{count} keys")
                        }
                    ),
                )
                // Its ids and its home, from where creating the account
                // wrote them.
                .reads(Place::path(account::PASSWD))
                .reads(Place::path(&home))
                .writes(Place::under(format!("{home}/.ssh")))
                .with("name", name)
                .with("keys", keys)
                .declared("users", at(&user.name)),
            );
        }
        // Root's key, where `ssh.users` lets root in: the one the build made
        // for it, as root has no entry under `users` to declare one on
        // (Q-178). Its home is every image's.
        if let Some(root) = config.ssh.as_ref().and_then(|ssh| {
            ssh.users
                .value
                .iter()
                .find(|granted| granted.name.value == ROOT)
        }) {
            let keys = generated_key(ROOT, generated)?;
            if !keys.is_empty() {
                steps.push(
                    Step::new(ID, "Authorize SSH keys for root: 1 key")
                        .reads(Place::path(account::PASSWD))
                        .reads(Place::path(ROOT))
                        .writes(Place::under(format!("{ROOT}/.ssh")))
                        .with("name", ROOT)
                        .with("keys", keys)
                        .declared("ssh.users", at(&root.name)),
                );
            }
        }
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let rootfs = &mut *build.image;

        let missing = |what: &str| Error::Unsupported {
            module: ID,
            problem: format!("a step with no {what} in it, which the planner does not produce"),
        };
        let name = step.inputs.get("name").ok_or_else(|| missing("name"))?;

        // A step that says what kind of account it is creates one; the other
        // kind of step lets keys in.
        let Some(kind) = step.inputs.get("kind") else {
            let keys = step.inputs.get("keys").ok_or_else(|| missing("keys"))?;
            return account::authorize(rootfs, name, &split(keys, '\n'));
        };

        let shell = step.inputs.get("shell").ok_or_else(|| missing("shell"))?;
        let id: u32 = step
            .inputs
            .get("id")
            .and_then(|id| id.parse().ok())
            .ok_or_else(|| missing("id"))?;
        let groups = step
            .inputs
            .get("groups")
            .map(String::as_str)
            .unwrap_or_default();

        let account = match kind.as_str() {
            // Six things decided in one call rather than assembled here (§12b):
            // a system id, a group of its own, no password, no shell, no home,
            // and nothing that could log in.
            "service" => Account::service(name.clone()),
            "person" => Account::person(name.clone()).with_shell(shell.clone()),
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
        .in_groups(split(groups, GROUP_SEPARATOR))
        .wanting(id);

        account::install(rootfs, &account).map(|_| ())
    }
}

/// The account every image has, whose key the build makes where `ssh.users`
/// names it.
const ROOT: &str = "root";

/// Where a person's home is, which is where `account` makes it.
fn home_of(name: &str) -> String {
    format!("home/{name}")
}

/// Every public key that may log in as this account, one per line.
///
/// Either what the configuration declared or what the build generated, never
/// both: `keys: generate` beside a declared key is a contradiction the check
/// step refuses, so there is nothing to merge here.
///
/// An account with keys is one an `ssh` block grants: keys nothing serves are
/// refused before the build (`keys_are_served_by_something`), so declared
/// keys here are keys that let their account in.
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
    generated_key(&user.name.value, generated)
}

/// The public half of the pair the build made for `account`: none where the
/// plan was derived without material, which nobody builds from.
fn generated_key(account: &str, generated: &Generated) -> Result<String, Error> {
    let name = material_name(account);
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
                "{account:?} is granted access with a generated key and this build produced \
                 none under {name:?}"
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

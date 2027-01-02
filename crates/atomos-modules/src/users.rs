// SPDX-License-Identifier: Apache-2.0

//! `users` — the people who may log in.
//!
//! [§5b]'s small face on [`crate::account`]. The block says a name, the groups
//! it joins, the keys that may log in as it and — if the default is wrong — a
//! shell. Everything else about an account is decided once, in the module this
//! calls: no password, a group of its own, a home nobody else can read, and
//! the keys that log in as it in a file of root's, never in that home.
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
//! `ssh.users.keys: [generate]` means the pair is made by the build and the
//! private half goes to the operator, so the public half is not in the YAML —
//! it arrives as generated material and is put into the step like any other
//! key. That is what keeps the cache honest: an account whose key changed is a
//! step that changed (§13).
//!
//! The account does not decide *whether* it may log in. It is the `ssh` block
//! that grants access, and this module only reads it to find out where the
//! account's key comes from.
//!
//! ## Who may sign in
//!
//! Every image carries the table every way in judges a sign-in by
//! (`atomos_access::sign_in`, D-20261229-2201-2): whether it opens a
//! person's session, and the project's roles whose `sign_in` names the
//! machine, each with the groups that hold it -- the configuration's
//! derivation of it (`atomos_config::schema::roles::here`), laid here, in
//! one step, as a file of the system's.
//!
//! A role's group that a person's account joins and the image would lack
//! -- neither Debian's nor named after an account -- is made here, in the
//! step before the accounts that join it
//! (`atomos_config::schema::roles::groups_made`): the project's own groups
//! are written where the people are, under `users`, and a role names them.
//!
//! [§5b]: ../../../CONTRIBUTING.md

use atomos_access::sign_in::IN_IMAGE;
use atomos_config::expectations::authorised_keys;
use atomos_config::schema::{Config, SshUser, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::account::{self, Account};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("users");

/// What separates the groups in a step's inputs.
///
/// A group name cannot contain a comma — the group file is comma-separated
/// and would not survive one — so this cannot collide with a name.
const GROUP_SEPARATOR: char = ',';

/// The input of the step that lays the table of who may sign in: the
/// table's text.
const TABLE: &str = "table";

/// The input of the step that makes the groups the roles name and the
/// image lacks: their names, [`GROUP_SEPARATOR`] between them.
const ROLE_GROUPS: &str = "role_groups";

/// The module.
#[derive(Debug)]
pub struct Users;

/// The accounts in the order they are made in: the configuration's one
/// order of them ([`atomos_config::schema::in_order`]), which `validate`
/// refuses a circle of before any build.
fn in_order(
    users: &[atomos_config::schema::User],
) -> Result<Vec<&atomos_config::schema::User>, Error> {
    atomos_config::schema::in_order(users).map_err(|circles| Error::Contradiction {
        module: ID,
        problem: format!(
            "the accounts join each other's groups in a circle, which no order can make: {}",
            atomos_error::said(&circles)
        ),
    })
}

impl Module for Users {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The account module has to be registered, or "these accounts are
        // created through it" is only a comment; and the conventions the
        // table of who may sign in is written through.
        &[account::ID, systemfile::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Users {
    fn steps(&self, config: &Config, generated: &Generated) -> Result<Vec<Step>, Error> {
        // Every account first, and then the keys, each a step of its own: a
        // key is what an operator changes most about an account, and on its
        // own it is a step the plan can put last, where changing it runs
        // nothing else again (Q-106).
        // Each account's id, of its entry alone (Q-125, amended 2026-12-24):
        // in the step, because a different id is a different account.
        let mut steps: Vec<Step> = in_order(&config.users)?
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
                    crate::limits::WRITES,
                );
                // The four account files it reads to choose its ids and
                // writes its lines into, and a person's home.
                let step = account::DATABASES.iter().fold(step, |step, file| {
                    step.reads(Place::path(file)).writes(Place::path(file))
                });
                let step = match user.home() {
                    Some(home) => step.writes(Place::path(home)),
                    None => step,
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
                    .with("shell", user.login_shell())
                    .with("id", atomos_config::accounts::id(user).to_string())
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
        // The roles' groups the image lacks before them, in one step: an
        // account that joins one is refused while the image does not have it.
        if let Some(step) = role_groups(config) {
            steps.insert(0, step);
        }

        // Every account the `ssh` block lets in, root among them: its keys
        // are in the step because a key that changed is a step that changed --
        // leaving them out would let a build serve an image whose
        // keys are the previous ones (§13). A service account is refused by
        // the check step.
        for granted in config.ssh.iter().flat_map(|ssh| &ssh.users.value) {
            let keys = keys_for(granted, generated)?;
            let count = keys.lines().filter(|line| !line.is_empty()).count();
            if count == 0 {
                continue;
            }
            let name = &granted.user.value;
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
                    crate::limits::WRITES,
                )
                // The account, from where creating it wrote it.
                .reads(Place::path(account::PASSWD))
                .writes(Place::path(authorised_keys(name)))
                .with("name", name)
                .with("keys", keys)
                .declared("ssh.users", at(&granted.user)),
            );
        }

        // Who may sign in here: on every image, as every machine has a way
        // in. The table is the step's input, so a role that names the
        // machine anew is a step that changed (§13).
        let table = config
            .sign_in
            .table
            .written()
            .map_err(|error| Error::Contradiction {
                module: ID,
                problem: format!(
                    "the table of who may sign in cannot be written: {}",
                    atomos_error::said(&error)
                ),
            })?;
        // Declared where the machine's first role names it: a machine no
        // role names has its table from its session, no line of a role.
        let first = config.sign_in.named.first().map(|(_, named)| *named);
        steps.push(
            Step::new(ID, "Lay who may sign in", crate::limits::WRITES)
                .reads_nothing()
                .writes(Place::path(IN_IMAGE))
                .with(TABLE, table)
                .declared("roles.sign_in", first),
        );
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let rootfs = &mut *build.image;
        if let Some(table) = step.inputs.get(TABLE) {
            return systemfile::install(
                rootfs,
                &SystemFile {
                    path: IN_IMAGE.to_owned(),
                    contents: table.clone(),
                    because: "who may sign in on this machine, which every way in judges by \
                              (users)"
                        .to_owned(),
                },
            );
        }
        if let Some(groups) = step.inputs.get(ROLE_GROUPS) {
            for group in split(groups, GROUP_SEPARATOR) {
                account::install_role_group(rootfs, &group)?;
            }
            return Ok(());
        }

        let missing = |what: &str| Error::Unsupported {
            module: ID,
            problem: format!("a step with no {what} in it, which the planner does not produce"),
        };
        let name = step.inputs.get("name").ok_or_else(|| missing("name"))?;

        // A step that says what kind of account it is creates one; the other
        // kind of step lets keys in.
        let Some(kind) = step.inputs.get("kind") else {
            let keys = step.inputs.get("keys").ok_or_else(|| missing("keys"))?;
            return account::authorise(rootfs, name, &split(keys, '\n'));
        };

        let shell = step.inputs.get("shell").ok_or_else(|| missing("shell"))?;
        let id: u32 = step
            .inputs
            .get("id")
            .and_then(|id| id.parse().ok())
            .ok_or_else(|| missing("id"))?;
        let groups = step.inputs.get("groups").map_or_default(String::as_str);

        let account = match kind.as_str() {
            // Six things decided in one call rather than assembled here (§12b):
            // a system id, a group of its own, no password, no shell, no home,
            // and nothing that could log in.
            "service" => Account::declared_service(name.clone()),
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

/// The step that makes the groups the project's roles name that a person's
/// account here joins and the image lacks
/// ([`atomos_config::schema::roles::groups_made`]), declared at the first:
/// none where there is none.
fn role_groups(config: &Config) -> Option<Step> {
    let made = atomos_config::schema::roles::groups_made(config);
    let first = made.first()?;
    let names: Vec<&str> = made.iter().map(|group| group.value.as_str()).collect();
    let step = Step::new(
        ID,
        format!("Create the roles' groups: {}", names.join(", ")),
        crate::limits::WRITES,
    );
    // The account files it reads to choose the ids and writes the lines
    // into.
    Some(
        account::DATABASES
            .iter()
            .fold(step, |step, file| {
                step.reads(Place::path(file)).writes(Place::path(file))
            })
            .with(ROLE_GROUPS, names.join(&GROUP_SEPARATOR.to_string()))
            .declared("roles.groups", at(first)),
    )
}

/// Every public key that may log in as this account, one per line: the ones
/// the `ssh` block writes for it, and the pair the build made where it says
/// `generate` (Q-250).
fn keys_for(granted: &SshUser, generated: &Generated) -> Result<String, Error> {
    let mut keys: Vec<String> = granted
        .declared()
        .map(|key| key.value.trim().to_owned())
        .collect();
    if granted.generates() {
        let made = generated_key(&granted.user.value, generated)?;
        if !made.is_empty() {
            keys.push(made);
        }
    }
    Ok(keys.join("\n"))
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

#[cfg(test)]
mod tests {
    use atomos_config::schema::User;
    use atomos_modulekit::module::Error;
    use atomos_text_location::Location;
    use atomos_yaml::Spanned;

    use super::in_order;

    /// A service account of this name, joining these groups.
    fn account(name: &str, groups: &[&str]) -> User {
        let at = |text: &str| Spanned::new(text.to_owned(), Location::new(1, 1, 0));
        User {
            name: at(name),
            groups: groups.iter().map(|group| at(group)).collect(),
            shell: None,
            service: Spanned::new(true, Location::new(1, 1, 0)),
            uid: None,
        }
    }

    #[test]
    fn accounts_are_made_after_the_one_whose_group_they_join_and_a_circle_is_refused() {
        // Oracle: the configuration's rule (Q-125, §12b): an account after the
        // account whose group it joins, else as declared.
        let users = [
            account("ada", &["backups"]),
            account("backups", &[]),
            account("web", &[]),
        ];
        let names: Vec<&str> = in_order(&users)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .into_iter()
            .map(|user| user.name.value.as_str())
            .collect();
        assert_eq!(names, ["backups", "web", "ada"]);

        // A configuration no check has refused, as a module's build might be
        // handed: the circle is named, every account on it.
        let users = [account("app", &["web"]), account("web", &["app"])];
        let error = in_order(&users).expect_err("a circle");
        // The configuration's contradiction, not something the module
        // cannot do.
        assert!(
            matches!(
                error,
                Error::Contradiction {
                    module: super::ID,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "users: the configuration contradicts itself: the accounts join each other's groups \
             in a circle, which no order can make: app joins the group web, web joins the group \
             app"
        );
    }
}

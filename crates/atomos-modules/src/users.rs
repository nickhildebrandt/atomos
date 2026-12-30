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
//! [§5b]: ../../../CONTRIBUTING.md

use atomos_config::expectations::authorised_keys;
use atomos_config::schema::{Config, SshUser, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::declare::Accounts;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;
use atomos_objects::Name;

use crate::account;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("users");

/// A person's part of Debian's login sessions, a profile of its own that
/// `pam-auth-update` puts into them: the person's mask
/// ([`atomos_config::accounts::persons_mask_in_a_session`], REQ-PERM-295).
pub const MASK_PROFILE: &str = "/usr/share/pam-configs/atomos-persons-mask";

/// [`MASK_PROFILE`]'s text. An Additional part, because Debian's template
/// runs its own `pam_umask` after the Primary parts and before every
/// Additional one, and gives an account with a group of its own the owner's
/// bits for the group (`USERGROUPS_ENAB` of `/etc/login.defs`: 0002 from
/// systemd's 0022): after it, the person's mask is the last word. In
/// interactive sessions and the others alike, as the person's own service
/// manager's are the others -- an SSH login, root's `runuser -l` into the
/// account, the person's own service manager and every unit it starts. No
/// comments: `pam-auth-update` reads a line that is no field as more of the
/// one before, and of no field at all under Perl's warnings.
fn mask_profile() -> String {
    format!(
        "Name: A person's files their own alone, whatever starts their program (atomos)\n\
         Default: yes\n\
         Priority: 0\n\
         Session-Type: Additional\n\
         Session:\n\
         {}",
        atomos_config::accounts::persons_mask_in_a_session()
    )
}

/// Lay [`MASK_PROFILE`] into `rootfs`: every image's, as a login through
/// Debian's sessions may be a person's wherever one is declared, and the
/// guard of its lines leaves every other account's mask as it was.
///
/// Laid by the step whose package's script puts the profiles into Debian's
/// sessions, before that script runs (`crate::memory`): a step that only
/// writes files comes after every step that runs a program (Q-106), and
/// after the last `pam-auth-update` a profile is in no session.
///
/// # Errors
///
/// As [`systemfile::install_value`].
pub(crate) fn lay_mask(rootfs: &mut atomos_modulekit::rootfs::Rootfs) -> Result<(), Error> {
    systemfile::install_value(
        rootfs,
        &SystemFile {
            path: MASK_PROFILE.to_owned(),
            contents: mask_profile(),
            because: "what a person's login makes is theirs alone (REQ-PERM-295)".to_owned(),
        },
    )
}

/// The module.
#[derive(Debug)]
pub struct Users;

/// The accounts in the order they are declared in: the configuration's one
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

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Users {
    /// The keys, each account's a step of its own: a key is what an
    /// operator changes most about an account, and on its own it is a step
    /// the plan can put last, where changing it runs nothing else again
    /// (Q-106). The accounts themselves are declared ([`Legacy::declare`]).
    fn steps(&self, config: &Config, generated: &Generated) -> Result<Vec<Step>, Error> {
        let mut steps: Vec<Step> = Vec::new();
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
            let account = Name::read(name).map_err(Error::vocabulary(ID, "an account's name"))?;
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
                // The account, whose own group the keys' file is given:
                // read once the accounts' composer has made it.
                .reading_account(&account)
                .writes(Place::path(authorised_keys(name)))
                .with("name", name)
                .with("keys", keys)
                .declared("ssh.users", at(&granted.user)),
            );
        }
        Ok(steps)
    }

    /// Every account the `users` block declares, in the configuration's one
    /// order of them (`in_order`): a person's or a service's, each with
    /// what its kind decides at once (§12b) -- six things that come from one
    /// call -- in the groups it joins, at the id its entry writes or else
    /// the one its name leads to, of its entry alone (Q-125, amended
    /// 2026-12-24), so that a different id is a different account. A
    /// person's home a pool's dataset is mounted at is the storage
    /// module's, which writes its mount point and gives it to the person at
    /// every start: the account lays none there (`account::HomeBy`).
    fn declare(&self, config: &Config, out: &mut Accounts<'_, '_>) -> Result<(), Error> {
        let held = config.dataset_homes();
        for user in in_order(&config.users)? {
            let home = if held.iter().any(|other| other.name.value == user.name.value) {
                account::HomeBy::Storage
            } else {
                account::HomeBy::Account
            };
            account::of_user(out, user, home)?;
        }
        Ok(())
    }

    /// A step of keys: they let in as the account they name, which the
    /// accounts' composer made before it.
    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let missing = |what: &str| Error::Unsupported {
            module: ID,
            problem: format!("a step with no {what} in it, which the planner does not produce"),
        };
        let name = step.inputs.get("name").ok_or_else(|| missing("name"))?;
        let keys = step.inputs.get("keys").ok_or_else(|| missing("keys"))?;
        account::authorise(build.image, name, &split(keys, '\n'))
    }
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
/// `"".split(c)` yields one empty piece, which would become a key that is
/// nothing.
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

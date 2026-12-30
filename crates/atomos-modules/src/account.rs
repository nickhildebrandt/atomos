// SPDX-License-Identifier: Apache-2.0

//! `account` — the one place a user or a group comes into existence.
//!
//! A base module [§5a]: every module that needs somebody to own something
//! asks this one's constructors, and an account or a group is declared
//! nowhere else -- the module owns the two kinds ([`Framing::owning`]), so
//! that one declared outside its frame is refused. What is declared is
//! realised by the accounts' composer (`atomos_composition`'s
//! `realiser_owns`, roadmap M3.207), the one writer of `/etc/passwd`,
//! `/etc/group`, `/etc/shadow` and `/etc/gshadow`, whose owner this module
//! declares on every machine ([`AccountModule`]).
//!
//! The obvious way to create an account is `useradd`, and it is not available
//! here: §3 forbids invoking a command on a build path, and there is no
//! machine to run it on — the image is being assembled as data, and nothing in
//! it is executing. So the composer adds the lines to the databases the tree
//! holds -- Debian's base, and every account a package's maintainer script
//! made -- which is what `useradd` does anyway, with the parts it gets
//! right built in.
//!
//! ## What this module and its composer decide, and no caller can
//!
//! - **No account has a password.** The shadow entry is `!`, always, and there
//!   is no argument that could put anything else there. Authentication is key
//!   pairs (master prompt section 20), and a password hash that reached an
//!   image would be a way in that nobody declared and nobody could see.
//! - **Every account gets a group of its own**, named after it. A shared
//!   primary group makes every file a person creates readable by people who
//!   were never mentioned.
//! - **A home directory is `0700`** and belongs to the account: nobody else
//!   reads what a person keeps.
//! - **The keys that log in as an account are root's, never its home's**:
//!   its file of `/etc/atomos/ssh`, root's, `0640` and in the account's own
//!   group, which `sshd` reads as the account and no other account reads
//!   ([`authorise`], decision 0229). A key in a home is one the person
//!   -- or any program running as them -- could add, and one a filesystem
//!   mounted over the home would hide or bring; a home that outlives a start
//!   is exactly such a filesystem.
//! - **`/etc/skel` is not copied.** The root filesystem is immutable and its
//!   contents are declared; a home directory filled with files nobody wrote
//!   down is the opposite of that. What belongs in a home directory can be put
//!   there by the module that knows about it.
//! - **An id is never reused and never reassigned.** An account the image
//!   already has is refused by name rather than merged into, because the two
//!   would be the same person only by coincidence; an identifier the
//!   project's lock list keeps is given to its name again and to no other
//!   (REQ-RESOURCE-56).
//! - **An id comes from the entry** (Q-125, amended 2026-12-24): the one its
//!   `uid` writes or else the one the name leads to, or the next free one
//!   when an account the image already has holds it -- and a pool holds its
//!   files' owners as numbers.
//!
//! [§5a]: ../../../CONTRIBUTING.md

use std::collections::BTreeSet;

use atomos_composition::Resource;
use atomos_composition::ResourceKind;
use atomos_composition::accounts_owner;
use atomos_composition::resource::{Class, Identifier};
use atomos_config::accounts::{Own, numbered_by_name, service_id};
use atomos_config::expectations::authorised_keys;
use atomos_config::schema::{NOLOGIN, User, home_of};
use atomos_modulekit::declare::{Accounts, Base, Declarations, Framing, Input};
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::rootfs::{Entry, Owner, Rootfs};
use atomos_objects::{Name, NormalPath};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("account");

/// Where the one program an account restricted to one lives
/// ([`restricted`]): among the programs atomos writes.
pub const RESTRICTED: &str = "/usr/lib/atomos/";

/// The kinds of resource this module alone declares: an account, a group,
/// and the accounts' owner.
const KINDS: &[ResourceKind] = &[
    ResourceKind::Account,
    ResourceKind::Group,
    ResourceKind::Owns,
];

/// A system account declared by this module's constructors: what a unit,
/// a file's owner or a membership names it by. Its field is private, so
/// only a constructor here makes one, and holding one proves the account
/// was declared (the primitivesplan review's finding B3).
///
/// What it names is read through it ...
///
/// ```
/// # fn named(account: &atomos_modules::account::AccountRef) -> &atomos_objects::Name {
/// account.name()
/// # }
/// ```
///
/// ... but no code outside its module makes one:
///
/// ```compile_fail
/// # fn forged(name: atomos_objects::Name) -> atomos_modules::account::AccountRef {
/// atomos_modules::account::AccountRef { name }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRef {
    /// Its name.
    name: Name,
}

impl AccountRef {
    /// Its name.
    #[must_use]
    pub fn name(&self) -> &Name {
        &self.name
    }
}

/// A group alone declared by [`group`]: no account, so no principal a
/// process could run as. Made only here, as [`AccountRef`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRef {
    /// Its name.
    name: Name,
}

impl GroupRef {
    /// Its name.
    #[must_use]
    pub fn name(&self) -> &Name {
        &self.name
    }
}

/// What one account is, as a constructor declares it.
struct Declared<'a> {
    /// Its name.
    name: &'a str,
    /// A person's or a service's.
    class: Class,
    /// Its user identifier: given by the accounts' owner, or fixed.
    uid: Identifier,
    /// The groups it joins beside its own.
    groups: &'a [&'a str],
    /// What it logs in with.
    shell: &'a str,
    /// Its home, where it has one of its own.
    home: Option<String>,
    /// Whether the machine's storage lays that home ([`HomeBy::Storage`]).
    home_held: bool,
}

/// Declare `account` through this module's frame, as its instance named
/// after it.
fn declared(out: &mut Accounts<'_, '_>, account: &Declared<'_>) -> Result<AccountRef, Error> {
    let name = vocabulary(account.name, "an account's name")?;
    let groups = account
        .groups
        .iter()
        .map(|group| vocabulary(group, "a group's name"))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let shell = path(account.shell, "the shell")?;
    let home = account
        .home
        .as_deref()
        .map(|home| path(home, "the home"))
        .transpose()?;
    out.within(&FRAMING, Some(name.clone()), |out| {
        out.declare(Resource::Account(atomos_composition::resource::Account {
            name: name.clone(),
            class: account.class,
            uid: account.uid,
            groups,
            shell,
            home,
            home_held: account.home_held,
        }));
        Ok(AccountRef { name })
    })
}

/// `text` as a name of the vocabulary, or the refusal of `what`.
fn vocabulary(text: &str, what: &'static str) -> Result<Name, Error> {
    Name::read(text).map_err(Error::vocabulary(ID, what))
}

/// `text` as an absolute path, or the refusal of `what`.
fn path(text: &str, what: &'static str) -> Result<NormalPath, Error> {
    NormalPath::read(text).map_err(Error::vocabulary(ID, what))
}

/// Declare the system account `name` for a service of the module whose
/// declarations `out` gathers: no login (`/usr/sbin/nologin`), no home, its
/// identifiers given by the accounts' owner, through this module's frame
/// as its instance `name`.
///
/// # Errors
///
/// [`Error::Unsupported`] where the vocabulary refuses this module's own
/// shell, which it takes as it is written.
pub fn system_account(out: &mut Accounts<'_, '_>, name: &Name) -> Result<AccountRef, Error> {
    declared(out, &of_a_service(name.text()))
}

/// Declare one of atomos's own service accounts, an entry of its one list
/// ([`atomos_config::accounts::ATOMOS`]), so that a module makes none the
/// list does not name: no home, no shell, no way in -- and one of
/// [`atomos_config::accounts::NUMBERED_BY_NAME`] at the number its name
/// leads to, or no image (decision 0295): a reader judges its lines in
/// older boots' journals by that number.
///
/// The one a module asks for when a service needs an owner that outlives a
/// single unit — a systemd unit that can use `DynamicUser` should
/// ([`crate::systemd`]), and this is for the ones that cannot.
///
/// # Errors
///
/// [`Error::Unsupported`] where the vocabulary refuses the name.
pub fn service(out: &mut Accounts<'_, '_>, own: &Own) -> Result<AccountRef, Error> {
    let uid = if numbered_by_name(own.name) {
        Identifier::Fixed(service_id(own.name))
    } else {
        Identifier::Allocated
    };
    declared(
        out,
        &Declared {
            uid,
            ..of_a_service(own.name)
        },
    )
}

/// Declare a member of a family of atomos's own service accounts
/// ([`atomos_config::accounts::ATOMOS_FAMILIES`]): `name`, which is the
/// family's name and a number from one.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is no member of the family.
pub fn of_family(
    out: &mut Accounts<'_, '_>,
    family: &Own,
    name: &str,
) -> Result<AccountRef, Error> {
    if atomos_config::accounts::atomos(name) != Some(family) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{name:?} is no account of the family {:?}, its name and a number from one",
                family.name
            ),
        });
    }
    declared(out, &of_a_service(name))
}

/// Declare one of atomos's own service accounts ([`service`]) that an SSH
/// endpoint of atomos's own logs in at by keys, and that runs `program`
/// and nothing else, by absolute path below [`RESTRICTED`] -- a program
/// atomos writes, and never one of the image's shells or interpreters:
/// OpenSSH runs even a forced command through the account's shell
/// (`$SHELL -c`), which `nologin` refuses, so the program takes the
/// shell's place, as `git-shell` does for Git. It does what it was
/// written for and refuses everything else, whatever a client asks.
///
/// # Errors
///
/// [`Error::Unsupported`] for a program that is no program atomos writes,
/// directly below [`RESTRICTED`].
pub fn restricted(
    out: &mut Accounts<'_, '_>,
    own: &Own,
    program: &'static str,
) -> Result<AccountRef, Error> {
    if !program
        .strip_prefix(RESTRICTED)
        .is_some_and(|name| !name.is_empty() && !name.contains('/'))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{} would log in to {program:?}, and an account's one program is a program \
                 atomos writes, directly below {RESTRICTED}",
                own.name
            ),
        });
    }
    declared(
        out,
        &Declared {
            shell: program,
            ..of_a_service(own.name)
        },
    )
}

/// Who lays a person's home in the image: one writer of the path, decided
/// in the plan by who declares the home, never by which step runs first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeBy {
    /// The account: a directory of its own under `/home`, the person's,
    /// `0700`.
    Account,
    /// The machine's storage, whose dataset is mounted at the home itself
    /// ([`atomos_config::schema::Config::dataset_homes`]): it writes the
    /// mount point and gives it to the person, `0700`, at every start; the
    /// account lays nothing there.
    Storage,
}

/// Declare the account a configuration's `users` entry `user` declares: a
/// person's -- a home of its own under `/home`, laid as `home` says, and
/// its shell -- or a service's, each in the groups it joins, at the
/// identifier its `uid` writes, or else the one the owner gives (Q-125).
/// The users module's alone (held by the crate's contract test).
///
/// # Errors
///
/// [`Error::Unsupported`] where the vocabulary refuses a name or a path.
pub fn of_user(out: &mut Accounts<'_, '_>, user: &User, home: HomeBy) -> Result<AccountRef, Error> {
    let name = user.name.value.as_str();
    let groups: Vec<&str> = user
        .groups
        .iter()
        .map(|group| group.value.as_str())
        .collect();
    let uid = user
        .uid
        .as_ref()
        .map_or(Identifier::Allocated, |uid| Identifier::Fixed(uid.value));
    let declared_as = if user.is_a_service() {
        Declared {
            uid,
            groups: &groups,
            ..of_a_service(name)
        }
    } else {
        Declared {
            name,
            class: Class::Person,
            uid,
            groups: &groups,
            shell: user.login_shell(),
            home: Some(home_of(name)),
            home_held: home == HomeBy::Storage,
        }
    };
    declared(out, &declared_as)
}

/// Declare the service account a project's own service `name` is given
/// ([`atomos_config::accounts::of_services`]): what [`service`] makes, by
/// the name the configuration gives it. The services module's alone (held
/// by the crate's contract test).
///
/// # Errors
///
/// [`Error::Unsupported`] where the vocabulary refuses the name.
pub fn of_project_service(out: &mut Accounts<'_, '_>, name: &str) -> Result<AccountRef, Error> {
    declared(out, &of_a_service(name))
}

/// Declare the system group `name` and nothing else: no user, so no
/// principal a process could run as -- for files a group is given by
/// udev's rules, which the units that open them join
/// (`SupplementaryGroups=`). Its id comes from its name, in the services'
/// range, as an account's does (Q-125).
///
/// # Errors
///
/// [`Error::Unsupported`] where the vocabulary refuses the name.
pub fn group(out: &mut Accounts<'_, '_>, name: &str) -> Result<GroupRef, Error> {
    let name = vocabulary(name, "a group's name")?;
    out.within(&FRAMING, Some(name.clone()), |out| {
        out.declare(Resource::Group(atomos_composition::resource::Group {
            name: name.clone(),
            gid: Identifier::Allocated,
        }));
        Ok(GroupRef { name })
    })
}

/// An account for something that runs, named `name`: a system identifier,
/// a group of its own containing only it, no password, no shell, no home,
/// and nothing that could log in.
fn of_a_service(name: &str) -> Declared<'_> {
    Declared {
        name,
        class: Class::System,
        uid: Identifier::Allocated,
        groups: &[],
        shell: NOLOGIN,
        home: None,
        home_held: false,
    }
}

/// What frames this module's declarations for its callers, and owns the
/// accounts' kinds: no other code names it ([`Framing`]).
static FRAMING: Framing = Framing::owning(ID, KINDS);

/// This module as a base module, for a registry ([`Base`]): what lets
/// its constructors frame what they declare. It hands out no framing --
/// a registry holds it, and only this module's code frames by it.
#[must_use]
pub fn base() -> Base {
    Base::new(&FRAMING)
}

/// Let these keys log in as an account that is there: its file of
/// `/etc/atomos/ssh` ([`authorised_keys`]), root's, `0640` and in the
/// account's own group -- `sshd` reads it as the account, which may read it
/// and never change it, and no other account reads which keys are its.
///
/// A legacy step of its own, so that a key -- what an operator changes most
/// about one -- is a step the plan can put last (Q-106). The account is
/// read from the databases the accounts' composer wrote.
///
/// # Errors
///
/// [`Error::Accounts`] where the databases do not read;
/// [`Error::Unsupported`] if there is no such account; [`Error::Tree`] if
/// a path is refused.
pub fn authorise(rootfs: &mut Rootfs, name: &str, keys: &[String]) -> Result<(), Error> {
    let Some(group) = uid_and_gid(rootfs, name)?.map(|(_, gid)| gid) else {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "keys for {name:?}, and the image has no such account: an account is created \
                 before the keys that log in as it"
            ),
        });
    };
    let mut contents = String::new();
    for key in keys {
        contents.push_str(key.trim());
        contents.push('\n');
    }
    let keys = authorised_keys(name);
    rootfs
        .put(
            &keys,
            Entry::file(contents, 0o640).owned_by(Owner::user(0, group)),
        )
        .map_err(|source| Error::tree(ID, format!("writing {keys}"), source))
}

/// The user id of the account `name` in the image: `None` where it has
/// none.
///
/// # Errors
///
/// [`Error::Accounts`] where the image's account databases do not read.
pub fn uid(rootfs: &Rootfs, name: &str) -> Result<Option<u32>, Error> {
    Ok(uid_and_gid(rootfs, name)?.map(|(uid, _)| uid))
}

/// The account `name`'s user id and its own group's id, as the owner of
/// what it is to own in the image: `None` where the image has no such
/// account.
///
/// # Errors
///
/// [`Error::Accounts`] where the image's account databases do not read.
pub fn owner(rootfs: &Rootfs, name: &str) -> Result<Option<Owner>, Error> {
    Ok(uid_and_gid(rootfs, name)?.map(|(uid, gid)| Owner::user(uid, gid)))
}

/// The group id of the group `name` in the image: `None` where it has
/// none.
///
/// # Errors
///
/// [`Error::Accounts`] where the image's account databases do not read.
pub fn gid(rootfs: &Rootfs, name: &str) -> Result<Option<u32>, Error> {
    Ok(tables(rootfs)?.group(name).map(|entry| entry.gid))
}

/// The user id and its own group's id of the account `name`.
fn uid_and_gid(rootfs: &Rootfs, name: &str) -> Result<Option<(u32, u32)>, Error> {
    Ok(tables(rootfs)?
        .user(name)
        .map(|entry| (entry.uid, entry.gid)))
}

/// The image's account databases, read by their one reader.
fn tables(rootfs: &Rootfs) -> Result<atomos_accounts::tables::Tables, Error> {
    rootfs.accounts().map_err(|unread| Error::Accounts {
        module: ID,
        source: Box::new(unread),
    })
}

/// The module itself, for the registry.
///
/// It plans no step: nothing in the configuration says "create an account"
/// in these words -- the `users` block does, and every module that needs
/// one asks this one's constructors. What it declares on every machine is
/// the accounts' owner, whose composer adds every account and group the
/// machine's modules declare to the four databases, around the identifiers
/// the project's lock list keeps (decision 0275 point 4, roadmap M3.207).
#[derive(Debug)]
pub struct AccountModule;

impl Module for AccountModule {
    fn id(&self) -> ModuleId {
        ID
    }

    fn replaceable(&self) -> &'static [&'static str] {
        // The four account files are a **registry**, not a configuration file:
        // a package's maintainer script adds the system account its service
        // runs as, and every distribution's tooling appends to them. They are
        // shared by construction, so a package touching one is not a package
        // taking ours (§12) -- and what a package added is the base the
        // accounts' composer adds to.
        &["etc/passwd", "etc/group", "etc/shadow", "etc/gshadow"]
    }

    fn declare(&self, input: &Input<'_>, out: &mut Declarations) -> Result<(), Error> {
        let owns =
            accounts_owner::owner(input.kept()).map_err(|unparameterised| Error::Unsupported {
                module: ID,
                problem: atomos_error::said(&unparameterised),
            })?;
        out.declare(Resource::Owns(owns));
        Ok(())
    }
}

/// Who would have made an account the image does not have, as a sentence:
/// the package that creates it, which this configuration did not install --
/// the check step lets its name through, and only the image can say whether
/// it came (Q-090).
pub(crate) fn made_by(kind: atomos_config::accounts::Kind, name: &str) -> String {
    match atomos_config::accounts::maker(kind, name) {
        Some(atomos_config::accounts::Maker::Packages(packages)) => format!(
            "{} creates it when it is installed, and nothing installed it",
            atomos_yaml::near::either(&packages)
        ),
        _ => {
            "An account is created by the package that owns it or declared under `users`".to_owned()
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! `account` — the one place a user or a group comes into existence.
//!
//! A base module [§5a]: every module that needs somebody to own something
//! calls this one, and nothing else writes `/etc/passwd`, `/etc/group`,
//! `/etc/shadow` or `/etc/gshadow`.
//!
//! The obvious way to create an account is `useradd`, and it is not available
//! here: §3 forbids invoking a command on a build path, and there is no
//! machine to run it on — the image is being assembled as data, and nothing in
//! it is executing. So the files are written, which is what `useradd` does
//! anyway, with the parts it gets right built in.
//!
//! ## What this module decides, and no caller can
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
//!   ([`authorised_keys`], decision 0229). A key in a home is one the person
//!   -- or any program running as them -- could add, and one a filesystem
//!   mounted over the home would hide or bring; a home that outlives a start
//!   is exactly such a filesystem.
//! - **`/etc/skel` is not copied.** The root filesystem is immutable and its
//!   contents are declared; a home directory filled with files nobody wrote
//!   down is the opposite of that. What belongs in a home directory can be put
//!   there by the module that knows about it.
//! - **An id is never reused and never reassigned.** An account the image
//!   already has is refused by name rather than merged into, because the two
//!   would be the same person only by coincidence.
//! - **An id comes from the entry** (Q-125, amended 2026-12-24): the one its
//!   `uid` writes or else the one the name leads to, or the next free one
//!   when an account the image already has holds it. Not the lowest free
//!   one, nor one another declared account moved it to, which moved it
//!   whenever an account was added or removed -- and a pool holds its
//!   files' owners as numbers.
//!
//! [§5a]: ../../../CONTRIBUTING.md

use std::collections::BTreeSet;
use std::ops::Range;

use atomos_accounts::{Database, group, passwd};
use atomos_composition::Resource;
use atomos_composition::resource::{Class, Identifier};
use atomos_config::accounts::{
    Own, PEOPLE, SERVICES, SUBORDINATE_GIDS, SUBORDINATE_UIDS, derived, first_free, kept_numbers,
    numbered_by_name,
};
use atomos_config::expectations::authorised_keys;
use atomos_config::schema::HOME_MODE;
use atomos_modulekit::declare::{Base, Declarations, Framing};
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_objects::{Name, NormalPath};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("account");

/// Where the accounts are.
pub(crate) const PASSWD: &str = "/etc/passwd";
/// Where the groups are.
pub(crate) const GROUP: &str = "/etc/group";
/// Where the passwords would be, if there were any.
const SHADOW: &str = "/etc/shadow";
/// The same for groups.
const GSHADOW: &str = "/etc/gshadow";

/// The four files an account is written into, which a step that creates one
/// reads and writes (Q-106).
pub(crate) const DATABASES: [&str; 4] = [PASSWD, GROUP, SHADOW, GSHADOW];

/// What a locked account's password field holds.
///
/// Not a hash nobody knows — a single `!`, which no hash can produce, so that
/// every tool that reads the file calls the account locked.
const LOCKED: &str = "!";

/// The shell an account that is not for a person gets.
const NOLOGIN: &str = "/usr/sbin/nologin";

/// Where the one program an account restricted to one lives
/// ([`Shell::Restricted`]): among the programs atomos writes.
pub const RESTRICTED: &str = "/usr/lib/atomos/";

/// The home directory an account that has none gets.
///
/// A path that does not exist, which is what Debian's own system accounts
/// carry: a service whose home is `/` can write there by accident.
const NO_HOME: &str = "/nonexistent";

/// What an account is for.
///
/// It decides the id range and nothing else, because the range is the only
/// thing the system itself treats differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Realm {
    /// Somebody who logs in.
    Person,
    /// Something that runs.
    Service,
}

/// What an account may log in with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shell {
    /// A shell, by absolute path.
    Login(String),
    /// None: `nologin`, which refuses and says so.
    None,
    /// The one program an SSH endpoint of atomos's own runs for the account
    /// that logs in there, by absolute path below [`RESTRICTED`] -- a program
    /// atomos writes, and never one of the image's shells or interpreters:
    /// OpenSSH runs even a forced command through the account's shell
    /// (`$SHELL -c`), which `nologin` refuses, so the program takes the
    /// shell's place, as `git-shell` does for Git. It does what it was
    /// written for and refuses everything else, whatever a client asks.
    Restricted(&'static str),
}

/// Where an account's home is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Home {
    /// Under `/home`, named after the account.
    Own,
    /// Somewhere specific, for an account whose state lives elsewhere.
    At(String),
    /// None at all.
    None,
}

/// A system account declared by [`system_account`]: what a unit, a file's
/// owner or a membership names it by. Its field is private, so only
/// [`system_account`] makes one, and holding one proves the account was
/// declared (the primitivesplan review's finding B3).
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

/// Declare the system account `name` for a service of the module whose
/// declarations `out` gathers: no login (`/usr/sbin/nologin`), no home, its
/// identifiers given by the accounts' owner, through this module's frame
/// as its instance `name`.
///
/// # Errors
///
/// [`Error::Unsupported`] where the vocabulary refuses this module's own
/// shell, which it takes as it is written.
pub fn system_account(out: &mut Declarations<'_>, name: Name) -> Result<AccountRef, Error> {
    let shell = NormalPath::read(NOLOGIN).map_err(Error::vocabulary(ID, "the shell"))?;
    out.within(&FRAMING, Some(name.clone()), |out| {
        out.declare(Resource::Account(atomos_composition::resource::Account {
            name: name.clone(),
            class: Class::System,
            uid: Identifier::Allocated,
            groups: BTreeSet::new(),
            shell,
            home: None,
        }));
        Ok(AccountRef { name })
    })
}

/// What frames this module's declarations for its callers: no other code
/// names it ([`Framing`]).
static FRAMING: Framing = Framing::new(ID);

/// This module as a base module, for a registry ([`Base`]): what lets
/// its constructor frame what it declares. It hands out no framing --
/// a registry holds it, and only this module's code frames by it.
#[must_use]
pub fn base() -> Base {
    Base::new(&FRAMING)
}

/// An account to create.
///
/// The rich face (§5b): everything an account can be, minus everything this
/// module has already decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Login name.
    pub name: String,
    /// What it is for.
    pub realm: Realm,
    /// The comment field, which every tool shows and nothing parses.
    pub comment: String,
    /// What it logs in with.
    pub shell: Shell,
    /// Where its home is.
    pub home: Home,
    /// Groups it joins, beyond its own. Each has to exist already.
    pub groups: Vec<String>,
    /// The id it is to have where it is free: the one its name leads to,
    /// or the one its entry writes (Q-125).
    pub wanted: u32,
    /// The range of subordinate ids a user namespace of its maps, where it
    /// has one: a person's, as [`atomos_config::accounts::subordinates`]
    /// gives it.
    pub subordinate: Option<Range<u32>>,
}

impl Account {
    /// An account for somebody who logs in: a home of its own and a shell.
    /// The users module's alone, for a person the configuration declares
    /// (held by the crate's contract test).
    #[must_use]
    pub fn person(name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            comment: name.clone(),
            wanted: derived(&name, PEOPLE),
            name,
            realm: Realm::Person,
            shell: Shell::Login("/bin/bash".to_owned()),
            home: Home::Own,
            groups: Vec::new(),
            subordinate: None,
        }
    }

    /// One of atomos's own service accounts, an entry of its one list
    /// ([`atomos_config::accounts::ATOMOS`]), so that a module makes none
    /// the list does not name: no home, no shell, no way in.
    ///
    /// The one a module asks for when a service needs an owner that outlives a
    /// single unit — a systemd unit that can use `DynamicUser` should
    /// ([`crate::systemd`]), and this is for the ones that cannot.
    #[must_use]
    pub fn service(own: &Own) -> Self {
        Self::of_a_service(own.name.to_owned())
    }

    /// A member of a family of atomos's own service accounts
    /// ([`atomos_config::accounts::ATOMOS_FAMILIES`]): `name`, which is the
    /// family's name and a number from one.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a name that is no member of the family.
    pub fn of_family(family: &Own, name: &str) -> Result<Self, Error> {
        if atomos_config::accounts::atomos(name) != Some(family) {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "{name:?} is no account of the family {:?}, its name and a number from one",
                    family.name
                ),
            });
        }
        Ok(Self::of_a_service(name.to_owned()))
    }

    /// A service account the configuration declares: what [`Self::service`]
    /// makes, by the name the configuration gives it -- one `users`
    /// declares, or a project's own service's
    /// ([`atomos_config::accounts::of_services`]). The users and the
    /// services modules' alone, each for what the configuration declares
    /// (held by the crate's contract test): another module's account is one
    /// of atomos's own, [`Self::service`]'s.
    #[must_use]
    pub fn declared_service(name: impl Into<String>) -> Self {
        Self::of_a_service(name.into())
    }

    /// An account for something that runs, named `name`.
    fn of_a_service(name: String) -> Self {
        Self {
            comment: name.clone(),
            wanted: derived(&name, SERVICES),
            name,
            realm: Realm::Service,
            shell: Shell::None,
            home: Home::None,
            groups: Vec::new(),
            subordinate: None,
        }
    }

    /// The same account, with a shell.
    #[must_use]
    pub fn with_shell(mut self, shell: impl Into<String>) -> Self {
        self.shell = Shell::Login(shell.into());
        self
    }

    /// The same account, logged into by an SSH endpoint of atomos's own
    /// that runs `program` and nothing else ([`Shell::Restricted`]).
    #[must_use]
    pub fn restricted_to(mut self, program: &'static str) -> Self {
        self.shell = Shell::Restricted(program);
        self
    }

    /// The same account, in these groups as well as its own.
    #[must_use]
    pub fn in_groups(mut self, groups: impl IntoIterator<Item = String>) -> Self {
        self.groups = groups.into_iter().collect();
        self
    }

    /// The same account, wanting this id rather than the one its name leads
    /// to: the one its entry writes (`uid`, Q-125).
    #[must_use]
    pub fn wanting(mut self, id: u32) -> Self {
        self.wanted = id;
        self
    }

    /// The same account, with a range of subordinate ids: written beside it
    /// into both of their files.
    #[must_use]
    pub fn with_subordinate(mut self, range: Range<u32>) -> Self {
        self.subordinate = Some(range);
        self
    }

    /// The same account, with its home somewhere specific.
    #[must_use]
    pub fn at_home(mut self, home: impl Into<String>) -> Self {
        self.home = Home::At(home.into());
        self
    }

    /// Where this account's home is, resolved.
    fn directory(&self) -> String {
        match &self.home {
            Home::Own => atomos_config::schema::home_of(&self.name),
            Home::At(path) => path.clone(),
            Home::None => NO_HOME.to_owned(),
        }
    }

    /// What its shell is, resolved.
    fn login_shell(&self) -> &str {
        match &self.shell {
            Shell::Login(path) => path,
            Shell::Restricted(path) => path,
            Shell::None => NOLOGIN,
        }
    }
}

/// The ids an account ended up with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ids {
    /// The account's user id.
    pub uid: u32,
    /// Its own group's id.
    pub gid: u32,
}

impl From<Ids> for Owner {
    fn from(ids: Ids) -> Self {
        Self::user(ids.uid, ids.gid)
    }
}

/// Create an account, with its group and its home -- its keys are
/// [`authorise`]'s.
///
/// The interface other modules call (§5a). It answers with the ids, because
/// the caller that asked for an account usually has something for it to own.
///
/// # Errors
///
/// [`Error::Accounts`] if a line of the image's `/etc/passwd` or
/// `/etc/group` is no entry; [`Error::Unsupported`] if the name is taken, a
/// group it joins is not in the image, or the id range is full;
/// [`Error::Tree`] if a path is refused.
pub fn install(rootfs: &mut Rootfs, account: &Account) -> Result<Ids, Error> {
    if let Shell::Restricted(program) = account.shell
        && !program
            .strip_prefix(RESTRICTED)
            .is_some_and(|name| !name.is_empty() && !name.contains('/'))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{} would log in to {program:?}, and an account's one program is a program \
                 atomos writes, directly below {RESTRICTED}",
                account.name
            ),
        });
    }
    let users = read(rootfs, PASSWD);
    let groups = read(rootfs, GROUP);
    admissible(account, &users, &groups)?;

    let Ids { uid, gid } = free_ids(account, &users, &groups)?;

    // The four files in one pass, because they are four halves of one fact:
    // an account that reached `passwd` and not `shadow` is an account no tool
    // agrees about.
    let home = account.directory();
    let lines = [
        (
            GROUP,
            0o644,
            group::Entry {
                name: &account.name,
                password: "x",
                gid,
                member_list: "",
            }
            .to_string(),
            groups,
        ),
        (
            GSHADOW,
            0o640,
            format!("{}:{LOCKED}::", account.name),
            read(rootfs, GSHADOW),
        ),
        (
            PASSWD,
            0o644,
            passwd::Entry {
                name: &account.name,
                password: "x",
                uid,
                gid,
                gecos: &account.comment,
                home: &home,
                shell: account.login_shell(),
            }
            .to_string(),
            users,
        ),
        (
            // The password field is `!` and every ageing field is empty: an
            // account with no password has nothing to age.
            SHADOW,
            0o640,
            format!("{}:{LOCKED}:::::::", account.name),
            read(rootfs, SHADOW),
        ),
    ];
    for (path, mode, line, existing) in lines {
        write_line(rootfs, path, mode, &line, &existing)?;
    }

    // Both halves of a group say who is in it: `grpck` holds them to one
    // answer, as `usermod -aG` keeps them.
    join_groups(rootfs, account)?;
    join_gshadow_groups(rootfs, account)?;

    let ids = Ids { uid, gid };
    subordinate_ids(rootfs, account)?;
    make_home(rootfs, account, ids)?;
    Ok(ids)
}

/// Create a system group and nothing else: no user, so no principal a
/// process could run as -- for files a group is given by udev's rules,
/// which the units that open them join (`SupplementaryGroups=`). Its id
/// comes from its name, in the services' range, as an account's does
/// (Q-125).
///
/// # Errors
///
/// [`Error::Accounts`] if a line of the image's `/etc/group` is no entry;
/// [`Error::Unsupported`] if the name is taken by a group or an account,
/// or the range is full; [`Error::Tree`] if a path is refused.
pub fn install_group(rootfs: &mut Rootfs, name: &str) -> Result<u32, Error> {
    let users = read(rootfs, PASSWD);
    let groups = read(rootfs, GROUP);
    // Admitted as an account of the name would be: no group, and no user
    // whose own group it would read as, holds it.
    admissible(&Account::declared_service(name), &users, &groups)?;
    let gid = first_free(
        &ids(&groups, Database::Group),
        SERVICES,
        derived(name, SERVICES),
    )
    .ok_or_else(|| full(SERVICES, "group"))?;
    let line = group::Entry {
        name,
        password: "x",
        gid,
        member_list: "",
    }
    .to_string();
    write_line(rootfs, GROUP, 0o644, &line, &groups)?;
    // The arguments bound first, so that the call and its refusal are one
    // line, as the group's is.
    let (locked, shadow) = (format!("{name}:{LOCKED}::"), read(rootfs, GSHADOW));
    write_line(rootfs, GSHADOW, 0o640, &locked, &shadow)?;
    Ok(gid)
}

/// Whether the account may be added to the image's `users` and `groups`
/// files: each read whole, and neither holding its name, and every group
/// it joins there.
fn admissible(account: &Account, users: &str, groups: &str) -> Result<(), Error> {
    // Every line an entry, before any is looked for: an account looked for
    // past a line the reader cannot read would be added a second time.
    for (file, text, database) in [
        (PASSWD, users, Database::Passwd),
        (GROUP, groups, Database::Group),
    ] {
        database.check(text).map_err(|malformed| Error::Accounts {
            module: ID,
            file,
            source: Box::new(malformed),
        })?;
    }

    if let Some(existing) = identity(users, Database::Passwd, &account.name) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the image already has an account called {:?}, with id {existing}. Two accounts \
                 of one name are the same account only by coincidence, so this is refused rather \
                 than merged",
                account.name
            ),
        });
    }

    // The account's own group is named after it, so a group of that name
    // already there would be a second one: two lines in `/etc/group`, and
    // whichever a tool reads first is the one it believes.
    if let Some(existing) = identity(groups, Database::Group, &account.name) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the image already has a group called {:?}, with id {existing}, and an account's \
                 own group takes the account's name. Give the account another name",
                account.name
            ),
        });
    }

    let missing: Vec<&String> = account
        .groups
        .iter()
        .filter(|wanted| identity(groups, Database::Group, wanted).is_none())
        .collect();
    if !missing.is_empty() {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{} joins {missing:?}, and the image has no such group. {}",
                account.name,
                missing.first().map_or_else(String::new, |group| made_by(
                    atomos_config::accounts::Kind::Group,
                    group
                ))
            ),
        });
    }
    Ok(())
}

/// The ids the account and its own group get, in its realm's range: the
/// id it wants, or the next free one after it where an account the image
/// already has holds it -- which the build says once the tree is whole,
/// every time -- and the same number for the group where it is free, which
/// is what every tool that creates accounts does and what makes a listing
/// readable.
fn free_ids(account: &Account, users: &str, groups: &str) -> Result<Ids, Error> {
    let range = match account.realm {
        Realm::Person => PEOPLE,
        Realm::Service => SERVICES,
    };
    let mut taken = ids(users, Database::Passwd);
    let uid = if account.realm == Realm::Service && numbered_by_name(&account.name) {
        // Its number is what its lines in older boots' journals are read
        // by: that one, or no image.
        if let Some(holder) = passwd::entries(users).find(|entry| entry.uid == account.wanted) {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "{} is to have the number its name leads to, {}, which {} has: a reader \
                     judges its lines in older boots' journals by that number (decision 0295)",
                    account.name, account.wanted, holder.name
                ),
            });
        }
        account.wanted
    } else {
        // Never a number atomos keeps for an account of its own by its
        // name, made after this one or not.
        taken.extend(kept_numbers().into_keys());
        first_free(&taken, range.clone(), account.wanted)
            .ok_or_else(|| full(range.clone(), "user"))?
    };
    let gid = first_free(&ids(groups, Database::Group), range.clone(), uid)
        .ok_or_else(|| full(range, "group"))?;
    Ok(Ids { uid, gid })
}

/// The account's range of subordinate ids, where it has one, in both of
/// their files (`subuid(5)`, `subgid(5)`): `name:first:count`, as `useradd`
/// writes a person's -- what a user namespace of theirs maps, so that it
/// holds files of more owners than the person (Q-575).
fn subordinate_ids(rootfs: &mut Rootfs, account: &Account) -> Result<(), Error> {
    if let Some(range) = &account.subordinate {
        let line = atomos_accounts::subid::Range {
            owner: &account.name,
            first: u64::from(range.start),
            count: u64::from(range.end.saturating_sub(range.start)),
        }
        .to_string();
        for path in [SUBORDINATE_UIDS, SUBORDINATE_GIDS] {
            let existing = read(rootfs, path);
            write_line(rootfs, path, 0o644, &line, &existing)?;
        }
    }
    Ok(())
}

/// The home directory, where the account has one.
fn make_home(rootfs: &mut Rootfs, account: &Account, ids: Ids) -> Result<(), Error> {
    if matches!(account.home, Home::None) {
        return Ok(());
    }
    let home = account.directory();

    // The one mode of every home, and not an argument: a home directory
    // nobody else can read is the one nobody has to think about, and
    // OpenSSH refuses a wider one anyway.
    rootfs
        .directory(&home, HOME_MODE, Owner::from(ids))
        .map_err(|source| Error::tree(ID, format!("making {home}"), source))
}

/// Let these keys log in as an account that is there: its file of
/// `/etc/atomos/ssh` ([`authorised_keys`]), root's, `0640` and in the
/// account's own group -- `sshd` reads it as the account, which may read it
/// and never change it, and no other account reads which keys are its.
///
/// Apart from creating the account, so that a key -- what an operator changes
/// most about one -- is a step of its own the plan can put last (Q-106). The
/// account is read from where creating it wrote it.
///
/// # Errors
///
/// [`Error::Unsupported`] if there is no such account; [`Error::Tree`] if a
/// path is refused.
pub fn authorise(rootfs: &mut Rootfs, name: &str, keys: &[String]) -> Result<(), Error> {
    let users = read(rootfs, PASSWD);
    let Some(group) = passwd::entries(&users)
        .find(|entry| entry.name == name)
        .map(|entry| entry.gid)
    else {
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

/// Add the account to the groups it joins, in place, in `/etc/group`: each
/// such entry written again with the account after its members.
fn join_groups(rootfs: &mut Rootfs, account: &Account) -> Result<(), Error> {
    if account.groups.is_empty() {
        return Ok(());
    }
    let text = read(rootfs, GROUP);
    let mut out = String::with_capacity(text.len() + account.groups.len() * 16);
    for line in text.lines() {
        match group::read(line) {
            Ok(entry) if account.groups.iter().any(|joining| joining == entry.name) => {
                let member_list = group::joined(entry.member_list, &account.name);
                out.push_str(
                    &group::Entry {
                        member_list: &member_list,
                        ..entry
                    }
                    .to_string(),
                );
            }
            _ => out.push_str(line),
        }
        out.push('\n');
    }
    replace(rootfs, GROUP, 0o644, &out)
}

/// Add the account to the groups it joins, in place, in `/etc/gshadow`,
/// whose members are the last of its four fields as in `/etc/group`. A
/// line of gshadow(5) is no line of group(5) -- its third field is the
/// group's administrators, no id -- and the reader of the account databases
/// reads neither shadow file (decision 0290): no module asks one for an
/// account. Its members are joined by group(5)'s rule, `group::joined`,
/// so that both halves of the group say one thing.
fn join_gshadow_groups(rootfs: &mut Rootfs, account: &Account) -> Result<(), Error> {
    if account.groups.is_empty() {
        return Ok(());
    }
    let text = read(rootfs, GSHADOW);

    let joining: BTreeSet<&str> = account.groups.iter().map(String::as_str).collect();
    let mut out = String::with_capacity(text.len() + account.groups.len() * 16);
    for line in text.lines() {
        let mut parts: Vec<&str> = line.split(':').collect();
        let members = match (parts.first(), parts.len()) {
            (Some(name), 4) if joining.contains(name) => parts[3],
            _ => {
                out.push_str(line);
                out.push('\n');
                continue;
            }
        };
        let joined = group::joined(members, &account.name);
        parts[3] = &joined;
        out.push_str(&parts.join(":"));
        out.push('\n');
    }

    replace(rootfs, GSHADOW, 0o640, &out)
}

/// Append one line to one of the account files, leaving what is there alone.
fn write_line(
    rootfs: &mut Rootfs,
    path: &str,
    mode: u32,
    line: &str,
    existing: &str,
) -> Result<(), Error> {
    let mut contents = existing.to_owned();
    if !contents.is_empty() && !contents.ends_with('\n') {
        contents.push('\n');
    }
    contents.push_str(line);
    contents.push('\n');
    replace(rootfs, path, mode, &contents)
}

/// Write one of the four files back, keeping what the root said about it.
///
/// `/etc/shadow` is `0640` and belongs to `root:shadow` in a Debian image, and
/// a module that rewrote it with a mode of its own would be handing the
/// password file to everybody — the one place where "write it the way we think
/// it should be" is exactly wrong.
fn replace(rootfs: &mut Rootfs, path: &str, mode: u32, contents: &str) -> Result<(), Error> {
    let entry = match rootfs.entry(path) {
        Some(existing) => Entry {
            content: Content::File(contents.as_bytes().to_vec()),
            ..existing.clone()
        },
        None => Entry::file(contents, mode),
    };
    rootfs
        .put(path, entry)
        .map_err(|source| Error::tree(ID, format!("writing {path}"), source))
}

/// One of the four files, or nothing if the image has not got it.
fn read(rootfs: &Rootfs, path: &str) -> String {
    rootfs
        .read(path)
        .map_or_default(|bytes| String::from_utf8_lossy(bytes).into_owned())
}

/// The user id of the account `name` in the image: `None` where it has
/// none.
#[must_use]
pub fn uid(rootfs: &Rootfs, name: &str) -> Option<u32> {
    identity(&read(rootfs, PASSWD), Database::Passwd, name)
}

/// The group id of the group `name` in the image: `None` where it has
/// none.
#[must_use]
pub fn gid(rootfs: &Rootfs, name: &str) -> Option<u32> {
    identity(&read(rootfs, GROUP), Database::Group, name)
}

/// The own id of the first entry of `database` in `file` named `name`.
fn identity(file: &str, database: Database, name: &str) -> Option<u32> {
    database
        .identities(file)
        .find(|identity| identity.name == name)
        .map(|identity| identity.id)
}

/// Every id the entries of `database` in `file` have, so that none of
/// them is handed out again.
fn ids(file: &str, database: Database) -> BTreeSet<u32> {
    database
        .identities(file)
        .map(|identity| identity.id)
        .collect()
}

/// A range with nothing left in it.
fn full(range: std::ops::Range<u32>, what: &str) -> Error {
    Error::Unsupported {
        module: ID,
        problem: format!(
            "every {what} id from {} to {} is taken, so there is none to give",
            range.start,
            range.end - 1
        ),
    }
}

/// The module itself, for the registry.
///
/// It contributes no steps: nothing in the configuration says "create an
/// account" in these words — the `users` block does, and that module calls
/// this one. What being registered gets it is the ordering declarations of the
/// modules that do (§5a).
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
        // taking ours (§12). The two files of subordinate ids are the same
        // registry's: `useradd` and `usermod --add-subuids` append a
        // person's range to them.
        //
        // What that costs: a package *removing* an account this project
        // created would not be noticed here. It would be noticed by the
        // account's own derived claims, which are what say the account exists
        // on the running machine.
        &[
            "etc/passwd",
            "etc/group",
            "etc/shadow",
            "etc/gshadow",
            "etc/subuid",
            "etc/subgid",
        ]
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

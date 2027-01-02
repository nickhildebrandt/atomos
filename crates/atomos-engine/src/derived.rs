// SPDX-License-Identifier: Apache-2.0

//! The finished image held to what the composition derives: nothing in it
//! that nobody declared (the owner, 2026-10-18; CONTRIBUTING §6a; roadmap
//! M15.108, decision 0264).
//!
//! Asked of the tree once, beside the audit ([`crate::audit`]), after every
//! step has run and before anything is packed. The audit refuses what no
//! image may hold; this says positively what an image holds, and refuses
//! every difference -- in either direction -- with what would explain it.
//!
//! ## Accounts and groups
//!
//! The image's accounts (`/etc/passwd`) and groups (`/etc/group`) are
//! exactly the ones its composition meets ([`atomos_composition::Composition::met`]):
//!
//! - **The base's**, by how it was laid, as the build's record of it says
//!   ([`Laid`], noted by the step that laid it; the coordinator's ruling of
//!   2026-12-25) -- never as the image's content suggests. A base laid
//!   from Debian's packages fixes base-passwd's, by decision 0026's first
//!   table; one laid from the line's recipes fixes what its recipes'
//!   sysusers.d(5) files declare (decision 0300 amending 0026): each
//!   recipe a package atomos builds, spelled in the line's own grammar,
//!   and each name met by the package of the recipe whose file declares
//!   it, that file the evidence.
//! - **Debian's**, by decision 0026's tables as the derivation `accounts`
//!   ([`atomos_composition::Accounts`]): base-passwd's, and each one a
//!   package installed in the image makes, by the package interface that
//!   package meets -- on either base, so that a package laid from Debian
//!   keeps its names. A name one of whose makers is installed is in the
//!   image, and one none of whose makers is installed is not: a package
//!   whose scripts made a name its row does not give, or a row the release
//!   changed, is found here rather than carried.
//! - **The configuration's**: each account `users` declares and the group
//!   of its own name, and each group a role names that `users` makes where
//!   a person joins it (`atomos_config::schema::roles::groups_made`), each
//!   a resource of the module instance `users`; and
//!   what the project's own services are given
//!   ([`atomos_config::accounts::of_services`]) -- each service's account
//!   and the group of its own name, and each group alone atomos gives the
//!   devices they are granted (`atomos-gpio`, `atomos-microphone`) -- each a
//!   resource of the module instance `services`. Declared by the project as
//!   `users`' accounts are, they are held to it alike: a service's account
//!   the image lacks is missing, and one no service has is undeclared.
//! - **atomos's own**: each service account its modules make
//!   ([`atomos_config::accounts::ATOMOS`], [`atomos_config::accounts::ATOMOS_FAMILIES`]),
//!   with the group of its own name, a resource of the module that makes it
//!   where that module ran in this build: an account of atomos's whose
//!   module did not run is one nobody declared. Which of a module's
//!   accounts it makes for a configuration is its own decision (the
//!   time service's server only where the machine serves time), so
//!   for these the image is held to the account being one its module makes;
//!   a module that makes one it does not list is refused here, at every
//!   build that runs it.
//!
//! **Each name once, and the base's ids its own.** A name two lines of
//! either file give is refused, whatever the lines say: the C library
//! answers the first, and a tool the last. Each account and group the base
//! fixes -- decision 0026's first table, base-passwd's, or the recipes'
//! declarations -- has the id that gives it, and no other name has one of
//! those ids: an account of uid 0 under a declared name is a second root,
//! whatever its name. A line that is no entry of its file is refused with
//! its number, for the C library reads past it and a name in it would be
//! one nobody sees here.
//!
//! **Memberships** -- the accounts a group's line names besides its own --
//! of a declared account or one of atomos's own are each one
//! `users.groups` declares, and each it declares is there; a Debian
//! account's are its package's (§12a), as decision 0026's tables carry no
//! memberships yet. The composition's vocabulary has no contribution to an
//! owner's aggregate yet (decision 0275 point 4, roadmap M3.136), so they
//! are held against the configuration itself until then.
//!
//! It refuses rather than warns, as the audit does (§12): an account nobody
//! declared is a way in, or an owner of files, that nobody can see.

use std::collections::{BTreeMap, BTreeSet};

use atomos_accounts::{Database, group, passwd};
use atomos_composition::{
    Accounts, Attributes, Builder, Component, Derivation, Field, Intent, Interface, Node, Package,
    Reason, Recipe, ResourceIdentity, ResourceKind,
};
use atomos_config::accounts::SERVICES_MODULE;
use atomos_config::schema::Config;
use atomos_debian::status;
use atomos_graph::Relation;
use atomos_modulekit::base::{Fixed, Laid, RecipeBase};
use atomos_modulekit::rootfs::Rootfs;
use atomos_objects::{Name, Object, PackageName, RecipeName, RecipeVersion};

/// The module instance whose resources the declared accounts are.
const USERS: &str = "users";

/// The rule of decision 0264 the check holds.
pub const RULE: &str = "C-COMPOSITION-11";

/// The image's accounts and groups differ from what its composition
/// derives.
#[derive(Debug, thiserror::Error)]
pub enum Undeclared {
    /// Decision 0026's tables, compiled in, cannot be read: a defect of
    /// atomos's.
    #[error("the accounts Debian makes cannot be read from decision 0026's tables")]
    Tables(#[source] atomos_composition::NoAccounts),

    /// The image's dpkg database, which says what it installs, does not
    /// read.
    #[error(
        "the finished image's dpkg database, {}, does not read, so what makes its accounts \
         cannot be said (decision 0264's rule {RULE})",
        status::PATH
    )]
    Database(#[source] status::Error),

    /// A line of the image's `/etc/passwd` or `/etc/group` is no entry.
    #[error(
        "the finished image's {}: its line {line} is no entry; the C library reads past such a \
         line, so whatever it names is in the image unseen (decision 0264's rule {RULE})",
        database.path()
    )]
    Malformed {
        /// The file.
        database: Database,
        /// The line's number, counted from one.
        line: usize,
        /// Why it is none.
        #[source]
        why: atomos_accounts::Error,
    },

    /// The composition of the image's accounts is refused by one of
    /// decision 0264's rules.
    #[error(
        "the image's accounts and groups make no sound composition, refused by decision 0264's \
         rule {rule}"
    )]
    Composition {
        /// The rule the composition is refused by.
        rule: &'static str,
        /// The refusal.
        #[source]
        cause: atomos_composition::Error,
    },

    /// Accounts, groups or memberships the image holds that nothing
    /// derives, or that something derives and the image lacks.
    #[error(
        "the finished image's accounts and groups are not what its composition derives \
         (decision 0264's rule {RULE}, CONTRIBUTING §6a):\n{}\n{explained}",
        lines(differences)
    )]
    Differs {
        /// Each difference, a line.
        differences: Vec<Difference>,
        /// What an account or a group of this image may be, and what
        /// would explain a difference: by how its base was laid.
        explained: &'static str,
    },
}

/// What an account or a group of an image whose base was laid from
/// Debian's packages may be, as a refusal says it.
const DEBIAN: &str = "An account or a group is Debian's -- base-passwd's, or made by a package the \
    image installs, as decision 0026's tables say -- one `users` declares or makes for a role, a \
    project's own service's or a group atomos gives the devices one is granted, or one of atomos's \
    own its module makes, and a membership one `users.groups` declares: a package whose scripts \
    make one its row does not give is reported to atomos, so that the tables are written again \
    from the release; one of atomos's own is listed in atomos_config::accounts with its module. \
    Each name is one line, and base-passwd's names keep the ids decision 0026's first table gives \
    them, which no other name holds";

/// What an account or a group of an image whose base was laid from the
/// line's recipes may be, as a refusal says it.
const RECIPES: &str = "An account or a group is the base's -- declared by a sysusers.d(5) file of \
    a recipe the base was laid from, as decision 0300 amends decision 0026 -- one a package the \
    image installs from Debian makes, as decision 0026's second table says, one `users` declares \
    or makes for a role, a project's own service's or a group atomos gives the devices one is \
    granted, or one of atomos's own its module makes, and a membership one `users.groups` \
    declares: the base's /etc/passwd and /etc/group are written from its declarations alone, so a \
    name of the base that is missing or has another id was changed after the base was laid, and a \
    name nothing declares was made by a later step; one of atomos's own is listed in \
    atomos_config::accounts with its module. Each name is one line, and the base's names keep the \
    ids their declarations give them, which no other name holds";

impl Undeclared {
    /// The rule of decision 0264 the refusal holds: the composition's own
    /// where it refuses to be built, `C-COMPOSITION-11` -- the finished
    /// image is what its composition meets -- otherwise.
    #[must_use]
    pub fn rule(&self) -> &'static str {
        match self {
            Self::Composition { cause, .. } => cause.rule(),
            Self::Tables(_) | Self::Database(_) | Self::Malformed { .. } | Self::Differs { .. } => {
                RULE
            }
        }
    }

    /// The class of the rule, by decision 0264's table of checks: the
    /// composition's own, `C`, where it refuses to be built; `P`, a
    /// property of the artefact, otherwise.
    #[must_use]
    pub fn class(&self) -> &'static str {
        match self {
            Self::Composition { cause, .. } => cause.class(),
            Self::Tables(_) | Self::Database(_) | Self::Malformed { .. } | Self::Differs { .. } => {
                "P"
            }
        }
    }
}

/// One account, group or membership the image and its composition do not
/// agree on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Difference {
    /// The image holds it, and nothing derives it.
    Undeclared {
        /// `account` or `group`.
        kind: &'static str,
        /// Its name.
        name: String,
    },
    /// Something derives it, and the image lacks it.
    Missing {
        /// `account` or `group`.
        kind: &'static str,
        /// Its name.
        name: String,
        /// What derives it: the members of its interface that meet it, by
        /// their texts.
        by: String,
    },
    /// A member of a group that no declared account joins.
    UndeclaredMember {
        /// The group.
        group: String,
        /// The account its line names.
        member: String,
    },
    /// A membership `users.groups` declares that the image lacks.
    MissingMember {
        /// The group.
        group: String,
        /// The declared account.
        member: String,
    },
    /// More than one line of its file gives the name.
    Twice {
        /// `account` or `group`.
        kind: &'static str,
        /// Its name.
        name: String,
        /// How many lines give it.
        lines: usize,
    },
    /// A name the base fixes with another id than the base gives it.
    Renumbered {
        /// `account` or `group`.
        kind: &'static str,
        /// Its name.
        name: String,
        /// The id the image gives it.
        id: u32,
        /// The id the base gives it.
        own: u32,
        /// What gives it that id: base-passwd's table, or the recipe's
        /// sysusers.d(5) file that declares it.
        by: String,
    },
    /// A name that holds an id the base gives another.
    Usurped {
        /// `account` or `group`.
        kind: &'static str,
        /// Its name.
        name: String,
        /// The id.
        id: u32,
        /// The name the base gives the id.
        owner: String,
        /// What gives the owner that id, as [`Self::Renumbered`]'s.
        by: String,
    },
}

impl std::fmt::Display for Difference {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Undeclared { kind, name } => write!(
                formatter,
                "the {kind} {name:?} is in the image, and no package installed makes it, no \
                 `users` declares it, no service of the project's is given it and no module of \
                 atomos's that ran makes it"
            ),
            Self::Missing { kind, name, by } => write!(
                formatter,
                "the {kind} {name:?}, which {by} provides, is not in the image"
            ),
            Self::UndeclaredMember { group, member } => write!(
                formatter,
                "{member:?} is a member of the group {group:?}, which no `users.groups` declares"
            ),
            Self::MissingMember { group, member } => write!(
                formatter,
                "{member:?} is not a member of the group {group:?}, which its `users.groups` \
                 declares"
            ),
            Self::Twice { kind, name, lines } => write!(
                formatter,
                "the {kind} {name:?} is given by {lines} lines, where one is"
            ),
            Self::Renumbered {
                kind,
                name,
                id,
                own,
                by,
            } => write!(
                formatter,
                "the {kind} {name:?} has the id {id}, and {by} gives it {own}"
            ),
            Self::Usurped {
                kind,
                name,
                id,
                owner,
                by,
            } => write!(
                formatter,
                "the {kind} {name:?} has the id {id}, which {by} gives {owner:?}"
            ),
        }
    }
}

/// The differences, a line each.
fn lines(differences: &[Difference]) -> String {
    differences
        .iter()
        .map(|difference| format!("  - {difference}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The image's accounts and groups held to what its composition derives,
/// where `modules` are the modules that ran in its build and `base` is the
/// build's record of how its base was laid, which says what the base
/// fixes.
///
/// # Errors
///
/// [`Undeclared`]: the tables unreadable, the composition refused, or each
/// difference between the image and the composition.
pub fn accounts(
    config: &Config,
    modules: &BTreeSet<&str>,
    base: &Laid,
    rootfs: &Rootfs,
) -> Result<(), Undeclared> {
    let read = |path: &str| {
        rootfs.read(path).map_or_else(String::new, |bytes| {
            String::from_utf8_lossy(bytes).into_owned()
        })
    };
    let status = read(status::PATH);
    // What the image carries is what dpkg keeps files of, configured or not.
    let installed: Vec<status::Package<'_>> = status::read(&status)
        .map_err(Undeclared::Database)?
        .into_iter()
        .filter(|package| package.status.state.files_on_disk())
        .collect();
    let tables = Accounts::read(
        atomos_config::accounts::PASSWD,
        atomos_config::accounts::GROUP,
        atomos_config::accounts::PACKAGED,
    )
    .map_err(Undeclared::Tables)?;

    let (passwd, group) = (read(Database::Passwd.path()), read(Database::Group.path()));
    let held = Held::read(&passwd, &group)?;
    let declared = Declared::of(config, modules, &held);
    let composition = composed((&installed, &tables), base, &declared)
        .build()
        .map_err(|cause| Undeclared::Composition {
            rule: cause.rule(),
            cause,
        })?;
    let met = composition.met();
    let graph = composition.graph();

    let mut differences = Vec::new();
    for at in graph.nodes() {
        let (kind, names, interface, name) = match &graph[at] {
            Node::Interface(interface @ Interface::Account(name)) => {
                ("account", &held.accounts, interface, name)
            }
            Node::Interface(interface @ Interface::Group(name)) => {
                ("group", &held.groups, interface, name)
            }
            _ => continue,
        };
        if met.contains(interface) && !names.contains_key(name.text()) {
            // The members that meet it: a component, or an interface met.
            let members: Vec<String> = graph
                .dependencies(at)
                .filter(|step| match step.to {
                    Node::Interface(member) => met.contains(member),
                    _ => true,
                })
                .map(|step| step.to.to_string())
                .collect();
            differences.push(Difference::Missing {
                kind,
                name: name.text().to_owned(),
                by: members.join(" or "),
            });
        }
    }
    for (kind, names, interface) in [
        (
            "account",
            &held.accounts,
            Interface::Account as fn(Name) -> Interface,
        ),
        ("group", &held.groups, Interface::Group),
    ] {
        // A name the composition cannot spell is one nothing meets.
        differences.extend(
            names
                .keys()
                .filter(|name| !Name::read(name).is_ok_and(|name| met.contains(&interface(name))))
                .map(|name| Difference::Undeclared {
                    kind,
                    name: name.clone(),
                }),
        );
    }
    differences.extend(memberships(&held, &declared));
    differences.extend(held.twice.iter().cloned());
    differences.extend(ids(&held, &Fixing::of(base)));
    if differences.is_empty() {
        return Ok(());
    }
    differences.sort();
    let explained = match base {
        Laid::Debian => DEBIAN,
        Laid::Recipes(_) => RECIPES,
    };
    Err(Undeclared::Differs {
        differences,
        explained,
    })
}

/// The names the image's two tables hold, each with its id, each group's
/// members, and each name more than one line gives.
struct Held {
    accounts: BTreeMap<String, u32>,
    groups: BTreeMap<String, u32>,
    members: BTreeMap<String, BTreeSet<String>>,
    twice: Vec<Difference>,
}

impl Held {
    /// `/etc/passwd` and `/etc/group`, each line an entry, by the one
    /// reader of them (decision 0290).
    fn read(passwd: &str, group: &str) -> Result<Self, Undeclared> {
        for (database, text) in [(Database::Passwd, passwd), (Database::Group, group)] {
            database
                .check(text)
                .map_err(|malformed| Undeclared::Malformed {
                    database,
                    line: malformed.line,
                    why: malformed.source,
                })?;
        }
        let mut twice = Vec::new();
        let accounts = once(
            "account",
            passwd::entries(passwd).map(|entry| (entry.name, entry.uid)),
            &mut twice,
        );
        let groups = once(
            "group",
            group::entries(group).map(|entry| (entry.name, entry.gid)),
            &mut twice,
        );
        // A member of any line of a group is one: the C library gives an
        // account every group whose line names it, a second line of one
        // name among them.
        let mut members: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for entry in group::entries(group) {
            for member in entry.members() {
                members
                    .entry(entry.name.to_owned())
                    .or_default()
                    .insert(member.to_owned());
            }
        }
        Ok(Self {
            accounts,
            groups,
            members,
            twice,
        })
    }

    /// The account names.
    fn account_names(&self) -> BTreeSet<String> {
        self.accounts.keys().cloned().collect()
    }

    /// The group names.
    fn group_names(&self) -> BTreeSet<String> {
        self.groups.keys().cloned().collect()
    }
}

/// Each name and its id, the first line's; a name more than one line gives
/// added to `twice`.
fn once<'a>(
    kind: &'static str,
    entries: impl Iterator<Item = (&'a str, u32)>,
    twice: &mut Vec<Difference>,
) -> BTreeMap<String, u32> {
    let mut ids = BTreeMap::new();
    let mut lines: BTreeMap<&str, usize> = BTreeMap::new();
    for (name, id) in entries {
        *lines.entry(name).or_default() += 1;
        ids.entry(name.to_owned()).or_insert(id);
    }
    twice.extend(
        lines
            .into_iter()
            .filter(|(_, lines)| *lines > 1)
            .map(|(name, lines)| Difference::Twice {
                kind,
                name: name.to_owned(),
                lines,
            }),
    );
    ids
}

/// The ids the base fixes, each name's with what gives it: by how the base
/// was laid ([`Laid`]).
struct Fixing {
    accounts: BTreeMap<String, (u32, String)>,
    groups: BTreeMap<String, (u32, String)>,
}

impl Fixing {
    /// A base laid from Debian's packages: decision 0026's first table,
    /// base-passwd's. One laid from the line's recipes: what their
    /// sysusers.d(5) files declare, each by its recipe and file.
    fn of(base: &Laid) -> Self {
        match base {
            Laid::Debian => {
                let table = |database: Database, text: &str| {
                    database
                        .identities(text)
                        .map(|identity| {
                            let by = "base-passwd's table".to_owned();
                            (identity.name.to_owned(), (identity.id, by))
                        })
                        .collect()
                };
                Self {
                    accounts: table(Database::Passwd, atomos_config::accounts::PASSWD),
                    groups: table(Database::Group, atomos_config::accounts::GROUP),
                }
            }
            Laid::Recipes(base) => {
                let table = |names: &BTreeMap<String, Fixed>| {
                    names
                        .iter()
                        .map(|(name, fixed)| {
                            let by = format!("{}'s {}", fixed.recipe, fixed.file);
                            (name.clone(), (fixed.id, by))
                        })
                        .collect()
                };
                Self {
                    accounts: table(&base.accounts),
                    groups: table(&base.groups),
                }
            }
        }
    }
}

/// The ids the base fixes held both ways: each of its names in the image
/// has the id it gives, and no other name of the image has one of its
/// ids.
fn ids(held: &Held, fixing: &Fixing) -> Vec<Difference> {
    let mut differences = Vec::new();
    for (kind, table, names) in [
        ("account", &fixing.accounts, &held.accounts),
        ("group", &fixing.groups, &held.groups),
    ] {
        let owners: BTreeMap<u32, (&str, &str)> = table
            .iter()
            .map(|(name, (id, by))| (*id, (name.as_str(), by.as_str())))
            .collect();
        for (name, &id) in names {
            match (table.get(name), owners.get(&id)) {
                (Some((own, by)), _) if *own != id => differences.push(Difference::Renumbered {
                    kind,
                    name: name.clone(),
                    id,
                    own: *own,
                    by: by.clone(),
                }),
                (None, Some((owner, by))) => differences.push(Difference::Usurped {
                    kind,
                    name: name.clone(),
                    id,
                    owner: (*owner).to_owned(),
                    by: (*by).to_owned(),
                }),
                _ => {}
            }
        }
    }
    differences
}

/// What the configuration and the modules that ran declare: each account
/// with the module instance it is a resource of, each group alone with
/// its, and the memberships `users.groups` declares.
struct Declared {
    accounts: BTreeMap<String, String>,
    groups: BTreeMap<String, String>,
    joins: BTreeSet<(String, String)>,
}

impl Declared {
    /// The accounts `users` declares and the groups it makes for the roles
    /// ([`atomos_config::schema::roles::groups_made`]), the accounts and
    /// groups the project's own services are given
    /// ([`atomos_config::accounts::of_services`]), and those of atomos's own
    /// the image holds whose module ran.
    fn of(config: &Config, modules: &BTreeSet<&str>, held: &Held) -> Self {
        let mut accounts: BTreeMap<String, String> = config
            .users
            .iter()
            .map(|user| (user.name.value.clone(), USERS.to_owned()))
            .collect();
        // The project declares its services' as it does `users`' accounts:
        // an image that lacks one is missing it, whatever ran.
        let services = atomos_config::accounts::of_services(config);
        for name in services.accounts {
            accounts.insert(name, SERVICES_MODULE.to_owned());
        }
        let mut groups: BTreeMap<String, String> = services
            .groups
            .into_iter()
            .map(|group| (group.to_owned(), SERVICES_MODULE.to_owned()))
            .collect();
        // And each group a role names that `users` makes where a person
        // joins it, a group alone.
        for group in atomos_config::schema::roles::groups_made(config) {
            groups.insert(group.value.clone(), USERS.to_owned());
        }
        for name in held.account_names().union(&held.group_names()) {
            if let Some(own) = atomos_config::accounts::atomos(name)
                && modules.contains(own.module)
            {
                accounts.insert(name.clone(), own.module.to_owned());
            }
        }
        let joins = config
            .users
            .iter()
            .flat_map(|user| {
                user.groups
                    .iter()
                    .map(|group| (group.value.clone(), user.name.value.clone()))
            })
            .collect();
        Self {
            accounts,
            groups,
            joins,
        }
    }
}

/// The composition of the image's accounts: what its base fixes, where it
/// was laid from the line's recipes ([`recipe_base`]); its packages
/// installed, each meeting its package interface; the names Debian's
/// tables give the packages installed, each met by the package interfaces
/// of its makers; each declared account and its group, and each declared
/// group alone, a resource of its module instance that claims it.
fn composed(
    (installed, tables): (&[status::Package<'_>], &Accounts),
    base: &Laid,
    declared: &Declared,
) -> Builder {
    let mut builder = Builder::new();
    match base {
        // base-passwd's names are drawn with every other name decision
        // 0026's tables give, met by the package base-passwd installed.
        Laid::Debian => {}
        Laid::Recipes(base) => recipe_base(&mut builder, base),
    }
    let names: BTreeSet<&str> = installed.iter().map(|package| package.name).collect();
    for package in installed {
        let component = Node::Component(Component::Debian(Package {
            name: package.name.to_owned(),
            version: package.version().unwrap_or_default().to_owned(),
            architecture: package.architecture().unwrap_or_default().to_owned(),
        }));
        builder.node(component.clone());
        // A name dpkg would not write is no maker any table names, so its
        // package interface meets no account.
        let Ok(name) = PackageName::read(package.name) else {
            continue;
        };
        let interface = Node::Interface(Interface::Package(name));
        builder.node(interface.clone()).edge(
            interface,
            Relation::HasMember,
            component,
            Reason {
                derivation: Derivation::Field(Field::Package),
                evidence: String::new(),
            },
        );
    }
    // Only the names a package of this image makes: a name whose makers
    // are all absent is no part of this image's composition, and a
    // configuration may declare it (decision 0026; docs/build/accounts.md,
    // "What the check step does with them").
    let made: Vec<Interface> = tables
        .every()
        .filter(|(_, makers)| makers.iter().any(|maker| names.contains(maker.text())))
        .map(|(interface, _)| interface.clone())
        .collect();
    for interface in &made {
        tables.draw(&mut builder, interface);
    }
    for (name, module) in &declared.accounts {
        // A name the composition cannot spell is declared by nothing: held,
        // it is undeclared.
        let Ok(name) = Name::read(name) else {
            continue;
        };
        for (kind, object, interface) in [
            (
                ResourceKind::Account,
                Object::Account(name.clone()),
                Interface::Account(name.clone()),
            ),
            (
                ResourceKind::Group,
                Object::Group(name.clone()),
                Interface::Group(name.clone()),
            ),
        ] {
            resource(&mut builder, module, kind, object, interface);
        }
    }
    for (name, module) in &declared.groups {
        // As an account's: a name the composition cannot spell is declared
        // by nothing.
        let Ok(name) = Name::read(name) else {
            continue;
        };
        resource(
            &mut builder,
            module,
            ResourceKind::Group,
            Object::Group(name.clone()),
            Interface::Group(name),
        );
    }
    builder
}

/// What a base laid from the line's recipes fixes (decision 0300 amending
/// 0026): each recipe laid a package atomos builds, by its name and
/// version in the line's own grammar, which every recipe the line holds is
/// spelled in (the coordinator's ruling of 2026-12-29), meeting its
/// package interface where Debian's characters can name it; each account
/// and group its declarations fix a member of the package of the recipe
/// that declares it, by the derivation `accounts`, the declaring file its
/// evidence. A name the composition cannot spell is fixed by nothing:
/// held, it is undeclared.
fn recipe_base(builder: &mut Builder, base: &RecipeBase) {
    let package = |name: &RecipeName, version: &RecipeVersion| {
        Node::Component(Component::Local(Recipe {
            name: name.clone(),
            version: version.clone(),
        }))
    };
    for (name, version) in &base.recipes {
        let component = package(name, version);
        builder.node(component.clone());
        // A package Debian's characters cannot name -- a recipe's name of
        // one letter -- no package of Debian's can depend on.
        let Ok(name) = PackageName::read(name.text()) else {
            continue;
        };
        let interface = Node::Interface(Interface::Package(name));
        builder.node(interface.clone()).edge(
            interface,
            Relation::HasMember,
            component,
            Reason {
                derivation: Derivation::Field(Field::Package),
                evidence: String::new(),
            },
        );
    }
    for (interface, fixed) in [
        (Interface::Account as fn(Name) -> Interface, &base.accounts),
        (Interface::Group, &base.groups),
    ] {
        for (name, fixed) in fixed {
            let Ok(name) = Name::read(name) else {
                continue;
            };
            let named = Node::Interface(interface(name));
            let maker = package(&fixed.recipe, &fixed.version);
            builder.node(named.clone()).node(maker.clone()).edge(
                named,
                Relation::HasMember,
                maker,
                Reason {
                    derivation: Derivation::Accounts,
                    evidence: fixed.file.clone(),
                },
            );
        }
    }
}

/// One declared account or group: a resource of the module instance
/// `module`, which contains its object and is a member of its interface.
fn resource(
    builder: &mut Builder,
    module: &str,
    kind: ResourceKind,
    object: Object,
    interface: Interface,
) {
    let instance = Node::Intent(Intent::Module(module.to_owned()));
    let resource = Node::Component(Component::Resource(ResourceIdentity {
        kind,
        object: object.clone(),
    }));
    let object = Node::Object(object);
    let interface = Node::Interface(interface);
    let realised = || Reason {
        derivation: Derivation::Realised,
        evidence: String::new(),
    };
    builder
        .node(instance.clone())
        .node(resource.clone())
        .node(object.clone())
        .node(interface.clone())
        .edge(resource.clone(), Relation::Contains, object, realised())
        .edge(interface, Relation::HasMember, resource.clone(), realised())
        .attributes(
            resource,
            Attributes {
                provenance: vec![instance],
                ..Attributes::default()
            },
        );
}

/// The memberships the image and the configuration do not agree on: each
/// of a declared account's, or of one of atomos's own, is one
/// `users.groups` declares, and each it declares is there. A Debian
/// account's are its package's (§12a): decision 0026's tables carry no
/// memberships yet.
fn memberships(held: &Held, declared: &Declared) -> Vec<Difference> {
    let mut differences: Vec<Difference> = held
        .members
        .iter()
        .flat_map(|(group, members)| members.iter().map(move |member| (group, member)))
        .filter(|(_, member)| declared.accounts.contains_key(*member))
        .filter(|(group, member)| {
            !declared
                .joins
                .contains(&((*group).clone(), (*member).clone()))
        })
        .map(|(group, member)| Difference::UndeclaredMember {
            group: group.clone(),
            member: member.clone(),
        })
        .collect();
    differences.extend(
        declared
            .joins
            .iter()
            .filter(|(group, member)| {
                !held
                    .members
                    .get(group)
                    .is_some_and(|members| members.contains(member))
            })
            .map(|(group, member)| Difference::MissingMember {
                group: group.clone(),
                member: member.clone(),
            }),
    );
    differences
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_composition::{Accounts, Intent, Node};
    use atomos_debian::status;
    use atomos_modulekit::base::Laid;

    use super::{Declared, composed};

    /// Decision 0026's tables, as the check reads them.
    fn tables() -> Accounts {
        Accounts::read(
            atomos_config::accounts::PASSWD,
            atomos_config::accounts::GROUP,
            atomos_config::accounts::PACKAGED,
        )
        .expect("decision 0026's tables")
    }

    #[test]
    fn a_package_whose_name_debian_policy_refuses_refuses_the_composition_by_it() {
        // Technique: error guessing -- a name of one letter, which the
        // database holds and Debian Policy's grammar refuses. Oracle: the
        // composition's refusal names the component it cannot spell.
        let database = "Package: a\nStatus: install ok installed\nVersion: 1\n\
                        Architecture: amd64\n";
        let installed = status::read(database).expect("a database");
        let declared = Declared {
            accounts: BTreeMap::new(),
            groups: BTreeMap::new(),
            joins: BTreeSet::new(),
        };
        let refused = composed((&installed, &tables()), &Laid::Debian, &declared)
            .build()
            .expect_err("refused");
        assert!(
            format!("{refused:?}").contains("component:debian:a_1_amd64"),
            "{refused:?}"
        );
    }

    #[test]
    fn a_declared_name_the_composition_cannot_spell_is_declared_by_nothing() {
        // Technique: error guessing -- a name the composition's grammar
        // refuses, which no configuration's grammar lets through, as an
        // account and as a group alone. Oracle: the nodes drawn: no
        // module's instance holds it.
        let declared = Declared {
            accounts: BTreeMap::from([("-refused".to_owned(), "users".to_owned())]),
            groups: BTreeMap::from([("-refused".to_owned(), "services".to_owned())]),
            joins: BTreeSet::new(),
        };
        let composition = composed((&[], &tables()), &Laid::Debian, &declared)
            .build()
            .expect("composed");
        let graph = composition.graph();
        let nodes: Vec<&Node> = graph.nodes().map(|at| &graph[at]).collect();
        assert!(
            !nodes
                .iter()
                .any(|node| matches!(node, Node::Intent(Intent::Module(_)))),
            "{nodes:?}"
        );
    }

    /// A base laid from the line's recipes, held to what its own record
    /// says it fixes (the brief recipeaccounts; the coordinator's ruling of
    /// 2026-12-25 for foldtrain4): partitioned over how the base was laid
    /// -- the recipes, and Debian's packages for the same image -- and over
    /// the difference -- none, an account or group extra, one missing, one
    /// renumbered, and an id held by another name. Oracle throughout: the
    /// line's sysusers.d(5) files as systemd's build installed them
    /// (`tests/fixtures/systemd`), which the image's databases are written
    /// from (`crate::base`), and decision 0026's tables for Debian's.
    mod recipe_base {
        use std::collections::{BTreeMap, BTreeSet};

        use atomos_composition::{Interface, Node};
        use atomos_modulekit::base::{Fixed, Laid, RecipeBase};
        use atomos_modulekit::rootfs::Rootfs;
        use atomos_objects::{Name, RecipeName, RecipeVersion};

        use crate::base::tests::line_laid;
        use crate::derived::{Declared, Difference, RULE, Undeclared, accounts, composed};

        /// The package the line's systemd recipe is, as the composition
        /// spells it: what each name systemd's files declare is a member of.
        fn systemd() -> String {
            let recipes = atomos_base_line::recipes().expect("the line's recipes");
            let systemd = (recipes.iter())
                .find(|recipe| recipe.name.as_str() == "systemd")
                .expect("the line's systemd");
            format!("component:local:systemd@{}", systemd.version)
        }

        /// The machine `source` declares.
        fn config(source: &str) -> atomos_config::schema::Config {
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", source).expect("it reads")
        }

        /// What `image`, a machine that declares nothing and in whose build
        /// no module of atomos's ran, differs in from what `base` derives.
        fn differences(base: &Laid, image: &Rootfs) -> Vec<Difference> {
            match accounts(&config(""), &BTreeSet::new(), base, image) {
                Ok(()) => Vec::new(),
                Err(Undeclared::Differs { differences, .. }) => differences,
                Err(other) => panic!("{}", atomos_error::said(&other)),
            }
        }

        /// `image`'s file `path`, its lines changed by `edit`.
        fn edited(image: &mut Rootfs, path: &str, edit: impl FnOnce(&mut Vec<String>)) {
            let text = String::from_utf8(image.read(path).expect(path).to_vec()).expect("text");
            let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
            edit(&mut lines);
            image
                .write(path, format!("{}\n", lines.join("\n")).as_bytes(), 0o644)
                .expect("written");
        }

        /// `lines` with the line of `name` replaced by `line`.
        fn replaced(lines: &mut [String], name: &str, line: &str) {
            let at = lines
                .iter()
                .position(|held| held.starts_with(&format!("{name}:")))
                .unwrap_or_else(|| panic!("{name} is in the image"));
            line.clone_into(&mut lines[at]);
        }

        /// Requirement: the image the recipes laid is what its record
        /// fixes, and the record, not the image, chooses the table: the
        /// same image recorded as laid from Debian's packages is held to
        /// base-passwd's, which it does not meet. Technique: partition over
        /// how the base was laid. Oracle: nothing differs by the recipes'
        /// declarations; by Debian's, no package made root (nothing
        /// installed it) and base-passwd's table gives 65534 `nogroup`
        /// (decision 0026 as amended).
        #[test]
        fn a_base_laid_from_the_recipes_is_held_to_what_its_record_fixes() {
            let (image, laid) = line_laid();
            assert_eq!(differences(&laid, &image), []);
            let debian = differences(&Laid::Debian, &image);
            for wanted in [
                Difference::Undeclared {
                    kind: "account",
                    name: "root".to_owned(),
                },
                Difference::Usurped {
                    kind: "group",
                    name: "nobody".to_owned(),
                    id: 65_534,
                    owner: "nogroup".to_owned(),
                    by: "base-passwd's table".to_owned(),
                },
            ] {
                assert!(debian.contains(&wanted), "{wanted}: {debian:?}");
            }
        }

        /// Requirement: an account or a group the line's declarations do
        /// not name is refused by its name, with C-COMPOSITION-11's words
        /// and what explains it on such a base. Technique: mutation of the
        /// image -- a person's account and group added. Oracle: the
        /// declarations, which name no `mallory`.
        #[test]
        fn an_account_or_a_group_the_base_does_not_declare_is_refused() {
            let (mut image, laid) = line_laid();
            edited(&mut image, "/etc/passwd", |lines| {
                lines.push("mallory:x:1500:1500::/home/mallory:/bin/bash".to_owned());
            });
            edited(&mut image, "/etc/group", |lines| {
                lines.push("mallory:x:1500:".to_owned());
            });
            let refused = accounts(&config(""), &BTreeSet::new(), &laid, &image)
                .expect_err("mallory is nobody's");
            assert_eq!(
                refused.to_string(),
                "the finished image's accounts and groups are not what its composition derives \
                 (decision 0264's rule C-COMPOSITION-11, CONTRIBUTING §6a):\n  \
                 - the account \"mallory\" is in the image, and no package installed makes it, \
                 no `users` declares it, no service of the project's is given it and no module \
                 of atomos's that ran makes it\n  \
                 - the group \"mallory\" is in the image, and no package installed makes it, no \
                 `users` declares it, no service of the project's is given it and no module of \
                 atomos's that ran makes it\n\
                 An account or a group is the base's -- declared by a sysusers.d(5) file of a \
                 recipe the base was laid from, as decision 0300 amends decision 0026 -- one a \
                 package the image installs from Debian makes, as decision 0026's second table \
                 says, one `users` declares or makes for a role, a project's own service's or a \
                 group atomos gives the devices one is granted, or one of atomos's own its module \
                 makes, and a membership one `users.groups` declares: the base's /etc/passwd and \
                 /etc/group are written from its declarations alone, so a name of the base that is \
                 missing or has another id was changed after the base was laid, and a name nothing \
                 declares was made by a later step; one of atomos's own is listed in \
                 atomos_config::accounts with its module. Each name is one line, and the base's \
                 names keep the ids their declarations give them, which no other name holds"
            );
            assert_eq!((refused.rule(), refused.class()), (RULE, "P"));
        }

        /// Requirement: an account or a group the line's declarations name
        /// and the image lacks is missed by its name, with the recipe that
        /// declares it. Technique: mutation of the image -- the resolver's
        /// account and the group `kvm` taken out. Oracle: systemd's
        /// `systemd-resolve.conf` and `basic.conf`, the systemd recipe's
        /// outputs.
        #[test]
        fn an_account_or_a_group_the_base_declares_and_the_image_lacks_is_missed() {
            let (mut image, laid) = line_laid();
            edited(&mut image, "/etc/passwd", |lines| {
                lines.retain(|line| !line.starts_with("systemd-resolve:"));
            });
            edited(&mut image, "/etc/group", |lines| {
                lines.retain(|line| !line.starts_with("kvm:"));
            });
            assert_eq!(
                differences(&laid, &image),
                [
                    Difference::Missing {
                        kind: "account",
                        name: "systemd-resolve".to_owned(),
                        by: systemd(),
                    },
                    Difference::Missing {
                        kind: "group",
                        name: "kvm".to_owned(),
                        by: systemd(),
                    },
                ]
            );
        }

        /// Requirement: each name the line's declarations fix keeps its id,
        /// and no other name holds one: a renumbered one and a usurper are
        /// refused, naming the declaration that gives the id. Technique:
        /// mutation of the image -- `kvm` moved from 18 to 99, the
        /// resolver's account from 127 to 900, and a declared person given
        /// the resolver's 127. Oracle: `basic.conf`'s `g kvm 18` and
        /// `systemd-resolve.conf`'s `u! systemd-resolve 127`.
        #[test]
        fn a_name_the_base_fixes_keeps_its_id_and_no_other_name_holds_one() {
            let (mut image, laid) = line_laid();
            edited(&mut image, "/etc/passwd", |lines| {
                replaced(
                    lines,
                    "systemd-resolve",
                    "systemd-resolve:x:900:127:systemd Resolver:/:/usr/sbin/nologin",
                );
                lines.push("ada:x:127:40000:ada:/home/ada:/bin/bash".to_owned());
            });
            edited(&mut image, "/etc/group", |lines| {
                replaced(lines, "kvm", "kvm:x:99:");
                lines.push("ada:x:40000:".to_owned());
            });
            let machine = "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\n";
            let Err(Undeclared::Differs { differences, .. }) =
                accounts(&config(machine), &BTreeSet::new(), &laid, &image)
            else {
                panic!("renumbered");
            };
            let resolver = "systemd's /usr/lib/sysusers.d/systemd-resolve.conf";
            assert_eq!(
                differences,
                [
                    Difference::Renumbered {
                        kind: "account",
                        name: "systemd-resolve".to_owned(),
                        id: 900,
                        own: 127,
                        by: resolver.to_owned(),
                    },
                    Difference::Renumbered {
                        kind: "group",
                        name: "kvm".to_owned(),
                        id: 99,
                        own: 18,
                        by: "systemd's /usr/lib/sysusers.d/basic.conf".to_owned(),
                    },
                    Difference::Usurped {
                        kind: "account",
                        name: "ada".to_owned(),
                        id: 127,
                        owner: "systemd-resolve".to_owned(),
                        by: resolver.to_owned(),
                    },
                ]
            );
            assert_eq!(
                differences[1].to_string(),
                "the group \"kvm\" has the id 99, and systemd's /usr/lib/sysusers.d/basic.conf \
                 gives it 18"
            );
            assert_eq!(
                differences[2].to_string(),
                "the account \"ada\" has the id 127, which systemd's \
                 /usr/lib/sysusers.d/systemd-resolve.conf gives \"systemd-resolve\""
            );
        }

        /// Requirement: a package laid from Debian on top of a base laid
        /// from the recipes keeps its package interface's names, so that
        /// nothing is skipped (the ruling), and base-passwd's names are no
        /// part of such an image. Technique: state transition -- chrony
        /// installed, its account and group absent, then present. Oracle:
        /// decision 0026's second table, which gives `_chrony`, an account
        /// and a group, to chrony.
        #[test]
        fn a_package_laid_from_debian_on_the_base_keeps_its_names() {
            let (mut image, laid) = line_laid();
            image
                .write(
                    atomos_debian::status::PATH,
                    b"Package: chrony\nStatus: install ok installed\nVersion: 4.6.1-3\n\
                      Architecture: amd64\n",
                    0o644,
                )
                .expect("written");
            let chrony = |kind| Difference::Missing {
                kind,
                name: "_chrony".to_owned(),
                by: "interface:package:chrony".to_owned(),
            };
            assert_eq!(
                differences(&laid, &image),
                [chrony("account"), chrony("group")]
            );
            edited(&mut image, "/etc/passwd", |lines| {
                lines.push("_chrony:x:101:102::/var/lib/chrony:/usr/sbin/nologin".to_owned());
            });
            edited(&mut image, "/etc/group", |lines| {
                lines.push("_chrony:x:102:".to_owned());
            });
            assert_eq!(differences(&laid, &image), []);
        }

        /// Requirement: an account or a group the base fixes is the
        /// base's, so that a module declaring it is refused by decision
        /// 0264's rule C-COMPOSITION-8, naming the recipe's package, as one
        /// Debian makes is (the review of recipeaccounts, finding 4).
        /// Technique: error guessing -- a person named as one of the base's
        /// groups, and as one of its accounts. Oracle: `basic.conf`'s `g kvm
        /// 18` and `systemd-resolve.conf`'s `u! systemd-resolve 127`.
        #[test]
        fn a_declared_account_or_group_the_base_fixes_is_refused_by_its_rule() {
            let (image, laid) = line_laid();
            for (name, object) in [
                (
                    "kvm",
                    "component:resource:group:group:kvm declares object:group:kvm",
                ),
                (
                    "systemd-resolve",
                    "component:resource:account:account:systemd-resolve declares \
                     object:account:systemd-resolve",
                ),
            ] {
                let machine = format!("users:\n  - name: {name}\n    service: true\n");
                let refused = accounts(&config(&machine), &BTreeSet::new(), &laid, &image)
                    .expect_err("a second of the base's names");
                assert_eq!((refused.rule(), refused.class()), ("C-COMPOSITION-8", "C"));
                let said = atomos_error::said(&refused);
                let wanted = format!(
                    "{object}, which {} makes: a module needs it instead",
                    systemd()
                );
                assert!(said.contains(&wanted), "{said}");
            }
        }

        /// The record of a base laid from `recipes`, each with its version,
        /// that fixes the account `account` and the group `tty`, each
        /// declared by the first recipe's `basic.conf`.
        fn record(recipes: &[(&str, &str)], account: &str) -> Laid {
            let name = |text: &str| RecipeName::read(text).expect("a recipe's name");
            let version = |text: &str| RecipeVersion::read(text).expect("a recipe's version");
            let (first, its) = recipes[0];
            let fixed = || Fixed {
                id: 5,
                recipe: name(first),
                version: version(its),
                file: "/usr/lib/sysusers.d/basic.conf".to_owned(),
            };
            Laid::Recipes(RecipeBase {
                recipes: recipes
                    .iter()
                    .map(|(recipe, its)| (name(recipe), version(its)))
                    .collect(),
                accounts: BTreeMap::from([(account.to_owned(), fixed())]),
                groups: BTreeMap::from([("tty".to_owned(), fixed())]),
            })
        }
        /// What `base` composes to, with nothing installed or declared.
        fn composed_of(
            base: &Laid,
        ) -> Result<atomos_composition::Composition, atomos_composition::Error> {
            let declared = Declared {
                accounts: BTreeMap::new(),
                groups: BTreeMap::new(),
                joins: BTreeSet::new(),
            };
            composed((&[], &super::tables()), base, &declared).build()
        }

        /// Requirement: a name of the record the composition cannot spell
        /// is fixed by nothing, so that an image holding it is refused for
        /// it rather than passed. Technique: error guessing -- an account's
        /// name beginning with a hyphen, beside a group the composition
        /// spells. Oracle: the nodes drawn: the group's interface, and no
        /// account's.
        #[test]
        fn a_name_the_composition_cannot_spell_is_fixed_by_nothing() {
            let composition =
                composed_of(&record(&[("systemd", "263")], "-refused")).expect("composed");
            let graph = composition.graph();
            let nodes: BTreeSet<String> = graph
                .nodes()
                .filter(|at| matches!(graph[*at], Node::Interface(_)))
                .map(|at| graph[at].to_string())
                .collect();
            assert_eq!(
                nodes,
                BTreeSet::from([
                    "interface:group:tty".to_owned(),
                    "interface:package:systemd".to_owned()
                ]),
            );
        }

        /// Requirement: the composition spells every recipe the line can
        /// hold, so that each name its declarations fix is met by the
        /// recipe's package, whatever the recipe's name and version (the
        /// coordinator's ruling of 2026-12-29 on the review of
        /// recipeaccounts, 1 (a)). Technique: boundary value analysis over
        /// the line's grammar where Debian Policy's differs -- a name of
        /// one letter, which no package interface can name; a version
        /// with an underscore; one that begins with a letter. Oracle: the
        /// names met, and each a member of the recipe's package.
        #[test]
        fn every_recipe_the_line_can_hold_meets_the_names_it_fixes() {
            for (name, version) in [("a", "v2_1"), ("systemd", "1_2"), ("systemd", "v263")] {
                let composition = composed_of(&record(&[(name, version)], "root"))
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let met: BTreeSet<String> = (composition.met().into_iter())
                    .filter(|interface| {
                        matches!(interface, Interface::Account(_) | Interface::Group(_))
                    })
                    .map(|interface| Node::Interface(interface.clone()).to_string())
                    .collect();
                assert_eq!(
                    met,
                    BTreeSet::from([
                        "interface:account:root".to_owned(),
                        "interface:group:tty".to_owned()
                    ]),
                    "{name}@{version}"
                );
                let graph = composition.graph();
                let root = Node::Interface(Interface::Account(Name::read("root").expect("a name")));
                let members: Vec<String> = graph
                    .dependencies(graph.node(&root).expect("drawn"))
                    .map(|step| step.to.to_string())
                    .collect();
                assert_eq!(members, [format!("component:local:{name}@{version}")]);
            }
        }
    }
}

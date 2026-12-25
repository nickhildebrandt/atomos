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
//! - **Debian's**, by decision 0026's tables as the derivation `accounts`
//!   ([`atomos_composition::Accounts`]): base-passwd's, and each one a
//!   package installed in the image makes, by the package interface that
//!   package meets. A name one of whose makers is installed is in the
//!   image, and one none of whose makers is installed is not: a package
//!   whose scripts made a name its row does not give, or a row the release
//!   changed, is found here rather than carried.
//! - **The configuration's**: each account `users` declares and the group
//!   of its own name, each a resource of the module instance `users`; and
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
//! **Each name once, and base-passwd's ids its own.** A name two lines of
//! either file give is refused, whatever the lines say: the C library
//! answers the first, and a tool the last. Each account and group of
//! decision 0026's first table -- base-passwd's, with its ids -- has the
//! id the table gives it, and no other name has one of those ids: an
//! account of uid 0 under a declared name is a second root, whatever its
//! name. A line that is no entry of its file is refused with its number,
//! for the C library reads past it and a name in it would be one nobody
//! sees here.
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
    Reason, ResourceIdentity, ResourceKind,
};
use atomos_config::accounts::SERVICES_MODULE;
use atomos_config::schema::Config;
use atomos_debian::status;
use atomos_graph::Relation;
use atomos_modulekit::rootfs::Rootfs;
use atomos_objects::{Name, Object, PackageName};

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
         (decision 0264's rule {RULE}, CONTRIBUTING §6a):\n{}\nAn account or a group is Debian's -- \
         base-passwd's, or made by a package the image installs, as decision 0026's tables \
         say -- one `users` declares, a project's own service's or a group atomos gives the \
         devices one is granted, or one of atomos's own its module makes, and a membership one \
         `users.groups` declares: a package whose scripts make one its row does \
         not give is reported to atomos, so that the tables are written again from the \
         release; one of atomos's own is listed in atomos_config::accounts with its module. \
         Each name is one line, and base-passwd's names keep the ids decision 0026's first \
         table gives them, which no other name holds",
        lines(differences)
    )]
    Differs {
        /// Each difference, a line.
        differences: Vec<Difference>,
    },
}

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
    /// A name of decision 0026's first table with another id than the
    /// table gives it.
    Renumbered {
        /// `account` or `group`.
        kind: &'static str,
        /// Its name.
        name: String,
        /// The id the image gives it.
        id: u32,
        /// The id the table gives it.
        own: u32,
    },
    /// A name that holds an id decision 0026's first table gives another.
    Usurped {
        /// `account` or `group`.
        kind: &'static str,
        /// Its name.
        name: String,
        /// The id.
        id: u32,
        /// The name the table gives the id.
        owner: String,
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
            } => write!(
                formatter,
                "the {kind} {name:?} has the id {id}, and base-passwd's table gives it {own}"
            ),
            Self::Usurped {
                kind,
                name,
                id,
                owner,
            } => write!(
                formatter,
                "the {kind} {name:?} has the id {id}, which base-passwd's table gives {owner:?}"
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
/// where `modules` are the modules that ran in its build.
///
/// # Errors
///
/// [`Undeclared`]: the tables unreadable, the composition refused, or each
/// difference between the image and the composition.
pub fn accounts(
    config: &Config,
    modules: &BTreeSet<&str>,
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
    let composition = composed(&installed, &tables, &declared)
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
    differences.extend(ids(&held));
    if differences.is_empty() {
        return Ok(());
    }
    differences.sort();
    Err(Undeclared::Differs { differences })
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

/// The ids of decision 0026's first table held both ways: each of its
/// names in the image has the id it gives, and no other name of the image
/// has one of its ids.
fn ids(held: &Held) -> Vec<Difference> {
    let mut differences = Vec::new();
    for (kind, database, table, names) in [
        (
            "account",
            Database::Passwd,
            atomos_config::accounts::PASSWD,
            &held.accounts,
        ),
        (
            "group",
            Database::Group,
            atomos_config::accounts::GROUP,
            &held.groups,
        ),
    ] {
        let owners: BTreeMap<u32, &str> = database
            .identities(table)
            .map(|identity| (identity.id, identity.name))
            .collect();
        let own: BTreeMap<&str, u32> = database
            .identities(table)
            .map(|identity| (identity.name, identity.id))
            .collect();
        for (name, &id) in names {
            match (own.get(name.as_str()), owners.get(&id)) {
                (Some(&own), _) if own != id => differences.push(Difference::Renumbered {
                    kind,
                    name: name.clone(),
                    id,
                    own,
                }),
                (None, Some(owner)) => differences.push(Difference::Usurped {
                    kind,
                    name: name.clone(),
                    id,
                    owner: (*owner).to_owned(),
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
    /// The accounts `users` declares, the accounts and groups the project's
    /// own services are given ([`atomos_config::accounts::of_services`]),
    /// and those of atomos's own the image holds whose module ran.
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
        let groups = services
            .groups
            .into_iter()
            .map(|group| (group.to_owned(), SERVICES_MODULE.to_owned()))
            .collect();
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

/// The composition of the image's accounts: its packages installed, each
/// meeting its package interface; the names Debian's tables give the
/// packages installed, each met by the package interfaces of its makers;
/// each declared account and its group, and each declared group alone, a
/// resource of its module instance that claims it.
fn composed(installed: &[status::Package<'_>], tables: &Accounts, declared: &Declared) -> Builder {
    let mut builder = Builder::new();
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
        let refused = composed(&installed, &tables(), &declared)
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
        let composition = composed(&[], &tables(), &declared)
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
}

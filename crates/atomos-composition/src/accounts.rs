// SPDX-License-Identifier: Apache-2.0

//! The accounts and groups Debian makes, read from decision 0026's tables,
//! as the derivation `accounts` of decision 0264's grammar.
//!
//! Decision 0026 keeps them in two places, and they are the one list:
//!
//! - base-passwd's `passwd.master` and `group.master`, the accounts and
//!   groups every Debian system has, which the package `base-passwd`
//!   provides;
//! - `package-accounts.tab`, every account and group a package of the
//!   release creates when it is installed (its maintainer scripts, its
//!   `sysusers.d`), with the packages that create it.
//!
//! Each name is an interface -- `interface:account:<name>`,
//! `interface:group:<name>` -- whose members are the packages that make it,
//! each by its package interface (`interface:package:<name>`): the tables
//! name packages, not versions, and a package interface is met by the
//! package installed. Several packages that create one name are several
//! members of one interface, of which one meets it.
//!
//! A module that needs such an account or group states a need on it; a
//! module that declares a resource for one is refused (C-COMPOSITION-8,
//! [`crate::Error::Debian`]), so that no second list of them exists. How a
//! module may change an account Debian makes is left open (decision 0264,
//! "Left").
//!
//! The tables are atomos-config's data, where decision 0026 keeps them; the
//! caller hands their texts to [`Accounts::read`], as this crate reads no
//! file.

use std::collections::{BTreeMap, BTreeSet};

use atomos_graph::Relation;

use crate::node::{Interface, Node};
use crate::reason::{Derivation, Reason};
use crate::record::Builder;

/// The package base-passwd's tables are provided by.
const BASE_PASSWD: &str = "base-passwd";

/// The accounts and groups Debian makes, each with the packages that make
/// it and the table that says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accounts {
    made: BTreeMap<Interface, (&'static str, BTreeSet<String>)>,
}

/// Why decision 0026's tables cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line} of {table} cannot be read: {why}")]
pub struct NoAccounts {
    /// The table.
    pub table: &'static str,
    /// The line, from 1.
    pub line: usize,
    /// What is wrong with it.
    pub why: &'static str,
}

impl Accounts {
    /// Decision 0026's tables, from their texts: `passwd.master`,
    /// `group.master` and `package-accounts.tab`.
    ///
    /// # Errors
    ///
    /// [`NoAccounts`] for a line that is not of its table's form, a name or
    /// a package that has no text of its own as an interface, or a name
    /// given twice.
    pub fn read(passwd: &str, group: &str, packaged: &str) -> Result<Self, NoAccounts> {
        let mut accounts = Self {
            made: BTreeMap::new(),
        };
        for (table, text, fields, interface) in [
            (
                "passwd.master",
                passwd,
                7,
                Interface::Account as fn(String) -> Interface,
            ),
            ("group.master", group, 4, Interface::Group),
        ] {
            for (at, line) in text.lines().enumerate() {
                let refused = |why| NoAccounts {
                    table,
                    line: at + 1,
                    why,
                };
                let name = line.split(':').next().unwrap_or_default();
                if line.split(':').count() != fields {
                    return Err(refused("it is not a line of base-passwd's form"));
                }
                accounts.add(interface(name.to_owned()), (table, at + 1), [BASE_PASSWD])?;
            }
        }
        let table = "package-accounts.tab";
        for (at, line) in packaged.lines().enumerate() {
            let refused = |why| NoAccounts {
                table,
                line: at + 1,
                why,
            };
            if line.starts_with('#') {
                continue;
            }
            let mut fields = line.split('\t');
            let (Some(name), Some(kinds), Some(makers), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(refused("it is not <name>\\t<kinds>\\t<packages>"));
            };
            let kinds: Vec<&str> = kinds.split(' ').collect();
            if !matches!(kinds[..], ["user" | "group"] | ["user", "group"]) {
                return Err(refused("its kinds are not \"user\", \"group\" or both"));
            }
            for kind in kinds {
                let interface = if kind == "user" {
                    Interface::Account(name.to_owned())
                } else {
                    Interface::Group(name.to_owned())
                };
                accounts.add(interface, (table, at + 1), makers.split(','))?;
            }
        }
        Ok(accounts)
    }

    /// Every account and group Debian makes, in their order, with the
    /// packages that make it.
    pub fn every(&self) -> impl Iterator<Item = (&Interface, &BTreeSet<String>)> {
        self.made
            .iter()
            .map(|(interface, (_, packages))| (interface, packages))
    }

    /// Draws an account or a group into a builder, if Debian makes it: the
    /// interface, each package interface that makes it, and the edges
    /// between them, each with its table as its evidence. Whoever builds a
    /// composition draws every account and group it names.
    ///
    /// Returns whether Debian makes it.
    pub fn draw(&self, builder: &mut Builder, interface: &Interface) -> bool {
        let Some((table, packages)) = self.made.get(interface) else {
            return false;
        };
        let named = Node::Interface(interface.clone());
        builder.node(named.clone());
        for package in packages {
            let package = Node::Interface(Interface::Package(package.clone()));
            builder.node(package.clone()).edge(
                named.clone(),
                Relation::HasMember,
                package,
                Reason {
                    derivation: Derivation::Accounts,
                    evidence: (*table).to_owned(),
                },
            );
        }
        true
    }

    /// One name of a table, made by these packages, from this line of the
    /// table.
    fn add<'p>(
        &mut self,
        interface: Interface,
        (table, line): (&'static str, usize),
        packages: impl IntoIterator<Item = &'p str>,
    ) -> Result<(), NoAccounts> {
        let refused = |why| NoAccounts { table, line, why };
        let mut made = BTreeSet::new();
        for package in packages {
            if !spelled(&Interface::Package(package.to_owned())) {
                return Err(refused("a name or a package has no text of its own"));
            }
            made.insert(package.to_owned());
        }
        if !spelled(&interface) {
            return Err(refused("a name or a package has no text of its own"));
        }
        if self.made.contains_key(&interface) {
            return Err(refused("its name is given before"));
        }
        self.made.insert(interface, (table, made));
        Ok(())
    }
}

/// Whether an interface's text reads back as itself.
fn spelled(interface: &Interface) -> bool {
    let node = Node::Interface(interface.clone());
    Node::read(&node.to_string()).is_ok_and(|read| read == node)
}

#[cfg(test)]
mod tests {
    use super::{Accounts, NoAccounts};
    use crate::node::{Interface, Node};
    use crate::record::Builder;

    const PASSWD: &str =
        "root:*:0:0:root:/root:/bin/bash\n_apt:*:42:65534::/nonexistent:/usr/sbin/nologin\n";
    const GROUP: &str = "root:*:0:\naudio:*:29:\n";
    const PACKAGED: &str = "# release trixie\n# name\tkind\tpackages\n\
        Debian-exim\tuser group\texim4-base,exim4-config\n\
        _chrony\tuser\tchrony\nrender\tgroup\tudev\n";

    fn read(passwd: &str, group: &str, packaged: &str) -> Result<Accounts, NoAccounts> {
        Accounts::read(passwd, group, packaged)
    }

    #[test]
    fn each_name_is_made_by_its_packages_by_its_table() {
        let accounts = read(PASSWD, GROUP, PACKAGED)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let every: Vec<String> = accounts
            .every()
            .map(|(interface, packages)| {
                let packages: Vec<&str> = packages.iter().map(String::as_str).collect();
                format!(
                    "{} {}",
                    Node::Interface(interface.clone()),
                    packages.join(",")
                )
            })
            .collect();
        assert_eq!(
            every,
            [
                "interface:account:Debian-exim exim4-base,exim4-config",
                "interface:account:_apt base-passwd",
                "interface:account:_chrony chrony",
                "interface:account:root base-passwd",
                "interface:group:Debian-exim exim4-base,exim4-config",
                "interface:group:audio base-passwd",
                "interface:group:render udev",
                "interface:group:root base-passwd",
            ]
        );
        let mut builder = Builder::new();
        assert!(accounts.draw(&mut builder, &Interface::Group("Debian-exim".to_owned())));
        assert!(!accounts.draw(&mut builder, &Interface::Group("_chrony".to_owned())));
        let text = builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .canonical();
        assert!(
            text.contains("accounts: package-accounts.tab"),
            "the table is the evidence:\n{text}"
        );
    }

    #[test]
    fn a_table_not_of_its_form_is_refused_naming_its_line() {
        for (passwd, group, packaged, table, line, why) in [
            (
                "root:*:0:0:root:/root\n",
                GROUP,
                PACKAGED,
                "passwd.master",
                1,
                "it is not a line of base-passwd's form",
            ),
            (
                PASSWD,
                "root:*:0:\naudio:*:29\n",
                PACKAGED,
                "group.master",
                2,
                "it is not a line of base-passwd's form",
            ),
            (
                PASSWD,
                "root:*:0:\nro\u{7}ot:*:0:\n",
                PACKAGED,
                "group.master",
                2,
                "a name or a package has no text of its own",
            ),
            (
                PASSWD,
                "root:*:0:\nroot:*:1:\n",
                PACKAGED,
                "group.master",
                2,
                "its name is given before",
            ),
            (
                PASSWD,
                GROUP,
                "x\tuser\n",
                "package-accounts.tab",
                1,
                "it is not <name>\\t<kinds>\\t<packages>",
            ),
            (
                PASSWD,
                GROUP,
                "x\tuser\ta\tb\n",
                "package-accounts.tab",
                1,
                "it is not <name>\\t<kinds>\\t<packages>",
            ),
            (
                PASSWD,
                GROUP,
                "x\tgroup user\tab\n",
                "package-accounts.tab",
                1,
                "its kinds are not \"user\", \"group\" or both",
            ),
            (
                PASSWD,
                GROUP,
                "x\tuser\tA\n",
                "package-accounts.tab",
                1,
                "a name or a package has no text of its own",
            ),
            (
                PASSWD,
                GROUP,
                "x\tuser\tab,\n",
                "package-accounts.tab",
                1,
                "a name or a package has no text of its own",
            ),
            (
                PASSWD,
                GROUP,
                "# x\nroot\tuser\tab\n",
                "package-accounts.tab",
                2,
                "its name is given before",
            ),
        ] {
            assert_eq!(
                read(passwd, group, packaged),
                Err(NoAccounts { table, line, why }),
                "{table}"
            );
        }
        assert_eq!(
            read("x\n", GROUP, PACKAGED).map_err(|error| error.to_string()),
            Err(
                "line 1 of passwd.master cannot be read: it is not a line of base-passwd's form"
                    .to_owned()
            )
        );
    }
}

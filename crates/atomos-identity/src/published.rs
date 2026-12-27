// SPDX-License-Identifier: Apache-2.0

//! What the published configuration gives the directory: the role catalogue
//! and the names the project's images use for their accounts and groups and
//! run their services as.
//!
//! Rights arise only in configuration (Q-356): a role is the configuration's
//! (roadmap M3.34's `roles`), read by Identity and never written there, so
//! the directory assigns only the roles its [`Catalogue`] holds. The names a
//! person or a group may not take are the images' own: each image's build
//! record lists every account and group its `/etc/passwd` and `/etc/group`
//! define and every user of the moment (`DynamicUser=yes`) a service of it
//! runs as, which no database lists (`accounts.passwd`, `accounts.group`,
//! `accounts.dynamic`; REQ-BUILD-716), and [`SystemAccounts`] is the union
//! of all three over the project's images, never a list kept by hand.

use std::collections::BTreeSet;

use atomos_config::schema::roles::Role;

use crate::names::{AccountName, Malformed, RoleName};

/// The roles the published configuration defines.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Catalogue(BTreeSet<RoleName>);

impl Catalogue {
    /// The catalogue of these roles.
    #[must_use]
    pub fn new(roles: impl IntoIterator<Item = RoleName>) -> Self {
        Self(roles.into_iter().collect())
    }

    /// The catalogue of the roles a project's file declares (roadmap M3.34),
    /// each name read again by the grammar of names.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a role whose name is none: a `Role` the
    /// configuration's reader did not check.
    pub fn of(roles: &[Role]) -> Result<Self, Malformed> {
        roles
            .iter()
            .map(|role| role.name.value.parse())
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// Whether it defines the role.
    #[must_use]
    pub fn contains(&self, role: &RoleName) -> bool {
        self.0.contains(role)
    }

    /// Its roles, in name order.
    pub fn roles(&self) -> impl Iterator<Item = &RoleName> {
        self.0.iter()
    }
}

/// The names the project's images use for an account or a group, in lower
/// case: Debian's `Debian-exim` and a person `debian-exim` would be two
/// names to the kernel and one to whoever reads them, so the directory
/// takes neither spelling for a person or a group (REQ-IDENTITY-313).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SystemAccounts(BTreeSet<String>);

impl SystemAccounts {
    /// The names of these accounts and groups, as the images' records list
    /// them, across every image of the project.
    #[must_use]
    pub fn new<T: AsRef<str>>(names: impl IntoIterator<Item = T>) -> Self {
        Self(
            names
                .into_iter()
                .map(|name| name.as_ref().to_ascii_lowercase())
                .collect(),
        )
    }

    /// Whether an image uses the name, in any case.
    #[must_use]
    pub fn contains(&self, name: &AccountName) -> bool {
        self.0.contains(name.text())
    }

    /// The names, in lower case and in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }
}

/// The part of the published configuration the directory holds itself to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Published {
    /// The roles it defines.
    pub catalogue: Catalogue,
    /// The names its images use for accounts and groups.
    pub accounts: SystemAccounts,
}

#[cfg(test)]
mod tests {
    use super::{Catalogue, SystemAccounts};
    use crate::names::{AccountName, RoleName};

    fn role(text: &str) -> RoleName {
        text.parse().unwrap()
    }

    /// Verifies: REQ-IDENTITY-315. Technique: partition. Oracle: specification.
    #[test]
    fn a_catalogue_holds_its_roles_once_each_in_name_order() {
        let catalogue = Catalogue::new([role("printing"), role("household"), role("printing")]);
        assert!(catalogue.contains(&role("household")));
        assert!(!catalogue.contains(&role("diagnostics-readers")));
        let roles: Vec<&str> = catalogue.roles().map(RoleName::text).collect();
        assert_eq!(roles, ["household", "printing"]);
    }

    /// Verifies: REQ-IDENTITY-315. Technique: partition. Oracle: specification.
    #[test]
    fn a_catalogue_is_read_from_the_roles_a_project_s_file_declares() {
        let file = "roles:\n  - name: household\n  - name: printing\n    description: Who may \
                    print\nname: gw\nmachines:\n  - name: gw\n    instances: one\n";
        let project = atomos_config::project::read("atomos.project.yaml", file);
        let roles = &project.expect("the project reads").roles;
        let catalogue = Catalogue::of(roles).unwrap();
        let read: Vec<&str> = catalogue.roles().map(RoleName::text).collect();
        assert_eq!(read, ["household", "printing"]);
    }

    /// Verifies: REQ-IDENTITY-313. Technique: boundary. Oracle: specification.
    #[test]
    fn a_system_account_s_name_is_matched_in_another_case() {
        let accounts = SystemAccounts::new(["root", "Debian-exim", "_apt"]);
        let name = |text: &str| text.parse::<AccountName>().unwrap();
        assert!(accounts.contains(&name("root")));
        assert!(accounts.contains(&name("debian-exim")));
        assert!(!accounts.contains(&name("ada")));
        assert_eq!(
            accounts.names().collect::<Vec<_>>(),
            ["_apt", "debian-exim", "root"]
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The name of a machine of the project: identity, and nothing else.
//!
//! A machine's name, a class's name and with it the image's name are free
//! text the project chooses -- `gw01`, `files`, `laptop`, `desk` -- and atomos
//! reads nothing from them (the owner, D-20261223-0828 and Q-465: whether a
//! machine is a server or a desktop, and where it stands, cannot be known;
//! what atomos decides by is what the configuration says it contains). So a
//! [`MachineName`] offers what an identity needs -- equality, order, a hash,
//! being shown, a file's or directory's name -- and no view of its text a
//! branch could inspect: there is no `contains`, no `starts_with`, no `&str`
//! to call them on. The one use that needs the text itself has its own
//! method with its reason ([`MachineName::host_name`]).

use std::fmt;
use std::path::Path;

use serde::Deserialize;

/// The name a machine of the project is known and referred to by.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, Deserialize)]
#[serde(transparent)]
pub struct MachineName(String);

impl MachineName {
    /// The name, as the project writes it.
    #[must_use]
    pub const fn new(name: String) -> Self {
        Self(name)
    }

    /// The host name a single machine is given (Q-273): its name in the
    /// project is its host name, so `/etc/hostname`, the resolver's records
    /// and the claims take this text as it is. It is the one sanctioned use
    /// of the text, and the reason this method exists; nothing reads what
    /// the name says.
    #[must_use]
    pub fn host_name(&self) -> &str {
        &self.0
    }

    /// The text another field of the project names this machine by -- a
    /// placement's `machines`, a cluster's members, a workload's name,
    /// which may be no machine's -- to be compared with it, or said in a
    /// finding as it is written: equal or not, and nothing more. Nothing
    /// reads what it says.
    #[must_use]
    pub fn as_reference(&self) -> &str {
        &self.0
    }

    /// The name as one component of a path: the machine's file
    /// (`<name>.atomos.yaml`), its build's and its image's directories.
    #[must_use]
    pub fn path_component(&self) -> &Path {
        Path::new(&self.0)
    }
}

impl fmt::Display for MachineName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Quoted, as its text is: a refusal that names a machine (`"lan" names a
/// machine and a network`) reads the same whatever type holds the name.
impl fmt::Debug for MachineName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

impl PartialEq<str> for MachineName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for MachineName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for MachineName {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

/// A reference to a machine, written where another field names one (a
/// link's end, a backup's hub), is the same name: equal or not, and
/// nothing more.
impl PartialEq<MachineName> for String {
    fn eq(&self, other: &MachineName) -> bool {
        *self == other.0
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    use super::MachineName;

    #[test]
    fn a_name_is_equal_to_itself_and_to_its_text_and_to_nothing_else() {
        let files = MachineName::new("files".to_owned());
        assert_eq!(files, MachineName::new("files".to_owned()));
        assert_eq!(files, "files");
        assert_eq!(files, *"files");
        assert_eq!(files, "files".to_owned());
        assert_eq!("files".to_owned(), files);
        assert_ne!("desk".to_owned(), files);
        assert_ne!(files, MachineName::new("desk".to_owned()));
    }

    #[test]
    fn names_order_as_their_text_does() {
        let names: BTreeSet<_> = ["gw01", "desk", "files"]
            .into_iter()
            .map(|name| MachineName::new(name.to_owned()))
            .collect();
        let shown: Vec<_> = names.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["desk", "files", "gw01"]);
    }

    #[test]
    fn the_host_name_and_the_path_component_are_the_name_as_written() {
        let name = MachineName::new("gw01".to_owned());
        assert_eq!(name.host_name(), "gw01");
        assert_eq!(
            Path::new("/srv/out").join(name.path_component()),
            PathBuf::from("/srv/out/gw01")
        );
        assert_eq!(format!("{name}.atomos.yaml"), "gw01.atomos.yaml");
    }

    #[test]
    fn a_name_is_debugged_quoted_as_its_text_is() {
        let name = MachineName::new("lan".to_owned());
        assert_eq!(
            format!("{name:?} names a machine"),
            "\"lan\" names a machine"
        );
    }

    #[test]
    fn a_name_is_read_as_the_text_written() {
        let read: MachineName = atomos_yaml::read("files").expect("a name");
        assert_eq!(read, MachineName::new("files".to_owned()));
    }
}

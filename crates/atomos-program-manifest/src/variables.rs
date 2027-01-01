// SPDX-License-Identifier: Apache-2.0

//! The names of the variables a unit's processes are started with
//! (`Environment=`), in a unit and in a drop-in alike: a [`Variable`],
//! which only its constructor makes, and which refuses at construction what
//! no unit of atomos's may set.
//!
//! **Not a name systemd sets.** A name of letters, digits and `_`, not
//! starting with a digit (`systemd.exec(5)`): anything else systemd ignores
//! with a warning nobody reads at boot, and the program starts without it.
//!
//! **A variable that hands OpenSSL another policy than the machine's**
//! ([`BYPASSING`], the cryptography standard's section 3.5 and its refusals
//! of 5.2): `OPENSSL_CONF` names another configuration file than the
//! machine's `openssl.cnf`, which holds every program on the machine that
//! speaks TLS through OpenSSL to the standard's version, suites and groups
//! (`atomos_modules::openssl`); `OPENSSL_MODULES` and `OPENSSL_ENGINES` name other
//! directories OpenSSL loads providers and engines from -- code run inside
//! the program, which decides what its cryptography is. A program whose TLS
//! must differ says so in its own configuration or code, where it is read
//! and held, never by swapping the machine's policy out under it.
//!
//! The constructor is a `const fn`: a module names its variables as
//! constants, so that a name it may not set fails the build of atomos itself
//! rather than an image.

use std::borrow::Borrow;
use std::fmt;

/// The variables that would hand OpenSSL another policy than the
/// machine's, as OpenSSL reads them (`openssl-env(7ossl)`): its
/// configuration file, its directory of providers and its directory of
/// engines.
pub const BYPASSING: [&str; 3] = ["OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES"];

/// The name of a variable a unit's processes are started with: one systemd
/// sets, and not one of [`BYPASSING`].
///
/// A module names its variables as constants, so that a name it may not
/// set is a build of atomos refused -- the constant's evaluation panics --
/// and never an image with the unit:
///
/// ```compile_fail
/// use atomos_program_manifest::Variable;
/// // No unit swaps the machine's openssl.cnf out (REQ-SEC-246).
/// const NAMED: Variable = match Variable::new("OPENSSL_CONF") {
///     Ok(variable) => variable,
///     Err(_) => panic!("a variable no unit sets"),
/// };
/// assert_eq!(NAMED.word(), "OPENSSL_CONF");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Variable(&'static str);

atomos_error::error! {
    /// Why a name is no [`Variable`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unsettable {
        /// It is not a name systemd sets.
        #[error(
            "the environment variable {name:?} is not a name systemd sets: letters, digits and `_`, \
             not starting with a digit"
        )]
        NotAName {
            /// The name.
            name: &'static str,
        },
        /// It would hand OpenSSL another policy than the machine's.
        #[error(
            "the environment variable {name} would have OpenSSL read another policy than the \
             machine's own openssl.cnf, which every program on the machine is held to (the \
             cryptography standard, section 3.5): a program whose TLS differs says so in its own \
             configuration"
        )]
        Bypassing {
            /// The name.
            name: &'static str,
        },
    }
}

impl Variable {
    /// The variable `name`.
    ///
    /// # Errors
    ///
    /// [`Unsettable::NotAName`] for a name systemd does not set, and
    /// [`Unsettable::Bypassing`] for one of [`BYPASSING`].
    pub const fn new(name: &'static str) -> Result<Self, Unsettable> {
        if !a_name(name.as_bytes()) {
            return Err(Unsettable::NotAName { name });
        }
        let mut at = 0;
        while at < BYPASSING.len() {
            if same(name.as_bytes(), BYPASSING[at].as_bytes()) {
                return Err(Unsettable::Bypassing { name });
            }
            at += 1;
        }
        Ok(Self(name))
    }

    /// Its name, the word systemd writes.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.0
    }
}

impl Borrow<str> for Variable {
    fn borrow(&self) -> &str {
        self.0
    }
}

impl fmt::Display for Variable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

/// Whether `name` is a letter or `_`, then letters, digits and `_`.
const fn a_name(name: &[u8]) -> bool {
    let mut at = 0;
    while at < name.len() {
        let byte = name[at];
        let fits = byte == b'_' || byte.is_ascii_alphabetic() || (at > 0 && byte.is_ascii_digit());
        if !fits {
            return false;
        }
        at += 1;
    }
    !name.is_empty()
}

/// Whether `one` and `other` are the same bytes.
const fn same(one: &[u8], other: &[u8]) -> bool {
    if one.len() != other.len() {
        return false;
    }
    let mut at = 0;
    while at < one.len() {
        if one[at] != other[at] {
            return false;
        }
        at += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BYPASSING, Unsettable, Variable};

    /// The name the twin of the refused example names in its place: one
    /// systemd sets that hands OpenSSL nothing.
    const TAKEN: &str = "HOME";

    /// The refused example of [`Variable`]'s documentation and its twin,
    /// each as it is written: the example's lines with its one `use` left
    /// out (the twin's is this module's) and the refused name replaced by
    /// [`TAKEN`], and the twin's lines between its marks.
    fn texts() -> (String, String) {
        let source = include_str!("variables.rs");
        let example: Vec<&str> = source
            .lines()
            .skip_while(|line| *line != "/// ```compile_fail")
            .skip(1)
            .take_while(|line| *line != "/// ```")
            .map(|line| line.strip_prefix("///").unwrap_or(line).trim_start())
            .filter(|line| !line.starts_with("use "))
            .collect();
        let twin: Vec<&str> = source
            .lines()
            .skip_while(|line| line.trim() != "// twin: begin")
            .skip(1)
            .take_while(|line| line.trim() != "// twin: end")
            .map(str::trim_start)
            .collect();
        (
            example
                .join("\n")
                .replace("\"OPENSSL_CONF\"", &format!("{TAKEN:?}")),
            twin.join("\n"),
        )
    }

    /// Verifies: REQ-SEC-246. Technique: syntax -- the example the compiler
    /// refuses against its twin, which compiles. Oracle: the review of
    /// M4.25, finding 6: the example outside the build differs from the
    /// twin inside it by the refused name alone, so it fails for the name,
    /// never for a slip of its own.
    #[test]
    fn a_constant_naming_a_bypassing_variable_is_the_twin_that_compiles_with_a_name_taken() {
        // twin: begin
        // No unit swaps the machine's openssl.cnf out (REQ-SEC-246).
        const NAMED: Variable = match Variable::new("HOME") {
            Ok(variable) => variable,
            Err(_) => panic!("a variable no unit sets"),
        };
        assert_eq!(NAMED.word(), "HOME");
        // twin: end
        let (example, twin) = texts();
        assert_eq!(example, twin);
        assert_eq!(twin.lines().count(), 6);
        assert_eq!(NAMED.word(), TAKEN);
    }

    /// Verifies: REQ-SEC-246. Technique: partition -- the names that hand
    /// OpenSSL another policy, every other name systemd sets, and names it
    /// does not set. Oracle: `openssl-env(7ossl)`'s variables of a
    /// configuration, providers and engines, and `systemd.exec(5)`'s rule
    /// for a name.
    #[test]
    fn a_name_that_bypasses_the_machine_s_openssl_policy_is_refused_and_every_other_name_taken() {
        for name in BYPASSING {
            assert_eq!(Variable::new(name), Err(Unsettable::Bypassing { name }));
        }
        for name in [
            "HOME",
            "SSL_CERT_DIR",
            "OPENSSL",
            "OPENSSL_CONF_INCLUDE",
            "openssl_conf",
            "_",
            "A1",
        ] {
            assert_eq!(Variable::new(name).map(Variable::word), Ok(name));
        }
        for name in ["", "1A", "A-B", "A B", "A=B", "\u{e9}"] {
            assert_eq!(Variable::new(name), Err(Unsettable::NotAName { name }));
        }
        let said = Unsettable::Bypassing {
            name: "OPENSSL_CONF",
        }
        .to_string();
        assert!(said.contains("the machine's own openssl.cnf"), "{said}");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SEC-246. Technique: property. Oracle: invariant --
        /// a name is taken exactly where it is a name systemd sets and none
        /// of [`BYPASSING`], and is then itself.
        #[test]
        fn a_name_is_taken_exactly_where_it_is_one_and_bypasses_nothing(
            name in "[A-Za-z_0-9=\\- ]{0,16}"
        ) {
            let leaked: &'static str = Box::leak(name.clone().into_boxed_str());
            let a_name = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            let taken = Variable::new(leaked);
            prop_assert_eq!(
                taken.map(Variable::word),
                if !a_name {
                    Err(Unsettable::NotAName { name: leaked })
                } else if BYPASSING.contains(&leaked) {
                    Err(Unsettable::Bypassing { name: leaked })
                } else {
                    Ok(leaked)
                }
            );
        }
    }
}

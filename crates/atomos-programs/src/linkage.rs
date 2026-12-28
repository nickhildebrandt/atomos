// SPDX-License-Identifier: Apache-2.0

//! What every program a release ships is linked against, declared with its
//! crate and held to the release's own build of it.
//!
//! Every C library is linked dynamically, against the one copy an image
//! carries ([decision 0039](../../../docs/decisions/0039-linked-against-debian.md);
//! the owner's D-20261223-2358: no library linked statically into one part
//! that other parts carry too). So a program's crate declares the shared
//! objects the release's build of it needs, by their sonames, as
//! `libraries` in `[package.metadata.atomos]`, and the table derived from
//! the manifests holds them ([`LINKAGE`](crate::LINKAGE)): every program
//! an image carries, and the command line `atomos`. The effect stage holds
//! the bytes the release ships to that row (atomos-cli's
//! `tests/qemu/linked.rs`), reading each program's ELF headers: glibc's
//! loader runs it, and the shared objects it needs are exactly the row.
//!
//! The row says what each fault looks like in a build. A `-sys` crate whose
//! `pkg-config` found no library compiles a copy of its own and links it
//! in, silently: the build then no longer needs the shared object the row
//! names. A library added is one more package every image that carries the
//! program installs: the build needs a shared object the row does not name
//! until the manifest that added the dependency says so too. A program
//! linked statically, or against another C library, names no loader or
//! another one.

use std::fmt;

/// The dynamic loader every program of atomos's runs under: glibc's, at the
/// path the System V ABI's x86-64 supplement gives it.
pub const LOADER: &str = "/lib64/ld-linux-x86-64.so.2";

/// A program a release ships, and the shared objects its crate declares the
/// release's build of it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Linkage {
    /// The program, by the name it is installed as.
    pub program: &'static str,
    /// The shared objects it needs, by their sonames, in byte order.
    pub libraries: &'static [&'static str],
}

/// How a build of a program departs from its [`Linkage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Departure {
    /// It names no loader: it is linked statically, and carries a copy of
    /// every C library it uses.
    Static,
    /// It names a loader other than [`LOADER`]: another C library's, such as
    /// musl's.
    Loader(String),
    /// It needs a shared object its crate does not declare.
    Undeclared(String),
    /// It does not need a shared object its crate declares: a copy of that
    /// library is compiled into it, or nothing of it uses the library any
    /// more.
    Unneeded(String),
}

impl fmt::Display for Departure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static => write!(
                formatter,
                "is linked statically: it names no loader, where {LOADER} runs every program"
            ),
            Self::Loader(loader) => write!(
                formatter,
                "names the loader {loader}, where {LOADER} runs every program"
            ),
            Self::Undeclared(library) => write!(
                formatter,
                "needs {library}, which its crate's `libraries` does not name"
            ),
            Self::Unneeded(library) => write!(
                formatter,
                "does not need {library}, which its crate's `libraries` names: a copy of the \
                 library is compiled in, or nothing uses it any more"
            ),
        }
    }
}

impl Linkage {
    /// How a build of the program departs from what its crate declares,
    /// given the loader the build names (its `PT_INTERP`) and the shared
    /// objects it needs (its `DT_NEEDED`), as an ELF reader reads them; none
    /// where it is linked as declared. The loader comes first, then what
    /// the build needs and the row does not name, in the build's order,
    /// then what the row names and the build does not need, in the row's.
    /// The order the build names its libraries in is the link's, and
    /// decides nothing here.
    #[must_use]
    pub fn departures(&self, interpreter: Option<&str>, needed: &[String]) -> Vec<Departure> {
        let loader = match interpreter {
            None => Some(Departure::Static),
            Some(LOADER) => None,
            Some(other) => Some(Departure::Loader(other.to_owned())),
        };
        let undeclared = needed
            .iter()
            .filter(|library| !self.libraries.contains(&library.as_str()))
            .map(|library| Departure::Undeclared(library.clone()));
        let unneeded = self
            .libraries
            .iter()
            .filter(|library| !needed.iter().any(|named| named == *library))
            .map(|library| Departure::Unneeded((*library).to_owned()));
        loader
            .into_iter()
            .chain(undeclared)
            .chain(unneeded)
            .collect()
    }
}

/// The linkage of the program named `program`, where a release ships it.
#[must_use]
pub fn linkage(program: &str) -> Option<&'static Linkage> {
    crate::LINKAGE
        .iter()
        .find(|linkage| linkage.program == program)
}

#[cfg(test)]
mod tests {
    use super::{Departure, LOADER, Linkage, linkage};

    /// A program of the test's own, declared as the archive reader is: the
    /// four compression libraries whose `-sys` crates fall back to a copy of
    /// their own, and the C library's parts.
    const READER: Linkage = Linkage {
        program: "atomos-example",
        libraries: &[
            "libbz2.so.1.0",
            "libc.so.6",
            "libgcc_s.so.1",
            "liblzma.so.5",
            "libz.so.1",
            "libzstd.so.1",
        ],
    };

    fn named(libraries: &[&str]) -> Vec<String> {
        libraries
            .iter()
            .map(|library| (*library).to_owned())
            .collect()
    }

    /// Verifies: REQ-BUILD-15, REQ-BUILD-133, REQ-BUILD-134, REQ-DEP-6. Technique:
    /// decision-table. Oracle: specification.
    ///
    /// The judgement's four conditions: (a) the build names a loader, (b)
    /// that loader is glibc's, (c) every library it needs is declared, (d)
    /// every library declared is needed. Row 1 meets all four and departs
    /// in nothing; rows 2 to 5 each differ from it in one condition alone
    /// -- (a), (b), (d), (c) -- and in the outcome, the pairs that show each
    /// condition deciding by itself (MC/DC by design, CONTRIBUTING §7a rule
    /// 12); row 6 is a build as a static link really is, no loader and no
    /// library.
    #[test]
    fn a_build_departs_from_its_row_by_each_condition_alone() {
        let declared = named(READER.libraries);
        // Row 1: as declared, in the link's order rather than the row's.
        let mut linked = declared.clone();
        linked.reverse();
        assert_eq!(READER.departures(Some(LOADER), &linked), []);
        // Row 2: no loader, the libraries as declared.
        assert_eq!(READER.departures(None, &declared), [Departure::Static]);
        // Row 3: another C library's loader, the libraries as declared.
        assert_eq!(
            READER.departures(Some("/lib/ld-musl-x86_64.so.1"), &declared),
            [Departure::Loader("/lib/ld-musl-x86_64.so.1".to_owned())]
        );
        // Row 4: bzip2-sys found no libbz2 and compiled its own: libbz2 is
        // no longer needed.
        let copied: Vec<String> = declared
            .iter()
            .filter(|library| *library != "libbz2.so.1.0")
            .cloned()
            .collect();
        assert_eq!(
            READER.departures(Some(LOADER), &copied),
            [Departure::Unneeded("libbz2.so.1.0".to_owned())]
        );
        // Row 5: a dependency added that links OpenSSL, and no row for it.
        let added: Vec<String> = declared
            .iter()
            .cloned()
            .chain(["libssl.so.3".to_owned(), "libcrypto.so.3".to_owned()])
            .collect();
        assert_eq!(
            READER.departures(Some(LOADER), &added),
            [
                Departure::Undeclared("libssl.so.3".to_owned()),
                Departure::Undeclared("libcrypto.so.3".to_owned())
            ]
        );
        // Row 6: linked statically, no loader and so none of the libraries.
        assert_eq!(
            READER.departures(None, &[]),
            [Departure::Static]
                .into_iter()
                .chain(
                    READER
                        .libraries
                        .iter()
                        .map(|library| Departure::Unneeded((*library).to_owned()))
                )
                .collect::<Vec<_>>()
        );
    }

    /// Verifies: REQ-BUILD-15. Technique: partition. Oracle: specification.
    ///
    /// Each departure says what it is and names the library or the loader
    /// it is about, and the loader every program runs under.
    #[test]
    fn each_departure_says_what_it_names() {
        assert_eq!(
            Departure::Static.to_string(),
            "is linked statically: it names no loader, where /lib64/ld-linux-x86-64.so.2 runs \
             every program"
        );
        assert_eq!(
            Departure::Loader("/lib/ld-musl-x86_64.so.1".to_owned()).to_string(),
            "names the loader /lib/ld-musl-x86_64.so.1, where /lib64/ld-linux-x86-64.so.2 runs \
             every program"
        );
        assert_eq!(
            Departure::Undeclared("libssl.so.3".to_owned()).to_string(),
            "needs libssl.so.3, which its crate's `libraries` does not name"
        );
        assert_eq!(
            Departure::Unneeded("libbz2.so.1.0".to_owned()).to_string(),
            "does not need libbz2.so.1.0, which its crate's `libraries` names: a copy of the \
             library is compiled in, or nothing uses it any more"
        );
    }

    /// Verifies: REQ-BUILD-15. Technique: partition. Oracle: specification.
    ///
    /// The command line a release installs has its row, found by its name;
    /// a tool no release ships, and a name of no program, have none. Every
    /// row found by its own name is the table's test (`tests/table.rs`).
    #[test]
    fn a_shipped_program_s_row_is_found_by_its_name() {
        assert_eq!(
            linkage("atomos").map(|row| row.program),
            Some("atomos"),
            "the command line a release installs"
        );
        assert_eq!(linkage("atomos-xtask"), None, "a tool no release ships");
        assert_eq!(linkage("atomos-example"), None);
    }
}

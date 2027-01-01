// SPDX-License-Identifier: Apache-2.0

//! p11-kit's modules: a `<name>.module` in `/usr/share/p11-kit/modules` or
//! `/etc/pkcs11/modules`, read as p11-kit 0.26.6 reads one
//! (`common/lexer.c:p11_lexer_next`, `p11-kit/conf.c`, `p11-kit/modules.c`).
//!
//! ```text
//! # a comment
//! module: p11-kit-trust.so
//! priority: 1
//! critical: no
//! ```
//!
//! A line is a key, a colon and a value, blanks around both passed by; a
//! line that begins with `#` is a comment. `module` names the PKCS #11
//! library p11-kit loads -- a path, or a name in its module directory,
//! `<libdir>/pkcs11` --, unless `remote` names a transport in its place.
//! A library p11-kit cannot load ends the loading of all only where the
//! file says `critical: yes` (`modules.c:784-801`): otherwise it goes on
//! without it.
//!
//! Refused, each at its line: what p11-kit refuses, which fails the loading
//! of every module (a line without a colon, a section, a PEM block); what
//! it reads in place of what is written (a yes-or-no key other than `yes`
//! or `no`, which it reads as its default; a `#` after a value, which is
//! the value's; an empty `module`, which it loads as its directory; a key a
//! second time, of which it reads the last; both `enable-in` and
//! `disable-in`, of which it reads the first); a key with no name.

/// The keys whose value is `yes` or `no` (`conf.c:514-530`).
const BOOLEANS: [&str; 4] = ["critical", "trust-policy", "managed", "log-calls"];

/// A module's configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    /// The library p11-kit loads, as written: none where `remote` names a
    /// transport in its place, or where the file names none and adds keys
    /// to another file's of its name.
    pub library: Option<String>,
    /// Whether p11-kit ends the loading of all without it.
    pub critical: bool,
}

impl Module {
    /// Whether p11-kit bears the absence of its library.
    #[must_use]
    pub fn absence_borne(&self) -> bool {
        !self.critical
    }
}

/// The module's name of a file's: its name before `.module`, where the
/// file's name begins with a letter or a digit and holds only those, `_`,
/// `-` and `.` (`conf.c:311-349`); none for a name p11-kit reads under the
/// file's whole name with a warning.
#[must_use]
pub fn name(file: &str) -> Option<&str> {
    let stem = file
        .strip_suffix(".module")
        .filter(|stem| !stem.is_empty())?;
    let first = file
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric());
    let rest = file
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    (first && rest).then_some(stem)
}

atomos_error::error! {
    /// Why a text is no module's configuration p11-kit reads as it is written.
    #[error("line {line}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// The line, from 1.
        pub line: usize,
        /// What is wrong there.
        pub why: Refusal,
    }
}

atomos_error::error! {
    /// What is wrong with a line.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// A line without a colon, which fails the loading of every module
        /// (`lexer.c:183-189`).
        #[error("invalid field line: no colon")]
        NoColon,
        /// A section, which p11-kit refuses in a module's file (`conf.c:164-167`).
        #[error("unexpected section header")]
        Section,
        /// A PEM block, which p11-kit refuses in a module's file (`conf.c:160-163`).
        #[error("unexpected pem block")]
        Pem,
        /// A yes-or-no key with another value, which p11-kit reads as its
        /// default (`conf.c:521-529`).
        #[error("{key}: {value:?} is neither yes nor no")]
        Boolean {
            /// The key.
            key: String,
            /// Its value.
            value: String,
        },
        /// A `#` after a blank in a value, which p11-kit reads as the value's.
        #[error("{0}: a # in its value, which is the value's; comments begin a line")]
        Comment(String),
        /// An empty `module`, which p11-kit loads as its module directory
        /// (`modules.c:653`).
        #[error("module: an empty value")]
        EmptyModule,
        /// A key a second time, of which p11-kit reads the last (`conf.c:155`).
        #[error("{0} a second time")]
        Twice(String),
        /// Both `enable-in` and `disable-in`, of which p11-kit reads the first
        /// (`modules.c:610-617`).
        #[error("both enable-in and disable-in")]
        Both,
        /// A key with no name.
        #[error("a key with no name")]
        NoName,
        /// A NUL, after which p11-kit reads nothing of the line.
        #[error("a NUL, after which p11-kit reads nothing of the line")]
        Nul,
    }
}

/// A module's configuration, `text`.
///
/// # Errors
///
/// [`Error`]: the first line p11-kit refuses or reads otherwise than it is
/// written.
pub fn read(text: &str) -> Result<Module, Error> {
    let mut keys: Vec<(usize, String, String)> = Vec::new();
    let mut known = std::collections::BTreeSet::new();
    for (index, line) in text.split('\n').enumerate() {
        let number = index + 1;
        let refused = |why| Error { line: number, why };
        if line.contains('\0') {
            return Err(refused(Refusal::Nul));
        }
        if line.starts_with("-----BEGIN ") {
            return Err(refused(Refusal::Pem));
        }
        let line = line.trim_matches(space);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            return Err(refused(Refusal::Section));
        }
        let (key, value) = line
            .split_once(':')
            .ok_or_else(|| refused(Refusal::NoColon))?;
        let (key, value) = (key.trim_matches(space), value.trim_matches(space));
        if key.is_empty() {
            return Err(refused(Refusal::NoName));
        }
        if value.contains(" #") || value.contains("\t#") {
            return Err(refused(Refusal::Comment(key.to_owned())));
        }
        if !known.insert(key.to_owned()) {
            return Err(refused(Refusal::Twice(key.to_owned())));
        }
        if BOOLEANS.contains(&key) && !matches!(value, "yes" | "no") {
            return Err(refused(Refusal::Boolean {
                key: key.to_owned(),
                value: value.to_owned(),
            }));
        }
        if key == "module" && value.is_empty() {
            return Err(refused(Refusal::EmptyModule));
        }
        if (key == "enable-in" && known.contains("disable-in"))
            || (key == "disable-in" && known.contains("enable-in"))
        {
            return Err(refused(Refusal::Both));
        }
        keys.push((number, key.to_owned(), value.to_owned()));
    }
    let value = |wanted: &str| {
        keys.iter()
            .find(|(_, key, _)| key == wanted)
            .map(|(_, _, value)| value.clone())
    };
    let remote = value("remote").is_some();
    Ok(Module {
        library: value("module").filter(|_| !remote),
        critical: value("critical").as_deref() == Some("yes"),
    })
}

/// C's `isspace`.
fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r')
}

#[cfg(test)]
mod tests {
    use super::{Error, Module, Refusal, name, read};

    /// p11-kit 0.26.6's `trust/p11-kit-trust.module`, byte for byte
    /// (BSD-3-Clause).
    const TRUST: &str = include_str!("../tests/fixtures/p11/p11-kit-trust.module");

    /// Verifies: REQ-IMAGE-334. Technique: partition. Oracle: reference data
    /// and specification. p11-kit's own trust module read whole -- its
    /// library, not critical, its empty `x-init-reserved` --; `critical:
    /// yes` makes the library's absence borne by nothing; `remote` in place
    /// of the library; blanks of every kind around keys and values, a
    /// colon within a value, a key with a blank within; the module's name
    /// of a file's. Held to: p11-kit 0.26.6's `lexer.c:94-210`,
    /// `conf.c:311-349`, `modules.c:651-664`.
    #[test]
    fn a_module_says_its_library_and_whether_its_absence_is_borne() {
        assert_eq!(
            read(TRUST),
            Ok(Module {
                library: Some("p11-kit-trust.so".to_owned()),
                critical: false,
            })
        );
        let critical =
            read("\t module :\x0b/usr/lib/x/y:z.so \r\ncritical: yes\nx b: c").expect("read");
        assert_eq!(critical.library.as_deref(), Some("/usr/lib/x/y:z.so"));
        assert!(!critical.absence_borne());
        assert_eq!(
            read("remote: |p11-kit remote x\nmodule: a.so").map(|module| module.library),
            Ok(None)
        );
        assert_eq!(read("priority: 2\n").map(|module| module.library), Ok(None));
        assert_eq!(name("p11-kit-trust.module"), Some("p11-kit-trust"));
        assert_eq!(name("a.b_c-d.module"), Some("a.b_c-d"));
        for refused in [
            ".module",
            "_x.module",
            "x.module~",
            "README",
            "x y.module",
            ".x.module",
        ] {
            assert_eq!(name(refused), None, "{refused}");
        }
    }

    /// Verifies: REQ-IMAGE-334. Technique: partition. Oracle: specification.
    /// Every line p11-kit refuses or reads otherwise than written is
    /// refused at its line, a minimal input each: the research's rows 1-4,
    /// 12, 17 and the own refusals. Held to: `lexer.c:115-189`,
    /// `conf.c:155-185`, `conf.c:514-530`, `modules.c:610-657`.
    #[test]
    fn every_line_p11_kit_refuses_or_misreads_is_refused() {
        let boolean = |key: &str, value: &str| Refusal::Boolean {
            key: key.to_owned(),
            value: value.to_owned(),
        };
        for (text, line, why) in [
            ("module: a.so\nno colon here", 2, Refusal::NoColon),
            ("[section]", 1, Refusal::Section),
            ("[x", 1, Refusal::Section),
            ("-----BEGIN X-----\n", 1, Refusal::Pem),
            ("critical: true", 1, boolean("critical", "true")),
            ("trust-policy: Yes", 1, boolean("trust-policy", "Yes")),
            ("managed:", 1, boolean("managed", "")),
            ("log-calls: 1", 1, boolean("log-calls", "1")),
            ("module:", 1, Refusal::EmptyModule),
            (
                "module: a.so # the library",
                1,
                Refusal::Comment("module".to_owned()),
            ),
            (
                "module: a.so\nmodule: b.so",
                2,
                Refusal::Twice("module".to_owned()),
            ),
            ("enable-in: a\ndisable-in: b", 2, Refusal::Both),
            ("disable-in: b\nenable-in: a", 2, Refusal::Both),
            (": x", 1, Refusal::NoName),
            ("module: a\0.so", 1, Refusal::Nul),
        ] {
            assert_eq!(read(text), Err(Error { line, why }), "{text:?}");
        }
        assert!(read(" -----BEGIN X-----: y").is_ok());
    }
}

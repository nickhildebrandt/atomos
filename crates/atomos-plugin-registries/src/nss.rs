// SPDX-License-Identifier: Apache-2.0

//! The name service switch: `/etc/nsswitch.conf`, read as glibc 2.44 reads
//! it (`nss/nss_database.c:process_line`, `nss/nss_action_parse.c`).
//!
//! ```text
//! passwd:  files systemd
//! hosts:   mymachines resolve [!UNAVAIL=return] files myhostname dns
//! ```
//!
//! A line names a database and the services that answer it in order, each
//! with the actions its answers take. `files` and `dns` are in the C
//! library; every other service is the module `libnss_<service>.so.2`,
//! which glibc opens by the loader's search. A module it cannot open
//! answers `UNAVAIL`, which passes on to the next service unless the
//! service's criteria say `UNAVAIL=return` (`nss/nsswitch.c:59-68`): only
//! then does the database fail without it.
//!
//! The format has no comments; a line whose first word begins with `#`
//! names no database glibc knows and is passed by, as are the lines of the
//! databases other programs read (`sudoers`, `automount`). Refused, each at
//! its line: what glibc refuses, which fails every lookup of every database
//! (criteria it cannot read); what it drops in silence (a last line without
//! its newline, a database's line after its first, everything after a
//! criterion where a service belongs, a line without a database's name);
//! and what it reads otherwise than it is written (a `#` after a service,
//! which glibc opens as a module; a known database written in other case;
//! a known database with no service, which fails its every lookup; a
//! service whose name is no file name).

/// The databases glibc reads (`nss/databases.def:22-38`).
pub const DATABASES: [&str; 17] = [
    "aliases",
    "ethers",
    "group",
    "group_compat",
    "gshadow",
    "hosts",
    "initgroups",
    "netgroup",
    "networks",
    "passwd",
    "passwd_compat",
    "protocols",
    "publickey",
    "rpc",
    "services",
    "shadow",
    "shadow_compat",
];

/// The services in the C library itself (`nss/nss_module.c:172-175`).
const BUILT_IN: [&str; 2] = ["files", "dns"];

/// A switch: its databases' lines in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switch {
    /// Its databases, each once.
    pub databases: Vec<Database>,
}

/// One database's line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Database {
    /// The line, from 1.
    pub line: usize,
    /// The database, one of [`DATABASES`].
    pub name: String,
    /// The services that answer it, in order.
    pub services: Vec<Service>,
}

/// One service of a database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// Its name.
    pub name: String,
    /// What its answers do: `SUCCESS`, `NOTFOUND`, `UNAVAIL`, `TRYAGAIN`.
    pub actions: [Action; 4],
}

/// What an answer does (`nss/nss_action.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// The lookup ends with it.
    Return,
    /// The next service is asked.
    Continue,
    /// The answers are merged with the next service's (`group`).
    Merge,
}

/// The statuses, in the order of [`Service::actions`].
const STATUSES: [&str; 4] = ["SUCCESS", "NOTFOUND", "UNAVAIL", "TRYAGAIN"];

/// The status a module glibc cannot open answers.
const UNAVAIL: usize = 2;

impl Service {
    /// The module glibc opens for it: none for a service in the C library.
    #[must_use]
    pub fn module(&self) -> Option<String> {
        (!BUILT_IN.contains(&self.name.as_str())).then(|| format!("libnss_{}.so.2", self.name))
    }

    /// Whether its database bears the absence of its module: whether
    /// `UNAVAIL` continues -- glibc passes by a module it cannot open only
    /// then, and a `merge` ends the lookup as a `return` does
    /// (`nss_nsswitch.c:59-61`, `:112-114`).
    #[must_use]
    pub fn absence_borne(&self) -> bool {
        self.actions[UNAVAIL] == Action::Continue
    }
}

atomos_error::error! {
    /// Why a text is no switch glibc reads as it is written.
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
        /// Criteria glibc cannot read, which fail every lookup
        /// (`nss_action_parse.c:71-165`), with what was expected.
        #[error("criteria glibc cannot read, which fail every lookup: {0}")]
        Criteria(&'static str),
        /// A last line without its newline, which glibc never reads
        /// (`nss_database.c:276-283`).
        #[error("the last line has no newline, and glibc never reads it")]
        Unended,
        /// A database's second line, after which the first is lost
        /// (`nss_database.c:225`).
        #[error("{0} a second time, which glibc reads in place of the first")]
        Twice(String),
        /// A criterion where a service belongs: glibc stops reading the line
        /// there (`nss_action_parse.c:50-55`).
        #[error("criteria where a service belongs, from which glibc reads nothing")]
        Stray,
        /// A line with words and no database's name, which glibc passes by
        /// (`nss_database.c:211-213`).
        #[error("no database's name")]
        NoDatabase,
        /// A known database written in other case, which glibc passes by.
        #[error("{0} is no database glibc knows; its name is in lower case")]
        Case(String),
        /// A known database with no service, which fails its every lookup.
        #[error("{0} has no service")]
        NoService(String),
        /// A service whose name is no file name -- a `#` begins none, the
        /// format has no comments --, which glibc still opens as a module.
        #[error("the service {0:?} is no file name; the format has no comments")]
        Service(String),
        /// A NUL, after which glibc reads nothing of the line.
        #[error("a NUL, after which glibc reads nothing of the line")]
        Nul,
    }
}

/// A switch, `text`.
///
/// # Errors
///
/// [`Error`]: the first line glibc refuses, passes by in silence or reads
/// otherwise than it is written.
pub fn read(text: &str) -> Result<Switch, Error> {
    let mut databases: Vec<Database> = Vec::new();
    for (index, chunk) in text.split_inclusive('\n').enumerate() {
        let line = index + 1;
        let refused = |why| Error { line, why };
        if chunk.contains('\0') {
            return Err(refused(Refusal::Nul));
        }
        let words = chunk.trim_start_matches(space);
        if words.is_empty() || words.starts_with('#') {
            continue;
        }
        if !chunk.ends_with('\n') {
            return Err(refused(Refusal::Unended));
        }
        let end = words.find(|c| space(c) || c == ':').unwrap_or(words.len());
        let name = &words[..end];
        if name.is_empty() {
            return Err(refused(Refusal::NoDatabase));
        }
        let rest = words[end..].trim_start_matches(|c| space(c) || c == ':');
        if !DATABASES.contains(&name) {
            if DATABASES
                .iter()
                .any(|known| known.eq_ignore_ascii_case(name))
            {
                return Err(refused(Refusal::Case(name.to_owned())));
            }
            continue;
        }
        if databases.iter().any(|database| database.name == name) {
            return Err(refused(Refusal::Twice(name.to_owned())));
        }
        let services = services(rest).map_err(refused)?;
        if services.is_empty() {
            return Err(refused(Refusal::NoService(name.to_owned())));
        }
        databases.push(Database {
            line,
            name: name.to_owned(),
            services,
        });
    }
    Ok(Switch { databases })
}

/// C's `isspace`.
fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r')
}

/// A line's services with their criteria (`nss_action_parse`).
fn services(mut rest: &str) -> Result<Vec<Service>, Refusal> {
    let mut out = Vec::new();
    loop {
        rest = rest.trim_start_matches(space);
        if rest.is_empty() {
            return Ok(out);
        }
        let end = rest.find(|c| space(c) || c == '[').unwrap_or(rest.len());
        let name = &rest[..end];
        if name.is_empty() {
            return Err(Refusal::Stray);
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(Refusal::Service(name.to_owned()));
        }
        let mut actions = [Action::Continue; 4];
        actions[0] = Action::Return;
        rest = rest[end..].trim_start_matches(space);
        if let Some(inside) = rest.strip_prefix('[') {
            rest = criteria(inside, &mut actions)?;
        }
        out.push(Service {
            name: name.to_owned(),
            actions,
        });
    }
}

/// A service's criteria after their `[`, into `actions`; the text after
/// their `]`.
fn criteria<'a>(mut rest: &'a str, actions: &mut [Action; 4]) -> Result<&'a str, Refusal> {
    let word = |rest: &'a str| -> (&'a str, &'a str) {
        let end = rest
            .find(|c| space(c) || c == '=' || c == ']')
            .unwrap_or(rest.len());
        rest.split_at(end)
    };
    rest = rest.trim_start_matches(space);
    loop {
        let not = rest.starts_with('!');
        if not {
            rest = &rest[1..];
        }
        let (status, after) = word(rest);
        let status = STATUSES
            .iter()
            .position(|known| known.eq_ignore_ascii_case(status))
            .ok_or(Refusal::Criteria(
                "expected SUCCESS, NOTFOUND, UNAVAIL or TRYAGAIN",
            ))?;
        rest = after.trim_start_matches(space);
        rest = rest
            .strip_prefix('=')
            .ok_or(Refusal::Criteria("expected '='"))?;
        let (action, after) = word(rest.trim_start_matches(space));
        let action = [
            ("RETURN", Action::Return),
            ("CONTINUE", Action::Continue),
            ("MERGE", Action::Merge),
        ]
        .into_iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(action))
        .map(|(_, action)| action)
        .ok_or(Refusal::Criteria("expected RETURN, CONTINUE or MERGE"))?;
        if not {
            let kept = actions[status];
            *actions = [action; 4];
            actions[status] = kept;
        } else {
            actions[status] = action;
        }
        rest = after.trim_start_matches(space);
        if let Some(after) = rest.strip_prefix(']') {
            return Ok(after);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Action, Error, Refusal, Service, read};

    /// glibc 2.44's example switch, `nss/nsswitch.conf`, byte for byte
    /// (LGPL-2.1-or-later).
    const GLIBC: &str = include_str!("../tests/fixtures/nss/nsswitch.conf");

    /// Verifies: REQ-IMAGE-330. Technique: partition. Oracle: reference data.
    /// glibc's own example read whole: its comments, among them databases
    /// commented out, passed by; its thirteen databases, each answered by
    /// the C library alone. Held to: glibc 2.44's `nss/nsswitch.conf`.
    #[test]
    fn glibc_s_own_switch_reads_whole() {
        let switch = read(GLIBC).expect("glibc's switch");
        let names: Vec<&str> = switch
            .databases
            .iter()
            .map(|database| database.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "aliases",
                "ethers",
                "group",
                "gshadow",
                "hosts",
                "netgroup",
                "networks",
                "passwd",
                "protocols",
                "publickey",
                "rpc",
                "shadow",
                "services",
            ]
        );
        assert!(
            switch
                .databases
                .iter()
                .flat_map(|database| &database.services)
                .all(|service| service.module().is_none())
        );
    }

    /// Verifies: REQ-IMAGE-330. Technique: partition. Oracle: specification.
    /// Each database's services in order, their modules -- none for `files`
    /// and `dns` --, the criteria's actions with `!`, any case and any
    /// blanks, the colon optional and blanks before the name, comment lines
    /// and other programs' databases passed by; a service bears its
    /// module's absence unless `UNAVAIL` returns. Held to: glibc 2.44's
    /// `nss_database.c:196-225`, `nss_action_parse.c:36-169`.
    /// A service as the test sees it: its name, its module, whether its
    /// absence is borne.
    type Seen<'a> = (&'a str, Option<String>, bool);

    #[test]
    fn each_database_says_its_services_and_whether_it_bears_their_absence() {
        use Action::{Continue, Merge, Return};
        let switch = read(
            "# a comment\n\
             \x20 passwd:   files systemd\n\
             sudoers: files [bogus\n\
             hosts mymachines resolve [!UNAVAIL=return] files[notfound = Return]myhostname dns\n\
             group::\tfiles [ SUCCESS=merge  TryAgain=continue ] sss [UNAVAIL=return]\r\n",
        )
        .expect("read");
        let seen: Vec<(usize, &str, Vec<Seen>)> = switch
            .databases
            .iter()
            .map(|database| {
                (
                    database.line,
                    database.name.as_str(),
                    database
                        .services
                        .iter()
                        .map(|service| {
                            (
                                service.name.as_str(),
                                service.module(),
                                service.absence_borne(),
                            )
                        })
                        .collect(),
                )
            })
            .collect();
        let module = |name: &str| Some(format!("libnss_{name}.so.2"));
        assert_eq!(
            seen,
            [
                (
                    2,
                    "passwd",
                    vec![("files", None, true), ("systemd", module("systemd"), true)]
                ),
                (
                    4,
                    "hosts",
                    vec![
                        ("mymachines", module("mymachines"), true),
                        ("resolve", module("resolve"), true),
                        ("files", None, true),
                        ("myhostname", module("myhostname"), true),
                        ("dns", None, true),
                    ]
                ),
                (
                    5,
                    "group",
                    vec![("files", None, true), ("sss", module("sss"), false)]
                ),
            ]
        );
        assert_eq!(
            switch.databases[1].services[0].actions,
            [Return, Continue, Continue, Continue]
        );
        assert_eq!(
            switch.databases[1].services[1].actions,
            [Return, Return, Continue, Return]
        );
        assert_eq!(
            switch.databases[1].services[2].actions,
            [Return, Return, Continue, Continue]
        );
        assert_eq!(
            switch.databases[2].services[0].actions,
            [Merge, Continue, Continue, Continue]
        );
        // A module glibc cannot open is passed by only where UNAVAIL
        // continues; a merge ends the lookup there.
        let merged = read("group: sss [UNAVAIL=merge] files\n").expect("read");
        let borne: Vec<bool> = merged.databases[0]
            .services
            .iter()
            .map(Service::absence_borne)
            .collect();
        assert_eq!(borne, [false, true]);
        assert_eq!(read("").map(|switch| switch.databases.len()), Ok(0));
        assert_eq!(
            read("\n  \n# x").map(|switch| switch.databases.len()),
            Ok(0)
        );
    }

    /// Verifies: REQ-IMAGE-330. Technique: partition. Oracle: specification.
    /// Every line glibc refuses, drops in silence or reads otherwise than
    /// written is refused at its line, a minimal input each: the research's
    /// rows 1, 2, 4-12 and the own refusals. Held to:
    /// `nss_database.c:196-288`, `nss_action_parse.c:36-169`.
    #[test]
    fn every_line_glibc_refuses_or_drops_is_refused() {
        let criteria = |why| Refusal::Criteria(why);
        let status = "expected SUCCESS, NOTFOUND, UNAVAIL or TRYAGAIN";
        let action = "expected RETURN, CONTINUE or MERGE";
        for (text, line, why) in [
            (": files\n", 1, Refusal::NoDatabase),
            ("passwd: files\ngroup: x files", 2, Refusal::Unended),
            ("hosts: files [NOTFOUN=return]\n", 1, criteria(status)),
            (
                "hosts: files [NOTFOUND return]\n",
                1,
                criteria("expected '='"),
            ),
            ("hosts: files [NOTFOUND=retrun]\n", 1, criteria(action)),
            ("hosts: files []\n", 1, criteria(status)),
            ("hosts: files [NOTFOUND=return\n", 1, criteria(status)),
            (
                "hosts: files [NOTFOUND=returnUNAVAIL=return]\n",
                1,
                criteria(action),
            ),
            ("hosts: files [! NOTFOUND=return]\n", 1, criteria(status)),
            ("hosts: files [NOTFOUND==return]\n", 1, criteria(action)),
            ("\npasswd: [NOTFOUND=return] files\n", 2, Refusal::Stray),
            (
                "passwd: files [NOTFOUND=return] [UNAVAIL=return] dns\n",
                1,
                Refusal::Stray,
            ),
            (
                "passwd: files # comment\n",
                1,
                Refusal::Service("#".to_owned()),
            ),
            ("passwd: files#\n", 1, Refusal::Service("files#".to_owned())),
            ("passwd: ../x\n", 1, Refusal::Service("../x".to_owned())),
            (
                "passwd: files\npasswd: systemd\n",
                2,
                Refusal::Twice("passwd".to_owned()),
            ),
            ("Passwd: files\n", 1, Refusal::Case("Passwd".to_owned())),
            ("passwd:\n", 1, Refusal::NoService("passwd".to_owned())),
            ("passwd\n", 1, Refusal::NoService("passwd".to_owned())),
            ("passwd: files\0 x\n", 1, Refusal::Nul),
        ] {
            assert_eq!(read(text), Err(Error { line, why }), "{text:?}");
        }
        // The last line without its newline is refused only where it says
        // something.
        assert!(read("passwd: files\n  ").is_ok());
        assert!(read("passwd: files\n# x").is_ok());
    }
}

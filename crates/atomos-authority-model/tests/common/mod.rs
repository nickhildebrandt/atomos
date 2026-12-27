// SPDX-License-Identifier: Apache-2.0

//! What the authority model's tests share: the actions' files written for
//! them, an image's accounts, and the table compiled from both.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::path::{Path, PathBuf};

use atomos_authority_model::action::Implicit;
use atomos_authority_model::rights::Ordinary;
use atomos_authority_model::table::{Sources, Table, compile};

/// The image's accounts: root, an administrator `ada` (1000), a person `bob`
/// (1001), the login daemon's account and a mechanism's.
pub(crate) const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\n\
                          ada:x:1000:1000:Ada:/home/ada:/bin/bash\n\
                          bob:x:1001:1001:Bob:/home/bob:/bin/bash\n\
                          atomos-login:x:990:990::/:/usr/sbin/nologin\n\
                          example-mechanism:x:991:991::/:/usr/sbin/nologin\n\
                          carol:x:1002:1002:Carol:/home/carol:/bin/bash\n";

/// The image's groups: `example`, whose member is `carol` (1002), who is
/// in no other test's subjects.
pub(crate) const GROUP: &str = "root:x:0:\nexample:x:2000:carol\n";

/// Where the files of `kind` written for the tests lie: `actions` or
/// `rules`.
#[must_use]
pub(crate) fn fixtures(kind: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(kind)
}

/// Every actions' file of the tests, by its name, in the order of names.
#[must_use]
pub(crate) fn files() -> Vec<(String, Vec<u8>)> {
    of("actions")
}

/// Every rules file of the tests, by its name, in the order of names.
#[must_use]
pub(crate) fn scripts() -> Vec<(String, Vec<u8>)> {
    of("rules")
}

/// Every file of `kind`, by its name, in the order of names.
fn of(kind: &str) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(fixtures(kind))
        .expect("the fixtures")
        .map(|entry| {
            let path = entry.expect("an entry").path();
            let name = path
                .file_name()
                .expect("a name")
                .to_string_lossy()
                .into_owned();
            (name, std::fs::read(&path).expect("a file"))
        })
        .collect();
    files.sort();
    files
}

/// `files` as a table's sources take them.
#[must_use]
pub(crate) fn borrowed(files: &[(String, Vec<u8>)]) -> Vec<(&str, &[u8])> {
    files
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect()
}

/// An action a test declares: its identifier, its implicit
/// authorisations for no local session, an inactive and the active one,
/// and the actions it implies.
pub(crate) type Declared<'a> = (&'a str, [Implicit; 3], &'a [&'a str]);

/// An actions' file declaring `actions`, as polkit's DTD writes one.
#[must_use]
pub(crate) fn declared(actions: &[Declared<'_>]) -> String {
    let written: Vec<String> = actions
        .iter()
        .map(|(identifier, [any, inactive, active], implies)| {
            let imply = if implies.is_empty() {
                String::new()
            } else {
                format!(
                    "<annotate key=\"org.freedesktop.policykit.imply\">{}</annotate>",
                    implies.join(" ")
                )
            };
            format!(
                "<action id=\"{identifier}\"><description>d</description><message>m</message>\
                 <defaults><allow_any>{}</allow_any><allow_inactive>{}</allow_inactive>\
                 <allow_active>{}</allow_active></defaults>{imply}</action>",
                any.word(),
                inactive.word(),
                active.word()
            )
        })
        .collect();
    format!("<policyconfig>{}</policyconfig>", written.concat())
}

/// The image's persons: `ada`, `bob` and `carol`.
pub(crate) const PERSONS: [&str; 3] = ["ada", "bob", "carol"];

/// The groups the tests' project declares: `example`, and `absent-group`,
/// which the image does not have.
pub(crate) const GROUPS: [&str; 2] = ["absent-group", "example"];

/// The tests' own actions classified ordinary: the foreign test data's and
/// the tests' mechanism's, each a person may be granted.
pub(crate) const ORDINARY: [Ordinary<'static>; 6] = [
    Ordinary {
        action: "com.1password.1Password.unlock",
        reason: "the person's own vault opened",
    },
    Ordinary {
        action: "com.1password.1Password.authorizeSshAgent",
        reason: "the person's own key lent to their agent",
    },
    Ordinary {
        action: "com.bitwarden.Bitwarden.unlock",
        reason: "the person's own vault opened",
    },
    Ordinary {
        action: "org.example.Mechanism.read",
        reason: "the tests' mechanism's state read",
    },
    Ordinary {
        action: "org.example.Mechanism.administer",
        reason: "the tests' mechanism, which reaches nothing of root's",
    },
    Ordinary {
        action: "org.example.Mechanism.nothing",
        reason: "the tests' mechanism, which reaches nothing of root's",
    },
];

/// Sources of no file, the tests' accounts and groups, no administrator,
/// the tests' persons, groups and ordinary actions: what a test's own
/// sources take the rest from.
#[must_use]
pub(crate) fn bare() -> Sources<'static> {
    Sources {
        policies: &[],
        scripts: &[],
        passwd: PASSWD,
        group: GROUP,
        administrators: &[],
        unprompted: &[],
        persons: &PERSONS,
        groups: &GROUPS,
        ordinary: &ORDINARY,
    }
}

/// The table of the tests' files and accounts, `ada` its administrator.
#[must_use]
pub(crate) fn table() -> Table {
    let files = files();
    let scripts = scripts();
    compile(&Sources {
        policies: &borrowed(&files),
        scripts: &borrowed(&scripts),
        administrators: &["ada"],
        ..bare()
    })
    .expect("the tests' table")
}

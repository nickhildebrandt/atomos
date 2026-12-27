// SPDX-License-Identifier: Apache-2.0

//! An administrator admitted to a project as the acceptance tests admit one:
//! what a fixture is read with here, as its tests build it -- every machine
//! of such a project takes pushed versions (decision 0098), and `updates`
//! is refused in a project without one.
//!
//! atomos-modules' tests hold the same helper in theirs: the testkit, where
//! a helper two crates' tests need goes, depends on that crate, so each
//! holds it (§5d rule 30).

use std::fmt::Write as _;

use atomos_vault::administrator::{Administrator, Appointment, Day, PrivateKey};

/// The mail of the administrator [`admitting`] admits.
const MAIL: &str = "tester@example.org";

/// The lines that admit one administrator, `tester`, at [`MAIL`], with a
/// key of the test's own that admitted itself as the project's owner, from
/// today for a year -- as `atomos admin init` writes them into a project's
/// file. Made once for every test of a run.
fn admitting() -> &'static str {
    static ADMITTING: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ADMITTING.get_or_init(|| owner(&PrivateKey::generate().expect("a key of the test's own")))
}

/// The lines that admit `tester` at [`MAIL`] with `key`, which admitted
/// itself as the project's owner, from today for a year.
fn owner(key: &PrivateKey) -> String {
    let created = Day::today();
    let record = Administrator {
        name: "tester".to_owned(),
        key: key.public().expect("its public half"),
        created,
        expires: created.years_later(1),
    };
    let signature = record
        .admitted_by(key, &Appointment::owner(MAIL))
        .expect("signed")
        .to_string();
    format!(
        "administrators:\n  - name: tester\n    mail: {MAIL}\n    key: {}\n    created: \
         {created}\n    expires: {}\n    rights:\n      - right: full\n    admitted:\n      \
         by: tester\n      signature: |\n{}",
        record.key,
        record.expires,
        indented(&signature, 8)
    )
}

/// The lines that admit `tester` as [`admitting`] does, and the recovery
/// key of the project `scope`, vouched for by them today -- as `atomos init`
/// writes both into a new project's file -- with the recovery key's public
/// half: an Ed25519 key of the test's own, which is all the project's file
/// holds of one. Made anew for each call.
pub(crate) fn admitting_with_a_recovery_key(
    scope: &str,
) -> (String, atomos_vault::administrator::PublicKey) {
    let key = PrivateKey::generate().expect("a key of the test's own");
    let recovery = atomos_vault::administrator::Recovery {
        key: PrivateKey::generate()
            .expect("a recovery key of the test's own")
            .public()
            .expect("its public half"),
        created: Day::today(),
        scope: scope.to_owned(),
    };
    let signature = recovery.made_by(&key).expect("signed").to_string();
    let lines = format!(
        "{}recovery:\n  key: {}\n  created: {}\n  scope: {scope}\n  made:\n    by: tester\n    \
         signature: |\n{}",
        owner(&key),
        recovery.key,
        recovery.created,
        indented(&signature, 6)
    );
    (lines, recovery.key)
}

/// `text`, each of its lines indented by `by` spaces.
fn indented(text: &str, by: usize) -> String {
    text.lines()
        .map(|line| " ".repeat(by) + line + "\n")
        .collect()
}

/// The lines that admit two administrators: `tester`, who admitted
/// themselves as the project's owner, and `second`, whom `tester` admitted
/// as an owner too -- two identities, each its own key (Q-515). Made anew
/// for each call.
pub(crate) fn admitting_two() -> String {
    let first = PrivateKey::generate().expect("a key of the test's own");
    let second = PrivateKey::generate().expect("another");
    let created = Day::today();
    let record = |name: &str, key: &PrivateKey| Administrator {
        name: name.to_owned(),
        key: key.public().expect("its public half"),
        created,
        expires: created.years_later(1),
    };
    let mut lines = "administrators:\n".to_owned();
    for (name, mail, key) in [
        ("tester", MAIL, &first),
        ("second", "second@example.org", &second),
    ] {
        let entry = record(name, key);
        let signature = entry
            .admitted_by(&first, &Appointment::owner(mail))
            .expect("signed")
            .to_string();
        write!(
            lines,
            "  - name: {name}\n    mail: {mail}\n    key: {}\n    created: {created}\n    \
             expires: {}\n    rights:\n      - right: full\n    admitted:\n      by: tester\n      \
             signature: |\n",
            entry.key, entry.expires
        )
        .expect("a string takes every write");
        for line in signature.lines() {
            lines.push_str("        ");
            lines.push_str(line);
            lines.push('\n');
        }
    }
    lines
}

/// The project's file `project`, with the administrator [`admitting`]
/// admits: a test's bench of one owner, which its scale makes appropriate
/// (decision 0097 as amended 2026-12-23).
pub(crate) fn admitted(project: &str) -> String {
    let separated = if project.ends_with('\n') { "" } else { "\n" };
    format!("{project}{separated}{}", admitting())
}

/// Whether the acceptance tests build the fixture whose project's file is
/// `project` -- its directory under atomos-cli's `data/machines` the
/// fixture's name -- with an administrator admitted: all but those
/// atomos-cli's `data/built-without-an-administrator.tsv` lists, the one
/// list of them.
pub(crate) fn admitted_in_its_tests(project: &std::path::Path) -> bool {
    let list = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../atomos-cli/data/built-without-an-administrator.tsv"
    ))
    .expect("atomos-cli's list of the fixtures built without an administrator");
    let fixture = project
        .parent()
        .and_then(std::path::Path::file_name)
        .and_then(|name| name.to_str())
        .expect("a fixture's directory");
    !list
        .lines()
        .filter(|line| !line.starts_with('#'))
        .any(|line| line.split('\t').next() == Some(fixture))
}

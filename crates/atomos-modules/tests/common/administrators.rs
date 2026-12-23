// SPDX-License-Identifier: Apache-2.0

//! An administrator admitted to a project as the acceptance tests admit one:
//! what a fixture of atomos-cli's is read with here, as its tests build it
//! -- every machine of such a project takes pushed versions (decision 0098),
//! and `updates` is refused in a project without one.
//!
//! atomos-config's tests hold the same helper in theirs: the testkit, where
//! a helper two crates' tests need goes, depends on this crate, so each
//! holds it (§5d rule 30), and the fixtures it admits to are the one list,
//! atomos-cli's.

use atomos_vault::administrator::rights::{Grant, Grants, Scope};
use atomos_vault::administrator::{Administrator, Appointment, Day, PrivateKey};

/// The mail of the administrator [`admitting`] admits.
const MAIL: &str = "tester@example.org";

/// The project's owner [`admitting`] admits: `tester`, at [`MAIL`], with a
/// key of the test's own that admitted itself, from today for a year --
/// its key, and its lines as `atomos admin init` writes them into a
/// project's file. Made once for every test of a run.
fn owner() -> &'static (PrivateKey, String) {
    static OWNER: std::sync::OnceLock<(PrivateKey, String)> = std::sync::OnceLock::new();
    OWNER.get_or_init(|| {
        let key = PrivateKey::generate().expect("a key of the test's own");
        let lines = "administrators:\n".to_owned()
            + &entry(
                "tester",
                &key,
                &Appointment::owner(MAIL),
                "      - right: full\n",
                &key,
            );
        (key, lines)
    })
}

/// The lines that admit one administrator, `tester`, the project's owner
/// ([`owner`]).
fn admitting() -> &'static str {
    &owner().1
}

/// The list's entry of `name`, whose key is `key`, admitted by `by` to
/// `appointment` -- its rights written as `rights`, the lines under
/// `rights:` -- from today for a year, as `atomos admin add` writes it.
fn entry(
    name: &str,
    key: &PrivateKey,
    appointment: &Appointment,
    rights: &str,
    by: &PrivateKey,
) -> String {
    let created = Day::of(std::time::SystemTime::now());
    let record = Administrator {
        name: name.to_owned(),
        key: key.public().expect("its public half"),
        created,
        expires: created.years_later(1),
    };
    let signature = record
        .admitted_by(by, appointment)
        .expect("signed")
        .to_string();
    let mut lines = format!(
        "  - name: {name}\n    mail: {}\n{}    key: {}\n    created: {created}\n    expires: \
         {}\n    rights:\n{rights}    admitted:\n      by: tester\n      signature: |\n",
        appointment.mail,
        if appointment.external {
            "    external: true\n"
        } else {
            ""
        },
        record.key,
        record.expires
    );
    for line in signature.lines() {
        lines.push_str("        ");
        lines.push_str(line);
        lines.push('\n');
    }
    lines
}

/// The lines under `rights:` that write `grant`, as `atomos admin add
/// --right` writes it.
fn written(grant: &Grant) -> String {
    use std::fmt::Write as _;
    let listed = |key: &str, members: &std::collections::BTreeSet<String>| {
        members
            .iter()
            .fold(format!("        {key}:\n"), |mut lines, member| {
                let _ = writeln!(lines, "          - {member}");
                lines
            })
    };
    let scope = match &grant.scope {
        Scope::Project => String::new(),
        Scope::Machines(machines) => listed("machines", machines),
        Scope::Sites(sites) => listed("sites", sites),
    };
    format!("      - right: {}\n{scope}", grant.right.word())
}

/// The project's file `project`, with [`owner`]'s `tester` admitted and,
/// after them, each of `others` -- a name and the one right they hold --
/// admitted by tester, each by a key of its own; and the project
/// acknowledging that it has one owner (`single-administrator`, decision
/// 0097) beside what it acknowledges already.
pub(crate) fn admitting_others(project: &str, others: &[(&str, Grant)]) -> String {
    let separated = if project.ends_with('\n') { "" } else { "\n" };
    let mut admitted = format!("{project}{separated}{}", admitting());
    for (name, grant) in others {
        let appointment = Appointment {
            mail: format!("{name}@example.org"),
            external: false,
            rights: Grants::new(vec![grant.clone()]).expect("a grant of the catalogue"),
        };
        let key = PrivateKey::generate().expect("a key of the test's own");
        admitted.push_str(&entry(
            name,
            &key,
            &appointment,
            &written(grant),
            &owner().0,
        ));
    }
    let entry = "  - warning: single-administrator\n    because: a test's bench, whose one \
                 administrator is the test itself\n";
    match admitted.split_once("\nacknowledge:\n") {
        Some((before, after)) => format!("{before}\nacknowledge:\n{entry}{after}"),
        None => format!("{admitted}acknowledge:\n{entry}"),
    }
}

/// The project's file `project`, with the administrator [`admitting`]
/// admits, and the project acknowledging that it has one administrator
/// (`single-administrator`, decision 0097) beside what it acknowledges
/// already: a test's bench has one administrator by design, as atomos-cli's
/// tests acknowledge theirs.
pub(crate) fn admitted(project: &str) -> String {
    admitting_others(project, &[])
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

// SPDX-License-Identifier: Apache-2.0

//! An administrator admitted to a project as the acceptance tests admit one:
//! what a fixture is read with here, as its tests build it -- every machine
//! of such a project takes pushed versions (decision 0098), and `updates`
//! is refused in a project without one.
//!
//! atomos-modules' tests hold the same helper in theirs: the testkit, where
//! a helper two crates' tests need goes, depends on that crate, so each
//! holds it (§5d rule 30).

use atomos_vault::administrator::{Administrator, Appointment, Day, PrivateKey};

/// The mail of the administrator [`admitting`] admits.
const MAIL: &str = "tester@example.org";

/// The lines that admit one administrator, `tester`, at [`MAIL`], with a
/// key of the test's own that admitted itself as the project's owner, from
/// today for a year -- as `atomos admin init` writes them into a project's
/// file. Made once for every test of a run.
fn admitting() -> &'static str {
    static ADMITTING: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ADMITTING.get_or_init(|| {
        let key = PrivateKey::generate().expect("a key of the test's own");
        let created = Day::of(std::time::SystemTime::now());
        let record = Administrator {
            name: "tester".to_owned(),
            key: key.public().expect("its public half"),
            created,
            expires: created.years_later(1),
        };
        let signature = record
            .admitted_by(&key, &Appointment::owner(MAIL))
            .expect("signed")
            .to_string();
        let mut lines = format!(
            "administrators:\n  - name: tester\n    mail: {MAIL}\n    key: {}\n    created: \
             {created}\n    expires: {}\n    rights:\n      - right: full\n    admitted:\n      \
             by: tester\n      signature: |\n",
            record.key, record.expires
        );
        for line in signature.lines() {
            lines.push_str("        ");
            lines.push_str(line);
            lines.push('\n');
        }
        lines
    })
}

/// Why a test's bench acknowledges that it has one administrator
/// (`single-administrator`, decision 0097), as [`admitted`] writes it: the
/// bench's own acknowledgement, which answers whatever its machines weigh
/// -- one that answers no finding is not held stale.
pub(crate) const BENCH: &str = "a test's bench, whose one administrator is the test itself";

/// The choices a project's first administrator makes apply, with the
/// values recommended (M9.63): how long after its publication a version
/// must be running, where a project's file does not write them already.
const SIGNING: &str = "updates:\n  restart_within: 7d\n  restart_within_exploited: 2d\n";

/// The project's file `project`, with the administrator [`admitting`]
/// admits, the choices that apply from then on ([`SIGNING`]), and the
/// project acknowledging that it has one (`single-administrator`, decision
/// 0097) beside what it acknowledges already: a test's bench has one
/// administrator by design, as atomos-cli's tests acknowledge theirs.
pub(crate) fn admitted(project: &str) -> String {
    let separated = if project.ends_with('\n') { "" } else { "\n" };
    let signing = if project.contains("\nupdates:") {
        ""
    } else {
        SIGNING
    };
    let admitted = format!("{project}{separated}{signing}{}", admitting());
    let entry = format!("  - warning: single-administrator\n    because: {BENCH}\n");
    match admitted.split_once("\nacknowledge:\n") {
        Some((before, after)) => format!("{before}\nacknowledge:\n{entry}{after}"),
        None => format!("{admitted}acknowledge:\n{entry}"),
    }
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

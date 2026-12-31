// SPDX-License-Identifier: Apache-2.0

//! A desktop without a pool, as `atomos validate` says it: held for its
//! people's homes, which lie in memory, until the configuration says why its
//! desktop starts clean (REQ-CONFIG-730; D-20261229-1348, decision 0094).

/// Verifies: REQ-CONFIG-730. Technique: partition. Oracle: approved.
///
/// A desktop without a pool, as `validate` says it: the reference
/// project's desks with their acknowledgement of `state-in-memory` taken
/// out, held for the home of their person, and as the project writes them,
/// acknowledging it, built with their reason -- each finding's lines
/// approved (`tests/golden/homes/`). The partition is whether the
/// configuration says why its desktop starts clean. The laptop of
/// examples/laptop-desktop keeps a pool, and is said nothing of: a pooled
/// desktop's home on no dataset of it is 04-homefolder's (M6.39's open
/// item H1), unwarned until then.
pub(super) fn a_desktop_without_a_pool_is_held_for_its_homes_until_it_says_why() {
    let golden = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/homes");
    let at = tempfile::Builder::new()
        .prefix("atomos-validate-homes-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    super::common::copied(std::path::Path::new(super::REFERENCE), at.path());
    let desk = at.path().join("desk.atomos.yaml");
    let text = std::fs::read_to_string(&desk).expect("the desks' file");
    let unacknowledged = text
        .split_once("  - warning: state-in-memory\n")
        .map(|(before, after)| {
            let rest: String = after
                .split_inclusive('\n')
                .skip_while(|line| line.starts_with("    "))
                .collect();
            format!("{before}{rest}")
        })
        .expect("the desks acknowledge state-in-memory");
    std::fs::write(&desk, unacknowledged).expect("written");
    let said = |out: std::process::Output| {
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let (valid, held) = said(
        super::atomos()
            .args(["validate", "desk.atomos.yaml"])
            .current_dir(at.path())
            .output()
            .expect("it runs"),
    );
    assert!(!valid, "{held}");
    atomos_testkit::golden::held(
        golden.join("desk-held.txt"),
        the_finding_s_lines(&held, "state-in-memory"),
    );
    std::fs::write(&desk, &text).expect("written");
    let (valid, built) = said(
        super::atomos()
            .args(["validate", "desk.atomos.yaml"])
            .current_dir(at.path())
            .output()
            .expect("it runs"),
    );
    assert!(valid, "{built}");
    atomos_testkit::golden::held(
        golden.join("desk-acknowledged.txt"),
        the_finding_s_lines(&built, "state-in-memory"),
    );
    let (valid, pooled) = said(
        super::atomos()
            .args(["validate", "kq7zvx.atomos.yaml"])
            .current_dir(std::path::Path::new(super::EXAMPLES).join("laptop-desktop"))
            .output()
            .expect("it runs"),
    );
    assert!(valid, "{pooled}");
    assert_eq!(
        the_finding_s_lines(&pooled, "state-in-memory"),
        "",
        "{pooled}"
    );
}

/// The lines `validate` said of the finding `id`: each line that names it,
/// with the indented lines beneath it.
fn the_finding_s_lines(said: &str, id: &str) -> String {
    let named = format!("[{id}]");
    let mut within = false;
    let mut lines = String::new();
    for line in said.lines() {
        within = line.contains(&named) || (within && line.starts_with(' '));
        if within {
            lines.push_str(line);
            lines.push('\n');
        }
    }
    lines
}

// SPDX-License-Identifier: Apache-2.0

//! `examples/office` copied and broken by a list of changes, and what
//! `atomos validate .` says of the copy: the refusals' cases and a secret's
//! in a field of text read the office the one way.

use super::atomos;
use super::common::seconds_elided;

/// `examples/office` copied, each of `changes` made in the copy -- a line
/// of a file replaced, or the file removed where the line is empty -- and
/// `atomos validate .` run there: how it ended, and both its streams, each
/// step's time elided.
pub(super) fn office_broken(
    case: &str,
    changes: &[(&str, &str, &str)],
) -> (std::process::ExitStatus, String) {
    let office = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/office");
    let at = tempfile::Builder::new()
        .prefix("atomos-validate-refusals-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    for file in std::fs::read_dir(&office).expect("the office") {
        let file = file.expect("a file of the office").path();
        let name = file.file_name().expect("a name");
        std::fs::copy(&file, at.path().join(name)).expect("copied");
    }
    for (file, line, broken) in changes {
        let path = at.path().join(file);
        if line.is_empty() {
            std::fs::remove_file(&path).expect("removed");
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("the file");
        assert_eq!(text.matches(line).count(), 1, "{case}: {line:?} in {file}");
        std::fs::write(&path, text.replacen(line, broken, 1)).expect("broken");
    }
    let out = atomos()
        .args(["validate", "."])
        .current_dir(at.path())
        .output()
        .expect("it runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status, seconds_elided(&said))
}

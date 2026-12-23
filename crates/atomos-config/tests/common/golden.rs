// SPDX-License-Identifier: Apache-2.0

//! What a refusal says, held to its golden copy under `tests/golden/`.

/// `written` held to the golden copy `tests/golden/<case>.txt`: a
/// difference is a failure, unless `ATOMOS_BLESS=1` says the new is the
/// right one -- and then it is written, for a person to review as a diff.
pub(crate) fn held(case: &str, written: &str) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(format!("{case}.txt"));
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("the golden directory");
        std::fs::write(&path, written).expect("the golden copy");
        return;
    }
    let golden = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!(
            "{} is not there: write it with ATOMOS_BLESS=1 and read what it holds",
            path.display()
        )
    });
    assert!(
        golden == written,
        "what is said differs from {}; if the change is meant, ATOMOS_BLESS=1 writes it \
         again, for the diff to be read\n--- golden\n{golden}\n--- said\n{written}",
        path.display()
    );
}

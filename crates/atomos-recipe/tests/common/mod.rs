// SPDX-License-Identifier: Apache-2.0

//! What the recipe crate's tests share: a golden file held to what is made
//! now, written again under `ATOMOS_BLESS=1`.

/// Whether the file at `path` is `text`, writing it under `ATOMOS_BLESS=1`.
pub(crate) fn blessed(path: &std::path::Path, text: &str) {
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("its directory");
        std::fs::write(path, text).expect("written");
    }
    let kept = std::fs::read_to_string(path).unwrap_or_else(|error| {
        panic!(
            "{} could not be read; ATOMOS_BLESS=1 writes it: {}",
            path.display(),
            atomos_error::said(&error)
        )
    });
    // Both said in full: what differs is read off the failure.
    assert_eq!(
        kept,
        text,
        "{} is other than what is made now; ATOMOS_BLESS=1 writes it again",
        path.display()
    );
}

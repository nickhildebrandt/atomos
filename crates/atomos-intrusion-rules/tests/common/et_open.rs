// SPDX-License-Identifier: Apache-2.0

//! The pinned ET Open rule set, unpacked from its vendored archive: the one
//! place every test of the engine reads it (decision 0402 §7).

use std::io::Cursor;
use std::path::PathBuf;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_methods::Gzip;

/// The archive's directory, `tests/fixtures/et-open`.
pub(crate) fn directory() -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", "et-open"]
        .iter()
        .collect()
}

/// The vendored archive's bytes.
pub(crate) fn archive() -> Vec<u8> {
    std::fs::read(directory().join("emerging.rules.tar.gz")).expect("the vendored archive")
}

/// The pin's form, `pin.tsv`: a key and its value, the columns its header
/// declares, as `cargo xtask intrusion-rules refresh` writes it.
pub(crate) const PIN: atomos_tsv::Form<2> = atomos_tsv::Form::new(["key", "value"]);

/// The pin's text.
pub(crate) fn pin() -> String {
    std::fs::read_to_string(directory().join("pin.tsv")).expect("the pin")
}

/// The pin's value of `key`, read by its form.
pub(crate) fn pinned(key: &str) -> String {
    PIN.rows(&pin())
        .map(|row| row.expect("a row of the pin's form").values)
        .find(|[name, _]| *name == key)
        .map(|[_, value]| value.to_owned())
        .expect("the pin names the key")
}

/// The archive's rule files and configuration files: each one's name
/// and text, in the archive's order.
pub(crate) fn members() -> Vec<(String, String)> {
    let unpacked = decode(
        Gzip::default(),
        &archive(),
        Bounds {
            expanded_bytes: 256 << 20,
            memory_bytes: PRESET_MEMORY,
        },
    )
    .expect("the archive's gzip");
    let mut reader = atomos_archive_read::tar::Reader::new(Cursor::new(unpacked));
    let mut out = Vec::new();
    while let Some(member) = reader.next_member().expect("a member") {
        let bytes = reader.contents(member.size).expect("its contents");
        let name = String::from_utf8(member.name).expect("a name of UTF-8");
        if let Some(name) = name.strip_prefix("rules/")
            && std::path::Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "rules" || extension == "config")
        {
            out.push((
                name.to_owned(),
                String::from_utf8(bytes).expect("a text of UTF-8"),
            ));
        }
    }
    out
}

/// The text of the member `name`.
pub(crate) fn member(members: &[(String, String)], name: &str) -> String {
    members
        .iter()
        .find(|(found, _)| found == name)
        .map(|(_, text)| text.clone())
        .expect("the member")
}

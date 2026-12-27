// SPDX-License-Identifier: Apache-2.0

//! A crate laid as cargo's directory source, as an offline build reads its
//! pinned crates (`[source.vendored-sources] directory = ...`): beside each
//! crate's files, the checksum file cargo holds it to. One writer of it,
//! for every place that lays a crate so (decision 0200, R9-4).

/// The checksum file's name, in each crate's directory.
pub const CHECKSUM_FILE: &str = ".cargo-checksum.json";

/// The checksum file of a crate whose package -- its `.crate` file -- has
/// the SHA-256 `package`, written as the lock records it: cargo holds the
/// crate to that checksum, the one its lock names, and to no file of it
/// besides (an empty `files`).
#[must_use]
pub fn checksum_file(package: &str) -> Vec<u8> {
    atomos_json::json!({ "files": {}, "package": package })
        .to_string()
        .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::checksum_file;

    #[test]
    fn a_crate_is_held_to_its_package_s_checksum_and_no_file_besides() {
        let package = "ab".repeat(32);
        assert_eq!(
            String::from_utf8(checksum_file(&package)).unwrap(),
            format!("{{\"files\":{{}},\"package\":\"{package}\"}}")
        );
        // Written as JSON, not pasted: what the lock holds cannot end the
        // string early.
        let read: atomos_json::Value = atomos_json::from_slice(&checksum_file("a\"b")).unwrap();
        assert_eq!(read["package"], "a\"b");
        assert_eq!(read["files"], atomos_json::json!({}));
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A line of the account databases, read by `atomos-accounts` as passwd(5)
//! and as group(5) -- a line of an image's `/etc/passwd`, of a machine's,
//! which a package's maintainer script or a person may have written (§7:
//! every parser boundary; decision 0290). The reading ends in an entry or a
//! refusal, never in a panic; an entry read is written as a line that reads
//! back to it, and a whole text is checked to its first line that is no
//! entry.
//!
//! Checksums: none.

/// One run: the line read as either database's, and each entry read
/// written again and read back to itself; the input, read as a whole
/// database, checked to the first line that is no entry.
fn exercise(data: &[u8]) {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    for database in [
        atomos_accounts::Database::Passwd,
        atomos_accounts::Database::Group,
    ] {
        let first = line
            .lines()
            .enumerate()
            .find(|(_, read)| !read.is_empty() && database.read(read).is_err())
            .map(|(index, _)| index + 1);
        assert_eq!(
            database
                .check(line)
                .map_err(|malformed| malformed.line)
                .err(),
            first,
            "a text is checked to its first line that is no entry"
        );
    }
    if let Ok(entry) = atomos_accounts::passwd::read(line) {
        assert_eq!(
            atomos_accounts::passwd::read(&entry.to_string()),
            Ok(entry),
            "a passwd entry written again reads back to itself"
        );
        assert!(
            entry
                .full_name()
                .is_none_or(|name| !name.is_empty() && !name.contains(',') && name.trim() == name),
            "a full name is the first GECOS field, trimmed and not empty"
        );
    }
    if let Ok(entry) = atomos_accounts::group::read(line) {
        assert_eq!(
            atomos_accounts::group::read(&entry.to_string()),
            Ok(entry),
            "a group entry written again reads back to itself"
        );
        assert!(
            entry
                .members()
                .all(|member| !member.is_empty() && !member.contains(',')),
            "a member is a name without a comma"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

// SPDX-License-Identifier: Apache-2.0

//! The names index as a search provider of the shell: what
//! `org.gnome.Shell.SearchProvider2` asks of a provider -- a result set for
//! the terms typed, a narrower one as the person types on, and each
//! result's name and description -- answered from the index, whatever
//! carries the questions (decision 0205; the session bus, once
//! `atomos-dbus` serves calls).
//!
//! A result's identifier is its file's URI (RFC 8089), as GNOME's Files
//! names its results: the identifier says the file itself, so a result
//! asked about after the index changed is still the file it was, and the
//! shell hands an activated result to whatever opens a URI. Its path is
//! percent-encoded (RFC 3986): every byte but the unreserved characters
//! and `/` -- a name that is no UTF-8 among them. An identifier the shell
//! hands back is read strictly ([`read`]): the scheme, the home's own path,
//! a path of names beneath it, and nothing else.
//!
//! The shell asks every provider at every keystroke; this one answers from
//! memory, in a few milliseconds for a million names (measurement 0151),
//! so a narrower result set is the search made again, exact, not a filter
//! of the last.

use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use crate::index::Index;
use crate::names::{Kind, is_name};

/// The most results a result set holds: more than the shell shows of any
/// provider.
pub const RESULTS: usize = 64;

/// What the shell shows of a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// Its identifier, as the result set gave it.
    pub id: String,
    /// Its name, as a person reads it: a name that is no UTF-8 with the
    /// bytes that are not shown as U+FFFD.
    pub name: String,
    /// The directory it is in, the home written `~`.
    pub description: String,
}

/// Why a result's identifier is none this provider gave.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// It is no URI of a file in the home.
    #[error("the identifier is no file URI beneath the home")]
    Outside,
    /// A percent sign is not followed by two hexadecimal digits, a
    /// character is one an encoded path does not hold, or the path is
    /// spelt otherwise than this provider spells it.
    #[error("the identifier is not percent-encoded as a result's is")]
    Encoding,
    /// A part of its path is no name a directory holds.
    #[error("the identifier's path holds a part that is no name")]
    Name,
}

/// The identifiers of the results for `terms`, best first, at most
/// [`RESULTS`]: `GetInitialResultSet`, and `GetSubsearchResultSet` alike.
#[must_use]
pub fn result_set(index: &Index, home: &Path, terms: &[String]) -> Vec<String> {
    result_set_until(index, home, terms, &|| false).unwrap_or_default()
}

/// [`result_set`], given up as soon as `stale` says so: none then.
#[must_use]
pub fn result_set_until(
    index: &Index,
    home: &Path,
    terms: &[String],
    stale: &(dyn Fn() -> bool + Sync),
) -> Option<Vec<String>> {
    Some(
        index
            .search_until(&terms.join(" "), RESULTS, stale)?
            .into_iter()
            .map(|hit| identifier(home, &hit.path))
            .collect(),
    )
}

/// What the shell shows of each result: `GetResultMetas`. An identifier
/// this provider did not give is passed over.
#[must_use]
pub fn metas(home: &Path, ids: &[String]) -> Vec<Meta> {
    ids.iter()
        .filter_map(|id| {
            let path = read(home, id).ok()?;
            let (directory, name) = match path.iter().rposition(|&byte| byte == b'/') {
                Some(slash) => (&path[..slash], &path[slash + 1..]),
                None => (&path[..0], &path[..]),
            };
            let mut description = String::from("~");
            if !directory.is_empty() {
                description.push('/');
                description.push_str(&String::from_utf8_lossy(directory));
            }
            Some(Meta {
                id: id.clone(),
                name: String::from_utf8_lossy(name).into_owned(),
                description,
            })
        })
        .collect()
}

/// The themed icon a result of `kind` is shown with where nothing better
/// is known of it.
#[must_use]
pub const fn icon(kind: Kind) -> &'static str {
    match kind {
        Kind::File => "text-x-generic",
        Kind::Directory | Kind::Closed => "folder",
    }
}

/// The identifier of the file at `path` beneath `home`: its URI.
#[must_use]
pub fn identifier(home: &Path, path: &[u8]) -> String {
    let home = trimmed(home);
    let mut uri = String::from("file://");
    encode(home, &mut uri);
    if !path.is_empty() || home.is_empty() {
        uri.push('/');
        encode(path, &mut uri);
    }
    uri
}

/// The home's path without a trailing `/`: one spelling of each home, so
/// `/home/ada/` names its files as `/home/ada` does; empty for `/`.
fn trimmed(home: &Path) -> &[u8] {
    let mut bytes = home.as_os_str().as_bytes();
    while let [rest @ .., b'/'] = bytes {
        bytes = rest;
    }
    bytes
}

/// `bytes` percent-encoded into `uri`: every byte but an unreserved
/// character and `/`, its two digits in upper case (RFC 3986 2.1).
fn encode(bytes: &[u8], uri: &mut String) {
    for &byte in bytes {
        if is_unreserved(byte) {
            uri.push(char::from(byte));
        } else {
            uri.push('%');
            uri.push_str(&atomos_hexadecimal::encode_upper([byte]));
        }
    }
}

/// Whether `byte` stands for itself in a result's identifier.
const fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/')
}

/// The path beneath `home` a result's identifier names, its names parted
/// by `/`: empty for the home itself.
///
/// # Errors
///
/// [`Malformed`] for an identifier that is not one this provider gives.
pub fn read(home: &Path, id: &str) -> Result<Vec<u8>, Malformed> {
    let encoded = id.strip_prefix("file://").ok_or(Malformed::Outside)?;
    let decoded = decode(encoded)?;
    let rest = decoded
        .strip_prefix(trimmed(home))
        .ok_or(Malformed::Outside)?;
    let path = match rest {
        [] => rest,
        [b'/', path @ ..] => path,
        _ => return Err(Malformed::Outside),
    };
    if !path.is_empty() && !path.split(|&byte| byte == b'/').all(is_name) {
        return Err(Malformed::Name);
    }
    // One spelling of each path: the one this provider writes.
    if identifier(home, path) != id {
        return Err(Malformed::Encoding);
    }
    Ok(path.to_vec())
}

/// A percent-encoded path's bytes.
fn decode(encoded: &str) -> Result<Vec<u8>, Malformed> {
    let bytes = encoded.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let digits = bytes.get(at + 1..at + 3).ok_or(Malformed::Encoding)?;
            let [one] =
                atomos_hexadecimal::decode_either_case(digits).map_err(|_| Malformed::Encoding)?;
            decoded.push(one);
            at += 3;
        } else if is_unreserved(byte) {
            decoded.push(byte);
            at += 1;
        } else {
            return Err(Malformed::Encoding);
        }
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::{any, prop, proptest};

    use super::{Malformed, Meta, icon, identifier, metas, read, result_set};
    use crate::names::Kind;

    #[test]
    fn an_identifier_is_the_file_s_uri_and_reads_back_to_its_path() {
        let home = Path::new("/home/ada");
        let id = identifier(home, b"Documents/Stra\xc3\x9fe 1.odt");
        assert_eq!(id, "file:///home/ada/Documents/Stra%C3%9Fe%201.odt");
        assert_eq!(
            read(home, &id).expect("read"),
            b"Documents/Stra\xc3\x9fe 1.odt"
        );
        assert_eq!(identifier(home, b""), "file:///home/ada");
        assert_eq!(read(home, "file:///home/ada").expect("read"), b"");
        assert_eq!(read(home, "file:///home/ada/%FF").expect("read"), b"\xff");
        // A home spelt with a trailing `/` names its files alike.
        let slashed = Path::new("/home/ada//");
        assert_eq!(identifier(slashed, b"x"), "file:///home/ada/x");
        assert_eq!(identifier(slashed, b""), "file:///home/ada");
        assert_eq!(read(slashed, "file:///home/ada/x").expect("read"), b"x");
        // The root as a home.
        let root = Path::new("/");
        assert_eq!(identifier(root, b""), "file:///");
        assert_eq!(identifier(root, b"etc"), "file:///etc");
        assert_eq!(read(root, "file:///").expect("read"), b"");
        assert_eq!(read(root, "file:///etc").expect("read"), b"etc");
    }

    #[test]
    fn an_identifier_this_provider_did_not_give_is_refused() {
        let home = Path::new("/home/ada");
        for (id, refused) in [
            ("http://home/ada/x", Malformed::Outside),
            ("file:///home/bob/x", Malformed::Outside),
            ("file:///home/adax", Malformed::Outside),
            ("file:///home/ada/a b", Malformed::Encoding),
            ("file:///home/ada/%4", Malformed::Encoding),
            ("file:///home/ada/%G0", Malformed::Encoding),
            ("file:///home/ada/%0G", Malformed::Encoding),
            // Spelt otherwise than this provider spells it.
            ("file:///home/ada/%ff", Malformed::Encoding),
            ("file:///home/ada/a%2Fb", Malformed::Encoding),
            ("file:///home/ada/%41", Malformed::Encoding),
            ("file:///home/ad%61/x", Malformed::Encoding),
            ("file:///home/ada/../bob", Malformed::Name),
            ("file:///home/ada/a//b", Malformed::Name),
            ("file:///home/ada/a/", Malformed::Name),
            ("file:///home/ada/", Malformed::Encoding),
            ("file:///home/ada/%00", Malformed::Name),
        ] {
            assert_eq!(read(home, id).map(drop), Err(refused.clone()), "{id}");
            assert_ne!(refused.to_string(), "");
        }
    }

    #[test]
    fn a_result_is_shown_by_its_name_and_its_directory() {
        let home = Path::new("/home/ada");
        let ids = [
            identifier(home, b"Documents/Report.odt"),
            identifier(home, b"notes.txt"),
            "file:///elsewhere".to_owned(),
            identifier(home, b"\xff.bin"),
        ];
        assert_eq!(
            metas(home, &ids),
            [
                Meta {
                    id: ids[0].clone(),
                    name: "Report.odt".to_owned(),
                    description: "~/Documents".to_owned(),
                },
                Meta {
                    id: ids[1].clone(),
                    name: "notes.txt".to_owned(),
                    description: "~".to_owned(),
                },
                Meta {
                    id: ids[3].clone(),
                    name: "\u{FFFD}.bin".to_owned(),
                    description: "~".to_owned(),
                },
            ]
        );
        assert_eq!(icon(Kind::File), "text-x-generic");
        assert_eq!(icon(Kind::Directory), "folder");
        assert_eq!(icon(Kind::Closed), "folder");
    }

    #[test]
    fn a_result_set_is_the_index_s_best_names_as_identifiers() {
        let home = tempfile::tempdir().expect("a home");
        std::fs::create_dir(home.path().join("Music")).expect("made");
        std::fs::write(home.path().join("Music/Caf\u{e9} del mar.flac"), b"").expect("written");
        std::fs::write(home.path().join("cafe.txt"), b"").expect("written");
        let opened =
            std::os::fd::OwnedFd::from(std::fs::File::open(home.path()).expect("the home"));
        let mut index = crate::index::Index::new(
            crate::home::Home::new(opened),
            crate::names::Names::new(),
            1,
        );
        index.rescan();
        let ids = result_set(&index, home.path(), &["CAFE".to_owned()]);
        let uri = |path: &str| format!("file://{}/{path}", home.path().display());
        assert_eq!(
            ids,
            [uri("cafe.txt"), uri("Music/Caf%C3%A9%20del%20mar.flac")]
        );
        assert_eq!(
            result_set(&index, home.path(), &["caf".to_owned(), "mar".to_owned()]),
            [uri("Music/Caf%C3%A9%20del%20mar.flac")]
        );
        assert_eq!(result_set(&index, home.path(), &[]), [] as [String; 0]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_path_of_names_reads_back_from_its_identifier(
            names in prop::collection::vec(prop::collection::vec(1_u8..=255, 1..16), 1..6)
        ) {
            let home = Path::new("/home/ada");
            if names.iter().all(|name| super::is_name(name)) {
                let path = names.join(&b'/');
                assert_eq!(read(home, &identifier(home, &path)).expect("read"), path);
            }
        }

        #[test]
        fn any_text_is_read_or_refused_without_a_panic(id in any::<String>()) {
            let _ = read(Path::new("/home/ada"), &id);
        }
    }
}

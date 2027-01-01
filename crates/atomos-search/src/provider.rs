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
//! shell hands an activated result to whatever opens a URI. It is written
//! and read by atomos's one `file` URI codec (`atomos_uri::file`, decision
//! 0366, amending 0205): its path escaped as GLib's `g_filename_to_uri`
//! escapes one -- a name that is no UTF-8 among them -- so that Files and
//! the search name one file by one URI. An identifier the shell hands back
//! is read strictly ([`read`]): the scheme, the home's own path, a path of
//! names beneath it, and only the spelling this provider writes.
//!
//! The shell asks every provider at every keystroke; this one answers from
//! memory, in a few milliseconds for a million names (measurement 0151),
//! so a narrower result set is the search made again, exact, not a filter
//! of the last.
//!
//! **Files' search** asks the same index for the names beneath the folder
//! it shows ([`found_until`], `atomos_search_interface::find`, roadmap
//! M22.54): the folder named by its URI, read as an identifier is; the
//! names found named by theirs, at most [`FOUND`] -- one more is looked
//! for, so that an answer says whether any was left out. A folder outside
//! the home, or one the index does not hold, is answered as not held, and
//! Files walks it itself.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use atomos_search_interface::RESULTS;
use atomos_search_interface::find::{FOUND, Find, Found};
use atomos_search_interface::provider::Meta;
use atomos_uri::file::{self, Host};

use crate::index::{Finding, Index};
use crate::names::{Kind, is_name};

atomos_error::error! {
    /// Why a result's identifier is none this provider gave.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// It is no URI of a file in the home.
        #[error("the identifier is no file URI beneath the home")]
        Outside,
        /// It is no `file` URI the one reader reads, or its path is spelt
        /// otherwise than this provider spells it.
        #[error("the identifier is not percent-encoded as a result's is")]
        Encoding,
        /// A part of its path is no name a directory holds.
        #[error("the identifier's path holds a part that is no name")]
        Name,
    }
}

/// The identifiers of the results for `terms`, best first, at most
/// [`RESULTS`]: `GetInitialResultSet`, and `GetSubsearchResultSet` alike.
///
/// # Errors
///
/// [`file::NotAbsolute`] for a home that is not absolute, whose files no
/// URI names ([`identifier`]).
pub fn result_set(
    index: &Index,
    home: &Path,
    terms: &[String],
) -> Result<Vec<String>, file::NotAbsolute> {
    result_set_until(index, home, terms, &|| false).unwrap_or_else(|| Ok(Vec::new()))
}

/// [`result_set`], given up as soon as `stale` says so: none then.
#[must_use]
pub fn result_set_until(
    index: &Index,
    home: &Path,
    terms: &[String],
    stale: &(dyn Fn() -> bool + Sync),
) -> Option<Result<Vec<String>, file::NotAbsolute>> {
    Some(
        index
            .search_until(&terms.join(" "), RESULTS, stale)?
            .into_iter()
            .map(|hit| identifier(home, &hit.path))
            .collect(),
    )
}

/// What the index answers to `find`, asked of the home at `home`: the
/// names beneath its folder that match, and the directories beneath it
/// held closed, given up as soon as `stale` says so -- none then.
///
/// # Errors
///
/// [`Malformed`] for a folder whose URI is spelt otherwise than an
/// identifier, or whose path holds a part that is no name. A folder
/// outside the home is no error: the index does not hold it.
pub fn found_until(
    index: &Index,
    home: &Path,
    find: &Find,
    stale: &(dyn Fn() -> bool + Sync),
) -> Result<Option<Found>, Malformed> {
    let folder = match read(home, &find.folder) {
        Ok(folder) => folder,
        Err(Malformed::Outside) => return Ok(Some(Found::Unheld)),
        Err(malformed) => return Err(malformed),
    };
    let finding = index.find(&folder, &find.text, find.hidden, FOUND + 1, stale);
    Ok(finding.map(|finding| match finding {
        Finding::Held {
            mut hits,
            mut closed,
        } => {
            let complete = hits.len() <= FOUND && closed.len() <= FOUND;
            hits.truncate(FOUND);
            closed.truncate(FOUND);
            // The home is an absolute path, or `read` refused every folder.
            let found = hits
                .iter()
                .filter_map(|hit| identifier(home, &hit.path).ok())
                .collect();
            let closed = closed
                .iter()
                .filter_map(|path| identifier(home, path).ok())
                .collect();
            Found::Held {
                found,
                complete,
                closed,
            }
        }
        Finding::Unheld => Found::Unheld,
    }))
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
///
/// # Errors
///
/// [`file::NotAbsolute`] for a home that is not absolute: which files it
/// holds depends on the folder it is taken in, and no URI names them.
pub fn identifier(home: &Path, path: &[u8]) -> Result<String, file::NotAbsolute> {
    let mut whole = trimmed(home).to_vec();
    if !path.is_empty() || whole.is_empty() {
        whole.push(b'/');
        whole.extend_from_slice(path);
    }
    file::write(Path::new(OsStr::from_bytes(&whole)))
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

/// The path beneath `home` a result's identifier names, its names parted
/// by `/`: empty for the home itself.
///
/// # Errors
///
/// [`Malformed`] for an identifier that is not one this provider gives.
pub fn read(home: &Path, id: &str) -> Result<Vec<u8>, Malformed> {
    let uri = file::read(id).map_err(|error| match error {
        file::Error::Scheme { .. } => Malformed::Outside,
        _ => Malformed::Encoding,
    })?;
    if uri.host != Host::Local {
        return Err(Malformed::Outside);
    }
    let rest = uri
        .path
        .as_os_str()
        .as_bytes()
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
    if identifier(home, path).as_deref() != Ok(id) {
        return Err(Malformed::Encoding);
    }
    Ok(path.to_vec())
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
        let id = identifier(home, b"Documents/Stra\xc3\x9fe 1.odt").expect("an absolute home");
        assert_eq!(id, "file:///home/ada/Documents/Stra%C3%9Fe%201.odt");
        assert_eq!(
            read(home, &id).expect("read"),
            b"Documents/Stra\xc3\x9fe 1.odt"
        );
        assert_eq!(identifier(home, b"").as_deref(), Ok("file:///home/ada"));
        assert_eq!(read(home, "file:///home/ada").expect("read"), b"");
        assert_eq!(read(home, "file:///home/ada/%FF").expect("read"), b"\xff");
        // Spelt as Files spells it: `g_filename_to_uri`'s bare bytes.
        let id = identifier(home, b"a=b!$&'()*+,:@;.txt").expect("an absolute home");
        assert_eq!(id, "file:///home/ada/a=b!$&'()*+,:@%3B.txt");
        assert_eq!(read(home, &id).expect("read"), b"a=b!$&'()*+,:@;.txt");
        // A home spelt with a trailing `/` names its files alike.
        let slashed = Path::new("/home/ada//");
        assert_eq!(
            identifier(slashed, b"x").as_deref(),
            Ok("file:///home/ada/x")
        );
        assert_eq!(identifier(slashed, b"").as_deref(), Ok("file:///home/ada"));
        assert_eq!(read(slashed, "file:///home/ada/x").expect("read"), b"x");
        // The root as a home.
        let root = Path::new("/");
        assert_eq!(identifier(root, b"").as_deref(), Ok("file:///"));
        assert_eq!(identifier(root, b"etc").as_deref(), Ok("file:///etc"));
        assert_eq!(read(root, "file:///").expect("read"), b"");
        assert_eq!(read(root, "file:///etc").expect("read"), b"etc");
        // A home that is not absolute names no file: GLib's
        // `g_filename_to_uri` refuses its paths alike.
        assert_eq!(
            identifier(Path::new("home/ada"), b"x"),
            Err(atomos_uri::file::NotAbsolute)
        );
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
            // An escaped zero is refused by the one reader, as no path's.
            ("file:///home/ada/%00", Malformed::Encoding),
            ("file://elsewhere/home/ada/x", Malformed::Outside),
            // Bare where the one writer leaves it so, as Files writes it.
            ("file:///home/ada/a%3Db", Malformed::Encoding),
        ] {
            assert_eq!(read(home, id).map(drop), Err(refused.clone()), "{id}");
            assert_ne!(refused.to_string(), "");
        }
    }

    #[test]
    fn a_result_is_shown_by_its_name_and_its_directory() {
        let home = Path::new("/home/ada");
        let ids = [
            identifier(home, b"Documents/Report.odt").expect("an absolute home"),
            identifier(home, b"notes.txt").expect("an absolute home"),
            "file:///elsewhere".to_owned(),
            identifier(home, b"\xff.bin").expect("an absolute home"),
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
            Ok(vec![
                uri("cafe.txt"),
                uri("Music/Caf%C3%A9%20del%20mar.flac")
            ])
        );
        assert_eq!(
            result_set(&index, home.path(), &["caf".to_owned(), "mar".to_owned()]),
            Ok(vec![uri("Music/Caf%C3%A9%20del%20mar.flac")])
        );
        assert_eq!(result_set(&index, home.path(), &[]), Ok(Vec::new()));
        // A home that is not absolute: its results have no URI.
        assert_eq!(
            result_set(&index, Path::new("home"), &["CAFE".to_owned()]),
            Err(atomos_uri::file::NotAbsolute)
        );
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
                let id = identifier(home, &path).expect("an absolute home");
                assert_eq!(read(home, &id).expect("read"), path);
            }
        }

        #[test]
        fn any_text_is_read_or_refused_without_a_panic(id in any::<String>()) {
            let _ = read(Path::new("/home/ada"), &id);
        }
    }
}

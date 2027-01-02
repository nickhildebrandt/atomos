// SPDX-License-Identifier: Apache-2.0

//! What each file a machine copies was copied from (roadmap M3.227): read
//! from the project when `atomos test` tests a machine it builds, and laid
//! in the test's layer as a record for the daemon on the machine
//! ([`atomos_test_world::sources`]), which holds the copies' claims to it
//! -- `files:content`, `files:replaced`, `files:mode` where no mode is
//! written, and `files:tree`.
//!
//! Each source a claim names is read from the directory of the machine's
//! file by the reader the build copied it with
//! ([`crate::program::sources_beside`]), so that the two cannot disagree on
//! what a source is: a file read whole and its mode Git's, a link as a
//! link, a tree walked with its dot-file answer -- and, without dot files,
//! the top-most dot names the walk leaves out, which the copy must not hold
//! either. The record holds a file's
//! SHA-256, never its bytes: an operator's file may be a secret, and what
//! the test's layer then carries is what anybody holding the image could
//! compute from the copy it carries already. An image tested on its own
//! has no record, and its copies' claims are said not asked.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_error::Error;
use atomos_modulekit::sources::{Source, Sources};
use atomos_test_world::sources::{Content, Laid};

/// The claims of a copy whose line names a file's source: its place and
/// its source after the kind.
const OF_A_FILE: [&str; 2] = ["file-matches-source", "mode-from-source"];

/// The claim of a copied tree: its place, its source and its dot-file
/// answer after the kind.
const OF_A_TREE: &str = "tree-matches-source";

/// What a tree's claim says where the copy takes the source's dot files.
const DOT_FILES: &str = "dotfiles";

/// The record of what each copy `claims` -- the image's claims file --
/// holds to was copied from, read beside `machine`, the machine's own file;
/// none where no claim is a copy's.
///
/// # Errors
///
/// A source that is not there or cannot be read, said with the claim and
/// the source, before anything is booted: the project changed since its
/// image was built.
pub(super) fn recorded(claims: &str, machine: &Path) -> Result<Option<String>, Error> {
    let sources = crate::program::sources_beside(machine);
    let mut copies: BTreeMap<String, Vec<Laid>> = BTreeMap::new();
    for line in claims.lines() {
        let fields: Vec<String> = line.split('\t').map(atomos_test_world::unescape).collect();
        let at = super::requests::kind_at(&fields);
        let (Some(kind), Some(place), Some(from)) =
            (fields.get(at), fields.get(at + 1), fields.get(at + 2))
        else {
            continue;
        };
        let tree = match kind.as_str() {
            kind if OF_A_FILE.contains(&kind) => None,
            OF_A_TREE => Some(fields.get(at + 3).is_some_and(|answer| answer == DOT_FILES)),
            _ => continue,
        };
        if copies.contains_key(place) {
            continue;
        }
        let laid = read(&sources, (place.as_str(), from.as_str()), tree).map_err(|why| {
            Error::message(format!(
                "the claim {} copies from {from:?}, and {why}",
                fields[0]
            ))
        })?;
        copies.insert(place.clone(), laid);
    }
    Ok((!copies.is_empty()).then(|| {
        copies
            .values()
            .flatten()
            .map(atomos_test_world::sources::written)
            .collect()
    }))
}

/// Every place the copy of `from` to `place` lays, as its source says:
/// one file or link, or -- `tree` its dot-file answer -- the tree's root,
/// every entry below it and each dot name it leaves out, as absent.
fn read(
    sources: &Sources,
    (place, from): (&str, &str),
    tree: Option<bool>,
) -> Result<Vec<Laid>, String> {
    let said = |error| atomos_error::said(&error);
    let laid = |relative: String, source| Laid {
        copy: place.to_owned(),
        relative,
        content: content(source),
    };
    match tree {
        None => Ok(vec![laid(String::new(), sources.read(from).map_err(said)?)]),
        Some(dot_files) => {
            let root = laid(String::new(), sources.tree_root(from).map_err(said)?);
            let (entries, left) = sources.walk_leaving(from, dot_files).map_err(said)?;
            Ok(std::iter::once(root)
                .chain(
                    entries
                        .into_iter()
                        .map(|(relative, source)| laid(relative, source)),
                )
                .chain(left.into_iter().map(|relative| Laid {
                    copy: place.to_owned(),
                    relative,
                    content: Content::Absent,
                }))
                .collect())
        }
    }
}

/// What a source says is at its copy's place: a file's digest and the mode
/// it gives, never its bytes; a link's target; a directory.
fn content(source: Source) -> Content {
    match source {
        Source::File {
            contents,
            executable,
        } => Content::File {
            sha256: atomos_cryptography::digest::content(&contents),
            mode: atomos_modulekit::sources::file_mode(executable),
        },
        Source::Symlink { target } => Content::Link { target },
        Source::Directory => Content::Directory,
    }
}

#[cfg(test)]
mod tests {
    //! The record of the copies' sources (roadmap M3.227), read beside the
    //! machine's file. Technique: equivalence partitions of the copies'
    //! claims -- a file, an executable one, a link, a tree with and without
    //! its dot files, one inside a claim about work not built, a place named
    //! by two claims -- and of what is no copy's; a source that cannot be
    //! read. Oracle: the files block's rules (docs/modules/files.md) and the
    //! workspace's one SHA-256; and no byte of a secret source in the
    //! record.

    use std::os::unix::ffi::OsStrExt as _;

    use atomos_test_world::sources::{Content, Laid, read};

    use super::recorded;

    /// A claim's line as the build writes it (docs/boot/testd.md): its id,
    /// level and origin, then the kind and its fields.
    fn claim(id: &str, kind_and_fields: &[&str]) -> String {
        let escaped: Vec<String> = kind_and_fields
            .iter()
            .map(|field| atomos_test_world::escape(field))
            .collect();
        format!("{id}\t1\tfiles.from:3\t{}\n", escaped.join("\t"))
    }

    fn file(copy: &str, relative: &str, bytes: &[u8], mode: u32) -> Laid {
        Laid {
            copy: copy.to_owned(),
            relative: relative.to_owned(),
            content: Content::File {
                sha256: atomos_cryptography::digest::content(bytes),
                mode,
            },
        }
    }

    /// A project's directory: the machine's file, a message of the day, a
    /// tool its owner may run, a link, and a site with a dot file.
    fn project() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        std::fs::write(at.join("gw.atomos.yaml"), "").expect("the machine's file");
        std::fs::write(at.join("motd"), "Welcome.\n").expect("a file");
        atomos_testkit::executable::write(at.join("run"), "#!/bin/sh\n", 0o700);
        std::os::unix::fs::symlink("motd", at.join("issue")).expect("a link");
        std::fs::create_dir_all(at.join("site/css")).expect("a tree");
        std::fs::write(at.join("site/index.html"), "<h1/>").expect("its index");
        std::fs::write(at.join("site/css/a.css"), "h1 {}").expect("its style");
        std::fs::write(at.join("site/.htaccess"), "Deny\n").expect("its dot file");
        directory
    }

    /// Verifies: REQ-TEST-861. Technique: partition. Oracle: specification.
    #[test]
    fn each_copy_s_source_is_recorded_as_the_build_reads_it_once_a_place() {
        let directory = project();
        let machine = directory.path().join("gw.atomos.yaml");
        let claims = [
            claim(
                "files:present/etc/motd",
                &["path-is", "/etc/motd", "anything"],
            ),
            claim(
                "files:content/etc/motd",
                &["file-matches-source", "/etc/motd", "./motd"],
            ),
            claim(
                "files:replaced/etc/motd",
                &["file-matches-source", "/etc/motd", "./motd"],
            ),
            claim(
                "files:mode/etc/motd",
                &["mode-from-source", "/etc/motd", "./motd"],
            ),
            claim(
                "files:mode/usr/local/bin/run",
                &[
                    "unbuilt",
                    "the reason",
                    "mode-from-source",
                    "/usr/local/bin/run",
                    "run",
                ],
            ),
            claim(
                "files:content/etc/issue",
                &["file-matches-source", "/etc/issue", "issue"],
            ),
            claim(
                "files:tree/srv/www",
                &["tree-matches-source", "/srv/www", "site", "no-dotfiles"],
            ),
            claim(
                "files:tree/srv/all",
                &["tree-matches-source", "/srv/all", "site", "dotfiles"],
            ),
        ]
        .concat();
        let record = recorded(&claims, &machine)
            .expect("read")
            .expect("a record");
        let directory = |copy: &str, relative: &str| Laid {
            copy: copy.to_owned(),
            relative: relative.to_owned(),
            content: Content::Directory,
        };
        assert_eq!(
            read(&record).expect("a record that reads"),
            [
                Laid {
                    copy: "/etc/issue".to_owned(),
                    relative: String::new(),
                    content: Content::Link {
                        target: "motd".to_owned(),
                    },
                },
                file("/etc/motd", "", b"Welcome.\n", 0o644),
                directory("/srv/all", ""),
                file("/srv/all", ".htaccess", b"Deny\n", 0o644),
                directory("/srv/all", "css"),
                file("/srv/all", "css/a.css", b"h1 {}", 0o644),
                file("/srv/all", "index.html", b"<h1/>", 0o644),
                directory("/srv/www", ""),
                directory("/srv/www", "css"),
                file("/srv/www", "css/a.css", b"h1 {}", 0o644),
                file("/srv/www", "index.html", b"<h1/>", 0o644),
                Laid {
                    copy: "/srv/www".to_owned(),
                    relative: ".htaccess".to_owned(),
                    content: Content::Absent,
                },
                file("/usr/local/bin/run", "", b"#!/bin/sh\n", 0o755),
            ]
        );
    }

    /// Verifies: REQ-TEST-861. Technique: partition. Oracle: specification.
    #[test]
    fn an_image_whose_claims_copy_nothing_is_handed_no_record() {
        let directory = project();
        let machine = directory.path().join("gw.atomos.yaml");
        let claims = [
            claim(
                "files:present/etc/motd",
                &["path-is", "/etc/motd", "anything"],
            ),
            "a line of no claim\n".to_owned(),
            claim(
                "files:content/etc/motd",
                &["file-matches-source", "/etc/motd"],
            ),
        ]
        .concat();
        assert_eq!(recorded(&claims, &machine).expect("read"), None);
        assert_eq!(recorded("", &machine).expect("read"), None);
    }

    /// Verifies: REQ-TEST-861. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_secret_source_is_recorded_by_its_digest_and_one_not_read_is_said_with_its_claim() {
        let directory = project();
        let at = directory.path();
        let machine = at.join("gw.atomos.yaml");
        // A secret beside it, copied: recorded by its digest alone. Shaped
        // as a key's armour around a body too short to be one, which the
        // secrets scan rightly refuses a real key's of.
        let key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        std::fs::write(at.join("key.pem"), key).expect("a secret");
        let secret = claim(
            "files:content/etc/ssl/key.pem",
            &["file-matches-source", "/etc/ssl/key.pem", "key.pem"],
        );
        let record = recorded(&secret, &machine)
            .expect("read")
            .expect("a record");
        assert!(
            !record.contains("PRIVATE KEY") && !record.contains("AAAA"),
            "{record}"
        );
        assert_eq!(
            read(&record).expect("a record that reads"),
            [file("/etc/ssl/key.pem", "", key.as_bytes(), 0o644)]
        );
        for (claims, why) in [
            (
                claim(
                    "files:content/etc/gone",
                    &["file-matches-source", "/etc/gone", "gone"],
                ),
                "the claim files:content/etc/gone copies from \"gone\", and ",
            ),
            (
                claim(
                    "files:tree/srv/www",
                    &["tree-matches-source", "/srv/www", "motd", "dotfiles"],
                ),
                "the claim files:tree/srv/www copies from \"motd\", and ",
            ),
            (
                claim(
                    "files:tree/srv/gone",
                    &["tree-matches-source", "/srv/gone", "gone", "dotfiles"],
                ),
                "the claim files:tree/srv/gone copies from \"gone\", and ",
            ),
        ] {
            let said = recorded(&[secret.clone(), claims].concat(), &machine)
                .expect_err("not there")
                .to_string();
            assert!(said.starts_with(why), "{said}");
        }
        // A tree whose entry the build cannot copy: a name that is no text.
        std::fs::write(
            at.join("site/css")
                .join(std::ffi::OsStr::from_bytes(b"\xff.css")),
            "",
        )
        .expect("a name of no text");
        let tree = claim(
            "files:tree/srv/www",
            &["tree-matches-source", "/srv/www", "site", "dotfiles"],
        );
        let said = recorded(&tree, &machine)
            .expect_err("not copied")
            .to_string();
        assert!(
            said.starts_with("the claim files:tree/srv/www copies from \"site\", and "),
            "{said}"
        );
    }
}

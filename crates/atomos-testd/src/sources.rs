// SPDX-License-Identifier: Apache-2.0

//! The claims of what a machine copies (roadmap M3.227): that a copied file
//! holds what its source holds (`file-matches-source`), that it has the mode
//! its source gives it where the copy declares none (`mode-from-source`),
//! and that a copied tree holds what its source tree holds, and nothing a
//! copy without dot files leaves out (`tree-matches-source`) -- each held to
//! the record `atomos test` lays in the test's layer,
//! [`atomos_test_world::SOURCES`]: every source's SHA-256 and mode, a link's
//! target and a tree's every entry, read from the project by the reader the
//! build copied it with ([`atomos_test_world::sources`]).
//!
//! A tree holds each entry of its source, and may hold more: a copy lays
//! its source's entries into a directory other files may be laid into as
//! well, by the image or by another block, and those are their claims'.
//!
//! The machine judges, and nothing of a copy leaves it: the daemon reads
//! the file where it lies, takes its digest, and says whether it holds --
//! never a byte of the file, which may be a secret. A copy that holds is
//! said by what it was found to be: a file by its length and digest, as
//! every content the daemon answers by is (roadmap M0.268), which are its
//! source's; one that fails by neither.
//! Without the record -- an image tested without the project it was built
//! from -- the claims are not the machine's to answer, and are said so.

use std::fs::{File, Metadata};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_error::said;
use atomos_syscall::fs::{Mode, OFlags};
use atomos_test_answer::Said;
use atomos_test_world::claim::Check;
use atomos_test_world::sources::{Content, Laid, SHA256};

use crate::answer::{Answer, value};

/// Why a copy's claim is not the machine's where the test handed no
/// record: its source is the project's.
pub(crate) const UNHANDED: &str = "what the file was copied from is in the project it was built \
                                   from, which atomos test was not handed with the image";

/// The answer to a claim of `kind` with `fields` about what the machine
/// copies, held to the record the test laid; none for a claim of any other
/// kind.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    held_to(kind, fields, Path::new(atomos_test_world::SOURCES))
}

/// [`about`] of a typed claim: a copied file's, a copied file's mode's or
/// a copied tree's, held to the record `atomos test` handed; any other is
/// none of this module's.
pub(crate) fn of(check: &Check) -> Answer {
    let (kind, fields) = words(check);
    about(kind, &fields).unwrap_or_else(|| {
        Answer::Failed(format!(
            "the claim {kind:?} is no copy's, which only a copy's is held to"
        ))
    })
}

/// A copy's typed claim as [`held_to`] reads it: its kind and its fields
/// -- none for a claim of any other kind.
pub(crate) fn words(check: &Check) -> (&'static str, Vec<&str>) {
    match check {
        Check::FileMatchesSource { path, source } => {
            ("file-matches-source", vec![path.as_str(), source.as_str()])
        }
        Check::FileModeFromSource { path, source } => {
            ("mode-from-source", vec![path.as_str(), source.as_str()])
        }
        Check::TreeMatchesSource {
            path,
            source,
            dot_files,
        } => (
            "tree-matches-source",
            vec![
                path.as_str(),
                source.as_str(),
                if *dot_files {
                    "dotfiles"
                } else {
                    "no-dotfiles"
                },
            ],
        ),
        _ => ("", Vec::new()),
    }
}

/// [`about`], held to the record at `record`.
pub(crate) fn held_to(kind: &str, fields: &[&str], record: &Path) -> Option<Answer> {
    let place = match (kind, fields) {
        ("file-matches-source" | "mode-from-source", [path, _])
        | ("tree-matches-source", [path, _, _]) => *path,
        _ => return None,
    };
    let laid = match recorded(record, place) {
        Ok(laid) => laid,
        Err(answer) => return Some(answer),
    };
    let Some(root) = laid.iter().find(|laid| laid.relative.is_empty()) else {
        return Some(unrecorded(place));
    };
    Some(match (kind, &root.content) {
        ("file-matches-source", content @ (Content::File { .. } | Content::Link { .. })) => {
            match found_as(place, place, content) {
                Ok(found) => Answer::Ok(found),
                Err(why) => Answer::Failed(why),
            }
        }
        ("mode-from-source", Content::File { mode, .. }) => mode_holds(place, *mode),
        // A link has no mode of its own: the copy holds its source's where
        // it is the link its source is.
        ("mode-from-source", Content::Link { .. }) => match lstat(place) {
            Ok(Some(found)) if found.is_symlink() => Answer::Ok(value("a link")),
            Ok(Some(found)) => Answer::Failed(format!(
                "{place} is {}, where its source is a link",
                what(&found)
            )),
            Ok(None) => missing(place),
            Err(answer) => answer,
        },
        ("tree-matches-source", Content::Directory) => tree_holds(place, &laid),
        (_, content) => Answer::Unjudged(format!(
            "the record of the copies' sources says {place} was copied from {}, which a {kind} \
             claim is not made of",
            match content {
                Content::File { .. } => "a file",
                Content::Link { .. } => "a link",
                Content::Directory => "a tree",
                Content::Absent => "nothing",
            }
        )),
    })
}

/// Every place the copy to `place` laid, by the record at `record`, or the
/// answer where there is none to hold it to.
fn recorded(record: &Path, place: &str) -> Result<Vec<Laid>, Answer> {
    let text = match std::fs::read_to_string(record) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Answer::elsewhere(UNHANDED));
        }
        Err(error) => {
            return Err(Answer::Unjudged(format!(
                "the record of the copies' sources, {}, cannot be read: {}",
                record.display(),
                said(&error)
            )));
        }
    };
    let laid = atomos_test_world::sources::read(&text)
        .map_err(|error| Answer::Unjudged(format!("the test laid {}", said(&error))))?;
    let laid: Vec<Laid> = laid.into_iter().filter(|laid| laid.copy == place).collect();
    if laid.is_empty() {
        return Err(unrecorded(place));
    }
    Ok(laid)
}

/// The answer where the record names no copy at `place`: the test's, not
/// the machine's, fault.
fn unrecorded(place: &str) -> Answer {
    Answer::Unjudged(format!(
        "the record of the copies' sources names no copy at {place}: the test read another \
         configuration than the one the image was built from"
    ))
}

/// What is at `place`, not followed if it is a link; none where nothing
/// is, and the failure where it cannot be looked at.
fn lstat(place: &str) -> Result<Option<Metadata>, Answer> {
    match std::fs::symlink_metadata(place) {
        Ok(found) => Ok(Some(found)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Answer::Failed(format!(
            "{place} cannot be looked at: {}",
            said(&error)
        ))),
    }
}

/// The failure of a copy that is not there.
fn missing(place: &str) -> Answer {
    Answer::Failed(format!("{place} is not there"))
}

/// What a thing found is, in words.
fn what(found: &Metadata) -> &'static str {
    let kind = found.file_type();
    if kind.is_file() {
        "a file"
    } else if kind.is_dir() {
        "a directory"
    } else if kind.is_symlink() {
        "a link"
    } else {
        "neither a file, a directory nor a link"
    }
}

/// What is at `at`, held to `content`, its source's as the record says:
/// where it holds, what it was found to be -- a file of the same bytes, by
/// their length and digest; a link to the same target; a directory; or
/// nothing where the copy left a name out -- and otherwise how it differs,
/// said of it as `name`.
fn found_as(name: &str, at: &str, content: &Content) -> Result<Said, String> {
    let found = match std::fs::symlink_metadata(at) {
        Ok(found) => found,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return match content {
                Content::Absent => Ok(value("nothing")),
                _ => Err(format!("{name} is not there")),
            };
        }
        Err(error) => return Err(format!("{name} cannot be looked at: {}", said(&error))),
    };
    match content {
        Content::Absent => Err(format!("{name} is there, which the copy leaves out")),
        Content::File { sha256, .. } if found.is_file() => match digest(Path::new(at)) {
            Ok((length, held)) if held == *sha256 => Ok(Said::Digest {
                length,
                sha256: held,
            }),
            Ok(_) => Err(format!("{name} holds other bytes than its source")),
            Err(error) => Err(format!("{name} cannot be read: {}", said(&error))),
        },
        Content::Link { target } if found.is_symlink() => {
            // Where the link went between the two looks, it points at
            // nothing that could be said.
            let held = std::fs::read_link(at).ok();
            if held.as_deref() == Some(Path::new(target)) {
                Ok(value(target))
            } else {
                Err(format!(
                    "{name} points at {}, where its source points at {target}",
                    held.unwrap_or_default().display()
                ))
            }
        }
        Content::Directory if found.is_dir() => Ok(value("a directory")),
        Content::File { .. } | Content::Link { .. } | Content::Directory => Err(format!(
            "{name} is {}, where its source is {}",
            what(&found),
            match content {
                Content::File { .. } => "a file",
                Content::Link { .. } => "a link",
                Content::Directory | Content::Absent => "a directory",
            }
        )),
    }
}

/// Whether `place` has the mode `mode`, which its source gives it.
fn mode_holds(place: &str, mode: u32) -> Answer {
    match lstat(place) {
        Ok(Some(found)) if !found.is_file() => Answer::Failed(format!(
            "{place} is {}, where its source is a file",
            what(&found)
        )),
        Ok(Some(found)) => match found.permissions().mode() & 0o7777 {
            held if held == mode => Answer::Ok(value(format!("{held:o}"))),
            held => Answer::Failed(format!(
                "{place} is {held:o}, where its source gives it {mode:o}"
            )),
        },
        Ok(None) => missing(place),
        Err(answer) => answer,
    }
}

/// The length and SHA-256 of the regular file at `path`: a link put in its
/// place since it was looked at is refused, never followed, and a pipe
/// never waited on.
fn digest(path: &Path) -> Result<(u64, [u8; SHA256]), std::io::Error> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = File::from(atomos_syscall::fs::open(path, flags, Mode::empty())?);
    let mut sha256 = atomos_cryptography::digest::Hashing::content();
    let length = sha256.update_from(&mut &file)?;
    Ok((length, sha256.finish()))
}

/// Whether the tree at `place` holds each entry `laid` -- its source's
/// tree, as the record says -- holds: every name, of the same kind, each
/// file of the same bytes and each link to the same target; and none of
/// the dot names the copy left out.
fn tree_holds(place: &str, laid: &[Laid]) -> Answer {
    match lstat(place) {
        Ok(Some(found)) if found.is_dir() => {}
        Ok(Some(found)) => {
            return Answer::Failed(format!(
                "{place} is {}, where its source is a tree",
                what(&found)
            ));
        }
        Ok(None) => return missing(place),
        Err(answer) => return answer,
    }
    let entries: Vec<&Laid> = laid
        .iter()
        .filter(|entry| !entry.relative.is_empty())
        .collect();
    let differences: Vec<String> = entries
        .iter()
        .filter_map(|entry| {
            found_as(
                &entry.relative,
                &format!("{place}/{}", entry.relative),
                &entry.content,
            )
            .err()
        })
        .collect();
    if differences.is_empty() {
        Answer::Ok(value(format!("{} place(s) as its source's", entries.len())))
    } else {
        Answer::Failed(format!(
            "{place} differs from its source in {} place(s): {}",
            differences.len(),
            differences.join("; ")
        ))
    }
}

#[cfg(test)]
mod tests {
    //! The copies' claims held to the record of their sources (roadmap
    //! M3.227). Technique: equivalence partitions of each claim against a
    //! copy that holds and one broken each way it can be -- a byte changed,
    //! the mode, a link's target, a file missing or of another kind, a
    //! tree's entry taken away or changed, a name it leaves out laid --
    //! and of the record:
    //! absent, unreadable, refused, naming no such copy. Oracle: the files
    //! block's claims as `docs/boot/testd.md` states them, the digest the
    //! workspace's one SHA-256.

    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use atomos_test_answer::Said;
    use atomos_test_world::claim::Check;
    use atomos_test_world::sources::{Content, Laid, written};

    use super::{Answer, UNHANDED, held_to};
    use crate::answer::value;

    /// A copy's record line for `copy`'s entry `relative`, holding `content`.
    fn laid(copy: &Path, relative: &str, content: Content) -> Laid {
        Laid {
            copy: copy.display().to_string(),
            relative: relative.to_owned(),
            content,
        }
    }

    /// A file's record holding `bytes`, its source's mode `mode`.
    fn file(bytes: &[u8], mode: u32) -> Content {
        Content::File {
            sha256: atomos_cryptography::digest::content(bytes),
            mode,
        }
    }

    /// The record of `places`, written at `at`.
    fn record(at: &Path, places: &[Laid]) -> std::path::PathBuf {
        let path = at.join("sources");
        std::fs::write(&path, places.iter().map(written).collect::<String>())
            .expect("the record written");
        path
    }

    /// The answer to the claim `kind` about `place`, held to `record`.
    fn answer(kind: &str, place: &Path, record: &Path) -> Answer {
        let place = place.display().to_string();
        let mut fields = vec![place.as_str()];
        if kind == "tree-matches-source" {
            fields.extend(["./site", "no-dotfiles"]);
        } else {
            fields.push("./motd");
        }
        held_to(kind, &fields, record).expect("a copy's claim")
    }

    fn failed(answer: Answer) -> String {
        match answer {
            Answer::Failed(why) => why,
            other => panic!("it held, or was not judged: {other:?}"),
        }
    }

    /// Verifies: REQ-TEST-862. Technique: partition, fault-injection. Oracle: specification.
    #[test]
    fn a_copied_file_holds_its_source_s_bytes_and_mode_and_fails_each_change() {
        let directory = tempfile::tempdir().expect("a directory");
        let motd = directory.path().join("motd");
        let bytes = b"Welcome to the office.\n";
        std::fs::write(&motd, bytes).expect("the copy");
        // Its source's mode: the one it was made with, whatever the umask.
        let mode = std::fs::metadata(&motd)
            .expect("its mode")
            .permissions()
            .mode()
            & 0o7777;
        let at = record(directory.path(), &[laid(&motd, "", file(bytes, mode))]);
        assert_eq!(
            answer("file-matches-source", &motd, &at),
            Answer::Ok(Said::Digest {
                length: 23,
                sha256: atomos_cryptography::digest::content(bytes),
            })
        );
        assert_eq!(
            answer("mode-from-source", &motd, &at),
            Answer::Ok(value(format!("{mode:o}")))
        );

        // One byte changed.
        std::fs::write(&motd, b"Welcome to the office!\n").expect("changed");
        assert_eq!(
            failed(answer("file-matches-source", &motd, &at)),
            format!("{} holds other bytes than its source", motd.display())
        );
        // Its mode: held to a source that gives it another.
        let other = mode ^ 0o001;
        let elsewhere = tempfile::tempdir().expect("a directory");
        let other_at = record(elsewhere.path(), &[laid(&motd, "", file(bytes, other))]);
        assert_eq!(
            failed(answer("mode-from-source", &motd, &other_at)),
            format!(
                "{} is {mode:o}, where its source gives it {other:o}",
                motd.display()
            )
        );
        // Of another kind.
        std::fs::remove_file(&motd).expect("taken away");
        std::fs::create_dir(&motd).expect("a directory in its place");
        for kind in ["file-matches-source", "mode-from-source"] {
            assert_eq!(
                failed(answer(kind, &motd, &at)),
                format!(
                    "{} is a directory, where its source is a file",
                    motd.display()
                )
            );
        }
        // Missing.
        std::fs::remove_dir(&motd).expect("taken away");
        for kind in ["file-matches-source", "mode-from-source"] {
            assert_eq!(
                failed(answer(kind, &motd, &at)),
                format!("{} is not there", motd.display())
            );
        }
    }

    /// Verifies: REQ-TEST-862. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_copy_that_cannot_be_looked_at_or_read_fails() {
        // What cannot be read whoever asks, root too: the kernel's file of
        // a process's memory, a regular file whose first byte is no page
        // it maps; a setting of the kernel's that may only be written,
        // which not even root opens to read (proc_sys_permission); and a
        // place below a file, which is no place at all.
        let directory = tempfile::tempdir().expect("a directory");
        for unreadable in ["/proc/self/mem", "/proc/sys/vm/compact_memory"] {
            let place = Path::new(unreadable);
            let at = record(directory.path(), &[laid(place, "", file(b"x", 0o644))]);
            assert!(
                failed(answer("file-matches-source", place, &at))
                    .starts_with(&format!("{unreadable} cannot be read: ")),
                "{unreadable} was read"
            );
        }
        let plain = directory.path().join("plain");
        std::fs::write(&plain, b"x").expect("a file");
        let below = plain.join("motd");
        let link = Content::Link {
            target: "x".to_owned(),
        };
        for (kind, content) in [
            ("file-matches-source", file(b"x", 0o644)),
            ("mode-from-source", file(b"x", 0o644)),
            ("file-matches-source", link.clone()),
            ("mode-from-source", link),
            ("tree-matches-source", Content::Directory),
        ] {
            let at = record(directory.path(), &[laid(&below, "", content)]);
            assert!(
                failed(answer(kind, &below, &at))
                    .starts_with(&format!("{} cannot be looked at: ", below.display())),
                "{kind}"
            );
        }
    }

    /// Verifies: REQ-TEST-862. Technique: partition. Oracle: specification.
    #[test]
    fn a_copied_link_is_held_to_its_source_s_target() {
        let directory = tempfile::tempdir().expect("a directory");
        let link = directory.path().join("current");
        std::os::unix::fs::symlink("releases/7", &link).expect("the copy");
        let target = Content::Link {
            target: "releases/7".to_owned(),
        };
        let at = record(directory.path(), &[laid(&link, "", target)]);
        assert_eq!(
            answer("file-matches-source", &link, &at),
            Answer::Ok(value("releases/7"))
        );
        assert_eq!(
            answer("mode-from-source", &link, &at),
            Answer::Ok(value("a link"))
        );

        std::fs::remove_file(&link).expect("taken away");
        std::os::unix::fs::symlink("releases/6", &link).expect("another");
        assert_eq!(
            failed(answer("file-matches-source", &link, &at)),
            format!(
                "{} points at releases/6, where its source points at releases/7",
                link.display()
            )
        );
        std::fs::remove_file(&link).expect("taken away");
        std::fs::write(&link, b"releases/7").expect("a file in its place");
        for kind in ["file-matches-source", "mode-from-source"] {
            assert_eq!(
                failed(answer(kind, &link, &at)),
                format!("{} is a file, where its source is a link", link.display())
            );
        }
        std::fs::remove_file(&link).expect("taken away");
        for kind in ["file-matches-source", "mode-from-source"] {
            assert_eq!(
                failed(answer(kind, &link, &at)),
                format!("{} is not there", link.display())
            );
        }
    }

    /// A tree as a copy lays it: an index, a style sheet below a directory,
    /// an empty directory and a link -- and its record.
    fn tree(at: &Path) -> (std::path::PathBuf, Vec<Laid>) {
        let site = at.join("site");
        std::fs::create_dir_all(site.join("css")).expect("its directories");
        std::fs::create_dir(site.join("empty")).expect("an empty one");
        std::fs::write(site.join("index.html"), b"<h1>Office</h1>").expect("the index");
        std::fs::write(site.join("css/site.css"), b"h1 {}").expect("the style");
        std::os::unix::fs::symlink("index.html", site.join("home.html")).expect("a link");
        let laid = vec![
            laid(&site, "", Content::Directory),
            laid(&site, "css", Content::Directory),
            laid(&site, "css/site.css", file(b"h1 {}", 0o644)),
            laid(&site, "empty", Content::Directory),
            laid(
                &site,
                "home.html",
                Content::Link {
                    target: "index.html".to_owned(),
                },
            ),
            laid(&site, "index.html", file(b"<h1>Office</h1>", 0o644)),
        ];
        (site, laid)
    }

    /// Verifies: REQ-TEST-862. Technique: partition, fault-injection. Oracle: specification.
    #[test]
    fn a_copied_tree_holds_its_source_tree_and_fails_each_change_by_name() {
        let directory = tempfile::tempdir().expect("a directory");
        let (site, mut laid) = tree(directory.path());
        laid.push(Laid {
            copy: site.display().to_string(),
            relative: ".git".to_owned(),
            content: Content::Absent,
        });
        let at = record(directory.path(), &laid);
        let held = Answer::Ok(value("6 place(s) as its source's"));
        assert_eq!(answer("tree-matches-source", &site, &at), held);
        // More than its source holds is not the copy's: the directory may
        // be laid into by the image or by another block as well.
        std::fs::write(site.join("extra.html"), b"").expect("one more");
        assert_eq!(answer("tree-matches-source", &site, &at), held);

        std::fs::write(site.join("index.html"), b"<h1>Office!</h1>").expect("changed");
        std::fs::create_dir(site.join(".git")).expect("a name the copy leaves out");
        std::fs::remove_file(site.join("css/site.css")).expect("one less");
        std::fs::remove_dir(site.join("empty")).expect("a directory taken away");
        std::fs::write(site.join("empty"), b"").expect("a file in its place");
        std::fs::remove_file(site.join("home.html")).expect("a link taken away");
        std::os::unix::fs::symlink("extra.html", site.join("home.html")).expect("relinked");
        assert_eq!(
            failed(answer("tree-matches-source", &site, &at)),
            format!(
                "{} differs from its source in 5 place(s): css/site.css is not there; empty is \
                 a file, where its source is a directory; home.html points at extra.html, where \
                 its source points at index.html; index.html holds other bytes than its source; \
                 .git is there, which the copy leaves out",
                site.display()
            )
        );
    }

    /// Verifies: REQ-TEST-862. Technique: partition. Oracle: specification.
    #[test]
    fn a_tree_s_entry_of_another_kind_is_named_with_both_kinds() {
        let directory = tempfile::tempdir().expect("a directory");
        let (site, laid) = tree(directory.path());
        let at = record(directory.path(), &laid);
        std::fs::remove_file(site.join("index.html")).expect("taken away");
        std::os::unix::fs::symlink("x", site.join("index.html")).expect("a link instead");
        std::fs::remove_file(site.join("home.html")).expect("taken away");
        std::fs::create_dir(site.join("home.html")).expect("a directory instead");
        std::fs::remove_file(site.join("css/site.css")).expect("emptied");
        std::fs::remove_dir(site.join("css")).expect("taken away");
        std::os::unix::fs::symlink("x", site.join("css")).expect("a link instead");
        // A socket where the source has a file: neither of the three.
        std::fs::remove_dir(site.join("empty")).expect("taken away");
        let _listening =
            std::os::unix::net::UnixListener::bind(site.join("empty")).expect("a socket");
        assert_eq!(
            failed(answer("tree-matches-source", &site, &at)),
            format!(
                "{} differs from its source in 5 place(s): css is a link, where its source is a \
                 directory; css/site.css is not there; empty is neither a file, a directory \
                 nor a link, where its source is a directory; home.html is a directory, where \
                 its source is a link; index.html is a link, where its source is a file",
                site.display()
            )
        );
    }

    /// Verifies: REQ-TEST-862. Technique: partition. Oracle: specification.
    #[test]
    fn a_tree_that_is_not_a_directory_or_not_there_fails() {
        let directory = tempfile::tempdir().expect("a directory");
        let site = directory.path().join("site");
        let at = record(directory.path(), &[laid(&site, "", Content::Directory)]);
        assert_eq!(
            failed(answer("tree-matches-source", &site, &at)),
            format!("{} is not there", site.display())
        );
        std::fs::write(&site, b"").expect("a file in its place");
        assert_eq!(
            failed(answer("tree-matches-source", &site, &at)),
            format!("{} is a file, where its source is a tree", site.display())
        );
    }

    /// Verifies: REQ-TEST-862. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_tree_s_entry_that_cannot_be_looked_at_fails() {
        // Below a file where the source has a directory: no place at all,
        // whoever asks, root too.
        let directory = tempfile::tempdir().expect("a directory");
        let (site, laid) = tree(directory.path());
        let at = record(directory.path(), &laid);
        std::fs::remove_file(site.join("css/site.css")).expect("emptied");
        std::fs::remove_dir(site.join("css")).expect("taken away");
        std::fs::write(site.join("css"), b"").expect("a file in its place");
        let why = failed(answer("tree-matches-source", &site, &at));
        let start = format!(
            "{} differs from its source in 2 place(s): css is a file, where its source is a \
             directory; css/site.css cannot be looked at: ",
            site.display()
        );
        assert!(why.starts_with(&start), "{why}");
    }

    /// Verifies: REQ-TEST-862. Technique: partition. Oracle: specification.
    #[test]
    fn without_the_record_the_copies_are_the_project_s_to_answer() {
        let directory = tempfile::tempdir().expect("a directory");
        let motd = directory.path().join("motd");
        let none = directory.path().join("no record");
        for kind in [
            "file-matches-source",
            "mode-from-source",
            "tree-matches-source",
        ] {
            assert_eq!(
                answer(kind, &motd, &none),
                Answer::elsewhere(UNHANDED),
                "{kind}"
            );
        }
    }

    /// Verifies: REQ-TEST-862. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_record_that_cannot_be_held_to_judges_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let motd = directory.path().join("motd");
        std::fs::write(&motd, b"x").expect("the copy");
        let unjudged = |record: &Path| match answer("file-matches-source", &motd, record) {
            Answer::Unjudged(why) => why,
            other => panic!("judged: {other:?}"),
        };
        // Unreadable: a directory where the record is.
        assert!(unjudged(directory.path()).starts_with(&format!(
            "the record of the copies' sources, {}, cannot be read: ",
            directory.path().display()
        )));
        // Refused.
        let refused = directory.path().join("refused");
        std::fs::write(&refused, "fifo\t/a\t\t-\t-\n").expect("written");
        assert_eq!(
            unjudged(&refused),
            "the test laid sources, line 1: \"fifo\" is no kind of line -- a line is `file`, \
             `link`, `directory` or `absent`, and its fields"
        );
        // Naming no copy there, or no copy's own line.
        let unrecorded = format!(
            "the record of the copies' sources names no copy at {}: the test read another \
             configuration than the one the image was built from",
            motd.display()
        );
        let elsewhere = record(
            directory.path(),
            &[laid(Path::new("/etc/issue"), "", file(b"x", 0o644))],
        );
        assert_eq!(unjudged(&elsewhere), unrecorded);
        let below = record(directory.path(), &[laid(&motd, "a", file(b"x", 0o644))]);
        assert_eq!(unjudged(&below), unrecorded);
    }

    /// Verifies: REQ-TEST-862. Technique: partition. Oracle: specification.
    #[test]
    fn a_claim_of_another_kind_than_its_copy_s_judges_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let (site, entries) = tree(directory.path());
        let at = record(directory.path(), &entries);
        for (kind, place, said) in [
            ("file-matches-source", &site, "a tree"),
            ("mode-from-source", &site, "a tree"),
        ] {
            assert_eq!(
                answer(kind, place, &at),
                Answer::Unjudged(format!(
                    "the record of the copies' sources says {} was copied from {said}, which a \
                     {kind} claim is not made of",
                    place.display()
                ))
            );
        }
        let motd = directory.path().join("motd");
        let link = directory.path().join("link");
        let absent = directory.path().join(".git");
        let at = record(
            directory.path(),
            &[
                laid(&motd, "", file(b"x", 0o644)),
                laid(
                    &link,
                    "",
                    Content::Link {
                        target: "x".to_owned(),
                    },
                ),
                laid(&absent, "", Content::Absent),
            ],
        );
        assert_eq!(
            answer("file-matches-source", &absent, &at),
            Answer::Unjudged(format!(
                "the record of the copies' sources says {} was copied from nothing, which a \
                 file-matches-source claim is not made of",
                absent.display()
            ))
        );
        for (place, said) in [(&motd, "a file"), (&link, "a link")] {
            assert_eq!(
                answer("tree-matches-source", place, &at),
                Answer::Unjudged(format!(
                    "the record of the copies' sources says {} was copied from {said}, which a \
                     tree-matches-source claim is not made of",
                    place.display()
                ))
            );
        }
    }

    /// Verifies: REQ-TEST-862. Technique: partition. Oracle: specification.
    #[test]
    fn a_copy_of_another_kind_than_its_source_is_named_with_both() {
        // A link where the source is a file, and a socket -- neither a
        // file, a directory nor a link -- where it is a tree.
        let directory = atomos_testkit::shallow::directory("copy-kinds").expect("a directory");
        let motd = directory.path().join("motd");
        std::os::unix::fs::symlink("issue", &motd).expect("a link in its place");
        let site = directory.path().join("site");
        let _listening = std::os::unix::net::UnixListener::bind(&site).expect("a socket");
        let at = record(
            directory.path(),
            &[
                laid(&motd, "", file(b"x", 0o644)),
                laid(&site, "", Content::Directory),
            ],
        );
        for kind in ["file-matches-source", "mode-from-source"] {
            assert_eq!(
                failed(answer(kind, &motd, &at)),
                format!("{} is a link, where its source is a file", motd.display()),
                "{kind}"
            );
        }
        assert_eq!(
            failed(answer("tree-matches-source", &site, &at)),
            format!(
                "{} is neither a file, a directory nor a link, where its source is a tree",
                site.display()
            )
        );
    }

    /// Verifies: REQ-TEST-862. Technique: partition. Oracle: specification.
    #[test]
    fn a_claim_of_any_other_kind_is_not_a_copy_s() {
        let none = Path::new("/nonexistent/sources");
        assert_eq!(held_to("file-mode", &["/etc/motd", "644"], none), None);
        assert_eq!(held_to("file-matches-source", &["/etc/motd"], none), None);
        assert_eq!(held_to("tree-matches-source", &["/srv", "x"], none), None);
    }

    /// Verifies: REQ-TEST-862. Technique: partition. Oracle: specification.
    #[test]
    fn the_daemon_holds_the_copies_to_the_record_the_test_lays() {
        // Where no test laid one -- here -- the copies are not the
        // machine's to answer.
        assert_eq!(
            super::about("file-matches-source", &["/etc/motd", "./motd"]),
            Some(Answer::elsewhere(UNHANDED))
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! shared-mime-info's database, written by the build over the finished
//! tree from the packages' definitions under `/usr/share/mime/packages`
//! (`atomos_mime::compiled`): the cache every program of atomos and every
//! foreign one -- GLib's reader inside Chromium and GStreamer -- reads a
//! file's type from, each type's document its description is read from,
//! and the tree magic GIO guesses a mounted volume's type by. It replaces
//! `update-mime-database` among the image's cache builders (decision 0393):
//! the database is everything below `/usr/share/mime` but the definitions,
//! so what a package's trigger wrote there before is replaced whole. It is
//! written where the image holds shared-mime-info's own definitions,
//! `freedesktop.org.xml`, of the base types, as update-mime-database ran
//! only where its package was; an image without them has no database
//! (roadmap M22.607: atomos's own source of the base definitions, once
//! shared-mime-info leaves the images).

use std::path::Path;

use atomos_modulekit::rootfs::{Content, Rootfs};

use super::Error;

/// The database's directory, as the image keys it.
pub(crate) const DATABASE: &str = "usr/share/mime";

/// shared-mime-info's own definitions, of the base types.
const BASE: &str = "freedesktop.org.xml";

/// The packages' definitions, as the image keys them.
const PACKAGES: &str = "usr/share/mime/packages/";

/// The database of `rootfs`'s definitions written into it, in place of
/// every file below its directory but the definitions; nothing where it
/// holds no `freedesktop.org.xml`. Whether it wrote one.
///
/// # Errors
///
/// [`Error::MimeDatabase`] for a definition that cannot be compiled,
/// [`Error::MimePackageLinked`] for a definition that is a link or a
/// directory of definitions that is none, [`Error::MimeDatabaseLaid`] where
/// the tree refuses the database.
pub(crate) fn written(rootfs: &mut Rootfs) -> Result<bool, Error> {
    let directory = PACKAGES.trim_end_matches('/');
    if let Some(entry) = rootfs.entries().get(directory)
        && entry.content != Content::Directory
    {
        return Err(Error::MimePackageLinked {
            path: directory.to_owned(),
        });
    }
    let mut packages: Vec<(String, Vec<u8>)> = Vec::new();
    for (path, entry) in rootfs
        .entries()
        .range(PACKAGES.to_owned()..)
        .take_while(|(path, _)| path.starts_with(PACKAGES))
    {
        let Some(name) = path
            .strip_prefix(PACKAGES)
            .filter(|name| !name.contains('/'))
        else {
            continue;
        };
        match &entry.content {
            Content::File(contents) => packages.push((name.to_owned(), contents.clone())),
            Content::Directory => {}
            Content::Symlink(_) | Content::HardLink(_) => {
                if Path::new(name)
                    .extension()
                    .is_some_and(|extension| extension == "xml")
                {
                    return Err(Error::MimePackageLinked { path: path.clone() });
                }
            }
        }
    }
    // shared-mime-info's own definitions, the base types every other
    // package's build on (`text/plain`, `inode/directory`): without them the
    // image holds no database of its own, as update-mime-database ran only
    // where its package was.
    if !packages.iter().any(|(name, _)| name == BASE) {
        return Ok(false);
    }
    let borrowed: Vec<(&str, &[u8])> = packages
        .iter()
        .map(|(name, contents)| (name.as_str(), contents.as_slice()))
        .collect();
    let files =
        atomos_mime::compiled(&borrowed).map_err(|error| Error::MimeDatabase(Box::new(error)))?;
    let under = format!("{DATABASE}/");
    let stale: Vec<String> = rootfs
        .entries()
        .range(under.clone()..)
        .map(|(path, _)| path)
        .take_while(|path| path.starts_with(&under))
        .filter(|path| {
            let child = &path[under.len()..];
            !child.contains('/') && child != "packages"
        })
        .cloned()
        .collect();
    for path in stale {
        rootfs
            .remove(&format!("/{path}"))
            .map_err(Box::new)
            .map_err(Error::MimeDatabaseLaid)?;
    }
    for (path, contents) in files {
        rootfs
            .write(&format!("/{DATABASE}/{path}"), &contents, 0o644)
            .map_err(Box::new)
            .map_err(Error::MimeDatabaseLaid)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::Rootfs;

    use super::{DATABASE, written};

    /// A package of one type, `text/x-note`, named `*.note`.
    const NOTES: &[u8] = b"<?xml version=\"1.0\"?>\n\
        <mime-info xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\">\
        <mime-type type=\"text/x-note\"><comment>Note</comment><glob pattern=\"*.note\"/></mime-type>\
        </mime-info>";

    /// Verifies: decision 0393, the database written at the build's end in
    /// place of update-mime-database's. Technique: a tree of definitions, a
    /// file beside them that is none and a database a trigger left.
    /// Oracle: the database read back by atomos-mime, and the tree's paths.
    #[test]
    fn the_database_is_written_from_the_definitions_in_place_of_what_was_there() {
        let mut rootfs = Rootfs::new();
        for (path, contents) in [
            ("/usr/share/mime/packages/freedesktop.org.xml", NOTES),
            ("/usr/share/mime/packages/README", &b"not a definition"[..]),
            ("/usr/share/mime/globs2", b"50:text/x-old:*.old\n"),
            ("/usr/share/mime/text/x-old.xml", b"<mime-type/>"),
            ("/usr/share/mime-other/kept", b"kept"),
        ] {
            rootfs.write(path, contents, 0o644).expect("laid");
        }
        assert!(written(&mut rootfs).expect("written"));
        let database =
            atomos_mime::read(rootfs.read("/usr/share/mime/mime.cache").expect("a cache"))
                .expect("read back");
        assert_eq!(database.guess(Some("list.note"), None), "text/x-note");
        assert_eq!(database.types().collect::<Vec<_>>(), ["text/x-note"]);
        let comment = atomos_mime::comment(
            rootfs
                .read("/usr/share/mime/text/x-note.xml")
                .expect("its document"),
            &[],
        )
        .expect("read");
        assert_eq!(comment.as_deref(), Some("Note"));
        let below: Vec<&str> = rootfs
            .entries()
            .keys()
            .filter(|path| path.starts_with(&format!("{DATABASE}/")))
            .map(String::as_str)
            .collect();
        assert_eq!(
            below,
            [
                "usr/share/mime/mime.cache",
                "usr/share/mime/packages",
                "usr/share/mime/packages/README",
                "usr/share/mime/packages/freedesktop.org.xml",
                "usr/share/mime/text",
                "usr/share/mime/text/x-note.xml",
                "usr/share/mime/treemagic",
                "usr/share/mime/types",
            ]
        );
        assert_eq!(
            rootfs.read("/usr/share/mime-other/kept"),
            Some(&b"kept"[..])
        );
        assert_eq!(rootfs.entries()["usr/share/mime/mime.cache"].mode, 0o644);
    }

    /// Verifies: decision 0393, no database without shared-mime-info's own
    /// definitions: none in a tree of no definitions, and none in one of
    /// another package's alone, which would lack the base types.
    /// Technique: boundary, a tree of none and one without the base.
    /// Oracle: the tree left as it was.
    #[test]
    fn an_image_without_shared_mime_info_s_definitions_has_no_database_written() {
        let mut rootfs = Rootfs::new();
        rootfs
            .write("/usr/share/mime/globs2", b"kept", 0o644)
            .expect("laid");
        assert!(!written(&mut rootfs).expect("nothing to write"));
        assert_eq!(rootfs.read("/usr/share/mime/globs2"), Some(&b"kept"[..]));
        assert!(!rootfs.exists("/usr/share/mime/mime.cache"));
        rootfs
            .write("/usr/share/mime/packages/wireshark.xml", NOTES, 0o644)
            .expect("laid");
        assert!(!written(&mut rootfs).expect("nothing to write"));
        assert_eq!(rootfs.read("/usr/share/mime/globs2"), Some(&b"kept"[..]));
        assert!(!rootfs.exists("/usr/share/mime/mime.cache"));
    }

    /// Verifies: decision 0393, a definition the build cannot read stops
    /// it, named. Technique: error guessing, a package that is no XML.
    /// Oracle: the error and its causes.
    #[test]
    fn a_definition_that_cannot_be_compiled_stops_the_build_naming_its_package() {
        let mut rootfs = Rootfs::new();
        rootfs
            .write("/usr/share/mime/packages/broken.xml", b"<mime-info", 0o644)
            .expect("laid");
        rootfs
            .write("/usr/share/mime/packages/freedesktop.org.xml", NOTES, 0o644)
            .expect("laid");
        let said = written(&mut rootfs).expect_err("refused").to_string();
        assert_eq!(
            said,
            "shared-mime-info's database could not be compiled from the image's definitions"
        );
        assert!(
            atomos_error::said(&written(&mut rootfs).expect_err("refused")).contains("broken.xml"),
        );
    }

    /// Verifies: decision 0393, a definition the build would pass over
    /// stops it, named -- a link, or a directory of definitions that is a
    /// link -- where it would otherwise be missing from the database.
    /// Technique: error guessing, each kind of entry that is no file.
    /// Oracle: the error's path; a link of another name, and a directory
    /// beside the definitions with what is in it, passed over.
    #[test]
    fn a_definition_that_is_a_link_stops_the_build_naming_it() {
        let mut rootfs = Rootfs::new();
        rootfs
            .write("/usr/share/mime/packages/notes.xml", NOTES, 0o644)
            .expect("laid");
        rootfs
            .link("/usr/share/mime/packages/README", "notes.xml")
            .expect("linked");
        // A directory beside the definitions, and what is in it, are none.
        rootfs
            .write("/usr/share/mime/packages/old/notes.xml", b"<broken", 0o644)
            .expect("laid");
        written(&mut rootfs).expect("a link of another name passed over");
        rootfs
            .link("/usr/share/mime/packages/other.xml", "notes.xml")
            .expect("linked");
        assert_eq!(
            written(&mut rootfs).expect_err("refused").to_string(),
            "shared-mime-info's definitions hold /usr/share/mime/packages/other.xml, \
             which is no file the build reads"
        );
        let mut rootfs = Rootfs::new();
        rootfs
            .link("/usr/share/mime/packages", "/opt/definitions")
            .expect("linked");
        assert_eq!(
            written(&mut rootfs).expect_err("refused").to_string(),
            "shared-mime-info's definitions hold /usr/share/mime/packages, \
             which is no file the build reads"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What the configuration copied into an image (`files`), for the record and
//! the bill of materials (roadmap M4.105): each copy by its place and the
//! SHA-256 of every file of it the finished tree holds, and the documents
//! its supplier attached to it -- each by the SHA-256 of its bytes and what
//! it is to the copy, a bill of materials or statements on vulnerabilities
//! (decision 0281, R3 and R7).
//!
//! A copy's files are named as the copy takes them -- the one file, or each
//! file of the tree its source holds -- and their SHA-256 read from the
//! finished tree, once every step has run: what the bill says is what the
//! image carries there, whatever the source holds by the time anyone reads
//! the bill. A link the copy takes is copied as a link: it is recorded by
//! its target, and has no bytes a document could name. A document is read
//! again here, found and read as `validate` and the advisory step find and
//! read it ([`atomos_config::inputs::read_at_most`]), so that the record
//! names what the build attached and not what was there when the
//! configuration was checked.

use std::collections::BTreeSet;

use atomos_config::inputs::{self, Unread};
use atomos_config::schema::Config;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::sources::{self, Source, Sources};
use atomos_security_documents::attachment;
use atomos_security_documents::evidence::{Digest, Integrity};

use crate::manifest::{Attached, Copied, LaidFile, LaidLink, digest};

atomos_error::error! {
    /// Why what a copy brought in cannot be recorded.
    #[derive(Debug)]
    pub enum Error {
        /// A tree a copy takes cannot be read from where the configuration
        /// names it.
        #[error("reading the tree {0:?} a copy takes")]
        Tree(String, #[source] Box<sources::Error>),
        /// A document attached to a copy cannot be read from where the
        /// configuration names it.
        #[error("reading the security document {0:?} attached to a copy")]
        Unread(String, #[source] Unread),
        /// A document attached to a copy is none the build reads: it changed
        /// since the configuration was checked.
        #[error("reading the security document {0:?} attached to a copy")]
        Unreadable(String, #[source] attachment::Error),
        /// A document attached to a copy names the SHA-256 of other bytes than
        /// the finished tree holds of it: it changed, or the copy did, since
        /// the configuration was checked.
        #[error(
            "the security document {0:?} attached to a copy names sha256:{1}, and the image holds \
             other bytes there"
        )]
        OtherBytes(String, String),
        /// A file a copy took is not in the finished tree: a later step took
        /// it out.
        #[error("{0} was copied into the image, and the finished tree does not hold it")]
        Gone(String),
    }
}

/// Every copy of `config`'s, in its order, as the finished tree `rootfs`
/// holds it, with the documents attached to it read from `sources`.
///
/// # Errors
///
/// [`Error`], for a document that cannot be read or is none the build reads,
/// and for a file of a copy the finished tree does not hold.
pub(crate) fn copied(
    config: &Config,
    rootfs: &Rootfs,
    sources: &Sources,
) -> Result<Vec<Copied>, Error> {
    config
        .files
        .iter()
        .map(|file| {
            let to = file.to.value.trim_end_matches('/');
            let places = if file.is_recursive() {
                let dot_files = file.dot_files.as_ref().is_some_and(|answer| answer.value);
                sources
                    .walk(&file.from.value, dot_files)
                    .map_err(|error| Error::Tree(file.from.value.clone(), Box::new(error)))?
                    .into_iter()
                    .filter(|(_, source)| {
                        matches!(source, Source::File { .. } | Source::Symlink { .. })
                    })
                    .map(|(name, _)| format!("{to}/{name}"))
                    .collect()
            } else {
                vec![to.to_owned()]
            };
            let (files, links) = held_by(rootfs, places)?;
            let held: BTreeSet<Digest> = files
                .iter()
                .filter_map(|file| file.sha256.parse().ok())
                .collect();
            let documents = file
                .security_documents
                .iter()
                .map(|named| attached(sources, &named.value, &held))
                .collect::<Result<Vec<Attached>, Error>>()?;
            Ok(Copied {
                to: to.to_owned(),
                tree: file.is_recursive(),
                files,
                links,
                documents,
            })
        })
        .collect()
}

/// What the finished tree `rootfs` holds at each of a copy's `places`: a
/// file by the SHA-256 of its bytes, a link by its target.
fn held_by(rootfs: &Rootfs, places: Vec<String>) -> Result<(Vec<LaidFile>, Vec<LaidLink>), Error> {
    let mut files = Vec::new();
    let mut links = Vec::new();
    for path in places {
        match rootfs.entry(&path).map(|entry| &entry.content) {
            Some(Content::File(bytes)) => files.push(LaidFile {
                sha256: digest(bytes),
                path,
            }),
            Some(Content::Symlink(target)) => links.push(LaidLink {
                target: target.clone(),
                path,
            }),
            _ => return Err(Error::Gone(path)),
        }
    }
    Ok((files, links))
}

/// The document the configuration names `named`, read from `sources` and
/// held to `held`, the SHA-256 of the bytes the image holds of its copy, as
/// the check held it to the copy's source: its SHA-256 and what it is to
/// its copy.
fn attached(sources: &Sources, named: &str, held: &BTreeSet<Digest>) -> Result<Attached, Error> {
    let contents = inputs::read_at_most(
        &inputs::security_document(sources.root(), named),
        attachment::BYTES,
    )
    .map_err(|error| Error::Unread(named.to_owned(), error))?;
    let document =
        attachment::read(&contents).map_err(|error| Error::Unreadable(named.to_owned(), error))?;
    if let Integrity::Refused { named: other, .. } = document.integrity(held) {
        return Err(Error::OtherBytes(named.to_owned(), other.to_string()));
    }
    Ok(Attached {
        from: named.to_owned(),
        sha256: document.origin().sha256.to_string(),
        kind: document.referenced().word(),
    })
}

#[cfg(test)]
mod tests {
    use atomos_config::inputs::Unread;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sources::Sources;

    use super::{Error, copied};
    use crate::manifest::{Attached, Copied, LaidFile, LaidLink, digest};

    /// The supplier's program the copies of these tests bring in.
    const PROGRAM: &[u8] = b"the supplier's program";

    /// A supplier's bill of [`PROGRAM`], as its build wrote it.
    fn bill() -> String {
        format!(
            r#"{{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {{"component": {{"type": "application", "name": "shop",
                "hashes": [{{"alg": "SHA-256", "content": "{}"}}]}}}},
            "components": [{{"type": "library", "name": "a", "version": "1.0",
                "purl": "pkg:cargo/a@1.0"}}]}}"#,
            digest(PROGRAM)
        )
    }

    /// Statements on a vulnerability of [`PROGRAM`]'s, by its SHA-256.
    fn statements() -> String {
        format!(
            r#"{{"@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://supplier.example/vex/shop", "author": "Supplier",
            "timestamp": "2026-12-01T09:00:00Z", "version": 1,
            "statements": [{{"vulnerability": {{"name": "CVE-2025-1"}},
                "products": [{{"@id": "shop",
                    "hashes": {{"sha-256": "{}"}}}}],
                "status": "under_investigation"}}]}}"#,
            digest(PROGRAM)
        )
    }

    /// A project directory holding the program, its documents and a tree of
    /// a file, a nested one and a dot file; and `files`, its copies, read
    /// as one machine's configuration.
    fn project(files: &str) -> (tempfile::TempDir, atomos_config::schema::Config) {
        let at = tempfile::tempdir().expect("a directory");
        let write = |path: &str, contents: &[u8]| {
            let path = at.path().join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, contents).expect("written");
        };
        write("vendor/shop", PROGRAM);
        write("vendor/shop.cdx.json", bill().as_bytes());
        write("vendor/shop.openvex.json", statements().as_bytes());
        write("vendor/notes.txt", b"not a document atomos reads");
        write("site/index.html", b"<p>shop</p>");
        write("site/css/style.css", b"p {}");
        write("site/.hidden", b"left out");
        // A document named through a link, as a supplier's release is.
        std::os::unix::fs::symlink("shop.cdx.json", at.path().join("vendor/current.cdx.json"))
            .expect("a link");
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", &format!("files:\n{files}"))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (at, config)
    }

    /// An image holding `files`.
    fn image(files: &[(&str, &[u8])]) -> Rootfs {
        let mut rootfs = Rootfs::new();
        for (path, contents) in files {
            rootfs.write(path, contents, 0o644).expect("written");
        }
        rootfs
    }

    /// The image the copies of [`project`]'s bring in, all of them: the
    /// program, the tree and its link, and a link copied as a link.
    fn whole() -> Rootfs {
        let mut rootfs = image(&[
            ("/usr/local/bin/shop", PROGRAM),
            ("/srv/site/index.html", b"<p>shop</p>"),
            ("/srv/site/css/style.css", b"p {}"),
        ]);
        rootfs
            .link("/srv/site/latest.css", "css/style.css")
            .expect("linked");
        rootfs
            .link("/etc/shop/current.conf", "v2.conf")
            .expect("linked");
        rootfs
    }

    /// The copy of [`PROGRAM`], as the configuration writes it.
    const PROGRAM_COPY: &str = "  - from: ./vendor/shop\n    to: /usr/local/bin/shop\n";

    #[test]
    fn each_copy_is_recorded_by_the_files_the_image_holds_and_its_documents() {
        // Requirement: a copy is recorded by its place and the SHA-256 of
        // every file of it the finished image holds, with the documents its
        // supplier attached, each by the SHA-256 of its bytes and what it is
        // to the copy (decision 0281, R3 and R7; roadmap M4.105). Technique:
        // partitions -- one file with a bill and statements, a tree (its
        // dot file left out, as the copy leaves it, and a link in it) with
        // none, a link copied as a link, by its target, with an unbound
        // bill named through a link. Oracle: the fixtures' bytes, hashed;
        // the links' targets.
        let (at, config) = project(&format!(
            "{PROGRAM_COPY}    security_documents:\n      - ./vendor/shop.cdx.json\n      \
             - ./vendor/shop.openvex.json\n  - from: ./site\n    to: /srv/site\n    \
             recursive: true\n    dot_files: false\n  - from: ./vendor/current.conf\n    \
             to: /etc/shop/current.conf\n    security_documents: [./vendor/unbound.cdx.json]\n"
        ));
        std::os::unix::fs::symlink("css/style.css", at.path().join("site/latest.css"))
            .expect("a link");
        std::os::unix::fs::symlink("v2.conf", at.path().join("vendor/current.conf"))
            .expect("a link");
        let unbound = bill().replace(&digest(PROGRAM), "").replace(
            r#""hashes": [{"alg": "SHA-256", "content": ""}]"#,
            r#""hashes": []"#,
        );
        std::fs::write(at.path().join("vendor/unbound-1.cdx.json"), &unbound).expect("written");
        std::os::unix::fs::symlink(
            "unbound-1.cdx.json",
            at.path().join("vendor/unbound.cdx.json"),
        )
        .expect("a link");
        let recorded = copied(&config, &whole(), &Sources::new(at.path())).expect("recorded");
        let link = |path: &str, target: &str| LaidLink {
            path: path.to_owned(),
            target: target.to_owned(),
        };
        let file = |path: &str, contents: &[u8]| LaidFile {
            path: path.to_owned(),
            sha256: digest(contents),
        };
        assert_eq!(
            recorded,
            [
                Copied {
                    to: "/usr/local/bin/shop".to_owned(),
                    tree: false,
                    files: vec![file("/usr/local/bin/shop", PROGRAM)],
                    links: Vec::new(),
                    documents: vec![
                        Attached {
                            from: "./vendor/shop.cdx.json".to_owned(),
                            sha256: digest(bill().as_bytes()),
                            kind: "bom",
                        },
                        Attached {
                            from: "./vendor/shop.openvex.json".to_owned(),
                            sha256: digest(statements().as_bytes()),
                            kind: "exploitability-statement",
                        },
                    ],
                },
                Copied {
                    to: "/srv/site".to_owned(),
                    tree: true,
                    files: vec![
                        file("/srv/site/css/style.css", b"p {}"),
                        file("/srv/site/index.html", b"<p>shop</p>"),
                    ],
                    links: vec![link("/srv/site/latest.css", "css/style.css")],
                    documents: Vec::new(),
                },
                Copied {
                    to: "/etc/shop/current.conf".to_owned(),
                    tree: false,
                    files: Vec::new(),
                    links: vec![link("/etc/shop/current.conf", "v2.conf")],
                    documents: vec![Attached {
                        from: "./vendor/unbound.cdx.json".to_owned(),
                        sha256: digest(unbound.as_bytes()),
                        kind: "bom",
                    }],
                },
            ]
        );
    }

    #[test]
    fn what_cannot_be_recorded_is_refused_naming_it() {
        // Requirement: a copy whose document cannot be read, is none atomos
        // reads, or whose file a later step took out is refused, naming it
        // -- never recorded short (roadmap M4.105). Technique: one
        // partition each -- a document gone, a directory, a text, one about
        // other bytes than the image holds, one naming bytes of a link,
        // which holds none; a file gone from the image; a tree's source
        // gone. Oracle: the error variant and what it names.
        let attached =
            |document: &str| format!("{PROGRAM_COPY}    security_documents:\n      - {document}\n");
        let refused = |files: &str, rootfs: &Rootfs| {
            let (at, config) = project(files);
            copied(&config, rootfs, &Sources::new(at.path())).expect_err("refused")
        };
        let whole = whole();
        assert!(matches!(
            refused(&attached("./vendor/gone.cdx.json"), &whole),
            Error::Unread(named, Unread::Io(_)) if named == "./vendor/gone.cdx.json"
        ));
        assert!(matches!(
            refused(&attached("./site"), &whole),
            Error::Unread(named, Unread::NotAFile) if named == "./site"
        ));
        assert!(matches!(
            refused(&attached("./vendor/notes.txt"), &whole),
            Error::Unreadable(named, _) if named == "./vendor/notes.txt"
        ));
        // The bill names the program's bytes; the image holds others.
        assert!(matches!(
            refused(
                &attached("./vendor/shop.cdx.json"),
                &image(&[("/usr/local/bin/shop", b"another build")])
            ),
            Error::OtherBytes(named, sha256)
                if named == "./vendor/shop.cdx.json" && sha256 == digest(PROGRAM)
        ));
        // The image holds a link where the program was copied: no bytes the
        // bill names.
        let mut linked = Rootfs::new();
        linked
            .link("/usr/local/bin/shop", "shop-1")
            .expect("linked");
        assert!(matches!(
            refused(&attached("./vendor/shop.cdx.json"), &linked),
            Error::OtherBytes(named, sha256)
                if named == "./vendor/shop.cdx.json" && sha256 == digest(PROGRAM)
        ));
        assert!(matches!(
            refused(PROGRAM_COPY, &image(&[])),
            Error::Gone(path) if path == "/usr/local/bin/shop"
        ));
        let (at, config) = project(
            "  - from: ./site\n    to: /srv/site\n    recursive: true\n    dot_files: false\n",
        );
        std::fs::remove_dir_all(at.path().join("site")).expect("removed");
        let gone = copied(&config, &whole, &Sources::new(at.path())).expect_err("refused");
        assert!(matches!(&gone, Error::Tree(named, _) if named == "./site"));
        assert!(
            atomos_error::said(&gone).contains("the tree \"./site\" a copy takes"),
            "{}",
            atomos_error::said(&gone)
        );
    }
}

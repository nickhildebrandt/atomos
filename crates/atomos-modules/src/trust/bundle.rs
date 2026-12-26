// SPDX-License-Identifier: Apache-2.0

//! The machine's bundle of roots, and the directory OpenSSL looks a root up
//! in by the hash of its subject: what every client on the machine reads
//! its authorities from -- curl, OpenSSL, `GnuTLS` and the Rust programs
//! alike.
//!
//! Written as Debian's `update-ca-certificates` writes them, byte for byte,
//! for the same roots -- so that the package's own trigger, run later under
//! the package module's grant (§15.5), finds nothing to change -- and as a
//! fresh run of it writes them, into a directory that holds none of its
//! links yet:
//!
//! - **The roots' order** is the program's: the distribution's, under
//!   [`DISTRIBUTED`], then the machine's own, under [`LOCAL`]; each by its
//!   path, byte by byte -- the order its list (`/etc/ca-certificates.conf`,
//!   which the package writes sorted when it is installed, and which the
//!   trust module holds to the roots it gives) and `find | sort` give, in
//!   the C locale the package module runs it in.
//! - **The bundle**, [`Trust::BUNDLE`], is every root's file in that order,
//!   each ended with a line break where it has none.
//! - **A link `<name>.pem`** in [`DIRECTORY`] points at each root's file:
//!   the file's name without `.crt`, a space and a comma made `_`, a
//!   parenthesis `=`. Of two roots of one such name, the later one's.
//! - **A link `<hash>.<n>`** points at each of those, as `openssl rehash`
//!   names it: the hash of the certificate's subject
//!   ([`Hashed::subject_hash`]), and `n` counted from nought among the
//!   certificates whose subjects share the hash, in the order of their
//!   links' names. A certificate already linked under its hash is not linked
//!   again.
//!
//! A file that is not one certificate is refused where the program would
//! have put it in the bundle and left it unlinked.
//!
//! [`Trust::BUNDLE`]: atomos_config::project::Trust::BUNDLE

use std::collections::BTreeMap;

use atomos_cryptography::tls::trust::{Hashed, Unhashable};

/// Where the bundle and the links are, as OpenSSL's Debian build looks.
pub const DIRECTORY: &str = atomos_cryptography::tls::trust::DIRECTORY;

/// Where the distribution's roots lie: Debian's `ca-certificates`, until
/// atomos reads Mozilla's own list.
pub const DISTRIBUTED: &str = "/usr/share/ca-certificates";

/// Where the machine's own roots lie: the instance's
/// ([`atomos_config::project::Trust::FILE`]).
pub const LOCAL: &str = "/usr/local/share/ca-certificates";

/// The ending of a root's file, which the program takes from its name.
const ENDING: &str = ".crt";

/// The bundle and the directory's links, as the roots make them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    /// The bundle's contents: every root, PEM.
    pub contents: Vec<u8>,
    /// Each link in the directory it was written for -- [`DIRECTORY`], or
    /// atomos's own ([`atomos_cryptography::tls::trust::ATOMOS_DIRECTORY`])
    /// -- by its path, and what it points at.
    pub links: BTreeMap<String, String>,
}

/// Why no bundle is made of the roots given.
#[derive(Debug, thiserror::Error)]
pub enum Unbundled {
    /// A root lies where the program does not read one, or in a file whose
    /// name does not end in `.crt`.
    #[error(
        "{path} is no root's file: a root lies under {DISTRIBUTED} or {LOCAL}, in a file whose \
         name ends in {ENDING}"
    )]
    Elsewhere {
        /// Its path.
        path: String,
    },
    /// A root's file is not one certificate.
    #[error("{path} is no root")]
    NotARoot {
        /// Its path.
        path: String,
        /// Why.
        #[source]
        why: Unhashable,
    },
}

/// Where a root lies: among the distribution's or the machine's own, which
/// come after them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kept {
    /// Under [`DISTRIBUTED`].
    Distributed,
    /// Under [`LOCAL`].
    Local,
}

/// One root read: where it lies, its file's name in [`DIRECTORY`], and
/// what it is.
struct Read<'a> {
    path: &'a str,
    pem: &'a [u8],
    linked_as: String,
    hashed: Hashed,
}

/// The bundle and the links in `directory` `roots` make: each root by the
/// path of its file and that file's contents. The one writer of the names
/// a root is looked up by, for [`DIRECTORY`] and for atomos's own
/// directory alike (decision 0391).
///
/// # Errors
///
/// [`Unbundled`], naming the first root that lies elsewhere or is not one
/// certificate.
pub fn written(roots: &BTreeMap<String, Vec<u8>>, directory: &str) -> Result<Bundle, Unbundled> {
    let mut read = Vec::with_capacity(roots.len());
    for (path, pem) in roots {
        let kept = kept(path).ok_or_else(|| Unbundled::Elsewhere { path: path.clone() })?;
        let hashed = Hashed::read(pem).map_err(|why| Unbundled::NotARoot {
            path: path.clone(),
            why,
        })?;
        read.push((
            kept,
            Read {
                path,
                pem,
                linked_as: linked_as(path),
                hashed,
            },
        ));
    }
    // The distribution's first, then the machine's own; each by its path,
    // as the map holds them.
    read.sort_by_key(|(kept, _)| *kept);
    let mut contents = Vec::new();
    // Each `.pem` link's name, and the root it ends up pointing at.
    let mut named: BTreeMap<&str, &Read<'_>> = BTreeMap::new();
    for (_, root) in &read {
        contents.extend_from_slice(root.pem);
        if !root.pem.ends_with(b"\n") {
            contents.push(b'\n');
        }
        named.insert(&root.linked_as, root);
    }
    let mut links = BTreeMap::new();
    // The certificates linked under each hash so far, in their links'
    // order.
    let mut hashed: BTreeMap<u32, Vec<&Hashed>> = BTreeMap::new();
    for (name, root) in &named {
        links.insert(format!("{directory}/{name}"), root.path.to_owned());
        let sharing = hashed.entry(root.hashed.subject_hash()).or_default();
        if !sharing.contains(&&root.hashed) {
            links.insert(
                format!("{directory}/{}", root.hashed.name(sharing.len())),
                (*name).to_owned(),
            );
            sharing.push(&root.hashed);
        }
    }
    Ok(Bundle { contents, links })
}

/// Whether `path` is a root's file the program reads: under
/// [`DISTRIBUTED`] or [`LOCAL`], its name ending in `.crt` -- as the
/// program's own search names it, case and all.
#[must_use]
pub fn read_as_a_root(path: &str) -> bool {
    kept(path).is_some()
}

/// Where `path` lies, where it is a root's file the program reads.
fn kept(path: &str) -> Option<Kept> {
    let named = |directory: &str| {
        path.strip_prefix(directory)
            .and_then(|rest| rest.strip_prefix('/'))
            .and_then(|rest| rest.rsplit('/').next())
            .and_then(|name| name.strip_suffix(ENDING))
            .is_some_and(|stem| !stem.is_empty())
    };
    if named(DISTRIBUTED) {
        Some(Kept::Distributed)
    } else if named(LOCAL) {
        Some(Kept::Local)
    } else {
        None
    }
}

/// The name of the link to the root in `path` in [`DIRECTORY`], as the
/// program makes it of the file's name: without `.crt`, a space and a comma
/// made `_`, a parenthesis `=`, and `.pem` after. Only for a path [`kept`]
/// takes.
fn linked_as(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or(path);
    let stem = name.strip_suffix(ENDING).unwrap_or(name);
    let mut linked: String = stem
        .chars()
        .map(|character| match character {
            ' ' | ',' => '_',
            '(' | ')' => '=',
            other => other,
        })
        .collect();
    linked.push_str(".pem");
    linked
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_cryptography::tls::trust::{Hashed, Unhashable};
    use proptest::prelude::*;

    use super::{Bundle, DIRECTORY, DISTRIBUTED, LOCAL, Unbundled, linked_as, written};

    /// Five roots, as files hold them: two of the distribution's, the
    /// instance's, and two whose subjects are one -- so one hash.
    const ISRG_ROOT_X1: &str = include_str!("../../tests/fixtures/trust/isrg-root-x1.pem");
    const ISRG_ROOT_X2: &str = include_str!("../../tests/fixtures/trust/isrg-root-x2.pem");
    const OFFICE_ROOT: &str = include_str!("../../tests/fixtures/trust/office-root.pem");
    const SAME_SUBJECT_FIRST: &str =
        include_str!("../../tests/fixtures/trust/same-subject-first.pem");
    const SAME_SUBJECT_SECOND: &str =
        include_str!("../../tests/fixtures/trust/same-subject-second.pem");

    /// The roots `given`, each by its path and contents.
    fn roots(given: &[(&str, &str)]) -> BTreeMap<String, Vec<u8>> {
        given
            .iter()
            .map(|(path, pem)| ((*path).to_owned(), pem.as_bytes().to_vec()))
            .collect()
    }

    /// The bundle of `given`, which are roots.
    fn bundle(given: &[(&str, &str)]) -> Bundle {
        written(&roots(given), DIRECTORY).expect("a bundle")
    }

    /// What a link in the directory ends at: a `.pem` link's root, read.
    fn ending_at(bundle: &Bundle, given: &BTreeMap<String, Vec<u8>>, link: &str) -> Hashed {
        let mut target = bundle.links[link].clone();
        if !target.starts_with('/') {
            target = bundle.links[&format!("{DIRECTORY}/{target}")].clone();
        }
        Hashed::read(&given[&target]).expect("a root")
    }

    /// Verifies: the hashed-directory rule. Technique: specification-based.
    /// Oracle: OpenSSL's rule -- a link's name is the hash of its target's
    /// subject and the count among those that share it; its target holds
    /// that certificate.
    #[test]
    fn each_root_is_linked_by_the_hash_of_its_subject_and_two_that_share_one_are_counted() {
        let given = roots(&[
            (
                "/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt",
                ISRG_ROOT_X1,
            ),
            (
                "/usr/share/ca-certificates/mozilla/ISRG_Root_X2.crt",
                ISRG_ROOT_X2,
            ),
            (
                "/usr/share/ca-certificates/test/Same subject (first).crt",
                SAME_SUBJECT_FIRST,
            ),
            (
                "/usr/share/ca-certificates/test/Same subject (second).crt",
                SAME_SUBJECT_SECOND,
            ),
            (
                "/usr/local/share/ca-certificates/atomos-instance.crt",
                OFFICE_ROOT,
            ),
        ]);
        let bundle = written(&given, DIRECTORY).expect("a bundle");
        let names: Vec<&str> = bundle.links.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "/etc/ssl/certs/0b9bc432.0",
                "/etc/ssl/certs/4042bcee.0",
                "/etc/ssl/certs/ISRG_Root_X1.pem",
                "/etc/ssl/certs/ISRG_Root_X2.pem",
                "/etc/ssl/certs/Same_subject_=first=.pem",
                "/etc/ssl/certs/Same_subject_=second=.pem",
                "/etc/ssl/certs/atomos-instance.pem",
                "/etc/ssl/certs/bbd5f65f.0",
                "/etc/ssl/certs/bbd5f65f.1",
                "/etc/ssl/certs/e960e2a7.0",
            ]
        );
        for (link, target) in &bundle.links {
            let name = link
                .strip_prefix("/etc/ssl/certs/")
                .expect("in the directory");
            let root = ending_at(&bundle, &given, link);
            if let Some((hash, nth)) = name.split_once('.').filter(|(_, nth)| *nth != "pem") {
                assert_eq!(format!("{:08x}", root.subject_hash()), hash, "{link}");
                assert_eq!(root.name(nth.parse().expect("a count")), name);
                assert!(
                    target.strip_suffix(".pem").is_some() && !target.contains('/'),
                    "{target}"
                );
            } else {
                assert!(
                    given.contains_key(target),
                    "{link}: {target} is a root's file"
                );
            }
        }
        // The two that share a hash, counted in their links' order.
        assert_eq!(
            bundle.links["/etc/ssl/certs/bbd5f65f.0"],
            "Same_subject_=first=.pem"
        );
        assert_eq!(
            bundle.links["/etc/ssl/certs/bbd5f65f.1"],
            "Same_subject_=second=.pem"
        );
    }

    /// Verifies: the bundle's order and line breaks. Technique:
    /// specification-based. Oracle: the program's `add`, which appends
    /// each file -- the distribution's, then the machine's own -- with
    /// `sed '$a\'`.
    #[test]
    fn the_bundle_is_the_distribution_s_roots_then_the_machine_s_each_ended_by_a_line_break() {
        let unended = OFFICE_ROOT.trim_end();
        let bundle = bundle(&[
            ("/usr/local/share/ca-certificates/a/instance.crt", unended),
            (
                "/usr/share/ca-certificates/mozilla/ISRG_Root_X2.crt",
                ISRG_ROOT_X2,
            ),
            (
                "/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt",
                ISRG_ROOT_X1,
            ),
        ]);
        assert_eq!(
            String::from_utf8(bundle.contents).expect("PEM"),
            format!("{ISRG_ROOT_X1}{ISRG_ROOT_X2}{unended}\n")
        );
        // A root in a directory below the machine's own is linked by its
        // file's name alone.
        assert_eq!(
            bundle.links["/etc/ssl/certs/instance.pem"],
            "/usr/local/share/ca-certificates/a/instance.crt"
        );
    }

    /// Verifies: one certificate linked once, one name linked once.
    /// Technique: specification-based. Oracle: `openssl rehash`, which
    /// skips a duplicate certificate, and `ln -sf`, which the later root of
    /// one name replaces the earlier's link with.
    #[test]
    fn a_certificate_given_twice_is_in_the_bundle_twice_and_linked_by_its_hash_once() {
        let local = "/usr/local/share/ca-certificates/ISRG_Root_X1.crt";
        let bundle = bundle(&[
            (
                "/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt",
                ISRG_ROOT_X1,
            ),
            (local, ISRG_ROOT_X1),
            (
                "/usr/share/ca-certificates/mozilla/ISRG Root X1 again.crt",
                ISRG_ROOT_X1,
            ),
        ]);
        assert_eq!(
            bundle.contents,
            [ISRG_ROOT_X1, ISRG_ROOT_X1, ISRG_ROOT_X1]
                .concat()
                .into_bytes()
        );
        assert_eq!(
            bundle.links,
            BTreeMap::from(
                [
                    ("4042bcee.0", "ISRG_Root_X1.pem"),
                    (
                        "ISRG_Root_X1_again.pem",
                        "/usr/share/ca-certificates/mozilla/ISRG Root X1 again.crt"
                    ),
                    ("ISRG_Root_X1.pem", local),
                ]
                .map(|(name, target)| (format!("{DIRECTORY}/{name}"), target.to_owned()))
            )
        );
    }

    /// Verifies: what the program would not read, or not link, is refused,
    /// by its path. Technique: boundary values. Oracle: the program's two
    /// directories and its `*.crt`, and `openssl rehash`'s one
    /// certificate.
    #[test]
    fn a_file_elsewhere_or_not_one_certificate_is_refused_by_its_path() {
        for path in [
            "/etc/ssl/certs/ISRG_Root_X1.crt",
            "/usr/share/ca-certificates/mozilla/ISRG_Root_X1.pem",
            "/usr/share/ca-certificates/.crt",
            "/usr/share/ca-certificates-other/ISRG_Root_X1.crt",
            "/usr/local/share/ca-certificates",
        ] {
            let refused = written(&roots(&[(path, ISRG_ROOT_X1)]), DIRECTORY).expect_err(path);
            assert!(
                matches!(&refused, Unbundled::Elsewhere { path: named } if named == path),
                "{refused:?}"
            );
            assert_eq!(
                refused.to_string(),
                format!(
                    "{path} is no root's file: a root lies under {DISTRIBUTED} or {LOCAL}, in a \
                     file whose name ends in .crt"
                )
            );
        }
        let path = "/usr/local/share/ca-certificates/two.crt";
        let refused = written(
            &roots(&[(path, &format!("{ISRG_ROOT_X1}{ISRG_ROOT_X2}"))]),
            DIRECTORY,
        )
        .expect_err("two certificates");
        assert!(
            matches!(
                &refused,
                Unbundled::NotARoot { path: named, why: Unhashable::NotOne { found: 2 } }
                    if named == path
            ),
            "{refused:?}"
        );
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "{path} is no root: it holds 2 certificates, and a root in a directory of hashed \
                 roots is one"
            )
        );
    }

    /// Verifies: no root, no link and an empty bundle. Technique: boundary
    /// value.
    #[test]
    fn no_root_is_an_empty_bundle() {
        assert_eq!(
            bundle(&[]),
            Bundle {
                contents: Vec::new(),
                links: BTreeMap::new(),
            }
        );
    }

    /// Verifies: the link's name of each character the program changes,
    /// and of one it keeps. Technique: equivalence classes. Oracle: the
    /// program's `sed -e 's/ /_/g' -e 's/[()]/=/g' -e 's/,/_/g'`.
    #[test]
    fn a_link_is_named_as_the_program_names_it() {
        assert_eq!(
            linked_as("/usr/share/ca-certificates/mozilla/NetLock_Arany_(Class Gold),_Fo.crt"),
            "NetLock_Arany_=Class_Gold=__Fo.pem"
        );
        assert_eq!(
            linked_as("/usr/local/share/ca-certificates/a.b.crt"),
            "a.b.pem"
        );
    }

    /// The pool the properties draw from: each root's contents.
    const POOL: [&str; 5] = [
        ISRG_ROOT_X1,
        ISRG_ROOT_X2,
        OFFICE_ROOT,
        SAME_SUBJECT_FIRST,
        SAME_SUBJECT_SECOND,
    ];

    /// Roots drawn from the pool, each under one of the two directories by
    /// a name of a few letters -- names that meet, and roots given twice,
    /// among them.
    fn drawn() -> impl Strategy<Value = Vec<(String, usize)>> {
        proptest::collection::vec((prop::bool::ANY, "[a-c ,()]{1,3}", 0..POOL.len()), 0..8)
            .prop_map(|drawn| {
                drawn
                    .into_iter()
                    .map(|(local, name, root)| {
                        let directory = if local { LOCAL } else { DISTRIBUTED };
                        (format!("{directory}/{name}.crt"), root)
                    })
                    .collect()
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: the bundle holds exactly the roots given, and every
        /// certificate among them is found by its hash. Technique:
        /// property (round trip). Oracle: reading the bundle back.
        #[test]
        fn the_bundle_read_back_is_the_roots_given_and_each_is_found_by_its_hash(
            drawn in drawn(),
        ) {
            let given: BTreeMap<String, Vec<u8>> = drawn
                .iter()
                .map(|(path, root)| (path.clone(), POOL[*root].as_bytes().to_vec()))
                .collect();
            let bundle = written(&given, DIRECTORY).expect("a bundle");
            let text = String::from_utf8(bundle.contents.clone()).expect("PEM");
            let mut read_back: Vec<&str> = text
                .split_inclusive("-----END CERTIFICATE-----\n")
                .collect();
            let mut wanted: Vec<&str> = given
                .values()
                .map(|pem| std::str::from_utf8(pem).expect("PEM"))
                .collect();
            read_back.sort_unstable();
            wanted.sort_unstable();
            prop_assert_eq!(read_back, wanted);
            // Every certificate a `.pem` link ends at is found by its hash.
            let linked: Vec<Hashed> = bundle
                .links
                .iter()
                .filter(|(_, target)| target.starts_with('/'))
                .map(|(link, _)| ending_at(&bundle, &given, link))
                .collect();
            let found: Vec<Hashed> = bundle
                .links
                .iter()
                .filter(|(_, target)| !target.starts_with('/'))
                .map(|(link, _)| ending_at(&bundle, &given, link))
                .collect();
            // Each certificate linked by name is found by its hash, once.
            for root in &linked {
                prop_assert!(found.contains(root));
            }
            for (at, root) in found.iter().enumerate() {
                prop_assert!(linked.contains(root));
                prop_assert!(!found[..at].contains(root));
            }
        }

        /// Verifies: the bundle is the distribution's roots, then the
        /// machine's own, each in the order of its path, whatever the names
        /// -- a machine's root whose name sorts before every distributed
        /// one's still after them. Technique: property. Oracle: the
        /// program's `add`, over its list and then `find | sort`, each file
        /// ended by `sed '$a\'`.
        #[test]
        fn the_bundle_is_the_distribution_s_roots_then_the_machine_s_whatever_their_names(
            drawn in drawn(),
        ) {
            let given: BTreeMap<String, Vec<u8>> = drawn
                .iter()
                .map(|(path, root)| (path.clone(), POOL[*root].trim_end().as_bytes().to_vec()))
                .collect();
            let bundle = written(&given, DIRECTORY).expect("a bundle");
            let mut wanted = Vec::new();
            for directory in [DISTRIBUTED, LOCAL] {
                for (path, pem) in &given {
                    if path.starts_with(&format!("{directory}/")) {
                        wanted.extend_from_slice(pem);
                        wanted.push(b'\n');
                    }
                }
            }
            prop_assert_eq!(bundle.contents, wanted);
        }
    }
}

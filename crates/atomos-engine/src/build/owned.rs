// SPDX-License-Identifier: Apache-2.0

//! Every program the finished tree holds is a component of the image's
//! bill, by construction of the record that bill is made from (decision
//! 0162's inventory, "loose binaries"; roadmap M4.82, M15.69): each ELF file
//! of the tree belongs to exactly one of a package dpkg installed -- by its
//! list of files, the one owner of a file by a package
//! ([`crate::tooling::owners`]) --, what atomos laid itself, what the
//! configuration copied, or what a step downloaded and laid
//! ([`super::downloaded`]); the build stops naming any other, and any that
//! two of them claim.
//!
//! A program no record names would be in no bill, and no advisory would
//! ever reach the machines that run it (attack-r12: k3s's binary, laid by
//! its module's own write, was in no member's bill). A step lays a program
//! by one of the four ways or not at all. An ELF file is one that begins as
//! the System V ABI's `ELFMAG` says -- a program, a library, a kernel's
//! module left uncompressed, an object -- whatever its name; a kernel's
//! module compressed as Debian ships them (`.ko.xz`, `.ko.zst`, `.ko.gz`)
//! is held alike, by its name, so that a module a step writes is the
//! kernel's package's or recipe's like any other.
//!
//! A base laid from the line's recipes (`atomos_engine::base::lay`, roadmap
//! M24.3; decision 0300) holds no dpkg database, and the build's record of
//! it names the recipes and not their files: no image's build lays one
//! yet, and the build that first does gives this check each recipe's files
//! as their owner, or it stops naming every program of that base.

use std::collections::{BTreeMap, BTreeSet};

use atomos_modulekit::rootfs::{Content, LastComponent, Rootfs};

use crate::manifest::{Copied, Downloaded, Laid};

/// How many places a refusal names, of each kind: enough to act on, the
/// count said for the rest.
const NAMED: usize = 10;

atomos_error::error! {
    /// Why the finished tree's programs are not each one component of its
    /// bill.
    #[derive(Debug)]
    pub enum Error {
        /// dpkg's database does not say whose each file is.
        #[error("the image's dpkg database does not say whose each of its files is")]
        Database(#[source] Box<crate::tooling::Refusal>),
        /// ELF files no package, nothing atomos laid, no copy and no download
        /// names: programs no bill would name.
        #[error(
            "{count} ELF file(s) or kernel module(s) of the image belong to no package, to nothing atomos laid, to no \
             copy and to no download, and no bill of materials would name them: {named}. A step \
             lays a program in a package, as atomos's own, by a copy of the configuration's, or as \
             a download it lays (`Step::laying`)", count = .0.len(), named = said(.0)
        )]
        Unowned(Vec<String>),
        /// ELF files two of them claim: one program the bill would name twice.
        #[error(
            "{count} ELF file(s) or kernel module(s) of the image are claimed twice, and the bill of materials would \
             name each twice: {named}", count = .0.len(), named = said(.0)
        )]
        Twice(Vec<String>),
    }
}

/// The first [`NAMED`] of `places`, and how many more.
fn said(places: &[String]) -> String {
    let named = places
        .iter()
        .take(NAMED)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    match places.len().checked_sub(NAMED) {
        Some(more) if more > 0 => format!("{named} and {more} more"),
        _ => named,
    }
}

/// The first bytes of an ELF file (the System V ABI's `ELFMAG`).
const ELF: &[u8] = b"\x7fELF";

/// How a kernel's module is named, left as it is or compressed as kmod
/// reads one: held to its owner by its name, whatever its bytes.
const KERNEL_MODULES: [&str; 4] = [".ko", ".ko.xz", ".ko.zst", ".ko.gz"];

/// Whether every ELF file of the finished tree `rootfs` belongs to exactly
/// one of a package, what atomos `laid`, what the configuration `copied`,
/// and what the build `downloaded` and laid.
///
/// # Errors
///
/// [`Error`]: a database that does not read, ELF files nothing claims, and
/// ELF files two claim.
pub(crate) fn owned(
    rootfs: &Rootfs,
    laid: &[Laid],
    copied: &[Copied],
    downloaded: &[Downloaded],
) -> Result<(), Error> {
    let packages =
        crate::tooling::owners(rootfs).map_err(|refusal| Error::Database(Box::new(refusal)))?;
    let mut claimed: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut claim = |path: &str, by: String| {
        if let Some(key) = keyed(rootfs, path) {
            claimed.entry(key).or_default().insert(by);
        }
    };
    for one in laid {
        for file in &one.files {
            claim(&file.path, format!("atomos's {}", one.name));
        }
    }
    for copy in copied {
        for file in &copy.files {
            claim(&file.path, format!("the copy to {}", copy.to));
        }
    }
    for download in downloaded {
        claim(&download.path, format!("the download {}", download.name));
    }
    let (mut unowned, mut twice) = (Vec::new(), Vec::new());
    for (key, entry) in rootfs.entries() {
        let Content::File(bytes) = &entry.content else {
            continue;
        };
        if !bytes.starts_with(ELF) && !KERNEL_MODULES.iter().any(|end| key.ends_with(end)) {
            continue;
        }
        let by_packages = packages.get(key).map_or(0, BTreeSet::len);
        let by_others = claimed.get(key).map_or(0, BTreeSet::len);
        match by_packages + by_others {
            0 => unowned.push(format!("/{key}")),
            1 => {}
            _ => twice.push(format!(
                "/{key} ({})",
                packages
                    .get(key)
                    .into_iter()
                    .flatten()
                    .map(|package| format!("the package {package}"))
                    .chain(claimed.get(key).into_iter().flatten().cloned())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
    if !unowned.is_empty() {
        return Err(Error::Unowned(unowned));
    }
    if !twice.is_empty() {
        return Err(Error::Twice(twice));
    }
    Ok(())
}

/// The key `path` names in `rootfs`, every link above it followed: none
/// where nothing of the tree is there -- the initramfs's first program,
/// which the system's tree does not hold.
fn keyed(rootfs: &Rootfs, path: &str) -> Option<String> {
    rootfs
        .resolve(path, LastComponent::Keep)
        .ok()
        .map(|resolved| resolved.key)
}

#[cfg(test)]
mod tests {
    //! Every program of the finished tree, owned once.

    use std::collections::BTreeSet;
    use std::fmt::Write as _;

    use atomos_concordance::Kind;
    use atomos_modulekit::rootfs::Rootfs;

    use super::{Error, owned};
    use crate::manifest::{Copied, Downloaded, Laid, LaidFile, Manifest, Package};

    /// A program, as its first bytes say it.
    const PROGRAM: &[u8] = b"\x7fELF program";

    /// dpkg's status of `packages`, each installed, and the list of each's
    /// `files`.
    fn installed(rootfs: &mut Rootfs, packages: &[(&str, &[&str])]) {
        let status = packages
            .iter()
            .fold(String::new(), |mut status, (name, _)| {
                let _ = write!(
                    status,
                    "Package: {name}\nStatus: install ok installed\nArchitecture: amd64\n\
                 Version: 1.0\n\n"
                );
                status
            });
        rootfs
            .write("/var/lib/dpkg/status", status.as_bytes(), 0o644)
            .expect("written");
        for (name, files) in packages {
            let list = files.iter().fold(String::new(), |mut list, file| {
                let _ = writeln!(list, "{file}");
                list
            });
            rootfs
                .write(
                    &format!("/var/lib/dpkg/info/{name}.list"),
                    list.as_bytes(),
                    0o644,
                )
                .expect("written");
        }
    }

    /// The package `name`, as the record names one installed.
    fn package(name: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: "1.0".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: None,
            path: None,
            built_from: None,
            source: None,
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        }
    }

    /// The name of every component of the bill `written`, as the product's
    /// one reader of CycloneDX reads it, those within another too.
    fn components(written: &str) -> BTreeSet<String> {
        atomos_security_documents::cyclonedx::read(written.as_bytes())
            .and_then(|unattributed| {
                unattributed.attributed(atomos_security_documents::evidence::Writer::Atomos)
            })
            .expect("the bill reads")
            .components
            .into_iter()
            .map(|component| component.name)
            .collect()
    }

    /// Atomos's program `name` laid at `path`.
    fn laid(name: &str, path: &str) -> Laid {
        Laid {
            name: name.to_owned(),
            kind: Kind::Program,
            part: None,
            files: vec![LaidFile {
                path: path.to_owned(),
                sha256: "ab".repeat(32),
            }],
            crates: None,
            version: None,
        }
    }

    /// The copy of one file to `to`.
    fn copied(to: &str) -> Copied {
        Copied {
            to: to.to_owned(),
            tree: false,
            files: vec![LaidFile {
                path: to.to_owned(),
                sha256: "ab".repeat(32),
            }],
            links: Vec::new(),
            documents: Vec::new(),
        }
    }

    /// The download `name` laid at `path`.
    fn downloaded(name: &str, path: &str) -> Downloaded {
        Downloaded {
            name: name.to_owned(),
            path: path.to_owned(),
            entry: None,
            sha256: "ab".repeat(32),
            url: format!("https://example.org/{name}"),
            template: format!("https://example.org/{name}"),
            version: None,
            purl: format!("pkg:generic/{name}"),
            program: true,
            carried: None,
            go: None,
        }
    }

    #[test]
    fn every_program_of_the_tree_belongs_to_one_of_the_four_and_only_one() {
        // Requirement: every ELF file of the finished tree belongs to
        // exactly one of a package, what atomos laid, a copy and a
        // download, and the build stops naming any other (REQ-SEC-281).
        // Technique: example of each owner, through a link of the
        // usr-merge as dpkg's lists name paths, beside data no one claims;
        // and breakers: a program written by a module's own write (k3s's
        // binary before this block), one claimed twice, and a record of a
        // place the tree does not hold, atomos's or dpkg's. Oracle: the
        // owners given.
        let mut rootfs = Rootfs::new();
        rootfs.link("/bin", "usr/bin").expect("linked");
        for path in [
            "/usr/bin/bash",
            "/usr/lib/atomos/atomos-time",
            "/usr/local/bin/tool",
            "/usr/bin/k3s",
        ] {
            rootfs.write(path, PROGRAM, 0o755).expect("written");
        }
        rootfs
            .write("/usr/share/data.bin", b"not a program", 0o644)
            .expect("written");
        // A file dpkg lists under a directory the tree no longer holds --
        // one a step took out -- is no one's.
        installed(
            &mut rootfs,
            &[("bash", &["/.", "/bin", "/bin/bash", "/opt/gone/bashbug"])],
        );
        let programs = [laid("atomos-time", "/usr/lib/atomos/atomos-time")];
        let copies = [copied("/usr/local/bin/tool")];
        let downloads = [downloaded("k3s", "/usr/bin/k3s")];
        owned(&rootfs, &programs, &copies, &downloads).expect("each owned once");
        // A record of a place no tree can hold -- below a file -- claims
        // nothing, and leaves every program owned as it was.
        owned(
            &rootfs,
            &[programs[0].clone(), laid("below", "/usr/bin/bash/below")],
            &copies,
            &downloads,
        )
        .expect("each owned once");

        // Laid by a module's own write, and so named by no record.
        let unowned = owned(&rootfs, &programs, &copies, &[]).expect_err("k3s unowned");
        assert!(
            matches!(&unowned, Error::Unowned(places) if places == &["/usr/bin/k3s"]),
            "{}",
            atomos_error::said(&unowned)
        );
        assert!(unowned.to_string().starts_with(
            "1 ELF file(s) or kernel module(s) of the image belong to no package, to nothing atomos laid, to no copy \
             and to no download"
        ));
        // A program a package ships, laid over by atomos too.
        let twice = owned(
            &rootfs,
            &[programs[0].clone(), laid("bash", "/usr/bin/bash")],
            &copies,
            &downloads,
        )
        .expect_err("bash claimed twice");
        assert!(
            matches!(&twice, Error::Twice(places)
                if places == &["/usr/bin/bash (the package bash, atomos's bash)"]),
            "{}",
            atomos_error::said(&twice)
        );
    }

    #[test]
    fn a_kernel_module_compressed_or_not_is_held_to_its_owner_by_its_name() {
        // Requirement: a kernel's module is owned by the kernel's package
        // or recipe like any file (REQ-SEC-281). Technique: partition, a
        // module of each of kmod's forms -- left as it is, xz, zstd, gzip
        // -- its package's, beside data whose name only looks like one;
        // breaker: one a step wrote itself. Oracle: the package's list.
        let mut rootfs = Rootfs::new();
        let modules = [
            "/usr/lib/modules/7.3.10/kernel/fs/zfs.ko.xz",
            "/usr/lib/modules/7.3.10/kernel/net/wg.ko.zst",
            "/usr/lib/modules/7.3.10/kernel/drivers/gz.ko.gz",
        ];
        for path in modules {
            rootfs
                .write(path, b"\xfd7zXZ compressed", 0o644)
                .expect("written");
        }
        rootfs
            .write("/usr/share/doc/notes.ko.txt", b"not a module", 0o644)
            .expect("written");
        installed(&mut rootfs, &[("linux-image", &modules)]);
        owned(&rootfs, &[], &[], &[]).expect("each its package's");
        rootfs
            .write(
                "/usr/lib/modules/7.3.10/extra/vendor.ko.xz",
                b"\xfd7zXZ vendor",
                0o644,
            )
            .expect("written");
        let unowned = owned(&rootfs, &[], &[], &[]).expect_err("the vendor's module unowned");
        assert!(
            matches!(&unowned, Error::Unowned(places)
                if places == &["/usr/lib/modules/7.3.10/extra/vendor.ko.xz"]),
            "{}",
            atomos_error::said(&unowned)
        );
    }

    #[test]
    fn a_program_another_package_diverted_is_owned_where_dpkg_moved_it() {
        // Requirement: a package's file is owned where it is, a diversion
        // of another package's counted (REQ-SEC-281). Technique: partition,
        // a program both packages list, one diverting the other's (as
        // dpkg-divert --package lays it); breaker: the diversion file
        // emptied, the program moved aside is no package's. Oracle: dpkg's
        // diversions file, three lines a diversion.
        let mut rootfs = Rootfs::new();
        for path in ["/usr/bin/x", "/usr/bin/x.distrib"] {
            rootfs.write(path, PROGRAM, 0o755).expect("written");
        }
        installed(
            &mut rootfs,
            &[("a", &["/usr/bin/x"]), ("wrapper", &["/usr/bin/x"])],
        );
        rootfs
            .write(
                "/var/lib/dpkg/diversions",
                b"/usr/bin/x\n/usr/bin/x.distrib\nwrapper\n",
                0o644,
            )
            .expect("written");
        owned(&rootfs, &[], &[], &[]).expect("each owned once");
        rootfs
            .write("/var/lib/dpkg/diversions", b"", 0o644)
            .expect("written");
        let unowned = owned(&rootfs, &[], &[], &[]).expect_err("the diverted one unowned");
        assert!(
            matches!(&unowned, Error::Unowned(places) if places == &["/usr/bin/x.distrib"]),
            "{}",
            atomos_error::said(&unowned)
        );
    }

    #[test]
    fn a_refusal_names_ten_places_and_counts_the_rest() {
        // Requirement: a refusal names enough to act on and says how many
        // more. Technique: boundary, ten and eleven programs unowned.
        // Oracle: the count.
        for (count, more) in [(10, ""), (11, " and 1 more")] {
            let mut rootfs = Rootfs::new();
            for number in 0..count {
                rootfs
                    .write(&format!("/opt/{number:02}"), PROGRAM, 0o755)
                    .expect("written");
            }
            let refused = owned(&rootfs, &[], &[], &[]).expect_err("unowned");
            assert!(refused.to_string().ends_with(&format!(
                "/opt/09{more}. A step lays a program in a package, as atomos's own, by a copy \
                 of the configuration's, or as a download it lays (`Step::laying`)"
            )));
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_tree_whose_every_program_is_claimed_once_passes_and_any_other_is_named(
            files in proptest::collection::btree_map(
                "[a-z]{1,8}",
                (proptest::bool::ANY, 0..5_usize),
                0..16,
            ),
        ) {
            // Requirement: every ELF file's owner is a component of the
            // bill, and every program left unclaimed or claimed twice is
            // named (REQ-SEC-281). Technique: property-based, over trees of
            // programs and data, each claimed by none, one or two of the
            // four; the bill written from the record of a tree that passes
            // and read back. Oracle: the claims made.
            let mut rootfs = Rootfs::new();
            let (mut laid_, mut copies, mut downloads, mut packages) =
                (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            let (mut unowned, mut twice) = (Vec::new(), Vec::new());
            for (name, (program, owner)) in &files {
                let path = format!("/srv/{name}");
                let bytes = if *program { PROGRAM } else { &b"data"[..] };
                rootfs.write(&path, bytes, 0o755).expect("written");
                match owner {
                    0 => {}
                    1 => packages.push((name.clone(), path.clone())),
                    2 => laid_.push(laid(name, &path)),
                    3 => copies.push(copied(&path)),
                    _ => {
                        downloads.push(downloaded(name, &path));
                        laid_.push(laid(name, &path));
                    }
                }
                if *program && *owner == 0 {
                    unowned.push(path.clone());
                } else if *program && *owner == 4 {
                    twice.push(path.clone());
                }
            }
            let lists: Vec<(&str, Vec<&str>)> = packages
                .iter()
                .map(|(name, path)| (name.as_str(), vec![path.as_str()]))
                .collect();
            let lists: Vec<(&str, &[&str])> =
                lists.iter().map(|(name, paths)| (*name, paths.as_slice())).collect();
            installed(&mut rootfs, &lists);
            match owned(&rootfs, &laid_, &copies, &downloads) {
                Ok(()) => {
                    proptest::prop_assert!(unowned.is_empty() && twice.is_empty());
                    // Each owner a component of the bill its record writes.
                    let record = Manifest {
                        packages: packages.iter().map(|(name, _)| package(name)).collect(),
                        laid: laid_.clone(),
                        copied: copies.clone(),
                        downloaded: downloads.clone(),
                        ..crate::manifest::tests::a_record()
                    };
                    let named = components(&crate::sbom::cyclonedx(&record));
                    let owners = packages
                        .iter()
                        .map(|(name, _)| name)
                        .chain(laid_.iter().map(|laid| &laid.name))
                        .chain(copies.iter().map(|copy| &copy.to))
                        .chain(downloads.iter().map(|download| &download.name));
                    for owner in owners {
                        proptest::prop_assert!(named.contains(owner), "{owner} in no component");
                    }
                }
                Err(Error::Unowned(places)) => proptest::prop_assert_eq!(places, unowned),
                Err(Error::Twice(places)) => {
                    proptest::prop_assert!(unowned.is_empty());
                    proptest::prop_assert_eq!(places.len(), twice.len());
                }
                Err(other) => proptest::prop_assert!(false, "{}", atomos_error::said(&other)),
            }
        }
    }
}

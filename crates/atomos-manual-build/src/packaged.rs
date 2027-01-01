// SPDX-License-Identifier: Apache-2.0

//! A component of the sysroot that atomos does not build but takes from
//! Debian, as an image takes it: Debian's own packages of one release,
//! installed by the apt module into an environment of the facility's, as
//! every image's packages are, and of them the files dpkg says each package
//! installed -- of those, what the sysroot holds
//! (`atomos_sysroot::is_development`). libpq is the first: the library an
//! image carries is Debian's libpq5, so the library linked is that very
//! package's, never the build machine's (decision 0422; the coordinator's of
//! 2026-12-31 07:22, docs/build/sysroot.md).
//!
//! The environment is held to the lock list's state of the archive as
//! every component's is, and the release asked for is checked against what
//! the archive names: a state of the archive that holds another release is
//! refused, not laid.

use atomos_modulekit::facility::{Facility, Kept, Lay};
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::rootfs::{Content, Rootfs};

/// The name a refusal of a packaged component gives.
const ID: ModuleId = ModuleId::new("sysroot");

/// How much the laying of a packaged component's environment may write:
/// Debian's root with the packages installed over it, without the compilers
/// and the kernel's headers that OpenZFS's environment holds (670 MiB in
/// 34,928 files, `atomos_modules::zfs::ROOM`) -- half of that room.
pub(crate) const ROOM: atomos_modulekit::room::Room = atomos_modulekit::room::Room::large(
    2048,
    131_072,
    "an environment of its own to install Debian's packages of a component of the sysroot in: \
     Debian's root with them installed over it",
);

/// Where dpkg lists the files of each package it installed.
const LISTS: &str = "/var/lib/dpkg/info";

/// A component made of Debian's packages.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Packaged {
    /// What it is, in a person's words.
    pub what: &'static str,
    /// The release of each package taken, as Debian writes it.
    pub release: &'static str,
    /// The packages installed, the others they need with them.
    pub installed: &'static [&'static str],
    /// The packages whose files the component is made of.
    pub taken: &'static [&'static str],
}

/// libpq, PostgreSQL's client library, of PostgreSQL 17 as Debian 13
/// packages it: its headers and its link from `libpq-dev`, the library
/// itself from `libpq5`, which every image with a database's client
/// installs (decision 0422).
pub(crate) const LIBPQ: Packaged = Packaged {
    what: "libpq",
    release: "17.12-0+deb13u1",
    installed: &["libpq-dev"],
    taken: &["libpq-dev", "libpq5"],
};

/// `packaged`, from `facility`: kept under its key, or made now -- its
/// packages installed by `lay`, the apt module's, the code of the modules
/// `laying` names by id and epoch -- and kept.
///
/// # Errors
///
/// [`Error`]: the archive's state names none of the packages, or another
/// release; the environment could not be laid; dpkg lists no file of a
/// package taken.
pub(crate) fn made(
    facility: &dyn Facility,
    packaged: &Packaged,
    laying: &[(ModuleId, [u8; 32])],
    lay: &Lay<'_>,
) -> Result<Kept, Error> {
    let named: Vec<String> = packaged
        .installed
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    let resolved = facility.packages(&named).map_err(|refusal| {
        Error::sandboxed(
            ID,
            format!("naming the packages of {}", packaged.what),
            refusal,
        )
    })?;
    let mut taken = Vec::with_capacity(packaged.taken.len());
    for name in packaged.taken {
        let found = resolved.iter().find(|package| package.name == *name);
        match found {
            Some(package) if package.version == packaged.release => taken.push(package),
            _ => {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "the state of the archive names {} of {name}, and the sysroot's {} is of \
                         {}: `cargo xtask sysroot update` against an archive that holds it",
                        found.map_or("none", |package| package.version.as_str()),
                        packaged.what,
                        packaged.release
                    ),
                });
            }
        }
    }
    let mut key = atomos_cryptography::digest::Framed::new("atomos sysroot packaged");
    for (_, epoch) in laying {
        key.field(epoch);
    }
    key.field(packaged.what.as_bytes())
        .field(packaged.release.as_bytes());
    for package in &resolved {
        key.field(package.line().as_bytes());
    }
    let key = key.finish();
    let what = format!(
        "{} {}, as Debian packages it",
        packaged.what, packaged.release
    );
    let (tree, made) = facility.recipe((&what, &key), &mut || {
        let (environment, _) = facility.kept_environment((&named, laying), lay)?;
        let mut tree = Rootfs::new();
        for package in &taken {
            files(&environment, package, &mut tree)?;
        }
        Ok(tree)
    })?;
    Ok(Kept {
        tree,
        address: key,
        made,
    })
}

/// Into `tree`, every file and link of `environment` dpkg says `package`
/// installed there that the sysroot holds.
fn files(
    environment: &Rootfs,
    package: &atomos_modulekit::facility::Package,
    tree: &mut Rootfs,
) -> Result<(), Error> {
    // A package of more than one architecture is listed by its name and
    // architecture, as dpkg names it.
    let list = environment
        .read(&format!("{LISTS}/{}.list", package.name))
        .or_else(|| {
            environment.read(&format!(
                "{LISTS}/{}:{}.list",
                package.name, package.architecture
            ))
        })
        .ok_or_else(|| Error::Unsupported {
            module: ID,
            problem: format!(
                "dpkg lists no file of {} in the environment it installed it into",
                package.name
            ),
        })?;
    for path in String::from_utf8_lossy(list).lines() {
        let relative = path.trim_start_matches('/');
        if !atomos_sysroot::is_development(relative) {
            continue;
        }
        let Some(entry) = environment.entries().get(relative) else {
            continue;
        };
        if matches!(entry.content, Content::Directory) {
            continue;
        }
        tree.put(path, entry.clone())
            .map_err(|source| Error::tree(ID, format!("taking {}", package.name), source))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_modulekit::build::Build;
    use atomos_modulekit::facility::{Facility, Kept, Package};
    use atomos_modulekit::module::{Error, ModuleId};
    use atomos_modulekit::packages::Variant;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_output::Output;

    use super::{LISTS, Packaged, files, made};
    use crate::oracles::tests::{archive, registry};
    use crate::sysroot::{self, Component, PINS, With};

    /// The module the stand-in laying is said to be.
    const LAYING: ModuleId = ModuleId::new("installing");

    /// The test archive's `greeting`, whose files are taken.
    const GREETING: Packaged = Packaged {
        what: "greeting",
        release: "2.0-1",
        installed: &["greeting"],
        taken: &["greeting"],
    };

    /// What dpkg says it installed of the test archive's packages.
    const STATUS: &str = "Package: base\nStatus: install ok installed\nArchitecture: amd64\n\
        Version: 1.0\n\nPackage: greeting\nStatus: install ok installed\nArchitecture: \
        amd64\nVersion: 2.0-1\n\nPackage: helpers\nStatus: install ok installed\n\
        Architecture: amd64\nVersion: 1.0\n\n";

    /// What dpkg lists of `greeting`: directories, a header, a library and
    /// its link, a document, and a path no longer there.
    const LISTED: &str = "/.\n/usr\n/usr/include\n/usr/include/greeting.h\n\
        /usr/lib/x86_64-linux-gnu/libgreeting.so.2\n/usr/lib/x86_64-linux-gnu/libgreeting.so\n\
        /usr/share/doc/greeting/copyright\n/usr/lib/x86_64-linux-gnu/libgone.so.1\n";

    /// The stand-in apt module's laying: the test archive's packages said
    /// installed, `greeting`'s files, and dpkg's list of them under `list`
    /// where there is one.
    fn laid(into: &mut Build<'_>, list: Option<&str>) -> Result<(), Error> {
        let tree = |source| Error::tree(LAYING, "the environment", source);
        into.image
            .write("/var/lib/dpkg/status", STATUS.as_bytes(), 0o644)
            .map_err(tree)?;
        into.image
            .write("/usr/include/greeting.h", b"/* h */", 0o644)
            .map_err(tree)?;
        into.image
            .write(
                "/usr/lib/x86_64-linux-gnu/libgreeting.so.2",
                b"\x7fELF greeting",
                0o644,
            )
            .map_err(tree)?;
        into.image
            .link(
                "/usr/lib/x86_64-linux-gnu/libgreeting.so",
                "libgreeting.so.2",
            )
            .map_err(tree)?;
        into.image
            .write("/usr/share/doc/greeting/copyright", b"free", 0o644)
            .map_err(tree)?;
        if let Some(list) = list {
            into.image
                .write(
                    &format!("/var/lib/dpkg/info/{list}"),
                    LISTED.as_bytes(),
                    0o644,
                )
                .map_err(tree)?;
        }
        Ok(())
    }

    /// The sysroot pinned in `directory` of one component, `greeting`, made
    /// by `recipe`: the pin's paths, or what the pinning said.
    fn pinned(
        directory: &Path,
        recipe: &(dyn Fn(&dyn Facility) -> Result<Kept, Error> + Sync),
    ) -> Result<Vec<String>, String> {
        let workspace = directory.join("workspace");
        std::fs::create_dir_all(workspace.join(PINS)).expect("made");
        std::fs::create_dir_all(workspace.join("ci")).expect("made");
        let (registry, mirrors) = (registry(true), atomos_engine::mirror::Mirrors::network());
        let components = [Component {
            name: "greeting",
            release: "2.0-1",
            making: sysroot::Making::Facility(recipe),
            room: atomos_modulekit::room::Room::mebibytes(64, 4096),
        }];
        let with = With {
            registry: &registry,
            store: Some(&directory.join("store")),
            download: &archive,
            mirrors: &mirrors,
            files: &archive,
            components: &components,
        };
        sysroot::pin(
            &workspace,
            &directory.join("sysroot"),
            &with,
            &Output::new(false),
        )
        .map_err(|error| atomos_error::said(&error))?;
        let pin = atomos_sysroot::pin::read(
            &std::fs::read_to_string(workspace.join(PINS).join("greeting.pin")).expect("written"),
        )
        .expect("a pin");
        Ok(pin.entries.into_keys().collect())
    }

    #[test]
    fn a_packaged_component_is_what_dpkg_says_its_packages_installed_of_the_sysroot_s_paths() {
        // Requirement: a component of the sysroot made of Debian's packages
        // is the files dpkg says each package installed that a compile and a
        // link read, of the release named and of no other (decision 0422).
        // Technique: the test archive's `greeting` installed by a stand-in
        // laying, listed by its name and by its name and architecture.
        // Oracle: the pin's paths.
        for list in ["greeting.list", "greeting:amd64.list"] {
            let directory = tempfile::tempdir().expect("a directory");
            let laying = |into: &mut Build<'_>, _: Variant, _: &[String]| laid(into, Some(list));
            let recipe =
                |facility: &dyn Facility| made(facility, &GREETING, &[(LAYING, [1; 32])], &laying);
            assert_eq!(
                pinned(directory.path(), &recipe).as_deref(),
                Ok(&[
                    "usr/include/greeting.h".to_owned(),
                    "usr/lib/x86_64-linux-gnu/libgreeting.so".to_owned(),
                    "usr/lib/x86_64-linux-gnu/libgreeting.so.2".to_owned(),
                ][..]),
                "{list}"
            );
        }
    }

    #[test]
    fn a_packaged_component_of_another_release_or_unlisted_or_unnamed_is_refused() {
        // Requirement: as above; a state of the archive of another release,
        // a package dpkg lists nothing of, or one the archive does not name
        // is refused, never laid. Technique: each against the test archive.
        // Oracle: the refusal's words.
        let directory = tempfile::tempdir().expect("a directory");
        let unlisted = |into: &mut Build<'_>, _: Variant, _: &[String]| laid(into, None);
        let recipe =
            |facility: &dyn Facility| made(facility, &GREETING, &[(LAYING, [1; 32])], &unlisted);
        let why = pinned(directory.path(), &recipe).expect_err("refused");
        assert!(why.contains("dpkg lists no file of greeting"), "{why}");
        for (packaged, words) in [
            (
                Packaged {
                    release: "3.0-1",
                    ..GREETING
                },
                "the state of the archive names 2.0-1 of greeting, and the sysroot's greeting is \
                 of 3.0-1",
            ),
            (
                Packaged {
                    taken: &["greeting", "absent"],
                    ..GREETING
                },
                "names none of absent",
            ),
            (
                Packaged {
                    installed: &["absent"],
                    ..GREETING
                },
                "naming the packages of greeting",
            ),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let recipe = |facility: &dyn Facility| {
                made(facility, &packaged, &[(LAYING, [1; 32])], &unlisted)
            };
            let why = pinned(directory.path(), &recipe).expect_err("refused");
            assert!(why.contains(words), "{why}");
        }
    }

    #[test]
    fn a_file_the_component_holds_as_a_directory_already_is_refused_naming_its_package() {
        // Requirement: as above; a file of a package is taken into the
        // component whole or the component is refused, naming the package,
        // never laid over what is there. Technique: error guessing -- the
        // component already holds a directory where dpkg lists `greeting`'s
        // header. Oracle: the refusal says what was being done, and of which
        // package.
        let mut environment = Rootfs::new();
        environment
            .write(
                &format!("{LISTS}/greeting.list"),
                b"/usr/include/greeting.h\n",
                0o644,
            )
            .expect("a list");
        environment
            .write("/usr/include/greeting.h", b"int greet(void);\n", 0o644)
            .expect("a header");
        let mut tree = Rootfs::new();
        tree.write("/usr/include/greeting.h/inner.h", b"", 0o644)
            .expect("a directory where the header goes");
        let package = Package {
            name: "greeting".to_owned(),
            version: "2.0-1".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: String::new(),
        };
        let refused = files(&environment, &package, &mut tree).expect_err("refused");
        assert!(
            matches!(&refused, Error::Tree { doing, .. } if doing == "taking greeting"),
            "{refused:?}"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What the extractor gives the package module ([decision 0055]).
//!
//! **The extractor** is atomos's own half of installing a Debian package:
//! it works out which packages, fetches them, holds each to the SHA-256 the
//! verified index names, keeps them in the content-addressed cache and puts
//! them in the order dpkg needs. dpkg is the other half: it installs every
//! one of them, maintainer scripts and triggers included, in the build
//! sandbox. Between the two, the extractor lays one thing itself: the files
//! of the essential packages, so that a tree with nothing in it has the
//! shell and the dpkg that install them for real -- as debootstrap and
//! mmdebstrap lay theirs ([`Packages::extract`]).
//!
//! The engine has the indexes and the cache, and a module may reach neither
//! (§5): so this is the interface and the engine has the implementation, as
//! for [`crate::sandbox`] and [`crate::facility`].
//!
//! **The dpkg step**, [`Installation`], is the one caller of the package
//! module's door into the sandbox (§15.5): what dpkg installs is what the
//! step chose -- a package a verified index names, which the sandbox fetched
//! and handed over at [`HANDED`]; a package atomos built, which the step
//! lays at [`BUILT`]; or nothing, and dpkg is asked that no package is half
//! installed -- and dpkg and the maintainer scripts run with the step's
//! variables, [`VARIABLES`], and no others. Who installs is held by the
//! owner table (§7a rule 17): [`Installation::installed`] is refused by its
//! path to every file of the workspace but the package module's and the
//! tests' that `ci/owners.tsv` grants it.
//!
//! [decision 0055]: ../../../docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md

use std::collections::BTreeMap;

use crate::base::Laid;
use crate::build::Build;
use crate::rootfs::Rootfs;
use crate::sandbox::{Dpkg, HANDED, Refusal, Sandbox, Wanted};

/// Where the dpkg step lays a package atomos built, for dpkg to install it
/// from: the directory [`HANDED`] is in, which no package ships and the
/// package module takes away again.
pub const BUILT: &str = "/var/cache/atomos";

/// The programs' path in the sandbox, for dpkg's maintainer scripts and a
/// recipe's programs alike: Debian's, in the order Debian gives root, and
/// nothing of the builder's.
pub(crate) const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// What dpkg and the maintainer scripts run with, and nothing else -- none
/// of the builder's own, nothing a module adds.
pub const VARIABLES: [(&str, &str); 6] = [
    // Absolute paths everywhere else, but dpkg runs maintainer scripts and
    // those look things up.
    ("PATH", PATH),
    // Nothing may ask a question. A build that stops on one hangs in
    // somebody's pipeline at three in the morning.
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("DEBCONF_NONINTERACTIVE_SEEN", "true"),
    // No package builds an initramfs in this image. The kernel's own hook
    // reads this and stops; what this system boots is built by atomos and
    // lives inside the UKI, so the distribution's would be thirty-six
    // megabytes nothing ever reads.
    ("INITRD", "No"),
    // One locale, so that what a script prints does not depend on the
    // machine the build ran on.
    ("LC_ALL", "C.UTF-8"),
    ("LANG", "C.UTF-8"),
];

/// One package the extractor chose, as the verified indexes name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    /// Its name.
    pub name: String,
    /// Its version, as Debian writes it.
    pub version: String,
    /// The architecture it is built for, or `all`.
    pub architecture: String,
    /// Its file: where the archive has it, the name it is handed to dpkg
    /// under, and its size -- what [`crate::sandbox::Sandbox::fetch`] takes.
    pub file: Wanted,
}

/// The packages of a root filesystem, in the order dpkg installs them
/// (debootstrap's and mmdebstrap's).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Root {
    /// Every package `Essential: yes` names and what it needs, within the
    /// set: laid first as files, then installed by one `dpkg --install`
    /// that takes no dependency for granted, since the files of the rest of
    /// them are there already.
    pub essential: Vec<Chosen>,
    /// The rest of `Priority: required` and what it needs, each batch one
    /// `dpkg --install` after the one before it ([`Packages::resolve`]).
    pub rest: Vec<Vec<Chosen>>,
}

/// Which of Debian's packages a root starts from, before any is named:
/// mmdebstrap's variants of the same names, as Debian's own fields choose
/// them -- `Essential: yes` and `Priority: required` -- and nothing of apt's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Variant {
    /// Every package `Essential: yes` names, and what it needs: the least
    /// dpkg installs a package into, and what a build environment starts
    /// from, its tools named on top.
    Essential,
    /// [`Variant::Essential`], and every package `Priority: required` names
    /// and what it needs: debootstrap's `minbase`, what Debian's container
    /// images hold, and what every image starts from.
    Required,
}

impl Variant {
    /// Its name, as mmdebstrap's `--variant` takes it, and as a message and
    /// a key say it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Essential => "essential",
            Self::Required => "required",
        }
    }

    /// Whether a package of `essential` and `priority`, as its index names
    /// them, is one the variant starts from.
    #[must_use]
    pub fn starts_from(self, essential: bool, priority: &str) -> bool {
        essential || (self == Self::Required && priority == "required")
    }
}

impl Root {
    /// Every package of it, the essential first.
    pub fn all(&self) -> impl Iterator<Item = &Chosen> {
        self.essential.iter().chain(self.rest.iter().flatten())
    }
}

/// What the engine gives the package module: which packages, and in which
/// order ([decision 0055]).
///
/// [decision 0055]: ../../../docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md
pub trait Packages: Sync {
    /// The packages of a root filesystem of `variant`: Debian's packages
    /// it starts from, as the lock list's state of the archive names them,
    /// and what they need.
    ///
    /// # Errors
    ///
    /// [`Refusal`], naming a relationship nothing in the indexes satisfies.
    fn root(&self, variant: Variant) -> Result<Root, Refusal>;

    /// What installing `names` into `held` installs: each package not
    /// there yet, or there at an older version than the indexes name, with
    /// what it needs that `held` does not satisfy -- in batches, each one
    /// `dpkg --install`, a batch's `Pre-Depends` configured by the batches
    /// before it and its `Depends` within it or before it.
    ///
    /// # Errors
    ///
    /// [`Refusal`], naming a package no index names or a relationship
    /// nothing satisfies.
    fn resolve(&self, held: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal>;

    /// Lay the files `packages` hold into `image` as their `data.tar` has
    /// them, the paths through the links they ship, and answer every path
    /// laid: what dpkg starts from in a tree that has nothing yet. Each
    /// package is read from where [`crate::sandbox::Sandbox::fetch`] handed
    /// it over, held to its SHA-256 again.
    ///
    /// # Errors
    ///
    /// [`Refusal`], naming a package that was not handed over, does not read,
    /// or holds what no tree can.
    fn extract(&self, image: &mut Rootfs, packages: &[Chosen]) -> Result<Vec<String>, Refusal>;
}

/// A package atomos built itself and a module installed, as the build's
/// record names it: by the SHA-256 of its `.deb` and the source it was built
/// from, where a package of the archive's is named by the index's SHA-256 and
/// its address there (Q-084). Noted through
/// [`Rootfs::note_built`](crate::rootfs::Rootfs::note_built), beside the
/// tree and never in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// Its name, as its control file gives it.
    pub name: String,
    /// Its version, as its control file gives it, the epoch included.
    pub version: String,
    /// The architecture it is built for, as its control file gives it.
    pub architecture: String,
    /// The SHA-256 of its `.deb`, in lowercase hexadecimal.
    pub sha256: String,
    /// The address of the source it was built from, which the module that
    /// built it pins by its digest.
    pub source: String,
}

/// A directory made where no package laid one, as a package's archive is laid
/// into the image: one a member's path passes through, below a symbolic link
/// -- laid by that package or by one before it -- whose target names nothing
/// there yet. Made as a write makes the directories on its way, with the mode
/// of a directory nobody described, and noted through
/// [`Rootfs::note_implied`](crate::rootfs::Rootfs::note_implied), beside the
/// tree and never in it, for the build to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Implied {
    /// The package whose member's path passes through it.
    pub package: String,
    /// That member's path, as the archive names it, without its `./`.
    pub member: String,
    /// Where the link that names nothing is, as the image keys it.
    pub link: String,
    /// What the link names, as it is written.
    pub target: String,
    /// Where the directory was made, as the image keys it.
    pub directory: String,
}

/// What the dpkg step installs, chosen and in its place, and nothing else:
/// the one way into the package module's door into the sandbox (§15.5),
/// made only here.
///
/// Its packages are the extractor's -- each one a verified index names,
/// fetched by the sandbox, held to the index's SHA-256 and handed over at
/// [`HANDED`] ([`Installation::root`], [`Installation::resolved`]) -- or one
/// atomos built, laid at [`BUILT`] ([`Installation::built`]). An
/// installation of nothing asks dpkg that no package is half installed
/// ([`Installation::default`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Installation {
    /// What dpkg is asked to install, in order: each one run.
    asked: Vec<Run>,
    /// What the extractor laid as files before dpkg runs: for the root.
    laid: Vec<String>,
}

impl Installation {
    /// A root filesystem of `variant`, into the tree `build` holds, which
    /// has nothing yet ([`Packages::root`]): every package fetched, the essential ones'
    /// files laid, so that dpkg has a shell, a C library and itself to run
    /// with; dpkg then installs the essential packages in one run that takes
    /// no dependency for granted, and each batch of the rest after them.
    /// Notes the base laid from Debian's packages ([`Laid::Debian`]): the
    /// build's record of it, which the accounts the base fixes are read
    /// from.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: a build that verified no index, indexes that name no
    /// essential package, and what the extractor or the sandbox refused.
    pub fn root(build: &mut Build<'_>, variant: Variant) -> Result<Self, Refusal> {
        let packages = extractor(build.sandbox)?;
        let root = packages.root(variant)?;
        // dpkg itself is essential: a root without one is no Debian.
        if root.essential.is_empty() {
            return Err(Refusal(
                "the indexes this build verified name no essential package to lay a root of"
                    .to_owned(),
            ));
        }
        let mut asked = vec![handed(&root.essential, true)?];
        for batch in root.rest.iter().filter(|batch| !batch.is_empty()) {
            asked.push(handed(batch, false)?);
        }
        let files: Vec<Wanted> = root.all().map(|chosen| chosen.file.clone()).collect();
        build.sandbox.fetch(&files)?;
        let laid = packages.extract(build.image, &root.essential)?;
        build.image.note_base(Laid::Debian);
        Ok(Self { asked, laid })
    }

    /// `names`, and what they need, into the tree `build` holds
    /// ([`Packages::resolve`]): every package fetched, each batch one dpkg
    /// run. Nothing where everything named is installed already.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: a build that verified no index, and what the extractor
    /// or the sandbox refused.
    pub fn resolved(build: &mut Build<'_>, names: &[String]) -> Result<Self, Refusal> {
        let packages = extractor(build.sandbox)?;
        let batches = packages.resolve(build.image, names)?;
        let asked = batches
            .iter()
            .filter(|batch| !batch.is_empty())
            .map(|batch| handed(batch, false))
            .collect::<Result<_, _>>()?;
        let files: Vec<Wanted> = batches
            .iter()
            .flatten()
            .map(|chosen| chosen.file.clone())
            .collect();
        build.sandbox.fetch(&files)?;
        Ok(Self {
            asked,
            laid: Vec::new(),
        })
    }

    /// A package atomos built (decision 0056), its file named `file` as
    /// dpkg names one, `deb` its bytes: laid into the tree `build` holds at
    /// [`BUILT`], and installed from there. What it needs is to be
    /// installed first.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: a name that is no `.deb`'s file name alone, and a tree
    /// that would not take it.
    pub fn built(build: &mut Build<'_>, file: &str, deb: &[u8]) -> Result<Self, Refusal> {
        let package = std::path::Path::new(file)
            .extension()
            .is_some_and(|extension| extension == "deb");
        if !package {
            return Err(Refusal(format!(
                "a package atomos built is laid by its file's name, which ends in .deb, and \
                 {file:?} does not"
            )));
        }
        let path = format!("{BUILT}/{}", named(file)?);
        (build.image)
            .write(&path, deb, 0o644)
            .map_err(|error| Refusal(format!("laying {path}: {}", atomos_error::said(&error))))?;
        Ok(Self {
            asked: vec![Run {
                archives: vec![path],
                depends_forced: false,
            }],
            laid: Vec::new(),
        })
    }

    /// Every package of it in a dpkg run of its own, in the same order, none
    /// taking a dependency for granted -- what a package needs may come
    /// after it in its batch: the way a reference installation with
    /// Debian's own dpkg goes, one package at a time
    /// (docs/measurements/0091).
    #[must_use]
    pub fn singly(self) -> Self {
        let asked = (self.asked.into_iter())
            .flat_map(|run| run.archives)
            .map(|archive| Run {
                archives: vec![archive],
                depends_forced: true,
            })
            .collect();
        Self {
            asked,
            laid: self.laid,
        }
    }

    /// Every path the extractor laid as files before dpkg runs, for the
    /// root: dpkg's own once it has run, or to be taken away.
    #[must_use]
    pub fn laid(&self) -> &[String] {
        &self.laid
    }

    /// Run dpkg for it in `image`, in `sandbox`, with [`VARIABLES`], under
    /// the package module's grant -- an audit where it installs nothing --
    /// and make the image what dpkg left. The owner table grants who calls
    /// it (§7a rule 17): the package module, and tests.
    ///
    /// # Errors
    ///
    /// As [`Sandbox::run`].
    pub fn installed(&self, sandbox: &dyn Sandbox, image: &mut Rootfs) -> Result<(), Refusal> {
        let asked: Vec<Dpkg> = if self.asked.is_empty() {
            vec![Dpkg::Audit]
        } else {
            (self.asked.iter())
                .map(|run| Dpkg::Install {
                    archives: run.archives.clone(),
                    depends_forced: run.depends_forced,
                })
                .collect()
        };
        let variables: BTreeMap<String, String> = (VARIABLES.iter())
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        sandbox.dpkg(image, &asked, &variables)
    }
}

/// One `dpkg --install`: its packages' files, where they are in the tree,
/// and whether it takes no dependency for granted.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Run {
    /// The files, each by its absolute path.
    archives: Vec<String>,
    /// Whether a package is installed before what it depends on.
    depends_forced: bool,
}

/// The extractor `sandbox` gives.
fn extractor(sandbox: &dyn Sandbox) -> Result<&dyn Packages, Refusal> {
    sandbox.packages().ok_or_else(|| {
        Refusal("this build verified no index of the archive to choose packages from".to_owned())
    })
}

/// `dpkg --install` of `packages`, each where the sandbox hands it over --
/// taking no dependency for granted where `depends_forced`.
fn handed(packages: &[Chosen], depends_forced: bool) -> Result<Run, Refusal> {
    let archives = packages
        .iter()
        .map(|chosen| Ok(format!("{HANDED}/{}", named(&chosen.file.file)?)))
        .collect::<Result<_, Refusal>>()?;
    Ok(Run {
        archives,
        depends_forced,
    })
}

/// `file`, where it is one file's name alone -- nothing an option could be,
/// and no way out of the directory it is laid in.
fn named(file: &str) -> Result<&str, Refusal> {
    let alone =
        !file.is_empty() && !file.contains('/') && !file.starts_with('-') && !file.starts_with('.');
    if alone {
        Ok(file)
    } else {
        Err(Refusal(format!(
            "a package is handed to dpkg by its file's name alone, and {file:?} is none"
        )))
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the dpkg step's own tests run it, in a sandbox that records what it is asked (§7a rule 17)"
)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::{BUILT, Chosen, Installation, Packages, Root, VARIABLES, Variant};
    use crate::base::Laid;
    use crate::build::Build;
    use crate::rootfs::Rootfs;
    use crate::sandbox::{Grant, HANDED, Holder, Refusal, Sandbox, Wanted};
    use crate::sources::Sources;
    use crate::written::Written;

    /// A package the extractor chose, handed over as `file`.
    fn chosen(file: &str) -> Chosen {
        Chosen {
            name: file.split('_').next().unwrap_or(file).to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            file: Wanted {
                path: format!("debian/pool/main/{file}"),
                file: file.to_owned(),
                size: 1,
            },
        }
    }

    /// What dpkg was run with: under whose grant, the commands, the
    /// variables.
    type Installed = (Holder, Vec<Vec<String>>, BTreeMap<String, String>);

    /// What a stand-in refuses: one of its calls, by name.
    type Refused = Option<&'static str>;

    /// `call`'s refusal, where `refused` names it.
    fn refused(refused: Refused, call: &str) -> Result<(), Refusal> {
        match refused {
            Some(named) if named == call => Err(Refusal(format!("{call} refused"))),
            _ => Ok(()),
        }
    }

    /// A build's sandbox and extractor at once: its root and what it
    /// resolves are given, it refuses the call `refusing` names, and it
    /// records what it fetched, what it laid, and what ran, under whose
    /// grant.
    #[derive(Default)]
    struct Extracting {
        root: Root,
        resolved: Vec<Vec<Chosen>>,
        indexed: bool,
        refusing: Refused,
        fetched: Mutex<Vec<String>>,
        ran: Mutex<Vec<Installed>>,
    }

    impl Sandbox for Extracting {
        fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            refused(self.refusing, "run")?;
            Mutex::lock(&self.ran)
                .expect("nothing else holds it")
                .push((
                    grant.holder(),
                    grant.commands().to_vec(),
                    grant.variables().clone(),
                ));
            Ok(())
        }

        fn fetch(&self, wanted: &[Wanted]) -> Result<(), Refusal> {
            refused(self.refusing, "fetch")?;
            let mut fetched = Mutex::lock(&self.fetched).expect("nothing else holds it");
            fetched.extend(wanted.iter().map(|wanted| wanted.file.clone()));
            Ok(())
        }

        fn packages(&self) -> Option<&dyn Packages> {
            self.indexed.then_some(self as &dyn Packages)
        }
    }

    impl Packages for Extracting {
        fn root(&self, _: Variant) -> Result<Root, Refusal> {
            refused(self.refusing, "root")?;
            Ok(self.root.clone())
        }

        fn resolve(&self, _: &Rootfs, _: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
            refused(self.refusing, "resolve")?;
            Ok(self.resolved.clone())
        }

        fn extract(&self, image: &mut Rootfs, packages: &[Chosen]) -> Result<Vec<String>, Refusal> {
            refused(self.refusing, "extract")?;
            let laid: Vec<String> = packages
                .iter()
                .map(|chosen| format!("usr/share/{}", chosen.name))
                .collect();
            for path in &laid {
                image
                    .write(&format!("/{path}"), b"laid", 0o644)
                    .map_err(|error| Refusal(atomos_error::said(&error)))?;
            }
            Ok(laid)
        }
    }

    /// `step` with a build over `image` in `sandbox`.
    fn with_build<T>(
        sandbox: &dyn Sandbox,
        image: &mut Rootfs,
        step: impl FnOnce(&mut Build<'_>) -> T,
    ) -> T {
        let (sources, written) = (Sources::new("."), Written::default());
        step(&mut Build {
            image,
            sources: &sources,
            sandbox,
            written: &written,
        })
    }

    /// The words of `line`.
    fn words(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    /// Verifies: a root is every package fetched, the essential ones laid
    /// as files and installed by dpkg in one run that takes no dependency
    /// for granted, then each batch of the rest in a run of its own, empty
    /// ones none -- each handed over at the sandbox's place, under the
    /// package module's grant. Technique: specification-based, the
    /// debootstrap order. Oracle: decision 0055, as debootstrap and
    /// mmdebstrap lay a root.
    #[test]
    fn a_root_is_fetched_its_essential_packages_laid_and_installed_first_then_each_batch() {
        let extracting = Extracting {
            root: Root {
                essential: vec![chosen("dpkg_1_amd64.deb"), chosen("libc6_1_amd64.deb")],
                rest: vec![vec![chosen("adduser_1_all.deb")], Vec::new()],
            },
            indexed: true,
            ..Extracting::default()
        };
        let mut image = Rootfs::new();
        let record = image.recorded();
        let root = with_build(&extracting, &mut image, |build| {
            Installation::root(build, Variant::Essential)
        })
        .expect("chosen");
        assert_eq!(root.laid(), ["usr/share/dpkg", "usr/share/libc6"]);
        assert!(image.exists("/usr/share/libc6"), "laid before dpkg runs");
        // The build's record of the base: laid from Debian's packages.
        assert_eq!(record.take_base(&mut image), Ok(Some(Laid::Debian)));
        assert_eq!(image.base(), None, "taken once");
        assert_eq!(
            *Mutex::lock(&extracting.fetched).expect("nothing else holds it"),
            ["dpkg_1_amd64.deb", "libc6_1_amd64.deb", "adduser_1_all.deb"]
        );
        root.installed(&extracting, &mut image).expect("ran");
        let ran = extracting.ran.into_inner().expect("nothing else holds it");
        assert_eq!(
            ran,
            [(
                Holder::PackageModule,
                vec![
                    words(&format!(
                        "/usr/bin/dpkg --install --force-confold --force-depends \
                         {HANDED}/dpkg_1_amd64.deb {HANDED}/libc6_1_amd64.deb"
                    )),
                    words(&format!(
                        "/usr/bin/dpkg --install --force-confold {HANDED}/adduser_1_all.deb"
                    )),
                ],
                (VARIABLES.iter())
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            )]
        );
    }

    /// Verifies: each package in a run of its own, in the same order, every
    /// one taking no dependency for granted, the rest's as the essential's.
    /// Technique: equivalence classes, the essential and the rest.
    /// Oracle: docs/measurements/0091, a reference installation's order.
    #[test]
    fn singly_each_package_is_a_run_of_its_own_in_the_same_order() {
        let extracting = Extracting {
            root: Root {
                essential: vec![chosen("dpkg_1_amd64.deb"), chosen("libc6_1_amd64.deb")],
                rest: vec![vec![chosen("adduser_1_all.deb")]],
            },
            indexed: true,
            ..Extracting::default()
        };
        let mut image = Rootfs::new();
        let root = with_build(&extracting, &mut image, |build| {
            Installation::root(build, Variant::Essential)
        })
        .expect("chosen");
        let laid = root.laid().to_vec();
        let singly = root.singly();
        assert_eq!(singly.laid(), laid, "what was laid stays said");
        singly.installed(&extracting, &mut image).expect("ran");
        // An audit stays an audit.
        Installation::default()
            .singly()
            .installed(&extracting, &mut image)
            .expect("ran");
        let ran = extracting.ran.into_inner().expect("nothing else holds it");
        assert_eq!(ran[1].1, [words("/usr/bin/dpkg --audit")]);
        assert_eq!(
            ran[0].1,
            [
                words(&format!(
                    "/usr/bin/dpkg --install --force-confold --force-depends \
                     {HANDED}/dpkg_1_amd64.deb"
                )),
                words(&format!(
                    "/usr/bin/dpkg --install --force-confold --force-depends \
                     {HANDED}/libc6_1_amd64.deb"
                )),
                words(&format!(
                    "/usr/bin/dpkg --install --force-confold --force-depends \
                     {HANDED}/adduser_1_all.deb"
                )),
            ]
        );
    }

    /// Verifies: what is asked for and what it needs, fetched, each batch a
    /// dpkg run; where everything is installed already, dpkg is asked
    /// that no package is half installed, and nothing is fetched.
    /// Technique: boundary values -- batches, and none.
    #[test]
    fn what_is_named_is_fetched_and_installed_batch_by_batch_and_nothing_is_an_audit() {
        let extracting = Extracting {
            resolved: vec![
                vec![chosen("libpcap0.8t64_1_amd64.deb")],
                Vec::new(),
                vec![chosen("tcpdump_1_amd64.deb")],
            ],
            indexed: true,
            ..Extracting::default()
        };
        let mut image = Rootfs::new();
        let names = ["tcpdump".to_owned()];
        let resolved = with_build(&extracting, &mut image, |build| {
            Installation::resolved(build, &names)
        })
        .expect("chosen");
        assert!(resolved.laid().is_empty(), "nothing laid but for a root");
        resolved.installed(&extracting, &mut image).expect("ran");
        let nothing = Extracting {
            indexed: true,
            ..Extracting::default()
        };
        let none = with_build(&nothing, &mut image, |build| {
            Installation::resolved(build, &names)
        })
        .expect("chosen");
        none.installed(&nothing, &mut image).expect("ran");
        assert_eq!(
            extracting.ran.into_inner().expect("nothing else holds it")[0].1,
            [
                words(&format!(
                    "/usr/bin/dpkg --install --force-confold {HANDED}/libpcap0.8t64_1_amd64.deb"
                )),
                words(&format!(
                    "/usr/bin/dpkg --install --force-confold {HANDED}/tcpdump_1_amd64.deb"
                )),
            ]
        );
        assert_eq!(
            nothing.ran.into_inner().expect("nothing else holds it")[0].1,
            [words("/usr/bin/dpkg --audit")]
        );
        assert_eq!(
            nothing.fetched.into_inner().expect("nothing else holds it"),
            Vec::<String>::new()
        );
    }

    /// Verifies: a package atomos built is laid at the step's own place
    /// and installed from there, and a name that is no `.deb`'s, or more
    /// than a name, is refused and nothing is laid. Technique: error
    /// guessing -- an option, a way out of the directory, another kind of
    /// file. Oracle: dpkg's command line, on which `-` begins an option.
    #[test]
    fn a_package_atomos_built_is_laid_at_its_place_and_only_by_its_file_s_name() {
        // The directory the sandbox hands the archive's packages over in.
        assert_eq!(
            std::path::Path::new(HANDED).parent(),
            Some(std::path::Path::new(BUILT))
        );
        let extracting = Extracting::default();
        let mut image = Rootfs::new();
        let built = with_build(&extracting, &mut image, |build| {
            Installation::built(build, "atomos-openzfs_2_amd64.deb", b"!<arch>\n")
        })
        .expect("laid");
        assert_eq!(
            image.read(&format!("{BUILT}/atomos-openzfs_2_amd64.deb")),
            Some(&b"!<arch>\n"[..])
        );
        built.installed(&extracting, &mut image).expect("ran");
        assert_eq!(
            extracting.ran.into_inner().expect("nothing else holds it")[0].1,
            [words(&format!(
                "/usr/bin/dpkg --install --force-confold {BUILT}/atomos-openzfs_2_amd64.deb"
            ))]
        );
        for refused in [
            "atomos-openzfs_2_amd64.tar",
            "--pre-invoke=x.deb",
            "../../x.deb",
            ".deb",
            "a/b.deb",
        ] {
            let mut untouched = Rootfs::new();
            let Err(Refusal(why)) = with_build(&Extracting::default(), &mut untouched, |build| {
                Installation::built(build, refused, b"")
            }) else {
                panic!("{refused:?} was laid");
            };
            assert!(why.contains(&format!("{refused:?}")), "{why}");
            assert!(untouched.entries().is_empty(), "{refused:?}");
        }
        // A tree that would not take it: the place is a file.
        let mut occupied = Rootfs::new();
        occupied.write(BUILT, b"a file", 0o644).expect("written");
        let Err(Refusal(why)) = with_build(&Extracting::default(), &mut occupied, |build| {
            Installation::built(build, "a_1_all.deb", b"")
        }) else {
            panic!("laid through a file");
        };
        assert!(
            why.starts_with(&format!("laying {BUILT}/a_1_all.deb: ")),
            "{why}"
        );
    }

    /// Verifies: what the extractor chose is handed to dpkg by its file's
    /// name alone, and one that is not is refused before anything is
    /// fetched or run; a build that verified no index, or whose indexes
    /// name no essential package, is refused. Technique: error guessing,
    /// each refusal. Oracle: §15.5, dpkg given only what the sandbox handed
    /// over.
    #[test]
    fn what_is_not_handed_over_by_its_name_alone_or_chosen_from_no_index_is_refused() {
        for file in ["--admindir=/x", "../evil_1_all.deb", "", "a/b.deb"] {
            let extracting = Extracting {
                resolved: vec![vec![chosen(file)]],
                root: Root {
                    essential: vec![chosen(file)],
                    rest: Vec::new(),
                },
                indexed: true,
                ..Extracting::default()
            };
            let mut image = Rootfs::new();
            for refused in [
                with_build(&extracting, &mut image, |build| {
                    Installation::resolved(build, &[])
                }),
                with_build(&extracting, &mut image, |build| {
                    Installation::root(build, Variant::Essential)
                }),
            ] {
                let Err(Refusal(why)) = refused else {
                    panic!("{file:?} was handed to dpkg");
                };
                assert!(
                    why.contains("by its file's name alone") && why.contains(&format!("{file:?}")),
                    "{why}"
                );
            }
            assert!(
                extracting
                    .fetched
                    .into_inner()
                    .expect("nothing else holds it")
                    .is_empty(),
                "{file:?}"
            );
        }
        let unindexed = Extracting::default();
        let mut image = Rootfs::new();
        for refused in [
            with_build(&unindexed, &mut image, |build| {
                Installation::root(build, Variant::Essential)
            }),
            with_build(&unindexed, &mut image, |build| {
                Installation::resolved(build, &[])
            }),
        ] {
            let Err(Refusal(why)) = refused else {
                panic!("chosen from no index");
            };
            assert_eq!(
                why,
                "this build verified no index of the archive to choose packages from"
            );
        }
        let rootless = Extracting {
            indexed: true,
            ..Extracting::default()
        };
        let Err(Refusal(why)) = with_build(&rootless, &mut image, |build| {
            Installation::root(build, Variant::Essential)
        }) else {
            panic!("a root of no essential package");
        };
        assert!(why.contains("name no essential package"), "{why}");
    }

    /// Verifies: each call the dpkg step makes that is refused -- the
    /// extractor's root, what it resolves, what it lays; the sandbox's
    /// fetch and its run -- is passed on as it was said, and nothing comes
    /// after it: nothing fetched once choosing failed, nothing laid once
    /// fetching failed, nothing run. Technique: fault injection, each call
    /// in turn. Oracle: CONTRIBUTING §7a rule 11, every failure's error.
    #[test]
    fn each_refusal_of_the_extractor_or_the_sandbox_is_passed_on_and_nothing_comes_after() {
        let refusing = |call| Extracting {
            root: Root {
                essential: vec![chosen("dpkg_1_amd64.deb")],
                rest: vec![vec![chosen("adduser_1_all.deb")]],
            },
            resolved: vec![vec![chosen("tcpdump_1_amd64.deb")]],
            indexed: true,
            refusing: Some(call),
            ..Extracting::default()
        };
        let names = ["tcpdump".to_owned()];
        for (call, fetched) in [("root", false), ("fetch", false), ("extract", true)] {
            let extracting = refusing(call);
            let mut image = Rootfs::new();
            let Err(Refusal(why)) = with_build(&extracting, &mut image, |build| {
                Installation::root(build, Variant::Essential)
            }) else {
                panic!("a root was laid though {call} was refused");
            };
            assert_eq!(why, format!("{call} refused"));
            assert!(
                image.entries().is_empty(),
                "nothing laid once {call} was refused"
            );
            let fetched_now = extracting
                .fetched
                .into_inner()
                .expect("nothing else holds it");
            assert_eq!(!fetched_now.is_empty(), fetched, "{call}: {fetched_now:?}");
            assert_eq!(
                extracting.ran.into_inner().expect("nothing else holds it"),
                Vec::<Installed>::new()
            );
        }
        for call in ["resolve", "fetch"] {
            let extracting = refusing(call);
            let mut image = Rootfs::new();
            let Err(Refusal(why)) = with_build(&extracting, &mut image, |build| {
                Installation::resolved(build, &names)
            }) else {
                panic!("packages were chosen though {call} was refused");
            };
            assert_eq!(why, format!("{call} refused"));
            assert_eq!(
                extracting
                    .fetched
                    .into_inner()
                    .expect("nothing else holds it"),
                Vec::<String>::new()
            );
        }
        // What dpkg was asked, refused by the sandbox: said as it said it.
        let extracting = refusing("run");
        let mut image = Rootfs::new();
        let resolved = with_build(&extracting, &mut image, |build| {
            Installation::resolved(build, &names)
        })
        .expect("chosen");
        let Err(Refusal(why)) = resolved.installed(&extracting, &mut image) else {
            panic!("dpkg ran though the sandbox refused");
        };
        assert_eq!(why, "run refused");
        assert_eq!(
            extracting.ran.into_inner().expect("nothing else holds it"),
            Vec::<Installed>::new()
        );
    }

    /// Partition of a package by its two fields: essential or not, and each
    /// priority Debian writes, the boundary being `required` against the
    /// next one down, `important`.
    #[test]
    fn a_variant_starts_from_what_its_fields_name_and_nothing_below_them() {
        for priority in ["required", "important", "standard", "optional", "extra", ""] {
            assert!(Variant::Essential.starts_from(true, priority), "{priority}");
            assert!(Variant::Required.starts_from(true, priority), "{priority}");
            assert!(
                !Variant::Essential.starts_from(false, priority),
                "{priority}"
            );
            assert_eq!(
                Variant::Required.starts_from(false, priority),
                priority == "required",
                "{priority}"
            );
        }
    }

    #[test]
    fn a_variant_is_named_as_mmdebstrap_names_it() {
        assert_eq!(Variant::Essential.word(), "essential");
        assert_eq!(Variant::Required.word(), "required");
    }
}

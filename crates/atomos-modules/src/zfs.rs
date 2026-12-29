// SPDX-License-Identifier: Apache-2.0

//! `zfs` -- OpenZFS, the filesystem of every pool ([decision 0054]): its
//! kernel module built in the build sandbox against exactly the kernel the
//! image carries, signed with the project's Secure Boot db key, and
//! installed with the programs of the same build as a package atomos built.
//!
//! Nothing in the configuration names it. A machine with a pool gets it, and
//! one without gets none: the derivation is `atomos_config::decisions`',
//! said on the command line with every other (§6a). Which OpenZFS it is is
//! atomos's alone: one release, pinned here by its version, its SHA-256 and
//! the key its project signs with, pinned by its SHA-256. A patch release
//! of the same series comes with an atomos update; another series only with
//! the migrations it needs; and a pool's new features only by a migration.
//!
//! ## The recipe
//!
//! Two halves, after the kernel's, in the build facility ([decision 0056]),
//! as OpenZFS's own `--with-config=user` and `--with-config=kernel` divide
//! it: **the userland** -- the programs, the libraries, their headers, the
//! units and the `udev` rules -- built once for every kernel, and **the
//! modules**, built against the one kernel the image carries. atomos's
//! sysroot (`atomos-sysroot`, roadmap M24.8) is laid from the userland by
//! the same step: the same recipe, release, signature and switches. Its
//! environment is held to the sysroot's lock list, an image's to its
//! project's: where both give the same packages, the key is one and so is
//! the result; where not, the two are builds of their own. That every image
//! ships the bytes a program was linked against waits for a release that
//! builds the userland once (roadmap M24.4).
//!
//! 1. **The kernel**, for the modules: the one release under
//!    `usr/lib/modules`, whose headers -- `linux-headers-<release>`, by that
//!    exact name -- their environment installs. A name the archive does not
//!    have is a refusal, never a build against another kernel.
//! 2. **The key** of each half: this module's code, the OpenZFS version and
//!    its hash, the half, the kernel's release for the modules alone, and
//!    every package of the half's environment with its version and
//!    checksum, as the verified indexes name them. Not the archive's whole
//!    state: a security update to a package the environment does not hold
//!    rebuilds nothing, and one to the compiler or the headers rebuilds
//!    exactly what used it.
//! 3. **On a miss, the environment**: a root of its own, laid as every
//!    image's is -- never the image, which no compiler and no header ever
//!    enters, and no OCI image (Q-400) -- given the build's packages, then
//!    held to the list its key was made from. The release, fetched once,
//!    held to its hash and its project's signature, and kept with the
//!    downloads, is the recipe's one source.
//! 4. **The build**, for each half, in the facility's recipe sandbox
//!    (roadmap M24.6), through its door and under its grant: fixed
//!    commands, no shell, over the environment read-only, in a namespace of
//!    the builder's own id: unpack the release in the source directory,
//!    `configure` with the same switches -- its run-state directory `zed`'s
//!    runtime directory ([`ZED_RUNTIME`]), and `TEST_JOBS`, the count of
//!    jobs `make` is given, for the kernel-interface checks it compiles --
//!    and the half's `--with-config`, `make`, `make install-strip` into the
//!    destination directory; for the modules then `strip --strip-debug` of
//!    `zfs.ko` and `spl.ko`, taken from the build tree -- never through
//!    `modules_install`, whose signing with a key that is not there fails
//!    and goes on. Only the output directory leaves the sandbox, every path
//!    in it root's: OpenZFS installs nothing set-ID and gives nothing away.
//!    The results are kept under their keys: a second build builds
//!    nothing, and another kernel builds the modules alone. A path both
//!    halves made otherwise is a refusal, never one written over the other.
//! 5. **Outside the sandbox**: each module signed with the db key, then
//!    compressed as Debian's are -- the kernel checks the signature over
//!    what it decompressed -- and with the programs, the libraries, the
//!    units and the `udev` rules written into `atomos-openzfs`, a `.deb`,
//!    which dpkg installs into the image after the libraries it depends on
//!    (§12a: a unit reaches `/usr/lib/systemd/system` only in a package).
//!    Its `postinst` runs `depmod` for the one kernel, so that `modprobe`
//!    finds what it added.
//!
//! **The package ships everything `make install` wrote but the Python
//! diagnostics** (the owner, 2026-12-20) -- `zpool status -c smart` finds
//! its script and `zpool create -o compatibility=openzfs-2.4` its feature
//! set; its manual pages dpkg leaves out of the image as every package's
//! (D-20261227-2253-5) -- and leaves out, by a list
//! with a reason each (`LEFT_OUT`), never by a list of what goes in: the
//! Python diagnostics (the owner, 2026-12-13 and 2026-12-20), and what
//! follows from facts already decided -- `make install`'s unsigned copies of
//! the modules, the signed ones being shipped, and the hooks of initramfs
//! generators, which an image does not run (INITRD=No). The PAM module
//! ships; its profile does not, since `pam-auth-update`, which Debian's
//! packages run while the image is built, would put it into every login's
//! stack (the coordinator, 2026-12-20). The modules and
//! programs carry no debugging information (measurement 0087).
//!
//! [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::{Check, Xz};
use atomos_config::schema::Config;
use atomos_config::schema::storage::ZED_RUNTIME;
use atomos_error::said;
use atomos_journal::entry::FieldName;
use atomos_modulekit::build::Build;
use atomos_modulekit::facility::{self, Facility, Kept, Package, Recipe};
use atomos_modulekit::limit::Limit;
use atomos_modulekit::material::Generated;
use atomos_modulekit::migration::names::{Generation, Name};
use atomos_modulekit::migration::vector::{Carrier, Granularity};
use atomos_modulekit::migration::{Component, Migrations, Pin};
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::recipes::OpenZfs;
use atomos_modulekit::room::Room;
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_modulekit::sandbox::Refusal;
use atomos_modulekit::step::Step;
use atomos_recipe::source::{Authentication, Key, Source, Unsound};
use atomos_recipe::value::{Https, HttpsFile, Malformed, Moment, Sha256, Word};

use crate::apt::{self, Local, Request};
use crate::deb::{Control, Scripts};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("zfs");

/// The OpenZFS release this atomos builds: the one pin the binding's
/// headers and libraries are of too ([`atomos_zfs_model::pin::VERSION`]).
pub const VERSION: &str = atomos_zfs_model::pin::VERSION;

/// Its release tarball's SHA-256, as its signed list of checksums names it
/// ([`atomos_zfs_model::pin::SHA256`]).
const SHA256: &str = atomos_zfs_model::pin::SHA256;

/// Its release tarball's size, in bytes.
const SIZE: u64 = 35_165_348;

/// Where OpenZFS publishes its releases.
const RELEASES: &str = "https://github.com/openzfs/zfs/releases/download";

/// The pin of the key OpenZFS signs its releases with -- Tony Hutter's, RSA
/// 4096, whose fingerprint is `4F3BA9AB6D1F8D683DC2DFB56AD860EED4598027`
/// (measurement 0087): the SHA-256 of its key packet, which atomos trusts it
/// by, the fingerprint being SHA-1 and a name only (the cryptography
/// standard of 2026-12-13).
const KEY_SHA256: &str = "c3afe03bcf03ee0aba1a211f4f2a9a7361471d58c40beea0d65cfbc72d27b787";

/// That key's file among the base line's keys
/// (`crates/atomos-base-line/data/keys`), as `keyserver.ubuntu.com` serves it:
/// the key atomos trusts is the one [`KEY_SHA256`] pins, which the engine
/// holds it to.
const KEY_FILE: &str = "openzfs.asc";

/// The moment OpenZFS signed the release's list of checksums, as its
/// signature says it (`gpg --list-packets` of `zfs-2.4.5.sha256.asc`:
/// created 1796332332; atomos-engine's test of the facility reads the same
/// from the list), to the second: what the one verifier holds the list to,
/// as it holds every recipe's `released` (Q-277 as amended by decision
/// 0300). The release's one written moment: the build's date is
/// [`released`], derived from it, so a raise of the release changes both.
const SIGNED: &str = "2026-12-03T21:12:12Z";

/// What the build needs and the image never gets: the compiler Debian's
/// kernel was built with, the autotools, and the development files of the
/// libraries the programs link -- Debian's, as §3 asks of every C library.
/// And the headers of the image's kernel, named for its release
/// ([`headers`]). No Python: the statistics scripts are not built
/// (measurement 0087).
const ENVIRONMENT: &[&str] = &[
    "autoconf",
    "automake",
    "build-essential",
    "libaio-dev",
    "libblkid-dev",
    "libcurl4-openssl-dev",
    "libelf-dev",
    "libpam0g-dev",
    "libssl-dev",
    "libtirpc-dev",
    "libtool",
    "libudev-dev",
    "pkgconf",
    "uuid-dev",
    "zlib1g-dev",
];

/// What the programs need on the machine: the libraries they link, from the
/// archive, and `kmod`, whose `depmod` the package runs.
const DEPENDS: &[&str] = &[
    "kmod",
    "libaio1t64",
    "libblkid1",
    "libc6",
    "libcurl4t64",
    "libssl3t64",
    "libtirpc3t64",
    "libudev1",
    "libuuid1",
    "zlib1g",
];

/// Debian's own OpenZFS packages, every one of which ships a file this
/// package ships: dpkg refuses to put the two side by side, by name.
const CONFLICTS: &[&str] = &[
    "libnvpair3linux",
    "libuutil3linux",
    "libzfs6linux",
    "libzpool6linux",
    "zfs-dkms",
    "zfs-zed",
    "zfsutils-linux",
];

/// The package's name.
const PACKAGE: &str = "atomos-openzfs";

/// What it says at debug of each path of OpenZFS's build it leaves out of
/// [`PACKAGE`] (`results`): the path in its [`PATH`] field, and why in its
/// [`REASON`] field.
const ZFS_PATH_LEFT_OUT: &str = "a path left out of OpenZFS's package";

/// A path of OpenZFS's build left out of its package.
const PATH: FieldName = FieldName::new("ATOMOS_PATH");

/// Why a path of OpenZFS's build was left out of its package.
const REASON: FieldName = FieldName::new("ATOMOS_REASON");

/// Where the two kernel modules are among the results, by their names.
const MODULES: &str = "modules";

/// The two kernel modules, as Kbuild names them in the build tree.
const KERNEL_MODULES: &[&str] = &["spl", "zfs"];

/// The libraries atomos's programs link, by their development links: what
/// the userland's build has to have made (`atomos-zfs`, roadmap M19).
const LINKED: &[&str] = &["libzfs.so", "libzfs_core.so", "libnvpair.so"];

/// How long the step may take: installing the environment, the compile and
/// the package. Five times the slowest measured run, 4 minutes 2 seconds on
/// a loaded machine (measurement 0087), rounded up. The packages the step
/// installs into the image are allowed besides, as every step's are.
const LIMIT: Limit = Limit::minutes(21);

/// How much the step's programs may write, each run of them (Q-308): the
/// largest is the one that installs the environment's compilers and the
/// kernel's headers over Debian's root, which held 670 MiB in 34,928 files;
/// OpenZFS's compile beside them held 93 MiB. Five times the largest,
/// rounded up to a power of two, as the limits are sized (measurement
/// 0382). The packages the step installs into the image are allowed
/// besides, as every step's are.
pub const ROOM: Room = Room::large(
    4096,
    262_144,
    "an environment of its own to build OpenZFS in: the compilers and the kernel's headers \
     installed over Debian's root",
);

/// What the package leaves out of what `make install` wrote, each with why.
/// **Everything else it wrote is shipped** (the owner, 2026-12-20: all that
/// OpenZFS has, but the Python diagnostics and its test suite): the
/// programs, the libraries and what a compiler reads of them, the units,
/// their presets, the mount generator and `modules-load.d`, the `udev`
/// rules, `zed`'s scripts, the manual pages -- which dpkg leaves out of
/// every image as every package's (D-20261227-2253-5) --, the `zpool status
/// -c` scripts of `zpool.d`, the feature sets of `compatibility.d`,
/// `zpool_influxdb`, `zhack`, the PAM module, the shell's completions,
/// `/etc/default/zfs` and the example configurations. A list of what goes
/// out, never of what goes in, so that nothing a release adds goes missing
/// without a reason here; the first rule a path meets is the one the build
/// log says it went by.
const LEFT_OUT: &[(&[Place], &str)] = &[
    (
        &[
            Place::Exactly("usr/bin/zarcsummary"),
            Place::Exactly("usr/bin/zarcstat"),
            Place::Exactly("usr/bin/dbufstat"),
            Place::Exactly("usr/bin/zilstat"),
            Place::Exactly("usr/share/man/man1/zarcstat.1"),
        ],
        "the Python diagnostics and their page: no image has Python (the \
         owner, 2026-12-13 and 2026-12-20), and what they print is under \
         /proc/spl/kstat/zfs",
    ),
    (
        &[Place::Under("lib/modules/")],
        "the kernel modules as `make install` put them, unsigned: the \
         package carries the ones the build signed, under the kernel's own \
         tree",
    ),
    (
        &[
            Place::Under("usr/share/initramfs-tools/"),
            Place::Under("usr/lib/dracut/"),
            Place::Exactly("usr/share/man/man7/dracut.zfs.7"),
        ],
        "the hooks of initramfs generators: an image's initramfs is atomos's \
         own, in the UKI, and no generator runs (INITRD=No)",
    ),
    (
        &[Place::Exactly("usr/share/pam-configs/zfs_key")],
        "the PAM module's profile, not the module: the profile says \
         `Default: yes`, and the `pam-auth-update` that Debian's packages \
         run while the image is built would put `pam_zfs_key` into every \
         login's stack; a dataset's key is the vault's (the coordinator, \
         2026-12-20)",
    ),
    (
        &[
            Place::Under("usr/share/zfs/zfs-tests/"),
            Place::Under("usr/share/zfs/test-runner/"),
            Place::Under("usr/share/zfs/runfiles/"),
            Place::Exactly("usr/share/zfs/zfs-tests.sh"),
            Place::Exactly("usr/share/zfs/zfs.sh"),
            Place::Exactly("usr/share/zfs/zimport.sh"),
            Place::Exactly("usr/share/zfs/zloop.sh"),
            Place::Exactly("usr/share/zfs/zfs-helpers.sh"),
            Place::Exactly("usr/share/zfs/common.sh"),
            Place::Exactly("usr/share/man/man1/test-runner.1"),
            Place::Exactly("usr/sbin/ztest"),
            Place::Exactly("usr/bin/raidz_test"),
            Place::Exactly("usr/share/man/man1/ztest.1"),
            Place::Exactly("usr/share/man/man1/raidz_test.1"),
        ],
        "OpenZFS's own test suite -- what its packages put in their test \
         package, `ztest` and `raidz_test` among it -- and the pages of its \
         programs: no part of the suite is in an image (the owner, \
         2026-12-20, Q-598 amending Q-519's \"the test suite with `ztest` \
         and `raidz_test`\"; D-20261220-2110-2)",
    ),
];

/// A place in what `make install` wrote, as [`LEFT_OUT`] names one.
#[derive(Debug, Clone, Copy)]
enum Place {
    /// This path.
    Exactly(&'static str),
    /// Every path that begins so.
    Under(&'static str),
}

impl Place {
    /// Whether `path` is here.
    fn holds(self, path: &str) -> bool {
        match self {
            Self::Exactly(place) => path == place,
            Self::Under(place) => path.starts_with(place),
        }
    }
}

/// Why the package leaves `path` -- what `make install` wrote, from the
/// root and without its leading `/` -- out, or none where it ships it: the
/// one list the package is made by and its build test holds dpkg's list of
/// the package's files to.
#[must_use]
pub fn left_out(path: &str) -> Option<&'static str> {
    LEFT_OUT
        .iter()
        .find(|(places, _)| places.iter().any(|place| place.holds(path)))
        .map(|(_, why)| *why)
}

/// The module.
#[derive(Debug)]
pub struct Zfs;

impl Module for Zfs {
    fn id(&self) -> ModuleId {
        ID
    }

    fn signs_kernel_modules(&self) -> bool {
        true
    }

    /// OpenZFS, whose pools outlive every image: skipped freely, its new
    /// features raised only after finalisation ([`crate::generations`]),
    /// and carried by the package atomos builds of it, `atomos-openzfs`, its
    /// generation the series a pool's `compatibility` names (`openzfs-2.4`).
    /// The release it ships is [`VERSION`] itself, read by that carrier as
    /// the installed package's version is, so that raising it to another
    /// series is refused until the migration to that series is declared
    /// here with its stage-3 claim (CONTRIBUTING §13a).
    fn migrations(&self) -> Migrations {
        Migrations::new().component(
            Component::new(Name::new("openzfs"), crate::generations::OPENZFS)
                .carried_by(Carrier::Package {
                    name: PACKAGE,
                    granularity: Granularity::Minor,
                })
                .pinned(Pin {
                    version: VERSION,
                    first: Generation::of(&[2, 4]),
                }),
        )
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it installs through have to be registered.
        &[apt::ID]
    }

    fn same_machine(&self) -> &'static [ModuleId] {
        // The kernel, whose release its module is built for, first.
        &[crate::kernel::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Zfs {
    /// One step, on a machine with a pool (decision 0054: an image that
    /// needs no local pool gets no ZFS).
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        if !config.is_persistent() {
            return Ok(Vec::new());
        }
        Ok(vec![
            apt::installing(
                Step::new(
                    ID,
                    format!("Build OpenZFS {VERSION} for the kernel, sign and install it"),
                    LIMIT,
                ),
                // What reaches the image; the environment's packages are
                // the facility's, keyed with the result and never installed
                // here.
                DEPENDS.iter().copied(),
            )
            .bounded(ROOM)
            .with("openzfs", VERSION)
            .with("sha256", SHA256),
        ])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let started = std::time::Instant::now();
        let Some(facility) = build.sandbox.facility() else {
            return Err(unsupported(
                "this build gives no build facility, which OpenZFS is built in (decision 0056)"
                    .to_owned(),
            ));
        };
        let kernel = kernel_of(build.image)?;
        let (pinned, signed) = pinning(source())?;
        let userland = result(facility, Part::Userland, (&pinned, &signed))?;
        let modules = result(facility, Part::Modules(&kernel), (&pinned, &signed))?;
        let (from, kept_under) = (
            userland.origin(),
            atomos_hexadecimal::encode(userland.address),
        );
        let results = merged(userland.tree, &modules.tree)?;
        let compiled = started.elapsed();
        let package = packaged(facility, &results, (&kernel, released(&signed)))?;
        let bytes = package.deb().len();
        apt::install(build, &Request::of(DEPENDS)?)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the package this module built is installed by the dpkg step (§15.5, §7a rule 17)"
        )]
        apt::install_local(build, &package)?;
        let said = format!(
            "zfs: OpenZFS {VERSION}: its userland {} ({}), its modules for {kernel} {} ({}), in \
             {:.1} s; installed as {} of {bytes} bytes in {:.1} s",
            from,
            kept_under,
            modules.origin(),
            atomos_hexadecimal::encode(modules.address),
            compiled.as_secs_f64(),
            package.file(),
            started.elapsed().saturating_sub(compiled).as_secs_f64(),
        );
        atomos_journal::event!(
            Info,
            &atomos_journal::message::build::ZFS_INSTALLED,
            "{said}"
        );
        Ok(())
    }
}

/// A half of OpenZFS, as its build system parts them (`--with-config`):
/// each built in a sandbox run of its own and kept under a key of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part<'a> {
    /// The programs, the libraries and everything else of the userland:
    /// the same for every kernel, so one result for all of them -- what an
    /// image's package carries, and what atomos's sysroot lays the
    /// libraries of (`atomos-sysroot`), one result wherever the environment's
    /// packages are the same.
    Userland,
    /// The two modules, for the kernel of this release.
    Modules(&'a str),
}

impl Part<'_> {
    /// What OpenZFS's `configure --with-config` calls it.
    #[must_use]
    pub fn config(self) -> &'static str {
        match self {
            Self::Userland => "user",
            Self::Modules(_) => "kernel",
        }
    }

    /// What the build's log calls it.
    fn said(self) -> String {
        match self {
            Self::Userland => "its userland".to_owned(),
            Self::Modules(kernel) => format!("its modules for {kernel}"),
        }
    }

    /// The packages its environment is given: [`ENVIRONMENT`], and for the
    /// modules the kernel's headers.
    fn environment(self) -> Vec<String> {
        let mut named: Vec<String> = ENVIRONMENT.iter().map(|name| (*name).to_owned()).collect();
        if let Self::Modules(kernel) = self {
            named.push(headers(kernel));
        }
        named
    }
}

/// OpenZFS's userland, by the step every image's package is built by:
/// kept in `facility` under its key, or built there now and kept -- what
/// atomos's sysroot lays the headers, libraries and pkg-config files of
/// (`atomos-sysroot`). The key is an image's wherever `facility` gives the
/// environment an image's packages.
///
/// # Errors
///
/// [`Error`], saying what the recipe was doing.
pub fn userland(facility: &dyn Facility) -> Result<Kept, Error> {
    let (pinned, signed) = pinning(source())?;
    result(facility, Part::Userland, (&pinned, &signed))
}

/// `part`, kept in `facility` under its key, or built there now and kept,
/// from the release `pinned`, signed at `signed` ([`source`]).
fn result(
    facility: &dyn Facility,
    part: Part<'_>,
    (pinned, signed): (&Source, &Moment),
) -> Result<Kept, Error> {
    let named = part.environment();
    let packages = facility
        .packages(&named)
        .map_err(|refusal| Error::sandboxed(ID, "naming the environment's packages", refusal))?;
    let key = key(&crate::epochs::of(ID), part, &packages);
    let what = format!("OpenZFS {VERSION}, {}", part.said());
    let (tree, made) = facility.recipe((&what, &key), &mut || {
        built(facility, part, (&named, &packages), (pinned, signed))
    })?;
    Ok(Kept {
        tree,
        address: key,
        made,
    })
}

/// The userland and the modules as one tree: a path both made is one file
/// where they made it alike, and refused where not.
fn merged(userland: Rootfs, modules: &Rootfs) -> Result<Rootfs, Error> {
    let mut merged = userland;
    for (path, entry) in modules.entries() {
        if matches!(entry.content, Content::Directory) {
            continue;
        }
        match merged.entries().get(path) {
            Some(made) if made == entry => continue,
            Some(_) => {
                return Err(unsupported(format!(
                    "both halves of the build made {path}, each another: the userland's and \
                     the modules' are parted by OpenZFS's own configure"
                )));
            }
            None => {}
        }
        let put = merged.put(&format!("/{path}"), entry.clone());
        put.map_err(|source| Error::tree(ID, format!("taking {path} in"), source))?;
    }
    Ok(merged)
}

/// The one kernel the image carries, by its release: the directory under
/// `usr/lib/modules`.
fn kernel_of(image: &Rootfs) -> Result<String, Error> {
    let kernels: BTreeSet<&str> = image
        .entries()
        .keys()
        .filter_map(|path| path.strip_prefix("usr/lib/modules/"))
        .filter_map(|rest| rest.split('/').next())
        .filter(|name| !name.is_empty())
        .collect();
    let mut each = kernels.iter();
    match (each.next(), each.next()) {
        (Some(kernel), None) => Ok((*kernel).to_owned()),
        _ => Err(unsupported(format!(
            "the image carries {} kernels ({}); OpenZFS is built against exactly one",
            kernels.len(),
            kernels.iter().copied().collect::<Vec<_>>().join(", ")
        ))),
    }
}

/// The headers of exactly `kernel`, by the package Debian names for them.
fn headers(kernel: &str) -> String {
    format!("linux-headers-{kernel}")
}

/// What a result is kept under: this module's code, the release and its
/// hash, the half and, for the modules, the kernel, and every package of
/// the environment -- and nothing else, so that what does not change the
/// result does not miss: the userland is one result for every kernel.
fn key(epoch: &[u8; 32], part: Part<'_>, packages: &[Package]) -> [u8; 32] {
    let mut key = atomos_cryptography::digest::Framed::new("atomos openzfs");
    key.field(epoch)
        .field(VERSION.as_bytes())
        .field(SHA256.as_bytes())
        .field(part.config().as_bytes());
    if let Part::Modules(kernel) = part {
        key.field(kernel.as_bytes());
    }
    for package in packages {
        key.field(package.line().as_bytes());
    }
    key.finish()
}

/// Build `part` of OpenZFS in an environment of its own -- a root with
/// `named` installed, the one store's ([`Facility::kept_environment`]),
/// whose packages are `packages`: the results -- for the modules, the two
/// of them, stripped and not yet signed, under [`MODULES`] -- and what the
/// package ships of the rest, where it goes.
fn built(
    facility: &dyn Facility,
    part: Part<'_>,
    (named, packages): (&[String], &[Package]),
    (pinned, signed): (&Source, &Moment),
) -> Result<Rootfs, Error> {
    let refused = |doing: &'static str| move |refusal| Error::sandboxed(ID, doing, refusal);
    let (environment, _) = apt::kept_environment(facility, named)?;
    let tarball = facility
        .source(pinned, (&format!("zfs-{VERSION}"), signed))
        .map_err(refused("fetching OpenZFS"))?;
    let trees = match part {
        Part::Userland => None,
        Part::Modules(_) => Some(header_trees(&environment, &headers_of(packages)?)?),
    };
    let (name, unpacked) = (tarball_name(), unpacked());
    let over = Recipe {
        root: &environment,
        sources: &[facility::Source {
            name: &name,
            contents: &tarball,
        }],
        declared: &BTreeMap::new(),
    };
    let headers = trees
        .as_ref()
        .map(|(common, object)| (common.as_str(), object.as_str()));
    #[expect(
        clippy::disallowed_methods,
        reason = "OpenZFS's recipe is this module's to build (§15.11, §7a rule 17)"
    )]
    let built = recipe((&name, &unpacked), headers, released(signed)).build(facility, &over);
    let output = built.map_err(|refusal| {
        Error::sandboxed(
            ID,
            format!("building OpenZFS {VERSION}, {}", part.said()),
            refusal,
        )
    })?;
    results(&output, part)
}

/// The pins of [`source`], or the build refused, the pin that is no value
/// of its kind said whole.
fn pinning(pins: Result<(Source, Moment), Unpinned>) -> Result<(Source, Moment), Error> {
    pins.map_err(|error| Error::sandboxed(ID, "pinning OpenZFS", Refusal(said(&error))))
}

/// The moment the build stamps everything with -- `SOURCE_DATE_EPOCH` for
/// the programs, and every entry of the package: the day OpenZFS signed the
/// release, at its first second (2026-12-03T00:00:00Z for [`SIGNED`]), so
/// that the same inputs give the same bytes on any day, and a newer archive
/// does not count as one (§13). Derived from the one written moment, the
/// coordinator's ruling on kernelfirmware2's review; one moment, the
/// signature's to the second, once OpenZFS is built in the release from the
/// base line (roadmap M24.14).
fn released(signed: &Moment) -> u64 {
    signed.day_began()
}

/// The release as atomos pins it -- its address, SHA-256 and size -- and
/// the list of checksums OpenZFS signs for it, by the key the base line
/// carries; and the moment it signed the list, [`SIGNED`].
fn source() -> Result<(Source, Moment), Unpinned> {
    let source = Source {
        url: HttpsFile::try_from(Https::try_from(release_url())?).map_err(Unsound::Fileless)?,
        pin: atomos_recipe::source::Pin::File {
            sha256: Sha256::try_from(SHA256.to_owned())?,
            size: SIZE,
        },
        authentication: Authentication::Checksums {
            url: Https::try_from(format!("{RELEASES}/zfs-{VERSION}/zfs-{VERSION}.sha256.asc"))?,
            key: Key {
                file: Word::try_from(KEY_FILE.to_owned())?,
                sha256: Sha256::try_from(KEY_SHA256.to_owned())?,
            },
        },
        // A release's own file, not a forge's archive of the tag: no
        // commit or date of one is named beside it.
        revision: None,
        date: None,
    };
    Ok((source, Moment::try_from(SIGNED.to_owned())?))
}

/// Why [`source`]'s pins are no source: a pin that is no value of its
/// kind, or the release's address naming no file.
#[derive(Debug, thiserror::Error)]
enum Unpinned {
    /// A pin that is no value of its kind.
    #[error(transparent)]
    Malformed(#[from] Malformed),
    /// The release's address names no file.
    #[error(transparent)]
    Unsound(#[from] Unsound),
}

/// The tarball's file name.
fn tarball_name() -> String {
    format!("zfs-{VERSION}.tar.gz")
}

/// Where the release is, which this module pins by its SHA-256: what the
/// package is built from, and what the build's record names it by -- and
/// what `atomos scan` holds the package to OpenZFS's upstream by (decision
/// 0075).
#[must_use]
pub fn release_url() -> String {
    format!("{RELEASES}/zfs-{VERSION}/{}", tarball_name())
}

/// The kernel whose headers the environment has: `amd64`'s, the one
/// architecture atomos builds for.
fn headers_of(packages: &[Package]) -> Result<String, Error> {
    match packages
        .iter()
        .find_map(|package| package.name.strip_prefix("linux-headers-"))
    {
        Some(kernel) if kernel.ends_with("-amd64") => Ok(kernel.to_owned()),
        _ => Err(unsupported(
            "the environment has no headers of an amd64 kernel".to_owned(),
        )),
    }
}

/// The kernel's two header trees in the environment -- the common sources
/// and the architecture's build objects -- refused unless both are there.
fn header_trees(environment: &Rootfs, kernel: &str) -> Result<(String, String), Error> {
    let object = format!("/usr/src/linux-headers-{kernel}");
    let common = format!(
        "/usr/src/linux-headers-{}-common",
        kernel.trim_end_matches("-amd64")
    );
    for tree in [&object, &common] {
        if !environment.exists(tree) {
            return Err(unsupported(format!(
                "the headers of {kernel} are installed, and {tree} is not there: Debian's \
                 headers have moved, and the recipe follows them"
            )));
        }
    }
    Ok((common, object))
}

/// OpenZFS's recipe ([`atomos_modulekit::recipes::OpenZfs`]), as this
/// module gives it: the release, `tarball`, unpacked to `unpacked` in the
/// source directory, one half of it built -- the userland where `headers`
/// is `None`, the kernel modules where it names the kernel's header trees,
/// the common sources and the architecture's build objects -- its programs
/// installed into the destination directory and its kernel modules put under
/// [`MODULES`] there, its event daemon's state below [`ZED_RUNTIME`], dated
/// `released`, the release's date ([`released`]). Every other switch is the
/// same for both halves, so that the two are one build parted.
fn recipe<'a>(
    (tarball, unpacked): (&'a str, &'a str),
    headers: Option<(&'a str, &'a str)>,
    released: u64,
) -> OpenZfs<'a> {
    OpenZfs {
        tarball,
        unpacked,
        aside: MODULES,
        kernel_modules: KERNEL_MODULES,
        headers,
        runtime: ZED_RUNTIME,
        released,
    }
}

/// The directory the release unpacks to.
fn unpacked() -> String {
    format!("zfs-{VERSION}")
}

/// What the build of `part` left in the output directory, `output`: for
/// the modules the two of them under [`MODULES`], and the rest at its place
/// in the image, but what [`LEFT_OUT`] names, each said with its reason in
/// the build's log. A hard link becomes the file it names. The userland
/// holds the libraries atomos's programs link ([`LINKED`]), and the
/// modules' half both modules.
#[expect(
    clippy::disallowed_methods,
    reason = "OpenZFS's built package is a package's own tree, holding its units as a package does, installed by the package manager alone (ci/owners.tsv)"
)]
fn results(output: &Rootfs, part: Part<'_>) -> Result<Rootfs, Error> {
    let mut results = Rootfs::payload();
    for (rest, entry) in output.entries() {
        // The recipe's own place for the two modules, beside what `make
        // install` wrote: the modules, and nothing else there.
        let staged = rest
            .strip_prefix(MODULES)
            .filter(|name| name.is_empty() || name.starts_with('/'));
        if let Some(name) = staged {
            let name = name.trim_start_matches('/');
            if !KERNEL_MODULES
                .iter()
                .any(|kernel| name == format!("{kernel}.ko"))
            {
                continue;
            }
        } else if let Some(why) = left_out(rest) {
            atomos_journal::event!(
                Debug,
                fields = &[(PATH, format!("/{rest}").as_str()), (REASON, why)],
                ZFS_PATH_LEFT_OUT
            );
            continue;
        }
        let taken = match &entry.content {
            Content::Directory => None,
            Content::File(_) | Content::Symlink(_) => Some(entry.clone()),
            Content::HardLink(target) => output
                .read(&format!("/{target}"))
                .map(|contents| Entry::file(contents.to_vec(), entry.mode)),
        };
        let put = taken.map_or(Ok(()), |entry| results.put(&format!("/{rest}"), entry));
        put.map_err(|source| Error::tree(ID, format!("taking {rest} out"), source))?;
    }
    let made: Vec<String> = match part {
        Part::Userland => LINKED
            .iter()
            .map(|name| format!("usr/lib/x86_64-linux-gnu/{name}"))
            .collect(),
        Part::Modules(_) => KERNEL_MODULES
            .iter()
            .map(|name| format!("{MODULES}/{name}.ko"))
            .collect(),
    };
    if let Some(missing) = made
        .iter()
        .find(|path| !results.exists(&format!("/{path}")))
    {
        return Err(unsupported(format!(
            "the build of {} made no {missing}",
            part.said()
        )));
    }
    Ok(results)
}

/// The package of `results` for `kernel`, every entry dated `released`: each
/// module signed with the db key and compressed, at its place in the
/// kernel's tree, and the rest as it is.
/// Every build has the key (Q-405): under `module.sig_enforce=1` the kernel
/// loads no module it does not sign.
#[expect(
    clippy::disallowed_methods,
    reason = "OpenZFS's built package is a package's own tree, holding its units as a package does, installed by the package manager alone (ci/owners.tsv)"
)]
fn packaged(
    facility: &dyn Facility,
    results: &Rootfs,
    (kernel, released): (&str, u64),
) -> Result<Local, Error> {
    let mut tree = Rootfs::payload();
    let mut conffiles = Vec::new();
    for (path, entry) in results.entries() {
        let module = path
            .strip_prefix(MODULES)
            .and_then(|name| name.strip_prefix('/'))
            .zip(match &entry.content {
                Content::File(module) => Some(module),
                _ => None,
            });
        let (path, entry) = match module {
            Some((name, module)) => {
                let signed = facility
                    .sign_module(module)
                    .map_err(|refusal| Error::sandboxed(ID, format!("signing {name}"), refusal))?;
                (
                    format!("usr/lib/modules/{kernel}/extra/{name}.xz"),
                    Entry::file(compressed(&signed, name)?, 0o644),
                )
            }
            None if matches!(entry.content, Content::Directory) => continue,
            None => (path.clone(), entry.clone()),
        };
        if path.starts_with("etc/") && matches!(entry.content, Content::File(_)) {
            conffiles.push(format!("/{path}"));
        }
        let put = tree.put(&format!("/{path}"), entry);
        put.map_err(|source| Error::tree(ID, format!("packaging {path}"), source))?;
    }
    let control = Control {
        package: PACKAGE.to_owned(),
        version: VERSION.to_owned(),
        architecture: "amd64".to_owned(),
        maintainer: "atomos <atomos@localhost>".to_owned(),
        section: "kernel".to_owned(),
        depends: DEPENDS.iter().map(|name| (*name).to_owned()).collect(),
        conflicts: CONFLICTS.iter().map(|name| (*name).to_owned()).collect(),
        summary: format!("OpenZFS {VERSION}, built by atomos for Linux {kernel}"),
        description: format!(
            "The kernel modules zfs and spl, signed with its project's Secure Boot db key,\n\
             and the programs, libraries, units and udev rules of the same build of\n\
             OpenZFS {VERSION} ({RELEASES}/zfs-{VERSION})."
        ),
    };
    let scripts = Scripts {
        postinst: Some(postinst(kernel)),
        triggers: Some("activate-noawait ldconfig\n".to_owned()),
        conffiles,
    };
    Local::written((&control, &scripts), &tree, released, release_url())
        .map_err(|error| unsupported(format!("writing {PACKAGE}: {}", said(&error))))
}

/// The package's `postinst`: `depmod` for the one kernel it adds to, so that
/// `modprobe zfs` finds the module -- the kernel's own lists, made the way
/// Debian makes them whenever a package adds a module.
fn postinst(kernel: &str) -> String {
    format!(
        "#!/bin/sh\n\
         # Written by atomos: the modules this package adds are found by modprobe\n\
         # once depmod has listed them.\n\
         set -e\n\
         if [ \"$1\" = configure ]; then\n\
         \tdepmod -a {kernel}\n\
         fi\n"
    )
}

/// `module`, signed, compressed as Kbuild compresses Debian's: xz with a
/// CRC32 check and a dictionary of one mebibyte, which the kernel's own
/// decompressor reads.
fn compressed(module: &[u8], name: &str) -> Result<Vec<u8>, Error> {
    let xz = || -> std::io::Result<Vec<u8>> {
        let settings = Xz {
            preset: 6,
            check: Check::Crc32,
            dictionary_bytes: Some(1 << 20),
        };
        let mut encoder = Encoder::new(Encoding::Xz(settings), Vec::new())?;
        encoder.write_all(module)?;
        encoder.finish()
    };
    xz().map_err(|error| unsupported(format!("compressing {name}: {}", said(&error))))
}

/// What this module cannot do, said as its own.
fn unsupported(problem: String) -> Error {
    Error::Unsupported {
        module: ID,
        problem,
    }
}

/// The sources a test hands this module's step, as the engine hands a
/// step its own: the module's code makes none (ci/owners.tsv refuses its
/// product `Sources::new`, §14b), and this stands outside the tests' lift,
/// which grants the package manager's calls alone.
#[cfg(test)]
fn handed_sources(root: impl Into<std::path::PathBuf>) -> atomos_modulekit::sources::Sources {
    atomos_modulekit::sources::Sources::new(root)
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the module's tests install the package it built, as the module does (§7a rule 17)"
)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, PoisonError};

    use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
    use atomos_archive_methods::Xz;
    use atomos_modulekit::build::Build;
    use atomos_modulekit::facility::{self, Facility, Lay, Made, Package, Recipe};
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::migration::Pin;
    use atomos_modulekit::migration::names::Generation;
    use atomos_modulekit::migration::vector::{Carrier, Granularity};
    use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
    use atomos_modulekit::packages::{Built, Chosen, Packages};
    use atomos_modulekit::recipes;
    use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
    use atomos_modulekit::sandbox::{Grant, Holder, Refusal, Sandbox, Wanted};
    use atomos_modulekit::written::Written;
    use atomos_recipe::source::Source;
    use atomos_recipe::value::Moment;
    use proptest::prelude::*;

    use super::{
        KEY_FILE, KEY_SHA256, PACKAGE, Part, VERSION, Zfs, compressed, handed_sources, key, merged,
        packaged, postinst, recipe, results, tarball_name, unpacked, userland,
    };

    /// Requirement: a pin that is no value of its kind refuses the build
    /// with what is wrong with it. Technique: error guessing, a SHA-256 of
    /// the wrong length. Oracle: the recipe's own reason.
    #[test]
    fn a_pin_that_is_no_value_says_why() {
        let error =
            atomos_recipe::value::Sha256::try_from("abc".to_owned()).expect_err("no SHA-256");
        let refused = super::pinning(Err(error.into())).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("pinning OpenZFS") && said.contains("\"abc\" is no SHA-256"),
            "{said}"
        );
    }

    /// The kernel every case builds for.
    const KERNEL: &str = "6.12.121+deb13-amd64";

    /// The build's date, as the step derives it from [`super::SIGNED`].
    fn released() -> u64 {
        let (_, signed) = super::source().expect("pinned");
        super::released(&signed)
    }

    /// Requirement: OpenZFS's build is dated by the day its project signed
    /// the release, derived from the one moment written, so that a raise of
    /// the release cannot leave the date behind (the coordinator's ruling on
    /// kernelfirmware2's review, 2(c)). Technique: boundary values, a
    /// moment's day at its first and last second and the next day's first.
    /// Oracle: `date -u -d 2026-12-03 +%s` = 1796256000, and the list's
    /// signature, `gpg --list-packets`: created 1796332332.
    #[test]
    fn the_build_is_dated_by_the_day_its_release_was_signed() {
        let (_, signed) = super::source().expect("pinned");
        assert_eq!(signed.seconds(), 1_796_332_332);
        assert_eq!(released(), 1_796_256_000);
        for (moment, day) in [
            ("2026-12-03T00:00:00Z", 1_796_256_000),
            ("2026-12-03T23:59:59Z", 1_796_256_000),
            ("2026-12-04T00:00:00Z", 1_796_342_400),
            ("1970-01-01T00:00:00Z", 0),
        ] {
            let moment = Moment::try_from(moment.to_owned()).expect("a moment");
            assert_eq!(super::released(&moment), day, "{moment}");
        }
    }

    /// The trailer of a signed module, which the stand-in signs with.
    const TRAILER: &[u8] = b"~Module signature appended~\n";

    /// A machine with one pool, which is what gets OpenZFS.
    const POOLED: &str = "target: vm\npools:\n  - name: data\n    \
                          disks: 1\n    capacity: 2GiB\n    datasets:\n      \
                          - name: srv\n        path: /srv\nacknowledge:\n  - warning: data-without-backup\n    \
                          because: a test of the recipe\n";

    /// What says which release a tree is, which apt reads first.
    const OS_RELEASE: &[u8] = b"ID=debian\nVERSION_CODENAME=trixie\n";

    /// The sandbox an environment is built in: apt's runs are nothing, and
    /// the recipe's run leaves what a build of OpenZFS leaves -- or nothing,
    /// or a refusal.
    #[derive(Default)]
    struct Compiler {
        leaves_nothing: bool,
        leaves_no_modules: bool,
        refuses: bool,
        asked: Mutex<Vec<Vec<String>>>,
        dated: Mutex<Option<String>>,
        root: Root,
    }

    /// The environment's root, standing in: what Debian's essential and
    /// required packages hold of what the recipe reads -- the release, the
    /// headers' trees unless the case says otherwise, and a file where the
    /// release is laid where it says so -- laid by the extractor and listed
    /// as one package's by dpkg; and every package named chosen in one
    /// batch, as [`crate`]'s tests' stand-in chooses them.
    #[derive(Default)]
    struct Root {
        refusing: bool,
        no_headers: bool,
    }

    /// A package of `name` as [`Root`] chooses it.
    fn chosen(name: &str) -> Chosen {
        let file = format!("{name}_1_amd64.deb");
        Chosen {
            name: name.to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            file: Wanted {
                path: format!("debian/pool/main/{file}"),
                file,
                size: 0,
            },
        }
    }

    impl Packages for Root {
        fn root(
            &self,
            variant: atomos_modulekit::packages::Variant,
        ) -> Result<atomos_modulekit::packages::Root, Refusal> {
            assert_eq!(
                variant,
                atomos_modulekit::facility::VARIANT,
                "the variant laid"
            );
            if self.refusing {
                return Err(Refusal("refused at root".to_owned()));
            }
            Ok(atomos_modulekit::packages::Root {
                essential: vec![chosen("base-files")],
                rest: Vec::new(),
            })
        }

        fn resolve(&self, _: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
            Ok(vec![names.iter().map(|name| chosen(name)).collect()])
        }

        fn extract(&self, image: &mut Rootfs, _: &[Chosen]) -> Result<Vec<String>, Refusal> {
            image
                .write("/usr/lib/os-release", OS_RELEASE, 0o644)
                .expect("written");
            let mut laid = vec!["usr/lib/os-release".to_owned()];
            if !self.no_headers {
                for tree in [
                    format!("usr/src/linux-headers-{KERNEL}"),
                    "usr/src/linux-headers-6.12.121+deb13-common".to_owned(),
                ] {
                    image
                        .directory(&format!("/{tree}"), 0o755, Owner::ROOT)
                        .expect("made");
                    laid.push(tree);
                }
            }
            Ok(laid)
        }
    }

    impl Sandbox for Compiler {
        fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            let commands = grant.commands();
            let first = commands
                .first()
                .and_then(|command| command.first())
                .map(String::as_str);
            // dpkg, standing in: what was laid is base-files' now.
            if first == Some("/usr/bin/dpkg") {
                let listed = image
                    .entries()
                    .keys()
                    .filter(|path| path.starts_with("usr/"))
                    .fold(String::new(), |mut listed, path| {
                        listed.push('/');
                        listed.push_str(path);
                        listed.push('\n');
                        listed
                    });
                image
                    .write(
                        "/var/lib/dpkg/info/base-files.list",
                        listed.as_bytes(),
                        0o644,
                    )
                    .expect("written");
            }
            Ok(())
        }

        fn packages(&self) -> Option<&dyn Packages> {
            Some(&self.root)
        }

        /// The recipe of a half built, standing in: its commands -- the
        /// build facility's, under its grant -- and when they are dated
        /// noted, the release its one source and for the modules the
        /// headers in its root, and what the half leaves in the output
        /// directory answered -- or the compiler's refusal, or nothing, where
        /// the case says.
        #[expect(
            clippy::disallowed_methods,
            reason = "a recipe's output is a package's own tree, holding its units as a package does (ci/owners.tsv)"
        )]
        fn build(&self, recipe: &Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
            assert_eq!(
                grant.holder(),
                Holder::BuildFacility,
                "a recipe's commands are the build facility's"
            );
            assert_eq!(
                recipe.sources,
                [facility::Source {
                    name: &format!("zfs-{VERSION}.tar.gz"),
                    contents: b"the release",
                }]
            );
            assert!(recipe.declared.is_empty(), "OpenZFS installs no privilege");
            let kernel = grant
                .commands()
                .concat()
                .contains(&"--with-config=kernel".to_owned());
            assert!(
                !kernel
                    || recipe
                        .root
                        .exists(&format!("/usr/src/linux-headers-{KERNEL}")),
                "the modules built against the environment, headers and all"
            );
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(grant.commands().iter().cloned());
            *self.dated.lock().unwrap_or_else(PoisonError::into_inner) =
                grant.variables().get("SOURCE_DATE_EPOCH").cloned();
            if self.refuses {
                return Err(Refusal("make: *** [Makefile:1] Error 2".to_owned()));
            }
            let mut output = Rootfs::payload();
            match (self.leaves_nothing, kernel, self.leaves_no_modules) {
                (false, false, _) => laid(&mut output),
                (false, true, false) => laid_modules(&mut output),
                _ => {}
            }
            Ok(output)
        }
    }

    /// What the modules' half of the build leaves in the output directory:
    /// the two modules the recipe puts beside, what else Kbuild made there,
    /// and what `make install` writes of the kernel's half.
    fn laid_modules(image: &mut Rootfs) {
        let at = |path: &str| format!("/{path}");
        for (path, contents) in [
            ("modules/spl.ko", &b"\x7fELF spl"[..]),
            ("modules/zfs.ko", b"\x7fELF zfs"),
            ("modules/zfs.mod.o", b"\x7fELF an object"),
            (
                "lib/modules/6.12.121+deb13-amd64/extra/zfs.ko",
                b"\x7fELF unsigned",
            ),
            (
                "usr/src/zfs-2.4.5/6.12.121+deb13-amd64/zfs.release",
                b"2.4.5-1\n",
            ),
        ] {
            image.write(&at(path), contents, 0o644).expect("written");
        }
    }

    /// What `make install` of the userland's half leaves in the output
    /// directory: what the package ships and what it leaves out.
    fn laid(image: &mut Rootfs) {
        let at = |path: &str| format!("/{path}");
        for (path, contents) in [
            ("usr/sbin/zpool", &b"\x7fELF zpool"[..]),
            ("usr/sbin/zhack", b"\x7fELF zhack"),
            ("usr/bin/zarcsummary", b"#!/usr/bin/python3"),
            ("etc/zfs/zfs-functions", b"# functions"),
            ("etc/zfs/vdev_id.conf.example", b"# an example"),
            (
                "usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0",
                b"\x7fELF libzfs",
            ),
            (
                "usr/lib/x86_64-linux-gnu/security/pam_zfs_key.so",
                b"\x7fELF pam",
            ),
            (
                "usr/lib/systemd/system/zfs-zed.service",
                b"# zed, as OpenZFS ships it\n",
            ),
            (
                "usr/lib/udev/rules.d/90-zfs.rules",
                b"# the module's rules\n",
            ),
            (
                "usr/lib/systemd/system-preset/50-zfs.preset",
                b"enable zfs.target\n",
            ),
        ] {
            image.write(&at(path), contents, 0o755).expect("written");
        }
        for (path, target) in [
            ("usr/lib/x86_64-linux-gnu/libzfs.so.7", "libzfs.so.7.0.0"),
            ("usr/lib/x86_64-linux-gnu/libzfs.so", "libzfs.so.7.0.0"),
            (
                "usr/lib/x86_64-linux-gnu/libzfs_core.so",
                "libzfs_core.so.3.0.0",
            ),
            (
                "usr/lib/x86_64-linux-gnu/libnvpair.so",
                "libnvpair.so.3.0.0",
            ),
        ] {
            image.link(&at(path), target).expect("linked");
        }
        image
            .put(
                &at("usr/sbin/zfs"),
                Entry {
                    content: Content::HardLink("usr/sbin/zpool".to_owned()),
                    mode: 0o755,
                    owner: Owner::ROOT,
                    xattrs: BTreeMap::new(),
                },
            )
            .expect("linked");
    }

    /// The build facility, standing in: each of its parts refuses where the
    /// case says, a result is kept where it says, and a module is signed by
    /// the trailer alone.
    #[derive(Default)]
    struct Workshop {
        refusing: Option<&'static str>,
        /// What it keeps, by the half's configuration: the userland's
        /// result and the modules'.
        kept: BTreeMap<&'static str, BTreeMap<String, Entry>>,
        compiler: Compiler,
        keys: Mutex<Vec<[u8; 32]>>,
        asked: Mutex<Vec<[u8; 32]>>,
        /// The version every package of an environment is at, as a lock
        /// list's state of the archive gives it: `1` where none is said.
        version: Option<&'static str>,
    }

    impl Workshop {
        fn at(&self, part: &str) -> Result<(), Refusal> {
            if self.refusing == Some(part) {
                return Err(Refusal(format!("refused at {part}")));
            }
            Ok(())
        }
    }

    impl Facility for Workshop {
        fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
            self.at("packages")?;
            Ok(names
                .iter()
                .map(|name| Package {
                    name: name.clone(),
                    version: self.version.unwrap_or("1").to_owned(),
                    architecture: "amd64".to_owned(),
                    sha256: "ab".repeat(32),
                })
                .collect())
        }

        fn kept_environment(
            &self,
            (named, laying): (&[String], &[(ModuleId, [u8; 32])]),
            lay: &Lay<'_>,
        ) -> Result<(Rootfs, Made), Error> {
            // Laid by the package module's code, under its epoch, as the
            // engine keys it.
            assert_eq!(
                laying,
                [(crate::apt::ID, crate::epochs::of(crate::apt::ID))]
            );
            let mut environment = Rootfs::new();
            let (sources, written) = (
                handed_sources(std::path::PathBuf::new()),
                Written::default(),
            );
            lay(
                &mut Build {
                    image: &mut environment,
                    sources: &sources,
                    sandbox: self.environment(),
                    written: &written,
                },
                atomos_modulekit::facility::VARIANT,
                named,
            )?;
            self.at("holding").map_err(|refusal| {
                Error::sandboxed(ModuleId::new("build"), "the environment", refusal)
            })?;
            Ok((environment, Made::Built))
        }

        fn source(
            &self,
            pinned: &Source,
            (tag, signed): (&str, &Moment),
        ) -> Result<Vec<u8>, Refusal> {
            self.at("source")?;
            assert_eq!(tag, format!("zfs-{VERSION}"));
            assert_eq!(signed.to_string(), super::SIGNED);
            assert_eq!(
                pinned.url.to_string(),
                format!(
                    "https://github.com/openzfs/zfs/releases/download/zfs-{VERSION}/zfs-{VERSION}\
                     .tar.gz"
                )
            );
            Ok(b"the release".to_vec())
        }

        /// The userland's result asked first, then the modules'.
        #[expect(
            clippy::disallowed_methods,
            reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
        )]
        fn recipe(
            &self,
            (_, key): (&str, &[u8; 32]),
            build: &mut dyn FnMut() -> Result<Rootfs, Error>,
        ) -> Result<(Rootfs, Made), Error> {
            let half = {
                let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
                asked.push(*key);
                if asked.len() == 1 { "user" } else { "kernel" }
            };
            if let Some(kept) = self.kept.get(half).cloned() {
                return Ok((Rootfs::seeded(kept).expect("a tree"), Made::Kept));
            }
            let results = build()?;
            self.keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(*key);
            Ok((results, Made::Built))
        }

        fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
            self.at("signing")?;
            Ok([module, TRAILER].concat())
        }

        fn environment(&self) -> &dyn Sandbox {
            &self.compiler
        }
    }

    /// The image's sandbox: it runs nothing, keeps what it was asked, and
    /// gives the facility, if any.
    struct Machine<'a> {
        facility: Option<&'a Workshop>,
        refusing: Option<&'static str>,
        asked: Mutex<Vec<String>>,
    }

    impl Sandbox for Machine<'_> {
        fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            let commands = grant.commands();
            let said: Vec<String> = commands.iter().map(|command| command.join(" ")).collect();
            if let Some(word) = self.refusing
                && said.iter().any(|command| command.contains(word))
            {
                return Err(Refusal(format!("{word} refused")));
            }
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(said);
            Ok(())
        }

        fn facility(&self) -> Option<&dyn Facility> {
            self.facility.map(|facility| facility as &dyn Facility)
        }

        fn packages(&self) -> Option<&dyn Packages> {
            Some(&Root {
                refusing: false,
                no_headers: false,
            })
        }
    }

    /// An image with the kernels named, and what says which release it is.
    fn image_with(kernels: &[&str]) -> Rootfs {
        let mut image = Rootfs::new();
        image
            .write("/usr/lib/os-release", OS_RELEASE, 0o644)
            .expect("written");
        for kernel in kernels {
            image
                .write(
                    &format!("/usr/lib/modules/{kernel}/modules.order"),
                    b"",
                    0o644,
                )
                .expect("written");
        }
        image
    }

    /// The step run on `image` with `facility`: what it came to, and what the
    /// image's sandbox was asked.
    fn ran(facility: Option<&Workshop>, image: &mut Rootfs) -> (Result<(), Error>, Vec<String>) {
        ran_refusing(facility, None, image)
    }

    /// [`ran`], the image's sandbox refusing every command with `refusing`
    /// in it.
    fn ran_refusing(
        facility: Option<&Workshop>,
        refusing: Option<&'static str>,
        image: &mut Rootfs,
    ) -> (Result<(), Error>, Vec<String>) {
        let config = atomos_config::recommended::alone("pooled.atomos.yaml", "pooled", POOLED)
            .expect("it parses");
        let step = Zfs
            .steps(&config, &Generated::default())
            .expect("its steps")
            .remove(0);
        let machine = Machine {
            facility,
            refusing,
            asked: Mutex::default(),
        };
        let (sources, written) = (handed_sources("."), Written::default());
        let done = Zfs.run(
            &step,
            &mut Build {
                image,
                sources: &sources,
                sandbox: &machine,
                written: &written,
            },
        );
        (
            done,
            machine
                .asked
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    fn package(name: &str, version: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: "cd".repeat(32),
        }
    }

    #[test]
    fn the_release_built_is_the_one_whose_pool_room_atomos_models() {
        // Q-287: how much room a pool leaves its datasets is OpenZFS's own
        // arithmetic, which changes between releases (2.4.5 halved a small
        // device's metaslabs); a release bump re-derives the model first.
        assert_eq!(
            super::VERSION,
            atomos_config::schema::storage::MODELLED_OPENZFS,
            "derive atomos_config::schema::storage's room model for this release"
        );
    }

    /// Requirement: the recipe list's OpenZFS entry is this module's: the
    /// source its build record names, and the module an image has on it
    /// for its libraries to be there -- so that the effect stage, which
    /// judges a library of a module's by whether the module is on the image
    /// (`RecipeList::unprovided`), judges by the module that lays it
    /// (the brief moduleperimage). Technique: the line's registration and
    /// list read. Oracle: this module's own constants.
    #[test]
    fn the_recipe_list_s_openzfs_is_laid_by_this_module() {
        let registered: Vec<_> = atomos_base_line::module_recipes()
            .expect("the modules' recipes")
            .into_iter()
            .filter(|recipe| recipe.module == super::ID.word())
            .collect();
        assert_eq!(registered.len(), 1, "{registered:?}");
        let list = atomos_base_line::list().expect("the recipe list");
        let laid: Vec<&str> = list
            .entries()
            .iter()
            .filter(|(_, entry)| {
                matches!(
                    &entry.disposition,
                    atomos_recipe::list::Disposition::Module { recipe, .. }
                        if *recipe == registered[0].name
                )
            })
            .map(|(source, _)| source.as_str())
            .collect();
        assert_eq!(laid, [PACKAGE]);
        assert_eq!(list.laid_by("libzfs.so.7"), Some(super::ID.word()));
    }

    #[test]
    fn the_release_built_is_the_one_whose_known_defects_were_read() {
        // Decision 0054, zfscheck F1: OpenZFS's open defects that meet
        // atomos's defaults are ordinary issues, which no advisory names; a
        // release bump reads them again, and the documentation's list says
        // the release it was read for, which is the one built.
        let documented = include_str!("../../../docs/modules/zfs.md");
        let list = documented
            .split("\n## ")
            .find(|section| section.starts_with("Known defects of the pinned release\n"))
            .expect("docs/modules/zfs.md lists the pinned release's known defects");
        assert!(
            list.contains(&format!("Read for OpenZFS **{}** on ", super::VERSION)),
            "read OpenZFS's open defects for {} again: docs/modules/zfs.md, \
             \"Known defects of the pinned release\", and measurement 0250; the list \
             says another release:\n{list}",
            super::VERSION
        );
    }

    #[test]
    fn the_release_key_is_pinned_by_the_sha256_of_its_key_packet() {
        // The armoured key's first packet is its primary key, in the new
        // packet format with a two-byte length (RFC 9580, 4.2.1.2), framed
        // as a version-4 fingerprint frames it -- 0x99, the length in two
        // bytes, the body -- whose SHA-256 is the pin and whose SHA-1 the
        // fingerprint the measurement names.
        let carried = atomos_base_line::key(KEY_FILE).expect("the line carries it");
        let text = std::str::from_utf8(carried).expect("armoured");
        let armoured: String = text
            .lines()
            .skip_while(|line| !line.is_empty())
            .skip(1)
            .take_while(|line| !line.starts_with('=') && !line.starts_with("-----"))
            .collect();
        let binary = atomos_cryptography::base64::decode(&armoured).expect("base64");
        assert_eq!(binary[0], 0xc6, "a public key packet, new format");
        assert!((192..224).contains(&binary[1]), "two bytes of length");
        let length = ((usize::from(binary[1]) - 192) << 8) + usize::from(binary[2]) + 192;
        let mut framed = vec![0x99];
        framed.extend(u16::try_from(length).expect("short").to_be_bytes());
        framed.extend(&binary[3..3 + length]);
        assert_eq!(
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(&framed)),
            KEY_SHA256
        );
        assert_eq!(
            atomos_hexadecimal::encode_upper(atomos_cryptography::digest::sha1_fingerprint(
                &framed
            )),
            "4F3BA9AB6D1F8D683DC2DFB56AD860EED4598027"
        );
    }

    #[test]
    fn a_machine_with_a_pool_builds_openzfs_and_one_without_builds_nothing() {
        let pooled = atomos_config::recommended::alone("pooled.atomos.yaml", "pooled", POOLED)
            .expect("it parses");
        let steps = Zfs
            .steps(&pooled, &Generated::default())
            .expect("its steps");
        assert_eq!(steps.len(), 1);
        assert_eq!(
            steps[0].summary,
            format!("Build OpenZFS {VERSION} for the kernel, sign and install it")
        );
        let bare = atomos_config::recommended::alone("bare.atomos.yaml", "bare", "target: vm\n")
            .expect("parses");
        assert_eq!(
            Zfs.steps(&bare, &Generated::default()).expect("none"),
            Vec::new()
        );
        assert!(
            Zfs.signs_kernel_modules(),
            "the step signs what it installs"
        );
        assert!(Zfs.builds_from_source(&steps[0]), "in the facility");
        assert_eq!(Zfs.after(), [crate::apt::ID]);
        assert_eq!(
            Zfs.same_machine(),
            [crate::kernel::ID],
            "the kernel its module is built for, first"
        );
    }

    #[test]
    fn openzfs_is_built_once_and_installed_as_the_package_atomos_wrote() {
        let workshop = Workshop::default();
        let mut image = image_with(&[KERNEL]);
        let (done, asked) = ran(Some(&workshop), &mut image);
        done.expect("built and installed");
        let keys = workshop.keys.lock().unwrap_or_else(PoisonError::into_inner);
        let packages = |names: &[String]| -> Vec<Package> {
            names
                .iter()
                .map(|name| {
                    let mut package = package(name, "1");
                    package.sha256 = "ab".repeat(32);
                    package
                })
                .collect()
        };
        let (user, kernel) = (Part::Userland, Part::Modules(KERNEL));
        assert_eq!(
            *keys,
            [
                key(
                    &crate::epochs::of(super::ID),
                    user,
                    &packages(&user.environment())
                ),
                key(
                    &crate::epochs::of(super::ID),
                    kernel,
                    &packages(&kernel.environment())
                ),
            ],
            "each half kept once, under its key"
        );
        assert!(
            !user
                .environment()
                .iter()
                .any(|name| name.starts_with("linux-headers")),
            "the userland's environment holds no kernel"
        );
        let compiled = workshop
            .compiler
            .asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let (tarball, unpacked) = (tarball_name(), unpacked());
        let object = format!("/usr/src/linux-headers-{KERNEL}");
        let headers = (
            "/usr/src/linux-headers-6.12.121+deb13-common",
            object.as_str(),
        );
        let commands = |headers| {
            recipes::Recipe::OpenZfs(recipe((&tarball, &unpacked), headers, released()))
                .commands()
                .expect("OpenZFS's commands")
        };
        assert_eq!(
            compiled,
            [commands(None), commands(Some(headers))].concat(),
            "the recipe's commands, and nothing else"
        );
        assert_eq!(
            workshop
                .compiler
                .dated
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_deref(),
            Some(released().to_string().as_str()),
            "dated by the release"
        );
        assert!(
            asked.iter().any(|command| command.contains(&format!(
                "--install --force-confold /var/cache/atomos/atomos-openzfs_{VERSION}_amd64.deb"
            ))),
            "{asked:#?}"
        );
        assert!(
            !image.exists("/var/cache/atomos"),
            "the package's file is taken away again"
        );
    }

    /// Requirement: the keys OpenZFS's halves are kept under are the same
    /// for a build of the recipes alone, whose image the steps before laid
    /// with public halves made for the run, as for a build of the image,
    /// whose steps laid the project's own -- so that a store warmed by the
    /// first serves the second (`atomos build --recipes-only`). Technique:
    /// equivalence classes of what the steps before wrote -- the project's
    /// keys, keys made for the run, none -- and the key's own inputs, another
    /// kernel's modules another.
    #[test]
    fn the_key_is_the_same_whatever_keys_the_steps_before_laid_and_another_for_another_kernel() {
        let keys_of = |laid: &[(&str, &str)]| {
            let workshop = Workshop::default();
            let mut image = image_with(&[KERNEL]);
            for (path, contents) in laid {
                image
                    .write(path, contents.as_bytes(), 0o644)
                    .expect("written");
            }
            ran(Some(&workshop), &mut image).0.expect("built");
            let keys = workshop.keys.lock().unwrap_or_else(PoisonError::into_inner);
            keys.clone()
        };
        let project = [
            (
                "/etc/ssh/backup-pull-keeper.pub",
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMq",
            ),
            (
                "/etc/wireguard/ber-ham.pub",
                "q0dAyOTn1pPfEuvxvS9aKgcfhzbr5KnBqPFNYdLcqU8=",
            ),
        ];
        let for_the_run = [
            (
                "/etc/ssh/backup-pull-keeper.pub",
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK9x",
            ),
            (
                "/etc/wireguard/ber-ham.pub",
                "7yQXcmvPdoMKtl4UFdrhUW0lQ4o8f6ZmIs1jN0dXrmo=",
            ),
        ];
        let kept = keys_of(&project);
        assert_eq!(keys_of(&for_the_run), kept, "keys made for the run");
        assert_eq!(keys_of(&[]), kept, "no keys at all");
        let packages: Vec<Package> = Part::Modules(KERNEL)
            .environment()
            .iter()
            .map(|name| {
                let mut package = package(name, "1");
                package.sha256 = "ab".repeat(32);
                package
            })
            .collect();
        let modules = |kernel| {
            key(
                &crate::epochs::of(super::ID),
                Part::Modules(kernel),
                &packages,
            )
        };
        assert_eq!(kept[1], modules(KERNEL));
        assert_ne!(
            modules("6.12.122+deb13-amd64"),
            kept[1],
            "another kernel, another result"
        );
    }

    #[test]
    fn a_kept_result_is_installed_without_a_build() {
        let kept = || {
            let mut kept = Rootfs::new();
            for name in ["spl", "zfs"] {
                kept.write(&format!("/modules/{name}.ko"), b"\x7fELF", 0o644)
                    .expect("written");
            }
            kept
        };
        let userland = || {
            let mut kept = Rootfs::new();
            kept.write("/usr/sbin/zpool", b"\x7fELF", 0o755)
                .expect("written");
            kept
        };
        let workshop = Workshop {
            kept: BTreeMap::from([
                ("user", userland().into_entries()),
                ("kernel", kept().into_entries()),
            ]),
            ..Workshop::default()
        };
        let mut image = image_with(&[KERNEL]);
        let (done, asked) = ran(Some(&workshop), &mut image);
        done.expect("installed");
        // Named for the build's record by the SHA-256 of the very file dpkg
        // installed and the release it was built from (Q-084): no index
        // names it. Noted beside the tree, and nothing of it in the tree.
        let both = merged(userland(), &kept()).expect("one tree");
        let local = packaged(&workshop, &both, (KERNEL, released())).expect("packaged");
        assert_eq!(
            image.built(),
            [Built {
                name: PACKAGE.to_owned(),
                version: VERSION.to_owned(),
                architecture: "amd64".to_owned(),
                sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(
                    local.deb()
                )),
                source: format!(
                    "https://github.com/openzfs/zfs/releases/download/zfs-{VERSION}/zfs-{VERSION}\
                     .tar.gz"
                ),
            }]
        );
        assert!(
            !image
                .entries()
                .keys()
                .any(|path| path.starts_with("var/lib/atomos")),
            "nothing of the note is in the tree"
        );
        assert!(
            workshop
                .compiler
                .asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty(),
            "nothing compiled"
        );
        assert!(
            workshop
                .keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty(),
            "nothing kept again"
        );
        assert!(
            asked
                .iter()
                .any(|command| command.contains("atomos-openzfs"))
        );
    }

    #[test]
    fn every_refusal_says_what_the_recipe_was_doing() {
        let refused = |workshop: Option<&Workshop>, kernels: &[&str], said: &str| {
            let (done, _) = ran(workshop, &mut image_with(kernels));
            let error = done.expect_err("refused");
            let whole = atomos_error::said(&error);
            assert!(whole.contains(said), "{said}: {whole}");
        };
        refused(None, &[KERNEL], "gives no build facility");
        let compiling = |compiler| Workshop {
            compiler,
            ..Workshop::default()
        };
        let workshop = Workshop::default();
        refused(Some(&workshop), &[], "carries 0 kernels ()");
        refused(
            Some(&workshop),
            &[KERNEL, "6.12.122+deb13-amd64"],
            "carries 2 kernels (6.12.121+deb13-amd64, 6.12.122+deb13-amd64)",
        );
        let rootless = compiling(Compiler {
            root: Root {
                refusing: true,
                ..Root::default()
            },
            ..Compiler::default()
        });
        refused(
            Some(&rootless),
            &[KERNEL],
            "laying the root: Debian's essential and required packages",
        );
        for (part, said) in [
            ("packages", "naming the environment's packages"),
            ("holding", "refused at holding"),
            ("source", "fetching OpenZFS"),
            ("signing", "signing spl.ko"),
        ] {
            let workshop = Workshop {
                refusing: Some(part),
                ..Workshop::default()
            };
            refused(Some(&workshop), &[KERNEL], said);
        }
        let headless = compiling(Compiler {
            root: Root {
                no_headers: true,
                ..Root::default()
            },
            ..Compiler::default()
        });
        refused(
            Some(&headless),
            &[KERNEL],
            "is not there: Debian's headers have moved",
        );
        let failing = compiling(Compiler {
            refuses: true,
            ..Compiler::default()
        });
        refused(
            Some(&failing),
            &[KERNEL],
            "building OpenZFS 2.4.5, its userland: make: ***",
        );
        let empty = compiling(Compiler {
            leaves_nothing: true,
            ..Compiler::default()
        });
        refused(
            Some(&empty),
            &[KERNEL],
            "the build of its userland made no usr/lib/x86_64-linux-gnu/libzfs.so",
        );
        let moduleless = compiling(Compiler {
            leaves_no_modules: true,
            ..Compiler::default()
        });
        refused(
            Some(&moduleless),
            &[KERNEL],
            "the build of its modules for 6.12.121+deb13-amd64 made no modules/spl.ko",
        );
        refused(
            Some(&workshop),
            &["6.12.121+deb13-arm64"],
            "no headers of an amd64 kernel",
        );
    }

    #[test]
    fn what_the_image_s_sandbox_refuses_says_what_was_being_installed() {
        // The libraries the package needs, and the package.
        let workshop = Workshop::default();
        for (word, said) in [
            ("kmod_1_amd64.deb", "installing kmod"),
            (
                "atomos-openzfs_2.4.5_amd64.deb",
                "atomos-openzfs_2.4.5_amd64.deb, which atomos built",
            ),
        ] {
            let (done, _) = ran_refusing(Some(&workshop), Some(word), &mut image_with(&[KERNEL]));
            let why = atomos_error::said(&done.expect_err("refused"));
            assert!(why.contains(said), "{word}: {why}");
        }
    }

    /// A package of atomos's of `version`, built from `source`.
    fn local(version: &str, source: &str) -> crate::apt::Local {
        let control = crate::deb::Control {
            package: PACKAGE.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            maintainer: "atomos".to_owned(),
            section: "kernel".to_owned(),
            depends: Vec::new(),
            conflicts: Vec::new(),
            summary: "A stand-in".to_owned(),
            description: "Nothing in it.".to_owned(),
        };
        let scripts = crate::deb::Scripts::default();
        crate::apt::Local::written((&control, &scripts), &Rootfs::new(), released(), source)
            .expect("written")
    }

    #[test]
    fn a_package_atomos_built_is_named_as_its_control_file_names_it() {
        // The record's name, version and architecture are the control file's,
        // the epoch kept; the file dpkg is handed is named after them, the
        // epoch dropped, as dpkg names one.
        let machine = Machine {
            facility: None,
            refusing: None,
            asked: Mutex::default(),
        };
        let (sources, written) = (handed_sources("."), Written::default());
        let mut image = image_with(&[KERNEL]);
        let local = local("1:2.4.5-1", "https://example.org/zfs-2.4.5.tar.gz");
        assert_eq!(local.file(), "atomos-openzfs_2.4.5-1_amd64.deb");
        crate::apt::install_local(
            &mut Build {
                image: &mut image,
                sources: &sources,
                sandbox: &machine,
                written: &written,
            },
            &local,
        )
        .expect("installed");
        assert_eq!(
            image.built(),
            [Built {
                name: PACKAGE.to_owned(),
                version: "1:2.4.5-1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(
                    local.deb()
                )),
                source: "https://example.org/zfs-2.4.5.tar.gz".to_owned(),
            }]
        );
        assert!(
            machine
                .asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(|command| command
                    .contains("/var/cache/atomos/atomos-openzfs_2.4.5-1_amd64.deb")),
            "dpkg is handed the file by its name"
        );
        // And the control file in it says the same: a package is one thing.
        let control = String::from_utf8_lossy(local.deb()).into_owned();
        assert!(
            control.contains("Package: atomos-openzfs\nVersion: 1:2.4.5-1\nArchitecture: amd64\n")
        );
    }

    #[test]
    fn a_package_that_names_no_source_or_cannot_be_laid_is_not_installed() {
        let machine = Machine {
            facility: None,
            refusing: None,
            asked: Mutex::default(),
        };
        let (sources, written) = (handed_sources("."), Written::default());
        let mut image = image_with(&[KERNEL]);
        let refused = crate::apt::install_local(
            &mut Build {
                image: &mut image,
                sources: &sources,
                sandbox: &machine,
                written: &written,
            },
            &local(VERSION, ""),
        )
        .expect_err("no source");
        assert!(
            refused
                .to_string()
                .contains("which atomos built, names no source it was built from"),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(!image.exists("/var/cache/atomos"), "nothing laid");
        let mut occupied = image_with(&[KERNEL]);
        occupied
            .write("/var/cache/atomos", b"a file", 0o644)
            .expect("written");
        let refused = crate::apt::install_local(
            &mut Build {
                image: &mut occupied,
                sources: &sources,
                sandbox: &machine,
                written: &written,
            },
            &local(VERSION, &super::release_url()),
        )
        .expect_err("nowhere to lay it");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("laying /var/cache/atomos/atomos-openzfs_2.4.5_amd64.deb: "),
            "{said}"
        );
        // Nor one dpkg refused.
        let refusing = Machine {
            refusing: Some("atomos-openzfs"),
            ..machine
        };
        let mut unpacked = image_with(&[KERNEL]);
        crate::apt::install_local(
            &mut Build {
                image: &mut unpacked,
                sources: &sources,
                sandbox: &refusing,
                written: &written,
            },
            &local(VERSION, &super::release_url()),
        )
        .expect_err("dpkg refused it");
        assert_eq!(
            (image.built(), occupied.built(), unpacked.built()),
            (&[][..], &[][..], &[][..]),
            "nothing noted of a package not installed"
        );
    }

    #[test]
    fn a_result_no_package_can_hold_is_refused_naming_the_package() {
        // A link whose target ustar cannot hold, which a build of OpenZFS
        // does not leave: refused when the package is written, not
        // shortened.
        let mut results = Rootfs::new();
        let target = format!("/usr/lib/{}", "x".repeat(120));
        results.link("/usr/lib/libzfs.so", &target).expect("linked");
        let refused =
            packaged(&Workshop::default(), &results, (KERNEL, released())).expect_err("refused");
        let said = refused.to_string();
        assert!(
            said.contains("writing atomos-openzfs") && said.contains(&target),
            "{said}"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a recipe's output is a package's own tree, holding its units as a package does (ci/owners.tsv)"
    )]
    fn the_package_ships_the_signed_modules_the_programs_and_nothing_left_out() {
        let (mut user, mut kernel) = (Rootfs::payload(), Rootfs::payload());
        laid(&mut user);
        laid_modules(&mut kernel);
        let results = merged(
            results(&user, Part::Userland).expect("the userland"),
            &results(&kernel, Part::Modules(KERNEL)).expect("the modules"),
        )
        .expect("one tree");
        let taken: Vec<&str> = results.entries().keys().map(String::as_str).collect();
        assert_eq!(
            taken,
            [
                "etc",
                "etc/zfs",
                "etc/zfs/vdev_id.conf.example",
                "etc/zfs/zfs-functions",
                "modules",
                "modules/spl.ko",
                "modules/zfs.ko",
                "usr",
                "usr/lib",
                "usr/lib/systemd",
                "usr/lib/systemd/system",
                "usr/lib/systemd/system-preset",
                "usr/lib/systemd/system-preset/50-zfs.preset",
                "usr/lib/systemd/system/zfs-zed.service",
                "usr/lib/udev",
                "usr/lib/udev/rules.d",
                "usr/lib/udev/rules.d/90-zfs.rules",
                "usr/lib/x86_64-linux-gnu",
                "usr/lib/x86_64-linux-gnu/libnvpair.so",
                "usr/lib/x86_64-linux-gnu/libzfs.so",
                "usr/lib/x86_64-linux-gnu/libzfs.so.7",
                "usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0",
                "usr/lib/x86_64-linux-gnu/libzfs_core.so",
                "usr/lib/x86_64-linux-gnu/security",
                "usr/lib/x86_64-linux-gnu/security/pam_zfs_key.so",
                "usr/sbin",
                "usr/sbin/zfs",
                "usr/sbin/zhack",
                "usr/sbin/zpool",
                "usr/src",
                "usr/src/zfs-2.4.5",
                "usr/src/zfs-2.4.5/6.12.121+deb13-amd64",
                "usr/src/zfs-2.4.5/6.12.121+deb13-amd64/zfs.release",
            ],
            "a Python script, the recipe's own object and the unsigned modules left out; \
             a preset, the PAM module, the compiler's links, an example, zhack and the \
             kernel half's headers shipped"
        );
        assert_eq!(
            results.read("/usr/sbin/zfs"),
            Some(&b"\x7fELF zpool"[..]),
            "a hard link a file"
        );

        let workshop = Workshop::default();
        let local = packaged(&workshop, &results, (KERNEL, released())).expect("packaged");
        assert_eq!(local.file(), format!("atomos-openzfs_{VERSION}_amd64.deb"));
        let shipped = atomos_engine::deb::read(local.deb()).expect("a package");
        let paths: Vec<&str> = shipped.iter().map(|file| file.path.as_str()).collect();
        for path in [
            format!("usr/lib/modules/{KERNEL}/extra/spl.ko.xz"),
            format!("usr/lib/modules/{KERNEL}/extra/zfs.ko.xz"),
            "usr/sbin/zpool".to_owned(),
            "etc/zfs/zfs-functions".to_owned(),
        ] {
            assert!(paths.contains(&path.as_str()), "{path}: {paths:?}");
        }
        assert!(
            !paths.iter().any(|path| path.starts_with("modules")),
            "{paths:?}"
        );
        assert!(
            shipped.iter().all(|file| file.uid == 0 && file.gid == 0),
            "owned by root"
        );
        assert_eq!(
            zfs_module_in(local.deb()),
            Some([&b"\x7fELF zfs"[..], TRAILER].concat()),
            "signed, then compressed"
        );
        assert!(said_in(
            local.deb(),
            "signed with its project's Secure Boot db key"
        ));
        assert_eq!(
            packaged(&workshop, &results, (KERNEL, released())).expect("again"),
            local,
            "the same bytes from the same results"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a recipe's output is a package's own tree, holding its units as a package does (ci/owners.tsv)"
    )]
    fn what_openzfs_installs_is_shipped_but_what_a_reason_leaves_out() {
        // The paths OpenZFS 2.4.5's `make install-strip` writes: its
        // userland half as made with `--with-config=user`, and the kernel
        // half's paths under lib/modules and usr/src written in by hand
        // (tests/fixtures/zfs/make-fixtures.sh). The tree the recipe really
        // installs, with `--with-config=all`, is tests/zfs_built.rs's.
        let installed: Vec<&str> = include_str!("../tests/fixtures/zfs/install-2.4.5.txt")
            .lines()
            .collect();
        let mut environment = Rootfs::payload();
        for path in &installed {
            environment
                .write(&format!("/{path}"), b"installed", 0o644)
                .expect("written");
        }
        for module in ["modules/spl.ko", "modules/zfs.ko"] {
            environment
                .write(&format!("/{module}"), b"\x7fELF", 0o644)
                .expect("written");
        }
        let results = results(&environment, Part::Modules(KERNEL)).expect("the results");
        let shipped = |path: &str| results.exists(&format!("/{path}"));

        // All that OpenZFS has (the owner, 2026-12-20): its manual pages,
        // which dpkg leaves out of the image (D-20261227-2253-5), `zpool
        // status -c`'s scripts and their links,
        // `-o compatibility=`'s feature sets, the exporter, the defaults the
        // units read, the shell's completions, the pool repair tool, what a
        // compiler reads, the presets, the generator, `modules-load.d` and
        // the PAM module; but not its test suite, the stress and raidz tools
        // among it (Q-598).
        for path in [
            "usr/sbin/zpool",
            "usr/sbin/zfs",
            "usr/sbin/zhack",
            "usr/sbin/zdb",
            "usr/share/man/man8/zpool.8",
            "usr/share/man/man8/zfs.8",
            "usr/share/man/man7/zfsprops.7",
            "usr/share/man/man7/zpool-features.7",
            "usr/share/man/man4/zfs.4",
            "usr/share/man/man1/zhack.1",
            "usr/libexec/zfs/zpool.d/smart",
            "etc/zfs/zpool.d/smart",
            "usr/share/zfs/compatibility.d/openzfs-2.4",
            "usr/share/zfs/compatibility.d/openzfs-2.4-linux",
            "usr/libexec/zfs/zpool_influxdb",
            "usr/share/man/man8/zpool_influxdb.8",
            "etc/default/zfs",
            "etc/zfs/vdev_id.conf.alias.example",
            "usr/share/bash-completion/completions/zpool",
            "usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0",
            "usr/lib/x86_64-linux-gnu/libzfs.so.7",
            "usr/lib/systemd/system/zfs-zed.service",
            "usr/lib/udev/rules.d/90-zfs.rules",
            "usr/include/libzfs/libzfs.h",
            "usr/lib/x86_64-linux-gnu/libzfs.so",
            "usr/lib/x86_64-linux-gnu/libzfs.a",
            "usr/lib/x86_64-linux-gnu/libzfs.la",
            "usr/lib/x86_64-linux-gnu/pkgconfig/libzfs.pc",
            "usr/src/zfs-2.4.5/zfs_config.h.in",
            "usr/lib/systemd/system-preset/50-zfs.preset",
            "usr/lib/systemd/system-generators/zfs-mount-generator",
            "usr/lib/modules-load.d/zfs.conf",
            "usr/share/man/man8/zfs-mount-generator.8",
            "usr/lib/x86_64-linux-gnu/security/pam_zfs_key.so",
        ] {
            assert!(shipped(path), "{path} is not shipped");
        }
        // And what a reason leaves out, every rule of it.
        for path in [
            "usr/share/pam-configs/zfs_key",
            "usr/bin/zarcstat",
            "usr/share/man/man1/zarcstat.1",
            "lib/modules/6.12.121+deb13-amd64/extra/zfs.ko",
            "usr/share/initramfs-tools/hooks/zfs",
            "usr/share/man/man7/dracut.zfs.7",
            "usr/share/zfs/zfs-tests.sh",
            "usr/share/zfs/zloop.sh",
            "usr/share/zfs/common.sh",
            "usr/share/zfs/runfiles/sanity.run",
            "usr/share/zfs/test-runner/bin/test-runner.py",
            "usr/share/man/man1/test-runner.1",
            "usr/sbin/ztest",
            "usr/bin/raidz_test",
            "usr/share/man/man1/ztest.1",
            "usr/share/man/man1/raidz_test.1",
        ] {
            assert!(installed.contains(&path), "{path} is not installed at all");
            assert!(!shipped(path), "{path} is shipped");
        }
        // Each place the list names is one OpenZFS installs: a rule that
        // matches nothing is a rule nobody can check.
        for (places, why) in super::LEFT_OUT {
            for place in *places {
                assert!(
                    installed.iter().any(|path| place.holds(path)),
                    "{place:?} ({why}) matches nothing OpenZFS installs"
                );
            }
        }
        // And everything else installed is shipped, beside the two modules.
        let files = results
            .entries()
            .values()
            .filter(|entry| !matches!(entry.content, Content::Directory))
            .count();
        let left = installed
            .iter()
            .filter(|path| super::left_out(path).is_some())
            .count();
        assert_eq!(files, installed.len() - left + 2);
    }

    /// The bounds a stream the test wrote itself is read back within: all
    /// of it, in the formats' own memory.
    fn everything() -> Bounds {
        Bounds {
            expanded_bytes: u64::MAX,
            memory_bytes: PRESET_MEMORY,
        }
    }

    /// The zfs module in the package `deb`, decompressed.
    fn zfs_module_in(deb: &[u8]) -> Option<Vec<u8>> {
        let mut data = atomos_engine::deb::contents(deb).expect("its data");
        let mut module = None;
        while let Some(member) = data.next_member().expect("a tar") {
            let contents = data.contents(1 << 20).expect("its contents");
            if member.name.ends_with(b"zfs.ko.xz") {
                module = Some(decode(Xz::default(), &contents, everything()).expect("xz"));
            }
        }
        module
    }

    /// Whether the package `deb` says `text`: its control member is not
    /// compressed.
    fn said_in(deb: &[u8], text: &str) -> bool {
        deb.windows(text.len())
            .any(|window| window == text.as_bytes())
    }

    #[test]
    fn a_module_is_compressed_as_debian_s_are_and_listed_by_depmod_for_its_kernel() {
        let module = b"\x7fELF".repeat(1000);
        let xz = compressed(&module, "zfs.ko").expect("compressed");
        assert_eq!(&xz[..6], b"\xfd7zXZ\x00", "an xz stream");
        assert_eq!(
            xz[7], 0x01,
            "checked by CRC32, as the kernel's decompressor reads"
        );
        let back = decode(Xz::default(), &xz, everything()).expect("decompressed");
        assert_eq!(back, module);
        let script = postinst(KERNEL);
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(
            script.contains(&format!("\tdepmod -a {KERNEL}\n")),
            "{script}"
        );
    }

    #[test]
    fn the_recipe_unpacks_configures_builds_and_strips_into_the_output_directory() {
        let (tarball, unpacked) = (tarball_name(), unpacked());
        let half =
            |headers| recipes::Recipe::OpenZfs(recipe((&tarball, &unpacked), headers, released()));
        let (user, kernel) = (
            half(None).commands().expect("OpenZFS's commands"),
            half(Some(("/common", "/object")))
                .commands()
                .expect("OpenZFS's commands"),
        );
        let words = |run: &[Vec<String>]| -> Vec<String> {
            run.iter().map(|command| command[0].clone()).collect()
        };
        assert_eq!(words(&user), ["tar", "env", "make", "make"]);
        assert_eq!(
            words(&kernel),
            ["tar", "env", "make", "make", "strip", "install"]
        );
        // Unpacked in the source directory, installed into the output
        // directory: the recipe sandbox's two (roadmap M24.6).
        for run in [&user, &kernel] {
            assert_eq!(run[0][run[0].len() - 2..], ["-C", "/source"]);
            assert!(run[3].contains(&"DESTDIR=/destination".to_owned()));
        }
        assert!(kernel[5].contains(&"/destination/modules".to_owned()));
        // One build parted: the same switches but the half and its kernel.
        let switches = |run: &[Vec<String>]| -> Vec<String> {
            run[1]
                .iter()
                .filter(|word| {
                    !word.starts_with("--with-config=") && !word.starts_with("--with-linux")
                })
                .cloned()
                .collect()
        };
        assert_eq!(switches(&user), switches(&kernel));
        assert!(user[1].contains(&"--with-config=user".to_owned()));
        assert!(!user[1].iter().any(|word| word.starts_with("--with-linux")));
        assert!(kernel[1].contains(&"--with-config=kernel".to_owned()));
        assert!(kernel[1].contains(&"--with-linux=/common".to_owned()));
        assert!(kernel[1].contains(&"--with-linux-obj=/object".to_owned()));
        assert!(user[1].contains(&"--disable-pyzfs".to_owned()));
        // `zed`'s run state where its unit makes a directory for it: the
        // switch OpenZFS 2.4.5's `configure --help` names
        // `--runstatedir=DIR`, "modifiable per-process data".
        assert!(user[1].contains(&"--runstatedir=/run/zfs-zed".to_owned()));
        assert!(user[3].contains(&"install-strip".to_owned()));
        assert_eq!(
            kernel[4][..2],
            ["strip".to_owned(), "--strip-debug".to_owned()]
        );
        assert!(
            ![&user[..], &kernel[..]]
                .concat()
                .concat()
                .iter()
                .any(|word| word == "modules_install")
        );
        assert_eq!(
            half(None).variables().get("SOURCE_DATE_EPOCH"),
            Some(&"1796256000".to_owned())
        );
        // The release, where the source directory holds it among the
        // recipe's sources.
        assert_eq!(user[0][3], format!("/source/zfs-{VERSION}.tar.gz"));
    }

    #[test]
    fn the_userland_is_one_result_for_every_kernel_and_one_with_the_sysroot_s_where_the_locks_agree()
     {
        // Requirement: the sysroot from the same recipe as an image's
        // (zfssysroot, item 2), and one key with an image's where their lock
        // lists give the same packages (ruling 1). Technique: the public
        // entry and an image's step against the stand-in facility, whose
        // packages are those a lock list's state of the archive gives: the
        // same, then one version on. Oracle: the image step's own key of
        // its userland, and the libraries the build has to have made.
        let workshop = Workshop::default();
        let made = userland(&workshop).expect("built");
        assert_eq!(made.made, Made::Built, "built now");
        assert_eq!(
            *workshop.keys.lock().unwrap_or_else(PoisonError::into_inner),
            [made.address]
        );
        assert!(made.tree.exists("/usr/lib/x86_64-linux-gnu/libzfs_core.so"));
        assert!(!made.tree.exists("/modules"), "no module in the userland");
        let image_s = |version| {
            let mut image = image_with(&[KERNEL]);
            let workshop = Workshop {
                version,
                ..Workshop::default()
            };
            ran(Some(&workshop), &mut image).0.expect("an image built");
            let keys = workshop.keys.lock().unwrap_or_else(PoisonError::into_inner);
            keys[0]
        };
        assert_eq!(
            image_s(None),
            made.address,
            "an image whose lock list agrees keeps its userland under the sysroot's key"
        );
        let other = image_s(Some("2"));
        let sysroot_s = userland(&Workshop {
            version: Some("2"),
            ..Workshop::default()
        })
        .expect("built")
        .address;
        assert_eq!(
            other, sysroot_s,
            "both on the other lock list: one key again"
        );
        assert_ne!(
            other, made.address,
            "an image on another lock list builds a userland of its own"
        );
        let kept = Workshop {
            kept: BTreeMap::from([("user", made.tree.into_entries())]),
            ..Workshop::default()
        };
        let taken = userland(&kept).expect("kept");
        assert_eq!(taken.made, Made::Kept, "taken from the store");
    }

    #[test]
    fn a_path_both_halves_made_alike_is_one_file_and_made_otherwise_is_refused() {
        let made = || {
            let mut user = Rootfs::new();
            user.write("/usr/sbin/zpool", b"one", 0o755)
                .expect("written");
            user
        };
        let user = made();
        let mut kernel = Rootfs::new();
        kernel
            .write("/usr/sbin/zpool", b"two", 0o755)
            .expect("written");
        let alike = merged(made(), &user).expect("one file");
        assert_eq!(alike.entries(), user.entries());
        let refused = merged(user, &kernel).expect_err("refused");
        assert!(
            refused
                .to_string()
                .contains("both halves of the build made usr/sbin/zpool, each another")
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_key_is_the_same_for_the_same_inputs_and_another_for_any_other(
            epoch in any::<[u8; 32]>(),
            kernel in "[0-9a-z.+-]{1,24}",
            versions in proptest::collection::vec("[0-9a-z.:~+-]{1,12}", 1..6),
            changed in any::<prop::sample::Index>(),
        ) {
            let packages: Vec<Package> = versions
                .iter()
                .enumerate()
                .map(|(at, version)| package(&format!("package{at}"), version))
                .collect();
            let mut moved = epoch;
            moved[0] ^= 1;
            let modules = Part::Modules(&kernel);
            let once = key(&epoch, modules, &packages);
            prop_assert_eq!(once, key(&epoch, modules, &packages));
            prop_assert_ne!(once, key(&moved, modules, &packages));
            let other_kernel = format!("{kernel}x");
            prop_assert_ne!(once, key(&epoch, Part::Modules(&other_kernel), &packages));
            prop_assert_ne!(once, key(&epoch, Part::Userland, &packages));
            let mut other = packages.clone();
            other[changed.index(packages.len())].version.push('1');
            prop_assert_ne!(once, key(&epoch, modules, &other));
            prop_assert_ne!(once, key(&epoch, modules, &packages[1..]));
            let user = key(&epoch, Part::Userland, &packages);
            prop_assert_eq!(user, key(&epoch, Part::Userland, &packages));
            prop_assert_ne!(user, key(&epoch, Part::Userland, &other));
        }
    }

    /// Verifies: REQ-MIGRATIONS-54. Technique: scenario. Oracle: specification.
    #[test]
    fn openzfs_is_declared_at_the_release_this_module_builds() {
        // The pin the component is declared with is VERSION itself, never a
        // copy: a copy would hold here only until VERSION is raised. So the
        // generation a build ships is the series the build fetches, and
        // raising VERSION to another series refuses the registry until the
        // migration to it is declared here.
        let declared = Zfs.migrations();
        let [component] = declared.components() else {
            panic!("one component: {:?}", declared.components());
        };
        assert_eq!(
            (component.carrier(), component.pin()),
            (
                Some(Carrier::Package {
                    name: PACKAGE,
                    granularity: Granularity::Minor,
                }),
                Some(Pin {
                    version: VERSION,
                    first: Generation::of(&[2, 4]),
                })
            )
        );
        assert_eq!(
            component
                .shipped_generation()
                .map(|generation| generation.to_string()),
            VERSION
                .rsplit_once('.')
                .map(|(series, _)| series.to_owned())
        );
    }
}

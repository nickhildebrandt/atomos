// SPDX-License-Identifier: Apache-2.0

//! `ovmf` -- edk2's OVMF, the firmware every machine of atomos's starts on
//! ([decision 0300] point 12, P5; [decision 0063]): built for Secure Boot,
//! with the system management mode its variables are kept in and a TPM 2.0,
//! without a shell, in the build facility ([decision 0056]), from edk2's
//! own sources. atomos's sysroot lays it (`atomos-sysroot`, its component
//! `ovmf`) on every machine that builds or tests atomos, where
//! `atomos_qemu` starts every machine on it, held to its pin.
//!
//! ## The source, and decision 0300's exception
//!
//! Decision 0300 §1 builds every component from its project's official
//! release and makes a fix that exists only on a project's main branch wait
//! for the release that carries it. Its exception of 2026-12-30 (the
//! coordinator's ruling D2, D-20261229-1353-2, on the study earlybootstop
//! §7.1 form (c)) takes edk2's three commits of PR #13164 --
//! `e49e1842c32f2020ac3ef3c5ccec6b3cf9510728`, which gives `LocalApicLib`
//! its `SendStartupIpi`; `48a80b65d667973c2f3dd4fe7e5b07757a4588d1`, with
//! which `UefiCpuPkg/MpInitLib` resends the start-up IPI a processor
//! missed; and `60c71ec6935d309e7fb85b0ec2342cc44046840a`, which turns the
//! resend on in `OvmfPkg` where system management mode is built in -- all
//! merged on 2026-12-16, before
//! their release: without them OVMF waits without end at
//! `ExitBootServices` for a second processor whose start-up IPI KVM dropped
//! while it was in system management mode, and a machine with two or more
//! processors on a loaded host hangs before its kernel, saying nothing
//! (18 stops in 6,461 starts in the study's lab). **The form taken is
//! edk2's main branch pinned at `60c71ec693`**, the last of the three, not
//! edk2-stable202611 with the three applied: a pin of one commit as edk2
//! committed it is a source of the kind the facility already verifies
//! (a forge's archive of a commit, pinned by its content), where the other
//! form would need patches carried beside the release, which a recipe has
//! no place for and decision 0300 §1 refuses as atomos's; and every commit
//! between the tag and this one is what edk2-stable202702 will hold, tested
//! by edk2's own CI on every merge. No line of it is atomos's.
//! **The exception ends when an edk2 release tag holds all three
//! commits** -- edk2-stable202702, due in February 2027: then this module
//! moves to that tag (`docs/upkeep/sources.md` names it).
//!
//! edk2 takes in 14 projects as git submodules; a forge's archive leaves
//! them out. The platform's build takes in five, at the commits edk2's
//! tree names, each where edk2's `.gitmodules` puts it:
//!
//! - **OpenSSL**, `8cf17aaeb4599f8af87fefd810b5b5fee90fe69e`, its tag
//!   `openssl-3.5.7`: edk2's `OpensslLibCrypto.inf` compiles its
//!   `libcrypto` into the firmware.
//! - **Brotli**, `db24a98aed38a16de78cc05ca15cdd8dc2a0d92d`, its tag
//!   `v1.2.1`, at two places: edk2's `BaseTools/Source/C` compiles it into
//!   its `BrotliCompress` tool, and `MdeModulePkg.dec:31` names its
//!   headers.
//! - **MIPI SyS-T**, `370b5944c046bab043dd8b133727b2135af7747a`, its tag
//!   `v1.1+edk2`; **Mbed TLS**, `0bebf8b8c7f07abe3571ded48a11aa907a1ffb20`,
//!   its tag `v3.6.6`; and **libspdm**,
//!   `f55cf6d48ec69b4ac60a63903e9c6a2cb0fd155d`, its tag `3.8.2`: none is
//!   compiled into the firmware, but a package the platform's modules
//!   name declares an include directory in each (`MdePkg.dec:33`,
//!   `CryptoPkg.dec:34-36`, `SecurityPkg.dec:26`), and edk2's build
//!   refuses a package whose directory is missing -- so they are laid as
//!   edk2 commits them, not stood in for.
//!
//! No other submodule's file is read by the platform's build: the
//! packages its modules name (from its report, measured 2026-12-30 on
//! atomos-build19) declare nothing in any other, and its report names no
//! library of any other.
//!
//! Each source is the forge's archive of its commit, pinned by its
//! content: its git tree and atomos's SHA-256 over it in canonical form
//! ([`atomos_recipe::source::Pin::Content`]), a commit of a branch of its
//! project's ([`atomos_recipe::source::Authentication::Commit`]) -- edk2's
//! `master`, OpenSSL's `openssl-3.5`, Brotli's `v1.2`, MIPI SyS-T's
//! `main`, Mbed TLS's `mbedtls-3.6` and libspdm's `release-3.8`, each
//! commit on its branch (GitHub's comparison of each, 2026-12-31). No
//! commit of these projects is signed, so the content is what atomos
//! trusts. That each tree is its
//! commit's was proven when it was pinned (2026-12-30, in clones of each
//! project's repository on atomos-build19): each is its commit's tree with
//! its own submodule links taken out (`git read-tree`, `git rm --cached`
//! of each link, `git write-tree`; edk2's 14, MIPI SyS-T's 2, Mbed TLS's
//! 1, libspdm's 3), less, for OpenSSL and Brotli, what each marks
//! `export-ignore` (9 and 37 rules of their `.gitattributes`), which
//! `git archive` leaves out.
//!
//! ## The recipe
//!
//! 1. **The key**: this module's code, the sources' pins, and every
//!    package of the environment with its version and checksum
//!    (the module's own `key`) -- as OpenZFS's is.
//! 2. **On a miss, the environment**: a root of Debian's required packages
//!    with [`ENVIRONMENT`] installed, the one store's
//!    ([`Facility::kept_environment`]): what edk2's build needs -- its
//!    compiler and make, NASM, ACPICA's `iasl`, libuuid's headers for its
//!    C tools, and Python for its build.
//! 3. **The build**, in the facility's recipe sandbox through its door
//!    ([`atomos_modulekit::recipes::Ovmf`]): the archives unpacked, edk2's
//!    C tools compiled, the platform built with the defines that recipe
//!    lists, and the two flash images put where Debian's OVMF has them.
//! 4. **The record**: from the build's own report of its PCDs (`build -y
//!    -Y PCD`, which the generation of the platform's code writes), every
//!    line naming [`RESEND`], the PCD the exception is
//!    taken for, said with the scope it is of -- the platform, and each
//!    module that takes it -- written beside the images as [`RECORD`];
//!    the report itself, which names the machine and the build's
//!    duration, goes. A build whose report names it nowhere, or names any
//!    value of it but 10,000 microseconds ([`RESENT_EVERY`]), is refused:
//!    a firmware without the resend is never laid.
//!
//! The result is kept under its key, and the sysroot's pin names each of
//! its files by its SHA-256: a build under the pin's own key that made other
//! bytes is refused as not reproducible and never laid
//! (`atomos_sysroot::laid::lay`), and the step store loses it again
//! (`atomos_engine::store::Cache::refuse_recipe_result`). Every build makes
//! the same bytes since edk2's code generation runs in one worker
//! ([`atomos_modulekit::recipes::Ovmf::AUTOGEN_WORKERS`]). Before, one
//! build in five to ten made another `IScsiDxe` -- its buffer for
//! `PcdEntryPointOverrideDefaultValue`, `"no"`, 3 bytes long or 4, one byte
//! of the firmware: 4 of 19 builds through the facility and 6 of 60 by hand
//! on 2026-12-30. Since, 20 builds through the facility on two machines
//! made one firmware, and 60 by hand on two others, in one path, one.
//!
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md
//! [decision 0063]: ../../../docs/decisions/0063-one-machine-type.md
//! [decision 0300]: ../../../docs/decisions/0300-the-exit-from-debian.md

use std::collections::BTreeMap;

use atomos_error::said;
use atomos_modulekit::facility::{Facility, Kept, Package, Source};
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::recipes::{Ovmf, Submodule};
use atomos_modulekit::room::Room;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::Refusal;
use atomos_recipe::source::{Authentication, Commit, Content, Pin, Unsound};
use atomos_recipe::value::{GitObject, Https, HttpsFile, Malformed, Moment, Sha256, Word};

use crate::apt;

/// The name the build log and the key use: a builder's the build facility
/// alone runs, which no image composes ([`ModuleId::builder`]) -- no module
/// of the registry, its cache epoch a module's all the same.
pub const ID: ModuleId = ModuleId::builder("ovmf");

/// The edk2 commit built, the last of decision 0300's three: what the
/// sysroot's pin names as the component's release.
pub const VERSION: &str = "60c71ec6935d309e7fb85b0ec2342cc44046840a";

/// When [`VERSION`] was committed, 2026-12-16T15:01:18Z, in seconds since
/// the epoch: what the build is dated by.
const COMMITTED: u64 = 1_797_433_278;

/// [`COMMITTED`] as a recipe writes a moment: what each source is asked
/// for as released at, the moment of edk2's commit that names them all.
const COMMITTED_AT: &str = "2026-12-16T15:01:18Z";

/// The PCD decision 0300's exception is taken for: how long, in
/// microseconds, the processor that starts the others waits before it sends
/// a start-up IPI again to one that has not answered (edk2's
/// `UefiCpuPkg/UefiCpuPkg.dec:416`, its default 0, never), which
/// `OvmfPkg/OvmfPkgX64.dsc:699-702` sets to 10,000 where system management
/// mode is built in.
pub const RESEND: &str = "PcdCpuApSipiResendIntervalInMicroSeconds";

/// How every line of the build's report that names [`RESEND`] ends: its
/// value, 10,000 microseconds, as `OvmfPkg/OvmfPkgX64.dsc:699-702` sets it
/// and the report writes a UINT32 -- in hexadecimal, then in decimal.
pub const RESENT_EVERY: &str = "= 0x2710 (10000)";

/// Where the record of [`RESEND`] lies in the result, beside the images.
pub const RECORD: &str = "usr/share/OVMF/OVMF_CODE_4M.secboot.record";

/// What edk2's build needs and nothing of it ships: GCC and make
/// (`build-essential`), the assembler (`nasm`), the ACPI compiler (`iasl`,
/// in `acpica-tools`), libuuid's headers its C tools include (`uuid-dev`),
/// and Python, which runs its build -- edk2's own list of what a Linux
/// build needs.
pub const ENVIRONMENT: &[&str] = &[
    "acpica-tools",
    "build-essential",
    "nasm",
    "python3",
    "uuid-dev",
];

/// How much the build's programs may write, each run of them (Q-308):
/// edk2's tree with its submodules', its C tools, and the platform's
/// build. Measured 2026-12-30 on atomos-build19: the
/// sources unpacked and the C tools built, 304 MiB in 19,109 files (the
/// facility's own count, at a build that stopped there); the submodules
/// added since, 65 MiB in 3,143 files; the platform's build directory,
/// 672 MiB in 13,044 files -- about 1.1 GiB in 35,300 files in all. Five
/// times that, rounded up to a power of two, as the limits are sized
/// (measurement 0382).
pub const ROOM: Room = Room::large(
    8192,
    262_144,
    "an environment of its own to build OVMF in: the compilers installed over Debian's root, \
     and edk2's tree with its submodules' and the platform's build",
);

/// The file below the destination directory the build's report of its
/// PCDs is written to, read into [`RECORD`] and taken away.
const REPORT: &str = "build-report.txt";

/// A source of the build: where it is, the commit and the branch it is of,
/// its content as pinned, its archive's name in the source directory, and,
/// for a submodule, the directories of edk2's tree its `.gitmodules` puts
/// it in.
struct Pinning {
    /// The forge's archive of the commit.
    url: &'static str,
    /// The commit, forty hexadecimal digits.
    commit: &'static str,
    /// The project's branch the commit is on.
    branch: &'static str,
    /// The git tree of its files.
    tree: &'static str,
    /// atomos's SHA-256 over its files in canonical form.
    sha256: &'static str,
    /// Its archive's name in the source directory.
    archive: &'static str,
    /// The directories of edk2's tree it goes in; none for edk2's own.
    paths: &'static [&'static str],
}

/// edk2 at [`VERSION`], then the submodules its platform's build takes
/// in, as the module's documentation says each was pinned and proven.
const SOURCES: [Pinning; 6] = [
    Pinning {
        url: "https://github.com/tianocore/edk2/archive/60c71ec6935d309e7fb85b0ec2342cc44046840a.tar.gz",
        commit: "60c71ec6935d309e7fb85b0ec2342cc44046840a",
        branch: "master",
        tree: "f16d5082e3bc951d7a2c2fd496a0c5018627e9d5",
        sha256: "7d00204a626fea057300c67983dbb43f07825f26d8dcf4c4d75f53ec11792ae4",
        archive: "edk2.tar.gz",
        paths: &[],
    },
    Pinning {
        url: "https://github.com/openssl/openssl/archive/8cf17aaeb4599f8af87fefd810b5b5fee90fe69e.tar.gz",
        commit: "8cf17aaeb4599f8af87fefd810b5b5fee90fe69e",
        branch: "openssl-3.5",
        tree: "4f5b47534bc1016b89e70bd6dc27382670adcee5",
        sha256: "3c721b1e3a3d9bac23eee54ceda579dd2052548fd9f1d55a4fc805ffc122b46c",
        archive: "openssl.tar.gz",
        paths: &["CryptoPkg/Library/OpensslLib/openssl"],
    },
    Pinning {
        url: "https://github.com/google/brotli/archive/db24a98aed38a16de78cc05ca15cdd8dc2a0d92d.tar.gz",
        commit: "db24a98aed38a16de78cc05ca15cdd8dc2a0d92d",
        branch: "v1.2",
        tree: "3b30ca1442d38ed4b41199bade2aa928d05e9371",
        sha256: "a6468be7a1e7262ddc63341402496121d2e8c14d51525979720c527e90a8810a",
        archive: "brotli.tar.gz",
        paths: &[
            "BaseTools/Source/C/BrotliCompress/brotli",
            "MdeModulePkg/Library/BrotliCustomDecompressLib/brotli",
        ],
    },
    Pinning {
        url: "https://github.com/MIPI-Alliance/public-mipi-sys-t/archive/370b5944c046bab043dd8b133727b2135af7747a.tar.gz",
        commit: "370b5944c046bab043dd8b133727b2135af7747a",
        branch: "main",
        tree: "9de05b73a8f5cd1f746b21859e5841563cdbc2fa",
        sha256: "baee1b46aef5d8d443a1c3b481874e5a46006bd6b9c8ff8b57106eb95e682986",
        archive: "mipisyst.tar.gz",
        paths: &["MdePkg/Library/MipiSysTLib/mipisyst"],
    },
    Pinning {
        url: "https://github.com/Mbed-TLS/mbedtls/archive/0bebf8b8c7f07abe3571ded48a11aa907a1ffb20.tar.gz",
        commit: "0bebf8b8c7f07abe3571ded48a11aa907a1ffb20",
        branch: "mbedtls-3.6",
        tree: "0c258b02fd110a9cb983ca27d5e3e3d0e428a774",
        sha256: "cd3db182af4d8c99f5c8b81a9e5252f8888589074120cbe2b94a2db45b8ac90c",
        archive: "mbedtls.tar.gz",
        paths: &["CryptoPkg/Library/MbedTlsLib/mbedtls"],
    },
    Pinning {
        url: "https://github.com/DMTF/libspdm/archive/f55cf6d48ec69b4ac60a63903e9c6a2cb0fd155d.tar.gz",
        commit: "f55cf6d48ec69b4ac60a63903e9c6a2cb0fd155d",
        branch: "release-3.8",
        tree: "21ef0eede76d4b9b3542525479ca84209fb9858b",
        sha256: "1d96c51d573304d35b5f2854524045885a5dedd4b4859ff397941c652c523be2",
        archive: "libspdm.tar.gz",
        paths: &["SecurityPkg/DeviceSecurity/SpdmLib/libspdm"],
    },
];

impl Pinning {
    /// It as the facility fetches it: a commit of its project's branch,
    /// pinned by the content its archive holds, which no word of the
    /// project vouches for.
    ///
    /// # Errors
    ///
    /// [`Unpinned`]: a pin that is no value of its kind, or an address
    /// that names no file.
    fn pinned(&self) -> Result<atomos_recipe::source::Source, Unpinned> {
        let reason = if self.paths.is_empty() {
            "edk2 signs no commit: the content is pinned, of the commit of its branch decision \
             0300's exception names (D-20261229-1353-2)"
        } else {
            "the project signs no commit: the content is pinned, of the commit edk2's tree names \
             for this submodule"
        };
        Ok(atomos_recipe::source::Source {
            url: HttpsFile::try_from(Https::try_from(self.url.to_owned())?)
                .map_err(Unsound::Fileless)?,
            pin: Pin::Content(Content {
                tree: GitObject::try_from(self.tree.to_owned())?,
                sha256: Sha256::try_from(self.sha256.to_owned())?,
            }),
            authentication: Authentication::Commit(Commit {
                branch: Word::try_from(self.branch.to_owned())?,
                commit: GitObject::try_from(self.commit.to_owned())?,
                reason: reason.to_owned(),
            }),
            // A commit names itself: no revision or date beside it.
            revision: None,
            date: None,
        })
    }
}

/// Why a source's pins are no source: a pin that is no value of its kind,
/// or the address naming no file.
#[derive(Debug, thiserror::Error)]
enum Unpinned {
    /// A pin that is no value of its kind.
    #[error(transparent)]
    Malformed(#[from] Malformed),
    /// The address names no file.
    #[error(transparent)]
    Unsound(#[from] Unsound),
}

/// edk2's OVMF, by the recipe this module's documentation describes: kept
/// in `facility` under its key, or built there now and kept -- what
/// atomos's sysroot lays as its component `ovmf`.
///
/// # Errors
///
/// [`Error`], saying what the recipe was doing: a package no verified index
/// names, a source that cannot be had or is not its pin, a build that
/// failed, or a report that names no value of [`RESEND`] for the platform
/// and a module, or any value of it but [`RESENT_EVERY`].
pub fn firmware(facility: &dyn Facility) -> Result<Kept, Error> {
    let named: Vec<String> = ENVIRONMENT.iter().map(|name| (*name).to_owned()).collect();
    let packages = facility
        .packages(&named)
        .map_err(|refusal| Error::sandboxed(ID, "naming the environment's packages", refusal))?;
    let key = key(&crate::epochs::of(ID), &packages);
    let what = format!("edk2's OVMF at {}", &VERSION[..10]);
    let (tree, made) = facility.recipe((&what, &key), &mut || built(facility, &named))?;
    Ok(Kept {
        tree,
        address: key,
        made,
    })
}

/// What a result is kept under: this module's code, each source's pin, and
/// every package of the environment.
fn key(epoch: &[u8; 32], packages: &[Package]) -> [u8; 32] {
    let mut key = atomos_cryptography::digest::Framed::new("atomos ovmf");
    key.field(epoch).field(VERSION.as_bytes());
    for source in &SOURCES {
        key.field(source.url.as_bytes())
            .field(source.tree.as_bytes())
            .field(source.sha256.as_bytes());
        for path in source.paths {
            key.field(path.as_bytes());
        }
        key.field(b"");
    }
    for package in packages {
        key.field(package.line().as_bytes());
    }
    key.finish()
}

/// OVMF built in an environment of its own -- a root with `named`
/// installed, the one store's -- from [`SOURCES`]: the two images and the
/// record ([`recorded`]).
fn built(facility: &dyn Facility, named: &[String]) -> Result<Rootfs, Error> {
    let (environment, _) = facility.kept_environment(
        (named, &[(apt::ID, crate::epochs::of(apt::ID))]),
        &apt::lay_environment,
    )?;
    let unpinned = |error: Unpinned| Error::sandboxed(ID, "pinning OVMF", Refusal(said(&error)));
    let released = Moment::try_from(COMMITTED_AT.to_owned())
        .map_err(Unpinned::from)
        .map_err(unpinned)?;
    let mut fetched = Vec::with_capacity(SOURCES.len());
    for source in &SOURCES {
        let pinned = source.pinned().map_err(unpinned)?;
        let bytes = facility
            .source(&pinned, (source.commit, &released))
            .map_err(|refusal| Error::sandboxed(ID, format!("fetching {}", source.url), refusal))?;
        fetched.push(bytes);
    }
    let sources: Vec<Source<'_>> = SOURCES
        .iter()
        .zip(&fetched)
        .map(|(source, contents)| Source {
            name: source.archive,
            contents,
        })
        .collect();
    let submodules: Vec<Submodule<'_>> = SOURCES
        .iter()
        .flat_map(|source| {
            source.paths.iter().map(|path| Submodule {
                archive: source.archive,
                path,
            })
        })
        .collect();
    let over = atomos_modulekit::facility::Recipe {
        root: &environment,
        sources: &sources,
        declared: &BTreeMap::new(),
    };
    let recipe = Ovmf {
        archive: SOURCES[0].archive,
        submodules: &submodules,
        report: REPORT,
        released: COMMITTED,
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "OVMF's recipe is this module's to build (§15.11, §7a rule 17)"
    )]
    let output = recipe
        .build(facility, &over)
        .map_err(|refusal| Error::sandboxed(ID, "building OVMF", refusal))?;
    recorded(&output)
}

/// What the build left in its output, `output`, as the result: the two
/// images where [`Ovmf::MADE`] puts them, and [`RECORD`] in place of the
/// report it is read from.
///
/// # Errors
///
/// [`Error`]: an image or the report the build did not make, or a report
/// that names no value of [`RESEND`] for the platform and a module, or any
/// value of it but [`RESENT_EVERY`].
fn recorded(output: &Rootfs) -> Result<Rootfs, Error> {
    let mut result = Rootfs::new();
    for (_, put) in Ovmf::MADE {
        let made = output
            .read(&format!("/{put}"))
            .ok_or_else(|| unsupported(format!("the build made no {put}")))?;
        written(&mut result, &format!("/{put}"), made)?;
    }
    let report = output
        .read(&format!("/{REPORT}"))
        .ok_or_else(|| unsupported(format!("the build wrote no report of its PCDs, {REPORT}")))?;
    let record = record(&String::from_utf8_lossy(report))?;
    written(&mut result, &format!("/{RECORD}"), record.as_bytes())?;
    Ok(result)
}

/// `bytes` written at `path` of `result`, a file anyone may read.
///
/// # Errors
///
/// [`Error`]: the tree's refusal of it, said with the path.
fn written(result: &mut Rootfs, path: &str, bytes: &[u8]) -> Result<(), Error> {
    result
        .write(path, bytes, 0o644)
        .map_err(|source| Error::tree(ID, format!("writing {path}"), source))
}

/// The record of [`RESEND`] from `report`, edk2's build report of its PCDs:
/// a line saying what it is, then each line of the report that names the
/// PCD, after the scope it is of and a tab -- `platform` for the platform's
/// summary, before the first module's, and the module's name after its
/// `Module Name:` line -- each as the report says it, its spaces runs
/// made one.
///
/// # Errors
///
/// [`Error`], where the report names the PCD nowhere for the platform or
/// for no module, or says any value of it but [`RESENT_EVERY`].
fn record(report: &str) -> Result<String, Error> {
    let mut scope = "platform";
    let mut lines = vec![format!(
        "# {RESEND} as edk2's build report (build -Y PCD) of OVMF at {VERSION} says it: \
         the platform's value, then each module's that takes it"
    )];
    for line in report.lines() {
        if let Some(module) = line.trim().strip_prefix("Module Name:") {
            scope = module.trim();
            continue;
        }
        if line.split_whitespace().any(|word| word == RESEND) {
            let said = line.split_whitespace().collect::<Vec<&str>>().join(" ");
            if !said.ends_with(RESENT_EVERY) {
                return Err(unsupported(format!(
                    "the build's report says {RESEND} for {scope} as \"{said}\", not ending \
                     \"{RESENT_EVERY}\": OVMF is laid only where every value of it is the \
                     exception's 10,000 microseconds (decision 0300's exception)"
                )));
            }
            lines.push(format!("{scope}\t{said}"));
        }
    }
    let platform = lines.iter().any(|line| line.starts_with("platform\t"));
    let modules = lines
        .iter()
        .skip(1)
        .any(|line| !line.starts_with("platform\t"));
    if !(platform && modules) {
        return Err(unsupported(format!(
            "the build's report names {RESEND} {}: OVMF is laid only where the platform \
             and a module say what it is (decision 0300's exception)",
            if platform {
                "for no module"
            } else {
                "nowhere for the platform"
            }
        )));
    }
    lines.push(String::new());
    Ok(lines.join("\n"))
}

/// What this module cannot do, said as its own.
fn unsupported(problem: String) -> Error {
    Error::Unsupported {
        module: ID,
        problem,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use atomos_modulekit::facility::{Facility, Lay, Made, Package, Recipe};
    use atomos_modulekit::module::{Error, ModuleId};
    use atomos_modulekit::recipes::Ovmf;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::{Grant, Holder, Refusal, Sandbox};
    use atomos_recipe::source::{Authentication, Pin, Source};
    use atomos_recipe::value::Moment;

    use super::{
        ENVIRONMENT, ID, RECORD, RESEND, RESENT_EVERY, SOURCES, VERSION, firmware, key, record,
        written,
    };

    /// edk2's report of its PCDs, cut to what the record is read from, as
    /// the platform at `60c71ec693` wrote it (2026-12-30, atomos-build19):
    /// its header, the platform's summary -- another PCD, the one recorded
    /// and the default beside it -- and three modules, the first of which
    /// takes it not.
    const REPORT: &str = "Platform Summary\n\
         Platform Name:        Ovmf\n\
         Build Duration:       00:01:27\n\
         \n\
         gUefiCpuPkgTokenSpaceGuid\n    \
         PcdCpuApInitTimeOutInMicroSeconds              :  FIXED   (UINT32) = 0xC350 (50000)\n \
         *P PcdCpuApSipiResendIntervalInMicroSeconds       :  FIXED   (UINT32) = 0x2710 (10000)\n                                                           \
         DEC DEFAULT = 0x0 (0)\n\
         Module Summary\n\
         Module Name:          PlatformPei\n    \
         PcdFSBClock                                    :  FIXED   (UINT32) = 0x3B9ACA00 (1000000000)\n\
         Module Name:          CpuMpPei\n \
         *M PcdCpuApSipiResendIntervalInMicroSeconds       :  FIXED   (UINT32) = 0x2710 (10000)\n\
         Module Name:          CpuDxe\n \
         *M PcdCpuApSipiResendIntervalInMicroSeconds       :  FIXED   (UINT32) = 0x2710 (10000)\n";

    /// Requirement: the firmware's cache key moves with the code its build
    /// reaches and with nothing else, as a module's does -- its `ID` a
    /// builder's, which `build.rs` reads where a module's is declared
    /// (ovmfsipi's review, finding 5). Technique: the generated table asked
    /// for the builder and for a name it has no row of. Oracle: `build.rs`'s
    /// contract, a name of no row given the crate root's epoch.
    #[test]
    fn the_builder_s_epoch_is_its_own_and_not_the_crate_root_s() {
        assert_ne!(
            crate::epochs::of(ID),
            crate::epochs::of(ModuleId::new("no-module-of-the-table"))
        );
    }

    /// Requirement: what the tree refuses of the result is said with the
    /// path and the builder (the `# Errors` of `recorded`). Technique:
    /// error guessing, a file written where a directory is. Oracle: the
    /// tree's refusal, after the words that name the write.
    #[test]
    fn a_result_the_tree_refuses_is_said_with_its_path() {
        let mut result = Rootfs::new();
        written(
            &mut result,
            "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
            b"code",
        )
        .expect("a file of the result");
        let refused = written(&mut result, "/usr/share/OVMF", b"code").expect_err("a directory");
        let said = atomos_error::said(&refused);
        assert!(said.contains("writing /usr/share/OVMF"), "{said}");
    }

    /// Requirement: the record names the resend's value as edk2's own
    /// build said it, for the platform and for each module that takes it,
    /// and nothing else of the report -- not the machine, not the
    /// duration (D-20261229-1353-2; ovmfsipi test (a)). Technique:
    /// specification-based, the report's form. Oracle: the report's own
    /// lines.
    #[test]
    fn the_record_holds_each_line_of_the_report_that_names_the_resend_with_its_scope() {
        assert_eq!(
            record(REPORT).expect("a record"),
            format!(
                "# {RESEND} as edk2's build report (build -Y PCD) of OVMF at {VERSION} says it: \
                 the platform's value, then each module's that takes it\n\
                 platform\t*P {RESEND} : FIXED (UINT32) = 0x2710 (10000)\n\
                 CpuMpPei\t*M {RESEND} : FIXED (UINT32) = 0x2710 (10000)\n\
                 CpuDxe\t*M {RESEND} : FIXED (UINT32) = 0x2710 (10000)\n"
            )
        );
    }

    /// Requirement: a firmware whose build names the resend for the
    /// platform or for no module is never laid. Technique: error guessing,
    /// each half taken away. Oracle: the refusal's words.
    #[test]
    fn a_report_that_names_the_resend_for_no_module_or_not_for_the_platform_is_refused() {
        let modules_only: String = REPORT
            .lines()
            .filter(|line| !line.contains("*P"))
            .flat_map(|line| [line, "\n"])
            .collect();
        let platform_only = REPORT.split("Module Summary").next().expect("a summary");
        for (report, why) in [
            (modules_only.as_str(), "nowhere for the platform"),
            (platform_only, "for no module"),
            ("", "nowhere for the platform"),
        ] {
            let refused = atomos_error::said(&record(report).expect_err("refused"));
            assert!(
                refused.contains(&format!("names {RESEND} {why}")),
                "{refused}"
            );
        }
    }

    /// Requirement: a firmware whose build says any value of the resend
    /// but 10,000 microseconds is never laid -- `SMM_REQUIRE` dropped, or a
    /// release's platform that sets another (ovmfsipi's review, finding 2).
    /// Technique: error guessing, one line's value changed at a time.
    /// Oracle: the refusal's words, naming the line and its scope.
    #[test]
    fn a_report_that_says_any_other_interval_of_the_resend_is_refused() {
        let lines: Vec<&str> = REPORT.lines().collect();
        let naming = |line: &&str| line.contains(RESEND);
        let first = lines.iter().position(naming).expect("the platform's line");
        let last = lines.iter().rposition(naming).expect("CpuDxe's line");
        for (scope, marker, at) in [("platform", "*P", first), ("CpuDxe", "*M", last)] {
            let mut changed = lines.clone();
            let other = lines[at].replace(RESENT_EVERY, "= 0x0 (0)");
            changed[at] = &other;
            let refused = atomos_error::said(&record(&changed.join("\n")).expect_err("refused"));
            assert!(
                refused.contains(&format!(
                    "says {RESEND} for {scope} as \"{marker} {RESEND} : FIXED (UINT32) = 0x0 (0)\""
                )),
                "{refused}"
            );
        }
    }

    /// What the stand-in sandbox leaves in the build's output: each image
    /// but those `without`, and the report but where `reportless`.
    fn output(without: &[&str], reportless: bool) -> Rootfs {
        let mut output = Rootfs::new();
        for (made, put) in Ovmf::MADE {
            if !without.contains(&put) {
                output
                    .write(&format!("/{put}"), made.as_bytes(), 0o644)
                    .expect("written");
            }
        }
        if !reportless {
            output
                .write("/build-report.txt", REPORT.as_bytes(), 0o644)
                .expect("written");
        }
        output
    }

    /// A facility of a test's own: its packages each of version 1, its
    /// environment empty, each source the archive's name of its address,
    /// every result built, and the build's output [`output`] -- refusing
    /// where `refusing` says, and recording what it was asked.
    struct Workshop {
        refusing: Option<&'static str>,
        without: &'static [&'static str],
        reportless: bool,
        fetched: Mutex<Vec<(String, String, String)>>,
        built: Mutex<Vec<Built>>,
    }

    /// A build the stand-in was asked for: under whose grant, its sources'
    /// names, and its commands.
    type Built = (Holder, Vec<String>, Vec<Vec<String>>);

    impl Workshop {
        fn new() -> Self {
            Self {
                refusing: None,
                without: &[],
                reportless: false,
                fetched: Mutex::new(Vec::new()),
                built: Mutex::new(Vec::new()),
            }
        }

        fn at(&self, part: &str) -> Result<(), Refusal> {
            if self.refusing == Some(part) {
                return Err(Refusal(format!("refused at {part}")));
            }
            Ok(())
        }
    }

    impl Sandbox for Workshop {
        fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            Err(Refusal(format!("no run under {grant}")))
        }

        fn build(&self, recipe: &Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
            self.at("build")?;
            let sources = recipe
                .sources
                .iter()
                .map(|source| source.name.to_owned())
                .collect();
            self.built.lock().expect("nothing else holds it").push((
                grant.holder(),
                sources,
                grant.commands().to_vec(),
            ));
            Ok(output(self.without, self.reportless))
        }
    }

    impl Facility for Workshop {
        fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
            self.at("packages")?;
            assert_eq!(names, ENVIRONMENT);
            Ok(names
                .iter()
                .map(|name| Package {
                    name: name.clone(),
                    version: "1".to_owned(),
                    architecture: "amd64".to_owned(),
                    sha256: "ab".repeat(32),
                })
                .collect())
        }

        fn kept_environment(
            &self,
            (named, laying): (&[String], &[(ModuleId, [u8; 32])]),
            _: &Lay<'_>,
        ) -> Result<(Rootfs, Made), Error> {
            // Laid by the package module's code, under its epoch, as the
            // engine keys it.
            assert_eq!(named, ENVIRONMENT);
            assert_eq!(
                laying,
                [(crate::apt::ID, crate::epochs::of(crate::apt::ID))]
            );
            Ok((Rootfs::new(), Made::Built))
        }

        fn source(
            &self,
            pinned: &Source,
            (tag, released): (&str, &Moment),
        ) -> Result<Vec<u8>, Refusal> {
            self.at("source")?;
            let Pin::Content(content) = &pinned.pin else {
                panic!("{} is pinned by no content", pinned.url);
            };
            let Authentication::Commit(commit) = &pinned.authentication else {
                panic!("{} is no commit", pinned.url);
            };
            // Asked for by its commit, at the moment of edk2's.
            assert_eq!(tag, commit.commit.to_string());
            assert_eq!(released.seconds(), super::COMMITTED);
            self.fetched.lock().expect("nothing else holds it").push((
                pinned.url.to_string(),
                content.tree.to_string(),
                content.sha256.to_string(),
            ));
            Ok(pinned.url.to_string().into_bytes())
        }

        fn recipe(
            &self,
            _: (&str, &[u8; 32]),
            build: &mut dyn FnMut() -> Result<Rootfs, Error>,
        ) -> Result<(Rootfs, Made), Error> {
            build().map(|tree| (tree, Made::Built))
        }

        fn sign_module(&self, _: &[u8]) -> Result<Vec<u8>, Refusal> {
            Err(Refusal("nothing of OVMF is signed here".to_owned()))
        }

        fn environment(&self) -> &dyn Sandbox {
            self
        }
    }

    /// Requirement: each source is pinned as a commit of its project's
    /// branch by the content its archive holds, the commit the one its
    /// address names, and asked for at the moment of edk2's commit
    /// (D-20261229-1353-2). Technique: specification-based, every source.
    /// Oracle: the module's pins, and edk2's commit time as `git log`
    /// gives it, 2026-12-16T15:01:18Z.
    #[test]
    fn every_source_is_a_commit_of_its_branch_pinned_by_its_content() {
        assert_eq!(
            Moment::try_from(super::COMMITTED_AT.to_owned())
                .expect("a moment")
                .seconds(),
            super::COMMITTED
        );
        for source in &SOURCES {
            let pinned = source.pinned().expect("a source");
            assert_eq!(pinned.url.to_string(), source.url);
            assert!(
                source
                    .url
                    .ends_with(&format!("/archive/{}.tar.gz", source.commit)),
                "{}",
                source.url
            );
            assert_eq!(
                pinned.commit().map(ToString::to_string).as_deref(),
                Some(source.commit)
            );
            let Pin::Content(content) = &pinned.pin else {
                panic!("{} is pinned by no content", source.url);
            };
            assert_eq!(
                (content.tree.to_string(), content.sha256.to_string()),
                (source.tree.to_owned(), source.sha256.to_owned())
            );
            let Authentication::Commit(commit) = &pinned.authentication else {
                panic!("{} is no commit", source.url);
            };
            assert_eq!(commit.branch.as_str(), source.branch);
            assert!(!commit.reason.trim().is_empty(), "{}", source.url);
        }
        assert_eq!(SOURCES[0].commit, VERSION, "edk2 at the exception's commit");
    }

    /// Requirement: OVMF is built in the facility from edk2 at the
    /// exception's commit and the submodules its build takes in, each
    /// fetched as pinned by its content, through the recipe's door under
    /// the facility's grant, and kept under its key -- the images and the
    /// record, and nothing of the report (decision 0300 point 12, P5;
    /// D-20261229-1353-2). Technique: specification-based, through a
    /// facility of the test's own. Oracle: the module's pins, the recipe's
    /// commands, and the record of the report it was given.
    #[test]
    fn ovmf_is_built_from_its_pinned_sources_through_the_recipe_and_kept_with_its_record() {
        let workshop = Workshop::new();
        let kept = firmware(&workshop).expect("built");
        assert_eq!(kept.made, Made::Built);
        let named: Vec<String> = ENVIRONMENT.iter().map(|name| (*name).to_owned()).collect();
        let packages = Facility::packages(&workshop, &named).expect("named");
        assert_eq!(kept.address, key(&crate::epochs::of(super::ID), &packages));
        let fetched = workshop
            .fetched
            .into_inner()
            .expect("nothing else holds it");
        assert_eq!(
            fetched,
            SOURCES
                .iter()
                .map(|source| (
                    source.url.to_owned(),
                    source.tree.to_owned(),
                    source.sha256.to_owned()
                ))
                .collect::<Vec<_>>()
        );
        assert!(
            fetched[0].0.contains(VERSION),
            "edk2 at the exception's commit"
        );
        let built = workshop.built.into_inner().expect("nothing else holds it");
        let [(holder, sources, commands)] = built.as_slice() else {
            panic!("built {} times", built.len());
        };
        assert_eq!(*holder, Holder::BuildFacility);
        assert_eq!(
            sources,
            &[
                "edk2.tar.gz",
                "openssl.tar.gz",
                "brotli.tar.gz",
                "mipisyst.tar.gz",
                "mbedtls.tar.gz",
                "libspdm.tar.gz"
            ]
        );
        let said: Vec<String> = commands.iter().map(|command| command.join(" ")).collect();
        for submodule in [
            "/source/openssl.tar.gz -C /source/edk2/CryptoPkg/Library/OpensslLib/openssl",
            "/source/brotli.tar.gz -C /source/edk2/BaseTools/Source/C/BrotliCompress/brotli",
            "/source/brotli.tar.gz -C /source/edk2/MdeModulePkg/Library/BrotliCustomDecompressLib/brotli",
            "/source/mipisyst.tar.gz -C /source/edk2/MdePkg/Library/MipiSysTLib/mipisyst",
            "/source/mbedtls.tar.gz -C /source/edk2/CryptoPkg/Library/MbedTlsLib/mbedtls",
            "/source/libspdm.tar.gz -C /source/edk2/SecurityPkg/DeviceSecurity/SpdmLib/libspdm",
            "-y /destination/build-report.txt -Y PCD",
        ] {
            assert!(
                said.iter().any(|command| command.contains(submodule)),
                "{submodule}: {said:?}"
            );
        }
        let paths: Vec<&str> = kept
            .tree
            .entries()
            .iter()
            .filter(|(_, entry)| {
                matches!(entry.content, atomos_modulekit::rootfs::Content::File(_))
            })
            .map(|(path, _)| path.as_str())
            .collect();
        assert_eq!(
            paths,
            [
                "usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
                RECORD,
                "usr/share/OVMF/OVMF_VARS_4M.fd"
            ]
        );
        assert_eq!(
            kept.tree.read(&format!("/{RECORD}")),
            Some(record(REPORT).expect("a record").as_bytes())
        );
        assert_eq!(
            kept.tree.read("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"),
            Some(b"OVMF_CODE.fd".as_slice())
        );
    }

    /// Requirement: every part of the recipe that fails says what the
    /// recipe was doing, and nothing short of both images and the record is
    /// kept. Technique: fault injection, one part each. Oracle: the
    /// refusal's words.
    #[test]
    fn each_part_that_fails_is_said_and_nothing_is_kept() {
        for (refusing, without, reportless, why) in [
            (
                Some("packages"),
                &[][..],
                false,
                "naming the environment's packages",
            ),
            (
                Some("source"),
                &[],
                false,
                "fetching https://github.com/tianocore/edk2/archive/",
            ),
            (Some("build"), &[], false, "building OVMF"),
            (
                None,
                &["usr/share/OVMF/OVMF_VARS_4M.fd"],
                false,
                "the build made no usr/share/OVMF/OVMF_VARS_4M.fd",
            ),
            (None, &[], true, "the build wrote no report of its PCDs"),
        ] {
            let workshop = Workshop {
                refusing,
                without,
                reportless,
                ..Workshop::new()
            };
            let refused = atomos_error::said(&firmware(&workshop).expect_err("refused"));
            assert!(refused.contains(why), "{why}: {refused}");
        }
    }

    /// Requirement: the key changes with what the result depends on -- the
    /// module's code and every package of its environment -- and with
    /// nothing else. Technique: equivalence classes, each input changed
    /// alone. Oracle: the key's definition.
    #[test]
    fn the_key_changes_with_the_code_and_each_package_and_with_nothing_else() {
        let package = |version: &str| Package {
            name: "nasm".to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: "ab".repeat(32),
        };
        let one = key(&[1; 32], &[package("2.16.03-1")]);
        assert_eq!(one, key(&[1; 32], &[package("2.16.03-1")]));
        assert_ne!(one, key(&[2; 32], &[package("2.16.03-1")]));
        assert_ne!(one, key(&[1; 32], &[package("2.16.03-2")]));
        assert_ne!(one, key(&[1; 32], &[]));
    }
}

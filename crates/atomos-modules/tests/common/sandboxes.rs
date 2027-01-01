// SPDX-License-Identifier: Apache-2.0

//! The sandboxes a test builds with that run nothing: one that does nothing
//! at all, and one that keeps what it was asked. A sandbox that leaves
//! behind what a package would is its test's own, as what it leaves is.
//!
//! Both give the build facility that builds nothing ([`StandIn`]): a machine
//! with a pool has a step that builds OpenZFS, and a test that is not about
//! it builds through it the way it installs through dpkg -- what a real build
//! makes is `tests/zfs_built.rs`'s. And both give the extractor that chooses
//! every package named and nothing else ([`Chooses`]): what a real one
//! chooses is the engine's resolver's, tested there. And both give the one
//! download a build pins ([`Months`]): what a real build fetches and pins is
//! the engine's, tested there.

use std::sync::{Mutex, PoisonError};

use atomos_ingress_definition::layout::COMPILER;
use atomos_modulekit::download::{Downloads, Entry, Laid, Pin};
use atomos_modulekit::facility::{Facility, Lay, Made, Package};
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::packages::{Chosen, Packages, Root, Variant};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox, Wanted};
use atomos_modules::fonts::Shown;
use atomos_recipe::source::Source;
use atomos_recipe::system::Build;
use atomos_recipe::value::Moment;

/// The month of DB-IP's IP to Country Lite a build of the tests pins, cut
/// to three ranges: 1.0.0.0/24 in Australia, 5.1.0.0/25 in Germany, and a
/// range of IPv6 read past.
pub(crate) const MONTH: &[u8] =
    include_bytes!("../fixtures/threats/dbip-country-lite-2026-12.csv.gz");

/// Where [`MONTH`] is pinned, as the engine pins it in December 2026.
pub(crate) const MONTH_URL: &str =
    "https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz";

/// [`MONTH`] pinned, as the lock list would hold it.
pub(crate) fn month_pinned() -> Pin {
    Pin {
        url: MONTH_URL.to_owned(),
        sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(MONTH)),
        size: u64::try_from(MONTH.len()).expect("small"),
    }
}

/// What a test's build gives a step that downloads: [`MONTH`], under the
/// name the threats module pins it by, a few bytes in k3s's place and in
/// each face's and the faces' licence's -- which the engine, not the
/// module, holds to their releases (decision 0148; the fonts library) -- and
/// nothing else.
pub(crate) struct Months;

/// What stands in for k3s's binary.
pub(crate) const K3S: &[u8] = b"k3s, as a test's build stands it in\n";

/// etcd's program, as a test's build stands it in: a test's build reads no
/// archive, and its sandbox hands the program of etcd's ([`Months`]).
pub(crate) const ETCD: &[u8] = b"etcd, as a test's build stands it in\n";

/// etcd's release archive pinned at its address, as the module pins it.
pub(crate) fn etcd_pinned() -> Pin {
    let archive = atomos_modules::sitesgroup::ARCHIVE;
    Pin {
        url: archive.template.to_owned(),
        sha256: archive.sha256.unwrap_or_default().to_owned(),
        size: archive.most,
    }
}

/// What stands in for the faces' licence.
pub(crate) const OFL: &[u8] = b"SIL Open Font License, as a test's build stands it in\n";

/// What stands in for the face whose download is `name`: a font file of
/// that face's family and nothing else ([`named`]), so that a test tells the
/// faces apart.
pub(crate) fn face(name: &str) -> Vec<u8> {
    let family = Shown::ScreenAndDocuments
        .faces()
        .find(|face| face.download.name == name)
        .map_or(name, |face| face.family);
    named(family)
}

/// A font file of one face, of `family` and nothing else: the table
/// directory of ISO/IEC 14496-22 section 4.5.1 and a `name` table of one
/// record, the family (name 1) in Windows' Unicode for English.
fn named(family: &str) -> Vec<u8> {
    let name: Vec<u8> = family.encode_utf16().flat_map(u16::to_be_bytes).collect();
    let length = u16::try_from(name.len()).expect("a short name");
    let mut table = Vec::new();
    for field in [0_u16, 1, 18, 3, 1, 0x0409, 1, length, 0] {
        table.extend_from_slice(&field.to_be_bytes());
    }
    table.extend_from_slice(&name);
    let mut font = vec![0, 1, 0, 0];
    for field in [1_u16, 16, 0, 0] {
        font.extend_from_slice(&field.to_be_bytes());
    }
    font.extend_from_slice(b"name");
    font.extend_from_slice(&0_u32.to_be_bytes());
    font.extend_from_slice(&28_u32.to_be_bytes());
    font.extend_from_slice(&u32::try_from(table.len()).expect("small").to_be_bytes());
    font.extend_from_slice(&table);
    font
}

/// [`K3S`] pinned at k3s's address.
pub(crate) fn k3s_pinned() -> Pin {
    Pin {
        url: atomos_modules::k3s::BINARY_URL.to_owned(),
        sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(K3S)),
        size: u64::try_from(K3S.len()).expect("small"),
    }
}

/// Every face's archive, the screen's and the documents', pinned at its
/// release's address under its download's name, to its face's stand-in:
/// a test's build reads no archive, and its sandbox hands each file of one
/// ([`Months`]'s entries).
pub(crate) fn faces_pinned() -> Vec<(&'static str, Pin)> {
    Shown::ScreenAndDocuments
        .faces()
        .map(|each| {
            let download = &each.download;
            let bytes = face(download.name);
            (
                download.name,
                Pin {
                    url: download.template.to_owned(),
                    sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(
                        &bytes,
                    )),
                    size: u64::try_from(bytes.len()).expect("small"),
                },
            )
        })
        .collect()
}

impl Downloads for Months {
    fn downloaded(&self, name: &str, _: Laid) -> Result<Vec<u8>, Refusal> {
        match name {
            atomos_feeds::floor::NAME => Ok(MONTH.to_vec()),
            atomos_modules::k3s::BINARY_NAME => Ok(K3S.to_vec()),
            // The emoji's face, which is its download.
            emoji if emoji == atomos_modules::fonts::EMOJI.download.name => Ok(face(emoji)),
            _ => Err(Refusal(format!("a test's build gives no download {name}"))),
        }
    }

    /// A file of a face's archive: the licence's stand-in [`OFL`] for the
    /// licence's text, the face's stand-in for the face.
    fn entry(&self, name: &str, entry: &Entry, _: Laid) -> Result<Vec<u8>, Refusal> {
        let fonts = (
            atomos_modules::fonts::LICENCE_ARCHIVE,
            &atomos_modules::fonts::LICENCE_TEXT,
        );
        if (name, entry) == fonts {
            return Ok(OFL.to_vec());
        }
        let etcd = (
            atomos_modules::sitesgroup::ARCHIVE.name,
            &atomos_modules::sitesgroup::PROGRAM,
        );
        if (name, entry) == etcd {
            return Ok(ETCD.to_vec());
        }
        Shown::ScreenAndDocuments
            .faces()
            .find(|face| face.download.name == name && face.entry == Some(*entry))
            .map(|_| face(name))
            .ok_or_else(|| {
                Refusal(format!(
                    "a test's build gives no file {} of a download {name}",
                    entry.name
                ))
            })
    }
}

/// Where the package module hands dpkg the packages, in the tree.
const HANDED: &str = "/var/cache/atomos/packages/";

/// Every package `commands` hand dpkg, by name, as [`Chooses`] names their
/// files.
pub(crate) fn handed(commands: &[Vec<String>]) -> Vec<String> {
    commands
        .iter()
        .flatten()
        .filter_map(|word| word.strip_prefix(HANDED)?.strip_suffix("_1_amd64.deb"))
        .map(str::to_owned)
        .collect()
}

/// An extractor that chooses every package named, at version 1, in one
/// batch, and a root of `base-files` alone, whose files it lays none of: the
/// packages a test's modules ask for, and nothing they would bring.
pub(crate) struct Chooses;

/// A package of `name` as [`Chooses`] chooses it.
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

impl Packages for Chooses {
    fn root(&self, _variant: Variant) -> Result<Root, Refusal> {
        Ok(Root {
            essential: vec![chosen("base-files")],
            rest: Vec::new(),
        })
    }

    fn resolve(&self, _: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
        let mut names: Vec<&String> = names.iter().collect();
        names.sort();
        names.dedup();
        Ok(vec![names.into_iter().map(|name| chosen(name)).collect()])
    }

    fn extract(&self, _: &mut Rootfs, _: &[Chosen]) -> Result<Vec<String>, Refusal> {
        Ok(Vec::new())
    }
}

/// A sandbox that runs nothing and hands the image straight back, with
/// what dpkg would unpack of the packages it is handed that a test of the
/// image reads ([`super::installed_into`]).
///
/// Every image installs at least one package -- the firewall is always on and
/// `nftables` is not in the root -- so every build needs a sandbox, and a
/// test that is not about installing needs one that does nothing. What a
/// module asks a sandbox for is checked where that is the point.
pub(crate) struct Nothing;

impl Sandbox for Nothing {
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        super::installed_into(image, &handed(grant.commands()));
        Ok(())
    }

    fn facility(&self) -> Option<&dyn Facility> {
        Some(&StandIn)
    }

    fn packages(&self) -> Option<&dyn Packages> {
        Some(&Chooses)
    }

    fn downloads(&self) -> Option<&dyn Downloads> {
        Some(&Months)
    }
}

/// A build facility that compiles nothing: every package named is there --
/// the XDP program's compiler at the release `atomos-ingress`'s record
/// names, every other at version 1 -- and what is asked to be built was
/// built already -- the two modules and a program of OpenZFS, and the XDP
/// program's object, a few bytes each -- and is signed by a mark at its
/// end. The firmware releases' manifest is the step's own, made from
/// releases of a few members each in their real layouts ([`release_of`]),
/// its files kept in a store of the process's own, and so is the kernel's
/// table of the oldest acceptable microcode, from a kernel release of
/// that table alone: what the kernel's step lays from the real releases
/// is `kernel::firmware`'s unit tests'.
pub(crate) struct StandIn;

/// The files [`StandIn`] keeps by their SHA-256, for every test of the
/// process: what one keeps, another may take.
static KEPT: Mutex<std::collections::BTreeMap<[u8; 32], Vec<u8>>> =
    Mutex::new(std::collections::BTreeMap::new());

/// linux-firmware's `WHENCE` as [`StandIn`] serves it: a stand-in driver's
/// free file, and AMD's microcode under AMD's terms.
const WHENCE: &str = "Driver: stand_in - a stand-in\n\n\
    File: stand-in.bin\n\
    Licence: GPLv2. See GPL-2 for details.\n\
    SPDX-License-Identifier: GPL-2.0-only\n\n\
    ----------\n\n\
    Driver: microcode_amd - AMD microcode\n\n\
    RawFile: amd-ucode/microcode_amd.bin\n\
    Licence: Redistributable. See LICENSE.amd-ucode for details\n\
    SPDX-License-Identifier: LicenseRef-LICENSE.amd-ucode\n";

/// Intel's update [`StandIn`]'s Intel release holds: Kaby Lake's
/// 06-8e-09 on platform 4, at the revision the stand-in kernel's table
/// accepts ([`KERNEL_TABLE`]), of 16 bytes of data, its checksum made to
/// hold as the kernel's loader sums it.
fn stand_in_update() -> Vec<u8> {
    let mut words = vec![
        1,
        0xf6,
        0x2026_1110,
        0x806e9,
        0,
        1,
        0x10,
        16,
        64,
        0,
        0,
        0,
        1,
        2,
        3,
        4,
    ];
    let sum = words
        .iter()
        .fold(0_u32, |sum, word: &u32| sum.wrapping_add(*word));
    words[4] = 0_u32.wrapping_sub(sum);
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// The kernel's table of the oldest acceptable microcode as [`StandIn`]'s
/// kernel release holds it: Kaby Lake's 06-8e-09 on platform 4.
const KERNEL_TABLE: &str = "/* SPDX-License-Identifier: GPL-2.0 */\n\
    { .flags = X86_CPU_ID_FLAG_ENTRY_VALID, .vendor = X86_VENDOR_INTEL, .family = 0x6, .model = \
    0x8e, .steppings = 0x0200, .platform_mask = 0x10, .driver_data = 0xf6 },\n";

/// A release's archive of `members` below the directory `top`, each a path
/// and its bytes, xz's where `xz` says so, else gzip's.
fn packed(top: &str, xz: bool, members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    use std::io::Write as _;

    use atomos_archive::tar::{Format, Header, Writer};
    use atomos_archive_encoder::{Encoder, Encoding};
    let mut tar = Writer::new(Vec::new(), Format::Pax);
    for (member, bytes) in members {
        let name = format!("{top}/{member}");
        let header = Header::file(name.as_bytes(), bytes.len() as u64);
        tar.put(&header, &mut &bytes[..]).expect("a member");
    }
    let tar = tar.finish().expect("a tar");
    let encoding = if xz {
        Encoding::Xz(atomos_archive_methods::Xz::preset(1))
    } else {
        Encoding::Gzip(atomos_archive_methods::Gzip(1))
    };
    let mut encoder = Encoder::new(encoding, Vec::new()).expect("an encoder");
    encoder.write_all(&tar).expect("compressed");
    encoder.finish().expect("compressed")
}

/// The archive of the base line's finished release `release` as
/// [`StandIn`] serves it: a few members of its real layout, each holding
/// its own path -- Intel's update, [`stand_in_update`] -- as its project
/// compresses it.
fn release_of(release: &atomos_recipe::finished::Finished) -> Vec<u8> {
    let members: &[&str] = match release.name.as_str() {
        "linux-firmware" => &[
            "WHENCE",
            "stand-in.bin",
            "amd-ucode/microcode_amd.bin",
            "LICENSES/GPL-2",
            "LICENSES/LICENSE.amd-ucode",
        ],
        "intel-microcode" => &["intel-ucode/06-8e-09", "license"],
        _ => &[
            "sof/sof-tgl.ri",
            "sof-ace-tplg/sof-hda.tplg",
            "sof-ipc4/tgl/sof-tgl.ri",
            "sof-ipc4-lib/lnl/drc.llext",
            "sof-ipc4-tplg/sof-hda.tplg",
            "sof-tplg/sof-hda.tplg",
            "LICENCE.Intel",
            "LICENCE.NXP",
            "Notice.NXP",
        ],
    };
    let members: Vec<(&str, Vec<u8>)> = members
        .iter()
        .map(|member| {
            let bytes = match *member {
                "WHENCE" => WHENCE.as_bytes().to_vec(),
                "intel-ucode/06-8e-09" => stand_in_update(),
                _ => member.as_bytes().to_vec(),
            };
            (*member, bytes)
        })
        .collect();
    let xz = std::path::Path::new(&release.source.url.to_string())
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("xz"));
    packed(release.directory.as_str(), xz, &members)
}

impl Facility for StandIn {
    fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
        Ok(names
            .iter()
            .map(|name| Package {
                name: name.clone(),
                version: if *name == COMPILER.package {
                    format!("{}-1", COMPILER.release)
                } else {
                    "1".to_owned()
                },
                architecture: "amd64".to_owned(),
                sha256: String::new(),
            })
            .collect())
    }

    fn kept_environment(
        &self,
        _: (&[String], &[(ModuleId, [u8; 32])]),
        _: &Lay<'_>,
    ) -> Result<(Rootfs, Made), Error> {
        // What is asked to be built was built already: no environment.
        Ok((Rootfs::new(), Made::Kept))
    }

    fn source(&self, source: &Source, _: (&str, &Moment)) -> Result<Vec<u8>, Refusal> {
        let recipes =
            atomos_base_line::recipes().map_err(|error| Refusal(atomos_error::said(&error)))?;
        if let Some(kernel) = recipes
            .iter()
            .find(|recipe| recipe.source == *source && matches!(recipe.build, Build::Kernel(_)))
        {
            let top = format!("{}-{}", kernel.name, kernel.version);
            let table = (
                atomos_kernel_firmware::minimum::FILE,
                KERNEL_TABLE.as_bytes().to_vec(),
            );
            return Ok(packed(&top, true, &[table]));
        }
        let releases =
            atomos_base_line::finished().map_err(|error| Refusal(atomos_error::said(&error)))?;
        Ok(releases
            .iter()
            .find(|release| release.source == *source)
            .map_or_else(Vec::new, release_of))
    }

    fn recipe(
        &self,
        (what, _): (&str, &[u8; 32]),
        make: &mut dyn FnMut() -> Result<Rootfs, Error>,
    ) -> Result<(Rootfs, Made), Error> {
        if what == "the firmware releases' manifest"
            || what == "the kernel's table of the oldest acceptable microcode"
        {
            return make().map(|made| (made, Made::Built));
        }
        let mut built = Rootfs::new();
        for (path, contents) in [
            ("/modules/spl.ko", &b"\x7fELF spl"[..]),
            ("/modules/zfs.ko", b"\x7fELF zfs"),
            ("/usr/sbin/zpool", b"\x7fELF zpool"),
            ("/ingress.o", b"\x7fELF ingress"),
        ] {
            built
                .write(path, contents, 0o755)
                .map_err(|error| Error::tree(ModuleId::new("stand-in"), "a kept result", error))?;
        }
        Ok((built, Made::Kept))
    }

    fn keep_file(&self, sha256: &[u8; 32], bytes: &[u8]) -> Result<(), Refusal> {
        KEPT.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(*sha256, bytes.to_vec());
        Ok(())
    }

    fn file(&self, sha256: &[u8; 32], size: u64) -> Option<Vec<u8>> {
        KEPT.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(sha256)
            .filter(|bytes| bytes.len() as u64 == size)
            .cloned()
    }

    fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
        Ok([module, b"~Module signature appended~\n"].concat())
    }

    /// Its recipes are never built here -- what is asked to be built was
    /// built already -- so its sandbox builds none.
    fn environment(&self) -> &dyn Sandbox {
        &Nothing
    }
}

/// A sandbox that installs nothing and keeps every command it was asked to
/// run, in order: what a module asked apt for is a question of what it asked.
/// The tree it hands back as [`Nothing`] does.
///
/// It keeps them as it was asked, one list of commands each time, so that a
/// test reads them back as the question needs: command by command, word by
/// word, or each time it was asked.
#[derive(Default)]
pub(crate) struct Recording {
    asked: Mutex<Vec<Vec<Vec<String>>>>,
}

impl Recording {
    /// Every command it was asked to run, in order.
    pub(crate) fn commands(&self) -> Vec<Vec<String>> {
        self.asked().iter().flatten().cloned().collect()
    }

    /// Every word of every command it was asked to run, in order, as one
    /// list.
    pub(crate) fn words(&self) -> Vec<String> {
        self.asked().iter().flatten().flatten().cloned().collect()
    }

    /// Every package dpkg was handed, by name, in order.
    pub(crate) fn installed(&self) -> Vec<String> {
        self.installs().into_iter().flatten().collect()
    }

    /// Each time it was asked: every package dpkg was handed in the
    /// commands it was given at once, by name.
    pub(crate) fn installs(&self) -> Vec<Vec<String>> {
        self.asked().iter().map(|call| handed(call)).collect()
    }

    fn asked(&self) -> std::sync::MutexGuard<'_, Vec<Vec<Vec<String>>>> {
        self.asked.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Sandbox for Recording {
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        let commands = grant.commands();
        super::installed_into(image, &handed(commands));
        self.asked().push(commands.to_vec());
        Ok(())
    }

    fn facility(&self) -> Option<&dyn Facility> {
        Some(&StandIn)
    }

    fn packages(&self) -> Option<&dyn Packages> {
        Some(&Chooses)
    }

    fn downloads(&self) -> Option<&dyn Downloads> {
        Some(&Months)
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The firmware releases unpacked once into the blob store, and the
//! files a machine's families, its consent, its microcode and its audio
//! name taken from them and laid.

#![cfg(test)]

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};

use atomos_kernel_firmware::selection::Admitted;
use atomos_kernel_modules::Name;
use atomos_modulekit::facility::{Facility, Made};
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::sandbox::Refusal;
use atomos_recipe::finished::Finished;
use atomos_recipe::source::Source;
use atomos_recipe::value::Moment;

use super::{
    ADMITTED, FAMILIES, Family, Held, INTEL_MICROCODE, LINUX_FIRMWARE, MICROCODE, PROPRIETARY,
    RECORD, SOF_BIN, TAKEN, Wanted, asked, families_of, releases, table, taken, unpacked,
    whence_kept,
};

/// A release's members, each a path and its bytes ([`archive`]).
type Members = Vec<(&'static str, &'static [u8])>;

/// What a store of files by their hashes keeps, in memory.
type Kept = Mutex<BTreeMap<[u8; 32], Vec<u8>>>;

/// What `releases` lay for `wanted`, by `facility`: their manifest made
/// and every file it admits kept in its store, then what `wanted` takes
/// of them, as the step does on a build that keeps it all.
fn laid(
    facility: &dyn Facility,
    releases: &[Finished],
    wanted: &Wanted<'_>,
) -> Result<Rootfs, Error> {
    let manifest = unpacked(facility, releases)?;
    taken(facility, (&manifest, releases), wanted)
        .map(|laid| laid.expect("every file kept is given back"))
}

/// A tree of `tree`'s every entry, as a store serves a kept result.
fn copied(tree: &Rootfs) -> Rootfs {
    let mut copy = Rootfs::new();
    for (path, entry) in tree.entries() {
        copy.put(&format!("/{path}"), entry.clone())
            .expect("an entry of a tree");
    }
    copy
}

/// `bytes` kept in `kept` under their hash.
fn keep(kept: &Kept, sha256: &[u8; 32], bytes: &[u8]) {
    assert_eq!(&atomos_cryptography::digest::content(bytes), sha256);
    kept.lock()
        .expect("the store")
        .insert(*sha256, bytes.to_vec());
}

/// The file `kept` holds under `sha256`, of `size` bytes.
fn file(kept: &Kept, sha256: &[u8; 32], size: u64) -> Option<Vec<u8>> {
    kept.lock()
        .expect("the store")
        .get(sha256)
        .filter(|bytes| bytes.len() as u64 == size)
        .cloned()
}

/// Requirement: every real machine takes the network's and the
/// storage's families, and each hardware category's own, each once
/// (Q-466). Technique: equivalence partitioning -- no category, and
/// two named. Oracle: Q-466's words.
#[test]
fn a_real_machine_takes_network_and_storage_and_its_categories() {
    let read = |source: &str| {
        atomos_config::recommended::on(
            "sites:\n  - name: here\n    timezone: Europe/Vienna\n",
            source,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    assert_eq!(
        families_of(&read("")),
        vec![Family::Network, Family::Storage]
    );
    assert_eq!(
        families_of(&read("hardware: [wifi, audio]\n")),
        vec![
            Family::Network,
            Family::Storage,
            Family::Wifi,
            Family::Audio
        ]
    );
}

/// A release's archive: `members` -- a path below its directory, or
/// after `/` beside it, and a file's bytes or, after `link:`, a link's
/// target, after `hard:` another name's path, `dir:` a directory -- as
/// a tar, xz's or gzip's as its project compresses it, cut short where
/// a file's bytes say `<CUT>`.
fn archive(release: &Finished, members: &[(&str, &[u8])]) -> Vec<u8> {
    let xz = std::path::Path::new(&release.source.url.to_string())
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("xz"));
    packed(release.directory.as_str(), xz, members)
}

/// A release's archive of the top directory `top`, of `members` as
/// [`archive`] takes them, xz's where `xz` says so, else gzip's.
fn packed(top: &str, xz: bool, members: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write as _;

    use atomos_archive::tar::{Format, Header, Writer};
    use atomos_archive_encoder::{Encoder, Encoding};
    let mut tar = Writer::new(Vec::new(), Format::Pax);
    for (path, bytes) in members {
        let name = match path.strip_prefix('/') {
            Some(beside) => beside.to_owned(),
            None => format!("{top}/{path}"),
        };
        let header = if let Some(target) = bytes.strip_prefix(b"link:") {
            Header::symlink(name.as_bytes(), target)
        } else if let Some(original) = bytes.strip_prefix(b"hard:") {
            Header::hard_link(name.as_bytes(), original)
        } else if *bytes == b"dir:" {
            Header::directory(name.as_bytes())
        } else {
            Header::file(name.as_bytes(), bytes.len() as u64)
        };
        let data: &[u8] = if header.size > 0 { bytes } else { b"" };
        tar.put(&header, &mut &data[..]).expect("a member");
    }
    let mut tar = tar.finish().expect("a tar");
    if let Some(at) = tar.windows(5).position(|window| window == b"<CUT>") {
        tar.truncate(at);
    }
    // A tar whose first header is none: no checksum of its own holds.
    if members.iter().any(|(path, _)| *path == "<GARBAGE>") {
        tar = vec![b'A'; 1024];
    }
    let encoding = if xz {
        Encoding::Xz(atomos_archive_methods::Xz::preset(1))
    } else {
        Encoding::Gzip(atomos_archive_methods::Gzip(1))
    };
    let mut encoder = Encoder::new(encoding, Vec::new()).expect("an encoder");
    encoder.write_all(&tar).expect("compressed");
    encoder.finish().expect("compressed")
}

/// The three releases, each a few members of its real layout -- or,
/// for the release a test names, the members it gives instead; or, off
/// line, none -- and a store of files by their hashes; and the
/// manifest it serves as kept, where it serves one. Beside them the
/// line's kernel's release, as [`Kernel`] says, and the kernel's table
/// it serves as kept, where it serves one.
#[derive(Default)]
struct Releases {
    instead: Option<(&'static str, Members)>,
    offline: bool,
    kept: Kept,
    served: Option<Rootfs>,
    fetched: Mutex<usize>,
    kernel: Kernel,
    table_served: Option<Rootfs>,
    kernel_fetched: Mutex<usize>,
}

/// What [`Releases`] serves as the line's kernel's release.
#[derive(Default)]
enum Kernel {
    /// Its table of one entry, Raptor Lake's 06-ba-03 of [`PLATFORMS`],
    /// at [`ACCEPTED`].
    #[default]
    Table,
    /// These members below its top directory, each a path and its bytes.
    Members(Vec<(String, Vec<u8>)>),
    /// None: it cannot be had.
    Offline,
}

/// Raptor Lake's 06-ba-03, the processor the stand-in kernel's table
/// names.
const RAPTOR_LAKE: u32 = 0xb06a3;

/// The platforms the stand-in kernel's table names it on, 5 to 7.
const PLATFORMS: u32 = 0xe0;

/// The revision the stand-in kernel's table accepts at least.
const ACCEPTED: u32 = 0x4128;

/// The stand-in Intel release's update: at the revision the table
/// accepts.
static INTEL_UPDATE: LazyLock<Vec<u8>> =
    LazyLock::new(|| intel_update(RAPTOR_LAKE, PLATFORMS, ACCEPTED));

/// An update of Intel's microcode for the signature `cpuid` on
/// `platforms`, at `revision`, of 16 bytes of data and no extended
/// table: its checksum made to hold, as the kernel's loader sums it.
fn intel_update(cpuid: u32, platforms: u32, revision: u32) -> Vec<u8> {
    let mut words = vec![
        1,
        revision,
        0x2026_1110,
        cpuid,
        0,
        1,
        platforms,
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
        .fold(0_u32, |sum, word| sum.wrapping_add(*word));
    words[4] = 0_u32.wrapping_sub(sum);
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// A kernel's table of one line for each of `entries`: a family, a
/// model, the steppings, the platforms and the revision accepted.
fn kernel_table(entries: &[(u16, u16, u16, u32, u32)]) -> String {
    use std::fmt::Write as _;

    let mut table = "/* SPDX-License-Identifier: GPL-2.0 */\n".to_owned();
    for (family, model, steppings, platforms, revision) in entries {
        let _ = writeln!(
            table,
            "{{ .flags = X86_CPU_ID_FLAG_ENTRY_VALID, .vendor = X86_VENDOR_INTEL, .family = \
             {family:#x}, .model = {model:#04x}, .steppings = {steppings:#06x}, .platform_mask \
             = {platforms:#04x}, .driver_data = {revision:#x} }},"
        );
    }
    table
}

/// The line's kernel, its one recipe of a kernel build.
fn the_line_s_kernel() -> atomos_recipe::Recipe {
    super::minimum::the_kernel(atomos_base_line::recipes().expect("the line's recipes"))
        .expect("the line's kernel")
}

/// The path of the kernel's table in its release, below its top
/// directory.
const TABLE_IN_RELEASE: &str = atomos_kernel_firmware::minimum::FILE;

/// sof-bin's members that lay whole, but for `leaving` and with `adding`.
fn sof(leaving: &str, adding: &[(&'static str, &'static [u8])]) -> Releases {
    let mut members: Members = vec![
        ("sof/sof-tgl.ri", b"sof"),
        ("sof-ace-tplg", b"link:sof-ipc4-tplg"),
        ("sof-ipc4/tgl/sof-tgl.ri", b"ipc4"),
        ("sof-ipc4-lib/lnl/drc.llext", b"library"),
        ("sof-ipc4-tplg/sof-hda.tplg", b"topology"),
        ("sof-tplg/sof-hda.tplg", b"old topology"),
        ("LICENCE.Intel", b"intel"),
        ("LICENCE.NXP", b"nxp"),
        ("Notice.NXP", b"notice"),
    ];
    members.retain(|(path, _)| !path.starts_with(leaving) || leaving.is_empty());
    members.extend_from_slice(adding);
    Releases {
        instead: Some((SOF_BIN, members)),
        ..Releases::default()
    }
}

const WHENCE: &str = "Driver: e1000e - Intel network\n\n\
    File: e1000e/a.bin\n\
    Link: e1000e/b.bin -> a.bin\n\
    Licence: Redistributable. See LICENCE.e1000e for details.\n\
    SPDX-License-Identifier: LicenseRef-LICENCE.e1000e\n\n\
    File: e1000e/free.bin\n\
    Licence: GPLv2. See GPL-2 for details.\n\
    SPDX-License-Identifier: GPL-2.0-only\n\n\
    ----------\n\n\
    Driver: microcode_amd - AMD microcode\n\n\
    RawFile: amd-ucode/microcode_amd_fam19h.bin\n\
    Licence: Redistributable. See LICENSE.amd-ucode for details\n\
    SPDX-License-Identifier: LicenseRef-LICENSE.amd-ucode\n\n\
    ----------\n\n\
    Driver: other - nobody's\n\n\
    File: other.bin\n\
    Licence: Redistributable. See LICENCE.other for details.\n\
    SPDX-License-Identifier: LicenseRef-LICENCE.other\n\n\
    ----------\n\n\
    Driver: nouveau - NVIDIA graphics\n\n\
    File: nvidia/gp102/gr/fecs_data.bin\n\
    Link: nouveau.bin -> nvidia/gp102/gr/fecs_data.bin\n\
    Licence: Redistributable. See LICENCE.nvidia for details.\n\
    SPDX-License-Identifier: LicenseRef-LICENCE.nvidia\n";

impl Facility for Releases {
    fn packages(&self, _: &[String]) -> Result<Vec<atomos_modulekit::facility::Package>, Refusal> {
        Err(Refusal("no index".to_owned()))
    }

    fn kept_environment(
        &self,
        _: (&[String], &[(atomos_modulekit::module::ModuleId, [u8; 32])]),
        _: &atomos_modulekit::facility::Lay<'_>,
    ) -> Result<(Rootfs, Made), Error> {
        Err(Error::sandboxed(
            super::ID,
            "laying an environment",
            Refusal("none".to_owned()),
        ))
    }

    fn source(&self, source: &Source, given: (&str, &Moment)) -> Result<Vec<u8>, Refusal> {
        let kernel = the_line_s_kernel();
        if *source == kernel.source {
            assert_eq!(given, (kernel.tag.as_str(), &kernel.released));
            *self.kernel_fetched.lock().expect("the count") += 1;
            let top = format!("{}-{}", kernel.name, kernel.version);
            let table = kernel_table(&[(6, 0xba, 1 << 3, PLATFORMS, ACCEPTED)]);
            let members: Vec<(String, Vec<u8>)> = match &self.kernel {
                Kernel::Table => vec![
                    ("Makefile".to_owned(), b"VERSION = 7".to_vec()),
                    (TABLE_IN_RELEASE.to_owned(), table.into_bytes()),
                ],
                Kernel::Members(members) => members.clone(),
                Kernel::Offline => return Err(Refusal("the kernel off line".to_owned())),
            };
            let members: Vec<(&str, &[u8])> = members
                .iter()
                .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
                .collect();
            return Ok(packed(&top, true, &members));
        }
        if self.offline {
            return Err(Refusal("off line".to_owned()));
        }
        *self.fetched.lock().expect("the count") += 1;
        let release = releases()
            .expect("the line")
            .into_iter()
            .find(|release| release.source == *source)
            .expect("a release of the line");
        // The step hands on the release's own tag and moment, which the
        // one verifier holds its project's word to.
        assert_eq!(
            given,
            (release.tag.as_str(), &release.released),
            "{}",
            release.name
        );
        if let Some((name, members)) = &self.instead
            && *name == release.name.as_str()
        {
            return Ok(archive(&release, members));
        }
        Ok(match release.name.as_str() {
            LINUX_FIRMWARE => archive(
                &release,
                &[
                    ("WHENCE", WHENCE.as_bytes()),
                    ("e1000e/a.bin", b"a"),
                    ("e1000e/free.bin", b"free"),
                    ("amd-ucode/microcode_amd_fam19h.bin", b"amd"),
                    ("other.bin", b"other"),
                    ("nvidia/gp102/gr/fecs_data.bin", b"nvidia"),
                    ("LICENSES/LICENCE.e1000e", b"terms"),
                    ("LICENSES/GPL-2", b"gpl"),
                    ("LICENSES/LICENSE.amd-ucode", b"amd's terms"),
                    ("LICENSES/LICENCE.nvidia", b"nvidia's terms"),
                ],
            ),
            INTEL_MICROCODE => archive(
                &release,
                &[
                    ("intel-ucode/06-ba-03", INTEL_UPDATE.as_slice()),
                    ("intel-ucode-with-caveats/06-4f-01", b"caveat"),
                    ("license", b"intel's terms"),
                ],
            ),
            _ => archive(
                &release,
                &[
                    ("sof/intel-signed/sof-tgl.ri", b"signed"),
                    ("sof/sof-tgl.ri", b"link:intel-signed/sof-tgl.ri"),
                    ("sof-ipc4/tgl/intel-signed/sof-tgl.ri", b"ipc4"),
                    ("sof-ipc4/rpl/sof-rpl.ri", b"link:../tgl/sof-tgl.ri"),
                    ("sof-ipc4/tgl/sof-tgl.ri", b"link:intel-signed/sof-tgl.ri"),
                    ("sof-ipc4-lib/lnl/intel-signed/drc.llext", b"library"),
                    ("sof-ipc4-tplg/sof-hda.tplg", b"topology"),
                    ("sof-ace-tplg", b"link:sof-ipc4-tplg"),
                    ("sof-tplg/sof-hda.tplg", b"old topology"),
                    ("sof/community/sof-tgl.ri", b"community"),
                    ("sof/sof-tgl.ldc", b"dictionary"),
                    ("tools/sof-logger", b"tool"),
                    ("LICENCE.Intel", b"intel"),
                    ("LICENCE.NXP", b"nxp"),
                    ("Notice.NXP", b"notice"),
                ],
            ),
        })
    }

    fn recipe(
        &self,
        (what, _): (&str, &[u8; 32]),
        build: &mut dyn FnMut() -> Result<Rootfs, Error>,
    ) -> Result<(Rootfs, Made), Error> {
        let served = if what == super::minimum::TABLE {
            &self.table_served
        } else {
            &self.served
        };
        if let Some(served) = served {
            return Ok((copied(served), Made::Kept));
        }
        build().map(|built| (built, Made::Built))
    }

    fn keep_file(&self, sha256: &[u8; 32], bytes: &[u8]) -> Result<(), Refusal> {
        keep(&self.kept, sha256, bytes);
        Ok(())
    }

    fn file(&self, sha256: &[u8; 32], size: u64) -> Option<Vec<u8>> {
        file(&self.kept, sha256, size)
    }

    fn sign_module(&self, _: &[u8]) -> Result<Vec<u8>, Refusal> {
        Err(Refusal("no key".to_owned()))
    }

    fn environment(&self) -> &dyn atomos_modulekit::sandbox::Sandbox {
        unreachable!("nothing is built in an environment")
    }
}

/// Requirement: what the drivers ask for is laid with its licence's
/// text, every file in the record and nothing else; a vendor's terms
/// only with the consent, the microcode and SOF with it alone, SOF's
/// community firmware and its dictionaries never (M24.15; Q-521;
/// decision 0118 amended). Technique: equivalence partitioning over
/// the consent, with releases of a few members each. Oracle: the
/// releases' members, by hand.
#[test]
fn what_the_drivers_ask_is_laid_with_its_texts_and_recorded_and_nothing_else() {
    let lay = laid_for_e1000e;
    let files = |tree: &Rootfs| -> Vec<String> {
        tree.entries()
            .iter()
            .filter(|(_, entry)| !matches!(entry.content, Content::Directory))
            .map(|(path, _)| format!("/{path}"))
            .collect()
    };
    let consented = lay(Admitted::Proprietary, true);
    assert_eq!(
        files(&consented),
        [
            "/usr/lib/atomos/firmware",
            "/usr/lib/firmware/amd-ucode/microcode_amd_fam19h.bin",
            "/usr/lib/firmware/e1000e/a.bin",
            "/usr/lib/firmware/e1000e/b.bin",
            "/usr/lib/firmware/e1000e/free.bin",
            "/usr/lib/firmware/intel-ucode/06-ba-03",
            "/usr/lib/firmware/intel/sof-ace-tplg",
            "/usr/lib/firmware/intel/sof-ipc4-lib/lnl/intel-signed/drc.llext",
            "/usr/lib/firmware/intel/sof-ipc4-tplg/sof-hda.tplg",
            "/usr/lib/firmware/intel/sof-ipc4/rpl/sof-rpl.ri",
            "/usr/lib/firmware/intel/sof-ipc4/tgl/intel-signed/sof-tgl.ri",
            "/usr/lib/firmware/intel/sof-ipc4/tgl/sof-tgl.ri",
            "/usr/lib/firmware/intel/sof-tplg/sof-hda.tplg",
            "/usr/lib/firmware/intel/sof/intel-signed/sof-tgl.ri",
            "/usr/lib/firmware/intel/sof/sof-tgl.ri",
            "/usr/share/doc/intel-microcode/files.tsv",
            "/usr/share/doc/intel-microcode/license",
            "/usr/share/doc/linux-firmware/LICENSES/GPL-2",
            "/usr/share/doc/linux-firmware/LICENSES/LICENCE.e1000e",
            "/usr/share/doc/linux-firmware/LICENSES/LICENSE.amd-ucode",
            "/usr/share/doc/linux-firmware/files.tsv",
            "/usr/share/doc/sof-bin/LICENCE.Intel",
            "/usr/share/doc/sof-bin/LICENCE.NXP",
            "/usr/share/doc/sof-bin/Notice.NXP",
            "/usr/share/doc/sof-bin/files.tsv",
        ]
    );
    let record = String::from_utf8_lossy(consented.read(RECORD).expect("the record")).into_owned();
    // Every file and every link to one is in the record, with the bytes
    // it reaches; the link to a directory is not.
    for path in files(&consented)
        .iter()
        .filter(|path| *path != RECORD && !path.ends_with("sof-ace-tplg"))
    {
        let file = path
            .replace("e1000e/b.bin", "e1000e/a.bin")
            .replace("sof/sof-tgl.ri", "sof/intel-signed/sof-tgl.ri")
            .replace("rpl/sof-rpl.ri", "tgl/intel-signed/sof-tgl.ri")
            .replace("tgl/sof-tgl.ri", "tgl/intel-signed/sof-tgl.ri");
        let bytes = consented.read(&file).expect("a file");
        let line = format!(
            "{}  {path}\n",
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
        );
        assert!(record.contains(&line), "{line}: {record}");
    }
    // Without the consent the free file alone, and its text.
    let free = lay(Admitted::Free, false);
    assert_eq!(
        files(&free),
        [
            "/usr/lib/atomos/firmware",
            "/usr/lib/firmware/e1000e/free.bin",
            "/usr/share/doc/linux-firmware/LICENSES/GPL-2",
            "/usr/share/doc/linux-firmware/files.tsv",
        ]
    );
}

/// What the releases of a few members each lay for e1000e's `b.bin`,
/// with the audio, under `admitted`, with the `microcode` or without.
fn laid_for_e1000e(admitted: Admitted, microcode: bool) -> Rootfs {
    let asking: BTreeMap<Name, Vec<String>> =
        [(Name::new("e1000e"), vec!["e1000e/b.bin".to_owned()])].into();
    let wanted = Wanted {
        asking: &asking,
        admitted,
        microcode,
        audio: true,
    };
    laid(&Releases::default(), &releases_of_the_line(), &wanted).expect("laid")
}

/// Requirement: each release's licence table names the files of it the
/// image holds, each with its licence -- not the release's every file,
/// as its `WHENCE` does -- and says what the consent took: under
/// `proprietary: false`, that the archive was fetched whole and only
/// its free files taken (the coordinator's ruling of 2026-12-27, point
/// 5). Technique: equivalence partitioning over the consent. Oracle:
/// the fixture's `WHENCE`, by hand.
#[test]
fn each_release_s_table_names_the_files_laid_with_their_licences() {
    let consented = laid_for_e1000e(Admitted::Proprietary, true);
    let free = laid_for_e1000e(Admitted::Free, false);
    let table = |tree: &Rootfs, release: &str| {
        let path = format!("/usr/share/doc/{release}/files.tsv");
        String::from_utf8_lossy(tree.read(&path).expect("a table")).into_owned()
    };
    let rows = |table: &str| -> Vec<String> {
        table
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(
        rows(&table(&consented, LINUX_FIRMWARE)),
        [
            "/usr/lib/firmware/amd-ucode/microcode_amd_fam19h.bin\tLicenseRef-LICENSE.amd-ucode",
            "/usr/lib/firmware/e1000e/a.bin\tLicenseRef-LICENCE.e1000e",
            "/usr/lib/firmware/e1000e/free.bin\tGPL-2.0-only",
        ]
    );
    assert!(
        table(&consented, LINUX_FIRMWARE).contains("# every file the image's drivers ask for"),
        "{}",
        table(&consented, LINUX_FIRMWARE)
    );
    assert_eq!(
        rows(&table(&consented, INTEL_MICROCODE)),
        ["/usr/lib/firmware/intel-ucode/06-ba-03\tLicenseRef-intel-microcode"]
    );
    assert_eq!(
        rows(&table(&free, LINUX_FIRMWARE)),
        ["/usr/lib/firmware/e1000e/free.bin\tGPL-2.0-only"]
    );
    assert!(
        table(&free, LINUX_FIRMWARE).contains(
            "# free licences alone: the release's archive was fetched whole, and of it only \
             the files under a free licence were taken"
        ),
        "{}",
        table(&free, LINUX_FIRMWARE)
    );
}

/// Requirement: a project that writes `proprietary: false` takes no
/// file whose licence is not free, whatever its drivers ask for: every
/// file laid, by the licence `WHENCE` says it is under, is free, and its
/// tables say so (decision 0118 amended; the coordinator's ruling of
/// 2026-12-27, point 4). Technique: equivalence partitioning -- every
/// file of the release asked for, each licence of the fixture's kinds.
/// Oracle: the reader of `WHENCE`'s own judgement of each licence.
#[test]
fn a_free_build_takes_no_file_that_is_not_free() {
    use atomos_kernel_firmware::whence;

    let asking: BTreeMap<Name, Vec<String>> = [
        (
            Name::new("e1000e"),
            vec![
                "e1000e/a.bin".to_owned(),
                "e1000e/b.bin".to_owned(),
                "e1000e/free.bin".to_owned(),
            ],
        ),
        (Name::new("other"), vec!["other.bin".to_owned()]),
    ]
    .into();
    let wanted = Wanted {
        asking: &asking,
        admitted: Admitted::Free,
        microcode: true,
        audio: true,
    };
    let tree = laid(&Releases::default(), &releases_of_the_line(), &wanted).expect("laid");
    let catalogue = whence::read(WHENCE).expect("the fixture's WHENCE");
    let firmware: Vec<String> = tree
        .entries()
        .iter()
        .filter(|(path, entry)| {
            path.starts_with("usr/lib/firmware/") && matches!(entry.content, Content::File(_))
        })
        .map(|(path, _)| path.trim_start_matches("usr/lib/firmware/").to_owned())
        .collect();
    assert_eq!(firmware, ["e1000e/free.bin"]);
    for path in &firmware {
        let entry = catalogue.entry(path).expect("listed");
        let licence = catalogue.licence(entry).expect("its licence");
        assert_eq!(licence.free(), Ok(()), "{path}");
    }
    for table in ["intel-microcode", "sof-bin"] {
        assert!(
            !tree.exists(&format!("/usr/share/doc/{table}/files.tsv")),
            "{table}"
        );
    }
}

/// Requirement: a machine whose driver asks for NVIDIA's files is laid
/// under either consent with none of them, no link that reaches one
/// and no text of their licence, and its table says so; they are not
/// judged under `proprietary: false` either (D-20261227-1051; review
/// finding of 2026-12-27: their licence's text, never kept, refused
/// the build). Technique: equivalence partitioning -- each consent --
/// with a link outside NVIDIA's directory that reaches into it.
/// Oracle: the decision, and the tree laid.
#[test]
fn nvidia_s_files_are_never_taken_and_never_refuse_a_build() {
    let asking: BTreeMap<Name, Vec<String>> = [
        (Name::new("e1000e"), vec!["e1000e/free.bin".to_owned()]),
        (
            Name::new("nouveau"),
            vec![
                "nvidia/gp102/gr/fecs_data.bin".to_owned(),
                "nouveau.bin".to_owned(),
            ],
        ),
    ]
    .into();
    for admitted in [Admitted::Proprietary, Admitted::Free] {
        let wanted = Wanted {
            asking: &asking,
            admitted,
            microcode: false,
            audio: false,
        };
        let tree = laid(&Releases::default(), &releases_of_the_line(), &wanted)
            .unwrap_or_else(|error| panic!("{admitted:?}: {}", atomos_error::said(&error)));
        let paths: Vec<&String> = tree.entries().keys().collect();
        assert!(
            paths.iter().any(|path| path.ends_with("e1000e/free.bin")),
            "{admitted:?}: {paths:?}"
        );
        assert!(
            !paths
                .iter()
                .any(|path| path.contains("nvidia") || path.ends_with("nouveau.bin")),
            "{admitted:?}: {paths:?}"
        );
        let table = String::from_utf8_lossy(
            tree.read("/usr/share/doc/linux-firmware/files.tsv")
                .expect("the table"),
        )
        .into_owned();
        assert!(
            table.contains("NVIDIA's files are never taken") && table.contains("D-20261227-1051"),
            "{table}"
        );
        let record = String::from_utf8_lossy(tree.read(RECORD).expect("the record")).into_owned();
        assert!(!record.contains("nvidia"), "{record}");
    }
}

/// Requirement: the step takes from the build's store only what its
/// machine's selection names; where the store has lost a file the
/// kept manifest names, it unpacks the releases again, keeps their
/// files again and lays the same; a store that keeps nothing it is
/// handed refuses the build, said (the coordinator's ruling of
/// 2026-12-27, points 2 to 4). Technique: fault injection -- a store
/// emptied under a kept manifest, and one that keeps nothing. Oracle:
/// the trees laid, the releases fetched again, and the refusal's words.
#[test]
fn a_file_the_store_lost_is_unpacked_again_and_the_same_laid() {
    let line = releases_of_the_line();
    // What `lay_into` asks of an image of no module tree.
    let asking = BTreeMap::new();
    let wanted = Wanted {
        asking: &asking,
        admitted: Admitted::Proprietary,
        microcode: true,
        audio: false,
    };
    let whole = Releases::default();
    let manifest = unpacked(&whole, &line).expect("unpacked");
    let first = taken(&whole, (&manifest, &line), &wanted)
        .expect("taken")
        .expect("all of it kept");
    // A store that holds nothing under the manifest: the lost file is
    // said, and the step unpacks again.
    let emptied = Releases {
        served: Some(copied(&manifest)),
        ..Releases::default()
    };
    assert!(
        taken(&emptied, (&manifest, &line), &wanted)
            .expect("taken")
            .is_none()
    );
    let mut image = Rootfs::new();
    let emptied = Fetching(emptied);
    let log = atomos_testkit::heard::listen();
    lay_into("network", &mut image, &emptied).expect("laid");
    assert!(
        log.heard().iter().any(|(_, line)| line.contains(
            "a file the firmware releases' manifest names is kept no longer: the releases are \
             unpacked again"
        )),
        "{:?}",
        log.heard()
    );
    assert_eq!(*emptied.0.fetched.lock().expect("the count"), line.len());
    assert!(first.exists(RECORD));
    for (path, entry) in first.entries() {
        assert_eq!(image.entries().get(path), Some(entry), "{path}");
    }
    // A store that keeps nothing: refused, said.
    let forgetting = Fetching(Forgetting(Releases::default()));
    let why = lay_into("network", &mut Rootfs::new(), &forgetting).expect_err("refused");
    assert!(
        why.contains("a file it kept is not given back by its hash"),
        "{why}"
    );
}

/// Requirement: under a manifest kept, each fault of what the store and
/// the manifest give -- linux-firmware's catalogue, a file it selects,
/// a text of its licence lost; the catalogue or a selected file not
/// noted; an entry in no form the manifest writes; a catalogue the
/// store gives that does not read -- is either a file lost, which the
/// step unpacks again for, or refuses the build, said; never a tree
/// laid in part (the coordinator's ruling of 2026-12-27, points 2 to
/// 4). Technique: fault injection, one fault a run. Oracle: the
/// answer of each, and the refusal's words.
#[test]
fn each_fault_of_a_kept_manifest_is_a_file_lost_or_said() {
    let line = releases_of_the_line();
    let asking: BTreeMap<Name, Vec<String>> =
        [(Name::new("e1000e"), vec!["e1000e/b.bin".to_owned()])].into();
    let wanted = Wanted {
        asking: &asking,
        admitted: Admitted::Proprietary,
        microcode: false,
        audio: false,
    };
    let whole = Releases::default();
    let manifest = unpacked(&whole, &line).expect("unpacked");
    let store = || whole.kept.lock().expect("the store").clone();
    let sha256 = atomos_cryptography::digest::content;
    let without = |bytes: &[u8]| {
        let mut kept = store();
        kept.remove(&sha256(bytes)).expect("kept");
        Releases {
            kept: Mutex::new(kept),
            ..Releases::default()
        }
    };
    // Lost: the catalogue, a file it selects, a text of its licence.
    for lost in [WHENCE.as_bytes(), b"a", b"terms"] {
        let taken = taken(&without(lost), (&manifest, &line), &wanted).expect("taken");
        assert!(taken.is_none(), "{}", String::from_utf8_lossy(lost));
    }
    // Refused: what the manifest notes, or the store gives, is not what
    // keeping it writes.
    let all = Releases {
        kept: Mutex::new(store()),
        ..Releases::default()
    };
    let removed = |path: &str| {
        let mut changed = copied(&manifest);
        changed.remove(path).expect("removed");
        changed
    };
    let written = |path: &str, bytes: &[u8]| {
        let mut changed = copied(&manifest);
        changed.write(path, bytes, 0o644).expect("written");
        changed
    };
    let unreadable = b"File: /etc/passwd\n";
    keep(&all.kept, &sha256(unreadable), unreadable);
    let cases = [
        (
            removed("/linux-firmware/WHENCE"),
            "the firmware releases' manifest notes no WHENCE of linux-firmware",
        ),
        (
            removed("/linux-firmware/e1000e/a.bin"),
            "linux-firmware lists e1000e/a.bin in its WHENCE, and the firmware releases' \
             manifest does not note it",
        ),
        (
            written("/linux-firmware/WHENCE", b"no form"),
            "the firmware releases' manifest notes /linux-firmware/WHENCE in no form it is \
             written in",
        ),
        (
            written(
                "/linux-firmware/WHENCE",
                &Held::of(unreadable, "").written(),
            ),
            "linux-firmware's WHENCE: ",
        ),
    ];
    for (changed, expected) in cases {
        let refused = taken(&all, (&changed, &line), &wanted).expect_err(expected);
        let said = atomos_error::said(&refused);
        assert!(said.contains(expected), "{expected}: {said}");
    }
}

/// Requirement: a store that keeps no file by its hash refuses the
/// unpacking, said -- linux-firmware's, whose files its keepers keep
/// while the archive is read on, as each directory release's -- and no
/// manifest is made that names a file kept nowhere (the coordinator's
/// ruling of 2026-12-27, point 3). Technique: fault injection, a
/// facility of the trait's defaults. Oracle: the refusal's words.
#[test]
fn a_store_that_keeps_no_file_refuses_the_unpacking_said() {
    let unkeeping = Unkeeping(Releases::default());
    let line = releases_of_the_line();
    let linux_firmware = line
        .iter()
        .find(|release| release.name.as_str() == LINUX_FIRMWARE)
        .expect("linux-firmware");
    let archive = unkeeping
        .source(
            &linux_firmware.source,
            (linux_firmware.tag.as_str(), &linux_firmware.released),
        )
        .expect("fetched");
    let refusals = [
        whence_kept(&unkeeping, (linux_firmware, &archive), &mut Rootfs::new()),
        unpacked(&unkeeping, &line).map(|_| ()),
    ];
    for refused in refusals {
        let said = atomos_error::said(&refused.expect_err("refused"));
        assert!(
            said.contains(
                "keeping a firmware file by its hash: this build keeps no file by its hash"
            ),
            "{said}"
        );
    }
}

/// Requirement: what two releases lay at one place -- a file where the
/// other laid a directory, a link where the other laid one -- refuses
/// the build, the place named; nothing is laid over another's (M24.15;
/// detect and warn, never repair). Technique: fault injection, a
/// catalogue that lists Intel's microcode's directory as a file of its
/// own, then as a link. Oracle: the refusal's words.
#[test]
fn what_two_releases_lay_at_one_place_refuses_the_build() {
    let asking: BTreeMap<Name, Vec<String>> =
        [(Name::new("colliding"), vec!["intel-ucode".to_owned()])].into();
    let wanted = Wanted {
        asking: &asking,
        admitted: Admitted::Proprietary,
        microcode: true,
        audio: false,
    };
    let cases = [
        (AS_A_FILE, "laying /usr/lib/firmware/intel-ucode"),
        (AS_A_LINK, "laying a firmware's link"),
    ];
    for (catalogue, expected) in cases {
        let releases = Releases {
            instead: Some((
                LINUX_FIRMWARE,
                vec![
                    ("WHENCE", catalogue.as_bytes()),
                    ("intel-ucode", b"a file"),
                    ("x.bin", b"x"),
                    ("LICENSES/GPL-2", b"gpl"),
                ],
            )),
            ..Releases::default()
        };
        let refused = laid(&releases, &releases_of_the_line(), &wanted).expect_err(expected);
        let said = atomos_error::said(&refused);
        assert!(said.contains(expected), "{expected}: {said}");
    }
}

/// A catalogue that lists a file where Intel's microcode lays its
/// directory.
const AS_A_FILE: &str = "Driver: colliding - a device\n\n\
    File: intel-ucode\n\
    Licence: GPLv2. See GPL-2 for details.\n\
    SPDX-License-Identifier: GPL-2.0-only\n";

/// A catalogue that lists a link where Intel's microcode lays its
/// directory.
const AS_A_LINK: &str = "Driver: colliding - a device\n\n\
    File: x.bin\n\
    Link: intel-ucode -> x.bin\n\
    Licence: GPLv2. See GPL-2 for details.\n\
    SPDX-License-Identifier: GPL-2.0-only\n";

/// A build facility of the trait's defaults where files are kept by
/// their hashes: it keeps none.
struct Unkeeping(Releases);

impl Facility for Unkeeping {
    fn packages(
        &self,
        names: &[String],
    ) -> Result<Vec<atomos_modulekit::facility::Package>, Refusal> {
        self.0.packages(names)
    }

    fn kept_environment(
        &self,
        environment: (&[String], &[(atomos_modulekit::module::ModuleId, [u8; 32])]),
        lay: &atomos_modulekit::facility::Lay<'_>,
    ) -> Result<(Rootfs, Made), Error> {
        self.0.kept_environment(environment, lay)
    }

    fn source(&self, source: &Source, given: (&str, &Moment)) -> Result<Vec<u8>, Refusal> {
        self.0.source(source, given)
    }

    fn recipe(
        &self,
        recipe: (&str, &[u8; 32]),
        build: &mut dyn FnMut() -> Result<Rootfs, Error>,
    ) -> Result<(Rootfs, Made), Error> {
        self.0.recipe(recipe, build)
    }

    fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.0.sign_module(module)
    }

    fn environment(&self) -> &dyn atomos_modulekit::sandbox::Sandbox {
        unreachable!("nothing is built in an environment")
    }
}

/// A build facility whose store keeps nothing it is handed.
struct Forgetting(Releases);

impl Facility for Forgetting {
    fn packages(
        &self,
        names: &[String],
    ) -> Result<Vec<atomos_modulekit::facility::Package>, Refusal> {
        self.0.packages(names)
    }

    fn kept_environment(
        &self,
        environment: (&[String], &[(atomos_modulekit::module::ModuleId, [u8; 32])]),
        lay: &atomos_modulekit::facility::Lay<'_>,
    ) -> Result<(Rootfs, Made), Error> {
        self.0.kept_environment(environment, lay)
    }

    fn source(&self, source: &Source, given: (&str, &Moment)) -> Result<Vec<u8>, Refusal> {
        self.0.source(source, given)
    }

    fn recipe(
        &self,
        recipe: (&str, &[u8; 32]),
        build: &mut dyn FnMut() -> Result<Rootfs, Error>,
    ) -> Result<(Rootfs, Made), Error> {
        self.0.recipe(recipe, build)
    }

    fn keep_file(&self, _: &[u8; 32], _: &[u8]) -> Result<(), Refusal> {
        Ok(())
    }

    fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.0.sign_module(module)
    }

    fn environment(&self) -> &dyn atomos_modulekit::sandbox::Sandbox {
        unreachable!("nothing is built in an environment")
    }
}

/// What `releases` lay for e1000e's `b.bin`, with the consent, the
/// microcode and the audio -- or why they refuse, said whole.
fn laid_from(releases: &Releases) -> Result<Rootfs, String> {
    let asking: BTreeMap<Name, Vec<String>> =
        [(Name::new("e1000e"), vec!["e1000e/b.bin".to_owned()])].into();
    let wanted = Wanted {
        asking: &asking,
        admitted: Admitted::Proprietary,
        microcode: true,
        audio: true,
    };
    laid(releases, &releases_of_the_line(), &wanted).map_err(|error| atomos_error::said(&error))
}

/// Requirement: under a consent that takes nothing proprietary, a file
/// a driver asks for whose licence is not known to be free refuses the
/// build, the release and the path named, where a vendor's own terms
/// are withheld (decision 0118; the coordinator's ruling (c) on
/// kernelfirmware2's fold). Technique: error guessing, `NOASSERTION`
/// where linux-firmware writes an identifier. Oracle: the rule's words.
#[test]
fn a_file_not_known_to_be_free_refuses_a_build_that_takes_nothing_proprietary() {
    const UNASSERTED: &str = "Driver: e1000e - Intel network\n\n\
        File: e1000e/a.bin\n\
        Link: e1000e/b.bin -> a.bin\n\
        Licence: Unknown.\n\
        SPDX-License-Identifier: NOASSERTION\n";
    let releases = linux_firmware(vec![
        ("WHENCE", UNASSERTED.as_bytes()),
        ("e1000e/a.bin", b"a"),
    ]);
    let asking: BTreeMap<Name, Vec<String>> =
        [(Name::new("e1000e"), vec!["e1000e/b.bin".to_owned()])].into();
    let wanted = Wanted {
        asking: &asking,
        admitted: Admitted::Free,
        microcode: false,
        audio: false,
    };
    let why = laid(&releases, &releases_of_the_line(), &wanted)
        .map(drop)
        .map_err(|error| atomos_error::said(&error))
        .expect_err("refused");
    assert!(
        why.contains(
            "linux-firmware: e1000e/a.bin, which a driver of the image asks for, is not \
             taken: its licence NOASSERTION is not known to be free"
        ),
        "{why}"
    );
}

/// The base line's finished releases.
fn releases_of_the_line() -> Vec<Finished> {
    releases().expect("the line")
}

/// Requirement: under a consent that takes nothing proprietary, a
/// finished release is taken by its one licence where it is free, left
/// out, said, where it is its vendor's own terms, and refuses the build,
/// named, where its licence is not known to be free or does not read
/// (decision 0118; the coordinator's ruling (c) on kernelfirmware2's
/// fold). Technique: equivalence partitioning of the verdicts, each
/// kind of identifier `NOASSERTION`, `NONE`, an unknown one and a form
/// the reader of `WHENCE` does not read. Oracle: the rule's words.
#[test]
fn a_release_is_taken_free_left_out_proprietary_and_refused_not_known_to_be_free() {
    use atomos_recipe::finished::Licensing;

    let line = releases_of_the_line();
    let named = |name: &str| {
        line.iter()
            .find(|release| release.name.as_str() == name)
            .cloned()
            .expect("a release of the line")
    };
    let microcode = named(INTEL_MICROCODE);
    let with = |expression: &str| {
        let mut release = microcode.clone();
        let Licensing::Expression(licensed) = &mut release.licence else {
            panic!("the microcode's one licence");
        };
        licensed.expression = atomos_recipe::value::Licence::try_from(expression.to_owned())
            .expect("an SPDX expression");
        release
    };
    let admits = |admitted, release: &Finished| {
        super::admits(admitted, release).map_err(|error| atomos_error::said(&error))
    };
    assert_eq!(
        admits(Admitted::Proprietary, &with("NOASSERTION")),
        Ok(true)
    );
    assert_eq!(
        admits(Admitted::Free, &with("LicenseRef-x OR MIT")),
        Ok(true)
    );
    assert_eq!(admits(Admitted::Free, &microcode), Ok(false));
    let mut catalogued = microcode.clone();
    catalogued.licence = named(LINUX_FIRMWARE).licence;
    assert_eq!(admits(Admitted::Free, &catalogued), Ok(false));
    for (expression, said) in [
        (
            "NOASSERTION",
            "NOASSERTION is not known to be free: NOASSERTION is none",
        ),
        ("NONE", "NONE is not known to be free"),
        (
            "GPL-2.0-only AND Unheard-1.0",
            "Unheard-1.0 is none of the free licences",
        ),
        ("(MIT)", "\"(MIT)\" is no SPDX expression atomos reads"),
    ] {
        let why = admits(Admitted::Free, &with(expression)).expect_err("refused");
        assert!(
            why.contains("intel-microcode: its licence ") && why.contains(said),
            "{why}"
        );
    }
}

/// linux-firmware's release holding `members` instead of its own.
fn linux_firmware(members: Members) -> Releases {
    Releases {
        instead: Some((LINUX_FIRMWARE, members)),
        ..Releases::default()
    }
}

/// A catalogue that lists a link below one of its files.
const LINK_UNDER_A_FILE: &str = "Driver: x - a device\n\n\
    File: x.bin\n\
    Link: x.bin/y -> ../x.bin\n\
    Licence: GPLv2. See GPL-2 for details.\n\
    SPDX-License-Identifier: GPL-2.0-only\n";

/// linux-firmware's own members, its catalogue and one file, and `more`.
fn whole(more: &[(&'static str, &'static [u8])]) -> Members {
    let mut members: Members = vec![
        ("WHENCE", WHENCE.as_bytes()),
        ("amd-ucode/microcode_amd_fam19h.bin", b"amd"),
    ];
    members.extend_from_slice(more);
    members
}

/// Requirement: a release that is not what its project says -- not
/// fetched, its tar broken, its catalogue missing or unreadable, a file
/// or a text the catalogue names not in it, a member of a kind it does
/// not lay, a link to what it leaves out, a directory it lays not in it
/// -- refuses the build, saying which (M24.15; detect and warn, never
/// repair). Technique: fault injection, one fault a release. Oracle:
/// the refusal's words.
#[test]
fn a_release_that_is_not_what_its_project_says_refuses_the_build() {
    const LICENCES: [(&str, &[u8]); 3] = [
        ("LICENSES/LICENCE.e1000e", b"terms"),
        ("LICENSES/GPL-2", b"gpl"),
        ("LICENSES/LICENSE.amd-ucode", b"amd's terms"),
    ];
    let cases: Vec<(Releases, &str)> = vec![
        (
            Releases {
                offline: true,
                ..Releases::default()
            },
            "off line",
        ),
        (
            linux_firmware(vec![("e1000e/a.bin", b"<CUT>"), ("WHENCE", b"")]),
            "linux-firmware: ",
        ),
        (linux_firmware(vec![("WHENCE", b"<CUT>")]), "WHENCE: "),
        (
            linux_firmware(vec![("WHENCE", b"File: /etc/passwd\n")]),
            "linux-firmware-20261124/WHENCE: ",
        ),
        (
            linux_firmware(vec![]),
            "holds no linux-firmware-20261124/WHENCE",
        ),
        (
            linux_firmware(whole(&[("e1000e/a.bin", b"link:other.bin")])),
            "is no regular file of the release",
        ),
        (
            linux_firmware(whole(&[("e1000e/a.bin", b"<CUT>")])),
            "linux-firmware: ",
        ),
        (
            linux_firmware(whole(&LICENCES)),
            "lists e1000e/a.bin in its WHENCE, and its tar does not hold it",
        ),
        (
            linux_firmware(whole(&[
                ("/elsewhere", b"beside the release"),
                ("e1000e/a.bin", b"a"),
                ("e1000e/free.bin", b"free"),
                ("other.bin", b"other"),
            ])),
            "names LICENSES/GPL-2 as the text of a licence",
        ),
        (
            sof(
                "",
                &[
                    ("sof/community/x.ri", b"x"),
                    ("sof/x.ri", b"link:community/x.ri"),
                ],
            ),
            "reaches nothing laid of its release",
        ),
        (
            sof(
                "",
                &[
                    ("sof/d", b"dir:"),
                    ("sof/h.ri", b"hard:sof-bin-2026.09.2/sof/sof-tgl.ri"),
                ],
            ),
            "which lays files and links alone",
        ),
        (sof("", &[("sof/x.ri", b"<CUT>")]), "sof-bin: "),
        (sof("sof-tplg", &[]), "holds no sof-tplg, which it lays"),
        (
            sof("Notice.NXP", &[]),
            "holds 2 of the 3 texts of its licence",
        ),
        (
            sof("", &[("sof/a/b.ri", b"b"), ("sof/a", b"a")]),
            "noting /sof-bin/sof/a in the firmware releases' manifest",
        ),
        (
            sof("", &[("sof/a/b.ri", b"b"), ("sof/a", b"link:b.ri")]),
            "noting /sof-bin/sof/a in the firmware releases' manifest",
        ),
        (
            linux_firmware(vec![
                ("WHENCE", LINK_UNDER_A_FILE.as_bytes()),
                ("x.bin", b"x"),
            ]),
            "noting /linux-firmware/x.bin/y in the firmware releases' manifest",
        ),
        (linux_firmware(vec![("<GARBAGE>", b"")]), "linux-firmware: "),
        (sof("", &[("<GARBAGE>", b"")]), "sof-bin: "),
    ];
    for (releases, expected) in cases {
        let why = laid_from(&releases).expect_err(expected);
        assert!(why.contains(expected), "{expected}: {why}");
    }
}

/// Requirement: a member that climbs or is absolute, or a link that is
/// absolute or leaves the release's directory, resolved from its own
/// place, refuses the release whole, the member named -- whether the
/// step would lay it or not (the coordinator's ruling (b) on
/// kernelfirmware2's fold; M24.15). Technique: fault injection, one
/// member a release. Oracle: the refusal's words.
#[test]
fn a_release_whose_tar_reaches_outside_its_directory_is_refused_whole() {
    let cases: Vec<(Releases, &str)> = vec![
        (
            linux_firmware(whole(&[("/../outside.bin", b"x")])),
            "linux-firmware: its tar holds \"../outside.bin\", a name that is absolute or has \
             an empty, `.` or `..` part: the release is refused whole",
        ),
        (
            linux_firmware(whole(&[("//etc/outside.bin", b"x")])),
            "its tar holds \"/etc/outside.bin\", a name that is absolute",
        ),
        (
            linux_firmware(whole(&[("e1000e/../../outside.bin", b"x")])),
            "its tar holds \"linux-firmware-20261124/e1000e/../../outside.bin\", a name",
        ),
        (
            linux_firmware(whole(&[("e1000e/out.bin", b"link:../../outside.bin")])),
            "\"linux-firmware-20261124/e1000e/out.bin\", a link to \"../../outside.bin\", which \
             is absolute or leaves the release's directory",
        ),
        (
            sof("", &[("sof/shadow.ri", b"link:/etc/shadow")]),
            "sof-bin: its tar holds \"sof-bin-2026.09.2/sof/shadow.ri\", a link to \
             \"/etc/shadow\", which is absolute",
        ),
        (
            sof("", &[("sof/up.ri", b"link:../../sof-tgl.ri")]),
            "a link to \"../../sof-tgl.ri\", which is absolute or leaves the release's directory",
        ),
    ];
    for (releases, expected) in cases {
        let why = laid_from(&releases).expect_err(expected);
        assert!(why.contains(expected), "{expected}: {why}");
    }
}

/// A sandbox whose build facility is `0`.
struct Fetching<F>(F);

impl<F: Facility + Sync> atomos_modulekit::sandbox::Sandbox for Fetching<F> {
    fn run(&self, _: &mut Rootfs, _: &atomos_modulekit::sandbox::Grant) -> Result<(), Refusal> {
        Ok(())
    }

    fn facility(&self) -> Option<&dyn Facility> {
        Some(&self.0)
    }
}

/// The kernel's step laying the firmware `families` ask for, with the
/// consent and the microcode, into `image`, by `sandbox`.
fn lay_into(
    families: &str,
    image: &mut Rootfs,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> Result<(), String> {
    let mut step = atomos_modulekit::step::Step::new(
        super::ID,
        super::SUMMARY,
        atomos_modulekit::limit::Limit::minutes(1),
    );
    for (key, value) in [
        (FAMILIES, families),
        (ADMITTED, PROPRIETARY),
        (MICROCODE, TAKEN),
    ] {
        step.inputs.insert(key.to_owned(), value.to_owned());
    }
    let sources = atomos_modulekit::sources::Sources::new("/nonexistent");
    let written = atomos_modulekit::written::Written::default();
    super::lay(
        &step,
        &mut atomos_modulekit::build::Build {
            image,
            sources: &sources,
            sandbox,
            written: &written,
        },
    )
    .map_err(|error| atomos_error::said(&error))
}

/// Requirement: the step lays what it builds into the image, leaves a
/// directory the image has as it is, and refuses a family the planner
/// makes none of, a build without a facility to fetch by, and an image
/// whose firmware directory is a link (M24.15). Technique: equivalence
/// partitioning over the step's inputs and the image. Oracle: the
/// record laid, and each refusal's words.
#[test]
fn the_step_lays_its_result_into_the_image_and_refuses_what_it_cannot() {
    let mut image = Rootfs::new();
    image
        .write("/usr/lib/os-release", b"ID=atomos\n", 0o644)
        .expect("a file");
    lay_into(
        "network storage",
        &mut image,
        &Fetching(Releases::default()),
    )
    .expect("laid");
    let record = String::from_utf8_lossy(image.read(RECORD).expect("the record")).into_owned();
    assert!(
        record.contains("  /usr/lib/firmware/amd-ucode/microcode_amd_fam19h.bin\n"),
        "{record}"
    );
    assert!(image.read("/usr/lib/os-release").is_some());

    let refused = |families: &str,
                   image: &mut Rootfs,
                   sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
                   expected: &str| {
        let why = lay_into(families, image, sandbox).expect_err(expected);
        assert!(why.contains(expected), "{expected}: {why}");
    };
    let fetching = Fetching(Releases::default());
    refused(
        "bogus",
        &mut Rootfs::new(),
        &fetching,
        "\"bogus\" is no family of devices",
    );
    refused(
        "network",
        &mut Rootfs::new(),
        &atomos_modulekit::sandbox::Refusing,
        "gives no build facility",
    );
    let mut linked = Rootfs::new();
    linked
        .link("/usr/lib/firmware", "/srv/firmware")
        .expect("a link");
    refused("network", &mut linked, &fetching, "laying the firmware");
    let offline = Fetching(Releases {
        offline: true,
        ..Releases::default()
    });
    // A release that could not be had is named -- the first the step
    // fetches, Intel's microcode, the first of the line's releases by
    // name: the manifest is unpacked from every one, whatever the
    // consent -- and so is why.
    for expected in ["kernel: fetching intel-microcode", "off line"] {
        refused("network", &mut Rootfs::new(), &offline, expected);
    }

    // A kernel whose network driver asks for its file: laid, from the
    // one manifest every machine asks for.
    let mut machine = tree_of(vec![
        (
            "modules.dep",
            b"kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko:\n".to_vec(),
        ),
        (
            "kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko",
            atomos_testkit::kernel_module::object(&["name=e1000e", "firmware=e1000e/b.bin"]),
        ),
    ]);
    lay_into("network", &mut machine, &fetching).expect("laid");
    assert!(machine.read("/usr/lib/firmware/e1000e/a.bin").is_some());
}

/// A build facility that answers nothing, and notes the key of each
/// recipe asked of it.
#[derive(Default)]
struct Asked(Mutex<Vec<[u8; 32]>>);

impl Facility for Asked {
    fn packages(&self, _: &[String]) -> Result<Vec<atomos_modulekit::facility::Package>, Refusal> {
        Err(Refusal("no index".to_owned()))
    }

    fn kept_environment(
        &self,
        _: (&[String], &[(atomos_modulekit::module::ModuleId, [u8; 32])]),
        _: &atomos_modulekit::facility::Lay<'_>,
    ) -> Result<(Rootfs, Made), Error> {
        Err(Error::sandboxed(
            super::ID,
            "laying an environment",
            Refusal("none".to_owned()),
        ))
    }

    fn source(&self, _: &Source, _: (&str, &Moment)) -> Result<Vec<u8>, Refusal> {
        Err(Refusal("nothing fetched".to_owned()))
    }

    fn recipe(
        &self,
        (_, key): (&str, &[u8; 32]),
        _: &mut dyn FnMut() -> Result<Rootfs, Error>,
    ) -> Result<(Rootfs, Made), Error> {
        self.0.lock().expect("the keys").push(*key);
        Err(Error::sandboxed(
            super::ID,
            "asking",
            Refusal("noted".to_owned()),
        ))
    }

    fn sign_module(&self, _: &[u8]) -> Result<Vec<u8>, Refusal> {
        Err(Refusal("no key".to_owned()))
    }

    fn environment(&self) -> &dyn atomos_modulekit::sandbox::Sandbox {
        unreachable!("nothing is built in an environment")
    }
}

/// The key of the firmware's recipe the kernel's step of `inputs` asks
/// for, on an image of no module tree.
fn asked_by(inputs: &[(&str, &str)]) -> [u8; 32] {
    let mut step = atomos_modulekit::step::Step::new(
        super::ID,
        super::SUMMARY,
        atomos_modulekit::limit::Limit::minutes(1),
    );
    for (key, value) in inputs {
        step.inputs.insert((*key).to_owned(), (*value).to_owned());
    }
    let asking = Fetching(Asked::default());
    let sources = atomos_modulekit::sources::Sources::new("/nonexistent");
    let written = atomos_modulekit::written::Written::default();
    let noted = super::lay(
        &step,
        &mut atomos_modulekit::build::Build {
            image: &mut Rootfs::new(),
            sources: &sources,
            sandbox: &asking,
            written: &written,
        },
    );
    assert!(noted.is_err(), "the facility answers nothing");
    let keys = asking.0.0.lock().expect("the keys").clone();
    assert_eq!(keys.len(), 1, "one recipe asked");
    keys.first().copied().expect("one key")
}

/// Requirement: whatever a machine's step says -- its families, the
/// consent, the microcode -- it asks for the one firmware recipe, kept
/// under the base line's releases and the module's epoch alone, never a
/// machine's device mix: so that the warming of the recipes, from the
/// example projects' machines, makes the recipe every machine a test
/// builds asks for (QA's look 176535a262: pairwise v3 asked for a
/// recipe no example's build made; the coordinator's ruling of
/// 2026-12-27, point 2). Every configuration there is, against the
/// examples', is `tests/kernel.rs`'s. Technique: exhaustive over the
/// step's inputs -- every set of families, either consent, with the
/// microcode or without. Oracle: the keys the step asks the build
/// facility for, one.
#[test]
fn every_input_of_the_step_asks_for_the_one_recipe() {
    let releases = super::releases()
        .expect("the line")
        .iter()
        .map(super::said_of)
        .collect::<Vec<_>>()
        .join(", ");
    let all = atomos_kernel_firmware::families::ALL;
    let mut asked = std::collections::BTreeSet::new();
    for chosen in 0..(1_u32 << all.len()) {
        let words: Vec<&str> = all
            .iter()
            .enumerate()
            .filter(|(at, _)| chosen & (1 << at) != 0)
            .map(|(_, family)| family.word())
            .collect();
        for (admitted, microcode) in [
            (PROPRIETARY, TAKEN),
            (PROPRIETARY, super::LEFT_OUT),
            (super::FREE, super::LEFT_OUT),
        ] {
            asked.insert(asked_by(&[
                (FAMILIES, &words.join(" ")),
                (ADMITTED, admitted),
                (MICROCODE, microcode),
                (super::RELEASES, &releases),
            ]));
        }
    }
    assert_eq!(asked.len(), 1);
}

/// Requirement: a base line whose finished releases cannot be read
/// refuses the build, saying why. Technique: error guessing. Oracle:
/// the recipe reader's refusal, said whole.
#[test]
fn a_line_whose_releases_cannot_be_read_says_why() {
    let error = atomos_recipe::finished::read("x", "nonsense").expect_err("no release");
    let said = atomos_error::said(&super::unread(&error));
    assert!(
        said.contains("the base line's finished releases: "),
        "{said}"
    );
}

/// The base line's releases as their pins name them, each read from
/// `directory` by its file's name and held to its pinned size and
/// SHA-256: what the build facility hands the step once it has checked
/// each release's own word (`atomos_engine::facility`); and a store of
/// files by their hashes on the disk, `kept`, a file each, as the
/// build's blob store keeps them -- so that the harness's peak memory
/// is the step's, not a store's in memory.
struct Pinned {
    directory: std::path::PathBuf,
    kept: tempfile::TempDir,
}

impl Facility for Pinned {
    fn packages(&self, _: &[String]) -> Result<Vec<atomos_modulekit::facility::Package>, Refusal> {
        Err(Refusal("no index".to_owned()))
    }

    fn kept_environment(
        &self,
        _: (&[String], &[(atomos_modulekit::module::ModuleId, [u8; 32])]),
        _: &atomos_modulekit::facility::Lay<'_>,
    ) -> Result<(Rootfs, Made), Error> {
        Err(Error::sandboxed(
            super::ID,
            "laying an environment",
            Refusal("none".to_owned()),
        ))
    }

    fn source(&self, source: &Source, _: (&str, &Moment)) -> Result<Vec<u8>, Refusal> {
        let url = source.url.to_string();
        let name = url.rsplit('/').next().unwrap_or_default();
        let bytes = std::fs::read(self.directory.join(name))
            .map_err(|error| Refusal(format!("{name}: {}", atomos_error::said(&error))))?;
        let laid = atomos_recipe::source::Pin::File {
            sha256: atomos_recipe::value::Sha256::of(&bytes),
            size: bytes.len() as u64,
        };
        if source.pin != laid {
            return Err(Refusal(format!("{name} is not the file its pin names")));
        }
        Ok(bytes)
    }

    fn recipe(
        &self,
        _: (&str, &[u8; 32]),
        build: &mut dyn FnMut() -> Result<Rootfs, Error>,
    ) -> Result<(Rootfs, Made), Error> {
        build().map(|built| (built, Made::Built))
    }

    fn keep_file(&self, sha256: &[u8; 32], bytes: &[u8]) -> Result<(), Refusal> {
        std::fs::write(
            self.kept.path().join(atomos_hexadecimal::encode(sha256)),
            bytes,
        )
        .map_err(|error| Refusal(atomos_error::said(&error)))
    }

    fn file(&self, sha256: &[u8; 32], size: u64) -> Option<Vec<u8>> {
        std::fs::read(self.kept.path().join(atomos_hexadecimal::encode(sha256)))
            .ok()
            .filter(|bytes| bytes.len() as u64 == size)
    }

    fn sign_module(&self, _: &[u8]) -> Result<Vec<u8>, Refusal> {
        Err(Refusal("no key".to_owned()))
    }

    fn environment(&self) -> &dyn atomos_modulekit::sandbox::Sandbox {
        unreachable!("nothing is built in an environment")
    }
}

/// Every file below `directory` of the host, written into `image`
/// under `at`.
fn loaded(image: &mut Rootfs, directory: &std::path::Path, at: &str) {
    for entry in std::fs::read_dir(directory).expect("a directory") {
        let entry = entry.expect("an entry");
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let kind = entry.file_type().expect("its kind");
        if kind.is_dir() {
            loaded(image, &path, &format!("{at}/{name}"));
        } else if kind.is_file() {
            image
                .write(
                    &format!("{at}/{name}"),
                    &std::fs::read(&path).expect("a file"),
                    0o644,
                )
                .expect("written");
        }
    }
}

/// A path's environment variable, read.
fn given(variable: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(
        std::env::var_os(variable).unwrap_or_else(|| panic!("{variable} is not set")),
    )
}

/// Requirement: the step lays the base line's pinned releases whole for
/// every family a real machine can take, with every licence text their
/// catalogue names and a record that names every file it laid with its
/// bytes, every line of it laid -- under either consent (M24.15; review
/// finding 4: the step had been run on archives of a few members
/// alone). Technique: measurement over the real releases and a real
/// kernel's module tree, on a build VM. Oracle: the record against the
/// tree laid, file by file; what it prints -- counts, sizes, time and
/// the peak resident size -- is read and recorded (measurement 0365).
#[test]
#[ignore = "a measurement: run it with --ignored when a kernel or a release of the base line is taken"]
fn the_pinned_releases_lay_every_family_whole() {
    let modules = given("ATOMOS_FIRMWARE_MODULES");
    let version = modules
        .file_name()
        .expect("the kernel's release")
        .to_string_lossy()
        .into_owned();
    let mut image = Rootfs::new();
    loaded(&mut image, &modules, &format!("/usr/lib/modules/{version}"));
    let asking = asked(&image, &atomos_kernel_firmware::families::ALL).expect("asked");
    let pinned = Pinned {
        directory: given("ATOMOS_FIRMWARE_RELEASES"),
        kept: tempfile::tempdir().expect("a store of the harness's own"),
    };
    let line = releases_of_the_line();
    let started = std::time::Instant::now();
    let manifest =
        unpacked(&pinned, &line).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let status = |field: &str| {
        std::fs::read_to_string("/proc/self/status")
            .expect("its status")
            .lines()
            .find(|line| line.starts_with(field))
            .map_or_else(|| format!("{field} unknown"), str::to_owned)
    };
    println!(
        "unpacked once: {} entries in the manifest, {} files kept, {:.1} s, {}",
        manifest.entries().len(),
        std::fs::read_dir(pinned.kept.path())
            .expect("the store")
            .count(),
        started.elapsed().as_secs_f64(),
        status("VmHWM:")
    );
    // The peak from here on is a build's that finds the manifest kept:
    // Linux sets it back to the resident size now (proc(5),
    // `clear_refs`, 5).
    std::fs::write("/proc/self/clear_refs", "5").expect("the peak set back");
    for (admitted, microcode) in [(Admitted::Proprietary, true), (Admitted::Free, false)] {
        let started = std::time::Instant::now();
        let wanted = Wanted {
            asking: &asking,
            admitted,
            microcode,
            audio: true,
        };
        let tree = taken(&pinned, (&manifest, &line), &wanted)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .expect("every file kept");
        let took = started.elapsed();
        let record: BTreeMap<String, String> =
            String::from_utf8_lossy(tree.read(RECORD).expect("the record"))
                .lines()
                .map(|line| {
                    let (sha256, path) = line.split_once("  ").expect("a sha256sum line");
                    (path.to_owned(), sha256.to_owned())
                })
                .collect();
        let (mut files, mut links, mut bytes) = (0, 0, 0);
        for (path, entry) in tree.entries() {
            let path = format!("/{path}");
            match &entry.content {
                Content::File(contents) => {
                    files += 1;
                    bytes += contents.len();
                    if path != RECORD {
                        assert_eq!(
                            record.get(&path),
                            Some(&atomos_hexadecimal::encode(
                                atomos_cryptography::digest::content(contents)
                            )),
                            "{path}"
                        );
                    }
                }
                Content::Symlink(_) => links += 1,
                _ => {}
            }
        }
        for path in record.keys() {
            assert!(tree.exists(path), "{path} is recorded and not laid");
        }
        println!(
            "{admitted:?}, microcode {microcode}, taken from the store: modules {}, files \
             {files}, links {links}, {} KiB, record lines {}, {:.1} s",
            asking.len(),
            bytes >> 10,
            record.len(),
            took.as_secs_f64()
        );
    }
    println!(
        "peak resident size while taken from the store: {}",
        status("VmHWM:")
    );
}

/// Requirement: the step lays each finished release it knows by its
/// name, and refuses one it does not, so that a fourth release on the
/// base line is never laid with the audio unasked (review finding 8).
/// Technique: error guessing -- sof-bin's release under another name.
/// Oracle: the refusal's words.
#[test]
fn a_release_the_step_does_not_know_refuses_the_build() {
    let mut line = releases_of_the_line();
    let mut unknown = line
        .iter()
        .find(|release| release.name.as_str() == SOF_BIN)
        .expect("sof-bin")
        .clone();
    unknown.name = atomos_recipe::value::Name::try_from("sof-other".to_owned()).expect("a name");
    line.push(unknown);
    let asking = BTreeMap::new();
    let wanted = Wanted {
        asking: &asking,
        admitted: Admitted::Proprietary,
        microcode: false,
        audio: false,
    };
    let why = laid(&Releases::default(), &line, &wanted)
        .map(|_| ())
        .map_err(|error| atomos_error::said(&error))
        .expect_err("refused");
    assert!(
        why.contains("the base line names the finished release sof-other"),
        "{why}"
    );
}

/// An image whose kernel's module tree holds `files`, each a path below
/// the release's directory and its bytes.
fn tree_of(files: Vec<(&str, Vec<u8>)>) -> Rootfs {
    let mut image = Rootfs::new();
    for (path, bytes) in files {
        image
            .write(
                &format!("/usr/lib/modules/6.12.0-amd64/{path}"),
                &bytes,
                0o644,
            )
            .expect("a file");
    }
    image
}

/// `bytes`, compressed as Debian's kernel compresses its modules.
fn xz(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write as _;

    let mut encoder = atomos_archive_encoder::Encoder::new(
        atomos_archive_encoder::Encoding::Xz(atomos_archive_methods::Xz::preset(6)),
        Vec::new(),
    )
    .expect("an encoder");
    encoder.write_all(bytes).expect("compressed");
    encoder.finish().expect("compressed")
}

/// Requirement: the firmware asked for is each carried module's own,
/// read from its `.modinfo`, compressed or not, by `modules.dep`'s
/// closure; a module tree without `modules.dep`, or a module that
/// cannot be read, refuses the build (M24.15; the one modules.dep
/// reader, M15.71). Technique: equivalence partitioning, and fault
/// injection. Oracle: the objects' `.modinfo`, by hand.
#[test]
fn the_firmware_asked_is_each_carried_module_s_own() {
    use atomos_testkit::kernel_module::object;

    let e1000e = "kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko.xz";
    let r8169 = "kernel/drivers/net/ethernet/realtek/r8169.ko";
    let image = tree_of(vec![
        ("modules.dep", format!("{e1000e}:\n{r8169}:\n").into_bytes()),
        (
            e1000e,
            xz(&object(&["name=e1000e", "firmware=e1000e/a.bin"])),
        ),
        (
            r8169,
            object(&["name=r8169", "firmware=rtl_nic/rtl8168h-2.fw"]),
        ),
    ]);
    let asking = asked(&image, &[Family::Network]).expect("asked");
    assert_eq!(
        asking,
        BTreeMap::from([
            (Name::new("e1000e"), vec!["e1000e/a.bin".to_owned()]),
            (Name::new("r8169"), vec!["rtl_nic/rtl8168h-2.fw".to_owned()]),
        ])
    );
    assert!(asked(&image, &[Family::Audio]).expect("asked").is_empty());

    let refused = |files: Vec<(&str, Vec<u8>)>, why: &str| {
        let error = asked(&tree_of(files), &[Family::Network]).expect_err(why);
        let said = atomos_error::said(&error);
        assert!(said.contains(why), "{why}: {said}");
    };
    refused(
        vec![(r8169, object(&["name=r8169"]))],
        "which depmod writes beside them",
    );
    refused(
        vec![("modules.dep", b"nothing of its form\n".to_vec())],
        "modules.dep: ",
    );
    refused(
        vec![("modules.dep", format!("{r8169}:\n").into_bytes())],
        "is a module that is no regular file",
    );
    refused(
        vec![
            ("modules.dep", format!("{e1000e}:\n").into_bytes()),
            (e1000e, b"\xfd7zXZ\0 and then nothing of xz's".to_vec()),
        ],
        "could not be decompressed",
    );
    refused(
        vec![
            ("modules.dep", format!("{r8169}:\n").into_bytes()),
            (r8169, b"no ELF".to_vec()),
        ],
        "r8169.ko: ",
    );
}

/// Requirement: the coordinator's ruling on kernelfirmware2 -- the licence
/// table is written by its one form (`finished::FILES`), and a row it
/// cannot hold refuses the build, named by the release and the row, and is
/// never written changed. Technique: error guessing -- a tab in a licence,
/// a line's end in a path, an empty licence -- beside a row it holds.
/// Oracle: the form's rule.
#[test]
fn a_row_the_licence_table_cannot_hold_refuses_the_build_by_its_path() {
    let line = releases_of_the_line();
    let release = line
        .iter()
        .find(|release| release.name.as_str() == LINUX_FIRMWARE)
        .expect("linux-firmware");
    let row = |path: &str, licence: &str| [(path.to_owned(), licence.to_owned())];
    let written = table(
        release,
        Admitted::Free,
        &row("/usr/lib/firmware/a.bin", "MIT"),
    )
    .expect("held");
    assert!(
        written.ends_with("\n/usr/lib/firmware/a.bin\tMIT\n"),
        "{written}"
    );
    for (path, licence) in [
        ("/usr/lib/firmware/a.bin", "MIT\tor so"),
        ("/usr/lib/firmware/a\nb.bin", "MIT"),
        ("/usr/lib/firmware/a.bin", ""),
    ] {
        let said = table(release, Admitted::Free, &row(path, licence))
            .expect_err("refused")
            .to_string();
        assert!(
            said.contains(&format!(
                "linux-firmware's licence table cannot hold the row of {path:?}, licence \
                 {licence:?}"
            )),
            "{said}"
        );
    }
}

/// Intel's release with `files` in place of its own, each a path below
/// its directory and its bytes, beside its licence.
fn intel(files: Vec<(&'static str, Vec<u8>)>) -> Releases {
    let mut members: Members = files
        .into_iter()
        .map(|(path, bytes)| (path, &*Vec::leak(bytes)))
        .collect();
    members.push(("license", b"intel's terms"));
    Releases {
        instead: Some((INTEL_MICROCODE, members)),
        ..Releases::default()
    }
}

/// The line's Intel release and kernel, as a refusal names them.
fn named_releases() -> (String, String) {
    let intel = releases_of_the_line()
        .into_iter()
        .find(|release| release.name.as_str() == INTEL_MICROCODE)
        .expect("Intel's microcode");
    (
        format!("intel-microcode {}", intel.version),
        format!("Linux {}", the_line_s_kernel().version),
    )
}

/// Requirement: M8.45 as decision 0416 is amended 2027-01-01 -- an image
/// whose Intel microcode the kernel the line builds would call old is
/// refused at the build, the processor, its platform, both revisions and
/// both releases named; one as new as the kernel's table, or newer, is
/// laid. Technique: equivalence partitioning over the revision of the
/// one update the kernel's table names, with its boundary; the breaker,
/// an update one below the table's entry. Oracle: `cpu_has_old_microcode()`,
/// Linux 7.3.10's arch/x86/kernel/cpu/common.c:1435-1466.
#[test]
fn microcode_older_than_the_kernel_accepts_refuses_the_build_by_its_processor() {
    let at = |revision: u32| {
        laid_from(&intel(vec![(
            "intel-ucode/06-ba-03",
            intel_update(RAPTOR_LAKE, PLATFORMS, revision),
        )]))
    };
    let (microcode, kernel) = named_releases();
    for held in [ACCEPTED, ACCEPTED + 1] {
        let log = atomos_testkit::heard::listen();
        let laid = at(held).unwrap_or_else(|why| panic!("{held:#x}: {why}"));
        assert!(
            laid.read("/usr/lib/firmware/intel-ucode/06-ba-03")
                .is_some()
        );
        assert_eq!(
            log.of(&atomos_journal::message::build::MICROCODE_HELD),
            [format!(
                "kernel: the microcode of {microcode} is as new as {kernel} accepts for each of \
                 the 3 processors and platforms its table names or an update serves; 0 more, of \
                 processors that cannot have x86-64-v3, which no atomos image runs on, not judged"
            )]
        );
    }
    let why = at(ACCEPTED - 1).expect_err("one below the table");
    assert!(
        why.contains(&format!(
            "the microcode of {microcode} is older than {kernel}, the line's kernel, accepts by its \
             table arch/x86/kernel/cpu/microcode/intel-ucode-defs.h, which would say \
             `old_microcode: Vulnerable` on 3 processors and platforms: 06-ba-03 of platform 5: \
             the kernel accepts revision 0x4128 at least, and the newest update that serves it \
             is 0x4127; 06-ba-03 of platform 6: "
        )),
        "{why}"
    );
    let why = at(ACCEPTED | 0x8000_0000).expect_err("a debug revision");
    assert!(
        why.contains("is 0x80004128, a debug revision, which the kernel counts old"),
        "{why}"
    );
    // An update for another stepping alone: the table's processor has
    // none.
    let why = laid_from(&intel(vec![(
        "intel-ucode/06-ba-02",
        intel_update(RAPTOR_LAKE - 1, PLATFORMS, ACCEPTED),
    )]))
    .expect_err("no update for it");
    assert!(
        why.contains("06-ba-03 of platform 5: the kernel accepts revision 0x4128 at least, and no update serves it"),
        "{why}"
    );
    let why = laid_from(&intel(vec![(
        "intel-ucode/06-ba-03",
        b"no microcode".to_vec(),
    )]))
    .expect_err("no microcode");
    assert!(
        why.contains(&format!(
            "/usr/lib/firmware/intel-ucode/06-ba-03, of {microcode}, is no file of microcode the \
             kernel loads: the update at byte 0: 12 bytes are left"
        )),
        "{why}"
    );
}

/// Requirement: what is judged is what can run an image (decision 0301):
/// Intel's family 15, whose processors the kernel's table holds to
/// another model's revision by its model wildcard, and family 6 before
/// Haswell are not judged, and the rest still is. Technique: the released
/// table's form for family 15 -- Willamette's model 0 before Prescott's
/// model 4 -- with Prescott's newest update below Willamette's entry, and
/// Ivy Bridge's 06-3a, the model before Haswell's, with no update at all.
/// Oracle: `x86_match_cpu()`'s wildcard, Linux 7.3.10's match.c:47, and
/// the processors' extensions (Intel SDM Vol. 1).
#[test]
fn the_pentium_4_s_processors_are_not_judged_and_the_rest_are() {
    let table = kernel_table(&[
        (0xf, 0, 1 << 7, 0x01, 0x12),
        (0xf, 4, 1 << 7, 0x9d, 0x3),
        (6, 0x3a, 1 << 9, 0x12, 0x21),
        (6, 0xba, 1 << 3, PLATFORMS, ACCEPTED),
    ]);
    let releases = |revision: u32| Releases {
        kernel: Kernel::Members(vec![(
            TABLE_IN_RELEASE.to_owned(),
            table.clone().into_bytes(),
        )]),
        ..intel(vec![
            (
                "intel-ucode/06-ba-03",
                intel_update(RAPTOR_LAKE, PLATFORMS, revision),
            ),
            ("intel-ucode/0f-04-07", intel_update(0xf47, 0x9d, 0x3)),
        ])
    };
    let log = atomos_testkit::heard::listen();
    laid_from(&releases(ACCEPTED)).unwrap_or_else(|why| panic!("{why}"));
    let said = log.of(&atomos_journal::message::build::MICROCODE_HELD);
    assert!(
        said.len() == 1
            && said[0].contains(" the 3 processors and platforms ")
            && said[0].contains("; 8 more, of processors that cannot have x86-64-v3,"),
        "{said:?}"
    );
    let why = laid_from(&releases(ACCEPTED - 1)).expect_err("Raptor Lake's still judged");
    assert!(
        why.contains("on 3 processors and platforms: 06-ba-03 of platform 5"),
        "{why}"
    );
}

/// Requirement: the kernel's table is taken out of the kernel's own
/// release, once for every image of a base line, and a release or a
/// kept table that does not give it refuses the build, said. Technique:
/// equivalence partitioning over what the facility gives, with a fault
/// injected in each. Oracle: the fetches counted, and each refusal's
/// words.
#[test]
fn the_kernel_s_table_is_taken_out_of_its_release_once_or_the_build_says_why() {
    let (_, kernel) = named_releases();
    let recipe = the_line_s_kernel();
    let release = format!("{} {}", recipe.name, recipe.version);
    let fetched = Releases::default();
    laid_from(&fetched).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(*fetched.kernel_fetched.lock().expect("the count"), 1);
    let mut kept = Rootfs::new();
    kept.write(
        "/intel-ucode-defs.h",
        kernel_table(&[(6, 0xba, 1 << 3, PLATFORMS, ACCEPTED)]).as_bytes(),
        0o644,
    )
    .expect("a file");
    let served = Releases {
        table_served: Some(kept),
        ..Releases::default()
    };
    laid_from(&served).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(*served.kernel_fetched.lock().expect("the count"), 0, "kept");

    let members = |members: Vec<(&str, &[u8])>| Releases {
        kernel: Kernel::Members(
            members
                .into_iter()
                .map(|(path, bytes)| (path.to_owned(), bytes.to_vec()))
                .collect(),
        ),
        ..Releases::default()
    };
    let cases = [
        (
            members(vec![("Makefile", &b"VERSION = 7"[..])]),
            format!(
                "{release}'s release holds no arch/x86/kernel/cpu/microcode/intel-ucode-defs.h, \
                 which its table of the oldest acceptable microcode is read from"
            ),
        ),
        (
            members(vec![(TABLE_IN_RELEASE, &b"{ nothing },"[..])]),
            format!("{kernel}: arch/x86/kernel/cpu/microcode/intel-ucode-defs.h, line 1: "),
        ),
        (
            members(vec![(TABLE_IN_RELEASE, &b"/* cut <CUT> short */"[..])]),
            format!("{release}: "),
        ),
        (
            members(vec![("<GARBAGE>", &b""[..])]),
            format!("{release}: "),
        ),
        (
            Releases {
                kernel: Kernel::Offline,
                ..Releases::default()
            },
            format!("kernel: fetching {}: the kernel off line", recipe.name),
        ),
        (
            Releases {
                table_served: Some(Rootfs::new()),
                ..Releases::default()
            },
            format!(
                "the kernel's table of the oldest acceptable microcode of {kernel} was kept without its file"
            ),
        ),
    ];
    for (releases, expected) in cases {
        let why = laid_from(&releases).expect_err(&expected);
        assert!(why.contains(&expected), "{expected}: {why}");
    }
}

/// Requirement: the microcode is held to the one kernel the line builds,
/// and a line of none or of two refuses; a line whose recipes cannot be
/// read says why. Technique: equivalence partitioning over the number of
/// kernels. Oracle: the line's recipes, of which `linux` alone builds a
/// kernel, and the refusals' words.
#[test]
fn the_line_s_one_kernel_is_the_one_held_to() {
    let recipes = atomos_base_line::recipes().expect("the line's recipes");
    let kernel = super::minimum::the_kernel(recipes.clone()).expect("one kernel");
    assert_eq!(kernel.name.as_str(), "linux");
    let others: Vec<atomos_recipe::Recipe> = recipes
        .iter()
        .filter(|recipe| recipe.name != kernel.name)
        .cloned()
        .collect();
    let twice = [others.clone(), vec![kernel.clone(), kernel]].concat();
    for (recipes, count) in [(others, 0), (twice, 2)] {
        let said = atomos_error::said(&super::minimum::the_kernel(recipes).expect_err("refused"));
        assert!(
            said.contains(&format!("the base line builds {count} kernels")),
            "{said}"
        );
    }
    let error = atomos_recipe::read("x", "nonsense").expect_err("no recipe");
    let said = atomos_error::said(&super::minimum::unread(&error));
    assert!(said.contains("the base line's recipes: "), "{said}");
}

/// Requirement: a tree that refuses the table's file refuses the build,
/// saying what it was keeping and why (the coverage of the block's lines).
/// Technique: error guessing -- the one refusal a tree gives a file, a
/// path through another file. Oracle: the error's words.
#[test]
fn a_table_its_tree_refuses_is_said_as_the_table_unkept() {
    let mut tree = Rootfs::new();
    tree.write("/intel-ucode-defs.h", b"", 0o644)
        .expect("a file of its own");
    let source = tree
        .write("/intel-ucode-defs.h/inside", b"", 0o644)
        .expect_err("a path through a file");
    let said = atomos_error::said(&super::minimum::unkept(source));
    assert!(
        said.contains(super::minimum::TABLE) && said.contains("passes through"),
        "{said}"
    );
}

/// Requirement: the base line's pinned kernel and Intel's pinned
/// microcode hold together -- the image built from them passes the
/// check -- and what taking the table out of the kernel's release
/// costs. Technique: measurement over the real releases, on a build VM:
/// `ATOMOS_FIRMWARE_RELEASES` a directory of the line's Intel release and
/// the kernel's, each by its file's name. Oracle: the check itself, held
/// to the kernel's comparison by its own tests, and the counts roadmap
/// M8.45 records for the pinned pair, Linux 7.3.10 and Intel's
/// microcode-20261110 -- 238 processors and platforms judged, 216 not --
/// asserted, so that a pin that moves either states them again; what
/// it takes is printed and recorded.
#[test]
#[ignore = "a measurement: run it with --ignored when the kernel or Intel's microcode is taken"]
fn the_pinned_microcode_is_as_new_as_the_pinned_kernel_accepts() {
    let pinned = Pinned {
        directory: given("ATOMOS_FIRMWARE_RELEASES"),
        kept: tempfile::tempdir().expect("a store of the harness's own"),
    };
    let line: Vec<Finished> = releases_of_the_line()
        .into_iter()
        .filter(|release| release.name.as_str() == INTEL_MICROCODE)
        .collect();
    let manifest =
        unpacked(&pinned, &line).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let asking = BTreeMap::new();
    let wanted = Wanted {
        asking: &asking,
        admitted: Admitted::Proprietary,
        microcode: true,
        audio: false,
    };
    let log = atomos_testkit::heard::listen();
    let started = std::time::Instant::now();
    let tree = taken(&pinned, (&manifest, &line), &wanted)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .expect("every file kept");
    let said = log.of(&atomos_journal::message::build::MICROCODE_HELD);
    for said in &said {
        println!("held: said: {said}");
    }
    assert!(
        said.len() == 1
            && said[0].contains(
                " is as new as Linux 7.3.10 accepts for each of the 238 processors and platforms "
            )
            && said[0].contains("; 216 more, of processors that cannot have x86-64-v3,"),
        "the counts roadmap M8.45 records: {said:?}"
    );
    println!(
        "held: {} files of Intel's microcode laid and held to the table, taken out of the \
         kernel's release, in {:.1} s",
        tree.entries()
            .keys()
            .filter(|path| path.starts_with("usr/lib/firmware/intel-ucode/"))
            .count(),
        started.elapsed().as_secs_f64()
    );
}

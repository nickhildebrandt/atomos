// SPDX-License-Identifier: Apache-2.0

//! What atomos laid into an image itself, rather than a package installing
//! it, for the record and the bill of materials (roadmap M4.102): its
//! programs -- `atomos-init` in the initramfs, the atomos Desktop's, and
//! every other program the directories of atomos's own programs hold -- the
//! XDP ingress program's object a step compiled from atomos's own source,
//! and the trees of the atomos Manual and of the atomos Desktop's data.
//!
//! Each file is named by its place and the SHA-256 of the bytes the image
//! holds there, read from the finished tree -- never of what was handed to
//! the build -- once every step has run and atomos's own files are in:
//! what the bill says is what the image carries. Each program with the
//! crates the list handed with it names ([`crate::sbom::crates`]).
//!
//! The programs of atomos's directories are found in the tree, not listed:
//! whatever lays one there -- the build for a configuration that takes it,
//! a step -- the record names it, so that no program can be laid and left
//! out of the bill (a list of their places left `atomos-reflect` out once
//! it was laid, line K's first run on real machines, 2026-12-23).

use std::collections::BTreeSet;

use atomos_concordance::Kind;
use atomos_config::schema::desktop::MANUAL;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_recipe::finished::FILES;

use crate::desktop::Desktop;
use crate::manifest::{Laid, LaidFile, digest};
use crate::manual::Manual;
use crate::sbom::crates::Lists;

/// The directories of atomos's own programs in the system, which no
/// package's are, as keys of the tree: `/usr/lib/atomos`, where those its
/// units run are, and `/usr/libexec/atomos`, where those an app runs are
/// (the Filesystem Hierarchy Standard's two, decision 0247).
const DIRECTORIES: [&str; 2] = ["usr/lib/atomos/", "usr/libexec/atomos/"];

/// The name of the tree of the atomos Manual.
pub(crate) const MANUAL_TREE: &str = "atomos-manual";

/// The name of the tree of the atomos Desktop's data: its apps' entries,
/// icons, message catalogues and settings schemas.
pub(crate) const DESKTOP_TREE: &str = "atomos-desktop";

/// One file of the finished tree, where it holds one at `path`.
fn held(rootfs: &Rootfs, path: String) -> Option<LaidFile> {
    let sha256 = digest(rootfs.read(&path)?);
    Some(LaidFile { path, sha256 })
}

/// One program of `files`, with the crates `lists` names it built from.
fn program(name: &str, part: Option<&'static str>, files: Vec<LaidFile>, lists: &Lists) -> Laid {
    Laid {
        name: name.to_owned(),
        kind: Kind::Program,
        part,
        files,
        crates: lists.get(name).cloned(),
        version: None,
    }
}

/// A tree of `files`, or an object of one file: of no crate.
fn data(name: &str, kind: Kind, files: Vec<LaidFile>) -> Laid {
    Laid {
        name: name.to_owned(),
        kind,
        part: None,
        files,
        crates: None,
        version: None,
    }
}

/// The firmware the kernel's step laid into the finished tree `rootfs`
/// from each of the base line's finished releases it took any of: the
/// files the release's licence table names
/// ([`atomos_recipe::finished::TABLE`]), as the tree holds them, at the
/// release's version -- the image's own, never the release's every file.
/// A link is no file of its own: the file it reaches is named.
///
/// # Errors
///
/// [`Unread`]: a table with a line that is no row of its form
/// ([`FILES`]), which would leave a file of the bill without its
/// licence.
fn firmware(rootfs: &Rootfs) -> Result<Vec<Laid>, Unread> {
    // The base line's releases are compiled in and read by its own tests: a
    // line that does not read lays no firmware -- the kernel's step refuses
    // the build first, saying why -- so there is none to name here.
    let releases = atomos_base_line::finished().unwrap_or_default();
    let mut laid = Vec::new();
    for release in &releases {
        let path = release.table_laid();
        let Some(table) = rootfs.read(&path) else {
            continue;
        };
        let mut files = Vec::new();
        for row in FILES.rows(&String::from_utf8_lossy(table)) {
            let [file, _licence] = row
                .map_err(|refused| Unread {
                    release: release.name.to_string(),
                    table: path.clone(),
                    refused,
                })?
                .values;
            match held(rootfs, file.to_owned()) {
                Some(laid_file) => files.push(laid_file),
                None => atomos_journal::event!(
                    Error,
                    &atomos_journal::message::build::FIRMWARE_FILE_NOT_HELD,
                    "{}'s table names {file}, which the image does not hold as a file: not \
                     named in its bill",
                    release.name
                ),
            }
        }
        laid.push(Laid {
            name: release.name.to_string(),
            kind: Kind::Firmware,
            part: None,
            files,
            crates: None,
            version: Some(release.version.to_string()),
        });
    }
    Ok(laid)
}

/// A finished release's licence table, as the image holds it, with a line
/// that is no row of its form ([`FILES`]): the bill of materials names
/// every file with its licence, or the build stops.
#[derive(Debug, thiserror::Error)]
#[error(
    "{release}'s licence table in the image ({table}): {refused} -- the bill of materials \
     names every file of it with its licence, so the build stops"
)]
pub struct Unread {
    /// The release.
    release: String,
    /// The table's path in the image.
    table: String,
    /// Its line, and why it is no row.
    refused: atomos_tsv::Refused,
}

/// What atomos laid into the finished tree `rootfs` and the initramfs
/// around it, by name: `init`, the initramfs's program, and of the atomos
/// Desktop and the atomos Manual, where the build was handed them, what the
/// tree holds of each -- each program with the crates `lists` names it
/// built from.
///
/// # Errors
///
/// [`Unread`]: a licence table of the firmware the image holds that
/// is not of its form.
pub(crate) fn laid(
    rootfs: &Rootfs,
    init: &[u8],
    (desktop, manual): (Option<&Desktop>, Option<&Manual>),
    lists: &Lists,
) -> Result<Vec<Laid>, Unread> {
    let path = format!("/{}", crate::deliver::INIT);
    let init = LaidFile {
        sha256: digest(init),
        path,
    };
    // Every image carries the same program in the system's root too, for
    // emergency and rescue mode (D-20261226-1715) and, with a screen, the
    // units that put its consoles back on it (decision 0269): a further
    // file of it, beside its first in the initramfs.
    let mut files = vec![init];
    files.extend(held(rootfs, atomos_programs::INIT.path.to_owned()));
    let mut laid = vec![program(
        atomos_programs::INIT.name,
        Some("initramfs"),
        files,
        lists,
    )];
    let object = atomos_ingress_definition::layout::OBJECT;
    if let Some(file) = held(rootfs, object.to_owned()) {
        laid.push(data(
            atomos_ingress_definition::layout::PROGRAM,
            Kind::Object,
            vec![file],
        ));
    }
    if let Some(desktop) = desktop {
        let mut files = Vec::new();
        let held_files = desktop
            .files()
            .filter_map(|(file, program)| Some((held(rootfs, format!("/{file}"))?, program)));
        for (file, named_program) in held_files {
            match named_program {
                Some(name) => laid.push(program(name, None, vec![file], lists)),
                None => files.push(file),
            }
        }
        laid.push(data(DESKTOP_TREE, Kind::Tree, files));
    }
    if let Some(manual) = manual {
        let files = manual
            .files()
            .filter_map(|file| held(rootfs, format!("{MANUAL}/{file}")))
            .collect();
        laid.push(data(MANUAL_TREE, Kind::Tree, files));
    }
    laid.extend(firmware(rootfs)?);
    let unnamed = unnamed_programs(rootfs, &laid);
    laid.extend(
        unnamed
            .into_iter()
            .map(|(name, file)| program(&name, None, vec![file], lists)),
    );
    laid.sort_by(|one, other| one.name.cmp(&other.name));
    Ok(laid)
}

/// Every program the finished tree `rootfs` holds in [`DIRECTORIES`] that
/// none of `laid` names already -- a file there that begins as an ELF file
/// does ([`atomos_elf::is_elf`]): a program of atomos's, a compiled one --
/// by its file's name, which is the program's, and with its
/// bytes' SHA-256.
fn unnamed_programs(rootfs: &Rootfs, laid: &[Laid]) -> Vec<(String, LaidFile)> {
    let named: BTreeSet<&str> = laid
        .iter()
        .flat_map(|laid| &laid.files)
        .map(|file| file.path.as_str())
        .collect();
    let entries = rootfs.entries();
    DIRECTORIES
        .into_iter()
        .flat_map(|directory| {
            entries
                .range(directory.to_owned()..)
                .take_while(move |(key, _)| key.starts_with(directory))
        })
        .filter_map(|(key, entry)| match &entry.content {
            Content::File(bytes) if atomos_elf::is_elf(bytes) => Some((key, bytes)),
            _ => None,
        })
        .map(|(key, bytes)| (format!("/{key}"), bytes))
        .filter(|(path, _)| !named.contains(path.as_str()))
        .map(|(path, bytes)| {
            let name = path
                .rsplit_once('/')
                .map_or("", |(_, name)| name)
                .to_owned();
            let sha256 = digest(bytes);
            (name, LaidFile { path, sha256 })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    //! What atomos laid, named from the tree a build fitted out.

    use atomos_concordance::Kind;
    use atomos_config::schema::desktop::MANUAL;
    use atomos_modulekit::rootfs::Rootfs;

    use super::laid;
    use crate::desktop::Desktop;
    use crate::manifest::{Crate, Laid, Scope};
    use crate::manual::Manual;
    use crate::sbom::crates::Lists;

    /// SHA-256 of the bytes `init`, as `sha256sum` says it.
    const INIT: &str = "bb54068aea85faa7e487530083366be9962390af822e4c71ef1aca7033c83e66";
    /// Of `\x7fELF time`.
    const TIME: &str = "1d71764c04611b331705b18de2e39ff8236f88c50e0386ad49dc2c64b4de4365";
    /// Of `\x7fELF pools`.
    const POOLS: &str = "3c09e7dae27c97e4a9d5c97e9c3b1539cef5fce0cd02ddfa8be7dd6e16f351bc";
    /// Of `\x7fELF keyring`.
    const KEYRING: &str = "2f2c5e0d3b234a6b39120b658dc3c71c3ff1cb15a0d351035f047d5f4071cc5e";
    /// Of `\x7fELF object`.
    const OBJECT: &str = "61c2c3112c5f63cd346c657c2249c0f75bb4a434e6b8682e49468c0f92e971c6";
    /// Of the desktop tests' program, a program linked statically with
    /// nothing in it, as the one writer of a test's ELF files makes one:
    /// its file header and its one loaded segment.
    const PROGRAM: &str = "0dff0637256cb63764b0cc388429593d05ece31c080717bae3b38da031620af9";
    /// Of `data`, every file of the desktop's data but its icons and
    /// catalogue.
    const DATA: &str = "3a6eb0790f39ac87c94f3856b2dd2c5d110e6811602261a9a923d3bb23adc8b7";

    /// A crate of `name`, whose SHA-256 is of nothing.
    fn linked(name: &str) -> Crate {
        Crate {
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
            scope: Scope::Required,
        }
    }

    /// The lists a build is handed: of the init, of one program of
    /// `/usr/lib/atomos` -- the pools', not the keyring's -- of one of the
    /// desktop's, and of a program the configuration does not take.
    fn lists() -> Lists {
        [
            ("atomos-init", "thiserror"),
            ("atomos-pools", "libc"),
            ("atomos-compositor", "smallvec"),
            ("atomos-update", "anyhow"),
        ]
        .into_iter()
        .map(|(program, name)| (program.to_owned(), vec![linked(name)]))
        .collect()
    }

    /// The one named `name` among `laid`.
    fn found<'a>(laid: &'a [Laid], name: &str) -> &'a Laid {
        laid.iter()
            .find(|laid| laid.name == name)
            .unwrap_or_else(|| panic!("{name} is not named"))
    }

    /// A tree fitted out as a build with a desktop session fits it: three
    /// programs of `/usr/lib/atomos` (the time service's, which every image
    /// holds, among them), the XDP object, the atomos Desktop and the atomos
    /// Manual; and the desktop and the manual it was handed.
    fn fitted() -> (Rootfs, Desktop, Manual, [tempfile::TempDir; 2]) {
        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            crate::desktop::tests::DESKTOP,
        )
        .expect("assembles");
        let mut rootfs = Rootfs::new();
        for (place, bytes) in [
            (atomos_config::schema::time::PROGRAM, &b"\x7fELF time"[..]),
            (
                atomos_config::schema::storage::CHECKER,
                &b"\x7fELF pools"[..],
            ),
            (
                atomos_config::schema::vault::PROGRAM,
                &b"\x7fELF keyring"[..],
            ),
            (atomos_programs::INIT.path, &b"init"[..]),
            (
                atomos_ingress_definition::layout::OBJECT,
                &b"\x7fELF object"[..],
            ),
        ] {
            rootfs.write(place, bytes, 0o755).expect("written");
        }
        let desktop_at = tempfile::tempdir().expect("a directory");
        crate::desktop::tests::laid(desktop_at.path(), &crate::desktop::tests::program());
        let desktop = Desktop::read(desktop_at.path()).expect("a desktop");
        crate::desktop::written(&config, &mut rootfs, Some(&desktop)).expect("laid");
        let manual_at = tempfile::tempdir().expect("a directory");
        crate::manual::tests::laid(manual_at.path());
        let manual = Manual::read(manual_at.path()).expect("a manual");
        crate::manual::written(&config, &mut rootfs, Some(&manual)).expect("laid");
        (rootfs, desktop, manual, [desktop_at, manual_at])
    }

    #[test]
    fn every_program_and_tree_atomos_laid_is_named_by_the_bytes_the_tree_holds() {
        // Requirement: the record names every program and tree atomos
        // places with the SHA-256 of the bytes laid (roadmap M4.102).
        // Technique: an example of a tree fitted out as the build fits it.
        // Oracle: SHA-256 (FIPS 180-4) of each file's bytes, as sha256sum
        // gave them.
        let (rootfs, desktop, manual, _directories) = fitted();
        let laid = laid(&rootfs, b"init", (Some(&desktop), Some(&manual)), &lists()).expect("laid");
        let names: Vec<&str> = laid.iter().map(|laid| laid.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted, "in name order");

        let init = found(&laid, "atomos-init");
        assert_eq!((init.kind, init.part), (Kind::Program, Some("initramfs")));
        let files: Vec<(&str, &str)> = init
            .files
            .iter()
            .map(|file| (file.path.as_str(), file.sha256.as_str()))
            .collect();
        // Its first in the initramfs, and its copy in the image's root.
        assert_eq!(files, [("/init", INIT), (atomos_programs::INIT.path, INIT)]);
        for (name, place, sha256) in [
            ("atomos-time", "/usr/lib/atomos/atomos-time", TIME),
            ("atomos-pools", "/usr/lib/atomos/atomos-pools", POOLS),
            ("atomos-keyring", "/usr/lib/atomos/atomos-keyring", KEYRING),
        ] {
            let program = found(&laid, name);
            assert_eq!((program.kind, program.part), (Kind::Program, None));
            assert_eq!(program.files.len(), 1);
            assert_eq!(
                (
                    program.files[0].path.as_str(),
                    program.files[0].sha256.as_str()
                ),
                (place, sha256)
            );
        }
        let object = found(&laid, "atomos_ingress");
        assert_eq!(object.kind, Kind::Object);
        assert_eq!(
            (
                object.files[0].path.as_str(),
                object.files[0].sha256.as_str()
            ),
            ("/usr/lib/atomos/xdp/ingress.o", OBJECT)
        );
        // What the configuration did not take is not there, and not named.
        for absent in [
            "atomos-update",
            "atomos-feeds",
            "atomos-ingress",
            "atomos-node",
        ] {
            assert!(laid.iter().all(|laid| laid.name != absent), "{absent}");
        }

        // Each of the desktop's programs on its own, its data as one tree.
        for program in atomos_programs::desktop()
            .into_iter()
            .map(|program| program.name)
        {
            let laid = found(&laid, program);
            assert_eq!(laid.kind, Kind::Program);
            assert_eq!(laid.files[0].sha256, PROGRAM, "{program}");
        }
        let data = found(&laid, "atomos-desktop");
        assert_eq!(data.kind, Kind::Tree);
        let declared: usize = atomos_programs::desktop()
            .iter()
            .map(|program| {
                [program.entry(), program.schema(), program.activation()]
                    .iter()
                    .flatten()
                    .count()
            })
            .sum();
        assert_eq!(
            data.files.len(),
            declared + 1 + 3,
            "each entry, schema and activation file its programs declare, the compiled \
             schemas, two icons and a catalogue"
        );
        assert!(data.files.iter().all(|file| file.path.starts_with("/usr/")));
        let entry = atomos_programs::desktop()
            .iter()
            .find_map(|program| program.entry())
            .expect("an app's entry");
        let entry = data
            .files
            .iter()
            .find(|file| file.path == entry)
            .expect("an app's entry");
        assert_eq!(entry.sha256, DATA);

        let manual_tree = found(&laid, "atomos-manual");
        assert_eq!(manual_tree.kind, Kind::Tree);
        assert_eq!(
            manual_tree.files.len(),
            atomos_config::schema::desktop::pages().len() + 3
        );
        assert!(
            manual_tree
                .files
                .iter()
                .all(|file| file.path.starts_with(&format!("{MANUAL}/")))
        );
        assert_eq!(
            laid.len(),
            1 + 3 + 1 + atomos_programs::desktop().len() + 2,
            "{names:?}"
        );
    }

    /// Requirement: the firmware of each release the kernel's step laid is
    /// named at the release's version by the files its licence table names,
    /// each with the SHA-256 of the bytes the tree holds -- the image's own
    /// files, not the release's every one; a table's line of `#` names none,
    /// a release with no table is not named, and a path the tree does not
    /// hold as a file is no file of the bill, and is said (the coordinator's
    /// ruling of 2026-12-27, point 5). Technique: equivalence partitioning of a
    /// table's lines. Oracle: the tree, by hand.
    #[test]
    fn the_firmware_is_named_by_its_tables_with_the_bytes_the_image_holds() {
        let releases = atomos_base_line::finished().expect("the base line");
        let firmware = releases
            .iter()
            .find(|release| release.name.as_str() == "linux-firmware")
            .expect("linux-firmware");
        let mut rootfs = Rootfs::new();
        rootfs
            .write("/usr/lib/firmware/e1000e/a.bin", b"a", 0o644)
            .expect("a file");
        rootfs
            .link("/usr/lib/firmware/e1000e/b.bin", "a.bin")
            .expect("a link");
        rootfs
            .write(
                &firmware.table_laid(),
                b"# linux-firmware: what was taken\n/usr/lib/firmware/e1000e/a.bin\tGPL-2.0-only\n\
                  /usr/lib/firmware/e1000e/b.bin\tGPL-2.0-only\n/usr/lib/firmware/gone.bin\tMIT\n",
                0o644,
            )
            .expect("its table");
        let log = atomos_testkit::heard::listen();
        let named = laid(&rootfs, b"init", (None, None), &Lists::new()).expect("laid");
        assert!(
            log.heard().iter().any(|(_, line)| line.contains(
                "linux-firmware's table names /usr/lib/firmware/gone.bin, which the image does \
                 not hold as a file: not named in its bill"
            )),
            "{:?}",
            log.heard()
        );
        let laid = named
            .iter()
            .find(|laid| laid.kind == Kind::Firmware)
            .expect("the firmware");
        assert_eq!(laid.name, "linux-firmware");
        assert_eq!(laid.version.as_deref(), Some(firmware.version.as_str()));
        assert_eq!(
            laid.files
                .iter()
                .map(|file| (file.path.as_str(), file.sha256.as_str()))
                .collect::<Vec<_>>(),
            [(
                "/usr/lib/firmware/e1000e/a.bin",
                "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
            )]
        );
        assert_eq!(
            named
                .iter()
                .filter(|laid| laid.kind == Kind::Firmware)
                .count(),
            1,
            "a release with no table is not named"
        );
    }

    #[test]
    fn a_tree_handed_and_not_in_the_image_is_named_with_none_of_its_files() {
        // Requirement: the record says what the image holds, not what the
        // build was handed. Technique: a breaker -- the manual and the
        // desktop handed, an empty tree. Oracle: the empty tree.
        let (_, desktop, manual, _directories) = fitted();
        let handed = laid(
            &Rootfs::new(),
            b"init",
            (Some(&desktop), Some(&manual)),
            &lists(),
        )
        .expect("laid");
        assert_eq!(
            handed
                .iter()
                .map(|laid| (laid.name.as_str(), laid.files.len()))
                .collect::<Vec<_>>(),
            [
                ("atomos-desktop", 0),
                ("atomos-init", 1),
                ("atomos-manual", 0)
            ]
        );
        // A build without a desktop session names its init alone.
        let alone = laid(&Rootfs::new(), b"init", (None, None), &Lists::new()).expect("laid");
        assert_eq!(alone.len(), 1);
    }

    #[test]
    fn each_program_is_built_from_the_crates_of_the_list_handed_with_it_and_no_other() {
        // Requirement: the record names, beneath each program, the crates
        // the release that built it listed beside it, and says where none
        // was handed (roadmap M4.102, decision 0162). Technique: one of
        // each -- a program with a list, one without, a list of a program
        // not laid, an object and a tree. Oracle: the lists, as handed.
        let (rootfs, desktop, manual, _directories) = fitted();
        let laid = laid(&rootfs, b"init", (Some(&desktop), Some(&manual)), &lists()).expect("laid");
        for (program, name) in [
            ("atomos-init", "thiserror"),
            ("atomos-pools", "libc"),
            ("atomos-compositor", "smallvec"),
        ] {
            assert_eq!(
                found(&laid, program).crates,
                Some(vec![linked(name)]),
                "{program}"
            );
        }
        // Handed with no list: its crates are not known, and not made up.
        assert_eq!(found(&laid, "atomos-keyring").crates, None);
        assert_eq!(found(&laid, "atomos-calculator").crates, None);
        // An object and a tree link no crate, whatever is handed.
        for name in ["atomos_ingress", "atomos-desktop", "atomos-manual"] {
            assert_eq!(found(&laid, name).crates, None, "{name}");
        }
        // A list of a program the image does not hold names nothing.
        assert!(laid.iter().all(|laid| laid.name != "atomos-update"));
    }
    #[test]
    fn a_program_laid_by_its_own_writer_is_named_as_every_other() {
        // Requirement: the record names every program atomos lays, whatever
        // lays it (roadmap M4.102): `atomos-reflect`, which a list of the
        // programs' places once left out (line K's first run on real
        // machines, 2026-12-23). Technique: example, the reflector laid
        // where the one writer of every program a module runs puts it
        // (`programs_laid`: the table's place, its module's mode). Oracle:
        // SHA-256 (FIPS 180-4) of the bytes laid, as sha256sum gave them.
        let mut rootfs = Rootfs::new();
        // A program the image's loader would start, linked statically
        // with nothing in it.
        let program = crate::desktop::tests::program();
        rootfs
            .write(atomos_programs::REFLECT.path, &program, 0o755)
            .expect("laid");
        let lists: Lists = [("atomos-reflect".to_owned(), vec![linked("libc")])]
            .into_iter()
            .collect();
        let laid = laid(&rootfs, b"init", (None, None), &lists).expect("laid");
        let reflect = found(&laid, "atomos-reflect");
        assert_eq!((reflect.kind, reflect.part), (Kind::Program, None));
        assert_eq!(
            reflect
                .files
                .iter()
                .map(|file| (file.path.as_str(), file.sha256.as_str()))
                .collect::<Vec<_>>(),
            [(atomos_config::reflection::PROGRAM, PROGRAM)]
        );
        assert_eq!(reflect.crates, Some(vec![linked("libc")]));
    }

    proptest::proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn every_program_in_atomos_s_directories_is_named_once_and_nothing_else_there(
                files in proptest::collection::btree_map(
                    ("[a-z][a-z0-9-]{0,15}", proptest::bool::ANY),
                    (proptest::bool::ANY, proptest::collection::vec(proptest::num::u8::ANY, 0..8)),
                    0..12,
                ),
            ) {
                // Requirement: no program lies in a directory of atomos's own
                // programs that the record does not name, and the record names
                // nothing there that is no program (roadmap M4.102). Technique:
                // property-based, over any names in either directory, each a
                // program or a file of data. Oracle: the ELF magic (the System V
                // ABI's ELFMAG), and SHA-256 of the bytes written.
                let mut rootfs = Rootfs::new();
                let mut programs = std::collections::BTreeMap::new();
                for ((name, libexec), (program, rest)) in &files {
                    let directory = if *libexec { "/usr/libexec/atomos" } else { "/usr/lib/atomos" };
                    let path = format!("{directory}/{name}");
                    let bytes = if *program {
                        [&b"\x7fELF"[..], rest].concat()
                    } else {
                        [&b"data "[..], rest].concat()
                    };
                    rootfs.write(&path, &bytes, 0o755).expect("written");
                    if *program {
                        programs.insert(path, crate::manifest::digest(&bytes));
                    }
                }
                let laid = laid(&rootfs, b"init", (None, None), &Lists::new())
    .expect("laid");
                let mut named = std::collections::BTreeMap::new();
                for laid in laid.iter().filter(|laid| laid.name != "atomos-init") {
                    proptest::prop_assert_eq!((laid.kind, laid.part), (Kind::Program, None));
                    proptest::prop_assert_eq!(laid.files.len(), 1);
                    let file = &laid.files[0];
                    // Named as its file is, which is the program's name.
                    proptest::prop_assert_eq!(
                        file.path.rsplit_once('/').map(|(_, name)| name),
                        Some(laid.name.as_str())
                    );
                    // Each once: a program named twice would be in the bill twice.
                    proptest::prop_assert_eq!(
                        named.insert(file.path.clone(), file.sha256.clone()),
                        None
                    );
                }
                proptest::prop_assert_eq!(named, programs);
            }
        }

    /// Requirement: the coordinator's ruling on kernelfirmware2 -- the
    /// bill of materials reads a licence table by its one form
    /// (`finished::FILES`), and a line that is no row of it -- a file
    /// without its licence, a column too many -- stops the build, named
    /// by the release, the table and the line, where a row was passed over
    /// in silence before. Technique: error guessing over a row's misfits.
    /// Oracle: the form's rule.
    #[test]
    fn a_licence_table_line_that_is_no_row_stops_the_build_named() {
        let releases = atomos_base_line::finished().expect("the base line");
        let firmware = releases
            .iter()
            .find(|release| release.name.as_str() == "linux-firmware")
            .expect("linux-firmware");
        for (line, said) in [
            (
                "/usr/lib/firmware/a.bin",
                "line 2, column 24 has no column `licence`",
            ),
            (
                "/usr/lib/firmware/a.bin\t",
                "line 2, column 25 has the column `licence` empty",
            ),
            (
                "/usr/lib/firmware/a.bin\tMIT\tmore",
                "line 2, column 29 has more columns than are declared, from `more` on",
            ),
        ] {
            let mut rootfs = Rootfs::new();
            rootfs
                .write("/usr/lib/firmware/a.bin", b"a", 0o644)
                .expect("a file");
            rootfs
                .write(
                    &firmware.table_laid(),
                    format!("# linux-firmware: what was taken\n{line}\n").as_bytes(),
                    0o644,
                )
                .expect("its table");
            let refused = laid(&rootfs, b"init", (None, None), &Lists::new())
                .expect_err("stopped")
                .to_string();
            assert!(
                refused.starts_with(&format!(
                    "linux-firmware's licence table in the image ({}): {said}",
                    firmware.table_laid()
                )),
                "{refused}"
            );
        }
    }
}

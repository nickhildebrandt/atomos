// SPDX-License-Identifier: Apache-2.0

//! What atomos laid into an image itself, rather than a package installing
//! it, for the record and the bill of materials (roadmap M4.102): its
//! programs -- `atomos-init` in the initramfs, each program of
//! `/usr/lib/atomos` the configuration takes, the atomos Desktop's -- the
//! XDP ingress program's object a step compiled from atomos's own source,
//! and the trees of the atomos Manual and of the atomos Desktop's data.
//!
//! Each file is named by its place and the SHA-256 of the bytes the image
//! holds there, read from the finished tree -- never of what was handed to
//! the build -- once every step has run and atomos's own files are in:
//! what the bill says is what the image carries. Each program with the
//! crates the list handed with it names ([`crate::sbom::crates`]).

use atomos_config::schema::desktop::{CONSOLES_PROGRAM, MANUAL};
use atomos_modulekit::rootfs::Rootfs;

use crate::desktop::{Desktop, named};
use crate::manifest::{Kind, Laid, LaidFile, digest};
use crate::manual::Manual;
use crate::sbom::crates::Lists;

/// The places of the programs of `/usr/lib/atomos` a configuration may
/// take, each laid by the build where it takes it: the pools' checker, the
/// updater, the feeds' fetcher, the XDP program's loader, and the vault's
/// keyring with the two programs it gives their secrets.
const PROGRAMS: [&str; 8] = [
    atomos_config::schema::time::PROGRAM,
    atomos_config::schema::storage::CHECKER,
    atomos_config::schema::update::PROGRAM,
    atomos_config::threats::PROGRAM,
    atomos_ingress::program::PROGRAM,
    atomos_config::schema::vault::PROGRAM,
    atomos_config::schema::dyndns::PROGRAM,
    atomos_config::schema::telemetry::PROGRAM,
];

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
    }
}

/// What atomos laid into the finished tree `rootfs` and the initramfs
/// around it, by name: `init`, the initramfs's program, and of the atomos
/// Desktop and the atomos Manual, where the build was handed them, what the
/// tree holds of each -- each program with the crates `lists` names it
/// built from.
pub(crate) fn laid(
    rootfs: &Rootfs,
    init: &[u8],
    (desktop, manual): (Option<&Desktop>, Option<&Manual>),
    lists: &Lists,
) -> Vec<Laid> {
    let path = format!("/{}", crate::deliver::INIT);
    let init = LaidFile {
        sha256: digest(init),
        path,
    };
    // A machine with a screen carries the same program in the system's root
    // too, for the unit that puts its consoles back on the screen (decision
    // 0269): a further file of it, beside its first in the initramfs.
    let mut files = vec![init];
    files.extend(held(rootfs, CONSOLES_PROGRAM.to_owned()));
    let mut laid = vec![program("atomos-init", Some("initramfs"), files, lists)];
    for place in PROGRAMS {
        if let Some(file) = held(rootfs, place.to_owned()) {
            laid.push(program(named(place), None, vec![file], lists));
        }
    }
    let object = atomos_ingress::xdp::layout::OBJECT;
    if let Some(file) = held(rootfs, object.to_owned()) {
        laid.push(data(
            atomos_ingress::xdp::layout::PROGRAM,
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
    laid.sort_by(|one, other| one.name.cmp(&other.name));
    laid
}

#[cfg(test)]
mod tests {
    //! What atomos laid, named from the tree a build fitted out.

    use atomos_config::schema::desktop::{APPS, CONSOLES_PROGRAM, INTERNAL_PROGRAMS, MANUAL};
    use atomos_modulekit::rootfs::Rootfs;

    use super::laid;
    use crate::desktop::Desktop;
    use crate::manifest::{Crate, Kind, Laid, Scope};
    use crate::manual::Manual;
    use crate::sbom::crates::Lists;

    /// SHA-256 of the bytes `init`, as `sha256sum` says it.
    const INIT: &str = "bb54068aea85faa7e487530083366be9962390af822e4c71ef1aca7033c83e66";
    /// Of `pools`.
    const POOLS: &str = "ab92f3d518a594b55b82981e23968dd78073e73ba91f434a5c6910a736d1d620";
    /// Of `time`.
    const TIME: &str = "336074805fc853987abe6f7fe3ad97a6a6f3077a16391fec744f671a015fbd7e";
    /// Of `keyring`.
    const KEYRING: &str = "90c4c719963bee4ce4828c58f4b9ed567b0776971f046d058d6e9f090e1d431f";
    /// Of `\x7fELF object`.
    const OBJECT: &str = "61c2c3112c5f63cd346c657c2249c0f75bb4a434e6b8682e49468c0f92e971c6";
    /// Of the desktop tests' program, an ELF header and nothing else.
    const PROGRAM: &str = "607e2dd45426edb29ce606ad22b5cc06792f8404aa18a99839e9c263ba686306";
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
            (atomos_config::schema::time::PROGRAM, &b"time"[..]),
            (atomos_config::schema::storage::CHECKER, &b"pools"[..]),
            (atomos_config::schema::vault::PROGRAM, &b"keyring"[..]),
            (CONSOLES_PROGRAM, &b"init"[..]),
            (atomos_ingress::xdp::layout::OBJECT, &b"\x7fELF object"[..]),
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
        let laid = laid(&rootfs, b"init", (Some(&desktop), Some(&manual)), &lists());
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
        // Its first in the initramfs, and its copy in a desktop's root.
        assert_eq!(files, [("/init", INIT), (CONSOLES_PROGRAM, INIT)]);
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
        for program in INTERNAL_PROGRAMS
            .into_iter()
            .map(crate::desktop::named)
            .chain(APPS.iter().map(|app| app.program))
        {
            let laid = found(&laid, program);
            assert_eq!(laid.kind, Kind::Program);
            assert_eq!(laid.files[0].sha256, PROGRAM, "{program}");
        }
        let data = found(&laid, "atomos-desktop");
        assert_eq!(data.kind, Kind::Tree);
        assert_eq!(
            data.files.len(),
            APPS.len() * 2 + 1 + 3,
            "each app's entry and schema, the compiled schemas, two icons and a catalogue"
        );
        assert!(data.files.iter().all(|file| file.path.starts_with("/usr/")));
        let entry = format!("/usr/share/applications/{}.desktop", APPS[0].identifier);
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
            1 + 3 + 1 + INTERNAL_PROGRAMS.len() + APPS.len() + 2,
            "{names:?}"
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
        );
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
        let alone = laid(&Rootfs::new(), b"init", (None, None), &Lists::new());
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
        let laid = laid(&rootfs, b"init", (Some(&desktop), Some(&manual)), &lists());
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
}

// SPDX-License-Identifier: Apache-2.0

//! The installation's own tests: the refusals before anything is written,
//! the disks named and the machine they are of, and what an installed
//! machine is held to -- the installer's own steps tested in
//! `atomos_installer`.

#![cfg(test)]

use super::named_disks;

#[test]
fn every_disk_written_over_is_said_and_the_machine_s_name_typed_in_full_alone_confirms_it() {
    // Requirement: Q-139, every disk to be written over said by name
    // before the machine's name is typed, and nothing written unless it
    // is. Technique: partition -- the name, another word, an empty
    // line, the end of input, a name of another machine. Oracle: the
    // question asked, and what was refused.
    let target = atomos_installer::install::Target {
        pool: "data".to_owned(),
        member: 1,
        partition: atomos_image::gpt::Guid::from_bytes([1; 16]),
        serial: "S3Z8NB0KA12345".to_owned(),
        identification: atomos_installer::serial::Identification::BySerial,
        path: std::path::PathBuf::from("/dev/sdx"),
        bytes: 64 << 30,
        sector: atomos_image::sector::Size::Bytes512,
        device: true,
        numbers: (8, 0),
        said: "a test's, 64.0 GiB, not removable".to_owned(),
    };
    let output = atomos_output::Output::new(false);
    for (typed, confirms) in [
        ("gw\n", true),
        ("no\n", false),
        ("\n", false),
        ("", false),
        ("gw01\n", false),
    ] {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        std::io::Write::write_all(&mut writer, typed.as_bytes()).expect("typed");
        drop(writer);
        let asked = std::cell::RefCell::new(String::new());
        let ask = |question: &str, word: &str| {
            asked.replace(question.to_owned());
            atomos_tui::confirm_from(
                question,
                word,
                std::os::fd::AsFd::as_fd(&reader),
                &mut Vec::new(),
            )
        };
        let said = super::confirmed("gw", std::slice::from_ref(&target), &output, &ask);
        assert_eq!(
            asked.borrow().as_str(),
            "Everything on /dev/sdx (a test's, 64.0 GiB, not removable), the disk \
             S3Z8NB0KA12345 of the pool data will be overwritten to install gw."
        );
        match said {
            Ok(()) => assert!(confirms, "{typed:?} confirmed it"),
            Err(error) => {
                let said = atomos_error::said(error.as_ref());
                assert!(!confirms, "{typed:?}: {said}");
                assert_eq!(said, "not confirmed, and nothing has been written");
            }
        }
    }
}

#[test]
fn every_disk_to_be_written_over_is_said_by_name_when_it_is_confirmed() {
    // Q-139: before a disk is written over, every one is said -- where
    // it is, what it is as a person recognises it, its serial and its
    // pool -- and the machine's name is what confirms it. Asked of a
    // person alone: with nobody there, the question is refused as it
    // was put, and --yes named as the way to confirm it in advance.
    if atomos_tui::attended() {
        return;
    }
    let disk = |path: &str, serial: &str, member: u32| atomos_installer::install::Target {
        pool: "data".to_owned(),
        member,
        partition: atomos_image::gpt::Guid::from_bytes([3; 16]),
        serial: serial.to_owned(),
        identification: atomos_installer::serial::Identification::BySerial,
        path: std::path::PathBuf::from(path),
        bytes: 64 << 30,
        sector: atomos_image::sector::Size::Bytes512,
        device: true,
        numbers: (8, 0),
        said: format!("{serial}: a test's, 64.0 GiB, removable"),
    };
    let refused = super::confirmed(
        "gw",
        &[disk("/dev/sdx", "S1", 1), disk("/dev/sdy", "S2", 2)],
        &atomos_output::Output::new(false),
        &atomos_tui::confirm,
    )
    .expect_err("nobody there");
    assert_eq!(
        atomos_error::said(refused.as_ref()),
        "Everything on /dev/sdx (S1: a test's, 64.0 GiB, removable), the disk S1 of the pool \
         data; /dev/sdy (S2: a test's, 64.0 GiB, removable), the disk S2 of the pool data \
         will be overwritten to install gw. has to be confirmed by a person, and there is no \
         terminal to ask one on: --yes confirms it in advance"
    );
}

#[test]
fn a_device_is_asked_for_where_a_serial_is_not_named_or_names_a_block_device() {
    // Requirement: §6b, a run that would stop to ask is refused before
    // the build where nobody is there to answer. Technique: partition
    // -- every disk a named file, one serial not named, one named a
    // device of characters. Oracle: the file's kind.
    let directory = tempfile::tempdir().expect("a directory");
    let file = directory.path().join("disk.raw");
    std::fs::write(&file, b"a disk").expect("written");
    let settings =
        atomos_settings::Settings::read("hostname: gw\npools:\n  - pool: data\n    disks: [S1]\n")
            .expect("settings");
    let named = |path: &std::path::Path| {
        std::collections::BTreeMap::from([("S1".to_owned(), path.to_path_buf())])
    };
    assert!(!super::onto_a_device(&settings, &named(&file)));
    assert!(super::onto_a_device(
        &settings,
        &std::collections::BTreeMap::new()
    ));
    // A character device is no disk.
    assert!(!super::onto_a_device(
        &settings,
        &named(std::path::Path::new("/dev/null"))
    ));
}

#[test]
fn a_cache_that_cannot_be_made_stops_the_installation_before_a_disk_is_laid_out() {
    // Requirement: `atomos install` lays each disk out in the cache,
    // made its own; one that cannot be made is said (§6). Technique:
    // example, the cache under a file. Oracle: what is said.
    use atomos_installer::installation::FrontEnd as _;
    let directory = tempfile::tempdir().expect("a directory");
    let file = directory.path().join("a file");
    std::fs::write(&file, b"").expect("written");
    let cache = file.join("cache");
    let output = atomos_output::Output::new(false);
    let mut front = super::Command {
        yes: true,
        cache: Some(&cache),
        output: &output,
    };
    let said = atomos_error::said(&front.staging().expect_err("no cache"));
    assert!(
        said.starts_with(&format!(
            "making {}",
            cache.join("atomos-install").display()
        )),
        "{said}"
    );
}

#[test]
fn this_machine_is_read_under_its_root_its_firmware_s_variables_and_its_mounts() {
    // Technique: example. Oracle: where the kernel and systemd keep them.
    let here = super::this_machine();
    assert_eq!(
        (here.root, here.efivars, here.mounts),
        (
            std::path::Path::new("/"),
            std::path::Path::new("/sys/firmware/efi/efivars"),
            std::path::Path::new(atomos_mounts::MOUNTINFO)
        )
    );
}

#[test]
fn a_disk_that_is_a_file_is_given_the_record_of_what_was_written_beside_it() {
    // Requirement: REQ-TESTIMAGE-11, an installed disk image held to what
    // its version keeps as a build's image is. Technique: equivalence
    // partitions -- disks named by any ending, a record that is not
    // there. Oracle: the files beside them, and the refusal's words.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let record = at.join("gw.manifest.json");
    std::fs::write(&record, "{\"packages\": []}").expect("written");
    let disks = [at.join("disk.raw"), at.join("second.img")];
    super::recorded_beside(&record, disks.iter().map(std::path::PathBuf::as_path)).expect("laid");
    for disk in &disks {
        assert_eq!(
            std::fs::read_to_string(disk.with_extension("manifest.json")).expect("beside"),
            "{\"packages\": []}"
        );
    }
    let gone = at.join("gone.manifest.json");
    let why =
        super::recorded_beside(&gone, std::iter::once(disks[0].as_path())).expect_err("unread");
    let said = format!("{why:#}");
    assert!(
        said.contains("gone.manifest.json, the record of the version written onto")
            && said.contains("disk.raw, beside it as")
            && said.ends_with("(os error 2)"),
        "{said}"
    );
    // A disk that is none of these lays nothing.
    super::recorded_beside(&gone, std::iter::empty()).expect("nothing to lay");
}

#[test]
fn a_disk_no_serial_identifies_is_said_so_where_it_is_confirmed() {
    // R19-7 and the coordinator's rule: the confirmation says plainly
    // that no serial identifies a disk installed as `--disk` names it,
    // with every serial shown of it; a disk its serial identifies is
    // said as before. The oracle is the specification's wording.
    use atomos_installer::serial::Identification;
    let target = |member: u32, identification| atomos_installer::install::Target {
        pool: "data".to_owned(),
        member,
        partition: atomos_image::gpt::Guid::from_bytes([0; 16]),
        serial: format!("S{member}"),
        identification,
        path: std::path::PathBuf::from(format!("/dev/vd{member}")),
        bytes: 1 << 30,
        sector: atomos_image::sector::Size::Bytes512,
        device: true,
        numbers: (254, 16 * member),
        said: format!("vd{member}: 1.0 GiB, not removable"),
    };
    let targets = [
        target(1, Identification::BySerial),
        target(2, Identification::Unidentified { shown: Vec::new() }),
        target(
            3,
            Identification::Unidentified {
                shown: vec![
                    "its USB bridge shows the serial B".to_owned(),
                    "udev names it ata-M_X in /dev/disk/by-id".to_owned(),
                ],
            },
        ),
    ];
    assert_eq!(
        super::overwritten("box", &targets),
        "Everything on /dev/vd1 (vd1: 1.0 GiB, not removable), the disk S1 of the pool data; \
         /dev/vd2 (vd2: 1.0 GiB, not removable), the disk S2 of the pool data; /dev/vd3 (vd3: \
         1.0 GiB, not removable), the disk S3 of the pool data will be overwritten to install \
         box. No serial identifies /dev/vd2: it is the disk S2 only as --disk names it. No \
         serial identifies /dev/vd3 as the disk S3: it is that disk only as --disk names it, \
         and its USB bridge shows the serial B; udev names it ata-M_X in /dev/disk/by-id."
    );
}

#[test]
fn an_image_is_no_machine_to_install_and_is_said_so_before_anything_is_built() {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    std::fs::write(
        at.join(atomos_config::project::FILE),
        "name: x\nsites:\n  - name: here\n    timezone: UTC\n    people: 4\nmachines:\n  - name: gw\n    \
         instances: one\n",
    )
    .expect("a project");
    let image = at.join("image.qcow2");
    std::fs::write(&image, b"QFI\xfb\0\0\0\x03").expect("an image");
    let mut asked = crate::command_line::arguments::Command::Install {
        config: Some(image.clone()),
        settings: at.join("machine.yaml"),
        disks: Vec::new(),
        programs: crate::command_line::arguments::Programs::default(),
        cache: Some(at.join("cache")),
        keys: None,
        beside: None,
        for_another_machine: false,
        image: None,
        sector_size: None,
        unlocking: crate::command_line::arguments::Unlocking::default(),
    };
    let refused =
        super::command(&asked, true, &atomos_output::Output::new(false)).expect_err("no machine");
    assert!(
        refused.to_string().ends_with(
            "is no machine of a project: an installation is of a \
             project's machine"
        ),
        "{}",
        atomos_error::said(refused.as_ref())
    );
    // A virtual machine of a project: its disk is the installer's to
    // write into a file, and nothing is built (decision 0141).
    std::fs::write(at.join("gw.atomos.yaml"), "target: vm\n").expect("a machine");
    atomos_config::recommended::write(at).expect("its choices written");
    let crate::command_line::arguments::Command::Install { config, .. } = &mut asked else {
        unreachable!("an installation asked");
    };
    *config = Some(at.join("gw.atomos.yaml"));
    let refused = atomos_error::said(
        super::command(&asked, true, &atomos_output::Output::new(false))
            .expect_err("a virtual machine")
            .as_ref(),
    );
    assert!(
        refused.contains("gw is a virtual machine, which is installed onto no disk")
            && refused.contains("atomos installer write gw.img")
            && refused.contains("nothing has been built or written"),
        "{refused}"
    );
    assert!(!at.join("gw.efi").exists(), "nothing built");
    // A machine of the test world alone, which nothing delivers
    // (decision 0277 §5): refused, nothing built.
    std::fs::write(at.join("gw.atomos.yaml"), "target: test_world\n").expect("a machine");
    atomos_config::recommended::write(at).expect("its choices written");
    let refused = atomos_error::said(
        super::command(&asked, true, &atomos_output::Output::new(false))
            .expect_err("a machine of the test world")
            .as_ref(),
    );
    assert!(
        refused.contains("gw is of the test world alone, and installed onto no disk")
            && refused.contains("nothing has been built or written"),
        "{refused}"
    );
    assert!(!at.join("gw.efi").exists(), "nothing built");
    // A machine whose vault opens at boot -- by its TPM, or by a
    // passphrase -- with the device's own key, which only atomos Setup
    // makes there as it installs it (decision 0258, D-20261224-0120),
    // and does not make yet (M8.30): refused, nothing built -- it would
    // open its vault at no start.
    for way in ["tpm", "passphrase"] {
        std::fs::write(
            at.join("gw.atomos.yaml"),
            format!(
                "target: installation\nvault:\n  unlock: {way}\npools:\n  - name: data\n    \
                 disks: 1\n    encrypted: true\n    datasets:\n      - name: srv\n        \
                 path: /srv\n"
            ),
        )
        .expect("a machine");
        atomos_config::recommended::write(at).expect("its choices written");
        let refused = atomos_error::said(
            super::command(&asked, true, &atomos_output::Output::new(false))
                .expect_err("a vault that opens at boot")
                .as_ref(),
        );
        assert!(
            refused.contains("gw's vault opens at boot with the device's own key")
                && refused.contains("open its vault at no start")
                && refused.contains("05-setupbundle")
                && refused.contains("06-setupseals")
                && refused.contains("nothing has been written")
                && refused.contains("`unbuilt-tpm-staging`"),
            "{way}: {refused}"
        );
        assert!(!at.join("gw.efi").exists(), "nothing built");
    }
    // Asked for another command, it says so.
    let other = crate::command_line::arguments::Command::Completion {
        shell: crate::command_line::arguments::ShellName::Bash,
    };
    assert!(super::command(&other, true, &atomos_output::Output::new(false)).is_err());
}

#[test]
fn an_installation_beside_another_system_is_refused_before_its_build_where_its_disk_is_not_there() {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    std::fs::write(
        at.join(atomos_config::project::FILE),
        "name: x\nsites:\n  - name: here\n    timezone: UTC\n    people: 4\nmachines:\n  - name: gw\n    \
         instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "users:\n  - name: nick\n    service: false\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(at).expect("its choices written");
    std::fs::write(at.join("gw.settings.yaml"), "hostname: gw\n").expect("settings");
    let asked = crate::command_line::arguments::Command::Install {
        config: Some(at.join("gw.atomos.yaml")),
        settings: at.join("gw.settings.yaml"),
        disks: Vec::new(),
        programs: crate::command_line::arguments::Programs::default(),
        cache: Some(at.join("cache")),
        keys: None,
        beside: Some(at.join("missing.raw")),
        for_another_machine: false,
        image: None,
        sector_size: None,
        unlocking: crate::command_line::arguments::Unlocking::default(),
    };
    let refused =
        super::command(&asked, true, &atomos_output::Output::new(false)).expect_err("no disk");
    assert!(
        refused.to_string().contains("is not there"),
        "{}",
        atomos_error::said(refused.as_ref())
    );
}

/// The files of the project a finished build is installed from, each by
/// its name, and its text.
const FINISHED: [(&str, &str); 5] = [
    (
        atomos_config::project::FILE,
        "name: x\nsites:\n  - name: here\n    timezone: UTC\n    people: 4\nmachines:\n  - name: gw\n    \
         instances: one\n  - name: laptop\n    instances: one\n",
    ),
    (
        "gw.atomos.yaml",
        "pools:\n  - name: data\n    disks: 1\n    datasets:\n      \
         - name: srv\n        path: /srv\n",
    ),
    (
        "gw.settings.yaml",
        "hostname: gw\npools:\n  - pool: data\n    disks: [S1]\n",
    ),
    (
        "laptop.atomos.yaml",
        "users:\n  - name: nick\n    service: false\n",
    ),
    ("laptop.settings.yaml", "hostname: laptop\n"),
];

/// `atomos install` of the machine `config` names, bound by `settings`,
/// from the finished build `image` where one is given -- with nothing
/// else said, and under the cache `cache`.
fn an_installation(
    config: std::path::PathBuf,
    settings: std::path::PathBuf,
    cache: std::path::PathBuf,
    image: Option<std::path::PathBuf>,
) -> crate::command_line::arguments::Command {
    crate::command_line::arguments::Command::Install {
        config: Some(config),
        settings,
        disks: Vec::new(),
        programs: crate::command_line::arguments::Programs::default(),
        cache: Some(cache),
        keys: None,
        beside: None,
        for_another_machine: false,
        image,
        sector_size: None,
        unlocking: crate::command_line::arguments::Unlocking::default(),
    }
}

#[test]
fn an_installation_is_of_one_machine_and_of_its_finished_build_as_recorded() {
    // Partition of what it is given: a project of two machines, refused
    // as more than one -- a disk is one machine's -- and one machine's
    // finished build whose record is not beside it, refused before
    // anything is written: a finished build is installed only as its
    // record names it (decision 0067's record, read as it is held).
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    for (file, text) in FINISHED {
        std::fs::write(at.join(file), text).expect("written");
    }
    atomos_config::recommended::write(at).expect("its choices written");
    let output = atomos_output::Output::new(false);
    let both = an_installation(
        at.join(atomos_config::project::FILE),
        at.join("gw.settings.yaml"),
        at.join("cache"),
        None,
    );
    let refused = atomos_error::said(
        super::command(&both, true, &output)
            .expect_err("two machines")
            .as_ref(),
    );
    assert_eq!(
        refused,
        "an installation is of one machine, and this names 2: name the machine"
    );
    let uki = at.join("gw.efi");
    let unrecorded = an_installation(
        at.join("gw.atomos.yaml"),
        at.join("gw.settings.yaml"),
        at.join("cache"),
        Some(uki.clone()),
    );
    let refused = atomos_error::said(
        super::command(&unrecorded, true, &output)
            .expect_err("no record")
            .as_ref(),
    );
    assert!(
        refused.starts_with(&format!(
            "reading {}, the record its build wrote beside {}: a finished build is installed \
             only as its record names it",
            at.join("gw.manifest.json").display(),
            uki.display()
        )),
        "{refused}"
    );
}

#[test]
fn a_finished_build_is_installed_as_it_was_built_and_nothing_is_built() {
    // Root's way: built beforehand by its owner, installed by --image,
    // onto a disk of its own and beside another system.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    for (file, text) in FINISHED {
        std::fs::write(at.join(file), text).expect("written");
    }
    atomos_config::recommended::write(at).expect("its choices written");
    let image = vec![7; 3 * atomos_image::verity::BLOCK];
    let held = atomos_image::verity::write(&image, [1; 32]).expect("held");
    let uki =
        crate::slot::tests::a_uki_of(atomos_image::uki::Section::Cmdline, &held.verity.cmdline());
    let system = [
        image.as_slice(),
        held.partition.as_slice(),
        b"MZ, systemd-boot".as_slice(),
    ];
    let disk = at.join("disk.raw");
    std::fs::File::create(&disk)
        .and_then(|file| file.set_len(64 << 30))
        .expect("a disk");
    let keys = at.join("keys");
    std::fs::create_dir_all(&keys).expect("made");
    let asked = |name: &str,
                 image: std::path::PathBuf,
                 (disks, beside): (Vec<String>, Option<std::path::PathBuf>)| {
        crate::command_line::arguments::Command::Install {
            config: Some(at.join(format!("{name}.atomos.yaml"))),
            settings: at.join(format!("{name}.settings.yaml")),
            disks,
            programs: crate::command_line::arguments::Programs::default(),
            cache: Some(at.join("cache")),
            keys: Some(keys.clone()),
            beside,
            for_another_machine: false,
            image: Some(image),
            sector_size: None,
            unlocking: crate::command_line::arguments::Unlocking::default(),
        }
    };
    let output = atomos_output::Output::new(false);
    let installed = |name: &str, image, disks| {
        super::command(&asked(name, image, disks), true, &output)
            .map_err(|error| atomos_error::said(error.as_ref()))
    };
    let gw = super::finished::tests::a_build(
        at,
        ("gw", "gw"),
        (&uki, system),
        crate::slot::tests::RECORDED,
    );
    let onto = || (vec![format!("S1={}", disk.display())], None);
    // A build whose record says nothing of what it needs of a machine:
    // refused before the disk is written.
    let record = gw.with_extension("manifest.json");
    let kept = std::fs::read_to_string(&record).expect("the record");
    let mut without: atomos_json::Value = atomos_json::from_str(&kept).expect("JSON");
    if let Some(fields) = without.as_object_mut() {
        fields.remove("requirements");
    }
    std::fs::write(&record, without.to_string()).expect("written");
    let why = installed("gw", gw.clone(), onto()).expect_err("no requirements");
    assert!(
        why.contains("says nothing of what the image needs"),
        "{why}"
    );
    std::fs::write(&record, kept).expect("restored");
    installed("gw", gw, onto()).expect("installed onto its disk");
    assert_eq!(atomos_image::read::image(&disk).expect("read").uki, uki);
    let beside = at.join("beside.raw");
    super::beside::tests::a_disk_beside_another_system(&beside, &[], "Basic data partition");
    let laptop = super::finished::tests::a_build(
        at,
        ("laptop", "laptop"),
        (&uki, system),
        crate::slot::tests::RECORDED,
    );
    installed("laptop", laptop, (Vec::new(), Some(beside))).expect("installed beside");
}

/// What tells whether anything was written to the file at `path`: its
/// length, the blocks it has on its file system, when it was last
/// written, and its first four kibibytes -- a sparse disk of many
/// gibibytes, which an installation that wrote anything to it would
/// change.
fn written_state(path: &std::path::Path) -> (u64, u64, i64, i64, Vec<u8>) {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::metadata(path).expect("there");
    let mut start = vec![0; 4096];
    std::io::Read::read_exact(&mut std::fs::File::open(path).expect("opened"), &mut start)
        .expect("read");
    (
        metadata.len(),
        metadata.blocks(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        start,
    )
}

/// The project of the gateway `gw` in `at`, its pool `data` on two
/// disks, S1 and S2, and a finished build of it: the build's UKI, and
/// where it is.
fn a_pool_of_two(at: &std::path::Path) -> (std::path::PathBuf, Vec<u8>) {
    for (file, text) in FINISHED {
        std::fs::write(at.join(file), text).expect("written");
    }
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - \
         name: srv\n        path: /srv\n",
    )
    .expect("written");
    std::fs::write(
        at.join("gw.settings.yaml"),
        "hostname: gw\npools:\n  - pool: data\n    disks: [S1, S2]\n",
    )
    .expect("written");
    atomos_config::recommended::write(at).expect("its choices written");
    let image = vec![7; 3 * atomos_image::verity::BLOCK];
    let held = atomos_image::verity::write(&image, [1; 32]).expect("held");
    let uki =
        crate::slot::tests::a_uki_of(atomos_image::uki::Section::Cmdline, &held.verity.cmdline());
    let system = [
        image.as_slice(),
        held.partition.as_slice(),
        b"MZ, systemd-boot".as_slice(),
    ];
    let gw = super::finished::tests::a_build(
        at,
        ("gw", "gw"),
        (&uki, system),
        crate::slot::tests::RECORDED,
    );
    std::fs::create_dir_all(at.join("keys")).expect("made");
    (gw, uki)
}

/// `atomos install` of the finished build `gw` of [`a_pool_of_two`] in
/// `at` onto `first` and `second`, as root installs one: without
/// asking, as under `--yes`.
fn installed_onto_two(
    at: &std::path::Path,
    gw: &std::path::Path,
    [first, second]: [&std::path::Path; 2],
) -> Result<(), String> {
    let asked = crate::command_line::arguments::Command::Install {
        config: Some(at.join("gw.atomos.yaml")),
        settings: at.join("gw.settings.yaml"),
        disks: vec![
            format!("S1={}", first.display()),
            format!("S2={}", second.display()),
        ],
        programs: crate::command_line::arguments::Programs::default(),
        cache: Some(at.join("cache")),
        keys: Some(at.join("keys")),
        beside: None,
        for_another_machine: false,
        image: Some(gw.to_path_buf()),
        sector_size: None,
        unlocking: crate::command_line::arguments::Unlocking::default(),
    };
    super::command(&asked, true, &atomos_output::Output::new(false))
        .map_err(|error| atomos_error::said(error.as_ref()))
}

/// A disk of this machine that no source shows a serial of -- a loop
/// device's, a software RAID's -- which admission refuses to anyone but
/// root: a disk that shows its own serial is refused for it before
/// root is asked (`atomos_installer::serial`). A machine with none
/// fails the test, saying so.
fn a_disk_no_serial_shows() -> std::path::PathBuf {
    use atomos_installer::serial::{Identification, Reader, Sources, identified};
    let unidentified = |disk: &std::path::Path| {
        atomos_installer::admission::Found::at(disk).is_ok_and(|found| {
            identified("S2", &found, &Sources::this(), Reader::Nobody).is_ok_and(|identification| {
                identification == Identification::Unidentified { shown: Vec::new() }
            })
        })
    };
    atomos_testkit::disks::disks_of_this_machine()
        .find(|disk| unidentified(disk))
        .expect(
            "a disk of this machine that shows no serial, which the refusal of root is \
             shown on: a loop device does (losetup), and this machine has none",
        )
}

#[test]
fn a_refusal_of_any_disk_comes_before_any_is_written_and_a_mended_one_is_written() {
    // State transition (decision 0133: every check before the first
    // byte; draft 0285's CLI-055: what would stop a command is checked
    // before its first step): the disks of a pool of two admitted
    // before either is written. The second refused -- by each refusal
    // of the admission's partition -- leaves the first as it was,
    // byte for byte, and the refusal names the second disk and its
    // pool; the second mended, both are written and read back.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let (gw, uki) = a_pool_of_two(at);
    let a_disk = |path: &std::path::Path| {
        std::fs::File::create(path)
            .and_then(|file| {
                file.set_len(64 << 30)?;
                std::os::unix::fs::FileExt::write_all_at(&file, b"there before", 0)
            })
            .expect("a disk");
    };
    let first = at.join("first.raw");
    a_disk(&first);
    let installed = |second: &std::path::Path| installed_onto_two(at, &gw, [&first, second]);
    let before = written_state(&first);
    let second = at.join("second.raw");
    let empty = at.join("empty.raw");
    std::fs::write(&empty, b"").expect("written");
    let fifo = at.join("fifo");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &fifo,
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a FIFO");
    let mut refusals = vec![
        (second.clone(), format!("{} is not there", second.display())),
        (
            empty.clone(),
            format!("{} is an empty file", empty.display()),
        ),
        (
            fifo.clone(),
            format!("{} is neither a disk nor a file", fifo.display()),
        ),
        (
            at.to_path_buf(),
            format!("{} is neither a disk nor a file", at.display()),
        ),
    ];
    // Root writes any file and any disk: only where this is not root, a
    // file of a disk's size this user may only read -- admitted to be
    // written, not to be read -- and a disk of this machine, refused
    // with root asked first. The disk is one no source shows a serial
    // of, a loop device's: a disk that shows its own is refused for
    // its serial before root is asked (`atomos_installer::serial`).
    if !atomos_syscall::process::geteuid().is_root() {
        let fixed = at.join("fixed.raw");
        a_disk(&fixed);
        atomos_testkit::mode::set(&fixed, 0o444).expect("read-only");
        refusals.push((fixed.clone(), format!("cannot write {}", fixed.display())));
        let disk = a_disk_no_serial_shows();
        refusals.push((
            disk.clone(),
            format!("writing onto {} needs root", disk.display()),
        ));
    }
    for (second, refusal) in refusals {
        let why = installed(&second).expect_err("refused");
        assert!(
            why.starts_with(&format!("the disk S2 of the pool data: {refusal}"))
                && why.contains("nothing has been written"),
            "{why}"
        );
        assert_eq!(
            written_state(&first),
            before,
            "{} was written",
            first.display()
        );
    }
    // One disk named for both members, by its name or by another name of
    // it -- a hard link: written twice, the second would be written over
    // the first.
    let hard = at.join("hard.raw");
    std::fs::hard_link(&first, &hard).expect("a hard link");
    for second in [&first, &hard] {
        let why = installed(second).expect_err("named twice");
        assert!(
            why.starts_with(&format!(
                "{} is the disk {} is, named for both S1 and S2: a disk is one member of one \
                 pool",
                second.display(),
                first.display()
            )),
            "{why}"
        );
        assert_eq!(
            written_state(&first),
            before,
            "{} was written",
            first.display()
        );
    }
    // Mended: both written, and each holds what was built.
    a_disk(&second);
    installed(&second).expect("installed onto both disks");
    for disk in [&first, &second] {
        assert_eq!(atomos_image::read::image(disk).expect("read").uki, uki);
    }
}

#[test]
fn a_disk_is_named_by_its_serial_and_its_path_and_once() {
    let named = named_disks(&["S1=/tmp/a".to_owned(), "S2=/dev/sdb".to_owned()]).expect("named");
    assert_eq!(named["S1"], std::path::PathBuf::from("/tmp/a"));
    for wrong in ["S1", "=/tmp/a", "S1="] {
        assert!(named_disks(&[wrong.to_owned()]).is_err(), "{wrong}");
    }
    let twice = named_disks(&["S1=/a".to_owned(), "S1=/b".to_owned()]).expect_err("twice");
    assert!(
        twice.to_string().contains("twice"),
        "{}",
        atomos_error::said(twice.as_ref())
    );
}

/// The settings of the gateway `gw`: its private network on a bond of
/// two sockets, its uplink on a socket of its own named by its slot.
fn wired() -> atomos_settings::Settings {
    atomos_settings::Settings::read(
        "hostname: gw\nbonds:\n  - name: trunk\n    sockets: [a4:bb:6d:00:1f:02, \
         a4:bb:6d:00:1f:03]\nnetworks:\n  - network: private\n    socket: trunk\n    \
         tagged: false\n  - network: guests\n    socket: trunk\n    tagged: true\n  - \
         network: uplink\n    socket: pci-0000:04:00.0\n    tagged: false\n",
    )
    .expect("settings")
}

/// A machine's root at `root` with the network interfaces `interfaces`:
/// each its name, its hardware address and the PCI slot of its device.
fn a_root_with(root: &std::path::Path, interfaces: &[(&str, &str, &str)]) {
    for (name, address, slot) in interfaces {
        let at = root.join("sys/class/net").join(name);
        std::fs::create_dir_all(&at).expect("made");
        std::fs::write(at.join("address"), format!("{address}\n")).expect("written");
        let device = root.join("sys/devices/pci0000:00").join(slot);
        std::fs::create_dir_all(&device).expect("made");
        std::os::unix::fs::symlink(&device, at.join("device")).expect("a link");
    }
    // An interface of no device, as the loopback is.
    let lo = root.join("sys/class/net/lo");
    std::fs::create_dir_all(&lo).expect("made");
    std::fs::write(lo.join("address"), "00:00:00:00:00:00\n").expect("written");
}

#[test]
fn a_selection_that_is_not_this_machine_s_is_said_not_detected_with_what_to_check() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    let settings = wired();
    // A bond's sockets each, then a socket of its own, each once.
    assert_eq!(
        super::sockets_named(&settings),
        ["a4:bb:6d:00:1f:02", "a4:bb:6d:00:1f:03", "pci-0000:04:00.0"]
    );
    // On the machine itself, every socket there, its disks fixed in it:
    // nothing to say.
    a_root_with(
        root,
        &[
            ("enp3s0f0", "a4:bb:6d:00:1f:02", "0000:03:00.0"),
            ("enp3s0f1", "a4:bb:6d:00:1f:03", "0000:03:00.1"),
            ("enp4s0", "02:00:00:00:00:04", "0000:04:00.0"),
        ],
    );
    assert_eq!(
        super::sockets_here(root),
        [
            "00:00:00:00:00:00",
            "02:00:00:00:00:04",
            "a4:bb:6d:00:1f:02",
            "a4:bb:6d:00:1f:03",
            "pci-0000:03:00.0",
            "pci-0000:03:00.1",
            "pci-0000:04:00.0",
        ]
        .map(str::to_owned)
        .into()
    );
    assert!(super::selection_not_detected(&settings, &super::Destination::This, root).is_none());
    // For another machine: said, with why and what to check there.
    let another = super::Destination::Another("a disk is a file".to_owned());
    let warning =
        super::selection_not_detected(&settings, &another, root).expect("said for another");
    assert_eq!(warning.entry.id, "hardware-selection-not-detected");
    assert_eq!(
        warning.text,
        "the hardware selection -- which socket each network is on, which disk each pool is \
         -- is gw's, as its settings name it, and was NOT DETECTED on the machine installing \
         it: the disks are for another machine: a disk is a file. Before the disks go into \
         gw and it first starts, check on gw that each socket the settings name -- \
         a4:bb:6d:00:1f:02, a4:bb:6d:00:1f:03, pci-0000:04:00.0 -- is there and that each \
         pool's disk is the one its serial names: a network bound to a socket the machine \
         does not have does not come up. `atomos doctor` on gw says whether it carries the \
         image; installed on gw itself, the selection is detected"
    );
    // On a machine without them -- the build PC -- said, naming those
    // not there, even for disks fixed in it.
    let elsewhere = directory.path().join("build-pc");
    a_root_with(&elsewhere, &[("eno1", "02:00:00:00:00:09", "0000:00:1f.6")]);
    let warning = super::selection_not_detected(&settings, &another, &elsewhere)
        .expect("said on the build PC");
    assert!(
        warning.text.contains(
            "the disks are for another machine: a disk is a file; and the sockets \
             a4:bb:6d:00:1f:02, a4:bb:6d:00:1f:03, pci-0000:04:00.0 are not on this machine"
        ),
        "{}",
        warning.text
    );
    assert!(
        super::selection_not_detected(&settings, &super::Destination::This, &elsewhere)
            .expect("said")
            .text
            .contains("NOT DETECTED on the machine installing it: the sockets"),
    );
    // Settings that bind no network: said for another machine, nothing
    // to check of sockets; nothing on the machine itself.
    let unwired = atomos_settings::Settings::read("hostname: box\n").expect("settings");
    let warning =
        super::selection_not_detected(&unwired, &another, &elsewhere).expect("said for another");
    assert!(
        warning
            .text
            .contains("check on box that each pool's disk is the one its serial names"),
        "{}",
        warning.text
    );
    assert!(
        super::selection_not_detected(&unwired, &super::Destination::This, &elsewhere).is_none()
    );
    // Said where it is, and only there.
    let output = atomos_output::Output::new(false);
    assert!(super::selection_said(&output, &settings, &another, root));
    assert!(!super::selection_said(
        &output,
        &settings,
        &super::Destination::This,
        root
    ));
    // A machine's root that has no interfaces to read, and an interface
    // whose address cannot be read.
    assert!(super::sockets_here(&directory.path().join("nothing")).is_empty());
    let unread = directory.path().join("unread");
    std::fs::create_dir_all(unread.join("sys/class/net/wwan0")).expect("made");
    assert!(super::sockets_here(&unread).is_empty());
}

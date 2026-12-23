// SPDX-License-Identifier: Apache-2.0

//! The tests of `atomos test`: what it reads of an image and a project,
//! what it asks of each machine and what it says of it.

use std::path::Path;

use atomos_image::uki::Section;
use atomos_quantity_notation::{Memory, Notation, Rounding};
use atomos_test_world::claim::Argv;
use clap::Parser as _;

use super::running::lines_of;
use super::{Declared, Report, a_configuration, paired, prober_doubts_itself, testable};
use crate::command_line::arguments::ReportFormat;

/// Verifies: REQ-BUILD-741. Technique: partition. Oracle: specification.
///
/// What `atomos test` built of a project's machines at once, each by its
/// name in the project's order; a build that failed pairs nothing and is
/// what the command says.
#[test]
fn each_machine_built_at_once_is_paired_with_its_name_and_a_failed_build_with_none() {
    assert_eq!(
        paired(vec!["gw", "files"], Ok(vec![1, 2])).expect("built"),
        [("gw", 1), ("files", 2)]
    );
    let failed = paired(vec!["gw"], Err::<Vec<u8>, _>(anyhow::anyhow!("gw failed")))
        .expect_err("a build failed");
    assert_eq!(failed.to_string(), "gw failed");
}

/// An image that carries `networks` and `claims` and is wired by
/// `wires`, and nothing else: a UKI of no bytes.
pub(super) fn wired(networks: &str, claims: &str, wires: Vec<super::plan::Wire>) -> super::Carried {
    super::Carried {
        sources: None,
        image: atomos_image::read::Image {
            format: atomos_image::read::Format::Uki,
            uki: Vec::new(),
            started: None,
            members: None,
            partitions: Vec::new(),
            entry: None,
        },
        system: None,
        memory: super::plan::memory(0, 0),
        nvme: 0,
        processors: std::num::NonZeroU32::MIN,
        claims: claims_of(claims),
        networks: networks.to_owned(),
        world: String::new(),
        fitted: false,
        serial_console: false,
        vault: None,
        providers: Vec::new(),
        clocks: Vec::new(),
        pages: Vec::new(),
        members: Vec::new(),
        partitions: Vec::new(),
        keeper: None,
        tunnels: Vec::new(),
        names: Vec::new(),
        radios: Vec::new(),
        feeds: Vec::new(),
        hub: None,
        cluster: Vec::new(),
        linked: Vec::new(),
        wires,
    }
}

/// The claims of `text`, a test's claims file every line of which is
/// one.
pub(crate) fn claims_of(text: &str) -> Vec<atomos_test_world::claim::Claim> {
    super::claims(text).unwrap_or_else(|why| panic!("a test's claims: {why}"))
}

/// A claim of `id` from `origin` that asks `check`, as the build makes
/// one about what the machine does: of level four.
pub(super) fn claimed(
    id: &str,
    origin: &str,
    check: atomos_test_world::claim::Check,
) -> atomos_test_world::claim::Claim {
    atomos_test_world::claim::Claim {
        id: id.to_owned(),
        level: atomos_test_world::claim::Level::Four,
        origin: origin.to_owned(),
        check,
    }
}

/// A wire whose prober's card is `prober`, carrying `network` untagged.
pub(super) fn wire(prober: &str, network: &str) -> super::plan::Wire {
    super::plan::Wire {
        placed: super::plan::Placed::Anywhere,
        card: "52:54:00:00:00:01".to_owned(),
        prober: prober.to_owned(),
        carries: vec![(network.to_owned(), false)],
    }
}

#[test]
fn an_image_s_project_keys_are_the_directory_its_machine_s_keys_lie_in() {
    let of = |keys: Option<&str>| {
        let keys = keys.map(std::path::PathBuf::from);
        super::image_s_project_keys(keys.as_ref())
    };
    let project = Some(Path::new("atomos.project.keys").to_path_buf());
    // As a project lays them out, relative or not, with a slash after.
    assert_eq!(of(Some("atomos.project.keys/gw")), project);
    assert_eq!(of(Some("atomos.project.keys/gw/")), project);
    assert_eq!(
        of(Some("/srv/office/atomos.project.keys/gw")),
        Some(Path::new("/srv/office/atomos.project.keys").to_path_buf())
    );
    // A directory named alone lies in the working directory.
    assert_eq!(of(Some("gw")), Some(Path::new(".").to_path_buf()));
    assert_eq!(of(Some("gw/.")), Some(Path::new(".").to_path_buf()));
    // The working directory, or one above it, lies in the one above
    // that (the review of projectdbkey, finding 3): `--keys .` from
    // within `atomos.project.keys/gw` names `atomos.project.keys`.
    assert_eq!(of(Some(".")), Some(Path::new("./..").to_path_buf()));
    assert_eq!(of(Some("./")), Some(Path::new("./..").to_path_buf()));
    assert_eq!(of(Some("..")), Some(Path::new("..").join("..")));
    assert_eq!(
        of(Some("atomos.project.keys/gw/..")),
        Some(Path::new("atomos.project.keys/gw/../..").to_path_buf())
    );
    // Nothing in the name: none.
    assert_eq!(of(Some("")), None);
    // The root lies in none, and nothing named names none.
    assert_eq!(of(Some("/")), None);
    assert_eq!(of(None), None);
}

/// Verifies: REQ-CLI-296. Technique: decision-table. Oracle: specification.
///
/// A file a build wrote beside its UKI is refused naming the UKI, the
/// image the test boots, and saying what the file given is; any other file
/// is read as it is (realuse-r17-4): every file of a build, its UKI there
/// or not, and files no build writes beside one. The expected words are
/// the brief's, "test laptop.efi, the image this build made;
/// laptop.root.raw is its root file system", each file named as the build
/// names it (`placing::Named`).
#[test]
fn a_file_a_build_wrote_beside_its_image_is_refused_naming_the_image() {
    use crate::placing::File;
    let at = tempfile::Builder::new()
        .prefix("atomos-cli-beside-")
        .tempdir()
        .expect("a directory of the test's own");
    let output = at.path().join("laptop.efi");
    let named = crate::placing::Named::new(
        Some(output.as_path()),
        &atomos_config::recommended::alone("laptop.atomos.yaml", "laptop", "target: vm\n")
            .expect("a configuration"),
    );
    let files = [
        (named.system(), File::System),
        (named.verity(), File::Verity),
        (named.loader(), File::Loader),
        (named.record(), File::Record),
        (named.sbom(), File::Bill),
        (named.containers(), File::Containers),
        (named.settings(), File::Settings),
    ];
    for (file, _) in &files {
        std::fs::write(file, b"written by a build").expect("written");
    }
    // Its UKI not beside them: each is read as it is.
    for (file, _) in &files {
        super::beside_its_uki(file).expect("read as it is");
    }
    std::fs::write(named.uki(), b"MZ").expect("the UKI");
    let uki = named.uki().display().to_string();
    for (file, which) in &files {
        let refused = super::beside_its_uki(file).expect_err("refused");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            format!(
                "test {uki}, the image this build made; {} is {}",
                file.display(),
                which.what()
            )
        );
    }
    let system = super::beside_its_uki(&named.system()).expect_err("refused");
    assert!(
        atomos_error::said(system.as_ref()).ends_with("laptop.root.raw is its root file system"),
        "{}",
        atomos_error::said(system.as_ref())
    );
    // The UKI itself, an installed disk and a configuration: read as they are.
    for other in ["laptop.efi", "laptop.img", "laptop.atomos.yaml"] {
        let other = at.path().join(other);
        std::fs::write(&other, b"bytes").expect("written");
        super::beside_its_uki(&other).expect("read as it is");
    }
}

#[test]
fn every_machine_of_a_test_is_given_its_own_disks_for_its_pools() {
    // PF-1: a neighbour with a pool waited a minute at boot for the
    // members its ESP listed and no disk held. The image and each
    // neighbour are given theirs in one run's directory, apart.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let mut carried = wired("", "", Vec::new());
    carried.members = super::stand_in::drawn(
        &[atomos_config::expectations::wire::Members {
            pool: "data".to_owned(),
            disks: 1,
            least: 0,
        }],
        &[],
    )
    .expect("drawn");
    let image = carried.stood_in(at, "image", "gw01").expect("the image's");
    let neighbour = carried
        .stood_in(at, "files", "files")
        .expect("the neighbour's");
    assert_eq!(image, [at.join("image.member-data-1.raw")]);
    assert_eq!(neighbour, [at.join("files.member-data-1.raw")]);
    assert!(image.iter().chain(&neighbour).all(|disk| disk.is_file()));
    // And where one cannot be made, the machine it was for is named.
    let refused = carried
        .stood_in(&at.join("absent"), "files", "files")
        .expect_err("no directory");
    assert_eq!(refused.to_string(), "files: the disks of its pools");
}

#[test]
fn a_machine_tested_alone_depends_on_the_world_on_each_network_it_is_wired_to() {
    // Alone, every network it joins is the world's: the prober leases
    // it an address on the one it joins by DHCP and is wired to, and
    // resolves for it -- and on one it is not wired to, nothing.
    let networks = "wan\tconsumer\tdhcp\t-\texposed\t-\t-\t-\t-\t-\n\
                        lan\tprovider\t10.0.0.1/24\t-\t-\t-\t-\t-\t-\t-\n";
    let alone = |networks: &str, on: &str| {
        wired(networks, "", vec![wire("52:54:00:00:00:02", on)]).world_beside(&[])
    };
    let world = alone(networks, "wan").expect("networks");
    assert!(world.leases && world.resolves, "{world:?}");
    assert!(!world.dials && !world.aired && !world.ways_out, "{world:?}");
    let world = alone(networks, "lan").expect("networks");
    assert!(!world.leases && !world.resolves, "{world:?}");
    // A line of another form is said by its number, never passed over.
    let refused = alone(&format!("{networks}wan\tconsumer\n"), "wan").expect_err("a wrong line");
    assert_eq!(
        refused.to_string(),
        "its networks, line 3 has no column `address`: write it, a tab before it"
    );
}

/// Verifies: REQ-TEST-852. Technique: partition. Oracle: specification
/// -- the image in its memory or the one the command line names, each
/// machine beside it in its own, the prober where the image has a wire,
/// each at what its boot reserves it at (`atomos_qemu::reservation::needed`:
/// the prober shows on no screen); its claims asked once, twice
/// again for each disturbance, once more where it is broken.
#[test]
fn a_test_needs_its_image_the_machines_beside_it_and_the_prober_at_once() {
    use atomos_qemu::reservation::{OWN, OWN_SHOWN};

    use crate::command_line::arguments::LeftOut;

    let directory = a_project_s_directory(&["desk"]);
    let at = directory.path();
    let desk = a_machine_beside(&at.join("desk"), &at.join("keys"), "desk");
    let beside = std::slice::from_ref(&desk);
    let asking = crate::vault::Asking::new(true);
    let proofs = atomos_modulekit::proofs::Kept::new();
    let mebibytes = |count: u64| count << 20;
    // No wire: no prober. Every disturbance but the clock's applies to
    // a machine of no network -- its cables, its disk, a reset and a
    // reboot -- and it is broken: ten rounds of its three claims.
    let alone = wired(
        "",
        "a:1\t4\tx:1\tcommand-succeeds\ttrue\n\
         b:2\t4\tx:2\tcommand-succeeds\ttrue\n\
         c:3\t4\tx:3\tcommand-succeeds\ttrue\n",
        Vec::new(),
    );
    let asked = super::Asked {
        memory: std::num::NonZeroU64::new(2048),
        left_out: &[LeftOut::Time],
        ..asked_plainly(&asking, &proofs)
    };
    let need = super::needed(&alone, beside, &asked).expect("its networks read");
    assert_eq!(
        need.memory,
        mebibytes(2048 + desk.carried.memory.get() + 2 * (OWN + OWN_SHOWN))
    );
    assert_eq!(
        need.processors,
        1 + u64::from(desk.carried.processors.get())
    );
    assert_eq!(need.asks, 3 * 10);
    // On a wire, the prober beside them, in its memory and a processor
    // of its own; neither disturbed nor broken, one round.
    let on_a_wire = wired(
        "",
        "a:1\t4\tx:1\tcommand-succeeds\ttrue\n",
        vec![wire("52:54:00:00:00:02", "lan")],
    );
    let asked = super::Asked {
        breaking: false,
        left_out: &[LeftOut::Disturbing],
        ..asked_plainly(&asking, &proofs)
    };
    let need = super::needed(&on_a_wire, beside, &asked).expect("its networks read");
    assert_eq!(
        need.memory,
        mebibytes(
            on_a_wire.memory.get()
                + desk.carried.memory.get()
                + super::PROBER_MEMORY.get()
                + 3 * OWN
                + 2 * OWN_SHOWN
        )
    );
    assert_eq!(
        need.processors,
        2 + u64::from(desk.carried.processors.get())
    );
    assert_eq!(need.asks, 1);
}

/// Verifies: REQ-TEST-852. Technique: differential (the plan against the
/// boot's reservation, `atomos_qemu::reservation::needed` over the one
/// list of machines a boot starts), partition (with and without the
/// prober). Oracle: specification -- a test is planned at exactly what
/// its boot reserves, the prober on no screen.
#[test]
fn a_test_is_planned_at_what_its_boot_reserves() {
    use atomos_qemu::machine::Display;

    let directory = a_project_s_directory(&["desk"]);
    let at = directory.path();
    let desk = a_machine_beside(&at.join("desk"), &at.join("keys"), "desk");
    let beside = std::slice::from_ref(&desk);
    let asking = crate::vault::Asking::new(true);
    let proofs = atomos_modulekit::proofs::Kept::new();
    let asked = asked_plainly(&asking, &proofs);
    let claims = "a:1\t4\tx:1\tcommand-succeeds\ttrue\n";
    for (image, prober) in [
        (wired("", claims, Vec::new()), false),
        (
            wired("", claims, vec![wire("52:54:00:00:00:02", "lan")]),
            true,
        ),
    ] {
        let machines = super::started(
            ("the image", image.memory, image.processors),
            prober,
            beside,
        );
        let reserved: u64 = (machines.iter())
            .map(|(_, memory, _, display)| atomos_qemu::reservation::needed(*memory, *display))
            .sum();
        let need = super::needed(&image, beside, &asked).expect("its networks read");
        assert_eq!(need.memory, reserved << 20, "prober {prober}");
        let shown: Vec<(&str, Display)> = (machines.iter())
            .map(|(name, _, _, display)| (*name, *display))
            .collect();
        let mut expected = vec![
            ("desk", Display::OF_A_MACHINE),
            ("the image", Display::OF_A_MACHINE),
        ];
        if prober {
            expected.push(("the prober", Display::None));
        }
        assert_eq!(shown, expected);
    }
}

/// Verifies: REQ-TEST-900. Technique: boundary. Oracle: specification.
///
/// A test of one machine says first what its machines need of what this
/// machine has free, and is refused where they need more memory than is
/// free, naming `--memory` (realuse-r2): the machine under test given
/// memory that fits beside its neighbour and the prober, and a MiB more.
#[test]
fn a_test_of_one_machine_says_what_it_needs_and_is_refused_where_it_does_not_fit() {
    use crate::command_line::arguments::LeftOut;

    let directory = a_project_s_directory(&["gw"]);
    let at = directory.path();
    let gw = a_machine_beside(&at.join("gw"), &at.join("keys"), "gw");
    let beside = std::slice::from_ref(&gw);
    let asking = crate::vault::Asking::new(true);
    let proofs = atomos_modulekit::proofs::Kept::new();
    let files = wired("", "a:1\n", vec![wire("52:54:00:00:00:02", "lan")]);
    let ran = std::sync::atomic::AtomicUsize::new(0);
    let test = || {
        ran.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    };
    let given = |memory| super::Asked {
        memory: std::num::NonZeroU64::new(memory),
        left_out: &[LeftOut::Disturbing],
        ..asked_plainly(&asking, &proofs)
    };
    // The host has free exactly what the machines need with 1024 MiB given
    // the machine under test.
    let free = super::needed(&files, beside, &given(1024))
        .expect("needed")
        .memory;
    let room = || {
        Ok(super::concurrency::Room {
            memory: free,
            processors: Some(64),
            there: 64,
            brokered: false,
        })
    };
    let (output, kept) = atomos_output::Output::kept(false);
    super::alone_in(
        ("files", &files, beside),
        (&given(1024), room),
        &output,
        test,
    )
    .expect("it fits");
    assert_eq!(ran.load(std::sync::atomic::Ordering::SeqCst), 1);
    let needs = format!(
        "note: The test of files needs {} of the {} free",
        Memory(free).written_rounded(Rounding::Up, &Notation::ENGLISH),
        Memory(free).written_rounded(Rounding::Down, &Notation::ENGLISH)
    );
    assert!(kept.status().contains(&needs), "{}", kept.status());
    // A MiB more: refused, nothing started, its error the command's.
    let (output, kept) = atomos_output::Output::kept(false);
    let refused = super::alone_in(
        ("files", &files, beside),
        (&given(1025), room),
        &output,
        test,
    )
    .expect_err("refused");
    let refusal = format!(
        "files: not tested: its machines need {} together, QEMU's own beside each, and {} is \
         free -- a machine given memory the host does not have is swapped or killed, and its \
         claims fail for that. Free memory -- or, where the machine under test's own is what \
         does not fit, give it less with --memory <MiB>",
        Memory(free + (1 << 20)).written_rounded(Rounding::Up, &Notation::ENGLISH),
        Memory(free).written_rounded(Rounding::Down, &Notation::ENGLISH)
    );
    assert_eq!(refused.to_string(), refusal);
    assert_eq!(
        ran.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "not started"
    );
    // Said once, as the command's error: the run's output stays as it was.
    assert_eq!(kept.status(), "", "nothing planned, nothing noted");
    // And on what this machine has free now, as `atomos test` asks: the
    // machine under test given 64 MiB fits any host the tests run on.
    let (output, kept) = atomos_output::Output::kept(false);
    super::alone(("files", &files, beside), &given(64), &output, test).expect("it fits here");
    assert_eq!(ran.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(
        kept.status().contains("note: The test of files needs "),
        "{}",
        kept.status()
    );
}

/// The machine `name` of a project as one booted beside the machine
/// under test has it ([`super::Built::beside`]), of its build in
/// `directory` with its project's db key in `keys`: an image that carries no
/// claim, and the passphrase its build had for its vault.
pub(super) fn a_machine_beside(directory: &Path, keys: &Path, name: &str) -> super::Neighbour {
    let (uki_of, _) = an_image_carrying(directory, "");
    let uki = directory.join("image.efi");
    std::fs::write(&uki, uki_of("")).expect("written");
    let passphrase = atomos_secret::SecretBox::from(String::from("its build's own"));
    let built = super::Built {
        place: crate::reading::Place::File(directory.join(format!("{name}.atomos.yaml"))),
        run: directory.join("run"),
        made: crate::build::Made {
            measured: crate::testing::measuring::Measured::default(),
            uki,
            warnings: Vec::new(),
            files: crate::sarif::Files::default(),
            // The vault its build carried, as its text: what the copy
            // beside it is made from.
            vault: Some(("its build's vault".to_owned(), passphrase)),
            class: None,
            lock: None,
            record: directory.join("record"),
            cached: std::collections::BTreeSet::new(),
            sources: Vec::new(),
        },
        vault: directory.join("vault"),
        keys: keys.to_owned(),
        root: directory.join("root"),
        project_keys: keys.to_owned(),
    };
    built
        .beside_by(name, crate::testing::enrolling::tests::a_run_s_signer())
        .expect("booted beside it")
}

/// A directory of the test's own, with a db key in its `keys` and a
/// directory for each of the project's machines `names`.
pub(super) fn a_project_s_directory(names: &[&str]) -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    for name in names.iter().chain(&["keys"]) {
        std::fs::create_dir(directory.path().join(name)).expect("made");
    }
    crate::testing::enrolling::tests::a_db_key(&directory.path().join("keys"));
    directory
}

#[test]
fn a_machine_beside_others_leaves_them_their_networks_and_knows_a_member_of_its_cluster() {
    // Requirement: docs/planning/the-project-test-world.md, a network
    // another machine of the project runs is that machine's, not the
    // world's; decision 0148, a member of the cluster booted beside it
    // is one a disturbance can take away. Technique: partition -- the
    // neighbour a member of its cluster, then named outside it. Oracle:
    // the world alone (the test above) leases and resolves on wan; here
    // nothing of wan is the world's, and a member is said only while
    // the neighbour is one and not the hub; alone, only while every
    // other member is beside it so (decision 0148, amended 2026-12-27).
    let directory = a_project_s_directory(&["db2"]);
    let at = directory.path();
    let mut neighbour = a_machine_beside(&at.join("db2"), &at.join("keys"), "db2");
    assert_eq!(neighbour.name, "db2");
    assert!(
        neighbour.vault.is_some(),
        "its build's vault and passphrase"
    );
    neighbour.carried.networks = "wan\tprovider\t10.0.0.1/24\t-\t-\t-\t-\t-\t-\t-\n".to_owned();
    let networks = "wan\tconsumer\tdhcp\t-\texposed\t-\t-\t-\t-\t-\n";
    let mut image = wired(networks, "", vec![wire("52:54:00:00:00:02", "wan")]);
    image.cluster = vec!["db2".to_owned()];
    let world = image
        .world_beside(std::slice::from_ref(&neighbour))
        .expect("networks");
    assert!(world.member && world.alone, "{world:?}");
    assert!(!world.leases && !world.resolves, "{world:?}");
    // Another member not booted beside it: one is taken away, but the
    // start is never alone.
    image.cluster.push("node3".to_owned());
    let world = image
        .world_beside(std::slice::from_ref(&neighbour))
        .expect("networks");
    assert!(world.member && !world.alone, "{world:?}");
    // The member beside it the hub that pulls it, whose line is asked
    // meanwhile: neither.
    image.cluster.pop();
    image.hub = Some(atomos_config::expectations::wire::Pulling {
        name: "db2".to_owned(),
        pulled: "files".to_owned(),
    });
    let world = image
        .world_beside(std::slice::from_ref(&neighbour))
        .expect("networks");
    assert!(!world.member && !world.alone, "{world:?}");
    image.hub = None;
    neighbour.name = "files".to_owned();
    let world = image
        .world_beside(std::slice::from_ref(&neighbour))
        .expect("networks");
    assert!(!world.member && !world.alone, "{world:?}");
    assert!(!world.leases && !world.resolves, "{world:?}");
}

/// A machine started beside the one under test as a test stands for
/// it: its name, and the names of those told an ask on their line, a
/// list all of them share.
struct StartedBeside {
    name: &'static str,
    told: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
}

impl StartedBeside {
    /// What its daemon said: its round's summary, and each of the asks it
    /// was told answered, held.
    fn said(&self) -> String {
        let told = self.told.lock().expect("not poisoned");
        let asked = told.iter().filter(|name| **name == self.name).count();
        "TESTD summary 9 answered, 0 failed\n".to_owned()
            + &"TESTD ok backup:pulled/files [pools.holds:20]\n".repeat(asked)
    }
}

/// The line to a [`StartedBeside`]'s daemon: told as a daemon is, and
/// watched as one whose patience is over at once.
impl super::pulling::Line for StartedBeside {
    fn said(&mut self) -> Result<String, anyhow::Error> {
        Ok(Self::said(self))
    }

    fn tell(&mut self, _: &str) -> Result<(), anyhow::Error> {
        self.told.lock().expect("not poisoned").push(self.name);
        Ok(())
    }

    fn watch(
        &mut self,
        _: &str,
        _: std::time::Duration,
        _: &[std::os::fd::BorrowedFd<'_>],
        _: &mut dyn FnMut(&str) -> bool,
    ) -> Result<String, anyhow::Error> {
        Ok(Self::said(self))
    }

    fn until(
        &mut self,
        _: &str,
        _: std::time::Duration,
        _: &[std::os::fd::BorrowedFd<'_>],
        _: &mut dyn FnMut(&str) -> bool,
    ) -> Result<String, anyhow::Error> {
        Ok(Self::said(self))
    }
}

/// A [`StartedBeside`] has no line of its own to wait on for its round.
impl super::pulling::Beside for StartedBeside {
    fn daemon(&self) -> Option<std::sync::Arc<super::lending::DaemonLine>> {
        None
    }
}

#[test]
fn the_members_of_the_cluster_beside_the_machine_are_set_apart_and_the_hub_alone_is_asked() {
    // Requirement: decision 0148 -- the other members of the machine's
    // cluster booted beside it are handed to the test, which a
    // disturbance stops a while, the first alone or every one (amended
    // 2026-12-27) -- and Q-454, the hub that pulls the machine asked on
    // its own line meanwhile, a member too but never one set apart.
    // Technique: partition -- two members started before the hub, so
    // that setting them apart moves the hub's place; and no member in
    // the cluster. Oracle: the members' names handed to the test, in
    // their order, and every ask told on the hub's line alone.
    let directory = a_project_s_directory(&["db2", "node3", "keeper"]);
    let at = directory.path();
    let neighbours = [
        a_machine_beside(&at.join("db2"), &at.join("keys"), "db2"),
        a_machine_beside(&at.join("node3"), &at.join("keys"), "node3"),
        a_machine_beside(&at.join("keeper"), &at.join("keys"), "keeper"),
    ];
    let hub = || atomos_config::expectations::wire::Pulling {
        name: "keeper".to_owned(),
        pulled: "files".to_owned(),
    };
    let mut image = wired("", "", Vec::new());
    image.hub = Some(hub());
    image.cluster = vec!["keeper".to_owned(), "db2".to_owned(), "node3".to_owned()];
    let own = crate::testing::enrolling::tests::enrolled_on_a_thread(&at.join("keys"), "files");
    let path = at.join("image.efi");
    let unbroken = std::collections::BTreeMap::new();
    let boot = super::Boot {
        path: &path,
        display: "files.efi",
        carried: &image,
        root: at,
        testd: super::fixtures::Daemon::of(&[], &[]),
        shadow: None,
        setup: None,
        prober: None,
        keys: super::Beside::default(),
        enrolled: &own,
        memory: None,
        capture: false,
        neighbours: &neighbours,
        // Found by its project's name, which its hub's line names.
        found: super::Found {
            named: Some("files"),
            class: false,
        },
        unbroken: &unbroken,
        kept: super::Kept {
            since: Ok(super::admission::Spent::default()),
            images: super::kept::MadeOnce::default(),
        },
    };
    let told = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let names = |members: &[StartedBeside]| {
        Ok(members.iter().map(|member| member.name).collect::<Vec<_>>())
    };
    let pulled = |boot: &super::Boot<'_>| {
        told.lock().expect("not poisoned").clear();
        let started = |name| StartedBeside {
            name,
            told: std::sync::Arc::clone(&told),
        };
        let running = vec![started("db2"), started("node3"), started("keeper")];
        let hub_asked = |members: &[StartedBeside]| {
            let until =
                std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
            while told.lock().expect("not poisoned").is_empty() {
                assert!(std::time::Instant::now() < until, "the hub was never asked");
                std::thread::yield_now();
            }
            names(members)
        };
        boot.pulled_meanwhile(running, None, hub_asked, |_| Ok(()))
            .expect("the test and the asking ended well")
    };
    assert_eq!(pulled(&boot), ["db2", "node3"]);
    let asked = told.lock().expect("not poisoned").clone();
    assert!(asked.iter().all(|name| *name == "keeper"), "{asked:?}");
    // No other member: nothing set apart, the hub asked all the same.
    let mut alone = wired("", "", Vec::new());
    alone.hub = Some(hub());
    alone.cluster = vec!["keeper".to_owned()];
    let boot = super::Boot {
        carried: &alone,
        ..boot
    };
    assert_eq!(pulled(&boot), Vec::<&str>::new());
    let asked = told.lock().expect("not poisoned").clone();
    assert!(asked.iter().all(|name| *name == "keeper"), "{asked:?}");
    // No hub: the test comes to what it came to, its members set apart
    // all the same, nothing asked, and the neighbours given up with it.
    let mut unpulled = wired("", "", Vec::new());
    unpulled.cluster = vec!["keeper".to_owned(), "db2".to_owned()];
    let boot = super::Boot {
        carried: &unpulled,
        ..boot
    };
    told.lock().expect("not poisoned").clear();
    let running = Vec::from(["db2", "node3", "keeper"].map(|name| StartedBeside {
        name,
        told: std::sync::Arc::clone(&told),
    }));
    let came = boot
        .pulled_meanwhile(running, None, names, |_| Ok(()))
        .expect("the test came to what it came to");
    assert_eq!(came, ["db2", "keeper"]);
    assert!(told.lock().expect("not poisoned").is_empty());
    assert_eq!(
        std::sync::Arc::strong_count(&told),
        1,
        "the neighbours given up"
    );
}

#[test]
fn ids_are_a_line_each_and_a_prober_doubts_itself_by_a_failure() {
    let ids = ["storage:mounted/srv".to_owned(), "ssh:runs".to_owned()];
    assert_eq!(lines_of(ids.iter()), "storage:mounted/srv\nssh:runs\n");
    assert_eq!(lines_of(std::iter::empty()), "");
    assert!(prober_doubts_itself(
        "TESTD answered 3\nTESTD failed testd:prober/clock\n"
    ));
    assert!(!prober_doubts_itself("TESTD answered 3\nTESTD passed\n"));
}

#[test]
fn a_report_of_the_code_that_ran_is_only_a_coverage_run_s() {
    // Decision 0277 §9. Technique: equivalence partitions of the run
    // (a coverage run, any other) and of the format (of the code that
    // ran, of the claims). Oracle: the refusal's documented sentence,
    // said before anything of the run is made.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    for format in [ReportFormat::Lcov, ReportFormat::Cobertura] {
        let file = directory.path().join(format.word());
        let asked = [Report {
            format,
            file: file.clone(),
        }];
        let Err(refused) = super::recording(&asked, false) else {
            panic!("{} begun without --coverage", format.word());
        };
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            format!(
                "--report {}={} reports the code a coverage run measured: only `atomos \
                     test --coverage` writes it",
                format.word(),
                file.display()
            )
        );
        assert!(!file.exists(), "nothing written");
        assert!(super::recording(&asked, true).expect("begun").is_some());
    }
    let claims = [Report {
        format: ReportFormat::Tap,
        file: directory.path().join("tap"),
    }];
    assert!(super::recording(&claims, false).expect("begun").is_some());
}

/// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
#[test]
fn the_findings_are_no_report_the_record_of_a_run_writes() {
    // What decides it: decision 0281, R9 -- the findings are the command's, written from what
    // it said; the record of the run writes a test's reports alone (decision 0277 §6).
    let directory = tempfile::tempdir().expect("a directory");
    let sarif = Report {
        format: ReportFormat::Sarif,
        file: directory.path().join("findings.sarif"),
    };
    assert!(ReportFormat::Sarif.of_findings());
    assert!(
        super::recording(std::slice::from_ref(&sarif), false)
            .expect("begun")
            .is_none()
    );
    let tap = Report {
        format: ReportFormat::Tap,
        file: directory.path().join("tap"),
    };
    let recording = super::recording(&[sarif.clone(), tap], false)
        .expect("begun")
        .expect("a record");
    recording.finished().expect("written");
    assert!(directory.path().join("tap").exists(), "the test's report");
    assert!(!sarif.file.exists(), "the record writes no findings");
}

#[test]
fn a_report_is_its_format_and_the_file_it_goes_to() {
    // Technique: partition -- each format, and what names none.
    // Oracle: the command's documented words, `<format>=<file>`.
    for format in ReportFormat::ALL {
        assert_eq!(
            format!("{}=out/report", format.word()).parse(),
            Ok(Report {
                format,
                file: "out/report".into()
            })
        );
    }
    for refused in [
        "junit",
        "junit=",
        "json=x.json",
        "report.xml",
        "=x",
        "JUnit=x",
    ] {
        let why = refused.parse::<Report>().expect_err("refused");
        assert!(
            why.contains("<format>=<file>")
                && why.contains("ctrf, junit, tap, events, coverage, lcov, cobertura"),
            "{refused}: {why}"
        );
    }
}

#[test]
fn a_machine_of_a_project_is_declared_in_its_files_and_an_image_nowhere() {
    // Technique: partition of the places. Oracle: the record's places,
    // which name the files a configuration was written in.
    let machine = crate::reading::machine_at(
        Path::new("office/atomos.project.yaml"),
        "gw",
        Path::new("office/gw.atomos.yaml"),
    );
    let declared = Declared::at(&machine);
    assert_eq!(declared.file, Some(Path::new("office/gw.atomos.yaml")));
    assert_eq!(
        declared.project,
        Some(Path::new("office/atomos.project.yaml"))
    );
    let image = crate::reading::Place::File("gw.efi".into());
    let declared = Declared::at(&image);
    assert_eq!((declared.file, declared.project), (None, None));
}

#[test]
fn a_subject_is_a_project_s_machine_by_its_name_and_an_image_by_its_file() {
    // Technique: partition of the places. Oracle: the record's ids and
    // places, which a CI keeps a test's history by (decision 0277 §6).
    let run = Path::new("/var/tmp/run");
    let machine = Declared {
        file: Some(Path::new("office/gw.atomos.yaml")),
        project: Some(Path::new("office/atomos.project.yaml")),
    }
    .subject(Some("gw"), (Path::new("/cache/gw.efi"), "gw.efi"), run);
    assert_eq!(machine.name, "gw");
    assert_eq!(machine.rerun, "atomos test 'office/gw.atomos.yaml'");
    let image = Declared::default().subject(None, (Path::new("/srv/images/gw.efi"), "gw.efi"), run);
    assert_eq!(image.name, "gw");
    assert_eq!(image.rerun, "atomos test '/srv/images/gw.efi'");
}

#[test]
fn an_image_is_named_by_its_file_however_its_path_is_written() {
    // Technique: partition of the paths -- with a directory, bare, with
    // no file name. Oracle: the stem, as a CI keeps a test's history by
    // its id across runs.
    for (path, named) in [
        ("/srv/images/gw.efi", "gw"),
        ("./gw.efi", "gw"),
        ("gw", "gw"),
        ("/", "/"),
    ] {
        assert_eq!(super::image_named(Path::new(path), path), named, "{path}");
    }
}

#[test]
fn a_run_that_failed_before_anything_was_recorded_is_a_fault_of_each_machine() {
    // Technique: partition of the runs -- passed, failed with nothing
    // recorded, failed with something recorded. Oracle: the CTRF
    // document's errors.
    let directory = tempfile::Builder::new()
        .prefix("atomos-recorded-")
        .tempdir()
        .expect("a directory of the test's own");
    let places = [
        crate::reading::Place::File("/srv/images/gw.efi".into()),
        crate::reading::machine_at(
            Path::new("office/atomos.project.yaml"),
            "dmz",
            Path::new("office/dmz.atomos.yaml"),
        ),
    ];
    let errors = |tested: anyhow::Result<()>, recorded: bool| {
        let file = directory.path().join("ctrf.json");
        let recording = super::recording(
            &[Report {
                format: ReportFormat::Ctrf,
                file: file.clone(),
            }],
            false,
        )
        .expect("begun")
        .expect("asked for");
        if recorded {
            recording.fault("gw", "it did not start").expect("written");
        }
        let said = super::recorded(Some(&recording), (tested, &places))
            .err()
            .map(|error| atomos_error::said(error.as_ref()));
        let document: atomos_json::Value =
            atomos_json::from_str(&std::fs::read_to_string(&file).expect("written")).expect("JSON");
        let errors: Vec<String> = document["results"]["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|error| error["message"].as_str().expect("said").to_owned())
            .collect();
        (said, errors)
    };
    assert_eq!(errors(Ok(()), false), (None, Vec::new()));
    // Each machine's fault, the machines in the order of their names
    // (roadmap M0.146: the same record whichever ran at once).
    assert_eq!(
        errors(Err(anyhow::anyhow!("the build failed")), false),
        (
            Some("the build failed".to_owned()),
            vec![
                "dmz: the build failed".to_owned(),
                "gw: the build failed".to_owned()
            ]
        )
    );
    assert_eq!(
        errors(Err(anyhow::anyhow!("the build failed")), true),
        (
            Some("the build failed".to_owned()),
            vec!["gw: it did not start".to_owned()]
        )
    );
    // Without a recording, the test's own failure alone.
    assert_eq!(
        super::recorded(None, (Err(anyhow::anyhow!("x")), &places))
            .map_err(|error| atomos_error::said(error.as_ref())),
        Err("x".to_owned())
    );
}

#[test]
fn a_machine_is_named_by_the_host_name_its_image_claims_to_write() {
    // Technique: equivalence partitioning over the image's claims: the
    // file's claim among others, a class's device's, whose name is made
    // at boot and is a command's, and none. Oracle: the claims' wire
    // form (atomos_config::expectations::wire), `file-equals` with the
    // path and its content.
    let named = wired(
        "",
        "base:microcode/revision\t2\tbase\tfile-contains\t/proc/cpuinfo\tmicrocode\n\
             system:hostname/file\t1\tname:3\tfile-equals\t/etc/hostname\tgw\n",
        Vec::new(),
    );
    assert_eq!(named.host_name().as_deref(), Some("gw"));
    let device = wired(
        "",
        "system:hostname/file\t3\tname:3\tcommand-succeeds\tsh\t-c\ttest\n",
        Vec::new(),
    );
    assert_eq!(device.host_name(), None);
}

#[test]
fn a_configuration_is_told_from_an_image_by_what_it_is() {
    assert!(a_configuration(b"target: vm\n"));
    // Cut where the reading stopped, in the middle of a character.
    let cut = "description: Stra\u{df}e\n".as_bytes();
    assert!(a_configuration(&cut[..cut.len() - 3]));
    // A UKI, a qcow2 and a raw disk's empty boot sector: each has a zero
    // where a configuration never does.
    assert!(!a_configuration(b"MZ\x90\0\x03\0\0\0"));
    assert!(!a_configuration(b"QFI\xfb\0\0\0\x03"));
    assert!(!a_configuration(&[0; 512]));
    assert!(!a_configuration(b"name: gw\0"));
    assert!(!a_configuration(b""));
}

#[test]
fn a_build_is_tested_where_this_machine_can_start_it_and_otherwise_said_untested() {
    // Q-185: a build asked for its test is built either way; where it
    // cannot be tested, it says so -- by its warning, naming why.
    let image = Path::new("gw.efi");
    assert_eq!(testable(image, &[]), Ok(image));
    let lacking = ["/dev/kvm cannot be opened".to_owned()];
    let untested = testable(image, &lacking).expect_err("not here");
    assert_eq!(untested.id(), "not-tested");
    assert!(
        untested.text.contains("gw.efi") && untested.text.contains("/dev/kvm"),
        "{}",
        untested.text
    );
}

/// The one claim [`POOLS_IMPORTED`] says.
fn pools_imported() -> atomos_test_world::claim::Claim {
    claimed(
        "storage:imported/data",
        "pools.name:2",
        atomos_test_world::claim::Check::CommandSucceeds {
            argv: Argv::from(["zpool", "list", "data"]),
        },
    )
}

/// The claims file of an image that claims its pool imported, as the
/// build writes it: [`pools_imported`].
pub(super) const POOLS_IMPORTED: &str =
    "storage:imported/data\t4\tpools.name:2\tcommand-succeeds\tzpool\tlist\tdata\n";

/// A UKI in `directory` as `image.efi` whose claims are `claims` and
/// whose world is `world`, the system its command line names beside it
/// as a build writes it (decision 0061): a UKI that carries `world`, for
/// any world; and what the system is held to.
pub(super) fn an_image_carrying(
    directory: &Path,
    claims: &'static str,
) -> (impl Fn(&str) -> Vec<u8>, atomos_image::verity::Verity) {
    let (sections_of, verity) = an_image_of_sections(directory);
    let uki_of = move |world: &str| {
        sections_of(&[
            (Section::Claims, claims.as_bytes()),
            (Section::Networks, b""),
            (Section::World, world.as_bytes()),
        ])
    };
    (uki_of, verity)
}

/// The sections a UKI of a test carries, each with what is in it.
type Sections<'a> = &'a [(Section, &'a [u8])];

/// An image whose UKI carries the sections it is handed, in their
/// order, and its command line last, and its system beside it in
/// `directory`: a function of the sections, and the system's verity.
fn an_image_of_sections(
    directory: &Path,
) -> (
    impl Fn(Sections<'_>) -> Vec<u8>,
    atomos_image::verity::Verity,
) {
    an_image_of_sections_ending(directory, "\0")
}

/// [`an_image_of_sections`], its command line ending in `ending` after
/// the root's words, as a build ends it in a NUL.
fn an_image_of_sections_ending(
    directory: &Path,
    ending: &'static str,
) -> (
    impl Fn(Sections<'_>) -> Vec<u8>,
    atomos_image::verity::Verity,
) {
    use atomos_image::uki::Payload;
    let stub = atomos_testkit::uki::stub();
    let image = vec![7; 3 * atomos_image::verity::BLOCK];
    let written = atomos_image::verity::write(&image, [1; 32]).expect("held");
    std::fs::write(directory.join("image.root.raw"), &image).expect("written");
    std::fs::write(directory.join("image.root-verity.raw"), &written.partition).expect("written");
    crate::slot::tests::booted_beside(directory, "image", (&stub, &written.verity));
    let verity = written.verity;
    let sections_of = move |sections: Sections<'_>| {
        // An `.osrel` naming atomos and a version first, as every
        // image's UKI carries one and systemd-boot makes an entry of
        // it: laid by the one test maker of UKIs.
        let payloads: Vec<Payload<'_>> = sections
            .iter()
            .map(|(section, data)| Payload {
                section: *section,
                data,
            })
            .collect();
        let line = format!("quiet {}{ending}", written.verity.cmdline());
        atomos_testkit::uki::sectioned(
            &atomos_testkit::uki::release_of("20261222t0304z"),
            &payloads,
            (Section::Cmdline, line.as_bytes()),
        )
    };
    (sections_of, verity)
}

/// Verifies: REQ-TESTIMAGE-14. Technique: partition -- an image whose
/// line names the first serial line its console (a virtual machine's),
/// ended in a NUL as a build ends it and in a newline; one that names
/// no console (hardware's); one that names the screen's alone. Oracle:
/// `atomos_test_image::fitting::read_on_its_serial_console`, Linux's one
/// serial console per driver: a virtual machine is read on its first
/// line, every other on the harness's second.
#[test]
fn an_image_is_read_on_its_serial_console_where_its_line_names_one_whatever_ends_it() {
    for (ending, read_on_it) in [
        (" console=tty0 console=ttyS0\0", true),
        (" console=tty0 console=ttyS0\n", true),
        (" console=tty0 console=ttyS0", true),
        ("\0", false),
        (" console=tty0\0", false),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let (sections_of, _) = an_image_of_sections_ending(directory.path(), ending);
        let path = directory.path().join("image.efi");
        std::fs::write(
            &path,
            sections_of(&[
                (Section::Claims, b""),
                (Section::Networks, b""),
                (Section::World, b""),
            ]),
        )
        .expect("written");
        let carried = super::carried(&path).expect("carried");
        assert_eq!(carried.serial_console, read_on_it, "{ending:?}");
    }
}

#[test]
fn an_image_whose_sections_cannot_be_read_is_refused_naming_the_section() {
    // Technique: error guessing -- a section left out, one that is not
    // text, networks no build writes. Oracle: the image format
    // (`docs/boot/`), each section text the build wrote.
    let directory = tempfile::tempdir().expect("a directory");
    let (sections_of, _) = an_image_of_sections(directory.path());
    let path = directory.path().join("image.efi");
    let refused = |sections: Sections<'_>| {
        std::fs::write(&path, sections_of(sections)).expect("written");
        let refused = super::carried(&path).map(drop).expect_err("refused");
        atomos_error::said(refused.as_ref())
    };
    let display = path.display();
    let said = refused(&[(Section::Claims, b"")]);
    assert!(
        said.starts_with(&format!(
            "{display}: reading its {} section",
            Section::Networks.word()
        )),
        "{said}"
    );
    let said = refused(&[(Section::Claims, b"\xff")]);
    assert!(
        said.starts_with(&format!(
            "{display}: its {} section is not text",
            Section::Claims.word()
        )),
        "{said}"
    );
    let said = refused(&[
        (Section::Claims, b""),
        (Section::Networks, b"lan\tconsumer\n"),
        (Section::World, b""),
    ]);
    assert!(
        said.starts_with(&format!("{display}: its networks, ")),
        "{said}"
    );
}

/// The image `made_of` makes of `networks` and `world`, written as
/// `image.efi` in `directory`, read as a test reads it.
fn carried_of(
    directory: &Path,
    made_of: impl Fn(Sections<'_>) -> Vec<u8>,
    (networks, world): (&[u8], &[u8]),
) -> Result<super::Carried, anyhow::Error> {
    let path = directory.join("image.efi");
    let uki = made_of(&[
        (
            Section::Claims,
            b"base:hostname\t4\thostname:1\tfile-equals\t/etc/hostname\tgw\n",
        ),
        (Section::Networks, networks),
        (Section::World, world),
    ]);
    std::fs::write(&path, uki).expect("written");
    super::carried(&path)
}

/// A network's line of the networks file, bound to `socket`.
fn bound(network: &str, socket: &str) -> String {
    format!("{network}\t-\t-\t-\t-\t-\t{socket}\t-\t-\t-\n")
}

#[test]
fn a_wlan_the_world_stands_for_is_joined_by_a_simulated_radio_on_a_wire_of_its_own() {
    // The network the world's access point broadcasts is on no wire of
    // the image's: the machine's radio takes on the hardware address
    // the image binds it to, and the access point is on a wire of its
    // own, which carries that network alone.
    let directory = tempfile::tempdir().expect("a directory");
    let (made_of, _) = an_image_of_sections(directory.path());
    let networks = bound("wlan", "52:54:00:00:00:03");
    let carried = carried_of(
        directory.path(),
        made_of,
        (
            networks.as_bytes(),
            b"radio\twlan\tatomos\twlan-passphrase\tnetworks.wifi.passphrase:6:19\n",
        ),
    )
    .expect("carried");
    assert_eq!(carried.radios.len(), 1, "one radio");
    let aerial = &carried.radios[0];
    assert_eq!(
        (
            aerial.radio.network.as_str(),
            aerial.radio.ssid.as_str(),
            aerial.radio.entry.as_str(),
            aerial.port.as_str()
        ),
        ("wlan", "atomos", "wlan-passphrase", "52:54:00:00:00:03")
    );
    assert_eq!(
        carried
            .wires
            .iter()
            .map(|wire| (wire.card.as_str(), &wire.carries[..]))
            .collect::<Vec<_>>(),
        [(aerial.wire.as_str(), &[("wlan".to_owned(), false)][..])]
    );
}

#[test]
fn an_image_whose_networks_or_radios_cannot_be_stood_for_is_refused_naming_it() {
    // Equivalence classes of the networks file: a line that is not ten
    // fields; a WLAN bound to no radio, which the test cannot give the
    // machine's address -- each refused, the image named first.
    let unreadable = tempfile::tempdir().expect("a directory");
    let (made_of, _) = an_image_of_sections(unreadable.path());
    let refused = carried_of(unreadable.path(), made_of, (b"wlan\tonly\n", b""))
        .err()
        .expect("refused");
    let told = atomos_error::said(refused.as_ref());
    assert!(
        told.starts_with(&format!(
            "{}: its networks, ",
            unreadable.path().join("image.efi").display()
        )),
        "{told}"
    );
    let unbound = tempfile::tempdir().expect("a directory");
    let (made_of, _) = an_image_of_sections(unbound.path());
    let networks = bound("wlan", "-");
    let refused = carried_of(
        unbound.path(),
        made_of,
        (
            networks.as_bytes(),
            b"radio\twlan\tatomos\twlan-passphrase\tnetworks.wifi.passphrase:6:19\n",
        ),
    )
    .err()
    .expect("refused");
    let told = atomos_error::said(refused.as_ref());
    assert!(
        told.starts_with(&format!(
            "{}: the WLAN wlan is bound to no radio, so the image does not know which one it \
             joins on, and the test does not boot it: build it again with `--settings` naming \
             the settings file whose `hostname` is the machine's name, whose `networks` bind \
             each to its socket",
            unbound.path().join("image.efi").display()
        )),
        "{told}"
    );
}

#[test]
fn a_class_s_second_device_is_booted_only_where_a_machine_of_its_project_runs_its_networks() {
    // Round 15: a class is tested as a sample of two -- but on a network
    // no machine of the project runs, the prober hands its one address
    // to whoever asks, and two devices would be handed the same: one
    // device is booted, and an image of no class is left as it is.
    let directory = tempfile::tempdir().expect("a directory");
    let (made_of, _) = an_image_of_sections(directory.path());
    let networks = bound("lan", "52:54:00:00:00:05");
    carried_of(directory.path(), made_of, (networks.as_bytes(), b"")).expect("carried");
    let built = |class: Option<&str>| super::Built {
        place: crate::reading::Place::File(directory.path().join("sensor.atomos.yaml")),
        run: directory.path().join("run"),
        made: crate::build::Made {
            measured: crate::testing::measuring::Measured::default(),
            uki: directory.path().join("image.efi"),
            warnings: Vec::new(),
            files: crate::sarif::Files::default(),
            vault: None,
            class: class.map(str::to_owned),
            lock: None,
            record: directory.path().join("record"),
            cached: std::collections::BTreeSet::new(),
            sources: Vec::new(),
        },
        vault: directory.path().join("vault"),
        keys: directory.path().join("keys"),
        root: directory.path().join("root"),
        project_keys: directory.path().join("keys"),
    };
    let output = atomos_output::Output::new(false);
    let sampled = built(Some("sensor"))
        .sampled(Vec::new(), &output)
        .expect("one device");
    assert!(sampled.is_empty(), "no second device booted");
    let unclassed = built(None).sampled(Vec::new(), &output).expect("as it is");
    assert!(unclassed.is_empty());
}

/// What a test is asked with where the command line says nothing: no
/// daemon, vault, keys or neighbours named, the breaking run asked for,
/// and `proofs` the store of the test's one command.
pub(super) fn asked_plainly<'a>(
    asking: &'a crate::vault::Asking,
    proofs: &'a atomos_modulekit::proofs::Kept,
) -> super::Asked<'a> {
    super::Asked {
        memory: None,
        preview: None,
        recording: None,
        vault: None,
        opened: None,
        asking,
        proofs,
        breaking: true,
        left_out: &[],
        unbroken: &[],
        warn: None,
        borrowed: &[],
        root: None,
        project_keys: None,
        building: crate::program::Where::default(),
        neighbours: &[],
        found: super::Found::default(),
        sources: None,
        declared: super::Declared::default(),
        coverage: false,
        measured: None,
    }
}

/// Verifies: REQ-TEST-861. Technique: partition. Oracle: specification.
#[test]
fn a_machine_s_daemon_is_handed_the_record_of_its_copies_where_it_carries_one() {
    let alone = wired("", "", Vec::new());
    assert_eq!(
        alone.daemon(b"the daemon", &[], &[]).fitting().sources,
        None
    );
    let copying = super::Carried {
        sources: Some("directory\t/srv\t\t-\t-\n".to_owned()),
        ..alone
    };
    let services = ["greeter".to_owned()];
    let fitting = copying.daemon(b"the daemon", &[], &services).fitting();
    assert_eq!(fitting.daemon, b"the daemon");
    assert_eq!(fitting.sources, Some("directory\t/srv\t\t-\t-\n"));
    assert_eq!(fitting.measured, ["greeter"]);
}

#[test]
fn a_coverage_run_of_an_image_is_refused_before_anything_is_asked_of_this_machine() {
    // Decision 0277 §9: a coverage run measures a machine the test
    // builds from its configuration, whose services and files it knows.
    // Technique: equivalence partition, an image named with
    // `--coverage`. Oracle: the refusal's documented sentence (the
    // manual's "How a machine is tested", "A coverage run"), said
    // before QEMU is looked for.
    let asking = crate::vault::Asking::new(true);
    let proofs = atomos_modulekit::proofs::Kept::new();
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let image = directory.path().join("gw.efi");
    std::fs::write(&image, b"MZ\0\0an image").expect("written");
    let asked = super::Asked {
        coverage: true,
        ..asked_plainly(&asking, &proofs)
    };
    let place = crate::reading::Place::File(image.clone());
    let refused = super::test(
        crate::assignment::Assigned::unbound(&place),
        &asked,
        &atomos_output::Output::new(false),
    )
    .expect_err("refused");
    assert_eq!(
        atomos_error::said(refused.as_ref()),
        format!(
            "--coverage measures a machine the test builds from its configuration: {} is an \
                 image, whose services and project files the run does not know",
            image.display()
        )
    );
}

#[test]
fn a_configuration_s_test_named_a_vault_is_refused_before_anything_is_built() {
    // The vault a configuration's image carries is the one beside it:
    // `--vault` names an image's, and is refused, naming both -- the
    // command's own error, and the cache left as it was: no build of it
    // opened it, so none is made (decision 0091 as amended 2026-12-22).
    let asking = crate::vault::Asking::new(true);
    let proofs = atomos_modulekit::proofs::Kept::new();
    let named = Path::new("/srv/vaults/other.vault");
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let cache = directory.path().join("cache");
    let asked = super::Asked {
        vault: Some(crate::vault::BuiltWith::File(named)),
        building: crate::program::Where {
            cache: Some(&cache),
            ..crate::program::Where::default()
        },
        ..asked_plainly(&asking, &proofs)
    };
    let place = crate::reading::Place::File(Path::new("/srv/project/gw.atomos.yaml").into());
    let refused = super::built_then_tested(
        crate::assignment::Assigned::unbound(&place),
        &asked,
        &atomos_output::Output::new(false),
    )
    .expect_err("refused");
    assert!(!cache.exists(), "no cache made");
    assert_eq!(
        atomos_error::said(refused.as_ref()),
        format!(
            "--vault names the vault of an image; /srv/project/gw.atomos.yaml is a \
                 configuration, whose vault is the one beside it, {}",
            crate::vault::beside(Path::new("/srv/project/gw.atomos.yaml")).display()
        )
    );
}

#[test]
fn an_image_tested_with_the_network_manager_s_preview_is_refused_and_a_plain_one_is_not() {
    // Requirement: decision 0338 item 1 -- the preview is how a test
    // builds an image; an image built already carries what it carries,
    // and asking it of one is refused, naming it. Technique: partition
    // -- the same image with and without the preview. Oracle: the
    // decision's words.
    let asking = crate::vault::Asking::new(true);
    let proofs = atomos_modulekit::proofs::Kept::new();
    let image = Path::new("/srv/images/gw.efi");
    assert!(super::built_already(image, &asked_plainly(&asking, &proofs)).is_ok());
    let arguments = match crate::command_line::arguments::Cli::parse_from([
        "atomos",
        "test",
        "/srv/images/gw.efi",
        "--network-manager-preview",
    ])
    .command
    {
        crate::command_line::arguments::Command::Test(arguments) => arguments,
        other => panic!("a test, not {other:?}"),
    };
    let asked = super::Asked {
        preview: super::Preview::of(&arguments),
        ..asked_plainly(&asking, &proofs)
    };
    let refused = super::built_already(image, &asked).expect_err("refused");
    assert_eq!(
        atomos_error::said(refused.as_ref()),
        "--network-manager-preview builds the image a test boots; /srv/images/gw.efi is an \
             image, built already with what it carries"
    );
}

#[test]
fn the_network_manager_s_preview_is_what_the_test_s_arguments_say() {
    // Requirement: decision 0338 item 1 -- only `--network-manager-preview`
    // asks for it. Technique: partition -- with and without the
    // argument. Oracle: the decision's words.
    let parsed = |words: &[&str]| {
        let mut line = vec!["atomos", "test", "gw.atomos.yaml"];
        line.extend_from_slice(words);
        match crate::command_line::arguments::Cli::parse_from(line).command {
            crate::command_line::arguments::Command::Test(arguments) => arguments,
            other => panic!("a test, not {other:?}"),
        }
    };
    assert_eq!(super::Preview::of(&parsed(&[])), None);
    assert!(super::Preview::of(&parsed(&["--network-manager-preview"])).is_some());
}

#[test]
fn an_image_whose_world_names_a_test_s_file_it_cannot_read_is_refused() {
    // Roadmap M3.151: a `fixture` line whose mode is no octal number is
    // no world this program wrote, and the image is refused, saying so.
    let directory = tempfile::tempdir().expect("a directory");
    let (uki_of, _) = an_image_carrying(directory.path(), POOLS_IMPORTED);
    let path = directory.path().join("image.efi");
    std::fs::write(
        &path,
        uki_of("fixture\ttests:imported\t/srv/a\tsix\troot\n"),
    )
    .expect("written");
    let refused = super::carried(&path).map(drop).expect_err("refused");
    let told = atomos_error::said(refused.as_ref());
    assert!(told.contains("image.efi: its world, "), "{told}");
}

#[test]
fn a_neighbour_whose_test_s_file_is_gone_from_beside_it_is_refused_before_it_boots() {
    // Roadmap M3.151: a neighbour's tests place files read where the
    // configuration its build read names them, as it boots; one gone
    // since its build is refused, saying which and where it was to be
    // placed.
    let directory = tempfile::tempdir().expect("a directory");
    let (uki_of, _) = an_image_carrying(directory.path(), POOLS_IMPORTED);
    let uki = directory.path().join("image.efi");
    std::fs::write(
        &uki,
        uki_of("fixture\ttests:imported\t/srv/a.csv\t-\troot\n"),
    )
    .expect("written");
    let built = super::Built {
        place: crate::reading::Place::File(directory.path().join("neighbour.atomos.yaml")),
        run: directory.path().join("run"),
        made: crate::build::Made {
            measured: crate::testing::measuring::Measured::default(),
            uki,
            warnings: Vec::new(),
            files: crate::sarif::Files::default(),
            vault: None,
            class: None,
            lock: None,
            record: directory.path().join("record"),
            cached: std::collections::BTreeSet::new(),
            sources: vec![atomos_config::inputs::TestSource {
                claim: "tests:imported".to_owned(),
                to: "/srv/a.csv".to_owned(),
                directory: directory.path().to_owned(),
                from: "a.csv".to_owned(),
            }],
        },
        vault: directory.path().join("vault"),
        keys: directory.path().join("keys"),
        root: directory.path().join("root"),
        project_keys: directory.path().join("keys"),
    };
    let refused = built.beside("neighbour").map(drop).expect_err("refused");
    let told = atomos_error::said(refused.as_ref());
    assert!(
        told.contains("tests:imported: reading a.csv, which it places at /srv/a.csv"),
        "{told}"
    );
}

#[test]
fn a_section_of_an_image_that_is_not_text_is_said_by_its_name() {
    use atomos_image::uki::{Payload, Section, open};
    let directory = tempfile::tempdir().expect("a directory");
    let stub = atomos_testkit::uki::stub();
    let (mut uki, last) = open(
        &stub,
        &[
            Payload {
                section: Section::Claims,
                data: b"",
            },
            Payload {
                section: Section::Networks,
                data: b"",
            },
            Payload {
                section: Section::World,
                data: b"\xff\xfe",
            },
        ],
        Section::Cmdline,
        &[],
    )
    .expect("opened");
    uki.extend_from_slice(b"quiet\0");
    let path = directory.path().join("image.efi");
    std::fs::write(&path, last.close(uki).expect("closed")).expect("written");
    let refused = super::carried(&path).map(drop).expect_err("not text");
    assert!(
        atomos_error::said(refused.as_ref()).contains("its .world section is not text"),
        "{}",
        atomos_error::said(refused.as_ref())
    );
}

#[test]
fn an_image_s_world_names_what_its_tests_ask_for_and_the_hub_that_pulls_it() {
    // The names its operator's tests ask for, one at an address of its
    // own; and the hub that pulls it (Q-454).
    let directory = tempfile::tempdir().expect("a directory");
    let (uki_of, _) = an_image_carrying(directory.path(), POOLS_IMPORTED);
    let path = directory.path().join("image.efi");
    std::fs::write(
        &path,
        uki_of(
            "name\tportal.example.net\t-\nname\tfiles.example.net\t192.0.2.7\n\
                 hub\tkeeper\tfiles\n",
        ),
    )
    .expect("written");
    let carried = super::carried(&path).expect("carried");
    assert_eq!(
        carried.names,
        [
            ("portal.example.net".to_owned(), None),
            (
                "files.example.net".to_owned(),
                Some(std::net::Ipv4Addr::new(192, 0, 2, 7))
            ),
        ]
    );
    assert_eq!(
        carried
            .hub
            .as_ref()
            .map(|hub| (hub.name.as_str(), hub.pulled.as_str())),
        Some(("keeper", "files"))
    );
    // A name it puts at what is no address: refused, and said.
    std::fs::write(&path, uki_of("name\tfiles.example.net\tsomewhere\n")).expect("written");
    let refused = super::carried(&path).map(drop).expect_err("no address");
    let told = atomos_error::said(refused.as_ref());
    assert!(
        told.contains("its world names files.example.net at \"somewhere\", no address"),
        "{told}"
    );
}

#[test]
fn a_virtual_machine_s_pools_are_partitions_of_the_disk_laid_around_its_uki() {
    // Decision 0141: no disk stood in beside it -- its pools are on its
    // own disk, laid out around its UKI as the installer lays it, each
    // by a GUID drawn for the test and listed for the machine to find.
    let world = "partition\tdata\t1073741824\npartition\tcache\t536870912\n";
    let directory = tempfile::tempdir().expect("a directory");
    let (uki_of, _) = an_image_carrying(directory.path(), POOLS_IMPORTED);
    let uki = uki_of(world);
    let path = directory.path().join("image.efi");
    std::fs::write(&path, &uki).expect("written");
    let carried = super::carried(&path).expect("carried");
    assert!(carried.members.is_empty(), "no disk stood in");
    let laid: Vec<(&str, u64)> = carried
        .partitions
        .iter()
        .map(|data| (data.name.as_str(), data.bytes))
        .collect();
    assert_eq!(laid, [("data:1", 1 << 30), ("cache:1", 512 << 20)]);
    assert_ne!(carried.partitions[0].guid, carried.partitions[1].guid);
    let (started, sector) = carried
        .disk(directory.path(), "image", (&path, &uki))
        .expect("written");
    assert_eq!(sector, super::building::SECTOR);
    let read = atomos_image::read::image(&started).expect("read back");
    for data in &carried.partitions {
        assert!(
            read.partitions.contains(&data.guid.bytes()),
            "{}",
            data.name
        );
    }
    let listed = atomos_pool_members::members::read(
        &String::from_utf8(read.members.expect("listed")).expect("text"),
    )
    .expect("a list");
    let listed: Vec<(String, u32, atomos_pool_members::members::Transport)> = listed
        .into_iter()
        .map(|member| (member.pool, member.number, member.transport))
        .collect();
    assert_eq!(
        listed,
        [
            (
                "data".to_owned(),
                1,
                atomos_pool_members::members::Transport::Internal
            ),
            (
                "cache".to_owned(),
                1,
                atomos_pool_members::members::Transport::Internal
            )
        ]
    );
    // The disk so laid, tested as a disk -- as one the installer wrote:
    // its partitions are its own, none drawn again, and the list the
    // machine reads names each member once.
    let again = super::carried(&started).expect("carried");
    assert!(again.partitions.is_empty(), "nothing drawn for a disk");
    assert!(again.members.is_empty(), "no disk stood in");
    // So the list over it is the disk's own, which names each once.
    let own = atomos_pool_members::members::read(
        &String::from_utf8(again.image.members.clone().expect("listed")).expect("text"),
    )
    .expect("a list that names each member once");
    assert_eq!(own.len(), 2, "{own:?}");
    again
        .disk(directory.path(), "disk", (&started, &uki))
        .expect("written");
    // A size that is no number is no world.
    std::fs::write(&path, uki_of("partition\tdata\tlarge\n")).expect("written");
    assert!(super::carried(&path).is_err());
}

/// Equivalence partition of a UKI's claims, the oracle the sections a
/// build writes (`atomos_image::uki::Section`): one that carries none
/// and one whose claims are no text are refused, each naming the
/// section, before anything is read beside them or booted.
#[test]
fn an_image_without_its_claims_or_with_claims_that_are_no_text_is_refused() {
    use atomos_image::uki::{Payload, Section, open};

    let directory = tempfile::tempdir().expect("a directory");
    let stub = atomos_testkit::uki::stub();
    let path = directory.path().join("image.efi");
    for (claims, said) in [
        (None, "reading its .claims section"),
        (
            Some(b"\xff\n".as_slice()),
            "its .claims section is not text",
        ),
    ] {
        let payloads: Vec<Payload<'_>> = claims
            .map(|data| (Section::Claims, data))
            .into_iter()
            .chain([(Section::Networks, b"".as_slice()), (Section::World, b"")])
            .map(|(section, data)| Payload { section, data })
            .collect();
        let (uki, last) = open(&stub, &payloads, Section::Cmdline, &[]).expect("opened");
        std::fs::write(&path, last.close(uki).expect("closed")).expect("written");
        let Err(refused) = super::carried(&path) else {
            panic!("{said}: carried");
        };
        let refused = atomos_error::said(refused.as_ref());
        assert!(refused.contains(&format!("image.efi: {said}")), "{refused}");
    }
}

/// Requirement M3.150 (`atomos build --test` tests as `atomos test`
/// does; the manual's "What a build delivers"): the content of a request is read beside the
/// configuration the build was given, before anything is started -- so
/// that its file not being there is said, naming the test, wherever the
/// build runs, never a test that leaves the request unasked.
#[test]
fn a_build_s_test_reads_its_requests_beside_the_configuration_first() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("image.efi");
    let claims = "tests:put\t3\ttests.http:9:7\thttp\tlan\tlan\thttp://x/\t201\t10\tPUT\t\
                  application/json\tmissing.json\t-\n";
    let (uki_of, _) = an_image_carrying(directory.path(), claims);
    std::fs::write(&path, uki_of("")).expect("written");
    let configuration = directory.path().join("gw.atomos.yaml");
    let asking = crate::vault::Asking::new(true);
    let proofs = atomos_modulekit::proofs::Kept::new();
    let asked = super::Asked {
        breaking: false,
        ..asked_plainly(&asking, &proofs)
    };
    let Err(refused) = super::after_a_build(
        &path,
        (&configuration, &configuration),
        &asked,
        &atomos_output::Output::new(false),
    ) else {
        panic!("tested without its request's content");
    };
    let refused = atomos_error::said(refused.as_ref());
    assert!(
        refused.starts_with("the claim tests:put sends \"missing.json\", and "),
        "{refused}"
    );
}

/// The image at `path` given what its record beside it says it needs
/// -- a member of a cluster's two processors and 2 GiB -- and refused
/// where its record says nothing of it.
fn its_record_says_what_it_needs(path: &std::path::Path) {
    let level = atomos_hardware::requirements::Level {
        memory: 2 << 30,
        cores: 2,
        ..atomos_hardware::requirements::Level::default()
    };
    let record = path.with_extension("manifest.json");
    let recorded = crate::slot::tests::a_record_of("image");
    std::fs::write(
        &record,
        atomos_engine::manifest::Manifest {
            requirements: atomos_hardware::requirements::Requirements::new(&level, &level),
            ..recorded.clone()
        }
        .json(),
    )
    .expect("written");
    let needing = super::carried(path).expect("carried");
    assert_eq!(needing.processors.get(), 2);
    assert_eq!(needing.memory.get(), 2048);
    // One that does not say: refused, never taken for none.
    let mut silent: atomos_json::Value = atomos_json::from_str(&recorded.json()).expect("a record");
    silent
        .as_object_mut()
        .expect("an object")
        .remove("requirements")
        .expect("its requirements");
    std::fs::write(&record, silent.to_string()).expect("written");
    let refused = super::carried(path).map(drop).expect_err("says nothing");
    assert!(
        atomos_error::said(refused.as_ref()).contains("says nothing of what the image needs"),
        "{}",
        atomos_error::said(refused.as_ref())
    );
    std::fs::remove_file(&record).expect("removed");
}

/// A record beside the UKI at `path` in `directory` that asks half a
/// gibibyte more than the system of a UKI of `uki` bytes needs boots the
/// image in all of it (decision 0099); a record that says no minimum is
/// of an older build: refused, with what to do, never booted in a figure
/// guessed for it.
fn a_record_beside_raises_its_memory_and_one_without_a_minimum_is_refused(
    directory: &std::path::Path,
    path: &std::path::Path,
    (uki, verity): (u64, &atomos_image::verity::Verity),
) {
    let system = super::plan::memory(uki, 0).get();
    let mut more = crate::slot::tests::a_record(
        "image",
        crate::slot::tests::RECORDED,
        (&atomos_testkit::uki::stub(), verity),
        Vec::new(),
    );
    let asked = atomos_hardware::requirements::Level {
        memory: (system + 512) << 20,
        ..more.requirements.minimum.clone()
    };
    more.requirements = atomos_hardware::requirements::Requirements::new(&asked, &asked);
    std::fs::write(directory.join("image.manifest.json"), more.json()).expect("written");
    assert_eq!(
        super::carried(path).expect("carried").memory.get(),
        system + 512
    );
    // A record that says no minimum is of an older build: refused, with
    // what to do, never booted in a figure guessed for it.
    std::fs::write(
        directory.join("image.manifest.json"),
        br#"{"version": "20261209t0130z"}"#,
    )
    .expect("written");
    let said = format!("{:#}", super::carried(path).err().expect("refused"));
    assert!(
        said.contains("says nothing of what the image needs of a machine's hardware: build the"),
        "{said}"
    );
}

#[test]
fn an_image_carries_its_claims_networks_world_and_the_disks_of_its_pools() {
    let world = "pool\tdata\t2\t536870912\npool\ttank\t1\t536870912\n";
    let directory = tempfile::tempdir().expect("a directory");
    let (uki_of, verity) = an_image_carrying(directory.path(), POOLS_IMPORTED);
    let uki = uki_of(world);
    let path = directory.path().join("image.efi");
    std::fs::write(&path, &uki).expect("written");

    let carried = super::carried(&path).expect("carried");
    assert_eq!(carried.claims, [pools_imported()]);
    // As a configuration's test has it: no request to fill in.
    let filled = super::requests::carried(&path, (&path, &path)).expect("carried");
    assert_eq!(filled.claims, carried.claims);
    // No record beside it: the system's memory and one processor.
    assert_eq!(carried.processors, std::num::NonZeroU32::MIN);
    its_record_says_what_it_needs(&path);
    assert_eq!(carried.world, world);
    let members: Vec<(String, u32)> =
        atomos_pool_members::members::read(&super::stand_in::listed(&carried.members))
            .expect("a list")
            .into_iter()
            .map(|listed| (listed.pool, listed.number))
            .collect();
    assert_eq!(
        members,
        [
            ("data".to_owned(), 1),
            ("data".to_owned(), 2),
            ("tank".to_owned(), 1)
        ]
    );
    assert_eq!(carried.radios, []);
    // The disk it starts from lists the disks the test stands in for
    // its pools.
    let (started, sector) = carried
        .disk(directory.path(), "image", (&path, &uki))
        .expect("written");
    assert_eq!(sector, super::building::SECTOR);
    let read = atomos_image::read::image(&started).expect("read back");
    assert_eq!(read.uki, uki);
    assert_eq!(
        read.members.map(String::from_utf8),
        Some(Ok(super::stand_in::listed(&carried.members)))
    );
    // Its command line names its slot, whose system is read from beside
    // it; and a disk, which carries its own slots, is handed no system
    // beside it (decision 0061).
    // Carried before a record lay beside it: booted in what the system
    // itself needs (decision 0099) -- what a record says is
    // `its_record_says_what_it_needs`'s; held to no floor, and given no
    // NVMe disk.
    assert_eq!(carried.memory, super::plan::memory(uki.len() as u64, 0));
    assert_eq!(carried.nvme, 0);
    assert_eq!(
        carried
            .floored(directory.path(), "image", "image")
            .expect("nothing"),
        None
    );
    a_record_beside_raises_its_memory_and_one_without_a_minimum_is_refused(
        directory.path(),
        &path,
        (uki.len() as u64, &verity),
    );
    assert_eq!(
        carried
            .system
            .as_ref()
            .expect("its system")
            .in_its_slot()
            .held,
        verity
    );
    let disk = super::carried(&started).expect("a disk");
    assert_eq!(disk.image.format, atomos_image::read::Format::Qcow2);
    assert!(disk.system.is_none());
    its_own_members_are_carried_and_listed_once(
        (&carried, &disk, &started),
        directory.path(),
        &uki,
    );
    // And that disk starts the test's UKI from itself as it starts its
    // own: by its systemd-boot, under the version's name.
    let test = atomos_testkit::uki::of_version("20261214t0900z", "the test's UKI");
    let (again, sector) = disk
        .disk(directory.path(), "again", (&started, &test))
        .expect("written");
    assert_eq!(
        sector,
        atomos_image::sector::Size::Bytes512,
        "the disk's own"
    );
    let read = started_over(&again, &started);
    assert!(disk.image.started.is_some(), "started by systemd-boot");
    assert_eq!(read.started, disk.image.started);
    assert_eq!(read.uki, test);
}

/// Verifies: REQ-PLANE-20. Technique: partition. Oracle: specification.
#[test]
fn an_image_held_to_a_floor_boots_in_its_memory_with_a_blank_nvme_disk_of_its_bytes() {
    // Q-513: the Management Plane's machine is held to 16 GiB and an
    // NVMe disk of 256 GB, which `updates:hardware` holds it to once it
    // runs; a test boots it on exactly that, and every other machine as
    // before.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let (uki_of, _) = an_image_carrying(at, POOLS_IMPORTED);
    let path = at.join("image.efi");
    let uki = uki_of("floor\t17179869184\t256000000000\n");
    std::fs::write(&path, &uki).expect("written");
    let carried = super::carried(&path).expect("carried");
    assert_eq!(carried.memory.get(), 16_384);
    assert_eq!(carried.nvme, 256_000_000_000);
    let super::qemu::Beside {
        stood_in: image_s_stood_in,
        nvme: image,
    } = carried.disks(at, "image", "gw01").expect("made");
    let neighbour = carried.floored(at, "files", "files").expect("made");
    assert_eq!(image, Some(at.join("image.nvme.raw")));
    assert_eq!(neighbour, Some(at.join("files.nvme.raw")));
    for disk in [image, neighbour].into_iter().flatten() {
        let made = std::fs::metadata(&disk).expect("there");
        assert_eq!(made.len(), 256_000_000_000, "{}", disk.display());
    }
    // Never one stood in for a pool.
    assert_eq!(image_s_stood_in, Vec::<std::path::PathBuf>::new());
    // Where it cannot be made, the file is named.
    let refused = carried
        .floored(&at.join("absent"), "image", "gw01")
        .expect_err("no directory");
    let said = refused.to_string();
    assert!(
        said.starts_with("gw01: making ") && said.contains("absent/image.nvme.raw"),
        "{said}"
    );
    // A floor of memory alone is booted in, and no disk made for it.
    std::fs::write(&path, uki_of("floor\t17179869184\t0\n")).expect("written");
    let memory_alone = super::carried(&path).expect("carried");
    assert_eq!(memory_alone.memory.get(), 16_384);
    assert_eq!(
        memory_alone.floored(at, "alone", "alone").expect("nothing"),
        None
    );
    // Without a floor, the UKI's own; with one that is no number, no
    // world.
    let plain = uki_of("");
    std::fs::write(&path, &plain).expect("written");
    let carried = super::carried(&path).expect("carried");
    assert_eq!(carried.memory, super::plan::memory(plain.len() as u64, 0));
    assert_eq!(
        carried.floored(at, "plain", "plain").expect("nothing"),
        None
    );
    std::fs::write(&path, uki_of("floor\tmuch\t0\n")).expect("written");
    assert!(super::carried(&path).is_err());
}

/// What the disk at `start`, an overlay of the disk at `image`, holds.
pub(super) fn started_over(start: &Path, image: &Path) -> atomos_image::read::Image {
    atomos_image::read::overlay(start, &std::fs::canonicalize(image).expect("there"))
        .expect("read over the image")
}

/// A disk as `atomos install` writes one, in `directory` around `uki`:
/// the member `data:1` on its table under `own`, and its ESP's list
/// naming it and `data:2` under `elsewhere`, on a disk of its own.
fn installed(
    directory: &Path,
    uki: &[u8],
    own: atomos_image::gpt::Guid,
    elsewhere: atomos_image::gpt::Guid,
) -> std::path::PathBuf {
    use atomos_image::disk::{self, Data, Layout, Transport};
    use atomos_image::gpt::Guid;
    let names = [disk::member("data", 1), disk::member("data", 2)];
    let list = disk::members_list(&[
        (&names[0], own, Transport::Internal),
        (&names[1], elsewhere, Transport::Internal),
    ]);
    let path = directory.join("installed.qcow2");
    let mut file = std::fs::File::create(&path).expect("created");
    disk::write(
        &Layout {
            sector: atomos_image::sector::Size::Bytes512,
            guid: Guid::from_bytes([0x33; 16]),
            esp: Guid::from_bytes([0x44; 16]),
            uki,
            beside: &[atomos_fat::write::File {
                path: disk::MEMBERS_FILE,
                contents: list.as_bytes(),
            }],
            system: None,
            data: vec![Data {
                name: names[0].clone(),
                bytes: 1 << 20,
                guid: own,
            }],
            whole: None,
        },
        &mut file,
    )
    .expect("written");
    path
}

/// What a disk that lists its pools' members is tested with -- `disk`,
/// carried from the disk at `path` that `uki` was tested from as
/// `carried`, and one `atomos install` writes -- whose world says the
/// pools `data` of two disks and `tank` of one (Q-370): a member it
/// lists on its own table is the image's and none is stood in for it;
/// one it lists on another disk -- every one `disk` lists, as a disk
/// written around a UKI has no partition of a pool -- is stood in as
/// any other. The disk the machine starts from lists each member once,
/// which the machine reads (stage 3 at 6004d425: listed twice, no pool
/// was created). And a list on the disk the machine could not read is
/// said before anything starts.
fn its_own_members_are_carried_and_listed_once(
    (carried, disk, path): (&super::Carried, &super::Carried, &Path),
    directory: &Path,
    uki: &[u8],
) {
    use atomos_image::gpt::Guid;
    // The members the disk the machine starts from lists, by pool and
    // number, and whether each is under a GUID `listed` gives it.
    let relisted = |(carried, image): (&super::Carried, &Path), name: &str, listed: &[[u8; 16]]| {
        let (start, _) = carried
            .disk(directory, name, (image, uki))
            .expect("written");
        let list = started_over(&start, image).members.expect("a list");
        let mut read: Vec<(String, u32, bool)> =
            atomos_pool_members::members::read(std::str::from_utf8(&list).expect("text"))
                .expect("each member once")
                .into_iter()
                .map(|member| {
                    let kept = listed.contains(&member.partition);
                    (member.pool, member.number, kept)
                })
                .collect();
        read.sort();
        read
    };
    // The members the test stands in, by pool and number, and their
    // partitions' GUIDs.
    let stood = |carried: &super::Carried| -> (Vec<(String, u32)>, Vec<[u8; 16]>) {
        atomos_pool_members::members::read(&super::stand_in::listed(&carried.members))
            .expect("a list")
            .into_iter()
            .map(|member| ((member.pool, member.number), member.partition))
            .unzip()
    };
    let every = |[first, second, third]: [bool; 3]| {
        vec![
            ("data".to_owned(), 1, first),
            ("data".to_owned(), 2, second),
            ("tank".to_owned(), 1, third),
        ]
    };
    // A disk around a UKI holds no member: all three it lists are stood
    // in again, under GUIDs of their own, none of its lines kept.
    let (_, listed) = stood(carried);
    let (again, drawn) = stood(disk);
    assert_eq!(again.len(), 3);
    assert!(drawn.iter().all(|guid| !listed.contains(guid)));
    assert_eq!(
        relisted((disk, path), "listing-again", &listed),
        every([false; 3])
    );
    assert_eq!(
        relisted((disk, path), "listing-drawn", &drawn),
        every([true; 3])
    );
    // A disk `atomos install` wrote: its own member on its table, and
    // listed with another of the pool's on a disk of its own.
    let (own, elsewhere) = (Guid::from_bytes([0x11; 16]), Guid::from_bytes([0x22; 16]));
    let path = installed(directory, uki, own, elsewhere);
    let installed = super::carried(&path).expect("carried");
    let (stood_in, _) = stood(&installed);
    assert_eq!(stood_in, [("data".to_owned(), 2), ("tank".to_owned(), 1)]);
    assert_eq!(
        relisted((&installed, &path), "installed", &[own.bytes()]),
        every([true, false, false])
    );
    assert_eq!(
        relisted((&installed, &path), "installed-again", &[elsewhere.bytes()]),
        every([false; 3])
    );
    for (name, listed) in [("garbled", b"data:1\n".as_slice()), ("binary", b"\xff\n")] {
        let path = directory.join(format!("{name}.qcow2"));
        atomos_image::disk::write(
            &atomos_image::disk::Layout {
                sector: atomos_image::sector::Size::Bytes512,
                guid: Guid::from_bytes([0x33; 16]),
                esp: Guid::from_bytes([0x44; 16]),
                uki,
                beside: &[atomos_fat::write::File {
                    path: atomos_image::disk::MEMBERS_FILE,
                    contents: listed,
                }],
                system: None,
                data: Vec::new(),
                whole: None,
            },
            &mut std::fs::File::create(&path).expect("created"),
        )
        .expect("written");
        let Err(refused) = super::carried(&path) else {
            panic!("{name}: carried");
        };
        assert!(
            refused
                .to_string()
                .contains("the list of its pools' members"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }
}

#[test]
fn a_disk_around_a_uki_holds_the_system_its_build_wrote_beside_it_in_slot_a() {
    // Decision 0061: a test boots a UKI from a disk whose slot A holds
    // the system its build wrote beside it, held as its command line says.
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("gw.efi");
    let image = vec![7; 3 * atomos_image::verity::BLOCK];
    let written = atomos_image::verity::write(&image, [1; 32]).expect("held");
    let line = format!("quiet {}", written.verity.cmdline());
    std::fs::write(directory.path().join("gw.root.raw"), &image).expect("written");
    std::fs::write(
        directory.path().join("gw.root-verity.raw"),
        &written.partition,
    )
    .expect("written");
    let uki = atomos_testkit::uki::of_version("20261214t0900z", "uki");
    crate::slot::tests::booted_beside(directory.path(), "gw", (&uki, &written.verity));
    let slot = crate::slot::beside(&path, &line).expect("read");
    let disk =
        super::building::around(directory.path(), "gw", &uki, (b"", slot.in_its_slot()), &[])
            .expect("written");
    let read = atomos_image::read::image(&disk).expect("read");
    assert_eq!(read.uki, uki);
    // The boot loader the firmware has to trust: the one beside the UKI,
    // and for an image the firmware starts itself, none.
    let mut carried = wired("", "", Vec::new());
    assert_eq!(carried.loader(), None);
    carried.system = Some(slot);
    assert_eq!(carried.loader(), Some(b"MZ, systemd-boot".as_slice()));
}

/// The machine `gw` of the project `office` in `at`, written there: one
/// machine, providing no network, nothing published to it yet.
fn the_office_s_gw(at: &Path) -> crate::reading::Place {
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\norganisation: Example office\ntitle: The office's machines\nlanguage: \
         en\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: 1\nmachines:\n  - \
         name: gw\n    instances: one\nretention:\n  security_evidence: 90d\n",
    )
    .expect("written");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\ndescription: gw\n",
    )
    .expect("written");
    let [place] = <[crate::reading::Place; 1]>::try_from(
        crate::reading::places(Some(&at.join("gw.atomos.yaml"))).expect("read"),
    )
    .expect("one machine");
    place
}

/// Verifies: REQ-UPDATE-265, REQ-UPDATE-266. Technique: partition -- an
/// image's file, a machine nothing was published to, one a version was
/// pushed to and not read settled since, one whose kept report and version
/// hold together, one that runs a version not kept, one whose kept image is
/// another, a store that cannot be taken, and a store that does not hold
/// together; by the keys named and by the machine's own. Oracle:
/// specification -- roadmap M16.3 (the fleet at its field versions; not
/// asked, with the reason) and decision 0154 (a finding by its entry).
#[test]
fn a_project_s_test_says_what_each_machine_runs_in_the_field_and_nothing_where_nothing_was_published()
 {
    use super::Fielded;
    use crate::publish::field::tests::{kept, reported};
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let at = directory.path();
    let place = the_office_s_gw(at);
    let keys = at.join("keys");
    let said = || super::in_the_field(&place, Some(&keys));
    let finding = || match said() {
        Some(Fielded::Finding(finding)) => {
            assert_eq!(finding.id(), "field-version-not-kept");
            finding.text
        }
        other => panic!("no finding: {other:?}"),
    };
    // An image's file is no machine of a project; nothing published, nothing said.
    let image = crate::reading::Place::File(at.join("gw.efi"));
    assert_eq!(super::in_the_field(&image, Some(&keys)), None);
    assert_eq!(said(), None);
    // A version kept, no report: why none is asked.
    let root_hash = kept(&keys, "20240101t0000z", 1);
    assert_eq!(
        said(),
        Some(Fielded::Note(
            "gw: no version of it in the field is asked: it was pushed a version and not read \
             settled since -- a publication cut off, refused or fallen back: what it runs is \
             known again once a publication reads it"
                .to_owned()
        ))
    );
    // Its report and its version: the version, and where it is kept.
    reported(&keys, ("office", "gw"), "20240101t0000z", root_hash);
    let uki = keys.join("published/20240101t0000z/20240101t0000z.efi");
    assert_eq!(
        said(),
        Some(Fielded::Note(format!(
            "gw runs 20240101t0000z in the field, as a publication from here last read it: its \
             finished build is kept whole at {}, held to its build's record and to the root hash \
             {} it said",
            uki.display(),
            atomos_hexadecimal::encode(root_hash)
        )))
    );
    // The machine's own keys, where none are named: beside the project.
    let own = place.keys();
    assert_eq!(super::in_the_field(&place, None), None);
    reported(&own, ("office", "gw"), "20240101t0000z", root_hash);
    let Some(Fielded::Note(unkept)) = super::in_the_field(&place, None) else {
        panic!("the machine's own store not asked");
    };
    assert!(
        unkept.starts_with(
            "gw: no version of it in the field is asked: it said it runs 20240101t0000z, which \
             its store does not keep: a machine's version becomes known here with the first \
             publication from here"
        ),
        "{unkept}"
    );
    // The image kept under the version it runs is another: a finding, never
    // a failed test.
    reported(&keys, ("office", "gw"), "20240101t0000z", [9; 32]);
    let another = finding();
    assert!(
        another.starts_with("gw: it runs 20240101t0000z verified against the root hash 0909"),
        "{another}"
    );
    // A store that cannot be taken: a finding.
    let lock = keys.join("published/lock");
    std::fs::remove_file(&lock).expect("taken away");
    std::fs::create_dir(&lock).expect("made");
    let unread = finding();
    assert!(
        unread.starts_with("gw: its store of versions could not be taken: opening "),
        "{unread}"
    );
    std::fs::remove_dir(&lock).expect("taken away");
    // A store that does not hold together: a finding too.
    std::fs::write(keys.join("published/report"), "no report").expect("written");
    let said = finding();
    assert!(
        said.starts_with("gw: its store of versions does not hold together: reading "),
        "{said}"
    );
}

/// Verifies: REQ-UPDATE-265, REQ-UPDATE-266. Technique: partition -- a
/// machine nothing was published to, one running the version kept, one
/// whose kept image is another, through what a project's test says before
/// it builds. Oracle: specification -- decision 0154: a note is said as one,
/// a finding by its entry's label.
#[test]
fn a_project_s_test_says_each_machine_s_field_version_as_a_note_and_a_store_s_fault_as_a_finding() {
    use crate::publish::field::tests::{kept, reported};
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let place = the_office_s_gw(directory.path());
    let keys = directory.path().join("keys");
    let said = || {
        let (output, kept) = atomos_output::Output::kept(false);
        super::said_in_the_field(std::iter::once(&place), Some(&keys), &output);
        kept.status()
    };
    assert_eq!(said(), "");
    let root_hash = kept(&keys, "20240101t0000z", 1);
    reported(&keys, ("office", "gw"), "20240101t0000z", root_hash);
    let note = said();
    assert!(
        note.contains("gw runs 20240101t0000z in the field"),
        "{note}"
    );
    assert!(!note.contains("warning["), "{note}");
    reported(&keys, ("office", "gw"), "20240101t0000z", [9; 32]);
    let warned = said();
    assert!(
        warned.contains("warning[field-version-not-kept]")
            && warned.contains("gw: it runs 20240101t0000z verified against the root hash 0909"),
        "{warned}"
    );
    assert!(
        !warned.contains("in the field, as a publication"),
        "{warned}"
    );
}

/// Verifies: REQ-UPDATE-265, REQ-UPDATE-279. Technique: partition -- an
/// image, a machine nothing was published to, one running the version kept
/// by its own keys and by the keys named, and `--vault` or `--coverage`
/// asked beside it. Oracle: specification -- roadmap M16.3 item 5: a test
/// world's machine at its former version is that version's finished build
/// under the machine's keys, or why it cannot be.
#[test]
fn a_machine_is_started_at_its_field_version_from_the_build_kept_under_its_own_keys() {
    use crate::publish::field::tests::{kept, reported};
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let at = directory.path();
    let place = the_office_s_gw(at);
    let refused = |place: &crate::reading::Place, keys: Option<&std::path::PathBuf>| {
        atomos_error::said(
            super::at_its_version(place, keys)
                .expect_err("refused")
                .as_ref(),
        )
    };
    let image = crate::reading::Place::File(at.join("gw.efi"));
    assert_eq!(
        refused(&image, None),
        format!(
            "{} is an image, at its own version: a machine's configuration is what is started at \
             the version it runs in the field",
            at.join("gw.efi").display()
        )
    );
    assert_eq!(
        refused(&place, None),
        "gw: no version of it in the field is asked, to start it at: nothing was published to \
         it from here, so what it runs is not known here"
    );
    // By its own keys: the version kept, its keys those its db certificate
    // is in, and its root where its configuration places it.
    let own = place.keys();
    let root_hash = kept(&own, "20240101t0000z", 1);
    reported(&own, ("office", "gw"), "20240101t0000z", root_hash);
    let started = super::at_its_version(&place, None).expect("its version");
    assert_eq!(
        started,
        super::AtItsVersion {
            former: crate::publish::field::Former {
                version: "20240101t0000z".to_owned(),
                root_hash,
                uki: own.join("published/20240101t0000z/20240101t0000z.efi"),
            },
            keys: own.clone(),
            root: place.root_in(None),
            project_keys: place.shared_keys(),
        }
    );
    // By the keys named: theirs, and still its project's db certificate --
    // its project's keys directory, never the one above the keys named.
    let named = at.join("named");
    let other = kept(&named, "20240201t0000z", 2);
    reported(&named, ("office", "gw"), "20240201t0000z", other);
    let started = super::at_its_version(&place, Some(&named)).expect("its version");
    assert_eq!(
        (
            started.former.version.as_str(),
            started.keys,
            started.project_keys
        ),
        ("20240201t0000z", named.clone(), place.shared_keys())
    );
    assert_ne!(
        Some(place.shared_keys()),
        super::image_s_project_keys(Some(&named))
    );
    // A store that does not hold together: said, naming the machine.
    std::fs::write(named.join("published/report"), "no report").expect("written");
    assert!(
        refused(&place, Some(&named))
            .starts_with("gw: its store of versions does not hold together: reading "),
        "{}",
        refused(&place, Some(&named))
    );
    // What a field version does not take.
    let asked = |vault, coverage| {
        super::field_version_asked(&place, (vault, coverage))
            .map_err(|error| atomos_error::said(error.as_ref()))
    };
    assert_eq!(asked(false, false), Ok(()));
    assert!(
        asked(true, false)
            .is_err_and(|said| said.starts_with("--vault names the vault of an image")),
    );
    assert_eq!(
        asked(false, true),
        Err(
            "--coverage measures a machine the test builds from its configuration, and \
             --field-version builds none: it starts gw at the finished build its store keeps"
                .to_owned()
        )
    );
}

/// Verifies: REQ-UPDATE-265, REQ-UPDATE-279. Technique: partition -- the
/// command line naming the directory above the keys named, tests' sources
/// and no vault. Oracle: specification -- roadmap M16.3 item 5 and the
/// slotted QEMU test's red (no Secure Boot db certificate in the directory
/// above the keys named): the test of a machine at its field version
/// enrols its project's own keys.
#[test]
fn the_test_of_a_machine_at_its_field_version_is_asked_its_project_s_own_keys() {
    use crate::publish::field::tests::{kept, reported};
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let at = directory.path();
    let place = the_office_s_gw(at);
    let named = at.join("named");
    let root_hash = kept(&named, "20240201t0000z", 2);
    reported(&named, ("office", "gw"), "20240201t0000z", root_hash);
    let started = super::at_its_version(&place, Some(&named)).expect("its version");
    // What its test is asked, whatever the command line said of the
    // project's keys, the tests' sources or the vault: its project's own
    // keys, the keys named, its root, the vault beside its configuration,
    // where it is described, and no sources.
    let asking = crate::vault::Asking::new(true);
    let proofs = atomos_modulekit::proofs::Kept::new();
    let above = super::image_s_project_keys(Some(&named)).expect("the one above");
    let said = super::Asked {
        project_keys: Some(above.as_path()),
        sources: Some(&[]),
        ..asked_plainly(&asking, &proofs)
    };
    let beside = crate::vault::beside(place.home());
    let asked = super::asked_at_its_field_version(
        &said,
        &started,
        &place,
        crate::vault::BuiltWith::after_a_build(None, &beside),
    );
    assert_eq!(
        (asked.project_keys, asked.building.keys, asked.root),
        (
            Some(place.shared_keys().as_path()),
            Some(&named),
            Some(started.root.as_path())
        )
    );
    assert!(
        matches!(asked.vault, Some(crate::vault::BuiltWith::File(file)) if file == beside)
            && asked.opened.is_none()
            && asked.sources.is_none()
            && asked.measured.is_none()
            && asked.declared.file == Some(place.file())
            && asked.breaking
    );
}

/// The scripted machine every test of the run asks as a machine's
/// ([`scripted::Scripted`]): its daemon a function of what happens to it.
pub(in crate::testing) mod scripted {
    use std::collections::VecDeque;
    use std::time::Duration;

    use atomos_monotonic::{Clock, Moved};
    use atomos_testkit::timeout::Timeout;

    use crate::testing::disturbing::Hypervised;
    use crate::testing::failing_over::Wire;
    use crate::testing::qemu::{Asked, READ_AFTER};

    /// What a scripted machine's daemon says at what happens to it -- a
    /// line told, or its reset: nothing, or a line or several.
    type Daemon = Box<dyn FnMut(&str) -> Option<String>>;

    /// The stand-in of every machine the harness asks ([`Asked`]): its
    /// daemon is a function of what happens to the machine -- each line it
    /// is told, and its reset -- which says what the machine says then, as
    /// a machine's daemon answers; saying a script's lines in turn is one
    /// such function ([`Scripted::saying`]). Its time passes only as it is
    /// left or as its answers take it; and it keeps each line it was told,
    /// and each thing done to it, in order. The patience a told line is
    /// given is held to `within`; a wait for what was already said is not
    /// timed. Its errors are worded by it, not as `Running`'s are: each
    /// names the wait or the line it ended at, so that a test reads which
    /// step a run ended at, not how a machine under QEMU would say it.
    pub(in crate::testing) struct Scripted {
        /// Everything it said so far.
        said: String,
        /// What it says at each line it is told and at its reset, given
        /// that line or `reset`: nothing, or a line or several.
        daemon: Daemon,
        /// Each line it was told, and each thing done to it, in order.
        pub(in crate::testing) done: Vec<String>,
        /// How long each wait for what it says was to be.
        pub(in crate::testing) waited: Vec<Duration>,
        /// How long a line told it is to be waited for, where a test holds
        /// the harness to it.
        within: Option<fn(&str) -> Duration>,
        /// How long each answer takes of its time.
        answering: Duration,
        /// Its time: a clock only its answers and its pauses move.
        pub(in crate::testing) clock: Moved,
    }

    impl Scripted {
        /// One that has said that it booted, and says each of `answers` in
        /// turn -- a line, or several -- at each line it is told, and
        /// nothing once they are said.
        pub(in crate::testing) fn saying(answers: &[&str]) -> Self {
            Self::saying_each(answers.iter().map(|answer| (*answer).to_owned()))
        }

        /// One that says `answers` in turn, as [`Self::saying`] does: each
        /// made as the test runs.
        pub(in crate::testing) fn saying_each(answers: impl IntoIterator<Item = String>) -> Self {
            let mut answers: VecDeque<String> = answers.into_iter().collect();
            Self::by(Box::new(move |_| answers.pop_front()))
        }

        /// One that has said that it booted, whose daemon answers each line
        /// it is told with the line `daemon` makes of it.
        pub(in crate::testing) fn answering(
            mut daemon: impl FnMut(&str) -> String + 'static,
        ) -> Self {
            Self::by(Box::new(move |line| Some(daemon(line))))
        }

        /// One that has said `said` as it came up, and says nothing more.
        pub(in crate::testing) fn having_said(said: &str) -> Self {
            Self {
                said: said.to_owned(),
                ..Self::saying(&[])
            }
        }

        /// One that has said that it booted, whose daemon is `daemon`.
        fn by(daemon: Daemon) -> Self {
            Self {
                said: "[ 1.0] booted\n".to_owned(),
                daemon,
                done: Vec::new(),
                waited: Vec::new(),
                within: None,
                answering: Duration::ZERO,
                clock: Moved::new(),
            }
        }

        /// And each line it is told waited for within what `patience` says
        /// of it, which every wait for its answer is held to.
        pub(in crate::testing) fn within(self, patience: fn(&str) -> Duration) -> Self {
            Self {
                within: Some(patience),
                ..self
            }
        }

        /// And each of its answers taking `answering` of its time.
        pub(in crate::testing) fn answering_in(self, answering: Duration) -> Self {
            Self { answering, ..self }
        }

        /// `what` done to it, kept in order with what it was told.
        fn undergo(&mut self, what: String) {
            self.done.push(what);
        }

        /// What its daemon says at `what` -- a line told, or its reset --
        /// said, a line ended where the answer does not end it.
        fn says_at(&mut self, what: &str) {
            if let Some(answer) = (self.daemon)(what) {
                self.said.push_str(&answer);
                if !answer.ends_with('\n') {
                    self.said.push('\n');
                }
            }
        }
    }

    impl Asked for Scripted {
        fn said(&self) -> Result<String, anyhow::Error> {
            Ok(self.said.clone())
        }

        fn tell(&mut self, line: &str) -> Result<(), anyhow::Error> {
            self.done.push(line.to_owned());
            self.says_at(line);
            Ok(())
        }

        fn until(
            &mut self,
            waiting_for: &str,
            patience: Duration,
            enough: &dyn Fn(&str) -> bool,
        ) -> Result<String, anyhow::Error> {
            self.waited.push(patience);
            if enough(&self.said) {
                Ok(self.said.clone())
            } else {
                anyhow::bail!("{waiting_for}: not said")
            }
        }

        fn told(
            &mut self,
            line: &str,
            patience: Duration,
            answered: &dyn Fn(&str) -> bool,
        ) -> Result<String, anyhow::Error> {
            if let Some(within) = self.within {
                assert_eq!(patience, within(line), "the patience with {line:?}");
            }
            let from = self.said.len();
            self.tell(line)?;
            self.clock.advance(self.answering);
            // Each line its answer gave, a serial console's carriage return
            // kept where the script writes one.
            self.said[from..]
                .split_terminator('\n')
                .find(|said| answered(said))
                .map(str::to_owned)
                .ok_or_else(|| anyhow::anyhow!("nothing answered {line:?}"))
        }

        fn clock(&self) -> &dyn Clock {
            &self.clock
        }
    }

    /// The scripted machine's cables: each pulled or plugged kept in order
    /// with what it was told.
    impl Wire for Scripted {
        fn cable(&mut self, card: usize, plugged: bool) -> Result<(), anyhow::Error> {
            self.undergo(format!("card{card} {}", if plugged { "in" } else { "out" }));
            Ok(())
        }
    }

    /// The scripted machine's hypervisor: its reset kept, and then its
    /// boot's round said; whether a reboot starts it again in place kept.
    impl Hypervised for Scripted {
        fn reset(&mut self) -> Result<(), anyhow::Error> {
            self.undergo("reset".to_owned());
            self.says_at("reset");
            Ok(())
        }

        fn reboots_in_place(&mut self, in_place: bool) -> Result<(), anyhow::Error> {
            self.undergo(format!("reboots in place: {in_place}"));
            Ok(())
        }
    }

    #[test]
    fn a_scripted_machine_says_its_answers_in_turn_and_keeps_what_it_was_told() {
        // Requirement: the stand-in answers as a machine's daemon does --
        // each line told it answered by the next of its script, a wait
        // ending where what it said is enough, its time its own.
        // Technique: state transition over its script. Oracle: `Asked`'s
        // own contract, as `Running` keeps it.
        let mut machine =
            Scripted::saying(&["TESTD summary 1\n", "TESTD ok a:b", "TESTD summary 2"])
                .within(|_| Timeout::Answer.duration())
                .answering_in(READ_AFTER);
        machine.tell("ask").expect("said");
        assert_eq!(
            machine
                .until("its round", Duration::ZERO, &|said| said
                    .contains("summary"))
                .expect("its round"),
            "[ 1.0] booted\nTESTD summary 1\n"
        );
        let answer = machine
            .told("ask a:b", Timeout::Answer.duration(), &|line| {
                line.ends_with("a:b")
            })
            .expect("answered");
        assert_eq!(answer, "TESTD ok a:b");
        machine.clock().pause(Timeout::Start.duration());
        // Its cables and its hypervisor's buttons ([`Wire`], [`Hypervised`])
        // kept with what it was told, a reset saying the next of its script.
        machine.cable(0, false).expect("pulled");
        machine.reboots_in_place(true).expect("kept");
        machine.reset().expect("reset");
        assert_eq!(
            machine.done,
            [
                "ask",
                "ask a:b",
                "card0 out",
                "reboots in place: true",
                "reset"
            ]
        );
        assert_eq!(
            machine.clock.passed(),
            READ_AFTER + Timeout::Start.duration()
        );
        // Nothing left to say: a line told is answered by nothing, and a
        // wait for what it did not say ends at once.
        let silent = machine.told("ask c:d", Timeout::Answer.duration(), &|_| true);
        assert_eq!(
            silent.expect_err("nothing").to_string(),
            "nothing answered \"ask c:d\""
        );
        let unsaid = machine.until("a reboot", Duration::ZERO, &|said| {
            said.contains("rebooting")
        });
        assert_eq!(
            unsaid.expect_err("unsaid").to_string(),
            "a reboot: not said"
        );
        assert_eq!(
            machine.said().expect("said"),
            "[ 1.0] booted\nTESTD summary 1\nTESTD ok a:b\nTESTD summary 2\n"
        );
    }
}

/// A link's end's answers to a hostile lease's disturbance: its round,
/// its routes, develop's form laid and taken away.
pub(in crate::testing) mod tabled {
    /// A link's end's round of the claims develop's form and a widened peer
    /// are laid by: its table, its route, its other end's allowed prefixes.
    pub(in crate::testing) const TABLED_END: &str = "TESTD ok links:tabled/ber-ham [links:6]\n\
                              TESTD ok links:routed/ber-ham [links:2]\n\
                              TESTD ok links:sealed/ber-ham [links:5]\n\
                              TESTD ok links:allowed/ber-ham [links:7]\nTESTD summary 4\n";

    /// The routes the end holds under a hostile lease: its link's table, the
    /// lease's default, and `aimed` -- its route into what the link carries,
    /// or none.
    pub(in crate::testing) fn routes_under(aimed: Option<&str>) -> String {
        let mut routes = vec![
            "192.168.39.0/24 table 3000 dev ber-ham via - proto 4 metric 50".to_owned(),
            "0.0.0.0/0 table 254 dev uplink-ber via 198.18.0.1 proto 16 metric 100".to_owned(),
        ];
        routes.extend(aimed.map(|route| {
            format!("{route} table 254 dev uplink-ber via 198.18.0.1 proto 16 metric 100")
        }));
        format!("TESTD routes\t{}\n", routes.join("; "))
    }

    /// The end's answers to develop's form laid, its route asked -- `held` or
    /// not -- and the form taken away.
    pub(in crate::testing) fn flattened_answers(held: bool) -> [String; 3] {
        [
            "TESTD broke links:tabled/ber-ham\n".to_owned(),
            if held {
                "TESTD ok links:routed/ber-ham [links:2]\n".to_owned()
            } else {
                "TESTD failed links:routed/ber-ham [links:2]\tby uplink-ber\n".to_owned()
            },
            "TESTD mended links:tabled/ber-ham\n".to_owned(),
        ]
    }

    /// The end's answers to its other end let in from more, its route asked,
    /// the routes it then holds -- one of them `into` the tunnel, or none --
    /// and the line put back.
    pub(in crate::testing) fn widened_answers(into: Option<&str>) -> Vec<String> {
        let mut routes = routes_under(Some("192.168.39.0/25"));
        if let Some(route) = into {
            routes = routes.replace(
                '\n',
                &format!("; {route} table 254 dev ber-ham via - proto 4 metric 50\n"),
            );
        }
        vec![
            "TESTD broke links:allowed/ber-ham\n".to_owned(),
            "TESTD ok links:routed/ber-ham [links:2]\n".to_owned(),
            routes,
            "TESTD mended links:allowed/ber-ham\n".to_owned(),
        ]
    }

    /// The end's answers through the whole disturbance: under each lease its
    /// round, its routes -- `aimed` each, by the carrier's order -- and
    /// develop's form, its route then held as `held` says; under option 121
    /// again its tunnel down and up, what it carries refused meanwhile, its
    /// other end let in from more, a route `into` the tunnel then or none,
    /// and its round; its round again, under the plain lease; then its routes
    /// -- a hostile lease's route `stale` among them, or none -- and, where
    /// none, develop's form, its route held.
    pub(in crate::testing) fn tabled_end_answers(
        aimed: [Option<&str>; 3],
        held: [bool; 3],
        (into, stale): (Option<&str>, Option<&str>),
    ) -> Vec<String> {
        let mut answers = Vec::new();
        for (aimed, held) in aimed.into_iter().zip(held) {
            answers.push(TABLED_END.to_owned());
            answers.push(routes_under(aimed));
            answers.extend(flattened_answers(held));
        }
        // Its tunnel taken down, what it carries refused meanwhile, and up.
        answers.extend([
            "TESTD broke links:routed/ber-ham\n".to_owned(),
            "TESTD ok links:sealed/ber-ham [links:5]\n".to_owned(),
            "TESTD mended links:routed/ber-ham\n".to_owned(),
        ]);
        answers.extend(widened_answers(into));
        answers.push(TABLED_END.to_owned());
        answers.push(TABLED_END.to_owned());
        answers.push(routes_under(stale));
        if stale.is_none() {
            answers.extend(flattened_answers(true));
        }
        answers
    }
}

#[test]
fn the_members_beside_the_image_are_its_cluster_s_neighbours_but_its_hub() {
    // Technique: partition -- members of the cluster in another order
    // than the neighbours, the hub among them, none beside it, and no
    // cluster, and every member a hub. Oracle: decision 0148, a member
    // stopped a while -- every other member at the image's start, as
    // amended 2026-12-27 -- while the hubs among them are asked
    // meanwhile.
    let cluster = ["node2".to_owned(), "node3".to_owned()];
    assert_eq!(
        super::booting::members_of(["gw", "node3", "node2"], &cluster, &[]),
        [1, 2]
    );
    assert_eq!(
        super::booting::members_of(["gw", "node3", "node2"], &cluster, &["node3"]),
        [2]
    );
    let none: [usize; 0] = [];
    // Every hub among them passed over.
    assert_eq!(
        super::booting::members_of(["gw", "node3", "node2"], &cluster, &["node3", "node2"]),
        none
    );
    assert_eq!(
        super::booting::members_of(["gw", "desk"], &cluster, &[]),
        none
    );
    assert_eq!(super::booting::members_of(["node2"], &[], &[]), none);
}

/// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (Q-454: the hub found from each booted machine's world -- the image's own, and each neighbour's by its place).
#[test]
fn the_machine_under_test_is_the_hub_its_neighbour_s_world_names() {
    // Partition of whose world names the hub: a neighbour's that names
    // the machine under test, found by its project's name, the hub of
    // the neighbour, and no world that names one. Oracle: who pulls whom,
    // the neighbour by its place, its round the one the pulls serve.
    let directory = a_project_s_directory(&["keeper"]);
    let at = directory.path();
    let mut keeper = a_machine_beside(&at.join("keeper"), &at.join("keys"), "keeper");
    keeper.carried.hub = Some(atomos_config::expectations::wire::Pulling {
        name: "gw".to_owned(),
        pulled: "keeper".to_owned(),
    });
    let neighbours = [keeper];
    let image = wired("", "", Vec::new());
    let own = crate::testing::enrolling::tests::enrolled_on_a_thread(&at.join("keys"), "gw");
    let path = at.join("image.efi");
    let unbroken = std::collections::BTreeMap::new();
    let boot = super::Boot {
        path: &path,
        display: "gw.efi",
        carried: &image,
        root: at,
        testd: super::fixtures::Daemon::of(&[], &[]),
        shadow: None,
        setup: None,
        prober: None,
        keys: super::Beside::default(),
        enrolled: &own,
        memory: None,
        capture: false,
        neighbours: &neighbours,
        found: super::Found {
            named: Some("gw"),
            class: false,
        },
        unbroken: &unbroken,
        kept: super::Kept {
            since: Ok(super::admission::Spent::default()),
            images: super::kept::MadeOnce::default(),
        },
    };
    assert_eq!(
        format!("{:?}", boot.pulls()),
        r#"[Pulls { hub: Image, name: "gw", pulled: ["keeper"], beside: [0] }]"#
    );
    // Its pulls serve keeper's round: a run of it plans the wait for it.
    assert!(boot.pulls().iter().all(super::pulling::Pulls::serves));
    // Found by another name: no hub among the machines booted.
    let elsewhere = super::Boot {
        found: super::Found::default(),
        ..boot
    };
    assert_eq!(format!("{:?}", elsewhere.pulls()), "[]");
}

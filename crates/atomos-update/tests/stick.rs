// SPDX-License-Identifier: Apache-2.0

//! The version an installer stick brings (Q-471): the stick's files handed
//! to the writer as a push hands them ([`atomos_update::medium`]), an
//! installed machine read from its disk ([`atomos_update::installed`]), and
//! one writer judging both alike -- a manifest comes to the same verdict
//! pushed to a machine that runs, brought by a stick to it, and brought by
//! a stick to the machine read from its disk.

mod common;

use std::io::Read as _;
use std::path::{Path, PathBuf};

use atomos_update::installed::{self, Installed};
use atomos_update::machine::SlotName;
use atomos_update::manifest::Part;
use atomos_update::medium::Medium;
use atomos_update::source::{Request, Source};
use atomos_update::written;
use atomos_vault::administrator::PrivateKey;

use common::{BEFORE, Handing, Machine, NEWER, RUNNING, RUNNING_ROOT, Update};

/// What a stick of `update` holds for the machine `gw`, laid out in
/// `directory` -- its ESP's directory of the machine, the manifest signed
/// as `signed` -- and its system and verity partition, each as large as
/// it to the mebibyte, as `atomos installer write` places them.
fn stick(directory: &Path, update: &Update, signed: &[u8]) -> (PathBuf, [PathBuf; 2]) {
    let esp = directory.join("stick-esp");
    let machine = esp.join(atomos_image::installer::directory("gw"));
    std::fs::create_dir_all(&machine).expect("made");
    std::fs::write(
        esp.join(atomos_image::installer::boot_image(
            "gw",
            &update.manifest.version,
        )),
        &update.uki,
    )
    .expect("written");
    std::fs::write(
        esp.join(atomos_image::installer::signed(
            "gw",
            atomos_update::source::MANIFEST,
        )),
        signed,
    )
    .expect("written");
    let parts = [("system", &update.system), ("verity", &update.verity)].map(|(name, bytes)| {
        let path = directory.join(name);
        let mut padded = bytes.clone();
        padded.resize(bytes.len().next_multiple_of(1 << 20), 0);
        std::fs::write(&path, padded).expect("written");
        path
    });
    (esp, parts)
}

/// All of what `source` hands over for `request`, or how it failed.
fn handed(source: &dyn Source, request: &Request) -> std::io::Result<Vec<u8>> {
    let mut read = Vec::new();
    source.open(request)?.read_to_end(&mut read)?;
    Ok(read)
}

/// Verifies: REQ-UPDATE-160. Technique: partition. Oracle: specification.
#[test]
fn the_stick_hands_the_writer_its_files_each_to_its_end_and_nothing_else() {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let key = PrivateKey::generate().expect("a key");
    let update = Update::verified(NEWER, &key);
    let signed = update.manifest.signed(&key).expect("signed").into_bytes();
    let (esp, [system, verity]) = stick(directory.path(), &update, &signed);
    let medium = Medium::of(&esp, "gw", (&system, &verity)).expect("a stick's version");
    assert_eq!(medium.version(), NEWER);
    let part = |part, from| Request::Part {
        version: NEWER.to_owned(),
        part,
        from,
    };
    assert_eq!(handed(&medium, &Request::Manifest).expect("read"), signed);
    // Each part to its end as the UKI's signed command line says it, never
    // the partition's padding.
    assert_eq!(
        handed(&medium, &part(Part::System, 0)).expect("read"),
        update.system
    );
    assert_eq!(
        handed(&medium, &part(Part::Verity, 0)).expect("read"),
        update.verity
    );
    assert_eq!(
        handed(&medium, &part(Part::Uki, 0)).expect("read"),
        update.uki
    );
    // From a byte past its start, as the writer takes a system up, and to
    // its end exactly.
    assert_eq!(
        handed(&medium, &part(Part::System, 4096)).expect("read"),
        update.system[4096..]
    );
    let length = update.system.len() as u64;
    assert_eq!(
        handed(&medium, &part(Part::System, length)).expect("read"),
        b""
    );
    let beyond = handed(&medium, &part(Part::System, length + 1)).expect_err("past its end");
    assert_eq!(beyond.kind(), std::io::ErrorKind::InvalidInput);
    // Another version's parts, the cluster's quorum and an approval the
    // stick does not carry: none.
    let other = Request::Part {
        version: RUNNING.to_owned(),
        part: Part::System,
        from: 0,
    };
    let refused = handed(&medium, &other).expect_err("not carried");
    assert_eq!(refused.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(
        refused.to_string(),
        format!("the stick carries {NEWER}, and no part of {RUNNING}")
    );
    let quorum = handed(&medium, &Request::Quorum).expect_err("none");
    assert_eq!(quorum.kind(), std::io::ErrorKind::NotFound);
    let approval = Request::Approval {
        statement: atomos_cryptography::digest::content(&signed),
    };
    assert_eq!(
        handed(&medium, &approval).expect_err("none laid").kind(),
        std::io::ErrorKind::NotFound
    );
    // Laid beside the manifest, under the name the writer asks for it by.
    std::fs::write(
        esp.join(atomos_image::installer::signed("gw", &approval.file())),
        b"an approval",
    )
    .expect("written");
    assert_eq!(handed(&medium, &approval).expect("read"), b"an approval");
}

/// Verifies: REQ-UPDATE-160. Technique: fault-injection. Oracle: specification.
#[test]
fn a_stick_whose_version_is_not_said_whole_is_said_so() {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let key = PrivateKey::generate().expect("a key");
    let update = Update::verified(NEWER, &key);
    let (esp, [system, verity]) = stick(directory.path(), &update, b"signed");
    let said = |esp: &Path, machine: &str| {
        atomos_error::said(&Medium::of(esp, machine, (&system, &verity)).expect_err("refused"))
    };
    // No directory of the machine.
    assert!(
        said(&esp, "desk").starts_with("reading "),
        "{}",
        said(&esp, "desk")
    );
    // Two UKIs of a version, and none.
    let uki = esp.join(atomos_image::installer::boot_image("gw", NEWER));
    let second = esp.join(atomos_image::installer::boot_image("gw", RUNNING));
    std::fs::copy(&uki, &second).expect("copied");
    assert!(said(&esp, "gw").contains("holds 2 UKIs of a version"));
    std::fs::remove_file(&second).expect("taken away");
    std::fs::copy(&uki, esp.join("EFI/atomos/gw/other.efi")).expect("copied");
    std::fs::remove_file(&uki).expect("taken away");
    assert!(said(&esp, "gw").contains("holds 0 UKIs of a version"));
    // One under a UKI's name that does not read.
    std::fs::create_dir(&uki).expect("made");
    assert!(
        said(&esp, "gw").starts_with("reading "),
        "{}",
        said(&esp, "gw")
    );
    std::fs::remove_dir(&uki).expect("taken away");
    // A UKI that says no version, and one that names no system.
    std::fs::remove_file(esp.join("EFI/atomos/gw/other.efi")).expect("taken away");
    std::fs::write(&uki, common::uki("roothash=00")).expect("written");
    assert!(
        said(&esp, "gw").contains("says no version in its signed os-release"),
        "{}",
        said(&esp, "gw")
    );
    std::fs::write(
        &uki,
        common::uki_saying("quiet", NEWER, &update.manifest.declared),
    )
    .expect("written");
    assert!(
        said(&esp, "gw").contains("names no system on its signed command line"),
        "{}",
        said(&esp, "gw")
    );
}

/// The installed machine `machine` as atomos Setup reads it from its disk
/// ([`Installed`]): its image's files and its ESP where they are, slot A
/// marked good, the minimum, the brake's anchor and clocks and its
/// hardware as the units of a running machine leave them.
fn installed(machine: &Machine) -> atomos_update::machine::Machine {
    let running = machine.updater();
    let laid = installed::laid(machine.root(), "vda").expect("laid out");
    atomos_update::machine::Machine::installed(Installed {
        root: machine.root().to_path_buf(),
        esp: machine.esp(),
        efivars: machine.path(atomos_uefi_variables::EFIVARS.trim_start_matches('/')),
        slots: laid.slots,
        good: SlotName::A,
        root_hash: RUNNING_ROOT,
        floor: running.floor().map_err(|error| atomos_error::said(&error)),
        anchor: atomos_ledger::anchor::Anchor::held(&running)
            .map_err(|error| atomos_error::said(&error)),
        hardware: running
            .hardware()
            .map_err(|error| atomos_error::said(&error)),
        sensed: Err(atomos_update::stick::UNSENSED.to_owned()),
    })
}

/// How a version reaches the writer: the source an update and its
/// manifest, signed, are handed over by beside a machine.
type Carrying = dyn Fn(&Machine, &Update, &[u8]) -> Box<dyn Source>;

/// What one pass of the writer comes to on a machine like `Machine`, its
/// update as `made` makes it of the machine's key -- signed as `signed`
/// says -- handed over by the source `by` makes, on the machine `read`
/// makes of it: the version written, its signer and slot B as it holds
/// it, or the refusal said -- the machine's own directory said as `<root>`,
/// every key's fingerprint as `SHA256:<key>` ([`unkeyed`]).
fn verdict(
    made: &dyn Fn(&PrivateKey) -> (Update, Vec<u8>),
    by: &Carrying,
    read: &dyn Fn(&Machine) -> atomos_update::machine::Machine,
) -> String {
    let machine = Machine::new(Some(BEFORE));
    let (update, signed) = made(&machine.key);
    let source = by(&machine, &update, &signed);
    let root = machine.root().display().to_string();
    match written::written(
        &read(&machine),
        source.as_ref(),
        common::pass(),
        SlotName::B,
    ) {
        Ok(written) => {
            let (system, verity) = machine.slot_b();
            format!(
                "{} by {}, slot B holding it: {}",
                written.version,
                written.signer,
                system.starts_with(&update.system) && verity.starts_with(&update.verity)
            )
        }
        Err(error) => unkeyed(&atomos_error::said(&error).replace(&root, "<root>")),
    }
}

/// `said` with every key's fingerprint (`SHA256:<base64>`) said as
/// `SHA256:<key>`: each pass makes its machine, and its key, anew.
fn unkeyed(said: &str) -> String {
    let mut parts = said.split("SHA256:");
    let mut unkeyed = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        unkeyed.push_str("SHA256:<key>");
        unkeyed.push_str(part.trim_start_matches(|character: char| {
            character.is_ascii_alphanumeric() || matches!(character, '+' | '/' | '=')
        }));
    }
    unkeyed
}

/// The source a push of `update` is, signed as `signed`.
fn by_push(machine: &Machine, update: &Update, signed: &[u8]) -> Box<dyn Source> {
    let mut served = update.served_by(machine, &PrivateKey::generate().expect("a key"));
    served.insert("manifest".to_owned(), signed.to_vec());
    Box::new(Handing::of(served))
}

/// The source a stick of `update` is, signed as `signed`, laid beside
/// `machine`.
fn by_stick(machine: &Machine, update: &Update, signed: &[u8]) -> Box<dyn Source> {
    let (esp, [system, verity]) = stick(machine.root(), update, signed);
    Box::new(Medium::of(&esp, "gw", (&system, &verity)).expect("a stick's version"))
}

/// Verifies: REQ-UPDATE-160, REQ-SIGN-215. Technique: decision-table. Oracle: relation.
/// Whoever signed it, whatever version it brings, past its day or not,
/// for this machine or another, its lines changed after it was signed or
/// not: a manifest comes to one verdict, pushed to a machine that runs,
/// brought by its stick, and brought by its stick to the machine read
/// from its disk -- one writer, the source and the machine's reading
/// alone differ. Every one of the 48 cases, each a writer's pass three
/// times over, rather than a sample of them.
#[test]
fn a_manifest_comes_to_one_verdict_pushed_or_brought_by_the_stick() {
    let both = [false, true];
    for (stranger, version, expired, elsewhere, changed) in both.into_iter().flat_map(|stranger| {
        ["20261201t0700z", RUNNING, NEWER]
            .into_iter()
            .flat_map(move |version| {
                both.into_iter().flat_map(move |expired| {
                    both.into_iter().flat_map(move |elsewhere| {
                        both.into_iter()
                            .map(move |changed| (stranger, version, expired, elsewhere, changed))
                    })
                })
            })
    }) {
        let made = |key: &PrivateKey| {
            let mut update = Update::verified(version, key);
            if expired {
                update.manifest.expires = "2026-12-12".parse().expect("a day");
            }
            if elsewhere {
                update.manifest.machine = "desk".to_owned();
            }
            let signing_key = if stranger {
                PrivateKey::generate().expect("a key")
            } else {
                key.clone()
            };
            let mut signed = update.manifest.signed(&signing_key).expect("signed");
            if changed {
                signed = signed.replacen("project office", "project offica", 1);
            }
            (update, signed.into_bytes())
        };
        let case = format!(
            "stranger {stranger}, {version}, expired {expired}, elsewhere {elsewhere}, changed \
             {changed}"
        );
        let running = |machine: &Machine| machine.updater();
        let pushed_verdict = verdict(&made, &by_push, &running);
        assert_eq!(
            verdict(&made, &by_stick, &running),
            pushed_verdict,
            "{case}"
        );
        assert_eq!(
            verdict(&made, &by_stick, &installed),
            pushed_verdict,
            "{case}"
        );
        // Written only as an administrator signed it, for this machine,
        // newer, in its days, its lines as signed.
        let taken = !stranger && version == NEWER && !expired && !elsewhere && !changed;
        assert_eq!(
            pushed_verdict == format!("{NEWER} by nick, slot B holding it: true"),
            taken,
            "{case}: {pushed_verdict}"
        );
    }
}

/// Verifies: REQ-UPDATE-160. Technique: partition. Oracle: specification.
#[test]
fn an_installed_machine_answers_the_writer_with_what_was_read_of_its_disk() {
    let machine = Machine::new(Some(BEFORE));
    let read = installed(&machine);
    assert_eq!(read.root_hash().expect("read"), RUNNING_ROOT);
    assert_eq!(read.free_slot().expect("read"), SlotName::B);
    assert_eq!(SlotName::B.other(), SlotName::A);
    assert_eq!(read.esp(), machine.esp());
    assert_eq!(
        read.partitions(SlotName::B),
        [machine.path("dev/vda4"), machine.path("dev/vda5")]
    );
    assert_eq!(read.version().expect("its image says it"), RUNNING);
    // What was not read is said as it was, and judged by nothing.
    let unread = atomos_update::machine::Machine::installed(Installed {
        floor: Err("the TPM holds no index 0x01a70001".to_owned()),
        hardware: Err("no record".to_owned()),
        ..installed_of(&machine)
    });
    assert_eq!(
        atomos_error::said(&unread.floor().expect_err("not read")),
        "the minimum version its TPM holds, as atomos Setup read it of the installed machine, \
         is not known: the TPM holds no index 0x01a70001"
    );
    assert!(atomos_error::said(&unread.hardware().expect_err("not read")).ends_with("no record"));
    let sensing = unread.reading(common::now());
    assert_eq!(
        sensing.unsensed.as_deref(),
        Some(atomos_update::stick::UNSENSED)
    );
}

/// The facts [`installed`] reads of `machine`.
fn installed_of(machine: &Machine) -> Installed {
    let laid = installed::laid(machine.root(), "vda").expect("laid out");
    Installed {
        root: machine.root().to_path_buf(),
        esp: machine.esp(),
        efivars: machine.path(atomos_uefi_variables::EFIVARS.trim_start_matches('/')),
        slots: laid.slots,
        good: SlotName::A,
        root_hash: RUNNING_ROOT,
        floor: Ok(atomos_version_floor::Floor { count: 1 }),
        anchor: Err("not read".to_owned()),
        hardware: Ok(common::HARDWARE.clone()),
        sensed: Err(atomos_update::stick::UNSENSED.to_owned()),
    }
}

/// Verifies: REQ-UPDATE-160. Technique: partition. Oracle: specification.
#[test]
fn an_installed_disk_is_read_as_its_table_lays_it_out() {
    let machine = Machine::new(None);
    let laid = installed::laid(machine.root(), "vda").expect("laid out");
    assert_eq!(laid.disk, machine.path("dev/vda"));
    assert_eq!(laid.esp, machine.path("dev/vda1"));
    assert_eq!(
        laid.slots,
        [
            [machine.path("dev/vda2"), machine.path("dev/vda3")],
            [machine.path("dev/vda4"), machine.path("dev/vda5")]
        ]
    );
    // A disk the kernel does not show, of sectors no disk has, and of a
    // partition it does not show.
    let said = |disk: &str| {
        atomos_error::said(&installed::laid(machine.root(), disk).expect_err("not read"))
    };
    // Read by the one reader of a disk's table, the running machine's
    // (`Machine::disk`) too.
    assert!(
        said("vdb").contains("holds no atomos installation")
            && said("vdb").contains("the kernel does not say the sectors of vdb: No such file"),
        "{}",
        said("vdb")
    );
    // A disk the kernel shows without its device.
    machine.write("sys/class/block/vdc/queue/logical_block_size", "512\n");
    assert!(said("vdc").starts_with("reading "), "{}", said("vdc"));
    machine.write("sys/class/block/vda/queue/logical_block_size", "1000\n");
    assert!(
        said("vda").contains("the kernel says") && said("vda").contains("1000"),
        "{}",
        said("vda")
    );
    machine.write("sys/class/block/vda/queue/logical_block_size", "512\n");
    std::fs::remove_dir_all(machine.path("sys/class/block/vda/vda4")).expect("taken away");
    assert!(
        said("vda").contains("the kernel shows no partition 4 of it"),
        "{}",
        said("vda")
    );
    // A disk that holds no table atomos reads.
    let disk = machine.path("dev/vda");
    let mut bytes = std::fs::read(&disk).expect("read");
    bytes[512..1024].fill(0);
    std::fs::write(&disk, bytes).expect("written");
    assert!(said("vda").starts_with("the table of "), "{}", said("vda"));
    // Two slots, and no ESP.
    machine.esp_taken_out_of_the_table();
    assert!(
        said("vda").contains("holds no atomos installation: 0 EFI System partitions"),
        "{}",
        said("vda")
    );
}

/// Verifies: REQ-UPDATE-160, REQ-SIGN-215. Technique: partition. Oracle: specification.
#[test]
fn the_version_marked_good_is_the_newest_counting_no_boots_held_to_the_slot_its_root_hash_verifies()
{
    let machine = Machine::new(None);
    let laid = installed::laid(machine.root(), "vda").expect("laid out");
    let signers = machine
        .updater()
        .signers()
        .expect("the project's certificates");
    let update = Update::verified(NEWER, &machine.key);
    // Slot B holds it: its system and its verity partition.
    std::fs::write(machine.path("dev/vda4"), &update.system).expect("written");
    std::fs::write(machine.path("dev/vda5"), &update.verity).expect("written");
    let esp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("an ESP");
    // Its UKI where every version's lies, its tries counted in its system
    // entry's name.
    let uki = |version: &str| esp.path().join(atomos_boot_disk::disk::boot_image(version));
    let entry = |name: &str| esp.path().join(atomos_image::entries::ENTRIES).join(name);
    std::fs::create_dir_all(entry("")).expect("made");
    std::fs::create_dir_all(uki(NEWER).parent().expect("its directory")).expect("made");
    std::fs::write(uki(NEWER), &update.uki).expect("written");
    let said = || {
        installed::good(esp.path(), &laid, &signers).map_or_else(
            |error| atomos_error::said(&error),
            |good| format!("{good:?}"),
        )
    };
    // Every system entry counting its boots: none marked good.
    std::fs::write(entry(&format!("atomos_{NEWER}+2-1.conf")), b"").expect("written");
    assert!(said().starts_with("no version on "), "{}", said());
    std::fs::write(entry(&format!("atomos_{NEWER}.conf")), b"").expect("marked good");
    std::fs::remove_file(entry(&format!("atomos_{NEWER}+2-1.conf"))).expect("taken away");
    // A newer one on trial beside it is not the one marked good.
    std::fs::write(entry("atomos_20261220t0000z+3-0.conf"), b"").expect("written");
    std::fs::write(uki("20261220t0000z"), b"MZ").expect("written");
    let good = installed::good(esp.path(), &laid, &signers).expect("marked good");
    assert_eq!(good.version, NEWER);
    assert_eq!(good.slot, SlotName::B);
    assert_eq!(good.root_hash, update.manifest.root_hash);
    // Neither slot holding it, and both.
    std::fs::write(machine.path("dev/vda5"), vec![0u8; update.verity.len()]).expect("written");
    assert!(said().contains("no slot of"), "{}", said());
    std::fs::write(machine.path("dev/vda5"), &update.verity).expect("written");
    std::fs::write(machine.path("dev/vda3"), &update.verity).expect("written");
    assert!(said().contains("both slots of"), "{}", said());
    std::fs::write(machine.path("dev/vda3"), b"").expect("written");
    assert!(said().starts_with("reading "), "{}", said());
    // Its UKI named for another version than it says, one no key of the
    // project signed, and one that names no system.
    let at = uki(NEWER);
    std::fs::write(&at, Update::verified(RUNNING, &machine.key).uki).expect("written");
    assert!(
        said().contains(&format!("says the version {RUNNING}")),
        "{}",
        said()
    );
    std::fs::write(&at, common::unsigned_uki_of(&[(".cmdline", b"quiet")])).expect("written");
    assert!(said().contains("the UKI marked good: "), "{}", said());
    std::fs::write(
        &at,
        common::uki_saying("quiet", NEWER, &update.manifest.declared),
    )
    .expect("written");
    assert!(said().contains("names no system"), "{}", said());
    // The newest marked good, its UKI, does not read.
    std::fs::write(entry("atomos_20991231t0000z.conf"), b"").expect("written");
    std::fs::create_dir(uki("20991231t0000z")).expect("made");
    assert!(said().starts_with("reading "), "{}", said());
}

/// Verifies: REQ-UPDATE-160. Technique: partition. Oracle: specification.
#[test]
fn a_stick_past_its_day_is_said_as_the_stick_s_with_how_to_write_it_again() {
    let expired = atomos_update::stick::Error::Written(written::Error::Refused(
        atomos_update::judged::Refusal::Expired {
            expires: "2027-01-12".parse().expect("a day"),
            today: "2027-01-13".parse().expect("a day"),
        },
    ));
    assert_eq!(
        atomos_update::stick::said(&expired, "atomos installer write stick.img"),
        "this stick's version expired on 2027-01-12; write the stick again with `atomos \
         installer write stick.img`, and nothing has been written"
    );
    let other = atomos_update::stick::Error::Written(written::Error::Nothing {
        why: format!("{NEWER} runs already"),
    });
    assert_eq!(
        atomos_update::stick::said(&other, "atomos installer write stick.img"),
        format!("there is no newer version to write: {NEWER} runs already")
    );
}

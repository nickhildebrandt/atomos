// SPDX-License-Identifier: Apache-2.0

//! The version that runs, proven by the manifest beside its UKI (decision
//! 0078): each way a proof holds, and each way it is refused -- none there,
//! one that does not read, one nobody the image lists signed, one signed by
//! a key whose days do not meet its own, one for another machine, one of
//! another version renamed with its UKI, one naming another system than
//! the one that booted, and one declaring other administrators than the
//! image carries (decision 0097).

mod common;

use atomos_image::disk;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_update::machine::Error;
use atomos_update::proof::Unproven;
use atomos_vault::administrator::PrivateKey;

use common::{Machine, RUNNING, running_manifest, running_uki};

/// Who signed the manifest that proves the version `machine` runs.
fn proof(machine: &Machine) -> String {
    machine
        .updater()
        .runs()
        .expect("asked")
        .proof
        .unwrap_or_else(|unproven| panic!("unproven: {}", atomos_error::said(&unproven)))
        .administrator
}

/// Why nothing proves the version `machine` runs.
fn unproven(machine: &Machine) -> Unproven {
    match machine.updater().runs().expect("asked").proof {
        Ok(proof) => panic!("proven: {proof:?}"),
        Err(unproven) => unproven,
    }
}

/// Where the manifest of the version that runs lies, under the root.
fn manifest_at() -> String {
    format!("efi/{}", disk::boot_manifest(RUNNING))
}

/// Where the UKI of `version` lies uncounted, under the root.
fn image_at(version: &str) -> String {
    format!("efi/{}", disk::boot_image(version))
}

/// [`running_manifest`], `changed`, signed by `machine`'s administrator and
/// kept beside the UKI of the version that runs.
fn kept(machine: &Machine, changed: impl FnOnce(&mut atomos_update::manifest::Manifest)) {
    let mut manifest = running_manifest(&machine.key);
    changed(&mut manifest);
    machine.write(
        &manifest_at(),
        manifest.signed(&machine.key).expect("signed"),
    );
}

/// Verifies: REQ-SIGN-111, REQ-UPDATE-89. Technique: decision-table, boundary.
/// Oracle: specification.
#[test]
fn the_version_that_runs_is_proven_by_its_manifest_naming_the_system_that_booted() {
    let machine = Machine::new(None);
    let runs = machine.updater().runs().expect("asked");
    assert_eq!(runs.version, RUNNING);
    // By an update's manifest, which says the last day it is taken on
    // (decision 0094), and the day its version was built on.
    let signed = runs.proof.expect("proven");
    assert_eq!(signed.administrator, "nick");
    let day = |day: &str| -> atomos_vault::administrator::Day { day.parse().expect("a day") };
    assert_eq!(signed.built, Some(day("2026-12-01")));
    assert_eq!(signed.taken_until(), Some(day("2026-12-31")));
    // A build's proof, which expires the day it is signed: taken on that
    // day where its version was built on it or the day before -- the
    // proof an installation laid, at the first start of a machine
    // installed the day it was built -- and never for an earlier build.
    let of_a_build = |expires: &str, built: Option<&str>| atomos_update::proof::Proof {
        purpose: atomos_update::manifest::Purpose::Proof,
        expires: day(expires),
        built: built.map(day),
        ..signed.clone()
    };
    for (expires, built, taken) in [
        ("2026-12-01", Some("2026-12-01"), true),
        ("2026-12-02", Some("2026-12-01"), true),
        ("2026-12-03", Some("2026-12-01"), false),
        ("2026-12-31", Some("2026-12-01"), false),
        ("2026-12-01", None, false),
    ] {
        assert_eq!(
            of_a_build(expires, built).taken_until(),
            taken.then(|| day(expires)),
            "{expires} {built:?}"
        );
    }
    // No file on the ESP is read for it: under whatever name its UKI is --
    // counted, ranked below a version the writer wrote -- or under none, the
    // system that booted is the one the manifest names.
    for renamed in [
        Some(format!("atomos_{}+2-1.efi", RUNNING.to_ascii_lowercase())),
        Some(format!("atomos_{RUNNING}+1.efi")),
        None,
    ] {
        let linux = machine.path("efi/EFI/Linux");
        for entry in std::fs::read_dir(&linux).expect("listed") {
            let path = entry.expect("an entry").path();
            if path.extension().is_some_and(|ending| ending == "efi") {
                std::fs::remove_file(path).expect("taken away");
            }
        }
        if let Some(name) = &renamed {
            machine.write(&format!("efi/EFI/Linux/{name}"), running_uki());
        }
        assert_eq!(proof(&machine), "nick", "{renamed:?}");
    }
}

/// Verifies: REQ-SIGN-111. Technique: partition. Oracle: specification.
///
/// Decision 0078 (check 5, amended 2026-12-23) -- the root
/// hash the running system was verified against is the one the identifier
/// of the verified root's device names, as the kernel shows it; one that
/// names none proves no version, said with where it was read and why.
/// The cases: what the kernel may show -- none, another subsystem's,
/// atomos's with no digest, in capitals, cut, lengthened, not one line --
/// and the device not there; decided by decision 0078 and
/// `atomos_init::verity::identifier`.
#[test]
fn an_identifier_of_the_system_that_booted_that_names_no_root_hash_is_said_and_proves_nothing() {
    let machine = Machine::new(None);
    let identified = common::IDENTIFIED;
    let running = hex::encode(common::RUNNING_ROOT);
    let atomos = atomos_init::verity::identifier::PREFIX;
    // Not the identifier atomos-init makes the verified root with: refused,
    // never guessed.
    for shown in [
        String::new(),
        "\n".to_owned(),
        format!("{atomos}{running}"),
        format!("CRYPT-VERITY-{running}\n"),
        format!("{running}\n"),
        // Capitals, which atomos-init never writes.
        format!("{atomos}{}\n", "AB".repeat(32)),
        format!("{atomos}{}\n", &running[2..]),
        format!("{atomos}{running}00\n"),
        format!("{atomos}{running}\n\n"),
    ] {
        machine.write(identified, &shown);
        let unrooted = machine.updater().runs().expect_err("no root hash");
        assert!(
            matches!(&unrooted, Error::Unrooted { path, .. } if path.ends_with(identified)),
            "{shown:?}: {unrooted:?}"
        );
        let said = atomos_error::said(&unrooted);
        assert!(
            said.contains("names no root hash as atomos-init makes the verified root"),
            "{said}"
        );
        // And why, the identifier's own reason after it.
        let error = atomos_init::verity::identifier::read(&shown).expect_err("refused");
        assert!(said.ends_with(&error.to_string()), "{said}");
    }
    // Shown as atomos-init makes it: the root hash it names.
    machine.write(identified, format!("{atomos}{running}\n"));
    assert_eq!(
        machine.updater().root_hash().expect("named"),
        common::RUNNING_ROOT
    );
    // None shown at all -- a kernel too old to show it, or a sandbox
    // without `/sys`: said as the file that does not read.
    std::fs::remove_file(machine.path(identified)).expect("taken away");
    assert!(matches!(machine.updater().runs(), Err(Error::Read { .. })));
    // No verified root at all: no slot, and nothing it was verified against.
    std::fs::remove_dir_all(machine.path("sys/class/block/dm-0")).expect("taken away");
    let slotless = machine.updater().root_hash().expect_err("no verified root");
    assert!(
        atomos_error::said(&slotless).starts_with("the kernel shows no verified root, \"root\""),
        "{}",
        atomos_error::said(&slotless)
    );
}

/// Verifies: REQ-SIGN-113. Technique: partition. Oracle: specification.
#[test]
fn a_version_with_no_manifest_beside_it_is_refused_once_the_minimum_is_anchored() {
    // The minimum raised by a proven version, as every machine's is once
    // its first boot was marked good: a UKI with no manifest beside it is
    // one whose manifest was taken away, refused as one refused is.
    let machine = Machine::new(None);
    std::fs::remove_file(machine.path(&manifest_at())).expect("taken away");
    let required = unproven(&machine);
    assert!(
        matches!(
            &required,
            Unproven::Required { version, minimum, .. }
                if version == RUNNING && *minimum == "2026-12-01".parse().expect("a day")
        ),
        "{required:?}"
    );
    assert!(!required.absent());
    let said = atomos_error::said(&required);
    assert!(
        said.starts_with(&format!(
            "no manifest an administrator signed for {RUNNING} lies beside its UKI, at "
        )) && said.contains(
            "this machine's minimum version, of 2026-12-01, was raised by a version a manifest \
             proved"
        ) && said.contains("a UKI without one is one whose manifest was taken away"),
        "{said}"
    );
}

/// Verifies: REQ-SIGN-114. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn a_version_with_no_manifest_beside_it_is_held_by_its_name_before_the_minimum_is_anchored() {
    // The minimum at the first count a TPM gives, which no proven version
    // raised: the manifest taken away before the first boot was marked
    // good. The name is all there is.
    let machine = Machine::new(None);
    std::fs::remove_file(machine.path(&manifest_at())).expect("taken away");
    machine.floor_count(1);
    let absent = unproven(&machine);
    assert!(absent.absent(), "{absent:?}");
    let said = atomos_error::said(&absent);
    assert!(
        said.starts_with(&format!(
            "no manifest an administrator signed for {RUNNING} lies beside its UKI, at "
        )) && said.contains("no version a manifest proves raised this machine's minimum yet"),
        "{said}"
    );
    // And a minimum the unit did not read: no version said at all.
    let directory = atomos_image::floor::DIRECTORY.trim_start_matches('/');
    std::fs::remove_dir_all(machine.path(directory)).expect("removed");
    assert!(matches!(
        machine.updater().runs(),
        Err(Error::Unfloored { .. })
    ));
}

/// Verifies: REQ-SIGN-111. Technique: partition, boundary, fault-injection.
/// Oracle: specification.
#[test]
fn a_manifest_that_does_not_read_proves_nothing() {
    let machine = Machine::new(None);
    // Not a manifest; and one past the most a manifest is, cut there.
    for written in [
        b"atomos-update 1\n".to_vec(),
        vec![b'a'; usize::try_from(atomos_update::manifest::LARGEST).expect("small") + 1],
    ] {
        machine.write(&manifest_at(), &written);
        let malformed = unproven(&machine);
        assert!(
            matches!(&malformed, Unproven::Malformed { version, .. } if version == RUNNING),
            "{malformed:?}"
        );
        assert!(
            malformed
                .to_string()
                .starts_with(&format!("the manifest of {RUNNING} at ")),
            "{}",
            atomos_error::said(&malformed)
        );
    }
    // A directory in its place, and a file nobody may open.
    std::fs::remove_file(machine.path(&manifest_at())).expect("taken away");
    std::fs::create_dir(machine.path(&manifest_at())).expect("a directory");
    assert!(matches!(unproven(&machine), Unproven::Unread { .. }));
    std::fs::remove_dir(machine.path(&manifest_at())).expect("taken away");
    kept(&machine, |_| {});
    let mode = |mode| {
        std::fs::set_permissions(
            machine.path(&manifest_at()),
            std::os::unix::fs::PermissionsExt::from_mode(mode),
        )
        .expect("set");
    };
    mode(0o000);
    let unread = unproven(&machine);
    mode(0o600);
    assert!(
        matches!(&unread, Unproven::Unread { path, .. } if path.ends_with(disk::boot_manifest(RUNNING))),
        "{unread:?}"
    );
    assert!(
        unread.to_string().ends_with("does not read"),
        "{}",
        atomos_error::said(&unread)
    );
}

/// Verifies: REQ-SIGN-111. Technique: partition. Oracle: specification.
#[test]
fn a_manifest_signed_by_nobody_the_image_lists_proves_nothing() {
    let machine = Machine::new(None);
    let stranger = PrivateKey::generate().expect("a key");
    machine.write(
        &manifest_at(),
        running_manifest(&machine.key)
            .signed(&stranger)
            .expect("signed"),
    );
    let unsigned = unproven(&machine);
    assert!(
        matches!(
            &unsigned,
            Unproven::Unsigned {
                source: atomos_update::judged::Refusal::Signer(_),
                ..
            }
        ),
        "{unsigned:?}"
    );
    assert_eq!(
        unsigned.to_string(),
        format!(
            "the manifest of {RUNNING} beside its UKI is not one this image's administrators \
             signed"
        )
    );
    // Its lines changed after it was signed: nobody's either.
    let changed = running_manifest(&machine.key)
        .signed(&machine.key)
        .expect("signed")
        .replacen("machine gw", "machine fw", 1);
    machine.write(&manifest_at(), changed);
    assert!(matches!(
        unproven(&machine),
        Unproven::Unsigned {
            source: atomos_update::judged::Refusal::Tampered(_),
            ..
        }
    ));
}

/// Verifies: REQ-SIGN-112. Technique: boundary, partition. Oracle: specification.
#[test]
fn a_key_whose_days_do_not_meet_the_manifest_s_own_proves_nothing_and_one_past_them_does() {
    // The administrator's key signs from 2026-12-01 to before 2027-12-01.
    let machine = Machine::new(None);
    // Taken long ago, its key valid then: still proven, its key's days
    // past (2026-11-30 to 2026-12-31, within them) -- a signature that
    // held does not stop holding.
    assert_eq!(proof(&machine), "nick");
    // Expired before the key was made: no writer took it, and no build
    // signed it, while it signed.
    kept(&machine, |manifest| {
        manifest.expires = "2026-11-30".parse().expect("a day");
    });
    let undated = unproven(&machine);
    assert!(
        matches!(&undated, Unproven::Undated { signer, .. } if signer == "nick"),
        "{undated:?}"
    );
    assert_eq!(
        undated.to_string(),
        format!(
            "the manifest of {RUNNING} is signed by nick, whose key signs from 2026-12-01 to \
             before 2027-12-01, and it could have been taken only from 2026-11-30 to \
             2026-11-30: no writer took it while that key signed"
        )
    );
    // A version built after the key expired, signed by it all the same --
    // a key leaked once it no longer signs: no version of that day or
    // after is proven by it.
    let later = "20271202T0000Z";
    machine.write("etc/os-release", format!("IMAGE_VERSION={later}\n"));
    machine.write(&image_at(later), running_uki());
    let mut manifest = running_manifest(&machine.key);
    manifest.version = later.to_owned();
    manifest.expires = "2028-01-01".parse().expect("a day");
    machine.proven_by(&manifest);
    assert!(matches!(unproven(&machine), Unproven::Undated { .. }));
    // One whose version is of no day is judged from the day before it
    // expires, and proven where the key signed then.
    let dayless = "20261399T0000Z";
    machine.write("etc/os-release", format!("IMAGE_VERSION={dayless}\n"));
    machine.write(&image_at(dayless), running_uki());
    manifest.version = dayless.to_owned();
    manifest.expires = "2026-12-20".parse().expect("a day");
    machine.proven_by(&manifest);
    assert_eq!(proof(&machine), "nick");
}

/// Verifies: REQ-SIGN-111. Technique: decision-table. Oracle: specification.
#[test]
fn a_manifest_for_another_project_or_machine_proves_nothing() {
    let machine = Machine::new(None);
    for (project, name) in [("office", "fw"), ("home", "gw")] {
        kept(&machine, |manifest| {
            manifest.project = project.to_owned();
            manifest.machine = name.to_owned();
        });
        let elsewhere = unproven(&machine);
        assert!(
            matches!(&elsewhere, Unproven::Elsewhere { .. }),
            "{elsewhere:?}"
        );
        assert_eq!(
            elsewhere.to_string(),
            format!(
                "the manifest of {RUNNING} beside its UKI is for {project}'s {name}, and this \
                 is office's gw"
            )
        );
    }
}

/// Verifies: REQ-SIGN-111. Technique: partition. Oracle: specification.
#[test]
fn an_older_uki_renamed_newer_with_its_own_manifest_is_the_version_its_manifest_names() {
    // The breaker (decision 0078): the UKI that runs, and the manifest
    // proving it, both renamed to a newer version's name.
    let machine = Machine::new(None);
    let newer = "20261212T0000Z";
    for (from, to) in [
        (image_at(RUNNING), image_at(newer)),
        (manifest_at(), format!("efi/{}", disk::boot_manifest(newer))),
    ] {
        moved(
            Name::path(&machine.path(&from)),
            Name::path(&machine.path(&to)),
            Existing::Refused,
        )
        .expect("renamed");
    }
    machine.write("etc/os-release", format!("IMAGE_VERSION={newer}\n"));
    let misnamed = unproven(&machine);
    assert!(
        matches!(
            &misnamed,
            Unproven::Misnamed { named, signed } if named == newer && signed == RUNNING
        ),
        "{misnamed:?}"
    );
    assert!(
        misnamed.to_string().starts_with(&format!(
            "systemd-boot started the UKI named for {newer}, and the manifest beside it is \
             signed for {RUNNING}: a UKI renamed on the ESP"
        )),
        "{}",
        atomos_error::said(&misnamed)
    );
}

/// Verifies: REQ-SIGN-111. Technique: partition. Oracle: specification.
#[test]
fn an_older_uki_started_under_a_version_s_name_beside_its_manifest_starts_another_system() {
    // Review 3's breaker: the version's own UKI and manifest left as they
    // are, an older UKI started under its name -- `atomos_<version>+x.efi`
    // from loader.conf's `default`, a Type #1 entry naming any file, a
    // counted name whose rename failed. The name says the version, its
    // genuine UKI on the ESP is the one the manifest names, and the system
    // that booted is the older one's: refused, whichever file is there.
    let machine = Machine::new(None);
    let older = [0x22; 32];
    machine.booted(&older);
    machine.write(
        &format!("efi/EFI/Linux/atomos_{RUNNING}+x.efi"),
        b"MZ, an older UKI",
    );
    let other = unproven(&machine);
    assert!(
        matches!(
            &other,
            Unproven::OtherSystem { version, booted, named }
                if version == RUNNING
                    && *booted == hex::encode(older)
                    && *named == hex::encode(common::RUNNING_ROOT)
        ),
        "{other:?}"
    );
    assert_eq!(
        other.to_string(),
        format!(
            "the system started as {RUNNING} is verified against the root hash {}, and the \
             manifest signed for {RUNNING} names {}: another version's UKI under the name of \
             {RUNNING} (decision 0078)",
            hex::encode(older),
            hex::encode(common::RUNNING_ROOT)
        )
    );
    assert!(!other.absent());
    // Its own system again: proven.
    machine.booted(&common::RUNNING_ROOT);
    assert_eq!(proof(&machine), "nick");
}

/// Verifies: REQ-SIGN-106, REQ-SIGN-107. Technique: partition. Oracle: specification.
#[test]
fn a_build_s_manifest_proves_its_version_for_good_and_is_no_update() {
    // What a build signs for the version it built (decision 0078): a
    // proof, expiring the day it is signed, and proving the version long
    // after.
    let machine = Machine::new(None);
    let running = running_manifest(&machine.key);
    let signed_on: atomos_vault::administrator::Day = "2026-12-01".parse().expect("a day");
    let built = atomos_update::proof::of_a_build(
        ("office", "gw"),
        RUNNING,
        running.root_hash,
        (
            [running.system, running.verity, running.uki],
            running.requirements.clone(),
        ),
        &running.declared,
        signed_on,
    );
    assert_eq!(
        built,
        atomos_update::manifest::Manifest {
            expires: signed_on,
            purpose: atomos_update::manifest::Purpose::Proof,
            ..running
        }
    );
    machine.proven_by(&built);
    assert_eq!(proof(&machine), "nick");
    // As an update: never, on the day it was signed or after (review 3,
    // minor 4).
    let signed =
        atomos_update::manifest::read(built.signed(&machine.key).expect("signed").as_bytes())
            .expect("it reads");
    let administrators = machine.updater().administrators().expect("listed");
    let settings = machine.updater().settings().expect("read");
    for today in ["2026-12-01", "2026-12-02"] {
        let refused = atomos_update::judged::judged(
            &signed,
            &atomos_update::verifier::Ed25519 {
                administrators: &administrators,
            },
            (
                &settings,
                atomos_update::judged::Running {
                    version: Some("20261101T0800Z"),
                    root_hash: &[0; 32],
                    floor: None,
                    hardware: Some(&common::HARDWARE),
                    proven: None,
                },
            ),
            today.parse().expect("a day"),
        )
        .expect_err("a proof");
        assert!(
            matches!(refused, atomos_update::judged::Refusal::Proof { .. }),
            "{}",
            atomos_error::said(&refused)
        );
    }
}

/// Verifies: REQ-SIGN-109, REQ-SIGN-108. Technique: partition. Oracle: specification.
#[test]
fn an_installation_holds_a_build_s_manifest_to_the_uki_it_copies_it_beside() {
    // What `atomos install` asks before it writes a byte: the build's
    // manifest proves the UKI it installs as the machine will ask it.
    let machine = Machine::new(None);
    let administrators = machine.updater().administrators().expect("listed");
    let verifier = atomos_update::verifier::Ed25519 {
        administrators: &administrators,
    };
    let manifest = running_manifest(&machine.key)
        .signed(&machine.key)
        .expect("signed");
    let uki = running_uki();
    let path = std::path::Path::new("gw.update-manifest");
    let proves = |bytes: &[u8], version: &str, uki: &[u8], whose: (&str, &str)| {
        atomos_update::proof::proves(
            bytes,
            (version, path),
            (std::path::Path::new("gw.efi"), uki),
            &verifier,
            whose,
        )
        .map_err(Box::new)
    };
    assert_eq!(
        proves(manifest.as_bytes(), RUNNING, &uki, ("office", "gw")).expect("proven"),
        "nick"
    );
    // Beside another UKI; for another version, machine or project; not a
    // manifest at all: refused, the cause named.
    let other = proves(
        manifest.as_bytes(),
        RUNNING,
        b"MZ, another",
        ("office", "gw"),
    )
    .expect_err("another UKI");
    assert!(
        matches!(&*other, Unproven::OtherImage { path, .. } if path.ends_with("gw.efi")),
        "{other:?}"
    );
    assert!(matches!(
        proves(
            manifest.as_bytes(),
            "20261202T0800Z",
            &uki,
            ("office", "gw")
        )
        .map_err(|why| *why),
        Err(Unproven::Misnamed { .. })
    ));
    for whose in [("office", "vpn"), ("home", "gw")] {
        assert!(matches!(
            proves(manifest.as_bytes(), RUNNING, &uki, whose).map_err(|why| *why),
            Err(Unproven::Elsewhere { .. })
        ));
    }
    // Its UKI's bytes, and another root hash than the UKI's command line
    // names: no disk whose first start would refuse it is written.
    let mut elsewhere = running_manifest(&machine.key);
    elsewhere.root_hash = [0x33; 32];
    let elsewhere = elsewhere.signed(&machine.key).expect("signed");
    let system =
        proves(elsewhere.as_bytes(), RUNNING, &uki, ("office", "gw")).expect_err("another system");
    assert!(
        matches!(
            &*system,
            Unproven::OtherSystem { booted, named, .. }
                if *booted == hex::encode(common::RUNNING_ROOT)
                    && *named == hex::encode([0x33; 32])
        ),
        "{system:?}"
    );
    // A UKI that names no root hash, its bytes the manifest's.
    let mut rootless = running_manifest(&machine.key);
    rootless.uki = atomos_update::manifest::Held {
        bytes: 11,
        sha256: atomos_cryptography::digest::sha256(b"MZ, no line"),
    };
    let rootless = rootless.signed(&machine.key).expect("signed");
    assert!(matches!(
        proves(rootless.as_bytes(), RUNNING, b"MZ, no line", ("office", "gw"))
            .map_err(|why| *why),
        Err(Unproven::OtherSystem { booted, .. }) if booted == "none"
    ));
    let malformed =
        proves(b"atomos-update 1\n", RUNNING, &uki, ("office", "gw")).expect_err("malformed");
    assert!(
        matches!(&*malformed, Unproven::Malformed { path: at, .. } if at == path),
        "{malformed:?}"
    );
}

/// Verifies: REQ-SIGN-111. Technique: partition. Oracle: specification.
#[test]
fn a_manifest_declaring_other_than_its_image_carries_proves_nothing() {
    let machine = Machine::new(None);
    let refused = |change: &dyn Fn(&mut atomos_update::manifest::Manifest)| {
        kept(&machine, change);
        let refused = unproven(&machine);
        assert!(
            matches!(&refused, Unproven::OtherDeclared { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        atomos_error::said(&refused)
    };
    // One fewer: the image carries nick, the manifest declares another.
    let said = refused(&|manifest| {
        manifest.declared.administrators[0].name = "anna".to_owned();
    });
    assert!(
        said.contains(
            "declares the administrators anna until 2027-12-01, and the image carries \
                       the administrators nick until 2027-12-01"
        ),
        "{said}"
    );
    // Another key under the same name is another list as well.
    refused(&|manifest| {
        manifest.declared.administrators[0].key = PrivateKey::generate()
            .expect("a key")
            .public()
            .expect("public");
    });
    // A recovery key the image does not carry.
    let said = refused(&|manifest| {
        manifest.declared.recovery = Some(
            PrivateKey::generate()
                .expect("a key")
                .public()
                .expect("public"),
        );
    });
    assert!(
        said.contains("and the image carries no recovery key"),
        "{said}"
    );
    // Other limits.
    let said = refused(&|manifest| {
        manifest.declared.limits = atomos_brake::limits::Limits::default().with(
            atomos_brake::class::Class::Deletions,
            atomos_brake::limits::Scope::Actor,
            atomos_brake::limits::Limit { hour: 1, day: 1 },
        );
    });
    assert!(said.contains("deletions 1 1 20 40"), "{said}");
    // As the image carries them: proven again.
    kept(&machine, |_| {});
    assert_eq!(proof(&machine), "nick");
}

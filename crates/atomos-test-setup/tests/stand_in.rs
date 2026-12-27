// SPDX-License-Identifier: Apache-2.0

//! The stand-in for atomos Setup on a software TPM (`swtpm`): the secret
//! sealed once under the moment of the next start and written on every
//! place it is named, each whole, a place it cannot write said; the seal
//! opens in that start; and what keeps it from sealing anything is said
//! (decision 0258 as amended 2026-12-23). And atomos's NV indices defined
//! once, as Setup defines them (decision 0094 as amended 2026-12-26).
//! Needs `swtpm`, `tpm2-tools` and
//! `openssl`.

use std::path::{Path, PathBuf};

use atomos_cryptography::tpm::{Device, Tpm};
use atomos_journal::Priority;
use atomos_test_setup::{Failure, run};
use atomos_testkit::tpm::{Emulator, PARENTS, PolicyKey as PolicyKeyFile};
use atomos_tpm::nv::Held;
use atomos_tpm::policy::{Moment, PolicyKey, SignedPolicy, policy_pcr};
use atomos_tpm_model::NvIndex;

/// The secret the test hands it.
const SECRET: &[u8] = b"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

/// What a run said: its lines to the journal.
type Said = Vec<(Priority, String)>;

/// `run` with `words` on `emulator`.
fn ran(emulator: &Emulator, words: &[&Path]) -> (Result<(), Failure>, Said) {
    let words: Vec<String> = words
        .iter()
        .map(|word| word.display().to_string())
        .collect();
    let mut said = Vec::new();
    let result = run(
        Device::Emulator {
            port: emulator.port(),
        },
        &words,
        &mut |priority, line| said.push((priority, line)),
    );
    (result, said)
}

/// A machine's TPM in its moment, its image's key, and its files.
fn machine(directory: &Path) -> (Emulator, PolicyKeyFile, PathBuf) {
    let tpm = Emulator::started(directory);
    tpm.with_parent(PARENTS[0], directory);
    tpm.extend(7, b"secure boot, the project's db");
    tpm.extend(11, b"the image");
    let image = PolicyKeyFile::made(directory, "image");
    let secret = directory.join("atomos.test.setup");
    std::fs::write(&secret, SECRET).expect("written");
    (tpm, image, secret)
}

/// Verifies: REQ-TPM-19. Technique: state transition. Oracle:
/// specification. Sealed for the next start on each place, a place it
/// cannot write said at the warning level, its line said once it holds,
/// and opened in that start.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_secret_is_sealed_for_the_next_start_on_each_place_and_opens_there() {
    let directory = atomos_testkit::shallow::directory("test-setup-sealed").expect("a directory");
    let (tpm, image, secret) = machine(directory.path());
    let blocked = directory.path().join("a file");
    std::fs::write(&blocked, "where a directory goes").expect("written");
    let places = [
        directory.path().join("esp0/EFI/atomos/vault/vault.tpm"),
        blocked.join("vault.tpm"),
        directory.path().join("esp1/EFI/atomos/vault/vault.tpm"),
    ];
    let (result, said) = ran(
        &tpm,
        &[&secret, image.public(), &places[0], &places[1], &places[2]],
    );
    result.expect("sealed");
    assert_eq!(said.len(), 4, "{said:?}");
    assert_eq!(
        said[3],
        (Priority::Info, atomos_test_world::SETUP_SEALED.to_owned())
    );
    assert_eq!(
        said[0],
        (
            Priority::Info,
            format!("the vault's seal is written on {}", places[0].display())
        )
    );
    assert_eq!(said[1].0, Priority::Warning);
    assert!(
        said[1].1.starts_with(&format!(
            "the vault's seal could not be written on {}: ",
            places[1].display()
        )),
        "{:?}",
        said[1]
    );
    assert_eq!(
        said[2],
        (
            Priority::Info,
            format!("the vault's seal is written on {}", places[2].display())
        )
    );
    let written = std::fs::read(&places[0]).expect("written");
    assert_eq!(std::fs::read(&places[2]).expect("written"), written);
    // Opened in the start it was sealed for: this one's PCRs, PCR 12 at
    // noughts.
    let key = PolicyKey::read(&std::fs::read(image.public()).expect("read")).expect("a key");
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("a parent");
    let moment = Moment::of(&mut opened, key).expect("the moment");
    let now = opened.pcrs(&[11]).expect("read")[0];
    let signature = image.signed(
        &policy_pcr(&[0u8; 32], &[11], &[now]),
        &moment.key().fingerprint(),
        directory.path(),
    );
    let signed = SignedPolicy::read(&signature, moment.key(), Some(&now)).expect("signed");
    let sealed = atomos_tpm::vault::Sealed::read(&written).expect("a seal");
    let secret =
        atomos_tpm::vault::open(&mut opened, &parent, &sealed, &moment, &signed).expect("opened");
    assert_eq!(secret.expose_secret(), SECRET);
}

/// Verifies: REQ-TPM-19. Technique: partition. Oracle: specification.
/// What keeps it from sealing anything -- its words, its files, the
/// secret's size, the TPM, and places none of which it can write -- is
/// refused by its kind, nothing said as written.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn what_keeps_it_from_sealing_is_refused_by_its_kind() {
    let directory = atomos_testkit::shallow::directory("test-setup-refused").expect("a directory");
    let (tpm, image, secret) = machine(directory.path());
    let place = directory.path().join("esp/vault.tpm");
    let absent = directory.path().join("absent");
    assert!(matches!(ran(&tpm, &[]).0, Err(Failure::Words(0))));
    assert!(matches!(
        ran(&tpm, &[&secret, image.public()]).0,
        Err(Failure::Words(2))
    ));
    assert!(matches!(
        ran(&tpm, &[&absent, image.public(), &place]).0,
        Err(Failure::Unread { path, .. }) if path == absent
    ));
    let empty = directory.path().join("empty");
    std::fs::write(&empty, "").expect("written");
    let large = directory.path().join("large");
    std::fs::write(&large, [b'a'; 129]).expect("written");
    for (file, length) in [(&empty, 0), (&large, 129)] {
        assert!(matches!(
            ran(&tpm, &[file, image.public(), &place]).0,
            Err(Failure::Secret(said)) if said == length
        ));
    }
    assert!(matches!(
        ran(&tpm, &[&secret, &secret, &place]).0,
        Err(Failure::Tpm(atomos_tpm::Error::PolicyKey(_)))
    ));
    let blocked = directory.path().join("a file");
    std::fs::write(&blocked, "where a directory goes").expect("written");
    let (result, said) = ran(&tpm, &[&secret, image.public(), &blocked.join("vault.tpm")]);
    assert!(matches!(result, Err(Failure::Nowhere(1))), "{result:?}");
    assert!(
        said.iter()
            .all(|(_, line)| line != atomos_test_world::SETUP_SEALED),
        "{said:?}"
    );
    assert_eq!(
        result.map_err(|failure| failure.to_string()),
        Err("the seal was written on none of the 1 places it was named".to_owned())
    );
    // A TPM that does not answer.
    let state = tpm.lost_power();
    let silent = Emulator::on(state);
    let port = silent.port();
    drop(silent);
    let mut lines = Vec::new();
    let refused = run(
        Device::Emulator { port },
        &[
            secret.display().to_string(),
            image.public().display().to_string(),
            place.display().to_string(),
        ],
        &mut |priority, line| lines.push((priority, line)),
    );
    assert!(
        matches!(
            refused,
            Err(Failure::Tpm(atomos_tpm::Error::Tpm(
                atomos_cryptography::tpm::Error::Unreached { .. }
            )))
        ),
        "{refused:?}"
    );
}

/// Verifies: REQ-TPM-22, REQ-TPM-23. Technique: state transition -- no
/// index, then every index. Oracle: specification: the first run defines every index of
/// atomos's as Setup does, the minimum counted to the installed day and the
/// record written; a second run finds an index there and leaves it as it
/// is, and so does a run after the minimum was taken away: it stays missing.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_nv_indices_are_defined_once_as_setup_defines_them() {
    let directory = atomos_testkit::shallow::directory("test-setup-nv").expect("a directory");
    let (tpm, _image, _secret) = machine(directory.path());
    let words = ["nv".to_owned(), "3".to_owned()];
    let mut said = Vec::new();
    let first = run(
        Device::Emulator { port: tpm.port() },
        &words,
        &mut |priority, line| said.push((priority, line)),
    );
    assert!(first.is_ok(), "{first:?}");
    assert_eq!(
        said,
        vec![(
            Priority::Info,
            "atomos's NV indices are defined as Setup defines them: the minimum counted to 3, \
             the record of the last version marked good at 3"
                .to_owned()
        )]
    );
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    let pcr_7 = opened.pcrs(&[7]).expect("PCR 7")[0];
    let policy = atomos_tpm::nv::proven_policy(&pcr_7);
    for (index, policy, held) in [
        (NvIndex::Minimum, &[][..], Held::Written(3)),
        (NvIndex::Proven, &policy[..], Held::Written(3)),
        (NvIndex::LedgerAnchor, &[][..], Held::Unwritten),
        (NvIndex::AnchorBegun, &[][..], Held::Unwritten),
    ] {
        assert_eq!(
            atomos_tpm::nv::held(&mut opened, &parent, index, policy).expect("read"),
            held,
            "{index}"
        );
    }
    drop(opened);
    let mut again = Vec::new();
    let second = run(
        Device::Emulator { port: tpm.port() },
        &["nv".to_owned(), "9".to_owned()],
        &mut |priority, line| again.push((priority, line)),
    );
    assert!(second.is_ok(), "{second:?}");
    assert_eq!(
        again,
        vec![(
            Priority::Info,
            format!(
                "the TPM holds an index at the handle of {}: the machine is installed already, \
                 and nothing is laid again",
                NvIndex::Minimum
            )
        )]
    );
    // The minimum taken away since, as a system holding the owner's empty
    // authorization takes it: a later start lays nothing, and it stays
    // missing -- Setup installs once, and nothing at run time defines.
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    opened
        .nv_undefine(
            parent.handle(),
            NvIndex::Minimum.handle(),
            &NvIndex::Minimum.name(&[], true),
        )
        .expect("taken away");
    drop(opened);
    let mut later = Vec::new();
    run(
        Device::Emulator { port: tpm.port() },
        &["nv".to_owned(), "9".to_owned()],
        &mut |priority, line| later.push((priority, line)),
    )
    .expect("nothing laid");
    assert_eq!(
        later,
        vec![(
            Priority::Info,
            format!(
                "the TPM holds an index at the handle of {}: the machine is installed already, \
                 and nothing is laid again",
                NvIndex::Proven
            )
        )]
    );
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    assert_eq!(
        atomos_tpm::nv::held(&mut opened, &parent, NvIndex::Minimum, &[]).expect("read"),
        Held::Absent
    );
}

/// Verifies: REQ-TPM-22. Technique: state transition -- written, lowered,
/// written back. Oracle: specification: the breaker's `lower` keeps the
/// record's count and writes it one lower, under its write policy, PCR 7
/// of the start; `restore` writes the kept count back; each said.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_record_is_lowered_by_one_and_written_back_by_the_machine_s_branch() {
    let directory = atomos_testkit::shallow::directory("test-setup-lower").expect("a directory");
    let (tpm, _image, _secret) = machine(directory.path());
    let device = || Device::Emulator { port: tpm.port() };
    let mut said = Vec::new();
    let mut say = |priority, line| said.push((priority, line));
    run(device(), &["nv".to_owned(), "347".to_owned()], &mut say).expect("provisioned");
    let kept = directory.path().join("kept");
    let words = |act: &str| ["nv".to_owned(), act.to_owned(), kept.display().to_string()];
    run(device(), &words("lower"), &mut say).expect("lowered");
    assert_eq!(std::fs::read(&kept).expect("kept"), 347u64.to_be_bytes());
    let record = || {
        let mut opened = Tpm::open(device()).expect("the TPM");
        let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
        let pcr_7 = opened.pcrs(&[7]).expect("PCR 7")[0];
        atomos_tpm::nv::held(
            &mut opened,
            &parent,
            NvIndex::Proven,
            &atomos_tpm::nv::proven_policy(&pcr_7),
        )
        .expect("read")
    };
    assert_eq!(record(), Held::Written(346));
    run(device(), &words("restore"), &mut say).expect("written back");
    assert_eq!(record(), Held::Written(347));
    assert_eq!(
        said[1..],
        [
            (
                Priority::Info,
                "the record of the last version proven, 0x01a70002 is lowered from 347 to 346"
                    .to_owned()
            ),
            (
                Priority::Info,
                "the record of the last version proven, 0x01a70002 is written back to 347"
                    .to_owned()
            ),
        ]
    );
}

/// Verifies: REQ-TPM-22. Technique: state transition -- atomos's index,
/// another program's at its handle, atomos's again; and the other
/// program's taken away before the mend. Oracle: specification: `foreign`
/// keeps which index it took the place of and sets one atomos refuses for
/// what it is; `own` puts atomos's back as Setup defines it, and refuses
/// where the other program's is not there as it was set.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn another_program_s_index_is_set_at_the_anchor_s_handle_and_atomos_s_put_back() {
    let directory = atomos_testkit::shallow::directory("test-setup-foreign").expect("a directory");
    let (tpm, _image, _secret) = machine(directory.path());
    let device = || Device::Emulator { port: tpm.port() };
    let mut said = Vec::new();
    let mut say = |priority, line| said.push((priority, line));
    run(device(), &["nv".to_owned(), "3".to_owned()], &mut say).expect("provisioned");
    let kept = directory.path().join("kept");
    let words = |act: &str| ["nv".to_owned(), act.to_owned(), kept.display().to_string()];
    let anchor = || {
        let mut opened = Tpm::open(device()).expect("the TPM");
        let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
        atomos_tpm::nv::held(&mut opened, &parent, NvIndex::LedgerAnchor, &[])
    };
    run(device(), &words("foreign"), &mut say).expect("another program's set");
    assert_eq!(
        std::fs::read_to_string(&kept).expect("kept"),
        "0x01a70003\n"
    );
    assert!(
        matches!(
            anchor(),
            Err(atomos_tpm::Error::Foreign {
                index: NvIndex::LedgerAnchor,
                ..
            })
        ),
        "{:?}",
        anchor()
    );
    run(device(), &words("own"), &mut say).expect("atomos's put back");
    assert_eq!(anchor().expect("read"), Held::Unwritten);
    // The other program's taken away before the mend: refused, as what
    // refused it would have touched it.
    run(device(), &words("foreign"), &mut say).expect("another program's set");
    let mut opened = Tpm::open(device()).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    let found = opened
        .nv_found(NvIndex::LedgerAnchor.handle())
        .expect("asked")
        .expect("there");
    opened
        .nv_undefine(parent.handle(), NvIndex::LedgerAnchor.handle(), &found.name)
        .expect("taken away");
    drop(opened);
    let touched = run(device(), &words("own"), &mut say);
    assert!(
        matches!(touched, Err(Failure::Touched(NvIndex::LedgerAnchor))),
        "{touched:?}"
    );
    assert_eq!(
        said[1..3],
        [
            (
                Priority::Info,
                "another program's index is defined at the handle of the velocity brake's ledger \
                 anchor, 0x01a70003"
                    .to_owned()
            ),
            (
                Priority::Info,
                "the velocity brake's ledger anchor, 0x01a70003 is defined again as atomos Setup \
                 defines it"
                    .to_owned()
            ),
        ]
    );
}

/// Verifies: REQ-TPM-22. Technique: partition -- each `nv` act before
/// atomos's indices are defined, with a kept file it cannot write or read,
/// with one of another shape, and the anchor's begin record taken and put
/// back with its count. Oracle: specification: each refuses for what it is
/// and leaves the TPM as it was; the begin record comes back with the count
/// it held.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn each_nv_act_refuses_what_it_cannot_do_and_puts_back_what_it_took() {
    let directory = atomos_testkit::shallow::directory("test-setup-acts").expect("a directory");
    let (tpm, _image, _secret) = machine(directory.path());
    let device = || Device::Emulator { port: tpm.port() };
    let mut said = Vec::new();
    let mut say = |priority, line| said.push((priority, line));
    let kept = directory.path().join("kept");
    let words =
        |act: &str, kept: &Path| ["nv".to_owned(), act.to_owned(), kept.display().to_string()];
    assert!(matches!(
        run(device(), &words("another", &kept), &mut say),
        Err(Failure::Words(3))
    ));
    // Nothing defined yet: the record and the anchor are said missing.
    assert!(matches!(
        run(device(), &words("lower", &kept), &mut say),
        Err(Failure::Record("not defined"))
    ));
    assert!(matches!(
        run(device(), &words("foreign", &kept), &mut say),
        Err(Failure::Tpm(atomos_tpm::Error::Missing(
            NvIndex::LedgerAnchor
        )))
    ));
    run(device(), &["nv".to_owned(), "3".to_owned()], &mut say).expect("provisioned");
    // A kept file that cannot be written: refused before anything changes.
    let unkept = directory.path().to_path_buf();
    assert!(matches!(
        run(device(), &words("lower", &unkept), &mut say),
        Err(Failure::Unkept { .. })
    ));
    assert!(matches!(
        run(device(), &words("foreign", &unkept), &mut say),
        Err(Failure::Unkept { .. })
    ));
    // A kept file of another shape: refused.
    std::fs::write(&kept, [1, 2, 3]).expect("written");
    assert!(matches!(
        run(device(), &words("restore", &kept), &mut say),
        Err(Failure::Kept { bytes: 3, .. })
    ));
    std::fs::write(&kept, "nothing\n").expect("written");
    assert!(matches!(
        run(device(), &words("own", &kept), &mut say),
        Err(Failure::Unnamed { .. })
    ));
    let mut opened = Tpm::open(device()).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    assert_eq!(
        atomos_tpm::nv::held(&mut opened, &parent, NvIndex::LedgerAnchor, &[]).expect("read"),
        Held::Unwritten
    );
    // The anchor counted, its begin record not yet written: taken as it is,
    // and put back unwritten.
    atomos_tpm::nv::increment(
        &mut opened,
        &parent,
        atomos_tpm_model::Counter::LedgerAnchor,
    )
    .expect("begun");
    drop(opened);
    run(device(), &words("foreign", &kept), &mut say).expect("another program's set");
    assert_eq!(
        std::fs::read_to_string(&kept).expect("kept"),
        "0x01a70004\n"
    );
    run(device(), &words("own", &kept), &mut say).expect("atomos's put back");
    let mut opened = Tpm::open(device()).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    assert_eq!(
        atomos_tpm::nv::held(&mut opened, &parent, NvIndex::AnchorBegun, &[]).expect("read"),
        Held::Unwritten
    );
    // The anchor begun: the record of its begin is taken, and put back with
    // the count it held.
    atomos_tpm::nv::write(
        &mut opened,
        &parent,
        atomos_tpm_model::Record::AnchorBegun,
        &[],
        &atomos_cryptography::tpm::NvWriter::Own,
        5,
    )
    .expect("recorded");
    drop(opened);
    run(device(), &words("foreign", &kept), &mut say).expect("another program's set");
    assert_eq!(
        std::fs::read_to_string(&kept).expect("kept"),
        "0x01a70004 5\n"
    );
    run(device(), &words("own", &kept), &mut say).expect("atomos's put back");
    let mut opened = Tpm::open(device()).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    assert_eq!(
        atomos_tpm::nv::held(&mut opened, &parent, NvIndex::AnchorBegun, &[]).expect("read"),
        Held::Written(5)
    );
}

/// Verifies: REQ-TPM-22. Technique: state transition -- the record defined
/// again and never written, then PCR 7 changed under it; the record of the
/// anchor's begin taken away beside a counted anchor; a kept count that is
/// no number. Oracle: specification: a record never written is said and
/// nothing lowered; one of another Secure Boot state, and a begin record
/// missing, refused for what they are; a count that does not read refused
/// before anything is asked.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn indices_in_states_setup_never_leaves_are_said_for_what_they_are() {
    let directory = atomos_testkit::shallow::directory("test-setup-states").expect("a directory");
    let (tpm, _image, _secret) = machine(directory.path());
    let device = || Device::Emulator { port: tpm.port() };
    let mut said = Vec::new();
    let mut say = |priority, line| said.push((priority, line));
    run(device(), &["nv".to_owned(), "3".to_owned()], &mut say).expect("provisioned");
    let kept = directory.path().join("kept");
    let words = |act: &str| ["nv".to_owned(), act.to_owned(), kept.display().to_string()];
    // The record defined again, never written: nothing lowered.
    let mut opened = Tpm::open(device()).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    let pcr_7 = opened.pcrs(&[7]).expect("PCR 7")[0];
    let policy = atomos_tpm::nv::proven_policy(&pcr_7);
    opened
        .nv_undefine(
            parent.handle(),
            NvIndex::Proven.handle(),
            &NvIndex::Proven.name(&policy, true),
        )
        .expect("taken away");
    atomos_tpm::nv::define(&mut opened, &parent, NvIndex::Proven, &policy).expect("defined");
    // The record of the anchor's begin taken away, the anchor counted.
    opened
        .nv_undefine(
            parent.handle(),
            NvIndex::AnchorBegun.handle(),
            &NvIndex::AnchorBegun.name(&[], false),
        )
        .expect("taken away");
    atomos_tpm::nv::increment(
        &mut opened,
        &parent,
        atomos_tpm_model::Counter::LedgerAnchor,
    )
    .expect("counted");
    drop(opened);
    run(device(), &words("lower"), &mut say).expect("nothing lowered");
    assert!(!kept.exists());
    assert!(matches!(
        run(device(), &words("foreign"), &mut say),
        Err(Failure::Tpm(atomos_tpm::Error::Missing(
            NvIndex::AnchorBegun
        )))
    ));
    // PCR 7 changed: the record is of another Secure Boot state.
    tpm.extend(7, b"another authority in db");
    assert!(matches!(
        run(device(), &words("lower"), &mut say),
        Err(Failure::Record("written under another policy"))
    ));
    // A kept count that is no number, or of an index that holds none.
    for text in ["0x01a70004 many\n", "0x01a70003 5\n"] {
        std::fs::write(&kept, text).expect("written");
        assert!(matches!(
            run(device(), &words("own"), &mut say),
            Err(Failure::Unnamed { .. })
        ));
    }
    assert!(
        said.iter()
            .any(|(priority, line)| *priority == Priority::Info
                && line.ends_with("is not written: nothing lowered"))
    );
}

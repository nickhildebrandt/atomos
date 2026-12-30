// SPDX-License-Identifier: Apache-2.0

//! A person's store key on a software TPM (`swtpm`, decision 0316 point 4;
//! roadmap M6.36): sealed under a password and the TPM, opened with that
//! password alone, sealed anew under another, and every wrong password
//! counted by the TPM's own dictionary-attack protection -- read back from
//! the TPM (`TPM2_PT_LOCKOUT_COUNTER`, `tpm2_getcap`), the oracle no code
//! of atomos's answers. Each test needs `swtpm` and `tpm2-tools`.

use atomos_cryptography::password::Cost;
use atomos_cryptography::tpm::{self, Device, Sealing, Tpm, Trial};
use atomos_secret::{KEY, SecretBox};
use atomos_testkit::tpm::{Emulator, PARENTS};
use atomos_tpm::Error;
use atomos_tpm::parent::{self, StorageParent};
use atomos_tpm::person::{self, Kept, Purpose};

/// A machine's TPM in `directory`, its storage parent kept, opened as the
/// login daemon opens it, and its storage parent taken.
fn person_s_machine(directory: &std::path::Path) -> (Emulator, Tpm, StorageParent) {
    let emulator = Emulator::started(directory);
    emulator.with_parent(PARENTS[0], directory);
    let mut tpm = Tpm::open(Device::Emulator {
        port: emulator.port(),
    })
    .expect("the TPM answers");
    let parent = parent::take(&mut tpm).expect("a storage parent");
    (emulator, tpm, parent)
}

/// `text` as a password.
fn password(text: &str) -> SecretBox<str> {
    SecretBox::new(Box::from(text))
}

/// The TPM's count of authorization failures now, as `tpm2_getcap` reads
/// it (`TPM2_PT_LOCKOUT_COUNTER`).
fn failures(emulator: &Emulator) -> u32 {
    property(emulator, "TPM2_PT_LOCKOUT_COUNTER")
}

/// The variable property `name` of the TPM, as `tpm2_getcap` says it.
fn property(emulator: &Emulator, name: &str) -> u32 {
    let said = emulator.asked("tpm2_getcap", &["properties-variable"]);
    let said = String::from_utf8_lossy(&said.stdout);
    let value = said
        .lines()
        .find_map(|line| line.trim().strip_prefix(&format!("{name}:")))
        .unwrap_or_else(|| panic!("{name} in {said}"));
    let value = value.trim();
    u32::from_str_radix(value.trim_start_matches("0x"), 16).unwrap_or_else(|_| panic!("{value}"))
}

/// Verifies: REQ-SECRETS-79. Technique: differential. Oracle: reference.
///
/// The policy a person's store key's object is made to, worked out
/// without a TPM, is the TPM's own reckoning of `TPM2_PolicyAuthValue` in
/// a trial session.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_store_key_s_policy_is_the_tpm_s_own_reckoning() {
    let directory = atomos_testkit::shallow::directory("person-policy").expect("a directory");
    let (_emulator, mut tpm, parent) = person_s_machine(directory.path());
    assert_eq!(
        tpm.trial(parent.handle(), &[Trial::AuthValue])
            .expect("reckoned"),
        person::policy()
    );
}

/// Verifies: REQ-SECRETS-79, REQ-SECRETS-80. Technique: state-transition, scenario. Oracle: observation.
///
/// A store key sealed under a password opens with it to the key sealed,
/// and the TPM counts no failure; a wrong password opens nothing, and the
/// TPM counts exactly one; sealed anew under another password, the same
/// key opens with the new one, and the old one opens nothing; and the
/// file as it was written reads back and opens alike.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_store_key_opens_with_its_password_and_this_tpm_and_a_wrong_one_is_counted() {
    let directory = atomos_testkit::shallow::directory("person-open").expect("a directory");
    let (emulator, mut tpm, parent) = person_s_machine(directory.path());
    let store = person::new_key().expect("a key");
    let kept = person::seal(
        &mut tpm,
        &parent,
        Purpose::Store,
        &store,
        &password("the first password"),
        Cost::FLOOR,
    )
    .expect("sealed");
    let read = Kept::read(&kept.written(), Purpose::Store).expect("it reads");
    assert_eq!(read, kept);
    let before = failures(&emulator);
    let opened_key =
        person::open(&mut tpm, &parent, &read, &password("the first password")).expect("it opens");
    assert_eq!(opened_key.expose_secret(), store.expose_secret());
    assert_eq!(
        failures(&emulator),
        before,
        "a right password is no failure"
    );

    let refused = person::open(&mut tpm, &parent, &read, &password("a wrong one"));
    assert!(
        matches!(
            refused,
            Err(Error::Tpm(tpm::Error::Unauthorised("TPM2_Unseal")))
        ),
        "{refused:?}"
    );
    assert_eq!(failures(&emulator), before + 1, "the TPM counted the guess");

    let anew = person::seal(
        &mut tpm,
        &parent,
        Purpose::Store,
        &opened_key,
        &password("the second password"),
        Cost::FLOOR,
    )
    .expect("sealed anew");
    assert_ne!(anew.header(), kept.header(), "a salt of its own");
    let again =
        person::open(&mut tpm, &parent, &anew, &password("the second password")).expect("it opens");
    assert_eq!(again.expose_secret(), store.expose_secret());
    assert!(matches!(
        person::open(&mut tpm, &parent, &anew, &password("the first password")),
        Err(Error::Tpm(tpm::Error::Unauthorised(_)))
    ));
}

/// Verifies: REQ-SECRETS-79. Technique: fault-injection. Oracle: observation.
///
/// An object planted in a store key's place -- `noDA`, whose failures the
/// TPM would not count -- is refused before the TPM is asked to open it:
/// the TPM counts nothing, whatever password is tried. And a record whose
/// object is another person's opens nothing.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn an_object_planted_without_dictionary_attack_protection_is_never_tried() {
    let directory = atomos_testkit::shallow::directory("person-planted").expect("a directory");
    let (emulator, mut tpm, parent) = person_s_machine(directory.path());
    let kept = person::seal(
        &mut tpm,
        &parent,
        Purpose::Store,
        &person::new_key().expect("a key"),
        &password("the password"),
        Cost::FLOOR,
    )
    .expect("sealed");
    let planted = tpm
        .seal(
            parent.handle(),
            &Sealing {
                attributes: person::ATTRIBUTES | tpm::attribute::NO_DA,
                policy: person::policy(),
            },
            &[3; KEY],
            Some(&[4; KEY]),
        )
        .expect("the TPM seals what it is handed");
    let written = kept.written();
    let mut lines: Vec<String> = written.split('\n').map(str::to_owned).collect();
    lines[1] = atomos_cryptography::base64::encode_unpadded(&planted.public);
    lines[2] = atomos_cryptography::base64::encode_unpadded(&planted.wrapped);
    let swapped = Kept::read(&lines.join("\n"), Purpose::Store).expect("it reads");
    let before = failures(&emulator);
    for tried in ["the password", "a guess"] {
        let refused = person::open(&mut tpm, &parent, &swapped, &password(tried));
        assert!(
            matches!(&refused, Err(Error::NotAPersonsKey(what)) if what.contains("0x00000492")),
            "{refused:?}"
        );
    }
    assert_eq!(failures(&emulator), before, "nothing was tried");

    // Another person's object beside this record: its authorization is
    // another header's, so the TPM counts the try as a wrong password.
    let other = person::seal(
        &mut tpm,
        &parent,
        Purpose::Store,
        &person::new_key().expect("a key"),
        &password("the password"),
        Cost::FLOOR,
    )
    .expect("sealed");
    let other_lines: Vec<String> = other.written().split('\n').map(str::to_owned).collect();
    let mut mixed = lines.clone();
    mixed[1].clone_from(&other_lines[1]);
    mixed[2].clone_from(&other_lines[2]);
    let mixed = Kept::read(&mixed.join("\n"), Purpose::Store).expect("it reads");
    let refused = person::open(&mut tpm, &parent, &mixed, &password("the password"));
    assert!(
        matches!(&refused, Err(Error::Tpm(tpm::Error::Unauthorised(_)))),
        "{refused:?}"
    );
    assert_eq!(failures(&emulator), before + 1, "the try is counted");

    // Its own object beside a record whose sealed key was changed: the TPM
    // opens the object, whose secret opens no record but its own.
    let mut changed: Vec<String> = written.split('\n').map(str::to_owned).collect();
    let sealed = &mut changed[4];
    let first = if sealed.starts_with('A') { "B" } else { "A" };
    sealed.replace_range(0..1, first);
    let changed = Kept::read(&changed.join("\n"), Purpose::Store).expect("it reads");
    let refused = person::open(&mut tpm, &parent, &changed, &password("the password"));
    assert!(
        matches!(&refused, Err(Error::NotAPersonsKey(what)) if what.contains("does not open")),
        "{refused:?}"
    );
    assert_eq!(
        failures(&emulator),
        before + 1,
        "the right password is no failure"
    );
}

/// Verifies: REQ-SECRETS-79. Technique: fault-injection. Oracle: observation.
///
/// In dictionary-attack lockout, the TPM opens the store key to no
/// password, the right one neither, and says so as its own refusal.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn in_lockout_the_store_key_opens_to_no_password() {
    let directory = atomos_testkit::shallow::directory("person-lockout").expect("a directory");
    let (emulator, mut tpm, parent) = person_s_machine(directory.path());
    let kept = person::seal(
        &mut tpm,
        &parent,
        Purpose::Store,
        &person::new_key().expect("a key"),
        &password("the password"),
        Cost::FLOOR,
    )
    .expect("sealed");
    // One failure locks the TPM out, as a machine's does after its own
    // number of them.
    emulator.tool(
        "tpm2_dictionarylockout",
        &["-s", "-n", "1", "-t", "600", "-l", "600"],
    );
    let wrong = person::open(&mut tpm, &parent, &kept, &password("a guess"));
    assert!(
        matches!(wrong, Err(Error::Tpm(tpm::Error::Unauthorised(_)))),
        "{wrong:?}"
    );
    assert_eq!(property(&emulator, "TPM2_PT_LOCKOUT_COUNTER"), 1);
    let right = person::open(&mut tpm, &parent, &kept, &password("the password"));
    assert!(
        matches!(right, Err(Error::Tpm(tpm::Error::LockedOut("TPM2_Unseal")))),
        "{right:?}"
    );
}

/// Verifies: REQ-SECRETS-79. Technique: fault-injection. Oracle: observation.
///
/// A person's key K, sealed under the same password and TPM, put in the
/// place of their store key S: refused as it is read, its first line
/// another purpose's; and with its first line rewritten to S's, the
/// authorization value its password derives under S's label is not the
/// object's, so the TPM refuses it -- and counts the try -- and nothing
/// opens.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_person_s_key_in_the_place_of_their_store_key_opens_nothing() {
    let directory = atomos_testkit::shallow::directory("person-purposes").expect("a directory");
    let (emulator, mut tpm, parent) = person_s_machine(directory.path());
    let person_s = person::seal(
        &mut tpm,
        &parent,
        Purpose::Person,
        &person::new_key().expect("a key"),
        &password("the password"),
        Cost::FLOOR,
    )
    .expect("sealed");
    let written = person_s.written();
    assert!(matches!(
        Kept::read(&written, Purpose::Store),
        Err(Error::NotAPersonsKey(what)) if what.contains("first line")
    ));
    let rewritten = written.replacen(Purpose::Person.magic(), Purpose::Store.magic(), 1);
    let planted = Kept::read(&rewritten, Purpose::Store).expect("it reads");
    let before = failures(&emulator);
    let refused = person::open(&mut tpm, &parent, &planted, &password("the password"));
    assert!(
        matches!(&refused, Err(Error::Tpm(tpm::Error::Unauthorised(_)))),
        "{refused:?}"
    );
    assert_eq!(failures(&emulator), before + 1, "the try is counted");
    // Read for its own purpose, it opens with its password.
    let own = Kept::read(&written, Purpose::Person).expect("it reads");
    person::open(&mut tpm, &parent, &own, &password("the password")).expect("it opens");
}

/// Verifies: REQ-SECRETS-82. Technique: fault-injection. Oracle: observation.
///
/// A store key another TPM made -- this machine's TPM cleared, or its
/// mainboard replaced -- is the TPM's own answer that the object is not
/// its own (`TPM_RC_INTEGRITY` at `TPM2_Load`), told from a wrong
/// password: no failure is counted, under the right password or a wrong
/// one.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_store_key_another_tpm_made_is_that_tpm_s_and_no_failure_is_counted() {
    let directory = atomos_testkit::shallow::directory("person-foreign").expect("a directory");
    let (_before, mut tpm, parent) = person_s_machine(&directory.path().join("before"));
    let kept = person::seal(
        &mut tpm,
        &parent,
        Purpose::Store,
        &person::new_key().expect("a key"),
        &password("the password"),
        Cost::FLOOR,
    )
    .expect("sealed");
    let (after, mut replaced, replaced_parent) = person_s_machine(&directory.path().join("after"));
    for tried in ["the password", "a guess"] {
        let refused = person::open(&mut replaced, &replaced_parent, &kept, &password(tried));
        assert!(
            matches!(&refused, Err(Error::Tpm(tpm::Error::Foreign("TPM2_Load")))),
            "{tried}: {refused:?}"
        );
    }
    assert_eq!(failures(&after), 0, "nothing is counted");
}

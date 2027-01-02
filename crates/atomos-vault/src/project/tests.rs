// SPDX-License-Identifier: Apache-2.0

//! The tests of the project's vault: its format, its generations, its
//! compartments, its anchor, its deposits and what departures leave open.

#![expect(
    clippy::disallowed_methods,
    reason = "the format's own tests seal a vault to read it back, and write no file"
)]

use atomos_secret::{Buffer, SecretBox};
use proptest::prelude::{any, prop_assert, prop_assert_eq};

use super::{Anchor, MAGIC, Vault, read, said, seal};
use crate::Error;
use crate::administrator::{PrivateKey, RecoveryKey};
use crate::deposit::tests::{DATA, deposited, key};
use crate::deposit::{self, BackupKeys, DEPOSITED, ENTRY, Refused};

fn secret(text: &str) -> Buffer {
    Buffer::from(text.as_bytes())
}

fn keys(count: usize) -> Vec<PrivateKey> {
    (0..count)
        .map(|_| PrivateKey::generate().expect("a key"))
        .collect()
}

fn public(keys: &[PrivateKey]) -> Vec<crate::administrator::PublicKey> {
    keys.iter()
        .map(|key| key.public().expect("public"))
        .collect()
}

#[test]
fn every_administrator_opens_the_vault_with_their_own_key() {
    let admins = keys(2);
    let outsider = keys(1);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    vault.put("pppoe-isp", &secret("line")).expect("put");
    vault
        .put_generated("database", &secret("random"))
        .expect("put");
    let written = vault.written().expect("written");
    assert!(written.starts_with(&format!("{MAGIC}\nrecipient SHA256:")));
    assert!(written.contains("\tgenerated\n"));
    for admin in &admins {
        let opened = Vault::open(&written, admin).expect("it opens");
        assert_eq!(
            opened.get("pppoe-isp").expect("held").expose_secret(),
            b"line"
        );
        assert!(opened.is_generated("database"));
        assert!(!opened.is_generated("pppoe-isp"));
    }
    let refused = Vault::open(&written, &outsider[0]).expect_err("not theirs");
    assert!(
        matches!(&refused, Error::Recipient { fingerprint } if fingerprint.starts_with("SHA256:"))
    );
    // Read without a key: the names, the recipients, which atomos made.
    let sealed = read(&written).expect("read");
    assert_eq!(
        sealed.names().collect::<Vec<_>>(),
        ["database", "pppoe-isp"]
    );
    assert_eq!(sealed.recipients().count(), 2);
    assert!(sealed.is_generated("database"));
    assert!(!sealed.is_generated("missing"));
    assert!(format!("{vault:?}").contains("entries: 2"));
}

/// Verifies: REQ-VAULT-15. Technique: example over a vault of two
/// recipients and two entries, with an anchor and without, a line that is
/// neither put before each entry and before the seal in turn. Oracle: the
/// file itself -- the line the refusal names is the line of the file,
/// counted from one, that the broken one stands on.
#[test]
fn a_line_that_is_neither_a_recipient_nor_an_entry_is_named_by_its_number() {
    let admins = keys(2);
    // Without an anchor, and with one: a line more before the entries.
    for anchored in [false, true] {
        let mut vault = Vault::create(&public(&admins)).expect("made");
        if anchored {
            vault.anchored(&Anchor::default()).expect("anchored");
        }
        vault.put("pppoe-isp", &secret("isp")).expect("put");
        vault.put("tsig", &secret("zone")).expect("put");
        let written = vault.written().expect("written");
        let lines: Vec<&str> = written.lines().collect();
        let first_entry = lines
            .iter()
            .position(|line| line.starts_with("pppoe-isp\t"))
            .expect("an entry");
        // Up to the seal, the last line, which nothing may follow.
        for at in first_entry..lines.len() {
            let mut broken = lines.clone();
            broken.insert(at, "neither");
            let Err(error) = super::read(&(broken.join("\n") + "\n")) else {
                panic!("{anchored} {at}: a damaged vault read");
            };
            let said = error.to_string();
            assert!(
                said.contains(&format!("line {} is neither", at + 1)),
                "{anchored} {at}: {said}"
            );
        }
    }
}

#[test]
fn an_administrator_admitted_is_a_line_more_and_nothing_else_changes() {
    let admins = keys(2);
    let mut vault = Vault::create(&public(&admins[..1])).expect("made");
    vault.put("tsig", &secret("zone")).expect("put");
    let before = vault.written().expect("written");
    vault
        .admit(&admins[1].public().expect("public"))
        .expect("admitted");
    let after = vault.written().expect("written");
    let entry = |text: &str| {
        text.lines()
            .find(|line| line.starts_with("tsig\t"))
            .map(str::to_owned)
    };
    assert_eq!(entry(&before), entry(&after));
    assert_eq!(after.lines().count(), before.lines().count() + 1);
    assert!(
        Vault::open(&after, &admins[1])
            .expect("theirs now")
            .holds("tsig")
    );
    // Each entry is held under its name, and none under another.
    assert!(
        !Vault::open(&after, &admins[1])
            .expect("theirs now")
            .holds("wlan_office")
    );
    assert_eq!(
        Vault::open(&after, &admins[0])
            .expect("still")
            .recipients()
            .count(),
        2
    );
}

#[test]
fn an_administrator_removed_opens_nothing_written_after() {
    let admins = keys(2);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    vault.put("tsig", &secret("zone")).expect("put");
    vault
        .put_generated("database", &secret("random"))
        .expect("put");
    let rekeyed = vault.rekeyed(&public(&admins[..1])).expect("rekeyed");
    let written = rekeyed.written().expect("written");
    assert!(matches!(
        Vault::open(&written, &admins[1]),
        Err(Error::Recipient { .. })
    ));
    let opened = Vault::open(&written, &admins[0]).expect("the one who stays");
    assert_eq!(opened.names().collect::<Vec<_>>(), ["database", "tsig"]);
    assert!(opened.is_generated("database"));
    // A new key: the old one's lines open nothing of the new file.
    let old = vault.written().expect("written");
    let old_line = old.lines().nth(1).expect("a recipient").to_owned();
    let mut forged: Vec<String> = written.lines().map(str::to_owned).collect();
    forged.insert(1, old_line);
    let forged = forged.join("\n") + "\n";
    assert!(Vault::open(&forged, &admins[1]).is_err());
    assert!(matches!(
        rekeyed.rekeyed(&[]),
        Err(Error::Unusable { what }) if what.contains("admin init")
    ));
}

#[test]
fn a_vault_with_a_line_changed_opens_nothing() {
    let admins = keys(1);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    vault.put("tsig", &secret("zone")).expect("put");
    vault.put("isp", &secret("line")).expect("put");
    let written = vault.written().expect("written");
    let without: String = written
        .lines()
        .filter(|line| !line.starts_with("isp\t"))
        .flat_map(|line| [line, "\n"])
        .collect();
    assert!(matches!(
        Vault::open(&without, &admins[0]),
        Err(Error::Unsealed)
    ));
    // A recipient line whose key does not open.
    let mut lines: Vec<String> = written.lines().map(str::to_owned).collect();
    let words: Vec<&str> = lines[1].split(' ').collect();
    let other = Vault::create(&public(&keys(1))).expect("another");
    let other_written = other.written().expect("written");
    let other_body = other_written
        .lines()
        .nth(1)
        .and_then(|line| line.split(' ').nth(3))
        .expect("a body")
        .to_owned();
    lines[1] = format!("{} {} {} {other_body}", words[0], words[1], words[2]);
    let swapped = lines.join("\n") + "\n";
    assert!(matches!(
        Vault::open(&swapped, &admins[0]),
        Err(Error::Damaged { what }) if what.contains("does not open")
    ));
    // An entry sealed with another key.
    let mut opened = Vault::open(&written, &admins[0]).expect("opens");
    opened
        .entries
        .get_mut("tsig")
        .expect("held")
        .sealed
        .insert(crate::generation::Generation::FIRST, vec![0; 40]);
    assert!(matches!(opened.get("tsig"), Err(Error::Damaged { .. })));
    assert!(matches!(opened.get("nothing"), Err(Error::Missing { .. })));
    assert!(opened.remove("isp"));
    assert!(!opened.remove("isp"));
}

/// A recipient's line and a seal, of a vault written for one key: what
/// a damaged vault's text is made of.
fn recipient_and_seal() -> (String, String) {
    let admins = keys(1);
    let vault = Vault::create(&public(&admins)).expect("made");
    let good = vault.written().expect("written");
    let recipient = good.lines().nth(1).expect("a recipient").to_owned();
    let seal = good.lines().last().expect("the seal").to_owned();
    (recipient, seal)
}

/// `text` refused as damaged, saying `said`.
fn damaged_saying(text: &str, said: &str) {
    let refused = read(text).expect_err(said);
    assert!(
        matches!(&refused, Error::Damaged { what } if what.contains(said)),
        "{said}: {}",
        atomos_error::said(&refused)
    );
}

// Technique: partition of an entry's line by its name and its marks;
// oracle: the format's grammar -- `name` or `name#g` (g from 2, no
// leading zero), `generated` before a state, a state's instant, one
// generation of each number, and the generations of one entry in one
// of the three shapes, all `generated` or none.
#[test]
fn what_is_no_generation_s_line_says_what_about_it_is_not() {
    let (recipient, seal) = recipient_and_seal();
    for (text, said) in [
        (
            format!("{MAGIC}\n{recipient}\nisp\tAAAA\tmade\n{seal}\n"),
            "says after its value \"made\", where",
        ),
        (
            format!("{MAGIC}\n{recipient}\nisp\tAAAA\tgenerated made@1\n{seal}\n"),
            "says after its value \"made\"",
        ),
        (
            format!("{MAGIC}\n{recipient}\nisp\tAAAA\tgenerated active@01\n{seal}\n"),
            "the instant \"01\"",
        ),
        (
            format!("{MAGIC}\n{recipient}\nisp\tAAAA\tgenerated active@1 x\n{seal}\n"),
            "\"x\" more",
        ),
        (
            format!("{MAGIC}\n{recipient}\nisp\tAAAA\tgenerated active\n{seal}\n"),
            "\"active\" with no instant",
        ),
        (
            format!("{MAGIC}\n{recipient}\nisp\tAAAA\tgenerated retired@1\n{seal}\n"),
            "\"retired\"",
        ),
        (
            format!("{MAGIC}\n{recipient}\nisp\tAAAA\tactive@1\n{seal}\n"),
            "says after its value \"active@1\"",
        ),
        (
            format!("{MAGIC}\n{recipient}\nisp\tAAAA\t\n{seal}\n"),
            "says after its value \"\"",
        ),
        (
            format!("{MAGIC}\n{recipient}\nisp#1\tAAAA\n{seal}\n"),
            "names no later generation",
        ),
        (
            format!("{MAGIC}\n{recipient}\nisp#02\tAAAA\n{seal}\n"),
            "names no later generation",
        ),
        (
            format!("{MAGIC}\n{recipient}\nisp#x\tAAAA\n{seal}\n"),
            "names no later generation",
        ),
        (
            format!("{MAGIC}\n{recipient}\nisp\tAAAA\nisp#2\tAAAA\n{seal}\n"),
            "its generations 1 active, 2 active",
        ),
        (
            format!(
                "{MAGIC}\n{recipient}\nisp\tAAAA\tgenerated superseded@1\nisp#2\tAAAA\n{seal}\n"
            ),
            "on some of its lines, not all",
        ),
    ] {
        damaged_saying(&text, said);
    }
}

#[test]
fn what_is_no_project_vault_says_what_about_it_is_not() {
    let (recipient, seal) = recipient_and_seal();
    for (text, said) in [
        (String::new(), "first line"),
        ("atomos vault?\n".to_owned(), "first line"),
        (format!("{MAGIC}\n{seal}\nmore\n"), "after the seal"),
        (format!("{MAGIC}\nsealed !!\n"), "seal is not base64"),
        (
            format!("{MAGIC}\nisp\tAAAA\n{recipient}\n{seal}\n"),
            "after an entry",
        ),
        (
            format!("{MAGIC}\nrecipient SHA256:x y\n{seal}\n"),
            "fingerprint, the share",
        ),
        (
            format!("{MAGIC}\nrecipient MD5:x y z\n{seal}\n"),
            "not a key's fingerprint",
        ),
        (
            format!("{MAGIC}\nrecipient SHA256:x !! z\n{seal}\n"),
            "not base64",
        ),
        (
            format!("{MAGIC}\n{recipient}\n{recipient}\n{seal}\n"),
            "twice",
        ),
        (
            format!("{MAGIC}\n{recipient}\nno tab here\n{seal}\n"),
            "neither a recipient",
        ),
        (
            format!("{MAGIC}\n{recipient}\nisp\t!!\n{seal}\n"),
            "is not base64",
        ),
        (
            format!("{MAGIC}\n{recipient}\nisp\tAAAA\nisp\tAAAA\n{seal}\n"),
            "in it twice",
        ),
        (format!("{MAGIC}\n{recipient}\n"), "ends with its seal"),
        (format!("{MAGIC}\n{seal}\n"), "encrypted to nobody"),
    ] {
        damaged_saying(&text, said);
    }
    assert!(matches!(
        read(&format!("{MAGIC}\n{recipient}\nNOT A NAME\tAAAA\n{seal}\n")),
        Err(Error::Name { .. })
    ));
    assert!(matches!(Vault::create(&[]), Err(Error::Unusable { .. })));
}

// Technique: state transition through the vault's own steps; oracle:
// cluster-secrets §4.5 -- a rotation is staged, made active and
// retired, the counterpart reading every generation it accepts and the
// workload the active one, and the file says each step as it reads
// it back.
#[test]
fn a_made_entry_rotates_by_overlapping_generations_through_the_file() {
    use crate::generation::{Built, Delivered, Generation, State};
    let admins = keys(1);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    let first = vault
        .put_made("shop-key", &secret("one"), 100)
        .expect("made");
    assert_eq!(first, Generation::FIRST);
    let reopen = |vault: &Vault| {
        let written = vault.written().expect("written");
        (Vault::open(&written, &admins[0]).expect("opens"), written)
    };
    let (opened, written) = reopen(&vault);
    assert!(written.contains("\nshop-key\t"), "{written}");
    assert!(written.contains("\tgenerated active@100\n"), "{written}");
    assert_eq!(
        opened.get("shop-key").expect("active").expose_secret(),
        b"one"
    );
    let second = vault
        .stage("shop-key", &secret("two"), 200)
        .expect("phase 1");
    assert_eq!(second.number(), 2);
    let (opened, written) = reopen(&vault);
    assert!(written.contains("\nshop-key#2\t"), "{written}");
    assert!(written.contains("\tgenerated staged@200\n"), "{written}");
    assert_eq!(
        opened.get("shop-key").expect("active").expose_secret(),
        b"one"
    );
    assert_eq!(
        opened
            .get_generation("shop-key", second)
            .expect("staged")
            .expose_secret(),
        b"two"
    );
    assert_eq!(
        read(&written)
            .expect("read")
            .generations("shop-key")
            .map(|kept| kept.accepted()),
        Some(vec![Generation::FIRST, second])
    );
    // Every holder runs an image built before the staging: phase 1 is
    // not delivered; once each runs one built since, it is.
    let held = |vault: &Vault, name: &str| {
        let sealed = read(&vault.written().expect("written")).expect("read");
        Delivered::of([sealed.generations(name).as_ref().map(Built::of)])
    };
    let before = Delivered::of([Some(Built {
        active: Generation::FIRST,
        kept: vec![Generation::FIRST],
    })]);
    assert!(matches!(
        vault.activate("shop-key", &before, 300),
        Err(Error::Rotation { .. })
    ));
    let staged = held(&vault, "shop-key");
    vault.activate("shop-key", &staged, 300).expect("phase 2");
    let (opened, written) = reopen(&vault);
    assert!(
        written.contains("\tgenerated superseded@300\n"),
        "{written}"
    );
    assert_eq!(
        opened.get("shop-key").expect("active").expose_secret(),
        b"two"
    );
    assert!(matches!(
        vault.retire("shop-key", &staged),
        Err(Error::Rotation { .. })
    ));
    let active = held(&vault, "shop-key");
    assert_eq!(
        vault.retire("shop-key", &active).expect("phase 3"),
        Generation::FIRST
    );
    let (opened, written) = reopen(&vault);
    assert!(!written.contains("\nshop-key\t"), "{written}");
    assert_eq!(
        opened.get("shop-key").expect("active").expose_secret(),
        b"two"
    );
    assert!(matches!(
        opened.get_generation("shop-key", Generation::FIRST),
        Err(Error::Missing { .. })
    ));
    assert_eq!(
        opened.generations("shop-key").map(|kept| kept.kept()),
        Some(vec![crate::generation::Kept {
            generation: second,
            state: State::Active,
            since: Some(300),
        }])
    );
}

// Technique: partition; oracle: "never by a person" -- only a value
// atomos made changes by overlapping generations, and a value is not
// replaced in place while a rotation overlaps two.
#[test]
fn a_person_s_value_never_rotates_and_a_rotation_is_never_replaced() {
    let admins = keys(1);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    vault.put("stripe", &secret("live")).expect("put");
    assert!(matches!(
        vault.stage("stripe", &secret("other"), 1),
        Err(Error::Rotation { refusal, .. })
            if *refusal == crate::generation::Refusal::Unmade
    ));
    assert!(matches!(
        vault.stage("absent", &secret("x"), 1),
        Err(Error::Missing { .. })
    ));
    assert!(matches!(
        vault.activate("absent", &crate::generation::Delivered::to_no_holder(), 1),
        Err(Error::Missing { .. })
    ));
    assert!(matches!(
        vault.retire("absent", &crate::generation::Delivered::to_no_holder()),
        Err(Error::Missing { .. })
    ));
    vault.put_made("made", &secret("one"), 1).expect("made");
    vault.stage("made", &secret("two"), 2).expect("phase 1");
    let refused = vault.put("made", &secret("three")).expect_err("under way");
    assert!(
        matches!(&refused, Error::Rotation { name, .. } if name == "made"),
        "{refused:?}"
    );
    assert!(atomos_error::said(&refused).contains("under way"));
}

// Technique: property-like partition over the line's name; oracle:
// each value is sealed bound to its generation's line, so a value moved
// to another generation's line opens no more.
#[test]
fn a_value_moved_to_another_generation_opens_no_more() {
    let admins = keys(1);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    vault.put_made("made", &secret("one"), 1).expect("made");
    vault.stage("made", &secret("two"), 2).expect("phase 1");
    let mut swapped = vault.entries.get("made").expect("held").clone();
    let first = swapped
        .sealed
        .remove(&crate::generation::Generation::FIRST)
        .expect("one");
    let second = crate::generation::Generation::of(2).expect("two");
    let other = swapped.sealed.insert(second, first).expect("two");
    swapped
        .sealed
        .insert(crate::generation::Generation::FIRST, other);
    vault.entries.insert("made".to_owned(), swapped);
    assert!(matches!(vault.get("made"), Err(Error::Damaged { what }) if what.contains("\"made\"")));
    assert!(matches!(
        vault.get_generation("made", second),
        Err(Error::Damaged { what }) if what.contains("made#2")
    ));
    // A generation kept with no value is written by nobody: refused
    // rather than written as a line no reader takes.
    vault
        .entries
        .get_mut("made")
        .expect("held")
        .sealed
        .remove(&second);
    assert!(matches!(
        vault.written(),
        Err(Error::Damaged { what }) if what == "generation 2 of \"made\" holds no value"
    ));
}

// Technique: metamorphic; oracle: a vault sealed again for fewer
// administrators keeps every generation, its state and its value.
#[test]
fn a_rotation_under_way_survives_the_vault_sealed_again() {
    let admins = keys(2);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    vault.put_made("made", &secret("one"), 1).expect("made");
    vault.stage("made", &secret("two"), 2).expect("phase 1");
    let rekeyed = vault.rekeyed(&public(&admins[..1])).expect("rekeyed");
    let written = rekeyed.written().expect("written");
    let opened = Vault::open(&written, &admins[0]).expect("opens");
    assert_eq!(opened.generations("made"), vault.generations("made"));
    let second = crate::generation::Generation::of(2).expect("two");
    assert_eq!(
        opened
            .get_generation("made", second)
            .expect("staged")
            .expose_secret(),
        b"two"
    );
    assert_eq!(read(&written).expect("read").generations("absent"), None);
}

#[test]
fn a_vault_sealed_under_a_passphrase_is_refused_as_a_former_form_and_not_as_damage() {
    // The form a project's vault had before decision 0057: a machine's,
    // sealed under a passphrase. Said for what it is, with decision 0082
    // and what to do, whatever it holds and opened by nothing.
    let mut machine = crate::Vault::create(
        &SecretBox::new(Box::from("a passphrase")),
        atomos_cryptography::password::Cost::FLOOR,
    )
    .expect("made");
    machine.put("isp", &secret("line")).expect("put");
    let written = machine.written().expect("written");
    let refused = read(&written).expect_err("not a project's vault");
    assert!(matches!(refused, Error::PassphraseForm), "{refused:?}");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("decision 0082")
            && said.contains("move it away")
            && said.contains("`atomos vault init`")
            && !said.contains("not a vault that can be read"),
        "{said}"
    );
    let admins = keys(1);
    assert!(matches!(
        Vault::open(&written, &admins[0]),
        Err(Error::PassphraseForm)
    ));
}

#[test]
fn a_compartment_is_kept_sealed_whole_and_opens_only_where_it_was_kept() {
    // State transition: none, kept, rewritten, rekeyed, taken away.
    use crate::compartment::{Body, Compartment};

    let admins = keys(2);
    let mut vault = Vault::create(&public(&admins[..1])).expect("made");
    vault.put("pppoe-isp", &secret("line")).expect("put");
    let machine = Compartment::machine("gw01").expect("a machine's");
    assert!(vault.compartment(&machine).expect("none").is_empty());
    let mut body = Body::default();
    body.put("passphrase", b"the machine's").expect("put");
    let first = vault.keep(&machine, &body).expect("kept").expect("a body");
    let other = Compartment::machine("fw01").expect("a machine's");
    let mut others = Body::default();
    others.put("vault", b"the other machine's").expect("put");
    vault.keep(&other, &others).expect("kept");
    // Sealed afresh at every write: another body, of the same content.
    let second = vault.keep(&machine, &body).expect("kept").expect("a body");
    assert_ne!(first, second);
    let written = vault.written().expect("written");
    assert!(
        written.contains("\ncompartment machines/gw01 "),
        "{written}"
    );
    assert!(
        !written.contains("passphrase") && !written.contains("other machine"),
        "a compartment's names are sealed with its values: {written}"
    );
    let sealed = read(&written).expect("read");
    assert_eq!(
        sealed.compartments().collect::<Vec<_>>(),
        [&other, &machine]
    );
    assert_eq!(sealed.names().collect::<Vec<_>>(), ["pppoe-isp"]);
    let opened = Vault::open(&written, &admins[0]).expect("it opens");
    assert_eq!(opened.compartments().count(), 2);
    assert_eq!(
        opened
            .compartment(&machine)
            .expect("open")
            .get("passphrase")
            .expect("held")
            .expose_secret(),
        b"the machine's"
    );
    assert!(format!("{opened:?}").contains("Machine(\"gw01\")"));
    // Through a new key, for those who stay.
    let rekeyed = opened.rekeyed(&public(&admins[1..])).expect("rekeyed");
    let again = Vault::open(&rekeyed.written().expect("written"), &admins[1]).expect("opens");
    assert!(again.compartment(&other).expect("open").holds("vault"));
    // A body of no entry is no line.
    let mut emptied = again;
    assert!(
        emptied
            .keep(&machine, &Body::default())
            .expect("kept")
            .is_none()
    );
    assert_eq!(emptied.compartments().collect::<Vec<_>>(), [&other]);
}

#[test]
fn a_body_moved_to_another_compartment_or_vault_does_not_open_there() {
    use crate::compartment::{Body, Compartment};

    let admins = keys(1);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    let mut body = Body::default();
    body.put("passphrase", b"the machine's").expect("put");
    let (first, second) = (
        Compartment::machine("first").expect("a machine's"),
        Compartment::machine("second").expect("a machine's"),
    );
    vault.keep(&first, &body).expect("kept");
    let moved = vault.compartments.get(&first).expect("sealed").clone();
    vault.compartments.insert(second.clone(), moved.clone());
    let refused = vault
        .compartment(&second)
        .expect_err("sealed for the first");
    assert!(
        matches!(&refused, Error::Damaged { what }
            if what.contains("compartment machines/second does not open")),
        "{refused:?}"
    );
    let mut other = Vault::create(&public(&admins)).expect("made");
    other.compartments.insert(first.clone(), moved);
    assert!(matches!(
        other.compartment(&first),
        Err(Error::Damaged { .. })
    ));
    // A body sealed whole that opens to no body.
    let unread = seal::seal(&vault.key, &[9], &first.sealed_as()).expect("sealed");
    vault.compartments.insert(first.clone(), unread);
    assert!(
        matches!(vault.compartment(&first), Err(Error::Damaged { what })
        if what.contains("a compartment's body ends inside a name"))
    );
}

#[test]
fn a_compartment_s_line_out_of_its_place_or_unread_is_no_vault() {
    let recipient = "recipient SHA256:x AAAA AAAA";
    let seal = "sealed AAAA";
    let line = "compartment machines/gw AAAA";
    for (text, said) in [
        (
            format!("{MAGIC}\n{recipient}\ncompartment machines/gw\n{seal}\n"),
            "not a name and a sealed body",
        ),
        (
            format!("{MAGIC}\n{recipient}\ncompartment keys AAAA\n{seal}\n"),
            "no compartment's name",
        ),
        (
            format!("{MAGIC}\n{recipient}\ncompartment machines/gw !!\n{seal}\n"),
            "the compartment machines/gw's body is not base64",
        ),
        (
            format!("{MAGIC}\n{recipient}\n{line}\n{line}\n{seal}\n"),
            "the compartment machines/gw is in it twice",
        ),
        (
            format!("{MAGIC}\n{recipient}\ncompartment machines/gw AAAA\nisp\tAAAA\n{seal}\n"),
            "the compartments come last",
        ),
    ] {
        let refused = read(&text).expect_err(said);
        assert!(
            matches!(&refused, Error::Damaged { what } if what.contains(said)),
            "{said}: {}",
            atomos_error::said(&refused)
        );
    }
}

#[test]
fn what_a_key_could_not_do_is_said_as_it_said_it() {
    let error = said(&crate::administrator::Error::Passphrase);
    assert!(matches!(&error, Error::Unusable { what } if what.contains("passphrase")));
}

mod properties {
    //! The reader against text nobody wrote (§7: every parser boundary).

    use proptest::prelude::*;

    use crate::project::{MAGIC, read};

    fn line() -> impl Strategy<Value = String> {
        prop_oneof![
            Just(MAGIC.to_owned()),
            "recipient SHA256:[A-Za-z0-9+/]{0,8} [A-Za-z0-9+/]{0,8} [A-Za-z0-9+/]{0,8}",
            "sealed [A-Za-z0-9+/]{0,40}",
            "[a-z0-9_-]{0,12}\t[A-Za-z0-9+/]{0,40}(\tgenerated)?",
            "[a-z0-9_-]{1,12}(#[0-9]{1,3})?\t[A-Za-z0-9+/]{0,40}\t(generated )?(staged|active|superseded|retired)@[0-9]{1,4}",
            ".{0,40}",
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_a_project_vault_or_refused(
            lines in prop::collection::vec(line(), 0..8)
        ) {
            let _ = read(&lines.join("\n"));
        }

        #[test]
        fn every_anchor_reads_back_as_it_was_written(
            founder in proptest::option::of("SHA256:[A-Za-z0-9+/]{1,8}"),
            administrators in prop::collection::btree_set("SHA256:[A-Za-z0-9+/]{1,8}", 0..4),
            appointed in prop::collection::btree_map(
                "SHA256:[A-Za-z0-9+/]{1,8}",
                "[a-z]{1,6}(: [a-z@. ]{1,12})?(; [a-z]{1,6}: [a-z ]{1,12}){0,3}",
                0..4,
            ),
            recovery in proptest::option::of(("SHA256:[A-Za-z0-9+/]{1,8}", 0..9usize)),
        ) {
            let anchor = crate::project::Anchor {
                founder,
                administrators,
                appointed,
                recovery,
            };
            prop_assert_eq!(crate::project::Anchor::read(&anchor.lines()).ok(), Some(anchor));
        }
    }
}

fn anchor_of(keys: &[PrivateKey], recovery: &PrivateKey, generation: usize) -> Anchor {
    let fingerprints: Vec<String> = keys
        .iter()
        .map(|key| key.public().expect("public").fingerprint())
        .collect();
    Anchor {
        founder: Some(fingerprints[0].clone()),
        administrators: fingerprints.into_iter().collect(),
        appointed: [(
            "SHA256:scoped".to_owned(),
            "mail: anna@example.org; external: yes; right: lock sites berlin".to_owned(),
        )]
        .into_iter()
        .collect(),
        recovery: Some((recovery.public().expect("public").fingerprint(), generation)),
    }
}

#[test]
fn the_anchor_is_kept_sealed_through_a_rewrite_and_a_new_key() {
    let held = keys(2);
    let recovery = PrivateKey::generate().expect("a key");
    let publics: Vec<_> = held
        .iter()
        .map(|key| key.public().expect("public"))
        .collect();
    let mut vault = Vault::create(&publics).expect("made");
    vault.put("isp", &secret("hunter2")).expect("put");
    // One made and not anchored yet reads as one that keeps none.
    let before = vault.written().expect("written");
    assert_eq!(
        Vault::open(&before, &held[0])
            .expect("opens")
            .anchor()
            .expect("reads"),
        None
    );
    let anchor = anchor_of(&held, &recovery, 2);
    vault.anchored(&anchor).expect("anchored");
    let written = vault.written().expect("written");
    assert!(
        written
            .lines()
            .nth(3)
            .expect("a line")
            .starts_with("anchor "),
        "{written}"
    );
    let opened = Vault::open(&written, &held[1]).expect("opens");
    assert_eq!(opened.anchor().expect("reads"), Some(anchor.clone()));
    assert_eq!(opened.get("isp").expect("held").expose_secret(), b"hunter2");
    // Under a new key, for fewer, it is kept as it was.
    let rekeyed = opened.rekeyed(&publics[..1]).expect("rekeyed");
    let again = Vault::open(&rekeyed.written().expect("written"), &held[0]).expect("opens");
    assert_eq!(again.anchor().expect("reads"), Some(anchor.clone()));
    // Its line changed is a vault unsealed.
    let changed = written.replacen("anchor ", "anchor A", 1);
    assert!(matches!(
        Vault::open(&changed, &held[0]),
        Err(Error::Unsealed | Error::Damaged { .. })
    ));
    assert_eq!(anchor.differences(&anchor), Vec::<String>::new());
}

#[test]
fn an_anchor_out_of_its_place_or_twice_is_no_vault() {
    let held = keys(1);
    let public = held[0].public().expect("public");
    let mut vault = Vault::create(std::slice::from_ref(&public)).expect("made");
    vault.put("isp", &secret("hunter2")).expect("put");
    vault.anchored(&Anchor::default()).expect("anchored");
    let written = vault.written().expect("written");
    let lines: Vec<&str> = written.lines().collect();
    let (recipient, anchor, entry) = (lines[1], lines[2], lines[3]);
    for (shuffled, said) in [
        (
            vec![MAGIC, anchor, recipient, entry],
            "every recipient comes first",
        ),
        (
            vec![MAGIC, recipient, entry, anchor],
            "between the recipients",
        ),
        (
            vec![MAGIC, recipient, anchor, anchor, entry],
            "between the recipients",
        ),
        (vec![MAGIC, recipient, "anchor !!", entry], "not base64"),
    ] {
        let text = format!("{}\nsealed AAAA\n", shuffled.join("\n"));
        let error = read(&text).expect_err("refused");
        assert!(
            error.to_string().contains(said),
            "{said}: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn an_anchor_reads_only_what_it_writes_and_says_each_difference() {
    let written = "founder a\nadministrator a\nadministrator b\nappointed d right: lock\n\
                   recovery r 1\n";
    let anchor = Anchor::read(written).expect("reads");
    assert_eq!(
        anchor,
        Anchor {
            founder: Some("a".to_owned()),
            administrators: ["a", "b"].map(str::to_owned).into_iter().collect(),
            appointed: [("d".to_owned(), "right: lock".to_owned())]
                .into_iter()
                .collect(),
            recovery: Some(("r".to_owned(), 1)),
        }
    );
    assert_eq!(anchor.lines(), written);
    for wrong in [
        "founder a\nfounder b\n",
        "administrator a\nadministrator a\n",
        "appointed d\n",
        "appointed  right: lock\n",
        "appointed d \n",
        "appointed d right: lock\nappointed d right: full\n",
        "recovery r one\n",
        "recovery r 1\nrecovery r 2\n",
        "somebody a\n",
    ] {
        assert!(Anchor::read(wrong).is_err(), "{wrong}");
    }
    let kept =
        Anchor::read("founder a\nadministrator a\nadministrator b\nrecovery r 1\n").expect("reads");
    let said =
        Anchor::read("founder c\nadministrator a\nadministrator c\nrecovery r 0\n").expect("reads");
    let differences = kept.differences(&said);
    assert_eq!(differences.len(), 4, "{differences:?}");
    assert!(
        differences[0].contains("keeps a, the project's file says c")
            && differences[1].contains("c, whom the project's file admits")
            && differences[2].contains("b, whom the vault admits")
            && differences[3].contains(
                "r, replaced 1 time(s), the project's file says r, \
                                         replaced 0 time(s)"
            ),
        "{differences:?}"
    );
    let none = Anchor::default().differences(&kept);
    assert!(
        none[0].contains("keeps none") && none.last().expect("one").contains("keeps none"),
        "{none:?}"
    );
}

#[test]
fn an_appointment_put_back_or_widened_differs_and_one_removed_does_not() {
    let kept = Anchor::read("administrator a\nappointed d right: diagnostics\n").expect("reads");
    // Removed by themselves: the file lacks them, and nothing is granted.
    let removed = Anchor::read("administrator a\n").expect("reads");
    assert_eq!(kept.differences(&removed), Vec::<String>::new());
    // Their admission of before put back, wider than the vault keeps it.
    let widened = Anchor::read("administrator a\nappointed d right: rollout\n").expect("reads");
    let differences = kept.differences(&widened);
    assert!(
        differences.len() == 1
            && differences[0].contains("keeps them appointed as \"right: diagnostics\"")
            && differences[0].contains("says \"right: rollout\""),
        "{differences:?}"
    );
    // One the vault never kept, or removed by an owner who wrote it.
    let differences = removed.differences(&kept);
    assert!(
        differences.len() == 1
            && differences[0]
                .contains("d, appointed as \"right: diagnostics\" by the project's file"),
        "{differences:?}"
    );
}

/// Technique: partition, by where a name is and how it is sealed.
/// Oracle: the lines of the two vaults, read by hand -- decision 0012's
/// names in the clear, and every value sealed anew under a new key.
#[test]
fn two_vaults_held_apart_say_each_name_by_where_it_is() {
    let held = keys(2);
    let mut before = Vault::create(&public(&held[..1])).expect("made");
    for (name, value) in [("kept", "same"), ("changed", "first"), ("gone", "x")] {
        before.put(name, &secret(value)).expect("put");
    }
    before
        .put_made("rotated", &secret("one"), 60)
        .expect("made");
    let gw = crate::compartment::Compartment::machine("gw").expect("a machine's");
    let fw = crate::compartment::Compartment::machine("fw").expect("a machine's");
    let mut body = crate::compartment::Body::default();
    body.put("passphrase", b"p").expect("put");
    before.keep(&gw, &body).expect("kept");
    let first = read(&before.written().expect("written")).expect("read");
    let mut after = Vault::open(&before.written().expect("written"), &held[0]).expect("opens");
    after.put("changed", &secret("second")).expect("put");
    after.remove("gone");
    after
        .put_generated("ca_root", &secret("root"))
        .expect("made");
    after.keep(&fw, &body).expect("kept");
    // A generation staged beside the active one, whose value is sealed
    // as it was: the entry is held otherwise.
    after.stage("rotated", &secret("two"), 120).expect("staged");
    let second = read(&after.written().expect("written")).expect("read");
    let apart = first.apart(&second);
    assert_eq!(apart.only_here, ["gone"]);
    assert_eq!(apart.only_there, ["ca_root", "machines/fw"]);
    assert_eq!(apart.otherwise, ["changed", "rotated"]);
    // The other way round, each side its mirror.
    let mirrored = second.apart(&first);
    assert_eq!(
        (mirrored.only_here, mirrored.only_there, mirrored.otherwise),
        (apart.only_there, apart.only_here, apart.otherwise)
    );
    // Itself: nothing apart.
    assert_eq!(first.apart(&first), super::Apart::default());
    // A name made by atomos in one and put in by a person in the other
    // is held otherwise, its sealed value the same bytes.
    let written = before.written().expect("written");
    let line = written
        .lines()
        .find(|line| line.starts_with("kept\t"))
        .expect("its line");
    let marked =
        read(&written.replace(line, &format!("{line}\tgenerated"))).expect("read, unopened");
    assert_eq!(first.apart(&marked).otherwise, ["kept"]);
    // Sealed under another key, every name both hold is held otherwise.
    let rekeyed = Vault::open(&before.written().expect("written"), &held[0])
        .expect("opens")
        .rekeyed(&public(&held[1..]))
        .expect("rekeyed");
    let rekeyed = read(&rekeyed.written().expect("written")).expect("read");
    assert_eq!(
        first.apart(&rekeyed).otherwise,
        ["changed", "gone", "kept", "machines/gw", "rotated"]
    );
}

/// Verifies: REQ-VAULT-359. Technique: partition, by an entry's maker --
/// a person, a value drawn, one made for a workload with its next
/// generation staged -- each put from one vault into another sealed
/// under another key. Oracle: the first vault's own answers for the
/// entry, generation by generation, and the second written and opened
/// again.
#[test]
fn an_entry_put_from_another_vault_keeps_its_generations_and_its_maker() {
    let held = keys(2);
    let mut from = Vault::create(&public(&held[..1])).expect("made");
    from.put("typed", &secret("a person's")).expect("put");
    from.put_generated("drawn", &secret("drawn")).expect("put");
    from.put_made("made", &secret("one"), 60).expect("made");
    from.stage("made", &secret("two"), 120).expect("staged");
    let mut into = Vault::create(&public(&held[1..])).expect("made");
    into.put("made", &secret("put in by hand")).expect("put");
    for name in ["typed", "drawn", "made"] {
        into.put_from(&from, name).expect("put from");
    }
    let opened = Vault::open(&into.written().expect("written"), &held[1]).expect("opens");
    for name in ["typed", "drawn", "made"] {
        assert_eq!(opened.generations(name), from.generations(name), "{name}");
        assert_eq!(opened.is_generated(name), from.is_generated(name), "{name}");
        let kept = from.generations(name).expect("held").kept();
        for generation in kept.iter().map(|kept| kept.generation) {
            assert_eq!(
                opened
                    .get_generation(name, generation)
                    .expect("opens")
                    .expose_secret(),
                from.get_generation(name, generation)
                    .expect("opens")
                    .expose_secret(),
                "{name} {generation:?}"
            );
        }
    }
    assert_eq!(
        from.generations("made").expect("held").kept().len(),
        2,
        "the active generation and the staged one"
    );
    assert!(matches!(
        into.put_from(&from, "none"),
        Err(Error::Missing { .. })
    ));
}

#[test]
fn an_anchor_that_does_not_open_or_is_no_text_is_damaged() {
    let held = keys(1);
    let public = held[0].public().expect("public");
    let mut vault = Vault::create(std::slice::from_ref(&public)).expect("made");
    vault.anchor = Some(vec![0; 40]);
    assert!(matches!(vault.anchor(), Err(Error::Damaged { .. })));
    vault.anchor = Some(
        atomos_cryptography::seal::seal(&vault.key, &[0xff, 0xfe], super::ANCHORED)
            .expect("sealed"),
    );
    let error = vault.anchor().expect_err("no text");
    assert!(
        error.to_string().contains("not text"),
        "{}",
        atomos_error::said(&error)
    );
    vault.anchor = Some(
        atomos_cryptography::seal::seal(&vault.key, b"nobody\n", super::ANCHORED).expect("sealed"),
    );
    assert!(vault.anchor().is_err());
}

#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
#[test]
fn each_kind_the_project_s_vault_keeps_reads_back_from_it_as_it_was_made() {
    // Verifies: M4.62 (keykinds' brief, item 3: "per kind, a generated
    // key round-trips through its home's reader"), for the kinds kept
    // in the project's vault as its entries; an administrator's own key
    // round-trips through its key file in the administrator's tests.
    // Class: P.
    // Technique: property over every kind kept as an entry of the vault
    // (oracle: the entry read back from the written vault is the bytes
    // made; a private key read from them has the made key's public
    // half, and the kind's algorithm).
    use atomos_cryptography::key::PrivateKey as Key;
    use atomos_cryptography::policy::keys::{Algorithm, Home, KeyKind, Place};
    use atomos_cryptography::random;

    let admins = keys(1);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    let kept: Vec<KeyKind> = KeyKind::ALL
        .into_iter()
        .filter(|kind| kind.row().home == Home::Vault)
        .filter(|kind| kind.row().kept.contains(&Place::ProjectVault))
        .filter(|kind| *kind != KeyKind::ProjectVault)
        .collect();
    assert_eq!(
        kept,
        [
            KeyKind::ClusterAuthority,
            KeyKind::ClusterServiceAccount,
            KeyKind::ClusterToken,
            KeyKind::SshHostAuthority,
            KeyKind::BackupKey
        ]
    );
    let mut made = Vec::new();
    for kind in kept {
        let (bytes, public) = match kind.algorithm() {
            Some(Algorithm::Key(_)) => {
                let key = Key::made(kind).expect("made");
                let pem = key.pem().expect("written");
                (
                    pem.expose_secret().as_bytes().to_vec(),
                    Some(key.public().expect("public")),
                )
            }
            Some(Algorithm::Symmetric(_)) => (
                random::key(kind).expect("made").expose_secret().to_vec(),
                None,
            ),
            algorithm => panic!("{kind:?}: {algorithm:?}"),
        };
        let name = kind.word().replace('-', "_");
        vault
            .put(&name, &Buffer::from(bytes.as_slice()))
            .expect("kept");
        made.push((kind, name, bytes, public));
    }
    let written = vault.written().expect("written");
    let opened = Vault::open(&written, &admins[0]).expect("opened");
    for (kind, name, bytes, public) in made {
        let read = opened.get(&name).expect("read back");
        assert_eq!(read.expose_secret(), &bytes, "{kind:?}");
        if let Some(public) = public {
            let key = Key::read_pem(read.expose_secret()).expect("a key");
            assert!(public.is_public_half_of(&key), "{kind:?}");
            assert_eq!(key.kind().map(Algorithm::Key), kind.algorithm(), "{kind:?}");
        }
    }
}

/// `recipients`' vault holding `backup`'s entry, as the deposit's tests
/// make it, sealed as it is written down, to be opened again by each
/// recipient's key: the deposit's tests that open a deposit through the
/// vault stand here, where the vault is written.
fn deposits_vault(recipients: &[PrivateKey], backup: &BackupKeys) -> String {
    deposit::tests::vault(recipients, backup)
        .written()
        .expect("written")
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-BACKUP-19. Technique: property. Oracle: Q-397 as
    /// amended by decision 0096 -- a key deposited opens, through the
    /// project's vault, with the key of every recipient of the vault (the
    /// administrators holding `full` and the recovery key, a recipient as
    /// an administrator is) to the very key deposited, and with no key
    /// outside it.
    #[test]
    fn a_deposit_opens_through_the_vault_for_every_recipient_and_for_no_key_outside_it(
        byte in any::<u8>(),
        administrators in 1..4usize,
    ) {
        let recipients = keys(administrators + 1);
        let outsider = PrivateKey::generate().expect("a key");
        let backup = BackupKeys::made().expect("made");
        let written = deposits_vault(&recipients, &backup);
        let machine = keys(1);
        let (deposit, signature) = deposited(&key(byte), &backup, &DATA, &machine[0]);
        let signers = public(&machine);
        for recipient in &recipients {
            let opened = Vault::open(&written, recipient).expect("a recipient opens it");
            let key = deposit
                .opened(&opened, &DATA, &signature, &signers)
                .expect("it opens");
            prop_assert_eq!(key.expose_secret(), &[byte; DEPOSITED]);
        }
        let refused = matches!(
            Vault::open(&written, &outsider),
            Err(Error::Recipient { .. })
        );
        prop_assert!(refused, "an outsider's key opens nothing");
    }
}

/// Verifies: REQ-BACKUP-19. Technique: scenario, and a partition of
/// the scope. Oracle: Q-397 as amended by decision 0096, and the
/// personalsecrets addendum: the recovery key is the one the recovery
/// engine derives from its words -- read from its paper, for the scope
/// its record names -- and that key opens the vault and every deposit
/// through it; read for another scope, the words make no key the
/// project lists.
#[test]
fn a_deposit_opens_through_the_vault_with_the_recovery_key_read_from_its_words() {
    let (code, paper) = crate::administrator::recovery::tests::committed();
    let made = RecoveryKey::committed(&code, "office").expect("a key");
    let listed = made.public().expect("public");
    let backup = BackupKeys::made().expect("made");
    let written = deposits_vault(&[keys(1).remove(0), made.key().clone()], &backup);
    let machine = keys(1);
    let (deposit, signature) = deposited(&key(7), &backup, &DATA, &machine[0]);
    let typed = RecoveryKey::read(&paper, "office", &listed).expect("the words read");
    let opened = Vault::open(&written, typed.key.key()).expect("the recovery key opens it");
    let key = deposit
        .opened(&opened, &DATA, &signature, &public(&machine))
        .expect("it opens");
    assert_eq!(key.expose_secret(), &[7; DEPOSITED]);
    assert!(RecoveryKey::read(&paper, "elsewhere", &listed).is_err());
}

/// Verifies: REQ-BACKUP-19. Technique: state transition. Oracle:
/// decision 0057 ("leaving rotates what the leaver could read") and the
/// bound M10.16 states: after the pair is rotated in the act that removes
/// a holder of `full`, their copy of the vault from before opens no
/// deposit written after it and still opens one written before; the
/// vault after opens both, and the one who stays opens both.
#[test]
fn a_holder_removed_opens_deposits_from_before_the_rotation_and_none_from_after() {
    let (staying, leaving) = (keys(1), keys(1));
    let before = BackupKeys::made().expect("made");
    let old = deposits_vault(&[staying[0].clone(), leaving[0].clone()], &before);
    let machine = keys(1);
    let signers = public(&machine);
    let (earlier, earlier_signature) = deposited(&key(1), &before, &DATA, &machine[0]);
    // The removal: the vault sealed anew for those who stay, and the
    // pair rotated in the same act.
    let after = before.rotated().expect("rotated");
    let mut new = Vault::open(&old, &staying[0])
        .expect("opens")
        .rekeyed(&public(&staying))
        .expect("rekeyed");
    new.put_generated(ENTRY, &after.entry().expect("entry"))
        .expect("put");
    let new = new.written().expect("written");
    let (later, later_signature) = deposited(&key(2), &after, &DATA, &machine[0]);
    assert_ne!(earlier.recipient(), later.recipient());
    assert_eq!(
        after.fingerprints().expect("fingerprints"),
        [later.recipient().to_owned(), earlier.recipient().to_owned()]
    );
    // The leaver's copy from before.
    let copy = Vault::open(&old, &leaving[0]).expect("their copy opens");
    assert_eq!(
        earlier
            .opened(&copy, &DATA, &earlier_signature, &signers)
            .expect("from before")
            .expose_secret(),
        &[1; DEPOSITED]
    );
    assert!(matches!(
        later.opened(&copy, &DATA, &later_signature, &signers),
        Err(Refused::Foreign { recipient }) if recipient == later.recipient()
    ));
    assert!(matches!(
        Vault::open(&new, &leaving[0]),
        Err(Error::Recipient { .. })
    ));
    // The vault after, for the one who stays: both.
    let kept = Vault::open(&new, &staying[0]).expect("opens");
    for (deposit, signature, byte) in [
        (&earlier, &earlier_signature, 1),
        (&later, &later_signature, 2),
    ] {
        assert_eq!(
            deposit
                .opened(&kept, &DATA, signature, &signers)
                .expect("opens")
                .expose_secret(),
            &[byte; DEPOSITED]
        );
    }
}

/// One who left, for the open record's tests.
fn left(subject: crate::departure::Subject) -> crate::departure::Open {
    crate::departure::Open {
        subject,
        since: 60,
        leaver: crate::departure::Leaver {
            fingerprint: "SHA256:bea".to_owned(),
            name: "bea".to_owned(),
        },
    }
}

/// Verifies: REQ-VAULT-176. Technique: state transition of the open
/// record through every act on the vault. Oracle: decision 0057 --
/// an entry is done once the vault keeps no value the one who left
/// could read, and a compartment, a machine or a device only once what
/// the machines say proves it.
#[test]
fn what_a_departure_left_open_goes_only_once_it_is_done() {
    use crate::compartment::{Body, Compartment};
    use crate::departure::Subject;
    use crate::generation::Generation;
    let admins = keys(2);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    for name in ["isp", "wlan", "uplink"] {
        vault.put(name, &secret("old")).expect("put");
    }
    vault
        .put_generated("stale_key", &secret("old"))
        .expect("put");
    vault
        .put_made("shop-key", &secret("one"), 10)
        .expect("made");
    let gw = Compartment::machine("gw").expect("a machine's");
    let mut body = Body::default();
    body.put("passphrase", b"p").expect("put");
    vault.keep(&gw, &body).expect("kept");
    let entry = |name: &str| Subject::Entry {
        name: name.to_owned(),
        through: Generation::FIRST,
    };
    let subjects = [
        entry("isp"),
        entry("wlan"),
        entry("uplink"),
        entry("stale_key"),
        entry("shop-key"),
        Subject::Compartment(gw.clone()),
        Subject::Machine("gw".to_owned()),
        Subject::Peer {
            network: "vpn".to_owned(),
            name: "phone".to_owned(),
        },
    ];
    for subject in &subjects {
        vault.left_open(left(subject.clone()));
    }
    // Kept through a write, in the clear for a reader that opens
    // nothing, and through a new key: the same values, the same open
    // things.
    let written = vault.written().expect("written");
    assert!(
        written.contains("\nopen peer vpn/phone 60 SHA256:bea bea\ncompartment "),
        "{written}"
    );
    let sealed = read(&written).expect("read");
    let open: Vec<&Subject> = sealed
        .left_open()
        .iter()
        .map(|open| &open.subject)
        .collect();
    assert_eq!(open.len(), subjects.len());
    let mut vault = Vault::open(&written, &admins[0])
        .expect("opens")
        .rekeyed(&public(&admins[..1]))
        .expect("rekeyed");
    assert_eq!(vault.open_things().iter().count(), subjects.len());
    let remaining = |vault: &Vault| -> Vec<String> {
        vault
            .open_things()
            .iter()
            .map(|open| open.subject.to_string())
            .collect()
    };
    // The same value put in again: nothing changed, open still. A value
    // put in anew: the entry is done.
    vault.put("isp", &secret("old")).expect("put");
    assert!(remaining(&vault).contains(&"isp".to_owned()));
    vault.put("isp", &secret("new")).expect("put");
    // An entry given another name keeps what was open of it.
    vault.rename("wlan", "office").expect("renamed");
    assert!(remaining(&vault).contains(&"office".to_owned()));
    assert!(!remaining(&vault).contains(&"wlan".to_owned()));
    // A person's entry taken out stays open -- the secret still holds
    // where it is used -- until its new value is written; one atomos
    // made goes with it.
    assert!(vault.remove("uplink"));
    assert!(remaining(&vault).contains(&"uplink".to_owned()));
    // Set again with the value read: open still -- the breaker of
    // taking it out and putting it back.
    vault.put("uplink", &secret("old")).expect("put");
    assert!(remaining(&vault).contains(&"uplink".to_owned()));
    assert!(vault.remove("uplink"));
    vault.put("uplink", &secret("new")).expect("put");
    assert!(!remaining(&vault).contains(&"uplink".to_owned()));
    assert!(vault.remove("stale_key"));
    assert!(!remaining(&vault).contains(&"stale_key".to_owned()));
    // Given its own name, nothing changes.
    vault.rename("office", "office").expect("the same name");
    vault.put("office", &secret("new")).expect("put");
    assert_eq!(
        remaining(&vault),
        ["shop-key", "machines/gw", "gw", "phone of vpn"],
        "what no entry's act touched stays"
    );
}

/// Verifies: REQ-VAULT-176. Technique: state transition of an entry a
/// person put in through its removal. Oracle: decision 0057 as the
/// coordinator ruled the review's decision 4 (a), 2026-12-31 -- taken
/// out, it holds still where it is used: out of sight, it stays sealed
/// through a write, a read in the clear and a new key, until its name
/// is set again; one atomos made goes.
#[test]
fn an_entry_a_person_took_out_stays_sealed_until_it_is_set_again() {
    let admins = keys(2);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    vault.put("wlan-office", &secret("read")).expect("put");
    vault
        .put_generated("made_key", &secret("made"))
        .expect("put");
    assert!(vault.remove("wlan-office"));
    assert!(vault.remove("made_key"));
    assert!(
        !vault.remove("wlan-office"),
        "out of sight: none to take out"
    );
    assert_eq!(vault.names().count(), 0);
    assert!(matches!(
        vault.get("wlan-office"),
        Err(Error::Missing { .. })
    ));
    let removed = |names: Vec<&str>| names.into_iter().map(str::to_owned).collect::<Vec<_>>();
    assert_eq!(
        removed(vault.removed().map(|(name, _)| name).collect()),
        ["wlan-office"]
    );
    let written = vault.written().expect("written");
    assert!(written.contains("\nwlan-office\t"), "{written}");
    assert!(written.contains("\tremoved\n"), "{written}");
    let sealed = read(&written).expect("read");
    assert_eq!(sealed.names().count(), 0);
    assert_eq!(
        removed(sealed.removed().map(|(name, _)| name).collect()),
        ["wlan-office"]
    );
    let mut vault = Vault::open(&written, &admins[0])
        .expect("opens")
        .rekeyed(&public(&admins[..1]))
        .expect("rekeyed");
    // Set again, it is held once more, out of the removed.
    vault.put("wlan-office", &secret("read")).expect("put");
    assert_eq!(
        vault.get("wlan-office").expect("held").expose_secret(),
        b"read"
    );
    assert_eq!(vault.removed().count(), 0);
    // A line of a person's that says something more after "removed" is
    // no vault.
    damaged_saying(
        &written.replace("\tremoved\n", "\tremoved more\n"),
        "says after its value",
    );
}

/// Verifies: REQ-VAULT-176. Technique: state transition of an entry a
/// person took out, forgotten as used nowhere any more. Oracle: the
/// coordinator's ruling of 2027-01-01 on interdiff5's decision 1 -- the
/// administrator's act ends the entry taken out and its open lines, and
/// nothing else -- never a held entry, never another entry's or a
/// machine's line -- and who closed each and when is signed and kept in
/// the record, through a write, a read in the clear and a new key.
#[test]
fn an_entry_taken_out_and_forgotten_goes_with_its_open_lines_alone() {
    use crate::departure::Subject;
    use crate::generation::Generation;
    let admins = keys(2);
    let ada = (&admins[0], "ada", 120);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    vault.put("wlan-office", &secret("read")).expect("put");
    vault.put("isp", &secret("line")).expect("put");
    let entry = |name: &str| Subject::Entry {
        name: name.to_owned(),
        through: Generation::FIRST,
    };
    for subject in [
        entry("wlan-office"),
        entry("isp"),
        Subject::Machine("gw".to_owned()),
    ] {
        vault.left_open(left(subject));
    }
    let forgotten = |vault: &mut Vault, name: &str| vault.forget(name, ada).expect("forgot");
    assert_eq!(forgotten(&mut vault, "wlan-office"), None, "held");
    assert_eq!(forgotten(&mut vault, "nothing"), None, "no such entry");
    assert!(vault.remove("wlan-office"));
    assert_eq!(forgotten(&mut vault, "isp"), None, "held");
    // A name no closed line can end with: nothing changes.
    assert!(
        vault
            .forget("wlan-office", (&admins[0], "a\tb", 120))
            .is_err()
    );
    assert_eq!(vault.removed().count(), 1);
    assert_eq!(forgotten(&mut vault, "wlan-office"), Some(1));
    assert_eq!(forgotten(&mut vault, "wlan-office"), None, "gone already");
    assert_eq!(vault.removed().count(), 0);
    let open: Vec<String> = vault
        .open_things()
        .iter()
        .map(|open| open.subject.to_string())
        .collect();
    assert_eq!(open, ["isp", "gw"]);
    let closings: Vec<_> = vault.open_things().closings().collect();
    assert_eq!(closings.len(), 1);
    let fingerprint = admins[0].public().expect("public").fingerprint();
    assert_eq!(closings[0].open, left(entry("wlan-office")));
    assert_eq!((closings[0].at, closings[0].by.name.as_str()), (120, "ada"));
    assert_eq!(closings[0].by.fingerprint, fingerprint);
    assert_eq!(vault.get("isp").expect("held").expose_secret(), b"line");
    let written = vault.written().expect("written");
    let line = format!("\nclosed entry wlan-office 1 60 SHA256:bea bea\t120 {fingerprint} ");
    assert!(written.contains(&line), "{written}");
    assert!(!written.contains("\nwlan-office\t"), "its value: {written}");
    // Read in the clear, and under a new key: the closing stays.
    let sealed = read(&written).expect("read");
    assert_eq!(sealed.left_open().closings().count(), 1);
    let rekeyed = Vault::open(&written, &admins[1])
        .expect("opens")
        .rekeyed(&public(&admins[1..]))
        .expect("rekeyed");
    assert_eq!(
        rekeyed.open_things().closings().collect::<Vec<_>>(),
        closings
    );
    // Changed after it was signed, or said by another key: no vault.
    let signed_by = format!("\t120 {fingerprint} ");
    for (from, to, says) in [
        ("\t120 ", "\t121 ", "over what it is said to be over"),
        (" ada\n", " bea\n", "over what it is said to be over"),
        (signed_by.as_str(), "\t120 SHA256:AAAA ", "another key's"),
        ("\t120 ", " 120 ", "it has no tab"),
    ] {
        damaged_saying(&written.replacen(from, to, 1), says);
    }
    // An open line after a closed one, or a closed one twice.
    let closed = written
        .lines()
        .find(|line| line.starts_with("closed "))
        .expect("the closed line");
    damaged_saying(
        &written.replace(
            closed,
            &format!("{closed}\nopen machine nas 60 SHA256:bea bea"),
        ),
        "comes after a closed one's",
    );
    damaged_saying(
        &written.replace(closed, &format!("{closed}\n{closed}")),
        "twice",
    );
}

/// Verifies: REQ-VAULT-176. Technique: state transition of the open
/// record of a workload's entry, a compartment, a machine and a device.
/// Oracle: decision 0057 -- an entry of overlapping generations is done
/// once the one read is retired; a compartment, kept again or taken
/// away, never by an act on the vault -- its machine runs on the
/// passphrase read and its pools keep their root until a new one is
/// proven (roadmap M19.40); and a machine or a device only by its own
/// line closed, never another departure's.
#[test]
fn what_a_departure_left_open_of_generations_and_machines_goes_by_its_own_act() {
    use crate::compartment::{Body, Compartment};
    use crate::departure::Subject;
    use crate::generation::{Built, Delivered, Generation};
    let admins = keys(1);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    vault
        .put_made("shop-key", &secret("one"), 10)
        .expect("made");
    let gw = Compartment::machine("gw").expect("a machine's");
    let mut body = Body::default();
    body.put("passphrase", b"p").expect("put");
    vault.keep(&gw, &body).expect("kept");
    let phone = Subject::Peer {
        network: "vpn".to_owned(),
        name: "phone".to_owned(),
    };
    for subject in [
        Subject::Entry {
            name: "shop-key".to_owned(),
            through: Generation::FIRST,
        },
        Subject::Compartment(gw.clone()),
        Subject::Machine("gw".to_owned()),
        phone.clone(),
    ] {
        vault.left_open(left(subject));
    }
    let remaining = |vault: &Vault| -> Vec<String> {
        vault
            .open_things()
            .iter()
            .map(|open| open.subject.to_string())
            .collect()
    };
    // A generation staged leaves the one read active: open still; once
    // it is retired, done.
    vault.stage("shop-key", &secret("two"), 20).expect("staged");
    assert!(remaining(&vault).contains(&"shop-key".to_owned()));
    let held = |vault: &Vault| {
        let sealed = read(&vault.written().expect("written")).expect("read");
        Delivered::of([sealed.generations("shop-key").as_ref().map(Built::of)])
    };
    let staged = held(&vault);
    vault.activate("shop-key", &staged, 30).expect("phase 2");
    assert!(remaining(&vault).contains(&"shop-key".to_owned()));
    let active = held(&vault);
    vault.retire("shop-key", &active).expect("phase 3");
    assert!(!remaining(&vault).contains(&"shop-key".to_owned()));
    // A compartment kept with what it held -- the next build, its
    // passphrase unchanged -- open still; taken away, open still.
    let compartment = |vault: &Vault| {
        vault
            .open_things()
            .iter()
            .any(|open| matches!(open.subject, Subject::Compartment(_)))
    };
    vault.keep(&gw, &body).expect("kept again");
    assert!(compartment(&vault));
    vault.keep(&gw, &Body::default()).expect("taken away");
    assert!(compartment(&vault));
    assert_eq!(
        remaining(&vault),
        ["machines/gw", "gw", "phone of vpn"],
        "each stays until what the machines say proves it done"
    );
    assert!(vault.close(&left(Subject::Compartment(gw.clone()))));
    // That line alone, never another departure's of the same subject.
    let machine = left(Subject::Machine("gw".to_owned()));
    let later = crate::departure::Open {
        since: 120,
        ..machine.clone()
    };
    vault.left_open(later.clone());
    assert!(vault.close(&machine));
    assert!(!vault.close(&machine));
    assert!(remaining(&vault).contains(&"gw".to_owned()));
    assert!(vault.close(&later));
    assert!(vault.close(&left(phone)));
    assert!(vault.open_things().is_empty());
    let written = vault.written().expect("written");
    assert!(!written.contains("\nopen "), "{written}");
}

/// Technique: partition of where an open line stands. Oracle: the
/// format -- after the entries, before the compartments, each once, and
/// under the seal like every line.
#[test]
fn an_open_line_out_of_its_place_twice_or_taken_out_is_no_vault() {
    let admins = keys(1);
    let mut vault = Vault::create(&public(&admins)).expect("made");
    vault.put("isp", &secret("line")).expect("put");
    vault.left_open(left(crate::departure::Subject::Machine("gw".to_owned())));
    let written = vault.written().expect("written");
    let open = "open machine gw 60 SHA256:bea bea\n";
    assert!(written.contains(open), "{written}");
    let without = written.replace(open, "");
    assert!(matches!(
        Vault::open(&without, &admins[0]),
        Err(Error::Unsealed)
    ));
    let twice = written.replace(open, &format!("{open}{open}"));
    damaged_saying(&twice, "is in it twice");
    let (recipient, seal) = recipient_and_seal();
    damaged_saying(
        &format!("{MAGIC}\n{recipient}\n{open}isp\tAAAA\n{seal}\n"),
        "the open and the closed things come after the entries",
    );
    damaged_saying(
        &format!("{MAGIC}\n{recipient}\nopen machine gw\n{seal}\n"),
        "is not an open thing's",
    );
}

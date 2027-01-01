// SPDX-License-Identifier: Apache-2.0

//! The register's readers -- an act, an entry, a checkpoint -- strict and
//! bounded: every form written reads back as it was written, every line
//! that is not in its one writing is refused at its number, and no input
//! makes a reader fail otherwise (the afl targets are
//! `fuzz/targets/read_register_*.rs`, and `read_statement.rs` for the one
//! form an act is a statement of).

mod common;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_brake::class::Class;
use atomos_brake::limits::{Scope as Counted, Window};
use atomos_register::act::{self, Act, ActId, Admission, Body, Kind, Person, Rights, Role};
use atomos_register::brake::{Alarm, Over};
use atomos_register::checkpoint;
use atomos_register::device::{self, Device, Endorsement};
use atomos_register::entry::{self, Entry};
use atomos_register::identity::{Id, Subject};
use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};
use proptest::prelude::*;

use common::{PROJECT, key, public, seeded, signed};

/// What an act that is no signed statement of the one form is refused as,
/// before the form's own reason.
const FORM: &str = "the act is no signed statement of the one form";

/// The refusal of an act whose line `line` is not the form's, for `why`.
fn form(line: usize, why: &str) -> String {
    format!("{FORM}: line {line} of the statement is not what its form writes there: {why}")
}

/// Why a field's value `key` holds is none of the form's.
fn no_value(key: &str) -> String {
    format!(
        "the value of {key} is none a statement holds: printable ASCII, no space at either end, \
         one byte to {}",
        atomos_statement::LONGEST_VALUE
    )
}

/// Why `key` is no field's key of the form.
fn no_key(key: &str) -> String {
    format!(
        "{key:?} is no field's key: lower-case letters, digits and `-`, beginning with a letter, \
         32 bytes at most, and neither `namespace` nor `signature`"
    )
}

/// An admission of every field there is.
fn admission() -> Admission {
    Admission {
        identity: vec![0, 1, 2, 3, 250],
        name: Some("laptop-1".to_owned()),
        site: Some("berlin".to_owned()),
        class: Some("laptops".to_owned()),
        owner: Some(public(&key())),
        role: Role::Endpoint,
        checkpoint: None,
        device: None,
        keys: vec![[1; 32], [2; 32]],
    }
}

/// Rights of every scope there is.
fn rights() -> Rights {
    Grants::new(vec![
        Grant {
            right: Right::Enrol,
            scope: Scope::Machines(BTreeSet::from(["gw".to_owned(), "nas".to_owned()])),
        },
        Grant {
            right: Right::Lock,
            scope: Scope::Sites(BTreeSet::from(["berlin".to_owned()])),
        },
        Grant {
            right: Right::Rollout,
            scope: Scope::Project,
        },
    ])
    .expect("grants")
    .into()
}

/// A foreign device's admission, its fields the fewest there are.
fn foreign() -> Admission {
    Admission {
        identity: vec![9; 32],
        name: None,
        site: None,
        class: None,
        owner: None,
        role: Role::Infrastructure,
        checkpoint: None,
        device: None,
        keys: Vec::new(),
    }
}

/// An act of every field there is, for each kind.
fn every_kind() -> Vec<Act> {
    let admission = admission();
    let rights = rights();
    let about = Id([5; 32]);
    let make = |kind, subject, body| Act {
        project: PROJECT.to_owned(),
        kind,
        id: ActId([6; 32]),
        subject,
        about,
        body,
    };
    let mut acts = vec![
        make(
            Kind::Admit,
            Subject::Device,
            Body::Admission(admission.clone()),
        ),
        make(Kind::Admit, Subject::Foreign, Body::Admission(foreign())),
        make(
            Kind::Supersede,
            Subject::Guest,
            Body::Supersession {
                supersedes: Id([7; 32]),
                admission,
            },
        ),
        make(
            Kind::Grant,
            Subject::Administrator,
            Body::Grant {
                person: Person([8; 16]),
                key: public(&key()),
                seeded: seeded(),
                expires: "2027-12-25".parse().expect("a day"),
                rights: rights.clone(),
            },
        ),
        make(
            Kind::Scope,
            Subject::Administrator,
            Body::Scope(rights.clone()),
        ),
        make(
            Kind::Unknown("quarantine".to_owned()),
            Subject::Service,
            Body::Fields(vec![
                ("until".to_owned(), "the next audit".to_owned()),
                ("by".to_owned(), "x".to_owned()),
            ]),
        ),
        make(
            Kind::Unknown("note".to_owned()),
            Subject::Authority,
            Body::Fields(Vec::new()),
        ),
    ];
    for kind in [
        Kind::Lock,
        Kind::Unlock,
        Kind::Revoke,
        Kind::Lift,
        Kind::Wipe,
        Kind::Suspend,
        Kind::Release,
        Kind::Removal,
    ] {
        acts.push(make(kind, Subject::Plane, Body::Bare));
    }
    for kind in [Kind::Lock, Kind::Unlock] {
        acts.push(make(kind, Subject::Key, Body::Digest([0x70; 32])));
    }
    acts.push(make(
        Kind::Renewal,
        Subject::Administrator,
        Body::Renewal {
            replaces: Id([9; 32]),
            person: Person([8; 16]),
            key: public(&key()),
            seeded: seeded(),
            expires: "2028-02-29".parse().expect("a day"),
            rights,
        },
    ));
    acts.push(make(
        Kind::Recovery,
        Subject::Administrator,
        Body::Recovery(public(&key())),
    ));
    acts
}

#[test]
fn every_kind_of_act_reads_back_as_it_was_written_and_signed() {
    let signer = key();
    for act in every_kind() {
        let written = signed(act.clone(), &[&signer, &key()]);
        let text = written.text();
        let read = act::read(text.as_bytes())
            .unwrap_or_else(|error| panic!("{}: {}\n{text}", act.kind, atomos_error::said(&error)));
        assert_eq!(read.act(), &act);
        assert_eq!(read.text(), text);
        assert_eq!(read.signatures().len(), 2);
        let namespace = act.kind.namespace().expect("a namespace");
        assert_eq!(namespace.word(), format!("atomos-register/{}", act.kind));
        assert_eq!(read.statement().statement().namespace(), &namespace);
        assert_eq!(
            &read.act().statement().expect("a statement"),
            read.statement().statement()
        );
        let Some(atomos_vault::administrator::Schemed::Ed25519(first)) = read.signatures().first()
        else {
            panic!("a signature")
        };
        let bytes = act.statement().expect("a statement").bytes();
        first
            .verify(namespace.word(), &bytes)
            .expect("signed in its kind's namespace");
        // The namespace acts were signed in before the one form is no
        // longer theirs.
        assert!(
            first
                .verify(&format!("atomos-register-{}", act.kind), &bytes)
                .is_err()
        );
    }
}

#[test]
fn an_act_is_written_in_its_one_way() {
    let owner = public(&key());
    let act = Act {
        project: PROJECT.to_owned(),
        kind: Kind::Admit,
        id: ActId([0xab; 32]),
        subject: Subject::Device,
        about: Id([0xcd; 32]),
        body: Body::Admission(Admission {
            identity: b"ek".to_vec(),
            name: Some("laptop-1".to_owned()),
            site: None,
            class: Some("laptops".to_owned()),
            owner: Some(owner.clone()),
            role: Role::Endpoint,
            checkpoint: None,
            device: None,
            keys: vec![[0xef; 32]],
        }),
    };
    assert_eq!(
        act.statement().expect("a statement").text(),
        format!(
            "atomos-statement\nnamespace atomos-register/admit\nproject office\nid {}\nsubject \
             device {}\nidentity ZWs=\nname laptop-1\nclass laptops\nowner {owner}\nrole \
             endpoint\nkey {}\n",
            "ab".repeat(32),
            "cd".repeat(32),
            "ef".repeat(32)
        )
    );
}

#[test]
fn an_admission_made_in_setup_names_its_checkpoint_in_its_one_writing() {
    // Requirement: an admission atomos Setup makes names the register's
    // checkpoint it was made against, by its size and root (decision 0379
    // item 16), in one writing, which reads back as it was written.
    // Technique: equivalence classes of the line -- its one writing, a size
    // with a leading nought, a root in capitals or short, a word for a
    // size, a part missing or one more. Oracle: the act's statement and the
    // line number the reader names.
    let head = checkpoint::Head {
        size: 4,
        root: [0x0f; 32],
    };
    let act = Act {
        project: PROJECT.to_owned(),
        kind: Kind::Admit,
        id: ActId([0xab; 32]),
        subject: Subject::Device,
        about: Id([0xcd; 32]),
        body: Body::Admission(Admission {
            checkpoint: Some(head),
            ..admission()
        }),
    };
    let statement = act.statement().expect("a statement").text();
    assert!(
        statement.contains(&format!(
            "\nrole endpoint\ncheckpoint 4 {}\nkey {}\n",
            "0f".repeat(32),
            "01".repeat(32)
        )),
        "{statement}"
    );
    assert_eq!(head.to_string(), format!("4 {}", "0f".repeat(32)));
    let text = signed(act.clone(), &[&key()]).text();
    let read = act::read(text.as_bytes()).expect("its one writing");
    assert_eq!(read.act(), &act);
    assert_eq!(read.text(), text);
    let root = "0f".repeat(32);
    let expected = "line 12 of the act is not the register's checkpoint it was made against, \
                    `checkpoint <size> <64 hexadecimal digits>`";
    for line in [
        format!("checkpoint 04 {root}"),
        format!("checkpoint 0 {root}"),
        format!("checkpoint 4 {}", root.to_uppercase()),
        format!("checkpoint 4 {}", &root[..62]),
        format!("checkpoint four {root}"),
        format!("checkpoint -4 {root}"),
        format!("checkpoint 18446744073709551616 {root}"),
        "checkpoint 4".to_owned(),
        format!("checkpoint {root}"),
        format!("checkpoint 4 {root} 5"),
    ] {
        let refused = act::read(with_line(&text, 12, &line).as_bytes()).expect_err(&line);
        assert_eq!(atomos_error::said(&refused), expected, "{line}");
    }
    // A value that begins with a space is none the form holds: refused by
    // its reader at the same line, before the act's.
    let spaced = format!("checkpoint  4 {root}");
    let refused = act::read(with_line(&text, 12, &spaced).as_bytes()).expect_err(&spaced);
    assert_eq!(
        atomos_error::said(&refused),
        form(12, &no_value("checkpoint"))
    );
    // The largest size there is reads in its one writing.
    let largest = format!("checkpoint {} {root}", u64::MAX);
    let read = act::read(with_line(&text, 12, &largest).as_bytes()).expect("the largest size");
    let Body::Admission(admitted) = &read.act().body else {
        panic!("an admission");
    };
    assert_eq!(admitted.checkpoint.map(|head| head.size), Some(u64::MAX));
}

/// The device's part of an admission made in Setup, of every line there
/// is.
fn device() -> Device {
    Device {
        machine: [0x11; 16],
        endorsement: Endorsement::Certified(vec![vec![1, 2, 3], vec![4, 5]]),
        handle: 0x8100_0001,
        storage: vec![6; 3],
        attestation: vec![7; 3],
        under: Id([8; 32]),
        escrow: [9; 32],
        unlock: [10; 32],
        quote: vec![11; 3],
        signature: vec![12; 3],
    }
}

/// An admission of `device` made in Setup.
fn made_in_setup(device: Device) -> Act {
    Act {
        project: PROJECT.to_owned(),
        kind: Kind::Admit,
        id: ActId([0xab; 32]),
        subject: Subject::Device,
        about: Id([0xcd; 32]),
        body: Body::Admission(Admission {
            checkpoint: Some(checkpoint::Head {
                size: 4,
                root: [0x0f; 32],
            }),
            device: Some(device),
            // No owner, whose key would be drawn anew each time: two acts
            // made so differ only where their devices do.
            owner: None,
            ..admission()
        }),
    }
}

#[test]
fn an_admission_made_in_setup_carries_its_device_and_a_quote_over_every_other_line() {
    // Requirement: the admission act carries the machine ID whole, the
    // endorsement key's certificate and chain or its acknowledgement, the
    // storage root key's public area and handle, the attestation key's
    // public area, the administrator's list entry, the escrow's digest and
    // the unlock key's fingerprint, and Setup's quote with qualifyingData =
    // the digest of those fields (roadmap M8.14). Technique: the one
    // writing read back; each line changed in turn. Oracle: M8.14's
    // fields, and the digest of the statement without the quote's lines.
    let act = made_in_setup(device());
    let statement = act.statement().expect("a statement").text();
    let tail = format!(
        "\nrole endpoint\ncheckpoint 4 {}\nmachine-id {}\nendorsement certified\ncertificate \
         AQID\ncertificate BAU=\nsrk 81000001 BgYG\nlak BwcH\nunder {}\nescrow {}\nunlock \
         {}\nkey {}\nkey {}\nquote CwsL\nquote-signature DAwM\n",
        "0f".repeat(32),
        "11".repeat(16),
        "08".repeat(32),
        "09".repeat(32),
        "0a".repeat(32),
        "01".repeat(32),
        "02".repeat(32),
    );
    assert!(statement.ends_with(&tail), "{statement}");
    let text = signed(act.clone(), &[&key()]).text();
    let read = act::read(text.as_bytes()).expect("its one writing");
    assert_eq!(read.act(), &act);
    // The quote is over every line but its own two.
    let unquoted = statement.replace("quote CwsL\nquote-signature DAwM\n", "");
    let quoted = act.quoted().expect("a digest");
    assert_eq!(
        quoted,
        atomos_cryptography::digest::framed(act::QUOTED, &[unquoted.as_bytes()])
    );
    let requoted = made_in_setup(Device {
        quote: vec![1],
        signature: vec![2],
        ..device()
    });
    assert_eq!(
        requoted.quoted().expect("a digest"),
        quoted,
        "the quote covers not itself"
    );
    let changed: Vec<Act> = vec![
        made_in_setup(Device {
            machine: [0x12; 16],
            ..device()
        }),
        made_in_setup(Device {
            endorsement: Endorsement::Unverified,
            ..device()
        }),
        made_in_setup(Device {
            handle: 0x8100_0002,
            ..device()
        }),
        made_in_setup(Device {
            attestation: vec![7; 4],
            ..device()
        }),
        made_in_setup(Device {
            under: Id([1; 32]),
            ..device()
        }),
        made_in_setup(Device {
            escrow: [1; 32],
            ..device()
        }),
        made_in_setup(Device {
            unlock: [1; 32],
            ..device()
        }),
        Act {
            id: ActId([1; 32]),
            ..act.clone()
        },
    ];
    for other in &changed {
        let statement = other.statement().expect("a statement").text();
        assert_ne!(other.quoted().expect("a digest"), quoted, "{statement}");
        let text = signed(other.clone(), &[&key()]).text();
        assert_eq!(act::read(text.as_bytes()).expect("reads").act(), other);
    }
    // An act without a device's part, which nothing quotes: the digest of
    // its whole statement.
    for other in [&every_kind()[0], &every_kind()[3]] {
        let whole = other.statement().expect("a statement").bytes();
        assert_eq!(
            other.quoted().expect("a digest"),
            atomos_cryptography::digest::framed(act::QUOTED, &[whole.as_slice()])
        );
    }
}

#[test]
fn a_device_s_part_without_the_checkpoint_it_was_made_against_is_refused() {
    // Technique: a part left out; oracle: decision 0379 item 16 -- an
    // admission made in Setup is bound to the register's state it was made
    // against, so its device's part is refused where the checkpoint was to
    // be, and the act is never signed.
    let act = made_in_setup(device());
    let unbound = Act {
        body: Body::Admission(Admission {
            checkpoint: None,
            device: Some(device()),
            ..admission()
        }),
        ..act.clone()
    };
    let text = signed(unbound, &[&key()]).text();
    assert!(!text.contains("\ncheckpoint "), "{text}");
    let machine_id = text
        .lines()
        .position(|line| line.starts_with("machine-id "))
        .expect("its device's part")
        + 1;
    assert_eq!(
        atomos_error::said(&act::read(text.as_bytes()).expect_err("unbound")),
        format!(
            "line {machine_id} of the act is not the register's checkpoint it was made against, \
             `checkpoint <size> <64 hexadecimal digits>`"
        )
    );
}

#[test]
fn a_device_s_line_not_in_its_one_writing_is_refused_at_its_number() {
    let text = signed(made_in_setup(device()), &[&key()]).text();
    let at = |prefix: &str| {
        text.lines()
            .position(|line| line.starts_with(prefix))
            .expect(prefix)
            + 1
    };
    let digits = |byte: &str, count: usize| byte.repeat(count);
    let cases: Vec<(String, &str)> = vec![
        (
            with_line(
                &text,
                at("machine-id"),
                &format!("machine-id {}", digits("1", 31)),
            ),
            "the machine's ID, `machine-id <32 hexadecimal digits>`",
        ),
        (
            with_line(&text, at("endorsement"), "endorsement maybe"),
            "how its endorsement key was read, `endorsement certified` or `endorsement \
             unverified`",
        ),
        (
            with_line(&text, at("srk"), "srk 8100001 BgYG"),
            "its storage root key, `srk <8 hexadecimal digits> <base64>`",
        ),
        (
            with_line(&text, at("srk"), "srk 8100000A BgYG"),
            "its storage root key, `srk <8 hexadecimal digits> <base64>`",
        ),
        (
            with_line(&text, at("lak"), "lak BwcH="),
            "its attestation key, `lak <base64>`",
        ),
        (
            with_line(&text, at("under"), "under me"),
            "the administrator's key it is signed under, `under <64 hexadecimal digits>`",
        ),
        (
            with_line(&text, at("escrow"), "escrow 09"),
            "its escrow's digest, `escrow <64 hexadecimal digits>`",
        ),
        (
            with_line(&text, at("unlock"), ""),
            "its unlock key's fingerprint, `unlock <64 hexadecimal digits>`",
        ),
        (
            with_line(&text, at("quote "), ""),
            "Setup's quote, `quote <base64>`",
        ),
        (
            with_line(&text, at("quote-signature"), "quote-signature DAwM="),
            "its signature, `quote-signature <base64>`",
        ),
    ];
    for (changed, expected) in cases {
        let refused = act::read(changed.as_bytes()).expect_err(expected);
        let said = atomos_error::said(&refused);
        assert!(
            said.ends_with(&format!("is not {expected}")),
            "{said}\n{changed}"
        );
    }
    // A line with no value: none the form holds, refused by its reader at
    // the same line.
    let empty = with_line(&text, at("quote-signature"), "quote-signature ");
    assert_eq!(
        atomos_error::said(&act::read(empty.as_bytes()).expect_err("no value")),
        form(at("quote-signature"), &no_value("quote-signature"))
    );
}

#[test]
fn an_endorsement_key_s_chain_is_one_to_four_certificates_each_within_a_part() {
    // Technique: boundary values of the chain's length and of a
    // certificate's size; a certificate where the key was read unverified.
    // Oracle: the line the reader names.
    let text = signed(made_in_setup(device()), &[&key()]).text();
    let at = |prefix: &str| {
        text.lines()
            .position(|line| line.starts_with(prefix))
            .expect(prefix)
            + 1
    };
    // Certified with no certificate, and with five.
    let none = with_line(&text, at("certificate BAU="), "");
    let none = with_line(&none, at("certificate AQID"), "");
    let refused = atomos_error::said(&act::read(none.as_bytes()).expect_err("none"));
    assert_eq!(
        refused,
        format!(
            "line {} of the act is not a certificate of its endorsement key's chain, \
             `certificate <base64>`, one to four",
            at("certificate AQID")
        )
    );
    let five = made_in_setup(Device {
        endorsement: Endorsement::Certified(vec![vec![1]; device::CHAIN + 1]),
        ..device()
    });
    let text = signed(five, &[&key()]).text();
    let fifth = text
        .lines()
        .enumerate()
        .filter(|(_, line)| line.starts_with("certificate "))
        .nth(4)
        .map(|(index, _)| index + 1)
        .expect("a fifth certificate");
    assert_eq!(
        atomos_error::said(&act::read(text.as_bytes()).expect_err("five certificates")),
        format!(
            "line {fifth} of the act is not a certificate of its endorsement key's chain, \
             `certificate <base64>`, one to four"
        )
    );
    // A certificate of the most bytes a part is, and one byte more.
    let part = |bytes: usize| {
        let text = signed(
            made_in_setup(Device {
                endorsement: Endorsement::Certified(vec![vec![1; bytes]]),
                ..device()
            }),
            &[&key()],
        )
        .text();
        act::read(text.as_bytes()).map(|_| ())
    };
    part(device::PART).expect("the largest part");
    assert!(
        atomos_error::said(&part(device::PART + 1).expect_err("past the largest part"))
            .ends_with("is not a certificate of its endorsement key's chain, `certificate <base64>`, one to four"),
    );
    // Unverified, with a certificate after it: no line an act writes there.
    let unverified = signed(
        made_in_setup(Device {
            endorsement: Endorsement::Unverified,
            ..device()
        }),
        &[&key()],
    )
    .text();
    act::read(unverified.as_bytes()).expect("unverified, acknowledged");
    let extra = unverified.replacen(
        "endorsement unverified\n",
        "endorsement unverified\ncertificate AQID\n",
        1,
    );
    let certificate = extra
        .lines()
        .position(|line| line == "certificate AQID")
        .expect("the certificate")
        + 1;
    assert_eq!(
        atomos_error::said(
            &act::read(extra.as_bytes()).expect_err("a certificate of an unverified key")
        ),
        format!(
            "line {certificate} of the act is not its storage root key, `srk <8 hexadecimal \
             digits> <base64>`"
        )
    );
}

#[test]
fn signatures_wrapped_otherwise_than_an_act_writes_them_are_refused() {
    let text = signed(every_kind()[1].clone(), &[&key()]).text();
    let armour = text
        .find("-----BEGIN SSH SIGNATURE-----\n")
        .expect("an armour")
        + 30;
    // The armour's first line broken after 35 characters; an empty line
    // after it.
    for (at, inserted) in [(armour + 35, "\n"), (armour + 71, "\n")] {
        let mut rewrapped = text.clone();
        rewrapped.insert_str(at, inserted);
        let refused = act::read(rewrapped.as_bytes()).expect_err("rewrapped");
        assert!(
            matches!(&refused, act::Error::Form(atomos_statement::Error::Written)),
            "{refused:?}"
        );
        assert_eq!(
            atomos_error::said(&refused),
            format!("{FORM}: the statement's signatures are not written in their one way")
        );
    }
}

/// A valid act's text with its line `number` (from one) replaced by
/// `line`, or taken out where `line` is empty.
fn with_line(text: &str, number: usize, line: &str) -> String {
    let mut lines: Vec<&str> = text.lines().collect();
    if line.is_empty() {
        lines.remove(number - 1);
    } else {
        lines[number - 1] = line;
    }
    lines.join("\n") + "\n"
}

#[test]
fn a_line_not_in_its_one_writing_is_refused_at_its_number() {
    let signer = key();
    let acts = every_kind();
    let admit = signed(acts[0].clone(), &[&signer]).text();
    let id = "id ".to_owned() + &"ab".repeat(32);
    // The form's first line and its namespace's are its reader's: an act
    // of the form before it, its kind on a line of its own, is none.
    let first = format!("{FORM}: line 1 of the statement is not what its form writes there");
    let kind = format!("{FORM}: line 2 of the statement is not what its form writes there");
    let namespace = form(
        2,
        "\"atomos-register/Admit\" is no namespace: a ledger's name, `/` and a kind, each \
         lower-case letters, digits and `-` (a kind `.` too), beginning with a letter, 64 bytes \
         at most",
    );
    let identity = form(6, &no_value("identity"));
    let class = form(9, &no_value("class"));
    let cases: Vec<(String, &str)> = vec![
        (with_line(&admit, 1, "atomos-statements"), first.as_str()),
        (with_line(&admit, 1, "atomos-register-act"), first.as_str()),
        (with_line(&admit, 2, "kind admit"), kind.as_str()),
        (
            with_line(&admit, 2, "namespace atomos-register/Admit"),
            namespace.as_str(),
        ),
        // Another kind's namespace over an admission's fields: the lock
        // ends where the admission's fields begin.
        (
            with_line(&admit, 2, "namespace atomos-register/lock"),
            "line 6 of the act is not the act's end, where its signatures follow",
        ),
        (
            with_line(&admit, 3, "project Office"),
            "line 3 of the act is not the project's name, `project <name>`",
        ),
        (
            with_line(&admit, 3, "project -office"),
            "line 3 of the act is not the project's name, `project <name>`",
        ),
        (
            with_line(&admit, 4, &id[..60]),
            "line 4 of the act is not its id, `id <64 hexadecimal digits>`",
        ),
        (
            with_line(&admit, 5, &format!("subject person {}", "ab".repeat(32))),
            "line 5 of the act is not its subject, `subject <kind> <64 hexadecimal digits>`",
        ),
        (
            with_line(&admit, 5, "subject device"),
            "line 5 of the act is not its subject, `subject <kind> <64 hexadecimal digits>`",
        ),
        (
            with_line(&admit, 6, "identity AAECA/o"),
            "line 6 of the act is not the subject's public identity, `identity <base64>`",
        ),
        (with_line(&admit, 6, "identity "), identity.as_str()),
        (
            with_line(&admit, 7, "name Laptop"),
            "line 7 of the act is not its name, `name <name>`",
        ),
        (
            with_line(&admit, 8, "site berlin hamburg"),
            "line 8 of the act is not its site, `site <name>`",
        ),
        (with_line(&admit, 9, "class "), class.as_str()),
        (
            with_line(&admit, 9, "class Laptops"),
            "line 9 of the act is not its class, `class <name>`",
        ),
        (
            with_line(&admit, 10, "owner ssh-ed25519 AAAA"),
            "line 10 of the act is not its owner's key, `owner ssh-ed25519 <base64>`",
        ),
        (
            with_line(&admit, 11, "role server"),
            "line 11 of the act is not what it serves, `role infrastructure` or `role endpoint`",
        ),
        (
            with_line(&admit, 13, &format!("key {}", "01".repeat(32))),
            "line 13 of the act is not a key bound to it, `key <64 hexadecimal digits>`, none twice",
        ),
        (
            with_line(&admit, 12, &format!("key {}", "0".repeat(64))[..60]),
            "line 12 of the act is not a key bound to it, `key <64 hexadecimal digits>`, none twice",
        ),
        (
            with_line(&admit, 11, ""),
            "line 11 of the act is not what it serves, `role infrastructure` or `role endpoint`",
        ),
    ];
    for (text, expected) in cases {
        let refused = act::read(text.as_bytes()).expect_err(expected);
        assert_eq!(atomos_error::said(&refused), expected, "{text}");
    }
}

#[test]
fn a_grant_s_expiry_a_renewal_s_and_a_recovery_act_s_lines_are_refused_at_their_number() {
    let signer = key();
    let acts = every_kind();
    let grant = signed(acts[3].clone(), &[&signer]).text();
    let renewal = signed(acts[acts.len() - 2].clone(), &[&signer]).text();
    let recovery = signed(acts[acts.len() - 1].clone(), &[&signer]).text();
    let cases: Vec<(String, &str)> = vec![
        (
            with_line(&grant, 8, "signing AAAA"),
            "line 8 of the act is not the composite signing key, `signing <base64 SubjectPublicKeyInfo>`",
        ),
        (
            with_line(&grant, 9, "recipient AAAA"),
            "line 9 of the act is not the HPKE recipient key, `recipient <base64>`",
        ),
        (
            with_line(&grant, 10, "login ssh-rsa AAAA"),
            "line 10 of the act is not the SSH login key, `login ssh-ed25519 <base64>`",
        ),
        (
            with_line(&grant, 11, "expires 2027-02-30"),
            "line 11 of the act is not the day the key expires on, `expires <YYYY-MM-DD>`",
        ),
        (
            with_line(&grant, 11, "expires 27-12-25"),
            "line 11 of the act is not the day the key expires on, `expires <YYYY-MM-DD>`",
        ),
        (
            with_line(&renewal, 6, "replaces 09"),
            "line 6 of the act is not the key it replaces, `replaces <64 hexadecimal digits>`",
        ),
        (
            with_line(&renewal, 7, "person 08"),
            "line 7 of the act is not the person, `person <32 hexadecimal digits>`",
        ),
        (
            with_line(&recovery, 6, "key ssh-rsa AAAA"),
            "line 6 of the act is not the recovery key, `key ssh-ed25519 <base64>`",
        ),
    ];
    for (text, expected) in cases {
        let refused = act::read(text.as_bytes()).expect_err(expected);
        assert_eq!(atomos_error::said(&refused), expected, "{text}");
    }
}

#[test]
fn a_grant_s_a_supersession_s_and_an_unknown_kind_s_lines_are_refused_at_their_number() {
    let signer = key();
    let acts = every_kind();
    let grant = signed(acts[3].clone(), &[&signer]).text();
    let unknown = signed(acts[5].clone(), &[&signer]).text();
    let supersede = signed(acts[2].clone(), &[&signer]).text();
    let capital = form(6, &no_key("Until"));
    let spaced = form(6, &no_value("until"));
    let lonely = form(6, &no_key("until"));
    let cases: Vec<(String, &str)> = vec![
        (
            with_line(&supersede, 6, "supersedes 7"),
            "line 6 of the act is not the identity it replaces, `supersedes <64 hexadecimal digits>`",
        ),
        (
            with_line(&grant, 6, "person 08"),
            "line 6 of the act is not the person, `person <32 hexadecimal digits>`",
        ),
        (
            with_line(&grant, 7, "key ssh-rsa AAAA"),
            "line 7 of the act is not the administrator's key, `key ssh-ed25519 <base64>`",
        ),
        (
            with_line(&grant, 12, "right enrol machines nas gw"),
            "line 12 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        (
            with_line(&grant, 12, "right enrol machines"),
            "line 12 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        (
            with_line(&grant, 12, "right rollout rooms"),
            "line 12 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        (
            with_line(&grant, 12, "right full machines gw"),
            "line 12 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        (
            with_line(&grant, 12, "right Owner"),
            "line 12 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        (
            with_line(&with_line(&grant, 12, "right lock"), 13, "right enrol"),
            "line 12 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        (
            with_line(&with_line(&with_line(&grant, 12, ""), 12, ""), 12, ""),
            "line 12 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        // An unknown kind's lines are fields of the form first: what its
        // reader refuses is refused at the same line.
        (
            with_line(&unknown, 6, "Until the next audit"),
            capital.as_str(),
        ),
        (
            with_line(&unknown, 6, "until  the next audit"),
            spaced.as_str(),
        ),
        (with_line(&unknown, 6, "until"), lonely.as_str()),
    ];
    // `full` beside the rights it holds already.
    let beside = grant.replacen("right rollout\n", "right full\nright rollout\n", 1);
    // Fields that end without a line's end, and no signature after them:
    // nobody vouches for them, which the form's reader says before it
    // reads a line.
    let open = format!(
        "{}until the next audit",
        unknown.split("until").next().unwrap_or("")
    );
    let unsigned = format!("{FORM}: the statement carries no signature: nobody vouches for it");
    let cases: Vec<(String, &str)> = cases
        .into_iter()
        .chain([
            (beside, "line 12 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order"),
            (open, unsigned.as_str()),
        ])
        .collect();
    for (text, expected) in cases {
        let refused = act::read(text.as_bytes()).expect_err(expected);
        assert_eq!(atomos_error::said(&refused), expected, "{text}");
    }
}

#[test]
fn an_act_is_bounded_in_its_size_its_keys_its_fields_its_places_and_its_signatures() {
    let signer = key();
    let large = vec![b'a'; atomos_statement::LONGEST + 1];
    assert_eq!(
        atomos_error::said(&act::read(&large).expect_err("too large")),
        format!(
            "{FORM}: a statement of {} bytes is longer than the 65535 a ledger's entry holds",
            atomos_statement::LONGEST + 1
        )
    );
    let acts = every_kind();
    // What is no text: unsigned, refused as unsigned before a line of it is
    // read; signed, refused as no text once the signatures are held apart.
    assert_eq!(
        atomos_error::said(&act::read(&[0xff, 0xfe]).expect_err("no text")),
        format!("{FORM}: the statement carries no signature: nobody vouches for it")
    );
    let lock = signed(acts[7].clone(), &[&signer]).text();
    let signatures = &lock[lock.find("signature ed25519\n").expect("a signature")..];
    let no_text = [b"\xff\xfe\n".as_slice(), signatures.as_bytes()].concat();
    let refused = act::read(&no_text).expect_err("no text, signed");
    assert!(
        matches!(&refused, act::Error::Form(atomos_statement::Error::Text)),
        "{refused:?}"
    );
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "{FORM}: a statement is printable ASCII, a line each, every line ended by a newline"
        )
    );
    let refused_at = |act: Act, expected: &str| {
        let text = signed(act, &[&signer]).text();
        let refused = act::read(text.as_bytes()).expect_err(expected);
        assert_eq!(atomos_error::said(&refused), expected);
    };
    let admitted = |change: &dyn Fn(&mut Admission)| {
        let mut act = acts[1].clone();
        if let Body::Admission(admission) = &mut act.body {
            change(admission);
        }
        act
    };
    refused_at(
        admitted(&|admission| {
            admission.keys = (0..=act::KEYS)
                .map(|key| [u8::try_from(key).expect("a byte"); 32])
                .collect();
        }),
        "line 24 of the act is not a key bound to it, `key <64 hexadecimal digits>`, none twice",
    );
    refused_at(
        admitted(&|admission| admission.identity = vec![1; act::IDENTITY + 1]),
        "line 6 of the act is not the subject's public identity, `identity <base64>`",
    );
    let field = "of the act is not a field, `<key> <value>`, within the bounds of a kind this \
                 reader does not know";
    let mut many = acts[5].clone();
    many.body = Body::Fields(
        (0..=act::FIELDS)
            .map(|_| ("x".to_owned(), "y".to_owned()))
            .collect(),
    );
    refused_at(many, &format!("line 38 {field}"));
    let mut long = acts[5].clone();
    long.body = Body::Fields(vec![("x".to_owned(), "y".repeat(act::VALUE + 1))]);
    refused_at(long, &format!("line 6 {field}"));
    let places: BTreeSet<String> = (0..=act::PLACES)
        .map(|place| format!("m{place:03}"))
        .collect();
    let mut wide = acts[4].clone();
    wide.body = Body::Scope(
        Grants::new(vec![Grant {
            right: Right::Lock,
            scope: Scope::Machines(places),
        }])
        .expect("grants")
        .into(),
    );
    // The most places, each of the longest name: a right the form holds.
    let longest: BTreeSet<String> = (0..act::PLACES)
        .map(|place| format!("m{place:0>62}"))
        .collect();
    let mut widest = acts[4].clone();
    widest.body = Body::Scope(
        Grants::new(vec![Grant {
            right: Right::Lock,
            scope: Scope::Machines(longest),
        }])
        .expect("grants")
        .into(),
    );
    let text = signed(widest.clone(), &[&signer]).text();
    assert_eq!(
        act::read(text.as_bytes()).expect("the widest right").act(),
        &widest
    );
    refused_at(
        wide,
        "line 6 of the act is not a right, `right <right>` and `machines` or `sites` and their \
         names, one at least, each once and in the catalogue's order",
    );
}

#[test]
fn an_act_unsigned_or_signed_past_the_form_s_count_or_in_a_scheme_unknown_is_refused() {
    // Technique: boundary (none, one more than the form carries) and an
    // equivalence class (a scheme atomos does not know); oracle: the form's
    // refusals, before any signature is checked.
    let acts = every_kind();
    let bare = &acts[7];
    let unsigned = bare.statement().expect("a statement").text();
    let refused = act::read(unsigned.as_bytes()).expect_err("unsigned");
    assert!(
        matches!(
            &refused,
            act::Error::Form(atomos_statement::Error::Unsigned)
        ),
        "{refused:?}"
    );
    assert_eq!(
        atomos_error::said(&refused),
        format!("{FORM}: the statement carries no signature: nobody vouches for it")
    );
    let keys: Vec<_> = (0..=atomos_statement::SIGNATURES).map(|_| key()).collect();
    let many = signed(bare.clone(), &keys.iter().collect::<Vec<_>>()).text();
    assert_eq!(
        atomos_error::said(&act::read(many.as_bytes()).expect_err("nine")),
        format!("{FORM}: the statement carries 9 signatures, and a statement carries at most 8")
    );
    let broken = format!("{unsigned}signature rsa\n-----END SSH SIGNATURE-----\n");
    assert_eq!(
        atomos_error::said(&act::read(broken.as_bytes()).expect_err("a scheme")),
        format!(
            "{FORM}: the statement's signatures do not read: line 6 names a scheme of signing \
             atomos does not know"
        )
    );
}

#[test]
fn an_act_is_held_to_the_form_s_bounds_of_signatures_and_of_length() {
    // Requirement: an act is a signed statement of the one form, held to
    // its one pair of bounds -- at most `atomos_statement::SIGNATURES`
    // signatures, at most `atomos_statement::LONGEST` bytes -- before any
    // signature is checked or a line read (decision 0349 as amended by
    // onestatement). Technique: boundary values at each bound, the most and
    // one more; the length padded by an unknown kind's fields. Oracle: the
    // form's bounds, and the refusal the reader names.
    let bare = every_kind()[7].clone();
    let keys: Vec<_> = (0..=atomos_statement::SIGNATURES).map(|_| key()).collect();
    let keys: Vec<_> = keys.iter().collect();
    let most = signed(bare.clone(), &keys[..atomos_statement::SIGNATURES]).text();
    let read = act::read(most.as_bytes()).expect("the most signatures");
    assert_eq!(read.signatures().len(), atomos_statement::SIGNATURES);
    assert_eq!(read.act(), &bare);
    let more = signed(bare, &keys).text();
    let refused = act::read(more.as_bytes()).expect_err("one signature more");
    assert!(
        matches!(
            &refused,
            act::Error::Form(atomos_statement::Error::Many { count })
                if *count == atomos_statement::SIGNATURES + 1
        ),
        "{}",
        atomos_error::said(&refused)
    );
    // An unknown kind's act of fields `lengths` long, signed: its length
    // grows with them, and its signature's is fixed.
    let signer = key();
    let sized = |lengths: &[usize]| {
        let fields: Vec<(String, String)> = lengths
            .iter()
            .enumerate()
            .map(|(place, length)| (format!("f{place}"), "v".repeat(*length)))
            .collect();
        let act = Act {
            body: Body::Fields(fields),
            ..every_kind()[5].clone()
        };
        signed(act, &[&signer]).text()
    };
    let mut lengths: Vec<usize> = vec![8000; 8];
    let short = sized(&lengths).len();
    lengths.push(atomos_statement::LONGEST - short - "f8 \n".len());
    let longest = sized(&lengths);
    assert_eq!(longest.len(), atomos_statement::LONGEST);
    // The longest the form takes passes its bounds: what refuses it is the
    // act's own bound of an unknown kind's value, at its first field.
    let refused = act::read(longest.as_bytes()).expect_err("values past an unknown kind's");
    assert!(
        matches!(&refused, act::Error::Line { line: 6, .. }),
        "{}",
        atomos_error::said(&refused)
    );
    lengths[8] += 1;
    let long = sized(&lengths);
    let refused = act::read(long.as_bytes()).expect_err("one byte more");
    assert!(
        matches!(
            &refused,
            act::Error::Form(atomos_statement::Error::Long { length })
                if *length == atomos_statement::LONGEST + 1
        ),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn an_act_with_a_value_no_field_holds_is_never_signed() {
    // Technique: an equivalence class, a value no field of the form holds;
    // oracle: the form's grammar of a value, held where the act is written.
    let spaced = Act {
        project: " office".to_owned(),
        ..every_kind()[7].clone()
    };
    let unsigned = spaced.signed(&key()).expect_err("no field holds it");
    assert!(
        matches!(
            unsigned,
            atomos_statement::Unsigned::Form(atomos_statement::Malformed::Value { .. })
        ),
        "{unsigned:?}"
    );
    // A kind this reader does not know under a known kind's word, or a word
    // no name: what it would write reads back as another kind or none.
    for word in ["lock", "1hold", "hold.on"] {
        let crossed = Act {
            kind: Kind::Unknown(word.to_owned()),
            body: Body::Fields(Vec::new()),
            ..every_kind()[7].clone()
        };
        let unsigned = crossed.signed(&key()).expect_err(word);
        assert!(
            matches!(
                &unsigned,
                atomos_statement::Unsigned::Form(atomos_statement::Malformed::Namespace { namespace })
                    if *namespace == format!("atomos-register/{word}")
            ),
            "{unsigned:?}"
        );
    }
}

#[test]
fn a_name_validate_refuses_is_refused_in_an_act_at_its_line() {
    // Requirement: every name an act carries follows the one grammar every
    // name the operator gives follows, so that the register takes no name
    // `validate` refuses (archreview addendum R117-11). Technique:
    // equivalence classes of a name -- a digit first, a hyphen last -- in
    // each place an act carries one: its project, a machine's name, a
    // right's sites; a name of the grammar with a hyphen and a digit
    // within it beside them. Oracle: `atomos_dns::name::is_name`, and the
    // line the reader names.
    let acts = every_kind();
    let admit = signed(acts[0].clone(), &[&key()]).text();
    let grant = signed(acts[3].clone(), &[&key()]).text();
    let right = "a right, `right <right>` and `machines` or `sites` and their names, one at least, \
                 each once and in the catalogue's order";
    let cases: Vec<(String, &str, usize, &str)> = vec![
        (
            admit.replacen("\nproject office\n", "\nproject 1office\n", 1),
            "1office",
            3,
            "the project's name, `project <name>`",
        ),
        (
            admit.replacen("\nproject office\n", "\nproject office-\n", 1),
            "office-",
            3,
            "the project's name, `project <name>`",
        ),
        (
            admit.replacen("\nname laptop-1\n", "\nname laptop-\n", 1),
            "laptop-",
            7,
            "its name, `name <name>`",
        ),
        (
            grant.replacen(
                "\nright lock sites berlin\n",
                "\nright lock sites 1berlin\n",
                1,
            ),
            "1berlin",
            14,
            right,
        ),
    ];
    for (text, name, line, expected) in cases {
        assert!(
            !atomos_dns::name::is_name(name, atomos_brake::kept::NAME),
            "{name}"
        );
        let refused = act::read(text.as_bytes()).expect_err(name);
        assert!(
            matches!(&refused, act::Error::Line { line: at, .. } if *at == line),
            "{name}: {}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            atomos_error::said(&refused),
            format!("line {line} of the act is not {expected}"),
            "{name}"
        );
    }
    for text in [
        admit.replacen("\nproject office\n", "\nproject office-2\n", 1),
        grant.replacen(
            "\nright lock sites berlin\n",
            "\nright lock sites berlin-2\n",
            1,
        ),
    ] {
        act::read(text.as_bytes())
            .unwrap_or_else(|error| panic!("{}\n{text}", atomos_error::said(&error)));
    }
}

#[test]
fn a_statement_of_another_ledger_or_of_a_kind_that_is_no_name_is_no_act() {
    // Requirement: an act is a statement in the namespace of one of the
    // register's kinds, `atomos-register/<kind>`, its kind a name by the one
    // grammar. Technique: equivalence classes of the namespace -- another
    // ledger's, a kind the form's namespace takes and no name is (a `.`
    // within it, a hyphen last), a kind this reader does not know that is
    // a name -- each a statement of the form signed over a lock's fields.
    // Oracle: the act's namespace, and the refusal the reader names.
    let fields = every_kind()[7]
        .statement()
        .expect("a statement")
        .fields()
        .to_vec();
    let made = |ledger: &str, kind: &str| {
        let namespace = atomos_statement::Namespace::new(ledger, kind).expect("a namespace");
        let statement = atomos_statement::Statement::new(namespace, fields.clone());
        atomos_statement::Signed::made(statement, &key())
            .expect("signed")
            .text()
    };
    for (ledger, kind) in [
        ("atomos-project", "version"),
        ("atomos-update", "manifest"),
        ("atomos-registers", "lock"),
    ] {
        let refused = act::read(made(ledger, kind).as_bytes()).expect_err(kind);
        assert!(
            matches!(&refused, act::Error::Ledger { namespace }
                if *namespace == format!("{ledger}/{kind}")),
            "{refused:?}"
        );
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the statement's namespace {ledger}/{kind} is no act's, \
                 `atomos-register/<kind>`"
            )
        );
    }
    for kind in ["quarantine.hold", "x-", "hold-"] {
        assert_eq!(Kind::read(kind), None, "{kind}");
        let refused = act::read(made("atomos-register", kind).as_bytes()).expect_err(kind);
        assert!(
            matches!(&refused, act::Error::Line { line: 2, .. }),
            "{refused:?}"
        );
        assert_eq!(
            atomos_error::said(&refused),
            "line 2 of the act is not what it decides, `namespace atomos-register/<kind>`, its \
             kind a name"
        );
    }
    let read = act::read(made("atomos-register", "quarantine").as_bytes())
        .expect("a kind this reader does not know");
    assert_eq!(read.act().kind, Kind::Unknown("quarantine".to_owned()));
    assert_eq!(read.act().body, Body::Fields(Vec::new()));
}

#[test]
fn an_unknown_kind_s_values_and_fields_are_held_to_their_bounds() {
    // Requirement: a kind this reader does not know carries at most
    // `act::FIELDS` fields, each value at most `act::VALUE` bytes -- below
    // the form's own bound of a value. Technique: boundary values, the most
    // and one more. Oracle: the act's bounds, and the line the reader
    // names.
    let unknown = |fields: Vec<(String, String)>| Act {
        body: Body::Fields(fields),
        ..every_kind()[5].clone()
    };
    let field = "a field, `<key> <value>`, within the bounds of a kind this reader does not know";
    let longest = unknown(vec![("until".to_owned(), "v".repeat(act::VALUE))]);
    let text = signed(longest.clone(), &[&key()]).text();
    let read = act::read(text.as_bytes()).expect("the longest value");
    assert_eq!(read.act(), &longest);
    let longer = unknown(vec![("until".to_owned(), "v".repeat(act::VALUE + 1))]);
    let text = signed(longer, &[&key()]).text();
    let refused = act::read(text.as_bytes()).expect_err("one byte more");
    assert!(
        matches!(&refused, act::Error::Line { line: 6, .. }),
        "{refused:?}"
    );
    assert_eq!(
        atomos_error::said(&refused),
        format!("line 6 of the act is not {field}")
    );
    let most = unknown(
        (0..act::FIELDS)
            .map(|place| (format!("f{place}"), "v".to_owned()))
            .collect(),
    );
    let text = signed(most.clone(), &[&key()]).text();
    assert_eq!(
        act::read(text.as_bytes()).expect("the most fields").act(),
        &most
    );
    let more = unknown(
        (0..=act::FIELDS)
            .map(|place| (format!("f{place}"), "v".to_owned()))
            .collect(),
    );
    let text = signed(more, &[&key()]).text();
    assert_eq!(
        atomos_error::said(&act::read(text.as_bytes()).expect_err("one field more")),
        format!("line {} of the act is not {field}", 6 + act::FIELDS)
    );
}

/// Verifies: decision 0379. Technique: boundary. Oracle: specification.
///
/// A scope's `right` lines: as many as the bound -- a later catalogue's
/// rights beside the three this one writes -- read, and one more does not,
/// refused at the line past the bound.
#[test]
fn an_act_carries_right_lines_up_to_its_bound() {
    let scope = signed(every_kind()[4].clone(), &[&key()]).text();
    let many = |count: usize| {
        // Beside its own three.
        let lines = (3..count).fold(String::new(), |mut lines, right| {
            let _ = writeln!(lines, "right later-{right:02}");
            lines
        });
        scope.replacen("right rollout\n", &format!("right rollout\n{lines}"), 1)
    };
    let read = act::read(many(act::RIGHTS).as_bytes()).expect("as many as the bound");
    assert_eq!(
        read.act()
            .body
            .rights()
            .map(|rights| rights.unknown().count()),
        Some(act::RIGHTS - 3)
    );
    assert_eq!(
        atomos_error::said(&act::read(many(act::RIGHTS + 1).as_bytes()).expect_err("one more")),
        format!(
            "line {} of the act is not a right, `right <right>` and `machines` or `sites` and \
             their names, one at least, each once and in the catalogue's order",
            5 + act::RIGHTS + 1
        )
    );
}

#[test]
fn names_kinds_ids_and_persons_read_only_in_their_one_writing() {
    // A kind this reader does not know is a name by the one grammar every
    // name the operator gives follows (`atomos_dns::name::is_name`): a
    // letter first, no hyphen last, at most 63 bytes.
    let name = atomos_brake::kept::NAME;
    for word in ["quarantine", "gw-2", &"a".repeat(name)] {
        assert_eq!(
            Kind::read(word),
            Some(Kind::Unknown(word.to_owned())),
            "{word:?}"
        );
    }
    for no in [
        "",
        "-gw",
        "1gw",
        "gw-",
        "Gw",
        "Quarantine",
        "gw_2",
        "gw 2",
        "gw.2",
        &"a".repeat(name + 1),
    ] {
        assert_eq!(Kind::read(no), None, "{no:?}");
    }
    for kind in Kind::KNOWN {
        assert_eq!(Kind::read(kind.word()), Some(kind.clone()));
        assert_eq!(kind.to_string(), kind.word());
        assert_eq!(
            kind.namespace().expect("a namespace").word(),
            format!("atomos-register/{}", kind.word())
        );
    }
    let id = ActId([0x1f; 32]);
    assert_eq!(ActId::read(&id.to_string()), Some(id));
    assert_eq!(ActId::read("1f"), None);
    assert_ne!(ActId::new().expect("an id"), ActId::new().expect("an id"));
    let person = Person([0xa0; 16]);
    assert_eq!(Person::read(&person.to_string()), Some(person));
    for no in ["a0", &"A0".repeat(16), &"g0".repeat(16)] {
        assert_eq!(Person::read(no), None, "{no:?}");
    }
    assert_eq!(Role::Infrastructure.word(), "infrastructure");
    assert_eq!(Role::Endpoint.word(), "endpoint");
}

/// An entry of the act of every kind's first, with `alarms`.
fn entry(alarms: Vec<Alarm>) -> Entry {
    Entry {
        logged: 1_798_206_842_000,
        alarms,
        act: signed(every_kind()[7].clone(), &[&key()]),
    }
}

#[test]
fn an_entry_reads_back_as_its_writer_wrote_it() {
    let alarms = vec![
        Alarm {
            over: Over::Class(Class::DeviceLocks, Counted::Actor, Window::Hour),
            with: 6,
            limit: 5,
        },
        Alarm {
            over: Over::Class(Class::DeviceLocks, Counted::Project, Window::Day),
            with: 6,
            limit: 10,
        },
        Alarm {
            over: Over::InfrastructureLocks,
            with: 2,
            limit: 1,
        },
    ];
    let written = entry(alarms.clone());
    let text = written.text();
    assert!(text.starts_with(
        "atomos-register-entry\nlogged 1798206842000\nalarm device_locks actor hour 6 5\nalert \
         device_locks project day 6 10\nalarm infrastructure_locks actor day 2 1\n\
         atomos-statement\nnamespace atomos-register/lock\n"
    ));
    let read = entry::read(text.as_bytes()).expect("it reads");
    assert_eq!(read.logged, written.logged);
    assert_eq!(read.alarms, alarms);
    assert_eq!(read.text(), text);
}

#[test]
fn an_entry_s_line_not_in_its_one_writing_is_refused_at_its_number() {
    let text = entry(Vec::new()).text();
    let alarm = "an alarm or an alert, `alarm|alert <class> <scope> <window> <count> <limit>`, or \
                 the act, `atomos-statement`";
    let cases: Vec<(String, String)> = vec![
        (with_line(&text, 1, "atomos-statement"), "line 1 of the entry is not the format's name, `atomos-register-entry`".to_owned()),
        (with_line(&text, 2, "logged 01"), "line 2 of the entry is not the time it was logged, `logged <milliseconds since the epoch>`".to_owned()),
        (with_line(&text, 2, "at 1"), "line 2 of the entry is not the time it was logged, `logged <milliseconds since the epoch>`".to_owned()),
        (with_line(&text, 3, "alert device_locks actor hour 6 5\natomos-statement"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm device_locks actor hour 5 5\natomos-statement"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm device_locks someone hour 6 5\natomos-statement"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm device_locks actor week 6 5\natomos-statement"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm devices actor hour 6 5\natomos-statement"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm infrastructure_locks project day 2 1\natomos-statement"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm device_locks actor hour 6 5 7\natomos-statement"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm device_locks actor hour 06 5\natomos-statement"), format!("line 3 of the entry is not {alarm}")),
        ("atomos-register-entry\nlogged 1".to_owned(), "line 2 of the entry is not the time it was logged, `logged <milliseconds since the epoch>`".to_owned()),
        ("atomos-register-entry\nlogged 1\n".to_owned(), format!("line 3 of the entry is not {alarm}")),
        // An act of the form before the one statement: no act's beginning.
        (with_line(&text, 3, "atomos-register-act"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 5, "project Office"), "the entry's act does not read: line 3 of the act is not the project's name, `project <name>`".to_owned()),
    ];
    for (text, expected) in cases {
        let refused = entry::read(text.as_bytes()).expect_err(&expected);
        assert_eq!(atomos_error::said(&refused), expected, "{text}");
    }
    let six = "alarm infrastructure_locks actor day 2 1\n".repeat(entry::ALARMS + 1);
    let many = text.replacen("atomos-statement\n", &format!("{six}atomos-statement\n"), 1);
    assert_eq!(
        atomos_error::said(&entry::read(many.as_bytes()).expect_err("six alarms")),
        format!("line 8 of the entry is not {alarm}")
    );
    let large = vec![b'a'; entry::LARGEST + 1];
    assert_eq!(
        atomos_error::said(&entry::read(&large).expect_err("large")),
        format!(
            "the entry is {} bytes, and an entry is at most {}",
            entry::LARGEST + 1,
            entry::LARGEST
        )
    );
    assert!(entry::read(b"atomos-register-entry\n\xff\n").is_err());
}

#[test]
fn a_register_s_checkpoint_reads_strictly_and_names_its_project() {
    let note = |origin: &str| {
        let mut signer = atomos_ledger::key::Composite::new(
            "atomos-register/office",
            &atomos_secret::Key::new(Box::new([3; 32])),
        )
        .expect("a key");
        atomos_ledger::checkpoint::Checkpoint {
            origin: origin.to_owned(),
            size: 4,
            root: [9; 32],
            anchored: None,
            pruned: None,
        }
        .signed(&mut signer)
        .expect("signed")
    };
    let text = note("atomos-register/office");
    let read = checkpoint::read(&text).expect("it reads");
    assert_eq!(read.project, "office");
    assert_eq!(read.checkpoint.size, 4);
    assert_eq!(read.note.write(), text);
    for (text, expected) in [
        (
            note("example.com/log"),
            "the checkpoint is of \"example.com/log\", which is no project's register",
        ),
        (
            note("atomos-register/Office"),
            "the checkpoint is of \"atomos-register/Office\", which is no project's register",
        ),
        (
            "atomos-register/office\n4\n".to_owned(),
            "the checkpoint is not a signed note",
        ),
    ] {
        let refused = checkpoint::read(&text).expect_err(expected);
        assert!(
            atomos_error::said(&refused).starts_with(expected),
            "{}",
            atomos_error::said(&refused)
        );
    }
    let large = "a".repeat(checkpoint::LARGEST + 1);
    assert_eq!(
        atomos_error::said(&checkpoint::read(&large).expect_err("large")),
        format!(
            "the checkpoint is {} bytes, and a register's is at most 65536",
            checkpoint::LARGEST + 1
        )
    );
    let no_size = text.replace("\n4\n", "\nfour\n");
    assert!(matches!(
        checkpoint::read(&no_size),
        Err(checkpoint::Error::Checkpoint(_) | checkpoint::Error::Note(_))
    ));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn no_input_makes_a_reader_fail_but_by_refusing_and_what_reads_is_written_back_as_it_was(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        if let Ok(read) = act::read(&bytes) {
            prop_assert_eq!(read.text().into_bytes(), bytes.clone());
            // Written again, the act is the very statement it was read from.
            prop_assert_eq!(
                read.act().statement().expect("a statement"),
                read.statement().statement().clone()
            );
        }
        if let Ok(read) = entry::read(&bytes) {
            prop_assert_eq!(read.text().into_bytes(), bytes.clone());
        }
        if let Ok(text) = std::str::from_utf8(&bytes)
            && let Ok(read) = checkpoint::read(text)
        {
            prop_assert_eq!(read.note.write(), text);
        }
    }

    #[test]
    fn a_signed_act_with_any_line_changed_reads_back_as_written_or_is_refused(
        line in 0usize..12,
        replacement in "[ -~]{0,40}",
    ) {
        let text = signed(every_kind()[0].clone(), &[&key()]).text();
        let mut lines: Vec<&str> = text.lines().collect();
        let line = line % lines.len();
        lines[line] = &replacement;
        let changed = lines.join("\n") + "\n";
        if let Ok(read) = act::read(changed.as_bytes()) {
            prop_assert_eq!(read.text(), changed);
            // Written again, the act is the very statement it was read from.
            prop_assert_eq!(
                read.act().statement().expect("a statement"),
                read.statement().statement().clone()
            );
        }
    }
}

/// The fuzz target `target`'s seed `name`.
fn seed(target: &str, name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../../fuzz/corpus/{target}/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a seed")
}

#[test]
fn the_fuzzer_s_seeds_read_back_as_written_and_say_what_they_were_made_for() {
    for (name, kind) in [
        ("register-admit.txt", Kind::Admit),
        ("register-lock.txt", Kind::Lock),
        ("register-grant.txt", Kind::Grant),
        ("register-renewal.txt", Kind::Renewal),
        ("register-recovery.txt", Kind::Recovery),
        (
            "register-unknown.txt",
            Kind::Unknown("quarantine".to_owned()),
        ),
        ("register-grant-unknown-right.txt", Kind::Grant),
        ("register-scope-unknown-kind.txt", Kind::Scope),
    ] {
        let bytes = seed("read_statement", name);
        let read = act::read(&bytes)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        assert_eq!(read.text().into_bytes(), bytes, "{name}");
        assert_eq!(read.act().kind, kind, "{name}");
        // Each was signed by an OpenSSH signer of its own, in its namespace.
        let namespace = kind.namespace().expect("a namespace");
        let statement = read.act().statement().expect("a statement").bytes();
        assert!(!read.signatures().is_empty(), "{name}");
        for schemed in read.signatures() {
            let atomos_vault::administrator::Schemed::Ed25519(signature) = schemed else {
                panic!("{name}: an Ed25519 signature");
            };
            signature
                .verify(namespace.word(), &statement)
                .expect("a signature that holds");
        }
    }
    // A later version's grant and scope: a right, and a kind of scope, this
    // reader does not know, held nowhere and kept by their words beside the
    // rights it knows.
    for (name, unknown, known) in [
        (
            "register-grant-unknown-right.txt",
            "administer images laptops",
            &[Right::Enrol, Right::Lock][..],
        ),
        (
            "register-scope-unknown-kind.txt",
            "rollout images laptops",
            &[Right::Lock],
        ),
    ] {
        let read = act::read(&seed("read_statement", name)).expect("it reads");
        let rights = read.act().body.rights().expect("rights");
        assert_eq!(
            rights
                .unknown()
                .map(act::Unknown::words)
                .collect::<Vec<_>>(),
            [unknown],
            "{name}"
        );
        let held: BTreeSet<Right> = rights.known().iter().map(|grant| grant.right).collect();
        assert_eq!(
            held,
            known.iter().copied().collect::<BTreeSet<_>>(),
            "{name}"
        );
    }
    // The fuzzer's first finds: armour the signature's reader takes, wrapped
    // otherwise than an act writes it -- a line of 74 characters, a line of
    // 42 before the last; five empty lines inside it (made again over a
    // grant that carries its key's expiry, as grants do since, and again
    // in the one form).
    for name in [
        "register-armour-rewrapped.txt",
        "register-armour-blank-lines.txt",
    ] {
        let refused = act::read(&seed("read_statement", name)).expect_err(name);
        assert!(
            matches!(refused, act::Error::Form(atomos_statement::Error::Written)),
            "{name}: {refused:?}"
        );
    }
    let bytes = seed("read_register_entry", "entry.txt");
    let read = entry::read(&bytes).expect("the entry");
    assert_eq!(read.text().into_bytes(), bytes);
    assert_eq!(read.alarms.len(), 3);
    assert_eq!(read.act.act().kind, Kind::Lock);
    let text = String::from_utf8(seed("read_register_checkpoint", "checkpoint.txt")).expect("text");
    assert_eq!(
        checkpoint::read(&text).expect("a checkpoint").project,
        "office"
    );
    let other = String::from_utf8(seed("read_register_checkpoint", "other-log.txt")).expect("text");
    assert!(matches!(
        checkpoint::read(&other),
        Err(checkpoint::Error::Origin { .. })
    ));
}

/// Verifies: REQ-REVOCATION-34. Technique: partition. Oracle:
/// specification (L2 of acts-r10 r29: a key locked by its digest, the
/// module's table of the act's lines).
///
/// A key's lock is written with its digest after its subject, and a
/// digest cut short, or none, is refused at its line.
#[test]
fn a_key_s_lock_carries_its_digest_in_its_one_writing() {
    let lock = Act {
        project: PROJECT.to_owned(),
        kind: Kind::Lock,
        id: ActId([0xab; 32]),
        subject: Subject::Key,
        about: Id([0xcd; 32]),
        body: Body::Digest([0x70; 32]),
    };
    assert_eq!(
        lock.statement().expect("a statement").text(),
        format!(
            "atomos-statement\nnamespace atomos-register/lock\nproject office\nid {}\nsubject \
             key {}\ndigest {}\n",
            "ab".repeat(32),
            "cd".repeat(32),
            "70".repeat(32)
        )
    );
    let text = signed(lock, &[&key()]).text();
    let expected = "line 6 of the act is not the key's SHA-256, `digest <64 hexadecimal digits>`";
    for line in [&format!("digest {}", "70".repeat(31))[..], ""] {
        let refused = act::read(with_line(&text, 6, line).as_bytes()).expect_err(expected);
        assert_eq!(atomos_error::said(&refused), expected, "{line}");
    }
}

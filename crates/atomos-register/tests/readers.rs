// SPDX-License-Identifier: Apache-2.0

//! The register's readers -- an act, an entry, a checkpoint -- strict and
//! bounded: every form written reads back as it was written, every line
//! that is not in its one writing is refused at its number, and no input
//! makes a reader fail otherwise (the afl targets are
//! `fuzz/targets/read_register_*.rs`).

mod common;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_brake::class::Class;
use atomos_brake::limits::{Scope as Counted, Window};
use atomos_register::act::{
    self, Act, ActId, Admission, Body, Kind, Person, Rights, Role, is_name, namespace,
};
use atomos_register::brake::{Alarm, Over};
use atomos_register::checkpoint;
use atomos_register::device::{self, Device, Endorsement};
use atomos_register::entry::{self, Entry};
use atomos_register::identity::{Id, Subject};
use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};
use proptest::prelude::*;

use common::{PROJECT, key, public, signed};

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
        make(
            Kind::Admit,
            Subject::Foreign,
            Body::Admission(Admission {
                identity: vec![9; 32],
                name: None,
                site: None,
                class: None,
                owner: None,
                role: Role::Infrastructure,
                checkpoint: None,
                device: None,
                keys: Vec::new(),
            }),
        ),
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
    acts.push(make(
        Kind::Renewal,
        Subject::Administrator,
        Body::Renewal {
            replaces: Id([9; 32]),
            person: Person([8; 16]),
            key: public(&key()),
            expires: "2028-02-29".parse().expect("a day"),
            rights,
        },
    ));
    acts.push(make(
        Kind::Recovery,
        Subject::Administrator,
        Body::Recovery(public(&key())),
    ));
    acts.push(make(Kind::Succession, Subject::Administrator, handover()));
    acts
}

/// A succession of every field there is, suspending two keys.
fn handover() -> Body {
    Body::Succession {
        person: Person([8; 16]),
        key: public(&key()),
        expires: "2027-12-25".parse().expect("a day"),
        rights: rights(),
        suspends: BTreeSet::from([Id([1; 32]), Id([2; 32])]),
    }
}

#[test]
fn every_kind_of_act_reads_back_as_it_was_written_and_signed() {
    let signer = key();
    for act in every_kind() {
        let written = signed(act.clone(), &signer);
        let text = written.text();
        let read = act::read(text.as_bytes())
            .unwrap_or_else(|error| panic!("{}: {}\n{text}", act.kind, atomos_error::said(&error)));
        assert_eq!(read.act, act);
        assert_eq!(read.text(), text);
        let atomos_vault::administrator::Schemed::Ed25519(signature) = &read.signature;
        signature
            .verify(&namespace(&act.kind), act.statement().as_bytes())
            .expect("signed in its kind's namespace");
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
        act.statement(),
        format!(
            "atomos-register-act\nproject office\nkind admit\nid {}\nsubject device {}\nidentity \
             ZWs=\nname laptop-1\nclass laptops\nowner {owner}\nrole endpoint\nkey {}\n",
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
    let statement = act.statement();
    assert!(
        statement.contains(&format!(
            "\nrole endpoint\ncheckpoint 4 {}\nkey {}\n",
            "0f".repeat(32),
            "01".repeat(32)
        )),
        "{statement}"
    );
    assert_eq!(head.to_string(), format!("4 {}", "0f".repeat(32)));
    let text = signed(act.clone(), &key()).text();
    let read = act::read(text.as_bytes()).expect("its one writing");
    assert_eq!(read.act, act);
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
        format!("checkpoint  4 {root}"),
    ] {
        let refused = act::read(with_line(&text, 12, &line).as_bytes()).expect_err(&line);
        assert_eq!(atomos_error::said(&refused), expected, "{line}");
    }
    // The largest size there is reads in its one writing.
    let largest = format!("checkpoint {} {root}", u64::MAX);
    let read = act::read(with_line(&text, 12, &largest).as_bytes()).expect("the largest size");
    let Body::Admission(admitted) = read.act.body else {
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
    let statement = act.statement();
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
    let text = signed(act.clone(), &key()).text();
    let read = act::read(text.as_bytes()).expect("its one writing");
    assert_eq!(read.act, act);
    // The quote is over every line but its own two.
    let unquoted = statement.replace("quote CwsL\nquote-signature DAwM\n", "");
    assert_eq!(
        act.quoted(),
        atomos_cryptography::digest::framed(act::QUOTED, &[unquoted.as_bytes()])
    );
    let requoted = made_in_setup(Device {
        quote: vec![1],
        signature: vec![2],
        ..device()
    });
    assert_eq!(
        requoted.quoted(),
        act.quoted(),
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
        assert_ne!(other.quoted(), act.quoted(), "{}", other.statement());
        let text = signed(other.clone(), &key()).text();
        assert_eq!(&act::read(text.as_bytes()).expect("reads").act, other);
    }
    // An act without a device's part, which nothing quotes: the digest of
    // its whole statement.
    for other in [&every_kind()[0], &every_kind()[3]] {
        assert_eq!(
            other.quoted(),
            atomos_cryptography::digest::framed(act::QUOTED, &[other.statement().as_bytes()])
        );
    }
    // A device's part in an admission that names no checkpoint: refused
    // where the checkpoint was to be, as an admission made in Setup is
    // bound to the register's state it was made against.
    let unbound = Act {
        body: Body::Admission(Admission {
            checkpoint: None,
            device: Some(device()),
            ..admission()
        }),
        ..act.clone()
    };
    let text = signed(unbound, &key()).text();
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
    let text = signed(made_in_setup(device()), &key()).text();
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
            with_line(&text, at("quote-signature"), "quote-signature "),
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
}

#[test]
fn an_endorsement_key_s_chain_is_one_to_four_certificates_each_within_a_part() {
    // Technique: boundary values of the chain's length and of a
    // certificate's size; a certificate where the key was read unverified.
    // Oracle: the line the reader names.
    let text = signed(made_in_setup(device()), &key()).text();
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
    let text = signed(five, &key()).text();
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
            &key(),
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
        &key(),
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
    let text = signed(every_kind()[1].clone(), &key()).text();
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
        assert_eq!(
            atomos_error::said(&refused),
            "the act's signatures are not written as an act writes them: each armour's lines 70 \
             characters long but its last, none empty"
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
    let admit = signed(acts[0].clone(), &signer).text();
    let id = "id ".to_owned() + &"ab".repeat(32);
    let cases: Vec<(String, &str)> = vec![
        (
            with_line(&admit, 1, "atomos-register-acts"),
            "line 1 of the act is not the format's name, `atomos-register-act`",
        ),
        (
            with_line(&admit, 2, "project Office"),
            "line 2 of the act is not the project's name, `project <name>`",
        ),
        (
            with_line(&admit, 2, "project -office"),
            "line 2 of the act is not the project's name, `project <name>`",
        ),
        (
            with_line(&admit, 3, "kind Lock"),
            "line 3 of the act is not what it decides, `kind <name>`",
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
        (
            with_line(&admit, 6, "identity "),
            "line 6 of the act is not the subject's public identity, `identity <base64>`",
        ),
        (
            with_line(&admit, 7, "name Laptop"),
            "line 7 of the act is not its name, `name <name>`",
        ),
        (
            with_line(&admit, 8, "site berlin hamburg"),
            "line 8 of the act is not its site, `site <name>`",
        ),
        (
            with_line(&admit, 9, "class "),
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
    let grant = signed(acts[3].clone(), &signer).text();
    let renewal = signed(acts[acts.len() - 3].clone(), &signer).text();
    let recovery = signed(acts[acts.len() - 2].clone(), &signer).text();
    let succession = signed(acts[acts.len() - 1].clone(), &signer).text();
    let suspends = "of the act is not a key it suspends, `suspends <64 hexadecimal digits>`, each \
                    once and in ascending order";
    let (at_12, at_13) = (format!("line 12 {suspends}"), format!("line 13 {suspends}"));
    let cases: Vec<(String, &str)> = vec![
        (
            with_line(&grant, 8, "expires 2027-02-30"),
            "line 8 of the act is not the day the key expires on, `expires <YYYY-MM-DD>`",
        ),
        (
            with_line(&grant, 8, "expires 27-12-25"),
            "line 8 of the act is not the day the key expires on, `expires <YYYY-MM-DD>`",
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
        (
            with_line(&succession, 12, &format!("suspends {}", Id([2; 32]))),
            &at_13,
        ),
        (
            with_line(&succession, 13, &format!("suspends {}", Id([0; 32]))),
            &at_13,
        ),
        (with_line(&succession, 12, "suspends 01"), &at_12),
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
    let grant = signed(acts[3].clone(), &signer).text();
    let unknown = signed(acts[5].clone(), &signer).text();
    let supersede = signed(acts[2].clone(), &signer).text();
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
            with_line(&grant, 9, "right enrol machines nas gw"),
            "line 9 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        (
            with_line(&grant, 9, "right enrol machines"),
            "line 9 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        (
            with_line(&grant, 9, "right rollout rooms"),
            "line 9 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        (
            with_line(&grant, 9, "right full machines gw"),
            "line 9 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        (
            with_line(&grant, 9, "right Owner"),
            "line 9 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        (
            with_line(&with_line(&grant, 9, "right lock"), 10, "right enrol"),
            "line 9 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        (
            with_line(&with_line(&with_line(&grant, 9, ""), 9, ""), 9, ""),
            "line 9 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order",
        ),
        (
            with_line(&unknown, 6, "Until the next audit"),
            "line 6 of the act is not a field, `<name> <value>` of printable characters",
        ),
        (
            with_line(&unknown, 6, "until  the next audit"),
            "line 6 of the act is not a field, `<name> <value>` of printable characters",
        ),
        (
            with_line(&unknown, 6, "until"),
            "line 6 of the act is not a field, `<name> <value>` of printable characters",
        ),
    ];
    // `full` beside the rights it holds already.
    let beside = grant.replacen("right rollout\n", "right full\nright rollout\n", 1);
    // Fields that end without a line's end, and no signature after them.
    let open = format!(
        "{}until the next audit",
        unknown.split("until").next().unwrap_or("")
    );
    let cases: Vec<(String, &str)> = cases
        .into_iter()
        .chain([
            (beside, "line 9 of the act is not a right, `right <right>` and `machines` or `sites` and their names, one at least, each once and in the catalogue's order"),
            (open, "the act's signatures do not read: line 6 is not a signature, `signature <scheme>` and its armour"),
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
    let large = vec![b'a'; act::LARGEST + 1];
    assert_eq!(
        atomos_error::said(&act::read(&large).expect_err("too large")),
        format!(
            "the act is {} bytes, and an act is at most 65536",
            act::LARGEST + 1
        )
    );
    assert_eq!(
        atomos_error::said(&act::read(&[0xff, 0xfe]).expect_err("no text")),
        "the act is not text"
    );
    let acts = every_kind();
    let refused_at = |act: Act, expected: &str| {
        let text = signed(act, &signer).text();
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
    let field = "of the act is not a field, `<name> <value>` of printable characters";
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
    refused_at(
        wide,
        "line 6 of the act is not a right, `right <right>` and `machines` or `sites` and their \
         names, one at least, each once and in the catalogue's order",
    );
    // Signatures: none, and one more than its actor's.
    let bare = &acts[7];
    let unsigned = bare.statement();
    assert_eq!(
        atomos_error::said(&act::read(unsigned.as_bytes()).expect_err("unsigned")),
        "the act carries 0 signatures, and an act carries 1, its actor's: none makes it no \
         one's act, and no act needs a second administrator's (decision 0418)"
    );
    let keys: Vec<_> = (0..=act::SIGNATURES).map(|_| key()).collect();
    let many = common::cosigned_text(bare, &keys.iter().collect::<Vec<_>>());
    assert_eq!(
        atomos_error::said(&act::read(many.as_bytes()).expect_err("two")),
        "the act carries 2 signatures, and an act carries 1, its actor's: none makes it no \
         one's act, and no act needs a second administrator's (decision 0418)"
    );
    let broken = format!("{unsigned}signature rsa\n-----END SSH SIGNATURE-----\n");
    assert!(atomos_error::said(&act::read(broken.as_bytes()).expect_err("a scheme")).starts_with(
        "the act's signatures do not read: line 6 names a scheme of signing atomos does not know"
    ));
}

/// Verifies: REQ-IDENTITY-333. Technique: boundary. Oracle:
/// specification.
///
/// A succession names at most every key there could be to suspend,
/// `SUSPENSIONS`: one more is refused at the line past the bound.
#[test]
fn a_succession_suspends_at_most_its_bound_of_keys() {
    let mut crowded = every_kind().pop().expect("the succession, the last kind");
    let Body::Succession { suspends, .. } = &mut crowded.body else {
        panic!("the last kind is the succession");
    };
    *suspends = (0..=act::SUSPENSIONS)
        .map(|at| {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&u64::try_from(at).expect("a count").to_be_bytes());
            Id(id)
        })
        .collect();
    let text = signed(crowded, &key()).text();
    let at = 12 + act::SUSPENSIONS;
    assert_eq!(
        atomos_error::said(&act::read(text.as_bytes()).expect_err("past the bound")),
        format!(
            "line {at} of the act is not a key it suspends, `suspends <64 hexadecimal digits>`, \
             each once and in ascending order"
        )
    );
}

/// Verifies: decision 0379. Technique: boundary. Oracle: specification.
///
/// A scope's `right` lines: as many as the bound -- a later catalogue's
/// rights beside the three this one writes -- read, and one more does not,
/// refused at the line past the bound.
#[test]
fn an_act_carries_right_lines_up_to_its_bound() {
    let scope = signed(every_kind()[4].clone(), &key()).text();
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
        read.act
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
    assert!(is_name("gw-2"));
    assert!(is_name(&"a".repeat(act::NAME)));
    for no in ["", "-gw", "Gw", "gw_2", "gw 2", &"a".repeat(act::NAME + 1)] {
        assert!(!is_name(no), "{no:?}");
    }
    for kind in Kind::KNOWN {
        assert_eq!(Kind::read(kind.word()), Some(kind.clone()));
        assert_eq!(kind.to_string(), kind.word());
    }
    assert_eq!(
        Kind::read("quarantine"),
        Some(Kind::Unknown("quarantine".to_owned()))
    );
    assert_eq!(Kind::read("Quarantine"), None);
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
        act: signed(every_kind()[7].clone(), &key()),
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
        Alarm {
            over: Over::FirstRecovery,
            with: 1,
            limit: 0,
        },
    ];
    let written = entry(alarms.clone());
    let text = written.text();
    assert!(text.starts_with(
        "atomos-register-entry\nlogged 1798206842000\nalarm device_locks actor hour 6 5\nalert \
         device_locks project day 6 10\nalarm infrastructure_locks actor day 2 1\nalarm \
         first_recovery project once 1 0\natomos-register-act\n"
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
                 the act, `atomos-register-act`";
    let cases: Vec<(String, String)> = vec![
        (with_line(&text, 1, "atomos-register-act"), "line 1 of the entry is not the format's name, `atomos-register-entry`".to_owned()),
        (with_line(&text, 2, "logged 01"), "line 2 of the entry is not the time it was logged, `logged <milliseconds since the epoch>`".to_owned()),
        (with_line(&text, 2, "at 1"), "line 2 of the entry is not the time it was logged, `logged <milliseconds since the epoch>`".to_owned()),
        (with_line(&text, 3, "alert device_locks actor hour 6 5\natomos-register-act"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm device_locks actor hour 5 5\natomos-register-act"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm device_locks someone hour 6 5\natomos-register-act"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm device_locks actor week 6 5\natomos-register-act"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm devices actor hour 6 5\natomos-register-act"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm infrastructure_locks project day 2 1\natomos-register-act"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm first_recovery actor once 1 0\natomos-register-act"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm first_recovery project day 1 0\natomos-register-act"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm device_locks actor hour 6 5 7\natomos-register-act"), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "alarm device_locks actor hour 06 5\natomos-register-act"), format!("line 3 of the entry is not {alarm}")),
        ("atomos-register-entry\nlogged 1".to_owned(), "line 2 of the entry is not the time it was logged, `logged <milliseconds since the epoch>`".to_owned()),
        ("atomos-register-entry\nlogged 1\n".to_owned(), format!("line 3 of the entry is not {alarm}")),
        (with_line(&text, 3, "atomos-register-act\nproject Office"), "the entry's act does not read: line 2 of the act is not the project's name, `project <name>`".to_owned()),
    ];
    for (text, expected) in cases {
        let refused = entry::read(text.as_bytes()).expect_err(&expected);
        assert_eq!(atomos_error::said(&refused), expected, "{text}");
    }
    let six = "alarm infrastructure_locks actor day 2 1\n".repeat(entry::ALARMS + 1);
    let many = text.replacen(
        "atomos-register-act\n",
        &format!("{six}atomos-register-act\n"),
        1,
    );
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
        let text = signed(every_kind()[0].clone(), &key()).text();
        let mut lines: Vec<&str> = text.lines().collect();
        let line = line % lines.len();
        lines[line] = &replacement;
        let changed = lines.join("\n") + "\n";
        if let Ok(read) = act::read(changed.as_bytes()) {
            prop_assert_eq!(read.text(), changed);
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
        ("admit.txt", Kind::Admit),
        ("lock.txt", Kind::Lock),
        ("grant.txt", Kind::Grant),
        ("renewal.txt", Kind::Renewal),
        ("recovery.txt", Kind::Recovery),
        ("succession.txt", Kind::Succession),
        ("unknown.txt", Kind::Unknown("quarantine".to_owned())),
        ("grant-unknown-right.txt", Kind::Grant),
        ("scope-unknown-kind.txt", Kind::Scope),
    ] {
        let bytes = seed("read_register_act", name);
        let read = act::read(&bytes)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        assert_eq!(read.text().into_bytes(), bytes, "{name}");
        assert_eq!(read.act.kind, kind, "{name}");
        // Each was signed by an OpenSSH signer of its own, in its namespace.
        let atomos_vault::administrator::Schemed::Ed25519(signature) = &read.signature;
        signature
            .verify(&namespace(&kind), read.act.statement().as_bytes())
            .expect("a signature that holds");
    }
    // A later version's grant and scope: a right, and a kind of scope, this
    // reader does not know, held nowhere and kept by their words beside the
    // rights it knows.
    for (name, unknown, known) in [
        (
            "grant-unknown-right.txt",
            "administer images laptops",
            &[Right::Enrol, Right::Lock][..],
        ),
        (
            "scope-unknown-kind.txt",
            "rollout images laptops",
            &[Right::Lock],
        ),
    ] {
        let read = act::read(&seed("read_register_act", name)).expect("it reads");
        let rights = read.act.body.rights().expect("rights");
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
    // grant that carries its key's expiry, as grants do since).
    for name in ["armour-rewrapped.txt", "armour-blank-lines.txt"] {
        let refused = act::read(&seed("read_register_act", name)).expect_err(name);
        assert!(matches!(refused, act::Error::Armour), "{name}: {refused:?}");
    }
    let bytes = seed("read_register_act", "entry.txt");
    let read = entry::read(&bytes).expect("the entry");
    assert_eq!(read.text().into_bytes(), bytes);
    assert_eq!(read.alarms.len(), 3);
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

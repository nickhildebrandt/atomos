// SPDX-License-Identifier: Apache-2.0

//! The access record said as an entry of the journal's one standard, in
//! journald's native protocol, and read back only where a mediator's system
//! unit wrote it.

use std::os::unix::net::UnixDatagram;

use atomos_access::record::{
    Error, FIELDS, LONGEST, Mediator, PROGRAM, PROGRAM_LONGEST, Program, Record, Source, read,
};
use atomos_access::verdict::Grade;
use atomos_journal::System;
use atomos_journal::limit::BURST;
use atomos_journal::message::access::ACCESS_DECISION;
use proptest::prelude::*;

/// The authority, as a reader is told it.
const AUTHORITY: Mediator<'static> = Mediator {
    unit: "atomos-authority.service",
    uid: 990,
};

fn record() -> Record {
    Record {
        subject: "unix-process 4242 of uid 1000".to_owned(),
        object: "org.freedesktop.login1.chvt".to_owned(),
        verb: "check".to_owned(),
        verdict: Grade::Allow,
        source: Source::Project,
        present: true,
        program: None,
    }
}

/// The fields of a native-protocol datagram, as journald stores them:
/// each a name and its value -- the datagram one entry, whole, framed as the
/// export format frames an entry's fields, read by the journal's one reader
/// of it.
fn fields(datagram: &[u8]) -> Vec<(String, Vec<u8>)> {
    atomos_journal_export::native::read(datagram)
        .unwrap_or_else(|error| panic!("one entry, whole: {}", atomos_error::said(&error)))
        .fields
        .into_iter()
        .map(|field| (String::from_utf8(field.name).expect("a name"), field.value))
        .collect()
}

/// The datagrams journald's socket takes when the authority's journal --
/// the journal of the process, sending to it by journald's native protocol
/// -- says `record` `times` times from one line: each received as it is
/// said.
fn datagrams(record: &Record, times: u32) -> Vec<Vec<u8>> {
    let directory = atomos_testkit::shallow::directory("access")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let path = directory.path().join("socket");
    let socket = UnixDatagram::bind(&path).expect("journald's socket");
    socket
        .set_nonblocking(true)
        .expect("a socket read as it is");
    let mut journal = System::to(&path, "atomos-authority").expect("the authority's journal");
    let mut buffer = vec![0; 1 << 17];
    (1..=times)
        .map(|said| {
            record.say(&mut journal);
            let length = socket.recv(&mut buffer).unwrap_or_else(|error| {
                panic!(
                    "said {said} times, not received: {}",
                    atomos_error::said(&error)
                )
            });
            buffer[..length].to_vec()
        })
        .collect()
}

/// The one datagram `record` is said as.
fn datagram(record: &Record) -> Vec<u8> {
    let [datagram] = <[_; 1]>::try_from(datagrams(record, 1)).expect("one datagram");
    datagram
}

/// The value of the one field `name` of `entry`.
fn value<'e>(entry: &'e [(String, Vec<u8>)], name: &str) -> &'e [u8] {
    let mut values = entry.iter().filter(|(field, _)| field == name);
    let (_, value) = values.next().expect("the field");
    assert!(values.next().is_none(), "{name} once");
    value
}

/// The entry journald would store for `record` written by `unit` as `uid`.
fn stored(record: &Record, unit: &str, uid: &str) -> Vec<(String, Vec<u8>)> {
    let mut entry = fields(&datagram(record));
    entry.push(("_TRANSPORT".to_owned(), b"journal".to_vec()));
    entry.push(("_SYSTEMD_UNIT".to_owned(), unit.as_bytes().to_vec()));
    entry.push(("_UID".to_owned(), uid.as_bytes().to_vec()));
    entry
}

fn borrowed(entry: &[(String, Vec<u8>)]) -> Vec<(&str, &[u8])> {
    entry
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_slice()))
        .collect()
}

/// Verifies: REQ-SEC-10. A record written by a mediator's system unit reads
/// back as itself. Technique: round trip through the native protocol.
/// Oracle: the schema of permissionseverywhere section 7, and
/// `JOURNAL_NATIVE_PROTOCOL`.
#[test]
fn a_mediator_s_record_reads_back_as_itself() {
    let record = record();
    let entry = stored(&record, AUTHORITY.unit, "990");
    assert_eq!(read(&borrowed(&entry), &[AUTHORITY]), Ok(record.clone()));
    let names: Vec<&str> = entry.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        &names[..5],
        [
            "SYSLOG_IDENTIFIER",
            "PRIORITY",
            "MESSAGE_ID",
            "CODE_FILE",
            "CODE_LINE"
        ]
    );
    assert_eq!(&names[5..11], FIELDS);
    // Who asked and what for name a person or a client: the record says
    // so, for whoever takes it off the machine (decision 0352).
    assert_eq!(names[11], "ATOMOS_PERSONAL_FIELDS");
    assert_eq!(
        value(&entry, "ATOMOS_PERSONAL_FIELDS"),
        b"ATOMOS_ACCESS_SUBJECT ATOMOS_ACCESS_OBJECT"
    );
    assert_eq!(names[12], "MESSAGE");
    // The catalogue's message, by the identifier the record's kind was
    // given once (decision 0297 point 6).
    assert_eq!(
        value(&entry, "MESSAGE_ID"),
        b"d9f7be5b06ff4e8194f5934ced7b67e3"
    );
    assert_eq!(ACCESS_DECISION.id, "access-decision");
    assert_eq!(value(&entry, "SYSLOG_IDENTIFIER"), b"atomos-authority");
    // The line that said it is the mediator's, not the record's own.
    assert_eq!(value(&entry, "CODE_FILE"), file!().as_bytes());
    assert_eq!(
        value(&entry, "MESSAGE"),
        b"access: unix-process 4242 of uid 1000 check org.freedesktop.login1.chvt: allow \
          (project, present)"
    );
    // A grant is info, a question or a refusal notice.
    for (grade, priority) in [
        (Grade::Refuse, b"5"),
        (Grade::Ask, b"5"),
        (Grade::Once, b"6"),
        (Grade::Allow, b"6"),
    ] {
        let graded = Record {
            verdict: grade,
            present: false,
            ..record.clone()
        };
        let entry = stored(&graded, AUTHORITY.unit, "990");
        assert_eq!(value(&entry, "PRIORITY"), priority);
        assert_eq!(read(&borrowed(&entry), &[AUTHORITY]), Ok(graded));
    }
}

/// Verifies: REQ-SEC-10. An access record is an audit record, whatever its
/// verdict and its source: said from one line more often than a line's
/// share, every one reaches journald whole, none left out for its number.
/// Technique: boundary value -- one past the share -- over every verdict
/// and every source. Oracle: decision 0256's limit, `limit::BURST`.
#[test]
fn an_access_record_is_said_whole_however_often() {
    for verdict in Grade::ALL {
        for source in Source::ALL {
            let record = Record {
                verdict,
                source,
                ..record()
            };
            let said = datagrams(&record, BURST + 1);
            assert_eq!(
                said.len(),
                usize::try_from(BURST + 1).expect("a count"),
                "{record:?}"
            );
            assert!(
                said.iter().all(|datagram| *datagram == said[0]),
                "{record:?}"
            );
        }
    }
}

/// Verifies: REQ-SEC-10. An entry of the record's fields that no mediator's
/// system unit wrote is no record: another transport, a person's own unit,
/// another unit, another user. Technique: breakers, each trusted field
/// changed alone against a control that reads. Oracle: systemd.journal-
/// fields(7) -- the fields beginning with an underscore are journald's
/// own, which no client sets.
#[test]
fn an_entry_no_mediator_s_system_unit_wrote_is_no_record() {
    let entry = stored(&record(), AUTHORITY.unit, "990");
    let changed = |name: &str, value: &[u8]| {
        let mut changed = entry.clone();
        changed
            .iter_mut()
            .filter(|(field, _)| field == name)
            .for_each(|(_, old)| *old = value.to_vec());
        read(&borrowed(&changed), &[AUTHORITY])
    };
    assert!(read(&borrowed(&entry), &[AUTHORITY]).is_ok());
    assert_eq!(changed("_TRANSPORT", b"stdout"), Err(Error::Transport));
    assert_eq!(changed("_TRANSPORT", b"syslog"), Err(Error::Transport));
    assert_eq!(
        changed("_SYSTEMD_UNIT", b"impostor.service"),
        Err(Error::Stranger)
    );
    assert_eq!(changed("_UID", b"1000"), Err(Error::Stranger));
    let mut person = entry.clone();
    person.push((
        "_SYSTEMD_USER_UNIT".to_owned(),
        b"atomos-authority.service".to_vec(),
    ));
    assert_eq!(read(&borrowed(&person), &[AUTHORITY]), Err(Error::UserUnit));
    // No mediator named: nothing counts.
    assert_eq!(read(&borrowed(&entry), &[]), Err(Error::Stranger));
    // The second of two mediators wrote it.
    let keyring = Mediator {
        unit: "atomos-keyring.service",
        uid: 991,
    };
    assert!(read(&borrowed(&entry), &[keyring, AUTHORITY]).is_ok());
}

#[test]
fn a_field_missing_twice_or_malformed_is_refused_by_its_name() {
    let entry = stored(&record(), AUTHORITY.unit, "990");
    for name in FIELDS
        .into_iter()
        .chain(["_TRANSPORT", "_SYSTEMD_UNIT", "_UID"])
    {
        let without: Vec<_> = entry
            .iter()
            .filter(|(field, _)| field != name)
            .cloned()
            .collect();
        assert_eq!(
            read(&borrowed(&without), &[AUTHORITY]),
            Err(Error::Missing(name))
        );
        let mut twice = entry.clone();
        let again = entry
            .iter()
            .find(|(field, _)| field == name)
            .expect("there")
            .clone();
        twice.push(again);
        assert_eq!(
            read(&borrowed(&twice), &[AUTHORITY]),
            Err(Error::Repeated(name))
        );
    }
    for name in [FIELDS[3], FIELDS[4], FIELDS[5]] {
        let malformed: Vec<_> = entry
            .iter()
            .map(|(field, value)| {
                if field == name {
                    (field.clone(), b"2".to_vec())
                } else {
                    (field.clone(), value.clone())
                }
            })
            .collect();
        assert_eq!(
            read(&borrowed(&malformed), &[AUTHORITY]),
            Err(Error::Malformed(name))
        );
    }
    let mut invalid = entry.clone();
    invalid
        .iter_mut()
        .filter(|(field, _)| field == FIELDS[0])
        .for_each(|(_, value)| *value = vec![0xff]);
    assert_eq!(
        read(&borrowed(&invalid), &[AUTHORITY]),
        Err(Error::Malformed(FIELDS[0]))
    );
    let said = [
        (Error::Missing("_UID"), "the entry has no _UID"),
        (Error::Repeated("_UID"), "the entry has _UID twice"),
        (
            Error::Malformed("ATOMOS_ACCESS_VERDICT"),
            "the entry's ATOMOS_ACCESS_VERDICT is none of its values",
        ),
        (
            Error::Transport,
            "the entry did not come through journald's native protocol",
        ),
        (Error::UserUnit, "a person's own unit wrote the entry"),
        (Error::Stranger, "no mediator's system unit wrote the entry"),
    ];
    for (error, text) in said {
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn each_source_is_written_and_read_by_its_word() {
    assert_eq!(
        Source::ALL.map(Source::word),
        [
            "default",
            "project",
            "package",
            "person",
            "temporary",
            "failure"
        ]
    );
    for source in Source::ALL {
        let record = Record { source, ..record() };
        let entry = stored(&record, AUTHORITY.unit, "990");
        assert_eq!(read(&borrowed(&entry), &[AUTHORITY]), Ok(record));
    }
}

/// An outsider's long name, or one with a line end, cannot make a record
/// large or break the entry: each field is cut on a character's boundary
/// and a line end is carried by its length.
#[test]
fn a_long_or_multiline_name_is_cut_and_carried_whole() {
    let record = Record {
        subject: format!("{}\u{e9}tail", "s".repeat(LONGEST - 1)),
        object: "two\nlines".to_owned(),
        ..record()
    };
    let entry = stored(&record, AUTHORITY.unit, "990");
    let read = read(&borrowed(&entry), &[AUTHORITY]).expect("a record");
    assert_eq!(read.subject, "s".repeat(LONGEST - 1));
    assert_eq!(read.object, "two\nlines");
    assert!(value(&entry, "MESSAGE").len() <= LONGEST);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-10. Technique: property, boundary. Oracle: invariant.
    /// A name about as long as the bound, ending in any characters, is
    /// kept as the longest beginning of it that is whole characters within
    /// [`LONGEST`] bytes.
    #[test]
    fn a_name_at_the_bound_keeps_the_longest_whole_characters_within_it(
        short in 0usize..8,
        tail in "\\PC{0,8}",
    ) {
        let subject = format!("{}{tail}", "s".repeat(LONGEST - short));
        let record = Record { subject: subject.clone(), ..record() };
        let entry = stored(&record, AUTHORITY.unit, "990");
        let kept = read(&borrowed(&entry), &[AUTHORITY]).expect("a record").subject;
        prop_assert!(subject.starts_with(&kept));
        prop_assert!(kept.len() <= LONGEST);
        let next = subject[kept.len()..].chars().next();
        prop_assert!(next.is_none_or(|next| kept.len() + next.len_utf8() > LONGEST));
    }

    /// Verifies: REQ-SEC-10. Any record a mediator wrote reads back as
    /// itself, its fields within their bound. Technique: property over
    /// generated records. Oracle: the round trip.
    #[test]
    fn any_record_reads_back_within_its_bound(
        subject in "\\PC{0,40}",
        object in "[a-z.]{1,40}",
        verb in "[a-z]{1,10}",
        verdict in 0usize..4,
        source in 0usize..Source::ALL.len(),
        present in any::<bool>(),
        program in proptest::option::of("[a-z][a-z0-9-]{0,30}(@[a-z0-9:_.-]{1,20})?"),
    ) {
        let record = Record {
            subject,
            object,
            verb,
            verdict: Grade::ALL[verdict],
            source: Source::ALL[source],
            present,
            program: program.map(|name| Program::new(&name).expect("a unit's name")),
        };
        let entry = stored(&record, AUTHORITY.unit, "990");
        prop_assert_eq!(read(&borrowed(&entry), &[AUTHORITY]), Ok(record));
    }
}

/// Verifies: REQ-SEC-283. A mediator's refusal of a program says, at the
/// end of its sentence, where what that program may do is laid (decision
/// 0411, rule 12), and the record carries the program by its own field,
/// read back as written; a grant, a question, or a refusal of a subject
/// that is no program names no listing, and carries no such field.
/// Technique: partition over the grades and over a subject with and
/// without its program. Oracle: the listing's one path
/// (`atomos_programs::rights_listing`), read back from the entry journald
/// stores.
#[test]
fn a_refusal_of_a_program_names_what_it_may_do() {
    let refused = Record {
        subject: "unix-process 77 of uid 61234".to_owned(),
        verb: "ask".to_owned(),
        object: "camera".to_owned(),
        verdict: Grade::Refuse,
        source: Source::Default,
        present: false,
        program: Some(Program::new("atomos-scan").expect("a unit's name")),
    };
    let entry = stored(&refused, AUTHORITY.unit, "990");
    assert_eq!(
        String::from_utf8_lossy(value(&entry, "MESSAGE")),
        "access: unix-process 77 of uid 61234 ask camera: refuse (default); what the program \
         may do: /usr/share/doc/atomos/rights/atomos-scan.md"
    );
    assert_eq!(
        refused.program.as_ref().map(Program::listing).as_deref(),
        Some(atomos_programs::rights_listing("atomos-scan").as_str())
    );
    assert_eq!(value(&entry, PROGRAM), b"atomos-scan");
    assert_eq!(read(&borrowed(&entry), &[AUTHORITY]), Ok(refused.clone()));
    for verdict in [Grade::Ask, Grade::Once, Grade::Allow] {
        let granted = Record {
            verdict,
            ..refused.clone()
        };
        let entry = stored(&granted, AUTHORITY.unit, "990");
        let message = value(&entry, "MESSAGE");
        assert!(
            !String::from_utf8_lossy(message).contains("may do"),
            "{verdict:?}: {}",
            String::from_utf8_lossy(message)
        );
        assert_eq!(read(&borrowed(&entry), &[AUTHORITY]), Ok(granted));
    }
    let person = Record {
        program: None,
        ..refused.clone()
    };
    let entry = stored(&person, AUTHORITY.unit, "990");
    assert!(!String::from_utf8_lossy(value(&entry, "MESSAGE")).contains("may do"));
    assert!(entry.iter().all(|(name, _)| name != PROGRAM));
    assert_eq!(read(&borrowed(&entry), &[AUTHORITY]), Ok(person));
    let mut twice = stored(&refused, AUTHORITY.unit, "990");
    twice.push((PROGRAM.to_owned(), b"other".to_vec()));
    assert_eq!(
        read(&borrowed(&twice), &[AUTHORITY]),
        Err(Error::Repeated(PROGRAM))
    );
}

/// Verifies: REQ-SEC-283. However long the rest of a refusal's sentence,
/// the listing it names is said whole at its end, and the sentence is no
/// longer than the record's bound; a program's name is a unit's name,
/// systemd's escape among it, or no program -- written or read, any other
/// is refused by the field's name; and an instance a socket started for
/// one connection names its template's listing, the one the build lays.
/// Technique: boundary (the longest name and one byte past it, an object
/// past the bound, an escape cut short), partition of the names. Oracle:
/// the bound and the listing's one path.
#[test]
fn a_refusal_s_listing_is_said_whole_and_a_program_is_a_unit_s_name() {
    let longest = format!("a{}", "b".repeat(PROGRAM_LONGEST - 1));
    let program = Program::new(&longest).expect("the longest name");
    let refused = Record {
        subject: "unix-process 77 of uid 61234".to_owned(),
        verb: "ask".to_owned(),
        object: "o".repeat(LONGEST * 2),
        verdict: Grade::Refuse,
        source: Source::Default,
        present: false,
        program: Some(program.clone()),
    };
    let message = refused.message();
    assert!(message.len() <= LONGEST, "{} bytes", message.len());
    assert!(
        message.ends_with(&format!("; what the program may do: {}", program.listing())),
        "{message}"
    );
    let entry = stored(&refused, AUTHORITY.unit, "990");
    assert_eq!(String::from_utf8_lossy(value(&entry, "MESSAGE")), message);
    // A unit's name, escaped as systemd escapes it, is listed by itself;
    // an instance a socket started for one connection, by its template,
    // whose one listing the build lays for every connection's.
    for (name, listed) in [
        ("atomos-ingress@admin", "atomos-ingress@admin"),
        (
            "atomos-profile@atomos-zfs-arc",
            "atomos-profile@atomos-zfs-arc",
        ),
        ("x", "x"),
        ("a:b_c.d", "a:b_c.d"),
        ("atomos-places-a\\x2db", "atomos-places-a\\x2db"),
        ("thing@0-10.0.0.1:22-10.0.0.2:5555", "thing"),
        ("thing@12-4711-1000", "thing"),
        ("thing@net-0", "thing@net-0"),
    ] {
        let program = Program::new(name).expect("a unit's name");
        assert_eq!(program.name(), name);
        assert_eq!(
            program.listing(),
            atomos_programs::rights_listing(listed),
            "{name}"
        );
    }
    let past = format!("{longest}c");
    for name in [
        "", ".hidden", "..", "a/b", "../etc", "a b", "a\nb", "a\\", "a\\q", "a\\x2", "a\\xzz",
        "\u{e9}", &past,
    ] {
        assert_eq!(
            Program::new(name),
            Err(Error::Malformed(PROGRAM)),
            "{name:?}"
        );
        let mut entry = stored(&refused, AUTHORITY.unit, "990");
        for (field, value) in &mut entry {
            if field == PROGRAM {
                *value = name.as_bytes().to_vec();
            }
        }
        assert_eq!(
            read(&borrowed(&entry), &[AUTHORITY]),
            Err(Error::Malformed(PROGRAM)),
            "{name:?}"
        );
    }
}

/// Verifies: REQ-SEC-283. The catalogue's entry of the access record says
/// that a refusal of a program names its listing, and spells no path of
/// it: the path is the table of programs' one, which the message itself
/// ends with -- a second spelling would be a second place to change.
/// Technique: partition over the entry's texts. Oracle: the one path
/// (`atomos_programs::RIGHTS_LISTINGS`).
#[test]
fn the_catalogue_names_the_listing_without_spelling_its_path() {
    let directory = atomos_programs::RIGHTS_LISTINGS.trim_start_matches('/');
    for text in [
        ACCESS_DECISION.subject,
        ACCESS_DECISION.explanation,
        ACCESS_DECISION.remedy,
    ] {
        assert!(!text.contains(directory), "{text}");
    }
    assert!(
        ACCESS_DECISION.explanation.contains(PROGRAM),
        "{}",
        ACCESS_DECISION.explanation
    );
    assert!(
        ACCESS_DECISION.remedy.contains("listing"),
        "{}",
        ACCESS_DECISION.remedy
    );
}

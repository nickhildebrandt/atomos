// SPDX-License-Identifier: Apache-2.0

//! The access record written in journald's native protocol and read back
//! only where a mediator's system unit wrote it.

use atomos_access::record::{Error, FIELDS, LONGEST, MESSAGE_ID, Mediator, Record, Source, read};
use atomos_access::verdict::Grade;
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
    }
}

/// The fields of a native-protocol datagram, as journald stores them:
/// each a name and its value.
fn fields(datagram: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut rest = datagram;
    while !rest.is_empty() {
        let end = rest.iter().position(|byte| *byte == b'\n').expect("a line");
        let line = &rest[..end];
        if let Some(equals) = line.iter().position(|byte| *byte == b'=') {
            out.push((
                String::from_utf8(line[..equals].to_vec()).expect("a name"),
                line[equals + 1..].to_vec(),
            ));
            rest = &rest[end + 1..];
        } else {
            let length = u64::from_le_bytes(rest[end + 1..end + 9].try_into().expect("8 bytes"));
            let length = usize::try_from(length).expect("a length");
            let value = rest[end + 9..end + 9 + length].to_vec();
            out.push((String::from_utf8(line.to_vec()).expect("a name"), value));
            rest = &rest[end + 9 + length + 1..];
        }
    }
    out
}

/// The entry journald would store for `record` written by `unit` as `uid`.
fn stored(record: &Record, unit: &str, uid: &str) -> Vec<(String, Vec<u8>)> {
    let mut entry = fields(&record.entry());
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
    assert_eq!(&names[..3], ["MESSAGE", "MESSAGE_ID", "PRIORITY"]);
    assert_eq!(&names[3..9], FIELDS);
    assert_eq!(entry[1].1, MESSAGE_ID.as_bytes());
    assert_eq!(MESSAGE_ID.len(), 32);
    assert_eq!(
        entry[0].1,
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
        assert_eq!(entry[2].1, priority);
        assert_eq!(read(&borrowed(&entry), &[AUTHORITY]), Ok(graded));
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
    invalid[3].1 = vec![0xff];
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
    assert!(entry[0].1.len() <= LONGEST);
}

proptest! {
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
    ) {
        let record = Record {
            subject,
            object,
            verb,
            verdict: Grade::ALL[verdict],
            source: Source::ALL[source],
            present,
        };
        let entry = stored(&record, AUTHORITY.unit, "990");
        prop_assert_eq!(read(&borrowed(&entry), &[AUTHORITY]), Ok(record));
    }
}

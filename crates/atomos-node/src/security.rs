// SPDX-License-Identifier: Apache-2.0

//! The security events among the journal's entries, as the Open
//! Cybersecurity Schema Framework classes them (OCSF 1.10.0,
//! <https://schema.ocsf.io/1.10.0/>): one table of data, [`TABLE`], keyed by
//! the entry's `MESSAGE_ID` and the system unit journald says wrote it, each
//! row naming the event's class, its activity, its outcome and which of the
//! entry's fields carry the class's own attributes.
//!
//! An entry a row names is a security event wherever it is shipped
//! (decision 0356; roadmap M7.55): its record
//! carries the event's OCSF attributes beside the entry's own fields, each
//! named `ocsf.` and its path in the class -- `ocsf.class_uid`,
//! `ocsf.user.name` -- numbers as integers, text as text, so that a SIEM
//! reads the class without a parser of atomos's words; and the project's
//! security receiver, where it names one (`telemetry.security`), is sent
//! these entries and no other ([`selected`]).
//!
//! **Who said it is journald's word, never the entry's.** Any process may
//! write any `MESSAGE_ID` -- a person's program too, by journald's own
//! socket. A row names the system unit its message comes from, and an
//! entry is the row's event only where journald's trusted field
//! `_SYSTEMD_UNIT`, which it takes from the sender's cgroup and no program
//! can write, names that unit: a person who forges a logon in their own
//! session's journal sends a SIEM nothing. An entry journald could not
//! attribute to its unit -- a sender that ended before journald read its
//! datagram (decision 0256, "the last entries of a program that ends") -- is
//! no event either: where the line cannot be drawn, nothing is said that may
//! be false.
//!
//! **The mapping is data, held to OCSF's own schema.** Every row's class,
//! activity, outcome and attribute paths are checked against the schema's
//! published files (`tests/ocsf.rs`, the files pinned by hash): the class's
//! number from its category's, the activity among its class's, every path
//! an attribute of its object, every attribute the class requires present,
//! each value of its type. A block that adds a security event of atomos's
//! -- a containment level, an intrusion detected, a finding of the
//! machine's checks -- adds its catalogue message and its row here, and the
//! test holds the row to the class it names.
//!
//! **What a row maps today**: logind's, which every machine says; and the
//! login daemon's outcomes, which no machine says yet -- its unit waits for
//! its carrier (roadmap M22.16), and its rows match nothing until that unit
//! runs under the name [`LOGIN`] says. No atomos program says a containment
//! level (M5.127), an intrusion detected (M5.78) or a finding of the
//! machine's checks (M7.16) yet; each adds its message and its row -- of
//! OCSF's Detection Finding (2004), Compliance Finding (2003) or
//! Vulnerability Finding (2002) -- as it does. Every row names the machine
//! the event is on as the endpoint it is to (`dst_endpoint.hostname`, from
//! journald's `_HOSTNAME`), which OCSF's Authentication asks of every event.
//!
//! | Message | Said by | OCSF class | Activity | Status |
//! | --- | --- | --- | --- | --- |
//! | systemd's `SESSION_START` | `systemd-logind.service` | Authentication (3002) | Logon (1) | Success |
//! | systemd's `SESSION_STOP` | `systemd-logind.service` | Authentication (3002) | Logoff (2) | Success |
//! | `login-authenticated` | `atomos-login.service` | Authentication (3002) | Logon (1) | Success |
//! | `login-guess-failed` | `atomos-login.service` | Authentication (3002) | Logon (1) | Failure |
//! | `login-refused` | `atomos-login.service` | Authentication (3002) | Logon (1) | Failure |
//! | `login-failed-closed` | `atomos-login.service` | Authentication (3002) | Logon (1) | Failure |
//!
//! logind's session is the logon OCSF means by its activity ("a new logon
//! session was requested", "a logon session was terminated"): the session
//! PAM opens once a person is authenticated, by `ssh`, the console or the
//! greeter alike. The login daemon's own outcome is the attempt, which
//! fails as often as a person mistypes, and is the event a SIEM counts
//! guesses by.

use atomos_catalogue::journal::MessageId;
use atomos_journal::entry::FieldName;
use atomos_journal::message::login::{
    ACCOUNT, LOGIN_AUTHENTICATED, LOGIN_FAILED_CLOSED, LOGIN_GUESS_FAILED, LOGIN_REFUSED, STATUS,
};

use crate::journal::file::Entry;
use crate::otlp::Value;

/// The version of OCSF's schema the events are classed by, as an event
/// says it in `metadata.version`.
pub const VERSION: &str = "1.10.0";

/// What an event's attributes are named after: `ocsf.` and the attribute's
/// path in its class.
pub const PREFIX: &str = "ocsf.";

/// The product an event comes from, as `metadata.product.name` says it.
pub const PRODUCT: &str = "atomos";

/// The field journald says the unit an entry came from in: its own, which
/// no program can write.
pub const UNIT: &str = "_SYSTEMD_UNIT";

/// The field an entry names its catalogue message in.
pub const MESSAGE_ID: &str = "MESSAGE_ID";

/// systemd-logind's unit, which says a session's start and end.
pub const LOGIND: &str = "systemd-logind.service";

/// The login daemon's unit, which says an authentication's outcome
/// (`atomos-login`, roadmap M22.16): the name its carrier gives it, as the
/// catalogue names it ([`atomos_journal::message::login::UNIT`]).
pub const LOGIN: &str = atomos_journal::message::login::UNIT;

/// systemd's `SD_MESSAGE_SESSION_START`: logind made a session for a
/// user (`sd-messages.h`; systemd's catalogue, "New session `@SESSION_ID@`
/// has been created for the user `@USER_ID@`").
pub const SESSION_START: MessageId = MessageId::new(0x8d45_620c_1a43_48db_b174_10da_57c6_0c66);

/// systemd's `SD_MESSAGE_SESSION_STOP`: a session ended ("Session
/// `@SESSION_ID@` has been terminated").
pub const SESSION_STOP: MessageId = MessageId::new(0x3354_9394_24b4_456d_9802_ca83_33ed_424a);

/// logind's field naming the user a session is of, by name.
pub const USER_ID: FieldName = FieldName::new("USER_ID");

/// logind's field naming the session.
pub const SESSION_ID: FieldName = FieldName::new("SESSION_ID");

/// journald's field naming the machine an entry was written on, by its
/// host name: the endpoint an event is to (OCSF's `dst_endpoint`).
pub const HOSTNAME: Field = Field::Trusted("_HOSTNAME");

/// A field of an entry that a row reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// One the entry's sayer writes.
    Said(&'static FieldName),
    /// One journald writes of every entry, from what it knows of the
    /// sender, and no sender can: its name begins with `_`, which no
    /// [`FieldName`] does.
    Trusted(&'static str),
}

impl Field {
    /// Its name, as the journal writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Said(name) => name.word(),
            Self::Trusted(name) => name,
        }
    }
}

/// An OCSF event class: its category's number and its own within it, as
/// the schema's `categories.json` and the class's file give them, and its
/// name, which names the class's file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Class {
    /// Its category's number (`category_uid`): 3, Identity & Access
    /// Management.
    pub category: u16,
    /// Its category's name, which names the directory of its file.
    pub category_name: &'static str,
    /// Its number within its category: the class file's `uid`.
    pub number: u16,
    /// Its name: the class file's `name`.
    pub name: &'static str,
}

impl Class {
    /// Its number across the schema (`class_uid`): the category's times a
    /// thousand and its own, as OCSF computes it.
    #[must_use]
    pub const fn uid(&self) -> i64 {
        self.category as i64 * 1000 + self.number as i64
    }
}

/// OCSF's Authentication (3002): "user attempts to log on or log off,
/// regardless of success".
pub const AUTHENTICATION: Class = Class {
    category: 3,
    category_name: "iam",
    number: 2,
    name: "authentication",
};

/// An event's outcome, OCSF's `status_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// 1, the activity succeeded.
    Success,
    /// 2, it failed.
    Failure,
}

impl Status {
    /// Its number.
    #[must_use]
    pub const fn id(self) -> i64 {
        match self {
            Self::Success => 1,
            Self::Failure => 2,
        }
    }
}

/// One row: an entry of `message` said by `unit` is an event of `class`'s
/// `activity` that ended as `status`, its `fields` each the class's
/// attribute at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    /// The entry's `MESSAGE_ID`.
    pub message: MessageId,
    /// The system unit journald says wrote it ([`UNIT`]).
    pub unit: &'static str,
    /// The event's class.
    pub class: Class,
    /// Its activity, among its class's (`activity_id`).
    pub activity: i64,
    /// Its outcome.
    pub status: Status,
    /// Each field of the entry that carries an attribute of the class, and
    /// the attribute's path: `user.name`.
    pub fields: &'static [(Field, &'static str)],
}

/// The identifier of `message`, one of the login service's messages, each
/// of which has one: a row of one without fails the build.
const fn identifier(message: &atomos_catalogue::Entry) -> MessageId {
    match message.message_id {
        Some(identifier) => identifier,
        None => panic!("a row's message has an identifier"),
    }
}

/// Every security event a machine says, as OCSF classes it.
pub static TABLE: &[Mapping] = &[
    Mapping {
        message: SESSION_START,
        unit: LOGIND,
        class: AUTHENTICATION,
        activity: 1,
        status: Status::Success,
        fields: &[
            (Field::Said(&USER_ID), "user.name"),
            (Field::Said(&SESSION_ID), "session.uid"),
            (HOSTNAME, "dst_endpoint.hostname"),
        ],
    },
    Mapping {
        message: SESSION_STOP,
        unit: LOGIND,
        class: AUTHENTICATION,
        activity: 2,
        status: Status::Success,
        fields: &[
            (Field::Said(&USER_ID), "user.name"),
            (Field::Said(&SESSION_ID), "session.uid"),
            (HOSTNAME, "dst_endpoint.hostname"),
        ],
    },
    Mapping {
        message: identifier(&LOGIN_AUTHENTICATED),
        unit: LOGIN,
        class: AUTHENTICATION,
        activity: 1,
        status: Status::Success,
        fields: &[
            (Field::Said(&ACCOUNT), "user.name"),
            (HOSTNAME, "dst_endpoint.hostname"),
        ],
    },
    Mapping {
        message: identifier(&LOGIN_GUESS_FAILED),
        unit: LOGIN,
        class: AUTHENTICATION,
        activity: 1,
        status: Status::Failure,
        fields: &[
            (Field::Said(&ACCOUNT), "user.name"),
            (Field::Said(&STATUS), "status_detail"),
            (HOSTNAME, "dst_endpoint.hostname"),
        ],
    },
    Mapping {
        message: identifier(&LOGIN_REFUSED),
        unit: LOGIN,
        class: AUTHENTICATION,
        activity: 1,
        status: Status::Failure,
        fields: &[
            (Field::Said(&ACCOUNT), "user.name"),
            (Field::Said(&STATUS), "status_detail"),
            (HOSTNAME, "dst_endpoint.hostname"),
        ],
    },
    Mapping {
        message: identifier(&LOGIN_FAILED_CLOSED),
        unit: LOGIN,
        class: AUTHENTICATION,
        activity: 1,
        status: Status::Failure,
        fields: &[
            (Field::Said(&ACCOUNT), "user.name"),
            (Field::Said(&STATUS), "status_detail"),
            (HOSTNAME, "dst_endpoint.hostname"),
        ],
    },
];

/// The text of `entry`'s field `name`, where it has one that is UTF-8.
fn text<'a>(entry: &'a Entry, name: &str) -> Option<&'a str> {
    entry
        .field(name)
        .and_then(|value| std::str::from_utf8(value).ok())
}

/// The identity a `MESSAGE_ID` names, where it is one as systemd writes it:
/// 32 hexadecimal digits and nothing else -- never a sign, a space or
/// fewer digits, which the radix reader alone would take. The catalogue's
/// one strict reader of an identifier ([`MessageId::read`]).
fn identity(said: &str) -> Option<MessageId> {
    MessageId::read(said)
}

/// The row `entry` is an event of, where it is one: its `MESSAGE_ID` a
/// row's, said by the row's unit as journald attributes it.
#[must_use]
pub fn mapping(entry: &Entry) -> Option<&'static Mapping> {
    let message = identity(text(entry, MESSAGE_ID)?)?;
    let unit = text(entry, UNIT)?;
    TABLE
        .iter()
        .find(|row| row.message == message && row.unit == unit)
}

/// Whether `entry` goes to the project's security receiver: an event of
/// [`TABLE`] that leaves the machine at all -- a person's own lines keep
/// their floor (decision 0122, item 6; [`crate::selection::shipped`]).
#[must_use]
pub fn selected(entry: &Entry) -> bool {
    crate::selection::shipped(entry) && mapping(entry).is_some()
}

/// OCSF's `severity_id` of a journal's `priority` (syslog's, RFC 5424), by
/// the one pairing of the two ([`atomos_journal::Priority::ocsf_severity`]),
/// which a finding's rating is said in too. None said, or none that is a
/// priority, is OCSF's unknown (0).
#[must_use]
pub fn severity(priority: Option<u8>) -> i64 {
    priority
        .and_then(atomos_journal::Priority::of_level)
        .map_or(0, |priority| i64::from(priority.ocsf_severity()))
}

/// The attribute named `path` in the class, as a record carries it.
fn attribute(path: &str, value: Value) -> (String, Value) {
    (format!("{PREFIX}{path}"), value)
}

/// The OCSF attributes of `entry`'s record, where it is a security event:
/// its class, category, activity and their type; its severity and outcome;
/// its time, `time_unix_nano` in milliseconds as OCSF's timestamps are; the
/// schema's version and the product; `uid`, the entry's name wherever it
/// lies ([`crate::records::uid`]); and each attribute its row's fields
/// carry, where the entry has the field.
#[must_use]
pub fn attributes(entry: &Entry, time_unix_nano: u64, uid: &str) -> Vec<(String, Value)> {
    let Some(row) = mapping(entry) else {
        return Vec::new();
    };
    let priority = text(entry, crate::records::PRIORITY).and_then(|said| said.parse().ok());
    let class = row.class.uid();
    let milliseconds = i64::try_from(time_unix_nano / 1_000_000).unwrap_or(i64::MAX);
    let mut out = vec![
        attribute("class_uid", Value::Int(class)),
        attribute("category_uid", Value::Int(i64::from(row.class.category))),
        attribute("activity_id", Value::Int(row.activity)),
        attribute("type_uid", Value::Int(class * 100 + row.activity)),
        attribute("severity_id", Value::Int(severity(priority))),
        attribute("status_id", Value::Int(row.status.id())),
        attribute("time", Value::Int(milliseconds)),
        attribute("metadata.version", Value::String(VERSION.to_owned())),
        attribute("metadata.product.name", Value::String(PRODUCT.to_owned())),
        attribute(
            "metadata.product.version",
            Value::String(atomos_version::STATED.to_owned()),
        ),
        attribute("metadata.uid", Value::String(uid.to_owned())),
    ];
    for (field, path) in row.fields {
        if let Some(value) = text(entry, field.word()) {
            out.push(attribute(path, Value::String(value.to_owned())));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::{Just, Strategy, any, prop_oneof, proptest};

    use super::{
        AUTHENTICATION, LOGIN, LOGIND, SESSION_START, SESSION_STOP, Status, TABLE, attributes,
        identity, mapping, selected, severity,
    };
    use crate::journal::file::Entry;
    use crate::otlp::Value;

    fn entry(fields: &[(&str, &str)]) -> Entry {
        Entry {
            sequence: [0; 16],
            seqnum: 1,
            realtime: 1,
            monotonic: 1,
            boot_id: [0; 16],
            fields: fields
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.as_bytes().to_vec()))
                .collect(),
            unread: Vec::new(),
        }
    }

    fn id(message: super::MessageId) -> String {
        message.to_string()
    }

    #[test]
    fn systemd_s_session_messages_are_named_as_systemd_names_them() {
        // sd-messages.h: SD_MESSAGE_SESSION_START, SD_MESSAGE_SESSION_STOP.
        assert_eq!(id(SESSION_START), "8d45620c1a4348dbb17410da57c60c66");
        assert_eq!(id(SESSION_STOP), "3354939424b4456d9802ca8333ed424a");
    }

    #[test]
    fn each_row_is_one_message_of_one_unit() {
        for (at, row) in TABLE.iter().enumerate() {
            assert!(
                TABLE[at + 1..]
                    .iter()
                    .all(|other| (other.message, other.unit) != (row.message, row.unit)),
                "{row:?}"
            );
            assert!(row.unit.ends_with(".service"), "{row:?}");
        }
        assert_eq!(AUTHENTICATION.uid(), 3002);
    }

    #[test]
    fn an_entry_is_an_event_only_where_journald_says_the_row_s_unit_wrote_it() {
        let start = id(SESSION_START);
        // Said by logind, as journald attributes it.
        let said = entry(&[("MESSAGE_ID", &start), ("_SYSTEMD_UNIT", LOGIND)]);
        assert_eq!(mapping(&said).map(|row| row.activity), Some(1));
        // The same identity from a person's session, from another unit, from
        // a sender journald could not attribute: no event.
        for forged in [
            entry(&[("MESSAGE_ID", &start), ("_SYSTEMD_UNIT", "session-3.scope")]),
            entry(&[("MESSAGE_ID", &start), ("_SYSTEMD_UNIT", LOGIN)]),
            entry(&[("MESSAGE_ID", &start)]),
        ] {
            assert_eq!(mapping(&forged), None, "{forged:?}");
            assert!(!selected(&forged));
        }
        // An identity that is none, or of no row.
        for other in ["not hexadecimal", "00000000000000000000000000000001"] {
            assert_eq!(
                mapping(&entry(&[("MESSAGE_ID", other), ("_SYSTEMD_UNIT", LOGIND)])),
                None
            );
        }
    }

    #[test]
    fn a_person_s_own_event_keeps_the_floor_of_what_leaves_the_machine() {
        // An event a person's own manager said below a warning stays on the
        // machine, as every line of theirs does (decision 0122, item 6):
        // the row's unit is a system unit, so this is the floor, said.
        let start = id(SESSION_START);
        let system = entry(&[("MESSAGE_ID", &start), ("_SYSTEMD_UNIT", LOGIND)]);
        assert!(selected(&system));
        let personal = entry(&[
            ("MESSAGE_ID", &start),
            ("_SYSTEMD_UNIT", LOGIND),
            ("_UID", "1000"),
            ("PRIORITY", "6"),
        ]);
        assert!(!selected(&personal));
    }

    #[test]
    fn a_priority_is_the_severity_the_one_pairing_gives_it() {
        assert_eq!(
            [
                None,
                Some(0),
                Some(1),
                Some(2),
                Some(3),
                Some(4),
                Some(5),
                Some(6),
                Some(7),
                Some(8)
            ]
            .map(severity),
            [0, 6, 5, 5, 4, 3, 2, 1, 1, 0]
        );
    }

    #[test]
    fn an_event_s_record_carries_its_class_and_the_attributes_its_fields_give() {
        let failed = id(super::identifier(
            &atomos_journal::message::login::LOGIN_GUESS_FAILED,
        ));
        let said = entry(&[
            ("MESSAGE_ID", &failed),
            ("_SYSTEMD_UNIT", LOGIN),
            ("PRIORITY", "5"),
            ("ATOMOS_LOGIN_ACCOUNT", "alice"),
            ("ATOMOS_LOGIN_STATUS", "PAM_AUTH_ERR"),
            ("_HOSTNAME", "gw"),
        ]);
        let got = attributes(&said, 1_700_000_000_123_456_789, "ab-01");
        let int = |value: i64| Value::Int(value);
        let text = |value: &str| Value::String(value.to_owned());
        assert_eq!(
            got,
            vec![
                ("ocsf.class_uid".to_owned(), int(3002)),
                ("ocsf.category_uid".to_owned(), int(3)),
                ("ocsf.activity_id".to_owned(), int(1)),
                ("ocsf.type_uid".to_owned(), int(300_201)),
                ("ocsf.severity_id".to_owned(), int(2)),
                ("ocsf.status_id".to_owned(), int(Status::Failure.id())),
                ("ocsf.time".to_owned(), int(1_700_000_000_123)),
                ("ocsf.metadata.version".to_owned(), text("1.10.0")),
                ("ocsf.metadata.product.name".to_owned(), text("atomos")),
                (
                    "ocsf.metadata.product.version".to_owned(),
                    text(atomos_version::STATED)
                ),
                ("ocsf.metadata.uid".to_owned(), text("ab-01")),
                ("ocsf.user.name".to_owned(), text("alice")),
                ("ocsf.status_detail".to_owned(), text("PAM_AUTH_ERR")),
                ("ocsf.dst_endpoint.hostname".to_owned(), text("gw")),
            ]
        );
        // A field the entry lacks gives no attribute; an entry of no row
        // none at all.
        let bare = entry(&[("MESSAGE_ID", &failed), ("_SYSTEMD_UNIT", LOGIN)]);
        let got = attributes(&bare, 0, "x");
        assert!(got.iter().all(|(name, _)| name != "ocsf.user.name"));
        assert_eq!(got[4], ("ocsf.severity_id".to_owned(), int(0)));
        assert_eq!(attributes(&entry(&[("MESSAGE", "hello")]), 0, "x"), []);
    }

    #[test]
    fn a_message_id_is_an_identity_only_as_systemd_writes_one() {
        let start = id(SESSION_START);
        assert_eq!(identity(&start), Some(SESSION_START));
        assert_eq!(identity(&start.to_ascii_uppercase()), Some(SESSION_START));
        // A sign, a space, a digit too few or too many, or a UUID's dashes:
        // no identity, though the radix reader takes some of them.
        for said in [
            format!("+{}", &start[1..]),
            format!(" {}", &start[1..]),
            start[1..].to_owned(),
            format!("{start}0"),
            format!("{}-{}", &start[..8], &start[9..]),
            String::new(),
        ] {
            assert_eq!(identity(&said), None, "{said:?}");
        }
    }

    /// A field's name: one a row or the selection reads, or any other.
    fn name() -> impl Strategy<Value = String> {
        prop_oneof![
            proptest::sample::select(vec![
                "MESSAGE_ID",
                "_SYSTEMD_UNIT",
                "PRIORITY",
                "USER_ID",
                "SESSION_ID",
                "ATOMOS_LOGIN_ACCOUNT",
                "ATOMOS_LOGIN_STATUS",
                "_HOSTNAME",
                "_UID",
                "_SYSTEMD_OWNER_UID",
                "_SYSTEMD_USER_UNIT",
            ])
            .prop_map(str::to_owned),
            "[A-Z_][A-Z0-9_]{0,12}",
        ]
    }

    /// A field's value as a hostile sender writes it: a row's identity in
    /// any spelling, a row's unit or one beside it, a priority, or any
    /// bytes, UTF-8 or not.
    fn value() -> impl Strategy<Value = Vec<u8>> {
        let identities: Vec<String> = TABLE
            .iter()
            .flat_map(|row| {
                let said = id(row.message);
                [
                    said.to_ascii_uppercase(),
                    format!("+{}", &said[1..]),
                    format!(" {said}"),
                    said.clone(),
                ]
            })
            .collect();
        let units: Vec<String> = TABLE
            .iter()
            .flat_map(|row| {
                [
                    row.unit.to_owned(),
                    format!("{} ", row.unit),
                    row.unit.to_ascii_uppercase(),
                    format!("user@1000.service/{}", row.unit),
                ]
            })
            .chain([String::new(), "user@1000.service".to_owned()])
            .collect();
        prop_oneof![
            proptest::sample::select(identities).prop_map(String::into_bytes),
            proptest::sample::select(units).prop_map(String::into_bytes),
            (0_u8..12).prop_map(|priority| priority.to_string().into_bytes()),
            vec(any::<u8>(), 0..48),
            Just(b"1000".to_vec()),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn a_hostile_entry_is_an_event_only_where_journald_names_the_row_s_unit(
            fields in vec((name(), value()), 0..14),
        ) {
            let said = Entry {
                sequence: [0; 16],
                seqnum: 1,
                realtime: 1,
                monotonic: 1,
                boot_id: [0; 16],
                fields,
                unread: Vec::new(),
            };
            let got = attributes(&said, 1, "x");
            if let Some(row) = mapping(&said) {
                proptest::prop_assert_eq!(
                    said.field("_SYSTEMD_UNIT"),
                    Some(row.unit.as_bytes())
                );
                proptest::prop_assert_eq!(
                    said.field("MESSAGE_ID")
                        .and_then(|value| std::str::from_utf8(value).ok())
                        .and_then(identity),
                    Some(row.message)
                );
                proptest::prop_assert_eq!(
                    &got[0],
                    &("ocsf.class_uid".to_owned(), Value::Int(row.class.uid()))
                );
            } else {
                proptest::prop_assert_eq!(got, Vec::new());
            }
            proptest::prop_assert!(!selected(&said) || crate::selection::shipped(&said));
        }
    }
}

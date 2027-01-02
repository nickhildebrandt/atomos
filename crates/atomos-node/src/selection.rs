// SPDX-License-Identifier: Apache-2.0

//! Which entries of the journal leave the machine (round 16, roadmap M7.5:
//! "clients filtered"): everything the system says -- the kernel, every
//! service, every unit of systemd's, a person's login as the services that
//! let them in say it -- and of what a person's own session says only what
//! went wrong, a warning or worse. The rest of a session's lines -- which
//! programs a person ran, what their desktop did -- stays in the machine's
//! own journal and nowhere else: data protection's minimisation (GDPR
//! Art. 5(1)(c)) and what a works council asks of a system that could
//! watch how people work (the Works Constitution Act,
//! Betriebsverfassungsgesetz, section 87(1) no. 6).
//!
//! The line is drawn by the entry, not by the machine: a machine has no
//! kind (a server is no "server" to atomos), and a person's session on a
//! server is a person's session too. An entry is a person's where journald
//! says it came from a person's session: a process of a person's account
//! (`_UID`), one in a session a person owns (`_SYSTEMD_OWNER_UID`), or a
//! unit of a user's manager (`_SYSTEMD_USER_UNIT`) whose account does not
//! read -- a manager runs as its account, and the manager systemd starts
//! for a system's account (`nobody`'s, a greeter's) is the system's. An account is a
//! person's by systemd's own ranges (`docs/UIDS-GIDS.md`), as decision 0122
//! counts one (`atomos_accounts::person::Rule::Systemd`): the regular
//! users, 1000 to 60000, and those systemd-homed makes, 60001 to 60513 --
//! not the dynamic users services run as (61184 to 65519), and not
//! `nobody`.
//!
//! An entry with a field that could not be read ([`Entry::unread`]) may be
//! a person's by that very field: it counts as one, and leaves the machine
//! only where it says a warning or worse. Where the line cannot be drawn,
//! it is drawn on the side of the person.
//!
//! **Where a person was.** A machine that learns networks -- a lease's
//! address, its router and its name servers, the name of a WLAN a person
//! joined and its access point's address -- has programs that manage them
//! and say what they learnt in their own text, at every level: NetworkManager
//! and `wpa_supplicant`, whose words are not atomos's. Their lines tell
//! where the machine, and the person with it, was (decision 0160: a
//! person's data is in no log that leaves, at any level). On such a machine
//! the build names them in the shipper's settings, by their units and by
//! the names they say their lines under ([`Withheld`], from the one list of
//! network programs, `atomos_config::withheld`), and no line of theirs
//! leaves it, at any level, whatever account it runs as; an entry with a
//! field unread may be theirs by that field, and stays too. What atomos's
//! own Network Manager says goes by the rest of the selection: its texts
//! say no address (foldtrainb4p3's mend), and once the shipper refuses a
//! person's fields (01-personalstays), none of what it learnt leaves. Nor
//! does a line of the kernel's below a warning leave such a machine: its
//! wireless stack says each access point's address at `info`, in its own
//! text -- by priority, not by the text, so that a driver's own words are
//! caught too; a warning or worse, a crash among them, still leaves, but
//! not a martian line or a crash record systemd-pstore keeps.

use std::collections::BTreeSet;

use atomos_accounts::person;

use crate::journal::file::Entry;

/// What a shipper sends its receiver: each of the project's receivers is
/// sent by a shipper of its own, its own unit with its own settings and
/// cursor, so that one away holds back nothing the other takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    /// The journal, as far as it leaves the machine ([`shipped`]):
    /// `telemetry.to`'s.
    Journal,
    /// The security events alone ([`crate::security::selected`]):
    /// `telemetry.security`'s (decision 0356).
    Security,
}

impl Selection {
    /// Whether `entry` is sent, where the build named `withheld`:
    /// `withheld` is the journal's alone: a security event is the system's
    /// word of an act, said by the services that act, never a program that
    /// manages a network.
    #[must_use]
    pub fn admits(self, entry: &Entry, withheld: &Withheld) -> bool {
        match self {
            Self::Journal => shipped(entry, withheld),
            Self::Security => crate::security::selected(entry),
        }
    }

    /// The program's command that ships it: `atomos-node ship-journal`,
    /// `atomos-node ship-security`.
    #[must_use]
    pub const fn command(self) -> &'static str {
        match self {
            Self::Journal => "ship-journal",
            Self::Security => "ship-security",
        }
    }

    /// Where its settings are: [`crate::settings::FILE`],
    /// [`crate::settings::SECURITY_FILE`].
    #[must_use]
    pub const fn settings(self) -> &'static str {
        match self {
            Self::Journal => crate::settings::FILE,
            Self::Security => crate::settings::SECURITY_FILE,
        }
    }

    /// Its cursor's file in the shippers' one state directory: how far
    /// each of journald's files was looked at for its receiver.
    #[must_use]
    pub const fn cursor(self) -> &'static str {
        match self {
            Self::Journal => crate::program::CURSOR,
            Self::Security => "security-cursor",
        }
    }

    /// What the name of its cursor begins with while a round is keeping
    /// it, until it takes [`Selection::cursor`]'s: its shipper's own, which
    /// only that shipper's next start takes away -- not the other's, which
    /// may be keeping its own in the same state directory just then.
    #[must_use]
    pub const fn staging(self) -> &'static str {
        match self {
            Self::Journal => crate::program::CURSOR_STAGING,
            Self::Security => ".security-cursor-",
        }
    }

    /// The selection a command of the program ships, where it names one.
    #[must_use]
    pub fn commanded(command: &str) -> Option<Self> {
        [Self::Journal, Self::Security]
            .into_iter()
            .find(|selection| selection.command() == command)
    }
}

/// The priority from which a person's line leaves the machine: a warning,
/// and everything worse (syslog's `LOG_WARNING`).
pub const WARNING: u8 = 4;

/// The priority of a line that says none: journald's, `LOG_INFO`.
pub const UNSAID: u8 = 6;

/// The programs whose every line stays on the machine, as the build names
/// them in the shipper's settings: on a machine that learns networks, the
/// programs that manage them whose text is another's (the module's
/// "Where a person was"). None on every other machine.
///
/// Each is named twice, by its unit and by the name it says its lines
/// under: journald names a line's unit (`_SYSTEMD_UNIT`) by the process's
/// control group, which it reads from `/proc` as the line arrives, and a
/// line a program says as it ends -- NetworkManager's last, naming the
/// links it leaves and the leases it cancels -- arrives after its process
/// is gone, with no unit; its name (`SYSLOG_IDENTIFIER`) is the program's
/// own, which another that takes it withholds nothing but its own lines.
///
/// And the kernel's, where the build says so: its lines below a warning --
/// its wireless stack says the address of each access point it
/// authenticates with, associates with and leaves at `info`, in its own
/// text and with no field that tells such a line apart, and a driver may
/// say one in words of its own: by priority, not by the text; a warning or
/// worse -- a crash, a failing disk -- still leaves. Its martian lines at
/// any level, which name a visited network's addresses and the link-layer
/// header of a frame from it ([`martian`]). And the crash records
/// systemd-pstore keeps of it ([`CRASH_RECORDS`]), which hold the crashed
/// boot's kernel log at every level: each stays on the machine, and the
/// shipper says that it lies there, without its text (the coordinator's
/// rulings of 2027-01-01). And the firewall's lines in the kernel's log, by
/// the words the build names them by ([`Withheld::and_the_firewall`]),
/// which say a packet's addresses and its frame's link-layer header at a
/// warning, as a martian line does (the coordinator's ruling of
/// 2027-01-01 on leasequiet's review, decision 4).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Withheld {
    /// Each unit, as journald names an entry's (`_SYSTEMD_UNIT`).
    units: BTreeSet<String>,
    /// Each program's name, as it says its lines under
    /// (`SYSLOG_IDENTIFIER`).
    identifiers: BTreeSet<String>,
    /// Whether the kernel's lines below a warning, its martian lines and
    /// its crash records stay.
    kernel: bool,
    /// The unit whose entries are the kernel's crash records, where they
    /// stay: [`CRASH_RECORDS`].
    crash_records: Option<String>,
    /// Each word a line of the firewall's in the kernel's log begins with,
    /// before a space, whose lines stay.
    firewall: BTreeSet<String>,
}

impl Withheld {
    /// The programs named by `units` and by `identifiers`.
    #[must_use]
    pub fn of<U, I>(units: U, identifiers: I) -> Self
    where
        U: IntoIterator<Item = String>,
        I: IntoIterator<Item = String>,
    {
        Self {
            units: units.into_iter().collect(),
            identifiers: identifiers.into_iter().collect(),
            kernel: false,
            crash_records: None,
            firewall: BTreeSet::new(),
        }
    }

    /// The same, and the firewall's lines in the kernel's log that begin
    /// with one of `words`, and a space, besides.
    #[must_use]
    pub fn and_the_firewall<W>(self, words: W) -> Self
    where
        W: IntoIterator<Item = String>,
    {
        Self {
            firewall: words.into_iter().collect(),
            ..self
        }
    }

    /// The words the firewall's lines that stay begin with, in their order
    /// as text.
    pub fn firewall(&self) -> impl Iterator<Item = &str> {
        self.firewall.iter().map(String::as_str)
    }

    /// The same, and the kernel's lines below a warning, its martian lines
    /// and its crash records besides.
    #[must_use]
    pub fn and_the_kernel(self) -> Self {
        Self {
            kernel: true,
            crash_records: Some(CRASH_RECORDS.to_owned()),
            ..self
        }
    }

    /// Whether the kernel's lines below a warning, its martian lines and
    /// its crash records stay.
    #[must_use]
    pub fn kernel(&self) -> bool {
        self.kernel
    }

    /// Whether `entry` is a crash record of the kernel's that stays
    /// ([`CRASH_RECORDS`]): what the shipper says lies on the machine.
    #[must_use]
    pub fn keeps_a_crash_record(&self, entry: &Entry) -> bool {
        self.crash_records.as_ref().is_some_and(|unit| {
            entry.field("_SYSTEMD_UNIT") == Some(unit.as_bytes())
                || entry.field("SYSLOG_IDENTIFIER") == Some(CRASH_RECORDER.as_bytes())
        })
    }

    /// The same, the crash records taken to be `unit`'s: a test's, over a
    /// journal of fixtures no crash record is among.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn crash_records_of(self, unit: &str) -> Self {
        Self {
            crash_records: Some(unit.to_owned()),
            ..self
        }
    }

    /// The units, in their order as text.
    pub fn units(&self) -> impl Iterator<Item = &str> {
        self.units.iter().map(String::as_str)
    }

    /// The programs' names, in their order as text.
    pub fn identifiers(&self) -> impl Iterator<Item = &str> {
        self.identifiers.iter().map(String::as_str)
    }

    /// Whether nothing is withheld: every entry goes by the rest of the
    /// selection alone.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.units.is_empty()
            && self.identifiers.is_empty()
            && !self.kernel
            && self.firewall.is_empty()
    }

    /// Whether `entry` stays for its program: its unit named, or its
    /// name; a kernel's line below a warning or a martian one, or a crash
    /// record of the kernel's, where the kernel's stay; a line of the
    /// firewall's in the kernel's log that begins with a word named; or --
    /// where anything is withheld -- a field unread, which could have named
    /// its program.
    #[must_use]
    pub fn holds(&self, entry: &Entry) -> bool {
        let named = |field: &str, among: &BTreeSet<String>| {
            entry
                .field(field)
                .and_then(|value| std::str::from_utf8(value).ok())
                .is_some_and(|value| among.contains(value))
        };
        let the_kernel_s = entry.field("_TRANSPORT") == Some(b"kernel".as_slice());
        !self.is_empty()
            && (!entry.unread.is_empty()
                || named("_SYSTEMD_UNIT", &self.units)
                || named("SYSLOG_IDENTIFIER", &self.identifiers)
                || self.keeps_a_crash_record(entry)
                || (self.kernel && the_kernel_s && (priority(entry) > WARNING || martian(entry)))
                || (the_kernel_s && self.the_firewall_s(entry)))
    }

    /// Whether `entry`'s text begins with a word of [`Self::firewall`], and
    /// a space: a line of the firewall's, said by the kernel's log.
    fn the_firewall_s(&self, entry: &Entry) -> bool {
        entry
            .field("MESSAGE")
            .and_then(|said| {
                let space = said.iter().position(|byte| *byte == b' ')?;
                std::str::from_utf8(said.get(..space)?).ok()
            })
            .is_some_and(|word| self.firewall.contains(word))
    }
}

/// The unit that writes the kernel's crash records into the journal at the
/// boot after a crash, each with the crashed boot's kernel log in a field
/// (`FILE`): systemd-pstore's.
pub const CRASH_RECORDS: &str = "systemd-pstore.service";

/// The name systemd-pstore says its lines under (`SYSLOG_IDENTIFIER`): a
/// oneshot early in the boot that says its crash record by datagram as it
/// ends, which journald may take up only once the process is gone, with no
/// unit (decision 0256 §1) -- so found by its writer too.
pub const CRASH_RECORDER: &str = "systemd-pstore";

/// Whether `entry`'s text is one of the kernel's martian lines, as Linux's
/// IPv4 routing says them (`net/ipv4/route.c`, under its `IPv4: ` prefix):
/// `martian source A from B, on dev D`, `martian destination A from B, dev
/// D`, and the frame's link-layer header after a martian source, `ll
/// header: ` and its bytes, the addresses of the frame's sender and
/// receiver among them.
#[must_use]
pub fn martian(entry: &Entry) -> bool {
    entry.field("MESSAGE").is_some_and(|said| {
        let said = said.strip_prefix(b"IPv4: ".as_slice()).unwrap_or(said);
        [
            b"martian source ".as_slice(),
            b"martian destination ",
            b"ll header: ",
        ]
        .iter()
        .any(|begins| said.starts_with(begins))
    })
}

/// Whether `entry` leaves the machine, where the build named `withheld`.
#[must_use]
pub fn shipped(entry: &Entry, withheld: &Withheld) -> bool {
    !withheld.holds(entry) && (!personal(entry) || priority(entry) <= WARNING)
}

/// Whether `entry` came from a person's session, or may have: a field of
/// it unread could have said so.
#[must_use]
pub fn personal(entry: &Entry) -> bool {
    let account = |field: &str| {
        entry
            .field(field)
            .and_then(|value| std::str::from_utf8(value).ok())
            .and_then(|value| value.parse::<u32>().ok())
    };
    // systemd's rule of a person's account, as decision 0122 counts one.
    let a_person_s =
        |field: &str| account(field).is_some_and(|account| person::Rule::Systemd.counts(account));
    !entry.unread.is_empty()
        || a_person_s("_UID")
        || a_person_s("_SYSTEMD_OWNER_UID")
        || (entry.field("_SYSTEMD_USER_UNIT").is_some() && account("_UID").is_none())
}

/// The priority `entry` says, from 0, the most urgent, to 7; journald's
/// [`UNSAID`] where it says none or none that reads.
#[must_use]
pub fn priority(entry: &Entry) -> u8 {
    entry
        .field("PRIORITY")
        .and_then(|value| std::str::from_utf8(value).ok())
        .and_then(|value| value.parse::<u8>().ok())
        .filter(|priority| *priority <= 7)
        .unwrap_or(UNSAID)
}

#[cfg(test)]
mod tests {
    use super::{
        CRASH_RECORDER, CRASH_RECORDS, Selection, Withheld, martian, personal, priority, shipped,
    };
    use crate::journal::file::Entry;

    /// No unit withheld: a machine that learns no network.
    fn none() -> Withheld {
        Withheld::default()
    }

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

    #[test]
    fn a_system_entry_leaves_the_machine_at_every_priority() {
        for level in ["0", "4", "6", "7"] {
            assert!(shipped(
                &entry(&[("_UID", "0"), ("PRIORITY", level)]),
                &none()
            ));
        }
        // The edges of the people's accounts: below and above them, a
        // system's, and systemd's dynamic users.
        for account in ["999", "60514", "61184", "65534"] {
            assert!(!personal(&entry(&[("_UID", account)])), "{account}");
        }
        assert!(shipped(&entry(&[]), &none()));
        // The manager systemd starts for a system's account: the system's.
        for account in ["0", "65534"] {
            assert!(
                !personal(&entry(&[
                    ("_SYSTEMD_USER_UNIT", "init.scope"),
                    ("_UID", account)
                ])),
                "{account}"
            );
        }
    }

    #[test]
    fn a_person_s_entry_leaves_only_from_a_warning_up() {
        for account in ["1000", "60000", "60001", "60513"] {
            assert!(personal(&entry(&[("_UID", account)])), "{account}");
        }
        assert!(personal(&entry(&[("_SYSTEMD_OWNER_UID", "1000")])));
        assert!(personal(&entry(&[("_SYSTEMD_USER_UNIT", "app.service")])));
        assert!(personal(&entry(&[
            ("_SYSTEMD_USER_UNIT", "app.service"),
            ("_UID", "1000")
        ])));
        for (level, leaves) in [
            ("0", true),
            ("3", true),
            ("4", true),
            ("5", false),
            ("7", false),
        ] {
            assert_eq!(
                shipped(&entry(&[("_UID", "1000"), ("PRIORITY", level)]), &none()),
                leaves,
                "{level}"
            );
        }
        // No priority said is journald's info, which stays.
        assert!(!shipped(&entry(&[("_UID", "1000")]), &none()));
    }

    #[test]
    fn an_entry_with_a_field_unread_counts_as_a_person_s() {
        // A system's account said, and a field unread that could have been
        // _SYSTEMD_OWNER_UID: the line is drawn on the person's side.
        let mut unread = entry(&[("_UID", "0"), ("PRIORITY", "6")]);
        unread.unread = vec!["a field compressed as no library here unpacks".to_owned()];
        assert!(personal(&unread));
        assert!(!shipped(&unread, &none()));
        // An error it says leaves, as a person's does.
        unread.fields[1].1 = b"3".to_vec();
        assert!(shipped(&unread, &none()));
    }

    #[test]
    fn a_priority_that_does_not_read_is_journald_s_info() {
        assert_eq!(priority(&entry(&[("PRIORITY", "2")])), 2);
        for unread in ["8", "-1", "warning", ""] {
            assert_eq!(priority(&entry(&[("PRIORITY", unread)])), 6, "{unread:?}");
        }
        assert_eq!(priority(&entry(&[])), 6);
        assert!(!personal(&entry(&[("_UID", "a person")])));
    }

    /// The programs a machine that learns networks withholds, as its build
    /// names them.
    fn learnt() -> Withheld {
        Withheld::of(
            [
                "NetworkManager.service".to_owned(),
                "wpa_supplicant.service".to_owned(),
            ],
            ["NetworkManager".to_owned(), "wpa_supplicant".to_owned()],
        )
        .and_the_kernel()
        .and_the_firewall(FIREWALL.map(str::to_owned))
    }

    /// The words the firewall's lines begin with, as a build names them
    /// (`atomos_config::filtering::FIREWALL_SAID`).
    const FIREWALL: [&str; 3] = ["atomos-forged", "atomos-blocked", "atomos-in-the-clear"];

    /// Verifies: REQ-OBSERVE-394. Technique: partition. Oracle:
    /// specification -- on a machine that learns networks, a withheld
    /// program's lines stay at every priority, whatever account wrote them;
    /// every other unit's go by the rest of the selection, as they do where
    /// nothing is withheld.
    #[test]
    fn a_withheld_unit_s_lines_stay_at_every_priority() {
        let withheld = learnt();
        for unit in ["NetworkManager.service", "wpa_supplicant.service"] {
            for level in ["0", "3", "4", "6", "7"] {
                for account in ["0", "996"] {
                    let line = entry(&[
                        ("_SYSTEMD_UNIT", unit),
                        ("_UID", account),
                        ("PRIORITY", level),
                        (
                            "MESSAGE",
                            "<info>  [1.5] device (wlan0): Activation: (wifi) connection 'Shop Floor' has security",
                        ),
                    ]);
                    assert!(withheld.holds(&line), "{unit} {level} {account}");
                    assert!(!shipped(&line, &withheld), "{unit} {level} {account}");
                    // Where nothing is withheld, the same line leaves, as
                    // every system's does.
                    assert!(shipped(&line, &none()), "{unit} {level} {account}");
                }
            }
        }
        // Another unit, the kernel, the atomos Network Manager and the
        // manager systemd speaks about the unit as: each by the rest of
        // the selection.
        for other in [
            entry(&[
                ("_SYSTEMD_UNIT", "atomos-network-manager.service"),
                ("_UID", "0"),
            ]),
            entry(&[("_SYSTEMD_UNIT", "ssh.service"), ("PRIORITY", "6")]),
            entry(&[("_TRANSPORT", "kernel"), ("PRIORITY", "4")]),
            entry(&[
                ("_SYSTEMD_UNIT", "init.scope"),
                ("UNIT", "NetworkManager.service"),
            ]),
            entry(&[("_SYSTEMD_UNIT", "NetworkManager.service.d"), ("_UID", "0")]),
        ] {
            assert!(!withheld.holds(&other), "{other:?}");
            assert!(shipped(&other, &withheld), "{other:?}");
        }
        let person = entry(&[
            ("_SYSTEMD_UNIT", "app.service"),
            ("_UID", "1000"),
            ("PRIORITY", "6"),
        ]);
        assert!(!shipped(&person, &withheld));
        assert_eq!(
            withheld.units().collect::<Vec<_>>(),
            ["NetworkManager.service", "wpa_supplicant.service"]
        );
        assert_eq!(
            withheld.identifiers().collect::<Vec<_>>(),
            ["NetworkManager", "wpa_supplicant"]
        );
        assert!(!withheld.is_empty());
        assert!(none().is_empty());
    }

    /// Verifies: REQ-OBSERVE-394. Technique: partition. Oracle: the
    /// measurement of a machine joining and leaving a WLAN (leasequiet,
    /// 2027-01-01) -- a line NetworkManager says as it ends arrives with no
    /// unit, its process gone, and stays by the name it says it under; a
    /// program named by its unit alone, or by its name alone, is withheld
    /// all the same.
    #[test]
    fn a_withheld_program_s_line_without_its_unit_stays_by_its_name() {
        let ending = entry(&[
            ("SYSLOG_IDENTIFIER", "NetworkManager"),
            ("_UID", "0"),
            ("PRIORITY", "6"),
            (
                "MESSAGE",
                "<info>  [1.5] dhcp4 (shop): canceled DHCP transaction",
            ),
        ]);
        assert!(learnt().holds(&ending) && !shipped(&ending, &learnt()));
        assert!(shipped(&ending, &none()));
        let by_name = Withheld::of([], ["NetworkManager".to_owned()]);
        assert!(!by_name.is_empty() && by_name.holds(&ending));
        let by_unit = Withheld::of(["NetworkManager.service".to_owned()], []);
        assert!(!by_unit.holds(&ending));
        assert!(by_unit.holds(&entry(&[("_SYSTEMD_UNIT", "NetworkManager.service")])));
        // Another program's name: by the rest of the selection.
        assert!(!learnt().holds(&entry(&[("SYSLOG_IDENTIFIER", "sshd")])));
    }

    /// Verifies: REQ-OBSERVE-394. Technique: error guessing. Oracle:
    /// specification -- a unit that is no UTF-8 names no withheld unit; a
    /// field unread, which could have named one, keeps the entry where a
    /// unit is withheld, at every priority, and leaves it to the person's
    /// rule where none is.
    #[test]
    fn an_entry_with_a_field_unread_stays_where_a_unit_is_withheld() {
        let withheld = learnt();
        let mut unread = entry(&[("_UID", "0"), ("PRIORITY", "2")]);
        unread.unread = vec!["a field compressed as no library here unpacks".to_owned()];
        assert!(withheld.holds(&unread));
        assert!(!shipped(&unread, &withheld));
        assert!(shipped(&unread, &none()));
        let mut foreign = entry(&[("PRIORITY", "2")]);
        foreign
            .fields
            .push(("_SYSTEMD_UNIT".to_owned(), vec![0xff, 0xfe]));
        assert!(!withheld.holds(&foreign));
        assert!(shipped(&foreign, &withheld));
    }

    /// Verifies: REQ-OBSERVE-394, REQ-OBSERVE-50. Technique:
    /// decision-table. Oracle: specification -- every combination of an
    /// entry's unit and name (a withheld program's, another's, none), a
    /// field unread or not, its account (the system's, a person's) and its
    /// priority (an error, info), on a machine that learns networks and on
    /// one that learns none: it leaves where no withheld program is its by
    /// unit or name and no field went unread on a machine that withholds,
    /// and, a person's or possibly a person's, only from a warning up. Each
    /// condition turns the verdict on a pair of rules.
    #[test]
    fn whether_an_entry_leaves_is_decided_by_each_of_its_conditions() {
        use atomos_testkit::decision_table::{Condition, judge};

        let conditions = [
            Condition {
                name: "machine",
                levels: &["learns networks", "learns none"],
            },
            Condition {
                name: "unit",
                levels: &["withheld", "another", "none"],
            },
            Condition {
                name: "name",
                levels: &["withheld", "another", "none"],
            },
            Condition {
                name: "unread",
                levels: &["no", "yes"],
            },
            Condition {
                name: "account",
                levels: &["system", "person"],
            },
            Condition {
                name: "priority",
                levels: &["error", "info"],
            },
            Condition {
                name: "transport",
                levels: &["the kernel", "a service"],
            },
        ];
        let judged = judge(
            &conditions,
            |rule| {
                let mut fields = vec![
                    ("_UID", if rule[4] == 0 { "0" } else { "1000" }),
                    ("PRIORITY", if rule[5] == 0 { "3" } else { "6" }),
                    (
                        "_TRANSPORT",
                        if rule[6] == 0 { "kernel" } else { "journal" },
                    ),
                ];
                match rule[1] {
                    0 => fields.push(("_SYSTEMD_UNIT", "NetworkManager.service")),
                    1 => fields.push(("_SYSTEMD_UNIT", "ssh.service")),
                    _ => {}
                }
                match rule[2] {
                    0 => fields.push(("SYSLOG_IDENTIFIER", "wpa_supplicant")),
                    1 => fields.push(("SYSLOG_IDENTIFIER", "sshd")),
                    _ => {}
                }
                let mut said = entry(&fields);
                if rule[3] == 1 {
                    said.unread = vec!["a field unread".to_owned()];
                }
                let withheld = if rule[0] == 0 { learnt() } else { none() };
                shipped(&said, &withheld)
            },
            |rule| {
                let held = rule[0] == 0
                    && (rule[1] == 0
                        || rule[2] == 0
                        || rule[3] == 1
                        || (rule[6] == 0 && rule[5] == 1));
                let a_person_s = rule[3] == 1 || rule[4] == 1;
                !held && (!a_person_s || rule[5] == 0)
            },
        )
        .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
        assert_eq!(judged.rules(), 288);
        for condition in [
            "machine",
            "unit",
            "name",
            "unread",
            "account",
            "priority",
            "transport",
        ] {
            assert!(
                judged.pair(condition).is_ok_and(|pair| pair.is_some()),
                "{condition}"
            );
        }
    }

    #[test]
    fn each_receiver_s_shipper_has_its_command_settings_and_cursor() {
        let selections = [Selection::Journal, Selection::Security];
        assert_eq!(
            selections.map(Selection::command),
            ["ship-journal", "ship-security"]
        );
        assert_eq!(
            selections.map(Selection::settings),
            ["/etc/atomos/telemetry", "/etc/atomos/telemetry-security"]
        );
        assert_eq!(
            selections.map(Selection::cursor),
            ["cursor", "security-cursor"]
        );
        for selection in selections {
            assert_eq!(Selection::commanded(selection.command()), Some(selection));
        }
        assert_eq!(Selection::commanded("ship"), None);
    }

    #[test]
    fn the_journal_s_shipper_sends_what_leaves_the_security_shipper_its_events_alone() {
        let line = entry(&[("MESSAGE", "hello"), ("_UID", "0")]);
        assert!(Selection::Journal.admits(&line, &none()));
        assert!(!Selection::Security.admits(&line, &learnt()));
        let logon = entry(&[
            ("MESSAGE_ID", "8d45620c1a4348dbb17410da57c60c66"),
            ("_SYSTEMD_UNIT", "systemd-logind.service"),
        ]);
        assert!(Selection::Journal.admits(&logon, &none()));
        assert!(Selection::Security.admits(&logon, &learnt()));
        // A withheld program's line leaves neither: the journal's shipper
        // withholds it, and it is no security event.
        let joined = entry(&[("_SYSTEMD_UNIT", "NetworkManager.service"), ("_UID", "0")]);
        assert!(Selection::Journal.admits(&joined, &none()));
        assert!(!Selection::Journal.admits(&joined, &learnt()));
        assert!(!Selection::Security.admits(&joined, &learnt()));
    }

    /// What the kernel's wireless stack said while a machine joined, left
    /// and roamed a WLAN, at `info`, as journald held it (leasequiet's
    /// measurement on the radio fixture, 2027-01-01): each line names the
    /// access point by its address.
    const ROAMED: [&str; 6] = [
        "shop: authenticate with 02:00:00:00:01:00 (local address=3c:22:fb:5a:10:01)",
        "shop: send auth to 02:00:00:00:01:00 (try 1/3)",
        "shop: authenticated",
        "shop: associate with 02:00:00:00:01:00 (try 1/3)",
        "shop: RX AssocResp from 02:00:00:00:01:00 (capab=0x1511 status=0 aid=1)",
        "shop: deauthenticating from 02:00:00:00:01:00 by local choice (Reason: 3=DEAUTH_LEAVING)",
    ];

    /// Verifies: REQ-OBSERVE-394. Technique: partition, boundary. Oracle:
    /// the measurement -- on a machine that learns networks, every line the
    /// kernel said of a WLAN it joined stays, at `notice`, `info` and
    /// `debug`, whatever its text; a warning or worse from the kernel still
    /// leaves, a crash among them; a service's line at `info` goes by the
    /// rest of the selection; and where nothing is withheld -- today's
    /// selection, the breaker -- each of the WLAN's lines would leave.
    #[test]
    fn the_kernel_s_lines_below_a_warning_stay_where_networks_are_learnt() {
        let kernel = Withheld::of([], []).and_the_kernel();
        assert!(!kernel.is_empty() && kernel.kernel() && !none().kernel());
        for said in ROAMED {
            for level in ["5", "6", "7"] {
                let line = entry(&[
                    ("_TRANSPORT", "kernel"),
                    ("SYSLOG_IDENTIFIER", "kernel"),
                    ("PRIORITY", level),
                    ("MESSAGE", said),
                ]);
                assert!(kernel.holds(&line) && !shipped(&line, &learnt()), "{said}");
                assert!(shipped(&line, &none()), "{said}");
            }
        }
        // A line with no priority is journald's `info`: it stays.
        assert!(!shipped(&entry(&[("_TRANSPORT", "kernel")]), &kernel));
        for level in ["0", "1", "2", "3", "4"] {
            let crash = entry(&[
                ("_TRANSPORT", "kernel"),
                ("PRIORITY", level),
                (
                    "MESSAGE",
                    "traps: atomos-node[812] general protection fault",
                ),
            ]);
            assert!(shipped(&crash, &kernel), "{level}");
        }
        let service = entry(&[("_TRANSPORT", "journal"), ("PRIORITY", "6")]);
        assert!(shipped(&service, &kernel));
    }

    /// Verifies: REQ-OBSERVE-394. Technique: partition. Oracle: the
    /// coordinator's ruling of 2027-01-01 (14:30) and Linux's words
    /// (`net/ipv4/route.c`) -- on a machine that learns networks, the
    /// kernel's martian lines stay at a warning, as Linux says them and with
    /// its `IPv4: ` prefix, and the link-layer header after them; another
    /// warning of the kernel's still leaves, and so does a service's line
    /// that says the same words; where nothing is withheld -- the breaker --
    /// each martian line leaves.
    #[test]
    fn the_kernel_s_martian_lines_stay_where_networks_are_learnt() {
        let martians = [
            "IPv4: martian source 10.9.0.1 from 10.9.0.77, on dev wlan0",
            "martian source 10.9.0.1 from 10.9.0.77, on dev wlan0",
            "IPv4: martian destination 127.0.0.9 from 10.9.0.77, dev wlan0",
            "ll header: 00000000: 3c 22 fb 5a 10 01 02 1e a5 e0 c1 e7 08 00",
        ];
        for said in martians {
            let line = entry(&[
                ("_TRANSPORT", "kernel"),
                ("PRIORITY", "4"),
                ("MESSAGE", said),
            ]);
            assert!(martian(&line), "{said}");
            assert!(!shipped(&line, &learnt()), "{said}");
            assert!(shipped(&line, &none()), "{said}");
            let service = entry(&[
                ("_TRANSPORT", "journal"),
                ("PRIORITY", "4"),
                ("MESSAGE", said),
            ]);
            assert!(shipped(&service, &learnt()), "{said}");
        }
        let redirect = entry(&[
            ("_TRANSPORT", "kernel"),
            ("PRIORITY", "4"),
            (
                "MESSAGE",
                "IPv4: host 10.9.0.1/if2 ignores redirects for 10.9.0.77 to 10.9.0.2",
            ),
        ]);
        assert!(!martian(&redirect) && shipped(&redirect, &learnt()));
        assert!(!martian(&entry(&[("_TRANSPORT", "kernel")])));
    }

    /// Verifies: REQ-OBSERVE-394. Technique: partition. Oracle: the
    /// coordinator's ruling of 2027-01-01 on leasequiet's review (decision
    /// 4) and nftables' log statement, which says its prefix first -- on a
    /// machine that learns networks, a line of the firewall's in the
    /// kernel's log, at a warning, with the packet's addresses and its
    /// frame's header, stays, of each word it begins with; a line of the
    /// kernel's whose first word only begins like one, or is one without a
    /// space after it, still leaves, and so does a service's line that says
    /// the same words; where the kernel's lines alone are withheld, and where
    /// nothing is -- the breakers --, each leaves.
    #[test]
    fn the_firewall_s_lines_stay_where_networks_are_learnt() {
        let kernel_s = |said: &str| {
            entry(&[
                ("_TRANSPORT", "kernel"),
                ("PRIORITY", "4"),
                ("MESSAGE", said),
            ])
        };
        let packet = "IN=wlan0 OUT= MAC=3c:22:fb:5a:10:01:02:1e:a5:e0:c1:e7:08:00 \
                      SRC=10.9.0.77 DST=10.9.0.15 LEN=60 PROTO=TCP SPT=40000 DPT=22 SYN";
        let kernel_alone = Withheld::of([], []).and_the_kernel();
        for said in [
            format!("atomos-forged public tcp/22: {packet}"),
            format!("atomos-blocked spamhaus: {packet}"),
            format!("atomos-in-the-clear unbound.service: {packet}"),
        ] {
            let line = kernel_s(&said);
            assert!(!shipped(&line, &learnt()), "{said}");
            assert!(shipped(&line, &kernel_alone), "{said}");
            assert!(shipped(&line, &none()), "{said}");
            let service = entry(&[
                ("_TRANSPORT", "journal"),
                ("PRIORITY", "4"),
                ("MESSAGE", &said),
            ]);
            assert!(shipped(&service, &learnt()), "{said}");
        }
        for said in [
            format!("atomos-forgedx public tcp/22: {packet}"),
            "atomos-forged".to_owned(),
            format!("xatomos-forged public tcp/22: {packet}"),
        ] {
            assert!(shipped(&kernel_s(&said), &learnt()), "{said}");
        }
        assert!(shipped(
            &entry(&[("_TRANSPORT", "kernel"), ("PRIORITY", "4")]),
            &learnt()
        ));
        assert_eq!(learnt().firewall().collect::<Vec<_>>(), {
            let mut words = FIREWALL.to_vec();
            words.sort_unstable();
            words
        });
        assert!(
            !Withheld::of([], [])
                .and_the_firewall(["a".to_owned()])
                .is_empty()
        );
    }

    /// Verifies: REQ-OBSERVE-394. Technique: partition. Oracle: the
    /// coordinator's ruling of 2027-01-01 (14:30) -- on a machine that
    /// learns networks, the crash record systemd-pstore writes at the boot
    /// after a crash, the crashed boot's kernel log in its `FILE`, stays,
    /// whatever its priority; where only programs are withheld, and where
    /// nothing is -- the breaker --, it leaves; another unit of systemd's
    /// goes by the rest of the selection.
    #[test]
    fn the_kernel_s_crash_record_stays_where_networks_are_learnt() {
        let crash = entry(&[
            ("_SYSTEMD_UNIT", CRASH_RECORDS),
            ("_UID", "0"),
            ("MESSAGE", "PStore dmesg-efi-179879600001001"),
            (
                "FILE",
                "<6>[ 12.5] shop: authenticate with 02:1e:a5:e0:c1:e7",
            ),
        ]);
        assert!(learnt().keeps_a_crash_record(&crash));
        assert!(!shipped(&crash, &learnt()));
        assert!(shipped(&crash, &none()));
        let programs = Withheld::of(["NetworkManager.service".to_owned()], []);
        assert!(!programs.keeps_a_crash_record(&crash) && shipped(&crash, &programs));
        // Said as it ended, taken up once it was gone: no unit, its name.
        let unitless = entry(&[
            ("SYSLOG_IDENTIFIER", CRASH_RECORDER),
            ("_UID", "0"),
            ("MESSAGE", "PStore dmesg-efi-179879600001001"),
        ]);
        assert!(learnt().keeps_a_crash_record(&unitless) && !shipped(&unitless, &learnt()));
        assert!(shipped(&unitless, &none()));
        let other = entry(&[("_SYSTEMD_UNIT", "systemd-journald.service"), ("_UID", "0")]);
        assert!(!learnt().keeps_a_crash_record(&other) && shipped(&other, &learnt()));
    }

    /// Verifies: REQ-OBSERVE-394. Technique: partition.
    /// Oracle: the coordinator's question of 2027-01-01 -- the security
    /// events' shipper is no way round the journal's rule: its selection
    /// takes an entry only where its `MESSAGE_ID` and its unit are a row's
    /// of its table ([`crate::security::TABLE`]), no row of which names a
    /// withheld program's unit, the crash records' unit or none (the
    /// kernel's lines have no unit). So on a machine that learns networks
    /// it takes none of what the journal's withholds -- a crash record, a
    /// martian line, the kernel's line naming an access point, a withheld
    /// program's line -- not even one that carries a row's very
    /// `MESSAGE_ID`; each of which the journal's rule holds. The breaker: the
    /// row's own event, said by its own unit, is taken.
    #[test]
    fn the_security_shipper_takes_nothing_the_journal_s_withholds() {
        let withheld = learnt();
        for row in crate::security::TABLE {
            assert!(
                row.unit != CRASH_RECORDS && !withheld.units().any(|unit| unit == row.unit),
                "{}",
                row.unit
            );
            let id = row.message.to_string();
            let kept = [
                entry(&[
                    ("_SYSTEMD_UNIT", CRASH_RECORDS),
                    ("_UID", "0"),
                    ("MESSAGE_ID", &id),
                    (
                        "FILE",
                        "<6>[ 12.5] shop: authenticate with 02:1e:a5:e0:c1:e7",
                    ),
                ]),
                entry(&[
                    ("SYSLOG_IDENTIFIER", CRASH_RECORDER),
                    ("_UID", "0"),
                    ("MESSAGE_ID", &id),
                ]),
                entry(&[
                    ("_TRANSPORT", "kernel"),
                    ("PRIORITY", "4"),
                    ("MESSAGE_ID", &id),
                    (
                        "MESSAGE",
                        "IPv4: martian source 10.9.0.1 from 10.9.0.77, on dev wlan0",
                    ),
                ]),
                entry(&[
                    ("_TRANSPORT", "kernel"),
                    ("PRIORITY", "6"),
                    ("MESSAGE_ID", &id),
                    (
                        "MESSAGE",
                        "shop: authenticate with 02:1e:a5:e0:c1:e7 (try 1/3)",
                    ),
                ]),
                entry(&[
                    ("_SYSTEMD_UNIT", "NetworkManager.service"),
                    ("_UID", "0"),
                    ("MESSAGE_ID", &id),
                    (
                        "MESSAGE",
                        "device (shop): Activation: (wifi) connection 'Shop Floor'",
                    ),
                ]),
            ];
            for said in &kept {
                assert!(withheld.holds(said), "{said:?}");
                assert!(!Selection::Security.admits(said, &withheld), "{said:?}");
                assert!(!Selection::Journal.admits(said, &withheld), "{said:?}");
            }
            let event = entry(&[
                ("_SYSTEMD_UNIT", row.unit),
                ("_UID", "0"),
                ("MESSAGE_ID", &id),
            ]);
            assert!(
                Selection::Security.admits(&event, &withheld),
                "{}",
                row.unit
            );
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-OBSERVE-394. Technique: property. Oracle:
        /// specification -- whatever a kernel's line says, where the
        /// kernel's lines stay it leaves exactly where it says a warning or
        /// worse and is no martian line: a martian line, or the link-layer
        /// header after one, stays at every priority. Half the lines drawn
        /// begin as a martian one does, with the routing code's prefix or
        /// without it.
        #[test]
        fn a_kernel_s_line_leaves_by_its_priority_unless_it_is_martian(
            said in proptest::prop_oneof![
                ".{0,120}",
                "(IPv4: )?(martian source |martian destination |ll header: ).{0,80}",
            ],
            level in 0u8..8,
        ) {
            let level = level.to_string();
            let line = entry(&[("_TRANSPORT", "kernel"), ("PRIORITY", &level), ("MESSAGE", &said)]);
            proptest::prop_assert_eq!(
                shipped(&line, &Withheld::of([], []).and_the_kernel()),
                level.as_str() <= "4" && !martian(&line),
                "{:?} at {}",
                said,
                level
            );
        }
    }
}

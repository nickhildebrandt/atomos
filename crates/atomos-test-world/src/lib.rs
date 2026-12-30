// SPDX-License-Identifier: Apache-2.0

//! The world file: what `atomos test` hands the prober of the world beyond
//! the machine under test's ways out -- its resolvers, its clocks, the pages
//! it is asked for, its providers, its disks -- a line each, and the line
//! itself, which the claims file is written in too.
//!
//! ## Why it is a crate of its own
//!
//! Both sides of §5 hold the format: `atomos-config` writes the world as the
//! build derives it and reads it back for what a test stands in for, and
//! `atomos-testd`, inside the prober's image, reads it to stand there. Each
//! once said for itself how many fields a kind of line has, and the two
//! drifted: the writer gave a pool the least bytes its members hold, the
//! prober's reader still took a pool's name and its disks alone, and refused
//! every world with a pool in it (stage 3 at 4ddb22d9). The escaping of a
//! field had drifted the same way, apart on what a backslash before any other
//! character is. No crate both sides may reach held either (§5d rule 28), so
//! this one holds both: each kind of line, by its word and the number of its
//! fields, and how a field is escaped. It depends on nothing of this project.
//!
//! ## The line
//!
//! Fields separated by a tab, the line ended by a newline. A field holds any
//! text: a backslash, a tab, a newline and a carriage return in it are
//! written as a backslash before `\`, `t`, `n` and `r` ([`escape`]), so that
//! no reader that ends a line at either kind of break -- the claims file's
//! is not [`read`] -- takes a field apart; read back, a backslash before any
//! other character, or at the very end of a field, is itself
//! ([`unescape`]).
//!
//! ## The world
//!
//! A line of the world is its [`Kind`]'s word and as many fields as the kind
//! says ([`Kind::fields`]); what each field means is each reader's to read,
//! and each reads the kinds it stands for and passes over the rest -- by the
//! kind, never by how many fields it has, which [`read`] has held to the
//! kind already.
//!
//! ## The world's clock
//!
//! On the virtual clock the prober asks the world's time a line at a time,
//! and `atomos test` answers it; that line is held here too ([`clock`]).
//!
//! ## The daemon's answers
//!
//! What the test daemon says of each claim, inside the machine and as the
//! prober, is a line `atomos test` reads its record of the run from; that
//! line is held here too ([`answer`]).
//!
//! ## The daemon's transcript
//!
//! Every line the test daemon says for its judge travels on a port of its
//! own as a numbered, framed record, which the daemon writes and every judge
//! reads by one definition, never off the serial console the kernel shares
//! ([`transcript`]).
//!
//! ## A service's coverage
//!
//! What the daemon answers of a service's code coverage in a coverage run
//! of `atomos test`, and where the service's runtime writes it, which the
//! build of a test image tells the service and the daemon reads
//! ([`coverage`]).
//!
//! ## How long a claim is given
//!
//! How long the daemon gives a command a claim runs, read from the claim's
//! argument vector, and how long `atomos test` therefore waits for the
//! daemon's answers -- no shorter, so that a claim's failure always reaches
//! the test with its own words ([`patience`]).
//!
//! ## The claims a test selects
//!
//! How a test names the claims it selects of a machine: those it says fail
//! where it boots it, read alike by the daemon it tells and by the test that
//! checks the answers; and those it leaves out or judges alone, which the
//! test, and `atomos test --leave-out`, expand by the same rule into the
//! ids the daemon is handed ([`selection`]).
//!
//! ## A test's steps
//!
//! A test of steps is written into the claims file as a claim of its own and
//! a claim each step, which `atomos test` reads to ask and do them; the
//! words of both sides are held here ([`steps`]).
//!
//! ## The kernel's refusals
//!
//! What `AppArmor` refused a machine under test is read by the daemon in
//! the machine's journal and by the harness on the machine's serial line,
//! and a breaker's own refusal is written by the build and read by the
//! daemon: one reader of the kernel's audit record and of a declared
//! refusal holds all three ([`refusal`], roadmap M4.97) -- and of a
//! console's lines, the serial line's, without the escape sequences a boot
//! colours them with ([`console`]).
//!
//! ## The long run's resources
//!
//! What the daemon on a machine on the virtual clock samples of its
//! resources through the long run, and judges by their slope, is said a
//! line each that `atomos test` reads; the judgement and the line are held
//! here too ([`endurance`]).
//!
//! ## What each copy was copied from
//!
//! The record of each file a machine copies -- its source's SHA-256 and the
//! mode its source gives it, a link's target, a tree's every entry -- that
//! `atomos test` lays in the test's layer for the daemon to hold the copies'
//! claims to, never a source's bytes ([`sources`]).
//!
//! ## The test's own slice
//!
//! What a test lays over the machine it boots runs apart from what the
//! machine runs: every unit of the test's own -- the daemon that answers
//! the claims, the access points it stands for -- in [`TEST_SLICE`], which
//! the build of a test image writes into each and the daemon reads a
//! process's slice by. A claim about the machine's own processes passes
//! over the test's by where they run, which no unit of the image's can be
//! placed in, never by a unit's name.
//!
//! ## A machine the test ended
//!
//! A daemon's transcript that stops before the summary of its round is
//! red, unless the harness said it ended the machine there, a word beside
//! the transcript that the record keeps and the claims job reads: one
//! writer and reader of the word and one judge for both ([`lost`]).

#![forbid(unsafe_code)]

pub mod answer;
pub mod clock;
pub mod console;
pub mod coverage;
pub mod early;
pub mod endurance;
pub mod lost;
pub mod patience;
pub mod refusal;
pub mod selection;
pub mod sources;
pub mod steps;
pub mod transcript;

/// A kind of line the world holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A resolver the machine forwards to: its address, and the name it
    /// proves over TLS (RFC 7858), or `-` where it is asked in the clear.
    Resolver,
    /// A time server the machine keeps its clock from: its name or address.
    Clock,
    /// How far the world's time is ahead of the true clock the prober keeps
    /// it from, in nanoseconds: a test's alone, which `atomos test` never
    /// writes -- a machine off for longer than its image is old has its
    /// world dated later than the host (decision 0207's saved time). The
    /// world's clock, its time servers' record and its certificates move
    /// with it. Read by [`offset`], by every reader alike.
    Offset,
    /// A page a test asks for over HTTPS: its host, port, path, the status it
    /// is answered with and the text it holds, or nothing.
    Page,
    /// A network of the machine's own `WireGuard` makes: its name, the
    /// machine's address with its prefix, the port, the address set aside
    /// for the test's own device, or `-`, and -- where one is -- the
    /// tunnel's profile as the build bound the machine with it, or `-`.
    Tunnel,
    /// A way out the machine is on at a fixed address: the network and the
    /// provider's router.
    Gateway,
    /// How the machine's vault opens at boot: `hypervisor` or `passphrase`.
    Vault,
    /// A provider a network dials: the network, the account and the vault
    /// entry the password is in.
    Provider,
    /// A name an operator's test asks the resolver for: the name and the
    /// address it names, or `-`.
    Name,
    /// A pool on disks of its own: its name, how many disks it is and the
    /// least bytes each member's partition is.
    Pool,
    /// A pool on a partition of the machine's own disk, a virtual
    /// machine's: its name, and how many bytes the partition is -- which a
    /// test lays on the disk it starts the machine from, as the installer
    /// lays it (decision 0141).
    Partition,
    /// What the machine is held to at least, which a test boots it on: its
    /// memory in bytes, and the least bytes its `NVMe` disk holds, `0`
    /// where it needs none (Q-513).
    Floor,
    /// The provider of a domain the machine keeps: the protocol, the server,
    /// the domain, the account or key's name, the vault entry the secret is
    /// in, and where the address is taken from, or `-`.
    Dyndns,
    /// A WLAN the machine joins: the network, the name it is broadcast under,
    /// the vault entry its passphrase is in, and the place the configuration
    /// refers to it at.
    Radio,
    /// A DNS threat feed the machine fetches: its word, the vault entry the
    /// feed's key or the collection's credentials are in, or `-`, and the
    /// URL of the project's TAXII 2.1 collection, or `-` for every other
    /// feed.
    Feed,
    /// The backup hub that pulls the machine: the hub's name, a machine of
    /// its project, and the machine's own.
    Hub,
    /// The receiver the machine ships its journal to (roadmap M7.5): its
    /// address, as the project's `telemetry.to` names it, and `metrics`
    /// where the machine ships its metrics there too (roadmap M7.2), `-`
    /// where it does not.
    Telemetry,
    /// The security receiver the machine sends its security events to
    /// (roadmap M7.55): its address, as the project's `telemetry.security.to`
    /// names it.
    Siem,
    /// A file an operator's test places on the machine just before it is
    /// asked, and removes after it (roadmap M3.151, decision 0277 §4): the
    /// test's claim, the path it is placed at, its mode in octal or `-`
    /// where the test writes none, and its owner. Neither its source nor
    /// its contents are the world's (Q-146): `atomos test` reads the source
    /// from the configuration it has just read and lays the contents in the
    /// test's layer, below [`FIXTURES`].
    Fixture,
    /// Another member of the machine's cluster (decision 0148): its name,
    /// which a test that boots it beside the machine takes away a while.
    Member,
    /// A prefix a tunnel of the machine carries (attack-r7-1): the tunnel's
    /// interface and the prefix, which a test's hostile DHCP server aims
    /// its routes at -- no route of a lease's may carry it past the
    /// tunnel.
    Carried,
    /// The other end of a link between sites the machine is an end of
    /// (Q-274): its name, on each network of whose a test that boots it
    /// beside the machine stands as a client, so that what crosses the
    /// link is asked from there (realuse-r12-1).
    Linked,
}

impl Kind {
    /// Every kind, in the order the world is written in.
    pub const ALL: [Self; 22] = [
        Self::Resolver,
        Self::Clock,
        Self::Offset,
        Self::Page,
        Self::Tunnel,
        Self::Gateway,
        Self::Vault,
        Self::Provider,
        Self::Name,
        Self::Pool,
        Self::Partition,
        Self::Floor,
        Self::Dyndns,
        Self::Radio,
        Self::Feed,
        Self::Hub,
        Self::Telemetry,
        Self::Siem,
        Self::Fixture,
        Self::Member,
        Self::Carried,
        Self::Linked,
    ];

    /// The word a line of the kind starts with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Resolver => "resolver",
            Self::Clock => "clock",
            Self::Offset => "offset",
            Self::Page => "page",
            Self::Tunnel => "tunnel",
            Self::Gateway => "gateway",
            Self::Vault => "vault",
            Self::Provider => "provider",
            Self::Name => "name",
            Self::Pool => "pool",
            Self::Partition => "partition",
            Self::Floor => "floor",
            Self::Dyndns => "dyndns",
            Self::Radio => "radio",
            Self::Feed => "feed",
            Self::Hub => "hub",
            Self::Telemetry => "telemetry",
            Self::Siem => "siem",
            Self::Fixture => "fixture",
            Self::Member => "member",
            Self::Carried => "carried",
            Self::Linked => "linked",
        }
    }

    /// How many fields follow the word.
    #[must_use]
    pub const fn fields(self) -> usize {
        match self {
            Self::Clock | Self::Offset | Self::Vault | Self::Siem | Self::Member | Self::Linked => {
                1
            }
            Self::Resolver
            | Self::Gateway
            | Self::Name
            | Self::Partition
            | Self::Hub
            | Self::Floor
            | Self::Telemetry
            | Self::Carried => 2,
            Self::Provider | Self::Pool | Self::Feed => 3,
            Self::Fixture | Self::Radio => 4,
            Self::Tunnel | Self::Page => 5,
            Self::Dyndns => 6,
        }
    }

    /// The kind a line starting with `word` is, if any is.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == word)
    }

    /// Every kind's word, as a sentence names them: each in backquotes, the
    /// last after `or`.
    #[must_use]
    pub fn listed() -> String {
        let last = Self::ALL.len() - 1;
        let mut out = String::new();
        for (index, kind) in Self::ALL.iter().enumerate() {
            out.push_str(match index {
                0 => "",
                _ if index == last => " or ",
                _ => ", ",
            });
            out.push('`');
            out.push_str(kind.word());
            out.push('`');
        }
        out
    }
}

/// A line of the world, read: its kind, and its fields unescaped -- as many
/// as the kind has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Its kind.
    pub kind: Kind,
    /// Its fields after the word.
    pub fields: Vec<String>,
}

/// A world that is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line of no kind there is.
    #[error(
        "world, line {line}: {word:?} is no kind of line -- a line is {}, and its fields",
        Kind::listed()
    )]
    Unknown {
        /// The line, counted from one.
        line: usize,
        /// The word it starts with.
        word: String,
    },
    /// A line of a kind, with another number of fields than the kind has.
    #[error("world, line {line}: a `{}` line has {} field(s) after its word, not {given}", kind.word(), kind.fields())]
    Fields {
        /// The line, counted from one.
        line: usize,
        /// Its kind.
        kind: Kind,
        /// How many fields it has after its word.
        given: usize,
    },
}

/// The line of `kind` with `fields`, each escaped, ended by a newline.
///
/// `fields` are as many as the kind has: a build with debug assertions
/// stops at any other number, and the writer's own tests read every world
/// it writes back with [`read`], which refuses one.
#[must_use]
pub fn written(kind: Kind, fields: &[&str]) -> String {
    debug_assert_eq!(
        fields.len(),
        kind.fields(),
        "a `{}` line has {} field(s) after its word",
        kind.word(),
        kind.fields()
    );
    let mut out = String::from(kind.word());
    for field in fields {
        out.push('\t');
        out.push_str(&escape(field));
    }
    out.push('\n');
    out
}

/// Every line of `world`, in its order.
///
/// # Errors
///
/// [`Error`] for the first line of no kind there is, or with another number
/// of fields than its kind has.
pub fn read(world: &str) -> Result<Vec<Line>, Error> {
    // Split at each newline alone: `str::lines` would take a carriage return
    // before one as part of the ending, and a field ending in one would be
    // read back short.
    world
        .split_terminator('\n')
        .enumerate()
        // A line with nothing on it holds nothing: a world the test joins of
        // several machines' may hold one between them.
        .filter(|(_, text)| !text.is_empty())
        .map(|(index, text)| {
            let mut fields = text.split('\t').map(unescape);
            let first = fields.next().unwrap_or_default();
            let kind = Kind::named(&first).ok_or(Error::Unknown {
                line: index + 1,
                word: first,
            })?;
            let fields: Vec<String> = fields.collect();
            if fields.len() != kind.fields() {
                return Err(Error::Fields {
                    line: index + 1,
                    kind,
                    given: fields.len(),
                });
            }
            Ok(Line { kind, fields })
        })
        .collect()
}

/// The field of an [`Kind::Offset`] line, read: how many nanoseconds the
/// world's time is ahead of the true clock, a decimal, behind where it is
/// negative; none for a field that is no such count. The one reading of
/// the line, both the prober's, which moves its clock by it, and
/// `atomos-config`'s, which reads the world back.
#[must_use]
pub fn offset(field: &str) -> Option<i64> {
    field.parse().ok()
}

/// A field, with the four characters that would break a line taken out.
#[must_use]
pub fn escape(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    for character in field.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(character),
        }
    }
    out
}

/// A field as it was before [`escape`]: a backslash before `\`, `t`, `n`
/// and `r` is a backslash, a tab, a newline and a carriage return; before anything else, or at the
/// very end of a field, it is itself, and takes nothing with it.
#[must_use]
pub fn unescape(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    let mut characters = field.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            out.push(character);
            continue;
        }
        match characters.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('\\') | None => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

/// The slice every unit of a test's own runs in (see the crate's
/// documentation): beneath `atomos.slice`, as systemd places a slice whose
/// name holds a dash, and made by systemd as the first unit in it starts.
pub const TEST_SLICE: &str = "atomos-test.slice";

/// The memory `atomos test` gives the prober's machine, in mebibytes:
/// Debian, nmap, and a namespace per wire. Said here, where both sides
/// reach it: `atomos test`, which starts the prober, and the acceptance
/// tests that declare what the machines of their boots are given
/// (`atomos_testkit::qemu::Machines`).
pub const PROBER_MEMORY: std::num::NonZeroU64 = std::num::NonZeroU64::MIN.saturating_add(1535);

/// Where a test image carries the world's file -- the one `atomos test`
/// reads out of the image's `.world` -- for the daemon on the machine: what
/// it reads the files its operator's tests place from ([`Kind::Fixture`]).
pub const WORLD: &str = "/usr/lib/atomos/world";

/// The daemon's own directory of the files the operator's tests place
/// (roadmap M3.151): each below it at the path it is placed at --
/// `/srv/import/readings.csv` at
/// `/usr/lib/atomos/fixtures/srv/import/readings.csv` -- with the mode it is
/// placed with. Laid in the test's layer alone, never in what ships.
pub const FIXTURES: &str = "/usr/lib/atomos/fixtures";

/// The drop-in of journald's by which a test image forwards the journal to
/// its console (Q-184): its path and its text. A file of journald's, not the
/// kernel's `systemd.journald.forward_to_console`, which overrides every
/// file of journald's and so could not be taken away for the attack round
/// ([`ROUND_OFF_THE_CONSOLE`]). Laid in the test's layer alone.
pub const JOURNAL_ON_THE_CONSOLE: (&str, &str) = (
    "/etc/systemd/journald.conf.d/50-atomos-test-console.conf",
    "# The test image's: the journal on the console, where a harness that\n\
     # cannot log in reads why a service failed (Q-184). The test daemon\n\
     # takes it away for the attack round.\n\
     [Journal]\n\
     ForwardToConsole=yes\n",
);

/// The unit by which a test image hands its journal to the harness on the
/// port the harness gives it (docs/boot/testd.md, "Its journal, as it is
/// written"): the socket journald forwards every entry to, started as the
/// port appears. A stop of the machine is judged from the journal only
/// where its start, or its copier's ([`JOURNAL_COPIED`]), came before it
/// (`atomos_testkit::stops`). Laid in the test's layer
/// alone.
pub const JOURNAL_HANDED: &str = "atomos-test-journal.socket";

/// What a breaker's drop-in over a unit is named, under
/// `/run/systemd/system/<unit>.d/` with `.conf` after it: the breakers the
/// build writes lay it, and the test daemon finds by it the unit a break
/// holds broken, whose own refusals while it is broken belong to the
/// breaking round (row d5f9030a48).
pub const BROKEN_DROP_IN: &str = "atomos-broken";

/// The beginning of the name of each instance of the copier
/// [`JOURNAL_HANDED`] starts for journald's connection, which writes what
/// journald forwards onto the port: its start, too, says the hand-over
/// took. Laid in the test's layer alone.
pub const JOURNAL_COPIED: &str = "atomos-test-journal@";

/// The directory of [`JOURNAL_COPIED`]'s instances, under `/run`, which a
/// boot begins empty: an instance keeps there ([`JOURNAL_HANDED_UP_TO`])
/// the last entry of the boot it handed over as its connection ends, so
/// that the next -- journald started again in the boot, or its connection
/// refused while the last instance still ran -- hands over from there and
/// not from the boot's first entry again. Kept as an instance stops; laid
/// in the test's layer alone.
pub const JOURNAL_COPIERS_RUN: &str = "atomos-test-journal";

/// The file in [`JOURNAL_COPIERS_RUN`] that holds the last entry of the
/// boot handed over, as journald forwards an entry.
pub const JOURNAL_HANDED_UP_TO: &str = "/run/atomos-test-journal/handed";

/// What the copier writes as the `_TRANSPORT` of an entry of its own, put
/// into the boot's copy where entries before the one after it were not all
/// handed over, its `MESSAGE` why: a copy that holds one fails the harness's
/// judge. journald alone gives an entry its `_TRANSPORT` and knows none of
/// this name, so that no process on the machine can write one
/// (systemd.journal-fields(7), "Trusted Journal Fields").
pub const JOURNAL_LACKS: &str = "atomos-test-journal-lacks";

/// The drop-in by which the test daemon takes the journal off the console
/// for the attack round, read after [`JOURNAL_ON_THE_CONSOLE`] and before
/// a breaker's (`zz-atomos-broken.conf`), in `/run`, which a start empties:
/// its path and its text. No installed machine forwards the journal to a
/// console; a test image's journald, starved beside a fork bomb while it
/// writes to the serial line, held the console's lock, and PID 1's own
/// writes there with it, until no start of the base's began (measurement
/// 0491). The daemon's own lines reach the console all the same: its unit
/// forwards its own stream (`StandardOutput=journal+console`).
pub const ROUND_OFF_THE_CONSOLE: (&str, &str) = (
    "/run/systemd/journald.conf.d/60-atomos-attack-round.conf",
    "# The test daemon's, for the attack round alone: the journal off the\n\
     # console, as no installed machine forwards it (measurement 0491).\n\
     [Journal]\n\
     ForwardToConsole=no\n",
);

/// What `atomos test`'s stand-in for atomos Setup says before the
/// fingerprint of the device's own key it made (D-20261224-0120), the text
/// of its message `test-setup-key-made`: what a test compares two
/// installations of one image by, never the key.
pub const DEVICE_KEY_MADE: &str = "the device's own key is made, its fingerprint ";

/// The word that starts `atomos test`'s stand-in for atomos Setup in its
/// definition of atomos's NV indices, `<program> nv <count>`, which the
/// test's layer writes and the program reads (decision 0094 as amended
/// 2026-12-26).
pub const SETUP_NV: &str = "nv";

/// Where `atomos test` lays its stand-in for atomos Setup's program, beside
/// the test's daemon: where the test's layer writes it, and what a claim's
/// breaker runs.
pub const SETUP_PROGRAM: &str = "/usr/lib/atomos/atomos-test-setup";

/// The word after [`SETUP_NV`] by which a claim's breaker lowers the record
/// of the last version marked good by one, what it held kept in the file
/// named after it -- nothing kept where it is not written --
/// `<program> nv lower <kept>`; written, as only a start of atomos's
/// writes it, under its write policy, PCR 7 of the
/// start (decision 0094 as amended 2026-12-26).
pub const SETUP_NV_LOWER: &str = "lower";

/// The word after [`SETUP_NV`] by which a claim reads an index's bytes as
/// the TPM answers them, not as atomos's reading of its indices judges
/// them: `<program> nv read <handle>`, the bytes on its standard output.
pub const SETUP_NV_READ: &str = "read";

/// The word after [`SETUP_NV`] by which the mend writes back what
/// [`SETUP_NV_LOWER`] kept: `<program> nv restore <kept>`.
pub const SETUP_NV_RESTORE: &str = "restore";

/// The word after [`SETUP_NV`] by which a claim's breaker sets another
/// program's index at the handle of one of atomos's -- the ledger's anchor
/// where it was never counted, else the record of the count it was begun
/// at -- which index and what it held kept in the file named after it:
/// `<program> nv foreign <kept>` (decision 0094 as amended 2026-12-26).
pub const SETUP_NV_FOREIGN: &str = "foreign";

/// The word after [`SETUP_NV`] by which the mend takes the index
/// [`SETUP_NV_FOREIGN`] set away and defines atomos's there again, as it
/// held: `<program> nv own <kept>`.
pub const SETUP_NV_OWN: &str = "own";

/// Where a test's layer carries the record of what each file the machine
/// copies was copied from (roadmap M3.227, [`sources`]), for the daemon to
/// hold the copies' claims to: laid by `atomos test` where it tests the
/// project, root's alone, and never in what ships.
pub const SOURCES: &str = "/usr/lib/atomos/sources";

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Kind, Line, escape, offset, read, unescape, written};

    #[test]
    fn an_offset_is_a_signed_count_of_nanoseconds_and_nothing_else() {
        // Equivalence classes and the boundaries of i64; oracle: the count
        // the field writes, as the test that hands the line writes it.
        for (field, ahead) in [
            ("0", 0),
            ("7862400000000000", 7_862_400_000_000_000),
            ("-86400000000000", -86_400_000_000_000),
            ("9223372036854775807", i64::MAX),
            ("-9223372036854775808", i64::MIN),
        ] {
            assert_eq!(offset(field), Some(ahead), "{field}");
        }
        // No count: a word, nothing, a fraction, past i64 either way.
        for field in [
            "soon",
            "",
            "1.5",
            "9223372036854775808",
            "-9223372036854775809",
        ] {
            assert_eq!(offset(field), None, "{field}");
        }
    }

    #[test]
    fn every_kind_is_named_by_its_own_word_and_no_other() {
        let mut words: Vec<&str> = Kind::ALL.iter().map(|kind| kind.word()).collect();
        for kind in Kind::ALL {
            assert_eq!(Kind::named(kind.word()), Some(kind));
            assert!(kind.fields() >= 1, "{kind:?}");
        }
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), Kind::ALL.len());
        for none in ["", "Pool", "pools", "world"] {
            assert_eq!(Kind::named(none), None, "{none}");
        }
    }

    #[test]
    fn a_pool_is_its_name_its_disks_and_the_least_its_members_hold() {
        // The line stage 3 found the prober refusing at 4ddb22d9.
        assert_eq!(
            read("pool\tdata\t2\t536870912\n"),
            Ok(vec![Line {
                kind: Kind::Pool,
                fields: vec!["data".to_owned(), "2".to_owned(), "536870912".to_owned()],
            }])
        );
        assert_eq!(
            read("resolver\t9.9.9.9\tdns.quad9.net\npool\tdata\t2\n"),
            Err(Error::Fields {
                line: 2,
                kind: Kind::Pool,
                given: 2
            })
        );
    }

    #[test]
    fn a_virtual_machine_s_pool_is_its_name_and_its_partition_s_bytes() {
        assert_eq!(
            read("partition\tdata\t8589934592\n"),
            Ok(vec![Line {
                kind: Kind::Partition,
                fields: vec!["data".to_owned(), "8589934592".to_owned()],
            }])
        );
        assert_eq!(
            read("partition\tdata\t1\t8589934592\n"),
            Err(Error::Fields {
                line: 1,
                kind: Kind::Partition,
                given: 3
            })
        );
    }

    /// Verifies: REQ-PLANE-20. Technique: syntax. Oracle: specification.
    #[test]
    fn a_floor_is_the_machine_s_memory_and_its_nvme_disk_s_bytes() {
        // Q-513: the Management Plane's machine, 16 GiB and 256 GB on NVMe.
        assert_eq!(
            read("floor\t17179869184\t256000000000\n"),
            Ok(vec![Line {
                kind: Kind::Floor,
                fields: vec!["17179869184".to_owned(), "256000000000".to_owned()],
            }])
        );
        assert_eq!(
            read("floor\t17179869184\n"),
            Err(Error::Fields {
                line: 1,
                kind: Kind::Floor,
                given: 1
            })
        );
    }

    #[test]
    fn a_test_s_file_is_its_claim_place_mode_and_owner_alone() {
        // Roadmap M3.151, Q-146: four fields -- never the file's source,
        // nor its contents.
        assert_eq!(
            read("fixture\ttests:imported\t/srv/import/readings.csv\t-\troot\n"),
            Ok(vec![Line {
                kind: Kind::Fixture,
                fields: ["tests:imported", "/srv/import/readings.csv", "-", "root"]
                    .map(str::to_owned)
                    .to_vec(),
            }])
        );
        // A line that names a source and the file that names it is none.
        assert_eq!(
            read("fixture\ttests:imported\t/srv/x\t-\troot\tmachine\tx.csv\n"),
            Err(Error::Fields {
                line: 1,
                kind: Kind::Fixture,
                given: 6
            })
        );
    }

    #[test]
    fn a_line_of_no_kind_or_of_another_length_is_refused_where_it_is() {
        assert_eq!(read(""), Ok(Vec::new()));
        // An empty line holds nothing, and is counted.
        assert_eq!(
            read("clock\tntp.example\n\nweather\n"),
            Err(Error::Unknown {
                line: 3,
                word: "weather".to_owned()
            })
        );
        assert_eq!(
            read("\nresolver\t192.0.2.53\t-\n").map(|lines| lines.len()),
            Ok(1)
        );
        let refused = read("vault\tpassphrase\nweather\tsunny\n").expect_err("refused");
        assert_eq!(
            refused,
            Error::Unknown {
                line: 2,
                word: "weather".to_owned()
            }
        );
        let text = refused.to_string();
        assert!(
            text.starts_with("world, line 2: \"weather\" is no kind of line"),
            "{text}"
        );
        let refused = read("vault\n").expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "world, line 1: a `vault` line has 1 field(s) after its word, not 0"
        );
    }

    #[test]
    fn a_field_is_escaped_and_read_back_as_it_was() {
        assert_eq!(escape("a\\b\tc\nd\re"), "a\\\\b\\tc\\nd\\re");
        assert_eq!(unescape("a\\\\b\\tc\\nd\\re"), "a\\b\tc\nd\re");
        // A backslash before anything else, or at the end, is itself.
        assert_eq!(unescape("C:\\x"), "C:\\x");
        assert_eq!(unescape("end\\"), "end\\");
        assert_eq!(
            written(
                Kind::Page,
                &["status.example", "443", "/", "200", "all\twell\n"]
            ),
            "page\tstatus.example\t443\t/\t200\tall\\twell\\n\n"
        );
    }

    #[test]
    fn the_kinds_are_listed_as_a_sentence_names_them() {
        assert_eq!(
            Kind::listed(),
            "`resolver`, `clock`, `offset`, `page`, `tunnel`, `gateway`, `vault`, `provider`, \
             `name`, `pool`, `partition`, `floor`, `dyndns`, `radio`, `feed`, `hub`, \
             `telemetry`, `siem`, `fixture`, `member`, `carried` or `linked`"
        );
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "a `pool` line has 3 field(s) after its word")]
    fn a_line_written_with_another_number_of_fields_stops_a_debug_build() {
        let _ = written(Kind::Pool, &["data", "2"]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn what_is_written_is_read_back_whatever_its_fields_hold(
            index in 0..Kind::ALL.len(),
            fields in proptest::collection::vec(".*", 6),
        ) {
            let kind = Kind::ALL[index];
            let fields: Vec<&str> = fields.iter().take(kind.fields()).map(String::as_str).collect();
            let line = written(kind, &fields);
            prop_assert_eq!(line.matches('\n').count(), 1);
            prop_assert_eq!(
                read(&line),
                Ok(vec![Line {
                    kind,
                    fields: fields.iter().map(|field| (*field).to_owned()).collect(),
                }])
            );
        }

        #[test]
        fn whatever_is_read_has_as_many_fields_as_its_kind(text in "[a-z\t\\\\\n]{0,64}") {
            if let Ok(lines) = read(&text) {
                prop_assert_eq!(
                    lines.len(),
                    text.split_terminator('\n').filter(|line| !line.is_empty()).count()
                );
                for line in lines {
                    prop_assert_eq!(line.fields.len(), line.kind.fields());
                }
            }
        }
    }
}

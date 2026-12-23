// SPDX-License-Identifier: Apache-2.0

//! The claims file: every claim the build derives from a configuration, a
//! line each, as the daemon inside a test image, the prober and `atomos
//! test` read it.
//!
//! ## One type on both sides
//!
//! The build writes a [`Check`] and every reader reads one: the same enum,
//! written by [`written`] and read by [`read`], each kind's fields written
//! and read side by side in one module. The daemon's reader was once a
//! format of its own -- a kind and a list of strings, whose meaning each
//! answer found out for itself -- and a kind the writer wrote and the reader
//! did not know showed only inside a booted image, as a claim failed with
//! "this daemon does not understand" (archreview-r20 R20-13). Now a kind
//! added to [`Check`] and not written here does not compile, and one written
//! and not read fails the round trip every kind is tested by.
//!
//! ## The line
//!
//! Fields as the world's line holds them ([`escape`]): the claim's id
//! (`<area>:<facet>`), its [`Level`] as one digit, its origin (the field,
//! and the line and column of the configuration it came from,
//! `hostname:17:11`, or `-` for a line where it was a default, `ssh:-`),
//! the word of its kind, and the
//! fields the kind has -- each kind's in `docs/boot/testd.md`. A field the
//! kind may leave out is its last, absent where it is none; a list is the
//! last fields, as many as it has -- but `exposed`'s ports, one field joined
//! by commas, `-` for none.
//!
//! A line that is no claim is an [`Error`] naming its line and its field;
//! the others are read all the same, so that one claim nobody can read is no
//! reason to answer none.

mod argv;
mod check;
mod format;
pub mod wires;

use atomos_test_answer::{DIGEST, Said, escape, unescape};

pub use argv::{Argv, Scripted};
pub use check::{
    Action, Addressed, Announced, Bare, Beside, Body, CertFrom, Check, Discovery, Flood, Holding,
    LeaseAside, Level, LinkLayer, LoggedBy, Lookup, MachineName, MountHeld, NameFrom, NetworkRole,
    PageFrom, PathKind, Resolver, RouteAsked, Shared, SliceUnits, Speaks, StandIn, TlsFrom,
    Translated, WindowScale, media_type,
};
pub use format::PROVOKING;

/// How the id of each of the operator's own tests begins (Q-186).
const OPERATORS: &str = "tests:";

/// The kind of a claim about what is not built, whose fields are its
/// reason and its claim's kind before that claim's own.
const UNBUILT: &str = "unbuilt";

/// The kinds of a page claim, whose fields hold a request's content
/// (`docs/boot/testd.md`, `http` and `http-node`).
const PAGES: [&str; 4] = ["http", "http-not", "http-node", "http-node-not"];

/// Where a page claim's request content stands among its fields:
/// `network, on, url, status, seconds, method, media type, file, content`
/// (`docs/boot/testd.md`, `http` and `http-node`).
const REQUEST_CONTENT: usize = 8;

/// One claim, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// `<area>:<facet>`, the same string the build prints.
    pub id: String,
    /// How much its holding proves.
    pub level: Level,
    /// Where it came from: `<field>:<line>:<column>`, or `<field>:-` for a
    /// default.
    pub origin: String,
    /// What it asks.
    pub check: Check,
}

impl Claim {
    /// Whether it is one of the operator's own tests (Q-186): asked once --
    /// and by the prober only when it is told to on its line, once the
    /// machine has answered for itself.
    #[must_use]
    pub fn operators(&self) -> bool {
        operators(&self.id)
    }

    /// Whether it is about what the machine **does** -- level three or four
    /// -- rather than about what is in a file, which a machine that is still
    /// settling has not changed its mind about; and so asked again while it
    /// settles. Not the operator's own tests, which are asked once (Q-186):
    /// one that holds only on its third try is one that failed twice.
    #[must_use]
    pub fn live(&self) -> bool {
        self.level >= Level::Three && !self.operators()
    }

    /// Whether it is an attack (decision 0152), a kind of test of its own:
    /// a claim that freezes, kills or starves the workload to prove itself
    /// ([`Check::Attack`]) -- asked in a round of its own, after every other
    /// claim, on a start that asks for that round.
    #[must_use]
    pub fn attack(&self) -> bool {
        matches!(self.check, Check::Attack { .. })
    }
}

/// Whether the claim of `id` is one of the operator's own tests (Q-186).
#[must_use]
pub fn operators(id: &str) -> bool {
    id.starts_with(OPERATORS)
}

/// A line of the claims file that is no claim: where, and why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Fewer fields than the four every claim begins with.
    #[error(
        "claims, line {line}: {given} field(s); a claim is an id, a level, an origin, a kind and \
         what the kind needs"
    )]
    Short {
        /// The line, counted from one.
        line: usize,
        /// How many fields it has.
        given: usize,
    },
    /// A level that is none of the four.
    #[error("claims, line {line}, field 2: a level of {written:?}, which is not 1, 2, 3 or 4")]
    Level {
        /// The line, counted from one.
        line: usize,
        /// What stands where the level does.
        written: String,
    },
    /// A kind there is none of.
    #[error("claims, line {line}, field {field}: {word:?} is no kind of claim")]
    Unknown {
        /// The line, counted from one.
        line: usize,
        /// The field, counted from one on the line.
        field: usize,
        /// What stands where the kind does.
        word: String,
    },
    /// A line that ends before a field its kind has.
    #[error(
        "claims, line {line}, field {field}: a `{kind}` claim has {wanted} there, and its line \
         ends before it"
    )]
    Missing {
        /// The line, counted from one.
        line: usize,
        /// The field, counted from one on the line.
        field: usize,
        /// The kind's word.
        kind: String,
        /// What the kind has there.
        wanted: &'static str,
    },
    /// A line that goes on after its kind's last field.
    #[error(
        "claims, line {line}, field {field}: a `{kind}` claim has ended before it, and the line \
         goes on with {written:?}"
    )]
    Surplus {
        /// The line, counted from one.
        line: usize,
        /// The first field after the kind's last, counted from one on the
        /// line.
        field: usize,
        /// The kind's word.
        kind: String,
        /// What stands there.
        written: String,
    },
    /// A field that is not what its kind has there.
    #[error(
        "claims, line {line}, field {field}: {written:?} is not {wanted}, which a `{kind}` claim \
         has there"
    )]
    Field {
        /// The line, counted from one.
        line: usize,
        /// The field, counted from one on the line.
        field: usize,
        /// The kind's word.
        kind: String,
        /// What the kind has there.
        wanted: &'static str,
        /// What stands there.
        written: String,
    },
}

impl Error {
    /// The line it is about, counted from one.
    #[must_use]
    pub fn line(&self) -> usize {
        match self {
            Self::Short { line, .. }
            | Self::Level { line, .. }
            | Self::Unknown { line, .. }
            | Self::Missing { line, .. }
            | Self::Surplus { line, .. }
            | Self::Field { line, .. } => *line,
        }
    }
}

/// The line of a claim, its fields escaped, ended by a newline.
#[must_use]
pub fn written(id: &str, level: Level, origin: &str, check: &Check) -> String {
    let mut fields = vec![id.to_owned(), level.written().to_owned(), origin.to_owned()];
    format::written(check, &mut fields);
    let mut out = fields
        .iter()
        .map(|field| escape(field))
        .collect::<Vec<_>>()
        .join("\t");
    out.push('\n');
    out
}

/// A claim's kind and its fields, as its line holds them, unescaped: the
/// words a check says -- a path, a program's arguments, a script.
#[must_use]
pub fn fields(check: &Check) -> Vec<String> {
    let mut fields = Vec::new();
    format::written(check, &mut fields);
    fields
}

/// What `check` asked, as an answer line says it, and the word of its
/// kind: its fields as the claims file writes them, a tab between two,
/// said whole where that is short and by its digest otherwise
/// ([`Said::value`]) -- and a page claim's request content among them by
/// its length and the digest `sha256` makes of it alone, whatever its
/// length, since it is content and may be a password (roadmap M0.268). An
/// unbuilt claim's fields are its reason and its claim's kind before that
/// claim's own, and a claim asked once a unit's start is over its unit, its
/// seconds and its claim's kind. The one way both the test daemon and
/// `atomos test` say what a claim asked, so that neither says a request's
/// content the other keeps back.
#[must_use]
pub fn asked(check: &Check, sha256: impl Fn(&[u8]) -> [u8; DIGEST]) -> (String, Said) {
    let written = fields(check);
    let (kind, fields) = written
        .split_first()
        .map_or(("", &[][..]), |(kind, fields)| (kind.as_str(), fields));
    (kind.to_owned(), asked_of(kind, fields, sha256))
}

/// [`asked`], of a kind's word and its fields.
fn asked_of(kind: &str, fields: &[String], sha256: impl Fn(&[u8]) -> [u8; DIGEST]) -> Said {
    // The claim inside one not built, after its reason, inside one that
    // provokes, after the refusal it declares, and inside one asked once a
    // unit's start is over, after the unit and its seconds.
    let (mut kind, mut before) = (kind, 0);
    loop {
        let inside = match kind {
            UNBUILT => 1,
            crate::patience::ONCE_STARTED => 2,
            format::PROVOKING => 3,
            _ => break,
        };
        let Some(inner) = fields.get(before + inside) else {
            break;
        };
        (kind, before) = (inner.as_str(), before + inside + 1);
    }
    let content = PAGES.contains(&kind).then_some(before + REQUEST_CONTENT);
    let said: Vec<String> = fields
        .iter()
        .enumerate()
        .map(|(at, field)| {
            if Some(at) == content && field != "-" {
                // Its digest's written form, never the bytes.
                Said::content(field.as_bytes(), &sha256).written()
            } else {
                field.clone()
            }
        })
        .collect();
    Said::value(said.join("\t").as_bytes(), &sha256)
}

/// Every claim in `claims`, in its order, and every line that is none.
///
/// A file with a bad line in it is still read: one claim nobody can read is
/// not a reason to answer none of the others, and the bad line is said
/// rather than passed over. A line with nothing but white space on it holds
/// nothing.
#[must_use]
pub fn read(claims: &str) -> (Vec<Claim>, Vec<Error>) {
    let mut read = Vec::new();
    let mut unreadable = Vec::new();
    // At a newline and only there, which is the one character the writer ends
    // a line with: `lines` would also take a carriage return off the end, and
    // with it the last character of a field that ended in one.
    for (index, text) in claims.split('\n').enumerate() {
        if text.trim().is_empty() {
            continue;
        }
        match one(index + 1, text) {
            Ok(claim) => read.push(claim),
            Err(error) => unreadable.push(error),
        }
    }
    (read, unreadable)
}

/// `claims` without those a run leaves out (Q-187): `ids`, a claim's id a
/// line, as `atomos test` hands them -- each neither asked nor answered,
/// which the run reports as left out.
pub fn leave_out(claims: &mut Vec<Claim>, ids: &str) {
    let left: Vec<&str> = ids.lines().collect();
    claims.retain(|claim| !left.contains(&claim.id.as_str()));
}

/// The claim of `id` among `claims`.
#[must_use]
pub fn by_id<'a>(claims: &'a [Claim], id: &str) -> Option<&'a Claim> {
    claims.iter().find(|claim| claim.id == id)
}

/// The claim on the line numbered `line`.
fn one(line: usize, text: &str) -> Result<Claim, Error> {
    let fields: Vec<String> = text.split('\t').map(unescape).collect();
    let [id, level, origin, rest @ ..] = &fields[..] else {
        return Err(Error::Short {
            line,
            given: fields.len(),
        });
    };
    if rest.is_empty() {
        return Err(Error::Short {
            line,
            given: fields.len(),
        });
    }
    let level = Level::read(level).ok_or_else(|| Error::Level {
        line,
        written: level.clone(),
    })?;
    // The kind is the line's fourth field.
    let mut reading = format::Reading::new(line, 4, rest);
    let check = format::read(&mut reading)?;
    reading.end()?;
    Ok(Claim {
        id: id.clone(),
        level,
        origin: origin.clone(),
        check,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_journal::Priority;
    use atomos_port::Port;
    use atomos_test_answer::{DIGEST, Said, Takes};
    use proptest::prelude::*;
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    use super::wires::tests::a_declaration;
    use super::{
        Action, Addressed, Announced, Argv, Beside, Body, CertFrom, Check, Claim, Discovery, Error,
        Flood, Holding, LeaseAside, Level, LinkLayer, LoggedBy, Lookup, MachineName, MountHeld,
        NameFrom, NetworkRole, PROVOKING, PageFrom, PathKind, Resolver, RouteAsked, Shared,
        SliceUnits, Speaks, StandIn, TlsFrom, Translated, WindowScale, asked_of, by_id, leave_out,
        media_type, read, written,
    };
    use crate::refusal::{Enforcer, Provoked};
    use crate::steps::Role;

    /// The specification: `docs/boot/testd.md`, which every reader and the
    /// writer are held to.
    const SPECIFICATION: &str = include_str!("../../../../docs/boot/testd.md");

    /// The line the specification shows, read from it: a copy here would be
    /// a second specification, free to drift from the first.
    fn documented() -> &'static str {
        SPECIFICATION
            .lines()
            .find(|line| line.starts_with("area:facet\t"))
            .unwrap_or_default()
    }

    /// Every word the specification's table of kinds names a kind by.
    fn documented_kinds() -> BTreeSet<String> {
        SPECIFICATION
            .lines()
            .skip_while(|line| *line != "| Kind | Fields |")
            .skip(2)
            .take_while(|line| line.starts_with('|'))
            .filter_map(|row| row.split('|').nth(1))
            .flat_map(|cell| cell.split(',').map(|word| word.trim().trim_matches('`')))
            .map(str::to_owned)
            .collect()
    }

    /// A one-line claim of `check`, as the build writes it.
    fn line(check: &Check) -> String {
        written("area:facet", Level::Two, "f:-", check)
    }

    /// What reading `text` refuses.
    fn refused(text: &str) -> Vec<Error> {
        read(text).1
    }

    /// The field an error stops at: the level's, or past the last there
    /// is, for a line too short to be a claim.
    fn field_of(error: &Error) -> usize {
        match error {
            Error::Short { given, .. } => given + 1,
            Error::Level { .. } => 2,
            Error::Unknown { field, .. }
            | Error::Missing { field, .. }
            | Error::Surplus { field, .. }
            | Error::Field { field, .. } => *field,
        }
    }

    #[test]
    fn a_claim_said_not_built_twice_is_not_built_once_with_its_first_reason() {
        // Boundary of the nesting the type allows: none; oracle: the
        // claim's line holds `unbuilt` once, the inner reason, and reads
        // back as the claim.
        let once = Check::unbuilt("inner".to_owned(), Check::MachineIdKept);
        let twice = Check::unbuilt("outer".to_owned(), once.clone());
        assert_eq!(twice, once);
        let text = line(&twice);
        assert_eq!(text.matches("unbuilt").count(), 1, "{text:?}");
        assert!(
            text.ends_with("\tunbuilt\tinner\tmachine-id-kept\n"),
            "{text:?}"
        );
        assert_eq!(read(&text).0[0].check, twice);
    }

    #[test]
    fn a_routed_claim_s_lookups_are_read_whole_or_refused_at_the_field() {
        // Equivalence partitioning over each field's forms -- none,
        // written, malformed -- and the count; oracle: the specification's
        // `routed`, eight fields a lookup, one lookup at least, a link that
        // arrives with its source and a metric with its table.
        let sent = "192.168.20.1\t-\t-\t-\tber-ham\t-\t-\t-";
        let forwarded =
            "192.168.20.254\tlan-ber\t192.168.10.254\t1002\tuplink\t198.51.100.1\t1002\t200";
        let of = |fields: &str| format!("a:b\t2\tf:-\trouted\t{fields}\n");
        let (claims, errors) = read(&of(&format!("{sent}\t{forwarded}")));
        assert_eq!(errors, Vec::new());
        let lookup = |destination: [u8; 4], leaves: &str| RouteAsked {
            destination: std::net::Ipv4Addr::from(destination).into(),
            arriving: None,
            mark: None,
            leaves: leaves.to_owned(),
            via: None,
            found: None,
        };
        assert_eq!(
            claims[0].check,
            Check::Routed {
                asked: vec![
                    lookup([192, 168, 20, 1], "ber-ham"),
                    RouteAsked {
                        arriving: Some((
                            "lan-ber".to_owned(),
                            std::net::Ipv4Addr::new(192, 168, 10, 254).into()
                        )),
                        mark: Some(1002),
                        via: Some(std::net::Ipv4Addr::new(198, 51, 100, 1).into()),
                        found: Some((1002, Some(200))),
                        ..lookup([192, 168, 20, 254], "uplink")
                    },
                ]
            }
        );
        // A table alone: its metric the writer's.
        let (claims, _) = read(&of("192.168.20.1\t-\t-\t-\tber-ham\t-\t3000\t-"));
        assert_eq!(
            claims[0].check,
            Check::Routed {
                asked: vec![RouteAsked {
                    found: Some((3000, None)),
                    ..lookup([192, 168, 20, 1], "ber-ham")
                }]
            }
        );
        // Each refused at the field that is not what the lookup has there:
        // the first lookup's fields are 5 to 12.
        for (fields, at) in [
            ("", 5),
            ("192.168.20.1\t-\t-\t-\tber-ham\t-\t-", 12),
            ("nowhere\t-\t-\t-\tx\t-\t-\t-", 5),
            ("10.0.0.1\tlan\t-\t-\tx\t-\t-\t-", 7),
            ("10.0.0.1\t-\t10.0.0.2\t-\tx\t-\t-\t-", 7),
            ("10.0.0.1\t-\t-\ta mark\tx\t-\t-\t-", 8),
            ("10.0.0.1\t-\t-\t-\tx\trouter\t-\t-", 10),
            ("10.0.0.1\t-\t-\t-\tx\t-\t-\t50", 12),
            (&format!("{sent}\t10.0.0.1"), 14),
        ] {
            let errors = refused(&of(fields));
            assert_eq!(errors.len(), 1, "{fields:?}: {errors:?}");
            assert_eq!(field_of(&errors[0]), at, "{fields:?}: {}", errors[0]);
        }
    }

    #[test]
    fn a_window_scale_is_0_to_14_and_a_command_a_program_at_least() {
        // Boundary of the two counted types; oracle: RFC 7323's largest
        // shift count, 14, and an argument vector's program its first word.
        assert_eq!(WindowScale::new(14).map(WindowScale::get), Some(14));
        assert_eq!(WindowScale::new(15), None);
        assert_eq!(WindowScale::of(0).get(), 0);
        assert!(std::panic::catch_unwind(|| WindowScale::of(15)).is_err());
        let alone = Argv::from(["true"]);
        assert_eq!((alone.program(), alone.len()), ("true", 1));
        let check = Check::CommandSucceeds { argv: alone };
        assert!(line(&check).ends_with("\tcommand-succeeds\ttrue\n"));
        assert_eq!(read(&line(&check)).0[0].check, check);
        // Words given in order, the program first, and more after them: the
        // same vector as one given whole.
        let mut grown = Argv::from(["nft", "list"]);
        grown.extend(["ruleset".to_owned()]);
        assert_eq!(grown, Argv::new(["nft", "list", "ruleset"]));
        assert_eq!(grown.program(), "nft");
    }

    /// A field: anything at all, or often the characters a line is made of.
    fn field() -> impl Strategy<Value = String> {
        prop_oneof![any::<String>(), "[a\\\\\t\n\r-]{0,6}"]
    }

    /// Fields a kind ends in: a command's words, the paths excused.
    fn fields() -> impl Strategy<Value = Vec<String>> {
        proptest::collection::vec(field(), 0..4)
    }

    /// An argument vector: a program, and arguments or none.
    fn command() -> impl Strategy<Value = Argv> {
        (field(), fields())
            .prop_map(|(program, arguments)| Argv::read([vec![program], arguments].concat()))
    }

    /// Any window scale there is.
    fn scale() -> impl Strategy<Value = WindowScale> {
        (0..=WindowScale::MOST).prop_map(WindowScale::of)
    }

    fn port() -> impl Strategy<Value = Port> {
        (any::<bool>(), 1u16..).prop_map(|(udp, number)| {
            if udp {
                Port::udp(number)
            } else {
                Port::tcp(number)
            }
        })
    }

    fn of<T: Copy + std::fmt::Debug + 'static>(all: &'static [T]) -> impl Strategy<Value = T> {
        proptest::sample::select(all)
    }

    /// A field a kind may say none in, where it says one: anything but the
    /// `-` that says none, which no such field ever is.
    fn some() -> impl Strategy<Value = String> {
        field().prop_filter("`-` says none", |field| field != "-")
    }

    /// A field a kind may say none in.
    fn maybe() -> impl Strategy<Value = Option<String>> {
        proptest::option::of(some())
    }

    /// An address of either family.
    fn address() -> impl Strategy<Value = std::net::IpAddr> {
        prop_oneof![
            any::<u32>().prop_map(|bits| std::net::Ipv4Addr::from(bits).into()),
            any::<u128>().prop_map(|bits| std::net::Ipv6Addr::from(bits).into()),
        ]
    }

    /// A route lookup: each of its parts there or none, a link that arrives
    /// with its source and a metric with its table.
    fn route_asked() -> impl Strategy<Value = RouteAsked> {
        (
            address(),
            proptest::option::of((some(), address())),
            proptest::option::of(any::<u32>()),
            field(),
            proptest::option::of(address()),
            proptest::option::of((any::<u32>(), proptest::option::of(any::<u32>()))),
        )
            .prop_map(
                |(destination, arriving, mark, leaves, via, found)| RouteAsked {
                    destination,
                    arriving,
                    mark,
                    leaves,
                    via,
                    found,
                },
            )
    }

    /// An announcement: a port, at a host or at the announcer's own address.
    fn announced() -> impl Strategy<Value = Announced> {
        (port(), proptest::option::of("[0-9a-z.:]{1,16}"))
            .prop_map(|(port, host)| Announced { port, host })
    }

    /// A page's request content: a file, its media type, and its bytes in
    /// base64 where `atomos test` filled them in.
    fn body() -> impl Strategy<Value = Body> {
        (some(), proptest::option::of("[A-Za-z0-9+/]{0,8}={0,2}")).prop_map(|(from, content)| {
            Body {
                media_type: media_type(&from),
                from,
                content,
            }
        })
    }

    /// What a page's answer is to hold beside its status.
    fn holding() -> impl Strategy<Value = Holding> {
        prop_oneof![
            Just(Holding::Status),
            field().prop_map(Holding::Text),
            (field(), proptest::option::of(field()))
                .prop_map(|(path, value)| Holding::Node { path, value }),
        ]
    }

    /// Any check of a kind with no claim inside it.
    #[expect(
        clippy::too_many_lines,
        reason = "one strategy for each kind, so that the round trip covers every kind"
    )]
    fn plain() -> BoxedStrategy<Check> {
        let (s, b) = (field, any::<bool>);
        let files = prop_oneof![
            (s(), s()).prop_map(|(path, content)| Check::FileEquals { path, content }),
            (s(), s()).prop_map(|(path, needle)| Check::FileContains { path, needle }),
            (s(), of(&PathKind::ALL)).prop_map(|(path, kind)| Check::PathIs { path, kind }),
            (s(), s()).prop_map(|(path, suffix)| Check::SymlinkTargetEndsWith { path, suffix }),
            (s(), any::<u32>()).prop_map(|(path, bits)| Check::FileMode { path, bits }),
            (s(), s()).prop_map(|(path, entry)| Check::FileAcl { path, entry }),
            (s(), s()).prop_map(|(path, source)| Check::FileModeFromSource { path, source }),
            (s(), s()).prop_map(|(path, owner)| Check::FileOwner { path, owner }),
            (s(), s()).prop_map(|(path, group)| Check::FileGroup { path, group }),
            (s(), s()).prop_map(|(path, source)| Check::FileMatchesSource { path, source }),
        ];
        let more_files = prop_oneof![
            (s(), s(), b()).prop_map(|(path, source, dot_files)| Check::TreeMatchesSource {
                path,
                source,
                dot_files
            }),
            (s(), fields()).prop_map(|(root, own)| Check::NoPrivateKeyMaterial { root, own }),
            (s(), fields()).prop_map(|(root, excused)| Check::NoLogFiles { root, excused }),
            s().prop_map(|zone| Check::TimeZoneIs { zone }),
            s().prop_map(|layout| Check::ConsoleKeymapIs { layout }),
            Just(Check::MachineIdKept),
            Just(Check::MemoryOverwriteRequested),
            s().prop_map(|directory| Check::UdfMountedReadOnly { directory }),
            s().prop_map(|kind| Check::ArtefactExists { kind }),
            (s(), maybe())
                .prop_map(|(media_type, entry)| Check::DefaultApplication { media_type, entry }),
            s().prop_map(|path| Check::ManualPage { path }),
            s().prop_map(|directory| Check::FontScripts { directory }),
            s().prop_map(|account| Check::PasswordLocked { account }),
            s().prop_map(|path| Check::PathAbsent { path }),
            any::<u16>().prop_map(|family| Check::AddressFamilyUnsupported { family }),
        ];
        let room = prop_oneof![
            (any::<u64>(), b())
                .prop_map(|(bytes, at_least)| Check::MemoryAvailable { bytes, at_least }),
            (s(), any::<u64>(), b()).prop_map(|(path, bytes, at_least)| Check::SpaceAvailable {
                path,
                bytes,
                at_least
            }),
            any::<u8>().prop_map(|share| Check::ArcLimits { share }),
            (s(), proptest::option::of(s()), any::<u64>()).prop_map(|(unit, subgroup, most)| {
                Check::MemoryPeak {
                    unit,
                    subgroup,
                    most,
                }
            }),
            (s(), s(), s()).prop_map(|(point, kind, option)| Check::MountOption {
                point,
                kind,
                option
            }),
            (s(), s()).prop_map(|(pool, service)| Check::PoolServiceRuns { pool, service }),
        ];
        let commands = prop_oneof![
            (command(), s())
                .prop_map(|(argv, needle)| Check::CommandOutputContains { argv, needle }),
            (command(), s())
                .prop_map(|(argv, needle)| Check::CommandOutputExcludes { argv, needle }),
            command().prop_map(|argv| Check::CommandSucceeds { argv }),
            s().prop_map(|address| Check::ClockAnswers { address }),
            a_declaration().prop_map(Check::WiresEncrypted),
            (of(&Takes::ALL), command()).prop_map(|(takes, argv)| Check::Attack { takes, argv }),
            (command(), s()).prop_map(|(argv, needle)| Check::CommandRefused { argv, needle }),
            (s(), s(), any::<u16>()).prop_map(|(network, name, port)| Check::NtsServed {
                network,
                name,
                port
            }),
            (s(), s()).prop_map(|(unit, record)| Check::HardwareSeen { unit, record }),
        ];
        let crossing = prop_oneof![
            (s(), s(), port()).prop_map(|(network, on, port)| Check::PortReachableFrom {
                network,
                on,
                port
            }),
            (s(), s(), port()).prop_map(|(network, on, port)| Check::PortNotReachableFrom {
                network,
                on,
                port
            }),
            (s(), s()).prop_map(|(from, to)| Check::RoutesFrom { from, to }),
            (s(), s(), port()).prop_map(|(from, to, port)| Check::ForwardsPort { from, to, port }),
            (s(), s(), proptest::option::of(port()))
                .prop_map(|(from, to, port)| Check::DoesNotRouteFrom { from, to, port }),
            (s(), b()).prop_map(|(network, answered)| Check::EchoAnswered { network, answered }),
            (s(), s(), b()).prop_map(|(from, to, answered)| Check::Echoed { from, to, answered }),
            (s(), port(), scale(), any::<u32>()).prop_map(|(network, port, scale, crowd)| {
                Check::Synproxied {
                    network,
                    port,
                    scale,
                    crowd,
                }
            }),
            (s(), port(), scale()).prop_map(|(network, port, scale)| Check::WindowScaled {
                network,
                port,
                scale
            }),
            (s(), s(), port()).prop_map(|(network, forged, port)| Check::Unspoofed {
                network,
                forged,
                port
            }),
        ];
        let ingress = prop_oneof![
            (s(), port()).prop_map(|(network, port)| Check::BogonRefused { network, port }),
            Just(Check::IngressVerdicts),
            s().prop_map(|interface| Check::IngressAttached { interface }),
            (s(), any::<u32>(), any::<u16>()).prop_map(|(interface, number, vlan)| {
                Check::IngressJudged {
                    interface,
                    number,
                    vlan,
                }
            }),
            (s(), any::<u16>())
                .prop_map(|(interface, vlan)| Check::IngressUncarried { interface, vlan }),
            s().prop_map(|interface| Check::IngressServed { interface }),
            ((s(), s(), s(), s(), s()), (s(), s(), s(), s())).prop_map(
                |(
                    (interface, taking_down, bringing_up, stopping, starting),
                    (network, address, stopping_beside, starting_beside),
                )| Check::DhcpRestarted {
                    interface,
                    taking_down,
                    bringing_up,
                    stopping,
                    starting,
                    beside: Beside {
                        network,
                        address,
                        stopping: stopping_beside,
                        starting: starting_beside,
                    },
                }
            ),
            (s(), fields()).prop_map(|(interface, networks)| Check::IngressLatePort {
                interface,
                networks
            }),
            (s(), s()).prop_map(|(interface, remaking)| Check::IngressVlanRemade {
                interface,
                remaking
            }),
            Just(Check::IngressPrivilegeUnheld),
            (s(), of(&Flood::ALL))
                .prop_map(|(network, flood)| Check::DhcpFloodWithstood { network, flood }),
            (s(), s()).prop_map(|(from, served)| Check::DhcpAlone { from, served }),
        ];
        let reflected = prop_oneof![
            (
                of(&Discovery::ALL),
                s(),
                s(),
                proptest::option::of(announced()),
                proptest::option::of(announced())
            )
                .prop_map(|(protocol, announcer, listener, seen, unseen)| {
                    Check::Reflected {
                        protocol,
                        announcer,
                        listener,
                        seen,
                        unseen,
                    }
                }),
            (s(), s(), announced()).prop_map(|(announcer, listener, announced)| {
                Check::ReflectedUnderFlood {
                    announcer,
                    listener,
                    announced,
                }
            }),
        ];
        let asked = prop_oneof![
            (s(), port()).prop_map(|(network, port)| Check::AnsweredAfar { network, port }),
            (s(), port()).prop_map(|(network, port)| Check::ReachedApart { network, port }),
            (s(), s(), s(), maybe(), b(), b(), maybe()).prop_map(
                |(network, on, name, address, dnssec, answered, at)| {
                    Check::Resolves(NameFrom {
                        network,
                        on,
                        name,
                        address,
                        dnssec,
                        answered,
                        at,
                    })
                }
            ),
            (
                (s(), s(), s(), s()),
                (proptest::option::of(body()), any::<u16>(), holding()),
                (any::<u32>(), b())
            )
                .prop_map(
                    |((network, on, url, method), (body, status, holds), (seconds, answered))| {
                        Check::Page(PageFrom {
                            network,
                            on,
                            url,
                            method,
                            body,
                            status,
                            holds,
                            seconds,
                            answered,
                        })
                    }
                ),
            (
                s(),
                s(),
                s(),
                any::<u16>(),
                proptest::option::of(any::<u64>()),
                b()
            )
                .prop_map(|(network, on, name, port, valid_for, answered)| {
                    Check::Certified(CertFrom {
                        network,
                        on,
                        name,
                        port,
                        valid_for,
                        answered,
                    })
                }),
            (
                s(),
                proptest::option::of(of(&Priority::ALL)),
                maybe(),
                proptest::option::of(s()),
                b()
            )
                .prop_map(|(unit, severity, message_id, contains, logged)| {
                    Check::Logged(LoggedBy {
                        unit,
                        contains,
                        message_id,
                        severity,
                        logged,
                    })
                }),
            (s(), s(), b()).prop_map(|(network, on, answered)| Check::Clocked {
                network,
                on,
                answered
            }),
            s().prop_map(|network| Check::Apart { network }),
            s().prop_map(|network| Check::ProxyUntold { network }),
            (s(), s(), s(), proptest::option::of(s())).prop_map(
                |(network, name, asking, holder)| Check::NameRefused {
                    network,
                    name,
                    asking,
                    holder
                }
            ),
            (s(), s(), b()).prop_map(|(network, within, answered)| Check::Leased {
                network,
                within,
                answered
            }),
            (s(), s(), proptest::collection::vec(port(), 0..4), b()).prop_map(
                |(network, on, ports, answered)| Check::Exposed {
                    network,
                    on,
                    ports,
                    answered
                }
            ),
            (s(), s(), port(), b()).prop_map(|(network, on, port, answered)| Check::Encrypted {
                network,
                on,
                port,
                answered
            }),
        ];
        let served = prop_oneof![
            (s(), s(), s(), b()).prop_map(|(network, on, target, answered)| Check::Audited {
                network,
                on,
                target,
                answered
            }),
            (s(), s()).prop_map(|(network, on)| Check::SshAudited { network, on }),
            (s(), s()).prop_map(|(network, on)| Check::SshIdentified { network, on }),
            (s(), s(), s(), any::<u16>(), of(&Speaks::ALL), b()).prop_map(
                |(network, on, name, port, speaks, excepted)| Check::TlsAudited(TlsFrom {
                    network,
                    on,
                    name,
                    port,
                    speaks,
                    excepted,
                })
            ),
            (s(), s(), port(), any::<u64>(), b()).prop_map(
                |(network, on, port, within, answered)| Check::Latency {
                    network,
                    on,
                    port,
                    within,
                    answered
                }
            ),
            (s(), s(), b()).prop_map(|(network, peer, out)| Check::JoinedAs { network, peer, out }),
            (s(), s()).prop_map(|(network, account)| Check::LogsIn { network, account }),
            (s(), s(), s()).prop_map(|(network, account, greeting)| Check::Greets {
                network,
                account,
                greeting
            }),
            s().prop_map(|domain| Check::Kept { domain }),
            (s(), s(), b()).prop_map(|(network, address, answered)| Check::AnswersFor {
                network,
                address,
                answered
            }),
        ];
        let newer = prop_oneof![
            Just(Check::NothingRefused),
            (s(), s(), b()).prop_map(|(name, value, held)| Check::KernelSetting {
                name,
                value,
                held
            }),
            (s(), s()).prop_map(|(name, answer)| Check::AnswersAnew { name, answer }),
            (s(), any::<u64>()).prop_map(|(unit, micros)| Check::RunWatched { unit, micros }),
            (s(), s(), s()).prop_map(|(network, name, asking)| Check::NamesReloaded {
                network,
                name,
                asking
            }),
            Just(Check::DevicesTranslated),
            s().prop_map(|profile| Check::ProfileEnforced { profile }),
            fields().prop_map(Check::WriteXorExecuteHeld),
            (s(), s())
                .prop_map(|(network, provider)| Check::IsolationLeakSaid { network, provider }),
            proptest::collection::vec(of(&Role::ALL), 0..4).prop_map(Check::Steps),
            s().prop_map(|unit| Check::Act(Action::Restart(unit))),
            s().prop_map(|word| Check::Act(Action::Disturb(word))),
            s().prop_map(|machine| Check::Act(Action::Upgrade(machine))),
            (s(), s(), b()).prop_map(|(link, network, told)| Check::NeighbourTold {
                link,
                network,
                told
            }),
            (s(), any::<u16>(), any::<u16>()).prop_map(|(device, port, another)| {
                Check::WireguardListens {
                    device,
                    port,
                    another,
                }
            }),
            s().prop_map(|device| Check::WireguardKeyed { device }),
            (s(), maybe(), b(), fields()).prop_map(|(device, key, exactly, allowed)| {
                Check::WireguardPeer {
                    device,
                    key,
                    exactly,
                    allowed,
                }
            }),
            proptest::collection::vec((s(), any::<u16>()), 0..3)
                .prop_map(|tunnels| Check::SocketsAttributed { tunnels }),
            proptest::collection::vec(
                (
                    s(),
                    of(&[NetworkRole::Provider, NetworkRole::Consumer]),
                    proptest::collection::vec(any::<u16>(), 0..3)
                ),
                0..3
            )
            .prop_map(|networks| Check::ListenersDeclared { networks }),
            s().prop_map(|unit| Check::UnitActive { unit }),
            s().prop_map(|unit| Check::UnitInactive { unit }),
            s().prop_map(|unit| Check::UnitSteady { unit }),
            (s(), port(), s()).prop_map(|(unit, port, declared)| Check::UnitListens {
                unit,
                port,
                declared
            }),
            fields().prop_map(|declared| Check::WritesDeclared { declared }),
            (
                s(),
                s(),
                s(),
                proptest::collection::vec((maybe(), s(), s()), 0..3)
            )
                .prop_map(|(domain, release, locale, messages)| Check::Translated {
                    domain,
                    release,
                    locale,
                    messages: messages
                        .into_iter()
                        .map(|(context, identifier, sha256)| Translated {
                            context,
                            identifier,
                            sha256,
                        })
                        .collect(),
                }),
        ];
        let carried = prop_oneof![
            (
                prop_oneof![
                    Just(Shared::Upper),
                    s().prop_map(|path| Shared::File(format!("/{path}"))),
                ],
                any::<u8>(),
                any::<u8>()
            )
                .prop_map(|(of, least, most)| Check::MemoryShare { of, least, most }),
            (s(), any::<u64>()).prop_map(|(unit, held)| Check::UnitCapabilities { unit, held }),
            (
                prop_oneof![
                    s().prop_map(MachineName::Host),
                    s().prop_map(MachineName::Device),
                ],
                s()
            )
                .prop_map(|(name, domain)| Check::FullyNamed { name, domain }),
            proptest::collection::vec((s(), s()), 1..4).prop_map(|read| Check::SshdReads { read }),
            s().prop_map(|name| Check::TimeSourceAnswers { name }),
            s().prop_map(|interface| Check::KeaServesNot { interface }),
            (
                s(),
                of(&LinkLayer::ALL),
                prop_oneof![
                    Just(Addressed::Global),
                    Just(Addressed::Nothing),
                    s().prop_filter("a word of its own", |address| {
                        !matches!(address.as_str(), "global" | "none")
                    })
                    .prop_map(Addressed::Exactly),
                ]
            )
                .prop_map(|(interface, layer, address)| Check::LinkHeld {
                    interface,
                    layer,
                    address
                }),
            proptest::collection::vec(route_asked(), 1..4)
                .prop_map(|asked| Check::Routed { asked }),
            (s(), any::<u32>()).prop_map(|(link, destination)| Check::SentRefused {
                link,
                destination: destination.into(),
            }),
        ];
        // A word a field holds among others apart by commas: no comma, no
        // `-` alone.
        let named = || "[a-z0-9.]{1,8}";
        let joined = move || proptest::collection::vec(named(), 0..3);
        let judged = prop_oneof![
            proptest::collection::vec(
                (
                    some(),
                    of(&atomos_mounts::Reach::ALL),
                    proptest::option::of(named()),
                    joined(),
                ),
                0..3,
            )
            .prop_map(|rows| Check::MountsHeld {
                rows: rows
                    .into_iter()
                    .map(|(place, reach, kind, options)| MountHeld {
                        place,
                        reach,
                        kind,
                        options,
                    })
                    .collect(),
            }),
            field().prop_map(|place| Check::NothingRaised { place }),
            (field(), port()).prop_map(|(network, port)| Check::Proven { network, port }),
            (field(), field(), any::<[u64; 6]>()).prop_map(
                |(
                    member,
                    group,
                    [
                        pod_parts,
                        k3s_parts,
                        k3s_alone,
                        k3s_per_pod,
                        most_pods,
                        task_bytes,
                    ],
                )| {
                    Check::PodsTasks {
                        member,
                        group,
                        pod_parts,
                        k3s_parts,
                        k3s_alone,
                        k3s_per_pod,
                        most_pods,
                        task_bytes,
                    }
                }
            ),
            (
                [field(), field(), field(), field()],
                any::<u64>(),
                proptest::option::of((
                    "[a-z.]{1,8}",
                    proptest::collection::vec(("[A-Za-z]{1,8}", field()), 0..3),
                )),
            )
                .prop_map(|([slice, controller, property, file], value, stand_in)| {
                    Check::SliceUnitsHold(SliceUnits {
                        slice,
                        controller,
                        property,
                        value,
                        file,
                        stand_in: stand_in.map(|(unit, placement)| StandIn { unit, placement }),
                    })
                }),
            (
                field(),
                prop_oneof![
                    Just(Resolver::Told),
                    (field(), field())
                        .prop_map(|(address, name)| Resolver::OverTls { address, name }),
                ],
                proptest::collection::vec(named(), 0..3),
            )
                .prop_map(|(name, of, among)| Check::ResolvedHere(Lookup {
                    name,
                    of,
                    among
                })),
            (
                field(),
                maybe(),
                address(),
                proptest::option::of(
                    (address(), any::<u8>()).prop_filter_map("a prefix", |(address, length)| {
                        atomos_ip_address::Prefix::new(address, length).ok()
                    })
                ),
                joined(),
                joined(),
            )
                .prop_map(|(network, way_out, away, range, beside, served)| {
                    Check::LeaseAside(LeaseAside {
                        network,
                        way_out,
                        away,
                        range,
                        beside,
                        served,
                    })
                }),
        ];
        prop_oneof![
            files.boxed(),
            judged.boxed(),
            carried.boxed(),
            more_files.boxed(),
            newer.boxed(),
            room.boxed(),
            reflected.boxed(),
            commands.boxed(),
            crossing.boxed(),
            ingress.boxed(),
            asked.boxed(),
            served.boxed(),
        ]
        .boxed()
    }

    /// A refusal a claim's probe provokes: any enforcer's, of any wall and
    /// object.
    fn provoked() -> impl Strategy<Value = Provoked> {
        (of(&Enforcer::ALL), field(), field()).prop_map(|(enforcer, wall, object)| Provoked {
            enforcer,
            wall,
            object,
        })
    }

    /// Any check: one of [`plain`], or one not built holding one -- or
    /// said not built twice, which [`Check::unbuilt`] makes one not built
    /// once -- or one that provokes a refusal holding one, not built or not.
    fn check() -> impl Strategy<Value = Check> {
        prop_oneof![
            8 => plain(),
            1 => (provoked(), plain()).prop_map(|(provoked, claim)| Check::Provoking {
                provoked,
                claim: Box::new(claim),
            }),
            1 => (field(), provoked(), plain()).prop_map(|(why, provoked, claim)| {
                Check::unbuilt(why, Check::Provoking { provoked, claim: Box::new(claim) })
            }),
            1 => (field(), plain()).prop_map(|(why, claim)| Check::unbuilt(why, claim)),
            1 => (field(), any::<u32>(), plain()).prop_map(|(unit, within, claim)| {
                Check::OnceStarted { unit, within, claim: Box::new(claim) }
            }),
            1 => (field(), field(), plain()).prop_map(|(first, then, claim)| {
                let inner = Check::OnceStarted { unit: then, within: 200, claim: Box::new(claim) };
                Check::OnceStarted { unit: first, within: 200, claim: Box::new(inner) }
            }),
            1 => (provoked(), provoked(), plain()).prop_map(|(outer, inner, claim)| {
                let inner = Check::Provoking { provoked: inner, claim: Box::new(claim) };
                Check::Provoking { provoked: outer, claim: Box::new(inner) }
            }),
            1 => (field(), any::<u32>(), field(), plain()).prop_map(|(unit, within, why, claim)| {
                Check::OnceStarted { unit, within, claim: Box::new(Check::unbuilt(why, claim)) }
            }),
            1 => (field(), field(), plain()).prop_map(|(outer, inner, claim)| {
                Check::unbuilt(outer, Check::unbuilt(inner, claim))
            }),
        ]
    }

    fn level() -> impl Strategy<Value = Level> {
        of(&[Level::One, Level::Two, Level::Three, Level::Four])
    }

    #[test]
    fn every_kind_the_specification_names_is_one_a_check_is_written_as() {
        // Combinatorial coverage of the kinds; oracle: the specification's
        // table of kinds, whose words are the words written -- each of them,
        // and no other -- and each claim read back equal to what was
        // written.
        let mut runner = TestRunner::deterministic();
        let strategy = check();
        let mut kinds = BTreeSet::new();
        for _ in 0..20_000 {
            let Ok(tree) = strategy.new_tree(&mut runner) else {
                continue;
            };
            let mut check = tree.current();
            // Each read back as itself as well: the round trip of every
            // kind, here where no property test is skipped.
            let line = line(&check);
            let (claims, errors) = read(&line);
            assert_eq!(errors, Vec::new(), "{line:?}");
            assert_eq!(claims[0].check, check, "{line:?}");
            while let Check::OnceStarted { claim, .. } = check {
                kinds.insert(crate::patience::ONCE_STARTED.to_owned());
                check = *claim;
            }
            if let Check::Unbuilt { claim, .. } = check {
                kinds.insert("unbuilt".to_owned());
                check = claim.into_check();
            }
            while let Check::Provoking { claim, .. } = check {
                kinds.insert(PROVOKING.to_owned());
                check = *claim;
            }
            kinds.insert(check.word().to_owned());
        }
        assert_eq!(kinds, documented_kinds());
    }

    #[test]
    fn the_line_in_the_specification_reads_as_the_claim_it_describes() {
        let (claims, unreadable) = read(documented());
        assert_eq!(unreadable, Vec::new());
        assert_eq!(
            claims,
            vec![Claim {
                id: "area:facet".to_owned(),
                level: Level::Two,
                origin: "hostname:17:11".to_owned(),
                check: Check::FileContains {
                    path: "/etc/hostname".to_owned(),
                    needle: "gw01".to_owned(),
                },
            }]
        );
        assert_eq!(
            written("area:facet", Level::Two, "hostname:17:11", &claims[0].check),
            format!("{}\n", documented())
        );
    }

    #[test]
    fn a_claim_about_what_the_machine_does_is_live_and_one_about_a_file_is_not() {
        // Partition of the levels, and of the operator's own tests (Q-186);
        // oracle: the specification's "A machine is given time to settle".
        let claim = |id: &str, level| Claim {
            id: id.to_owned(),
            level,
            origin: "f:-".to_owned(),
            check: Check::MachineIdKept,
        };
        let levels = [Level::One, Level::Two, Level::Three, Level::Four];
        assert_eq!(
            levels.map(|level| claim("area:facet", level).live()),
            [false, false, true, true]
        );
        assert!(!claim("tests:wiki", Level::Four).live());
        assert!(claim("tests:wiki", Level::Four).operators());
        assert!(!claim("tests-wiki:x", Level::Four).operators());
    }

    #[test]
    fn a_claim_left_out_is_its_id_and_no_other_that_begins_with_it() {
        // Partition: an id handed, one that begins with it, and none handed;
        // oracle: the specification's "A claim the run leaves out is not
        // asked" (Q-187).
        let (mut claims, _) = read(
            "tests:the-page\t4\tt:91\tmachine-id-kept\n\
             tests:the-page-two\t4\tt:95\tmachine-id-kept\n\
             sites:audited/wiki/from/office\t3\tp:82\tmachine-id-kept\n",
        );
        leave_out(
            &mut claims,
            "tests:the-page\nsites:audited/wiki/from/office\n",
        );
        let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
        assert_eq!(ids, ["tests:the-page-two"]);
        leave_out(&mut claims, "");
        assert_eq!(claims.len(), 1, "nothing left out where none was handed");
    }

    #[test]
    fn a_claim_is_found_by_its_id_and_no_other_that_begins_with_it() {
        // Boundary: an id that is the beginning of another's; oracle: the
        // claim written with that id, and none for an id nobody has.
        let (claims, _) = read(
            "tests:the-page\t4\tt:9\tmachine-id-kept\ntests:the-page-two\t4\tt:9\tbpf-unheld\n",
        );
        let found = by_id(&claims, "tests:the-page").map(|claim| &claim.check);
        assert_eq!(found, Some(&Check::MachineIdKept));
        assert_eq!(by_id(&claims, "tests:the"), None);
    }

    #[test]
    fn a_field_keeps_what_it_was_written_with() {
        // Boundary: an escape the writer never writes, and a carriage return
        // at a line's end -- a file the configuration copies, saved on
        // Windows and without a final newline. Oracle: the specification,
        // "A line ends at a newline and only there".
        let (claims, _) = read("i\t2\tf:-\tfile-equals\t/etc/x\ta\\qb\\tc\n");
        let check = claims.first().map(|claim| &claim.check);
        let expected = Check::FileEquals {
            path: "/etc/x".to_owned(),
            content: "a\\qb\tc".to_owned(),
        };
        assert_eq!(check, Some(&expected));
        let (claims, _) = read("i\t2\tf:-\tfile-equals\t/etc/motd\thello\r\n");
        let check = claims.first().map(|claim| &claim.check);
        let expected = Check::FileEquals {
            path: "/etc/motd".to_owned(),
            content: "hello\r".to_owned(),
        };
        assert_eq!(check, Some(&expected));
    }

    #[test]
    fn a_field_a_kind_may_leave_out_is_a_dash_or_absent_at_the_end_where_it_is_none() {
        // Partition of each kind with a field it may leave out: present,
        // absent, and -- for one written `-` where it is none -- present as
        // an empty text. Oracle: the specification's lines of the kinds,
        // and the claim built with that field read back equal.
        let resolves = |address: Option<&str>| {
            Check::Resolves(NameFrom {
                network: "office".to_owned(),
                on: "office".to_owned(),
                name: "wiki.example".to_owned(),
                address: address.map(str::to_owned),
                dnssec: true,
                answered: false,
                at: None,
            })
        };
        assert_eq!(
            line(&resolves(None)),
            "area:facet\t2\tf:-\tresolves-not\toffice\toffice\twiki.example\t-\tdnssec\n"
        );
        for address in [None, Some(""), Some("192.0.2.1")] {
            let check = resolves(address);
            assert_eq!(read(&line(&check)).0[0].check, check);
        }
        for entry in [None, Some("chromium.desktop")] {
            let check = Check::DefaultApplication {
                media_type: "text/html".to_owned(),
                entry: entry.map(str::to_owned),
            };
            assert_eq!(read(&line(&check)).0[0].check, check);
        }
        let none = Check::Exposed {
            network: "wan".to_owned(),
            on: "wan".to_owned(),
            ports: Vec::new(),
            answered: true,
        };
        assert_eq!(line(&none), "area:facet\t2\tf:-\texposed\twan\twan\t-\n");
        let two = Check::Exposed {
            network: "wan".to_owned(),
            on: "wan".to_owned(),
            ports: vec![Port::tcp(22), Port::udp(53)],
            answered: true,
        };
        assert_eq!(
            line(&two),
            "area:facet\t2\tf:-\texposed\twan\twan\ttcp/22,udp/53\n"
        );
        assert_eq!(read(&line(&two)).0[0].check, two);
    }

    #[test]
    fn a_page_s_and_a_unit_s_lines_leave_out_their_fields_as_the_format_says() {
        // Partition as above, of a page's and a unit's line. A page: what it
        // holds last, a node's value after its query, each
        // absent where none is; its request's three fields `-` where it
        // carries nothing.
        let page = |body: Option<Body>, holds| {
            Check::Page(PageFrom {
                network: "lan".to_owned(),
                on: "lan".to_owned(),
                url: "https://wiki/".to_owned(),
                method: "GET".to_owned(),
                body,
                status: 200,
                holds,
                seconds: 5,
                answered: true,
            })
        };
        assert_eq!(
            line(&page(None, Holding::Status)),
            "area:facet\t2\tf:-\thttp\tlan\tlan\thttps://wiki/\t200\t5\tGET\t-\t-\t-\n"
        );
        let queried = page(
            Some(Body {
                from: "offset.json".to_owned(),
                media_type: "application/json",
                content: None,
            }),
            Holding::Node {
                path: "$.offset".to_owned(),
                value: None,
            },
        );
        assert_eq!(
            line(&queried),
            "area:facet\t2\tf:-\thttp-node\tlan\tlan\thttps://wiki/\t200\t5\tGET\t\
             application/json\toffset.json\t-\t$.offset\n"
        );
        for check in [
            queried,
            page(None, Holding::Text(String::new())),
            page(
                None,
                Holding::Node {
                    path: "$.a".to_owned(),
                    value: Some("-".to_owned()),
                },
            ),
        ] {
            assert_eq!(read(&line(&check)).0[0].check, check);
        }
        // A unit's line: its severity and identifier `-` where none, its
        // text last, absent where none.
        let logged = Check::Logged(LoggedBy {
            unit: "x.service".to_owned(),
            contains: None,
            message_id: None,
            severity: Some(Priority::Warning),
            logged: false,
        });
        assert_eq!(
            line(&logged),
            "area:facet\t2\tf:-\tjournal-not\tx.service\twarning\t-\n"
        );
        assert_eq!(read(&line(&logged)).0[0].check, logged);
    }

    #[test]
    fn a_page_s_request_is_read_only_where_its_three_fields_agree() {
        // Partition of the request's fields: a media type without a file,
        // a file without one, a type the file's name does not say, content
        // without either. Oracle: the specification's `http` row, the media
        // type the file's name says.
        let page = |media: &str, from: &str, content: &str| {
            format!(
                "i\t4\tf:-\thttp\tlan\tlan\thttps://a/\t200\t5\tPOST\t{media}\t{from}\t{content}\n"
            )
        };
        for (media, from, content) in [
            ("application/json", "-", "-"),
            ("-", "a.json", "-"),
            ("text/csv; charset=utf-8", "a.json", "-"),
            ("-", "-", "e30="),
        ] {
            assert_eq!(
                refused(&page(media, from, content)),
                [Error::Field {
                    line: 1,
                    field: 11,
                    kind: "http".to_owned(),
                    wanted: "the media type the file's name says, with the file and its content, \
                             or `-` with neither",
                    written: media.to_owned(),
                }],
                "{media} {from} {content}"
            );
        }
        let (claims, errors) = read(&page("application/json", "a.json", "e30="));
        assert_eq!(errors, Vec::new());
        let Check::Page(asked) = &claims[0].check else {
            panic!("a page: {claims:?}");
        };
        assert_eq!(
            asked.body,
            Some(Body {
                from: "a.json".to_owned(),
                media_type: "application/json",
                content: Some("e30=".to_owned()),
            })
        );
    }

    #[test]
    fn a_line_of_too_few_fields_or_a_level_of_none_is_no_claim() {
        // Partition of the four fields every claim begins with; oracle: the
        // line and the field each error names.
        assert_eq!(refused("i\t2\tf:-\n"), [Error::Short { line: 1, given: 3 }]);
        assert_eq!(
            refused("\nsomething else entirely\n"),
            [Error::Short { line: 2, given: 1 }]
        );
        assert_eq!(
            refused("i\tnine\tf:-\tartefact\tuki"),
            [Error::Level {
                line: 1,
                written: "nine".to_owned()
            }]
        );
        assert_eq!(
            refused("i\t5\tf:-\tartefact\tuki")[0].to_string(),
            "claims, line 1, field 2: a level of \"5\", which is not 1, 2, 3 or 4"
        );
        assert_eq!(
            Error::Short { line: 3, given: 2 }.to_string(),
            "claims, line 3: 2 field(s); a claim is an id, a level, an origin, a kind and what \
             the kind needs"
        );
    }

    #[test]
    fn a_kind_there_is_none_of_is_refused_at_its_field() {
        // Partition: a kind at the line's fourth field, and the kind of a
        // claim not built, its sixth; oracle: the error's line, field and
        // word, and its text.
        let errors = refused("i\t2\tf:-\tweather\tsunny\n");
        assert_eq!(
            errors,
            [Error::Unknown {
                line: 1,
                field: 4,
                word: "weather".to_owned()
            }]
        );
        assert_eq!(
            errors[0].to_string(),
            "claims, line 1, field 4: \"weather\" is no kind of claim"
        );
        assert_eq!(
            refused("a\t1\tf:-\tartefact\tuki\ni\t2\tf:-\tunbuilt\tM9.9\tweather\n"),
            [Error::Unknown {
                line: 2,
                field: 6,
                word: "weather".to_owned()
            }]
        );
    }

    #[test]
    fn a_kind_with_another_number_of_fields_is_refused_at_the_first_it_lacks_or_holds_more() {
        // Boundary of each kind's count: one field fewer, one more, and the
        // same inside a claim not built; oracle: the error's line, field and
        // kind, and its text.
        let errors = refused("i\t2\tf:-\tfile-equals\t/etc/hostname\n");
        assert_eq!(
            errors,
            [Error::Missing {
                line: 1,
                field: 6,
                kind: "file-equals".to_owned(),
                wanted: "its contents"
            }]
        );
        assert_eq!(
            errors[0].to_string(),
            "claims, line 1, field 6: a `file-equals` claim has its contents there, and its \
             line ends before it"
        );
        let errors = refused("i\t2\tf:-\tkept\texample.org\tmore\n");
        assert_eq!(
            errors,
            [Error::Surplus {
                line: 1,
                field: 6,
                kind: "kept".to_owned(),
                written: "more".to_owned()
            }]
        );
        assert_eq!(
            errors[0].to_string(),
            "claims, line 1, field 6: a `kept` claim has ended before it, and the line goes on \
             with \"more\""
        );
        assert_eq!(
            refused("i\t2\tf:-\tunbuilt\tM9.9\tmachine-id-kept\tmore\n"),
            [Error::Surplus {
                line: 1,
                field: 7,
                kind: "machine-id-kept".to_owned(),
                written: "more".to_owned()
            }]
        );
        // A claim not built holds a claim of any other kind: one not built
        // inside it is refused where it begins, however many follow.
        let nested = format!(
            "i\t2\tf:-{}\tfile-mode\t/x\t644\n",
            "\tunbuilt\tM9.9".repeat(5_000)
        );
        assert_eq!(
            refused(&nested),
            [Error::Field {
                line: 1,
                field: 6,
                kind: "unbuilt".to_owned(),
                wanted: "a claim of any other kind",
                written: "unbuilt".to_owned()
            }]
        );
        // Claims around a claim, of kinds that may hold their own, at most
        // eight deep: the ninth's claim is refused where it begins.
        let around = |deep: usize| {
            format!(
                "i\t2\tf:-{}\tmachine-id-kept\n",
                "\tonce-started\ta.service\t1".repeat(deep)
            )
        };
        assert_eq!(refused(&around(8)), Vec::new());
        assert_eq!(
            refused(&around(9)),
            [Error::Field {
                line: 1,
                field: 31,
                kind: "once-started".to_owned(),
                wanted: "a claim held by no more claims around it",
                written: "machine-id-kept".to_owned()
            }]
        );
        // A command is a program at least.
        assert_eq!(
            refused("i\t2\tf:-\tcommand-contains\tneedle\n"),
            [Error::Missing {
                line: 1,
                field: 6,
                kind: "command-contains".to_owned(),
                wanted: "a program"
            }]
        );
        assert_eq!(
            refused("i\t2\tf:-\tunbuilt\tM9.9\n"),
            [Error::Missing {
                line: 1,
                field: 6,
                kind: "unbuilt".to_owned(),
                wanted: "a kind"
            }]
        );
        // A kind whose last field may be left out holds no more than it.
        assert_eq!(
            refused("i\t2\tf:-\tdefault-application\ttext/html\ta\tb\n"),
            [Error::Surplus {
                line: 1,
                field: 7,
                kind: "default-application".to_owned(),
                written: "b".to_owned()
            }]
        );
    }

    #[test]
    fn a_field_that_is_not_what_its_kind_has_there_is_refused_where_it_is() {
        // Partition of the typed fields: a port, an announcement whose host
        // after its `@` is empty, a number, permission bits,
        // each word of a kind's own, a list of ports, and a port a kind may
        // leave out; oracle: the line, the field and what was written.
        let cases: [(&str, usize, &str); 17] = [
            ("port-open\tlan\ttcp/0\tlan", 6, "tcp/0"),
            ("reflected-under-flood\ta\tb\tudp/53@", 7, "udp/53@"),
            ("synproxied\twan\ttcp/443\t256", 7, "256"),
            ("synproxied\twan\ttcp/443\t15", 7, "15"),
            ("window-scaled\twan\ttcp/443\t15", 7, "15"),
            ("xdp-judged\teth0\t-1\t10", 6, "-1"),
            ("file-mode\t/etc/x\t0648", 6, "0648"),
            ("file-mode\t/etc/x\t", 6, ""),
            ("path-is\t/etc/x\tsocket", 6, "socket"),
            ("tree-matches-source\t/a\tb\thidden", 7, "hidden"),
            ("dhcp-flood-withstood\tlan\tslow", 6, "slow"),
            (
                "tls-audited\twan\tntp.example\twan\t4460\thttp\tstrict",
                9,
                "http",
            ),
            (
                "tls-audited\twan\tntp.example\twan\t4460\tnts\tlax",
                10,
                "lax",
            ),
            ("resolves\tlan\tlan\tname\t-\tunsigned", 9, "unsigned"),
            ("exposed\twan\twan\ttcp/22,", 7, "tcp/22,"),
            ("no-route\tlan\tguest\ticmp/8", 7, "icmp/8"),
            ("http\tlan\tlan\thttps://x/\t200\tsoon", 9, "soon"),
        ];
        for (rest, field, written) in cases {
            let errors = refused(&format!("i\t2\tf:-\t{rest}\n"));
            let [
                Error::Field {
                    line: 1,
                    field: at,
                    written: was,
                    ..
                },
            ] = &errors[..]
            else {
                panic!("{rest:?}: {errors:?}");
            };
            assert_eq!((*at, was.as_str()), (field, written), "{rest:?}");
        }
        // A port a kind may leave out is what a port is where it is there,
        // said in the same words.
        assert_eq!(
            refused("i\t2\tf:-\tno-route\tlan\tguest\ticmp/8\n")[0].to_string(),
            "claims, line 1, field 7: \"icmp/8\" is not a port, `tcp/<number>` or \
             `udp/<number>`, which a `no-route` claim has there"
        );
        assert_eq!(
            refused("i\t2\tf:-\tbogon-refused\twan\ttcp/x\n")[0].to_string(),
            "claims, line 1, field 6: \"tcp/x\" is not a port, `tcp/<number>` or \
             `udp/<number>`, which a `bogon-refused` claim has there"
        );
    }

    #[test]
    fn a_line_that_is_no_claim_is_said_and_the_others_are_read() {
        // State: a bad line between good ones, blank lines among them;
        // oracle: the ids of the good ones in order, and the bad one's line.
        let (claims, errors) =
            read("\n\na\t1\tf:-\tartefact\tuki\nbad\n \t \nb\t3\tf:-\tbpf-unheld\n\n");
        let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
        assert_eq!(ids, ["a", "b"]);
        assert_eq!(errors.iter().map(Error::line).collect::<Vec<_>>(), [4]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_claim_written_is_read_back_as_itself(
            id in field(),
            level in level(),
            origin in field(),
            check in check(),
        ) {
            // Property over every kind with arbitrary fields; oracle: the
            // round trip, a line each.
            let text = written(&id, level, &origin, &check);
            prop_assert_eq!(text.matches('\n').count(), 1);
            let (claims, errors) = read(&text);
            prop_assert_eq!(errors, Vec::new());
            prop_assert_eq!(claims, vec![Claim { id, level, origin, check }]);
        }

        #[test]
        fn every_line_is_a_claim_or_said_to_be_none(contents in any::<String>()) {
            // Property over any text; oracle: the count of lines that hold
            // anything, each a claim or an error, and every error's line one
            // there is.
            let (claims, errors) = read(&contents);
            let lines: Vec<&str> = contents.split('\n').collect();
            let filled = lines.iter().filter(|line| !line.trim().is_empty()).count();
            prop_assert_eq!(claims.len() + errors.len(), filled);
            for error in errors {
                prop_assert!(error.line() >= 1 && error.line() <= lines.len());
            }
        }

        #[test]
        fn a_claim_s_line_with_its_fields_mangled_is_read_or_refused_never_more(
            check in check(),
            cut in any::<proptest::sample::Index>(),
        ) {
            // Metamorphic: a claim's line with its last fields cut off;
            // oracle: the relation of the cut line to the whole -- it reads
            // as an error no later than the field after the last it keeps,
            // or, where the kind ends in a list or a field it may leave out,
            // as a claim of the same kind written back as the cut line
            // exactly: never as more fields than it has.
            let text = line(&check);
            let fields: Vec<&str> = text.trim_end_matches('\n').split('\t').collect();
            let kept = 4 + cut.index(fields.len() - 3);
            let shorter = fields[..kept.min(fields.len())].join("\t");
            let (claims, errors) = read(&shorter);
            match (&claims[..], &errors[..]) {
                ([claim], []) => {
                    prop_assert_eq!(claim.check.word(), check.word());
                    prop_assert_eq!(
                        written(&claim.id, claim.level, &claim.origin, &claim.check),
                        format!("{shorter}\n")
                    );
                }
                ([], [error]) => {
                    let at = field_of(error);
                    prop_assert!(at <= kept + 1, "{errors:?} at {at}, {kept} kept");
                }
                _ => prop_assert!(false, "{claims:?} {errors:?}"),
            }
        }
    }

    /// A stand-in digest: the length's bytes, repeated. The daemon's own is
    /// SHA-256 (atomos-testd's answer module, tested there against FIPS
    /// 180-4's vectors).
    fn length_digest(bytes: &[u8]) -> [u8; DIGEST] {
        [u8::try_from(bytes.len() % 256).unwrap_or_default(); DIGEST]
    }

    #[test]
    fn a_page_claim_s_request_content_is_said_asked_by_its_digest_alone() {
        // Technique: breaker -- a password planted in a request's content
        // short enough that a value would be said whole -- and partition
        // by the claim's kind: each page kind, the same claim unbuilt, one
        // with no content (`-`), and a kind whose ninth field is no
        // content. Oracle: the specification's rule that content is said
        // by its length and digest alone, however short
        // (docs/boot/testd.md, "What it says").
        let secret = "password=dummy-planted-2";
        let fields = |content: &str| -> Vec<String> {
            [
                "lan",
                "lan",
                "https://gw/login",
                "200",
                "5",
                "POST",
                "application/x-www-form-urlencoded",
                "login.form",
                content,
            ]
            .map(str::to_owned)
            .to_vec()
        };
        let digest = Said::content(secret.as_bytes(), length_digest).written();
        let said = |kind: &str, fields: &[String]| asked_of(kind, fields, length_digest).written();
        for kind in ["http", "http-not", "http-node", "http-node-not"] {
            let asked = said(kind, &fields(secret));
            assert!(!asked.contains(secret), "{kind}: {asked}");
            assert_eq!(asked, fields(&digest).join("\t"), "{kind}");
        }
        let mut unbuilt = vec!["the pages module".to_owned(), "http".to_owned()];
        unbuilt.extend(fields(secret));
        let asked = said("unbuilt", &unbuilt);
        assert!(
            !asked.contains(secret) && asked.ends_with(&digest),
            "{asked}"
        );
        // Asked once a unit's start is over, around an unbuilt claim too.
        for (kind, inside) in [("http", fields(secret)), ("unbuilt", unbuilt.clone())] {
            let mut started = vec!["pages.service".to_owned(), "60".to_owned(), kind.to_owned()];
            started.extend(inside);
            let asked = said("once-started", &started);
            assert!(
                !asked.contains(secret) && asked.ends_with(&digest),
                "{asked}"
            );
        }
        assert_eq!(said("http", &fields("-")), fields("-").join("\t"));
        // Another kind's fields are what was asked, whole.
        assert_eq!(
            said("command-succeeds", &fields(secret)),
            fields(secret).join("\t")
        );
    }
}

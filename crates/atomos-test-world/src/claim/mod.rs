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
//! Fields as the world's line holds them ([`crate::escape`]): the claim's id
//! (`<area>:<facet>`), its [`Level`] as one digit, its origin (the field and
//! the line of the configuration it came from, `hostname:17`, or `-` for a
//! line where it was a default, `ssh:-`), the word of its kind, and the
//! fields the kind has -- each kind's in `docs/boot/testd.md`. A field the
//! kind may leave out is `-` where it is none, or for a few that stand last
//! absent; a list is the last fields, as many as it has -- but the ports of
//! `exposed` and of each network of `listeners-declared`, one field joined
//! by commas, `-` for none.
//!
//! A line that is no claim is an [`Error`] naming its line and its field;
//! the others are read all the same, so that one claim nobody can read is no
//! reason to answer none.

mod check;
mod format;
pub mod wires;

use crate::{escape, unescape};

pub use check::{
    Absolute, Action, Addressed, Announced, Argv, Bare, Beside, Body, CertFrom, Check, Discovery,
    Flood, Holding, Level, LinkLayer, LoggedBy, MachineName, NameFrom, NetworkRole, PageFrom,
    PathKind, PeerKey, Severity, Shared, Speaks, TlsFrom, WindowScale, media_type,
};

/// How the id of each of the operator's own tests begins (Q-186).
const OPERATORS: &str = "tests:";

/// One claim, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// `<area>:<facet>`, the same string the build prints.
    pub id: String,
    /// How much its holding proves.
    pub level: Level,
    /// Where it came from: `<field>:<line>`, or `<field>:-` for a default.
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

    /// Whether it is a test's steps, or one of its steps (decision 0277 §3):
    /// a claim of kind `steps`, or one whose id is a step's,
    /// `tests:<name>/<number>` -- a name holds no `/`. Never asked in a
    /// round: the run asks each step by its id, in the test's own world.
    #[must_use]
    pub fn stepped(&self) -> bool {
        matches!(self.check, Check::Steps(_)) || crate::steps::a_step(&self.id)
    }

    /// Whether it is a step among a test's steps: one whose id is a step's.
    #[must_use]
    pub fn a_step(&self) -> bool {
        self.stepped() && !matches!(self.check, Check::Steps(_))
    }
}

/// `claims` without a test's steps and the steps themselves, which a round
/// leaves to the run ([`Claim::stepped`]).
#[must_use]
pub fn in_rounds(claims: &[Claim]) -> Vec<Claim> {
    claims
        .iter()
        .filter(|claim| !claim.stepped())
        .cloned()
        .collect()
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
    use std::num::NonZeroU16;

    use atomos_ip_address::Prefix;
    use atomos_port::Port;
    use proptest::prelude::*;
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    use super::format::A_PORT;
    use super::wires::tests::a_declaration;
    use super::{
        Absolute, Action, Addressed, Announced, Argv, Beside, Body, CertFrom, Check, Claim,
        Discovery, Error, Flood, Holding, Level, LinkLayer, LoggedBy, MachineName, NameFrom,
        NetworkRole, PageFrom, PathKind, PeerKey, Severity, Shared, Speaks, TlsFrom, WindowScale,
        by_id, leave_out, media_type, read, written,
    };
    use crate::answer::Takes;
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
    fn a_window_scale_is_0_to_14_and_a_command_a_program_at_least() {
        // Boundary of the two counted types; oracle: RFC 7323's largest
        // shift count, 14, and an argument vector's program its first word.
        assert_eq!(WindowScale::new(14).map(WindowScale::get), Some(14));
        assert_eq!(WindowScale::new(15), None);
        assert_eq!(WindowScale::of(0).get(), 0);
        assert!(std::panic::catch_unwind(|| WindowScale::of(15)).is_err());
        let alone = Argv::new("true".to_owned(), Vec::new());
        assert_eq!((alone.program(), alone.len()), ("true", 1));
        let check = Check::CommandSucceeds { argv: alone };
        assert!(line(&check).ends_with("\tcommand-succeeds\ttrue\n"));
        assert_eq!(read(&line(&check)).0[0].check, check);
        // Words given in order, the program first, and more after them: the
        // same vector as one given whole.
        let mut grown = Argv::from(["nft", "list"]);
        grown.extend(["ruleset".to_owned()]);
        assert_eq!(
            grown,
            Argv::new(
                "nft".to_owned(),
                vec!["list".to_owned(), "ruleset".to_owned()]
            )
        );
        assert_eq!(grown.program(), "nft");
    }

    #[test]
    fn a_path_from_the_root_is_no_word_and_a_key_is_its_32_bytes_in_one_text() {
        // Boundary of the two checked types. Oracle: a path from the root
        // begins at `/`, which no word does; RFC 4648's base64 of 32 bytes
        // is 43 characters and one `=`, the last character's two low bits
        // clear, which the test's own encoder writes.
        assert_eq!(Absolute::new("upper"), None);
        assert_eq!(Absolute::rooted("upper").as_str(), "/upper");
        assert_eq!(Absolute::rooted("/upper").as_str(), "/upper");
        assert_eq!(Shared::read("upper"), Some(Shared::Upper));
        assert_eq!(Shared::read("relative"), None);
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        assert_eq!(base64(&(0u8..32).collect::<Vec<_>>()), key);
        assert_eq!(
            PeerKey::new(key).map(|key| key.as_str().to_owned()),
            Some(key.to_owned())
        );
        for refused in [
            // Bits past the 32nd byte set, one short, one over, URL-safe.
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=",
            &key[..43],
            &format!("{key}="),
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh-=",
        ] {
            assert_eq!(PeerKey::new(refused), None, "{refused}");
        }
        assert_eq!(
            Addressed::read("10.0.0.1/24").map(|address| address.word()),
            Some("10.0.0.1/24".to_owned())
        );
        assert_eq!(Addressed::read("global"), Some(Addressed::Global));
        assert_eq!(Addressed::read("10.0.0.1"), None);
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
        (field(), fields()).prop_map(|(program, arguments)| Argv::new(program, arguments))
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

    /// What a share of the memory measures: the writable layer, or a file
    /// by any path from the root, which no word is.
    fn shared() -> impl Strategy<Value = Shared> {
        prop_oneof![
            Just(Shared::Upper),
            field().prop_map(|path| Shared::File(Absolute::rooted(&path))),
        ]
    }

    /// What a link is addressed with: any address with its prefix, or one
    /// of the two words that say otherwise.
    fn addressed() -> impl Strategy<Value = Addressed> {
        prop_oneof![
            Just(Addressed::Global),
            Just(Addressed::Nothing),
            prefix().prop_map(Addressed::Exactly),
        ]
    }

    /// Any prefix of either family: an address, and a length its family
    /// has.
    fn prefix() -> impl Strategy<Value = Prefix> {
        prop_oneof![
            (any::<std::net::Ipv4Addr>(), 0u8..=32)
                .prop_map(|(address, length)| (std::net::IpAddr::V4(address), length)),
            (any::<std::net::Ipv6Addr>(), 0u8..=128)
                .prop_map(|(address, length)| (std::net::IpAddr::V6(address), length)),
        ]
        .prop_filter_map("a length its family has", |(address, length)| {
            Prefix::new(address, length).ok()
        })
    }

    /// Any port's number, which is never 0.
    fn nonzero() -> impl Strategy<Value = NonZeroU16> {
        (1u16..).prop_filter_map("never 0", NonZeroU16::new)
    }

    /// Any WireGuard public key: 32 bytes, as `wg` prints them.
    fn peer_key() -> impl Strategy<Value = PeerKey> {
        proptest::array::uniform32(any::<u8>())
            .prop_filter_map("a key", |bytes| PeerKey::new(&base64(&bytes)))
    }

    /// `bytes` in base64 with padding (RFC 4648, section 4): the test's own
    /// encoder, the oracle of [`PeerKey`]'s reading.
    fn base64(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let word = chunk.iter().enumerate().fold(0u32, |word, (at, byte)| {
                word | u32::from(*byte) << (16 - 8 * at)
            });
            for at in 0..4 {
                if at <= chunk.len() {
                    let index = usize::try_from(word >> (18 - 6 * at) & 63).expect("six bits");
                    out.push(char::from(ALPHABET[index]));
                } else {
                    out.push('=');
                }
            }
        }
        out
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
            s().prop_map(|directory| Check::UdfMountedReadOnly { directory }),
            s().prop_map(|kind| Check::ArtefactExists { kind }),
            (s(), maybe())
                .prop_map(|(media_type, entry)| Check::DefaultApplication { media_type, entry }),
            s().prop_map(|path| Check::ManualPage { path }),
            s().prop_map(|directory| Check::FontScripts { directory }),
            s().prop_map(|account| Check::PasswordLocked { account }),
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
            (shared(), any::<u8>(), any::<u8>()).prop_map(|(of, least, most)| Check::MemoryShare {
                of,
                least,
                most
            }),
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
            (s(), s(), nonzero()).prop_map(|(network, name, port)| Check::NtsServed {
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
            (s(), port(), scale()).prop_map(|(network, port, scale)| Check::Synproxied {
                network,
                port,
                scale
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
            (s(), s(), s(), maybe(), b(), b()).prop_map(
                |(network, on, name, address, dnssec, answered)| {
                    Check::Resolves(NameFrom {
                        network,
                        on,
                        name,
                        address,
                        dnssec,
                        answered,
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
                nonzero(),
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
                proptest::option::of(of(&Severity::ALL)),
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
            (s(), s(), s(), nonzero(), of(&Speaks::ALL)).prop_map(
                |(network, on, name, port, speaks)| Check::TlsAudited(TlsFrom {
                    network,
                    on,
                    name,
                    port,
                    speaks,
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
            s().prop_map(|domain| Check::Kept { domain }),
            (s(), s(), b()).prop_map(|(network, address, answered)| Check::AnswersFor {
                network,
                address,
                answered
            }),
        ];
        let added = prop_oneof![
            (s(), any::<u64>()).prop_map(|(unit, held)| Check::UnitCapabilities { unit, held }),
            (of(&["host", "device"]), s(), s()).prop_map(|(kind, named, domain)| {
                Check::FullyNamed {
                    name: MachineName::read(kind, &named).unwrap_or(MachineName::Host(named)),
                    domain,
                }
            }),
            proptest::collection::vec((s(), s()), 1..3).prop_map(|read| Check::SshdReads { read }),
            (s(), nonzero(), nonzero()).prop_map(|(device, port, another)| {
                Check::WireguardListens {
                    device,
                    port,
                    another,
                }
            }),
            s().prop_map(|device| Check::WireguardKeyed { device }),
            (
                s(),
                proptest::option::of(peer_key()),
                b(),
                proptest::collection::vec(prefix(), 1..3)
            )
                .prop_map(|(device, key, exactly, allowed)| Check::WireguardPeer {
                    device,
                    key,
                    exactly,
                    allowed,
                }),
            s().prop_map(|name| Check::TimeSourceAnswers { name }),
            s().prop_map(|interface| Check::KeaServesNot { interface }),
            (s(), s(), b()).prop_map(|(name, value, held)| Check::KernelSetting {
                name,
                value,
                held
            }),
            (command(), s()).prop_map(|(argv, report)| Check::CommandReports { argv, report }),
            Just(Check::NothingDenied),
            (s(), of(&LinkLayer::ALL), addressed()).prop_map(|(interface, layer, address)| {
                Check::LinkHeld {
                    interface,
                    layer,
                    address,
                }
            }),
            (s(), s(), maybe()).prop_map(|(destination, interface, gateway)| {
                Check::RouteTaken {
                    destination,
                    interface,
                    gateway,
                }
            }),
            proptest::collection::vec(of(&Role::ALL), 0..4).prop_map(Check::Steps),
            prop_oneof![
                s().prop_map(Action::Restart),
                s().prop_map(Action::Disturb),
                s().prop_map(Action::Upgrade),
            ]
            .prop_map(Check::Act),
            (s(), s(), b()).prop_map(|(link, network, told)| Check::NeighbourTold {
                link,
                network,
                told
            }),
            (s(), s(), s()).prop_map(|(network, name, asking)| Check::NamesReloaded {
                network,
                name,
                asking
            }),
            proptest::collection::vec((s(), port()), 0..3)
                .prop_map(|tunnels| Check::SocketsAttributed { tunnels }),
            proptest::collection::vec(
                (
                    s(),
                    of(&NetworkRole::ALL),
                    proptest::collection::vec(port(), 0..3)
                ),
                0..3
            )
            .prop_map(|networks| Check::ListenersDeclared { networks }),
            fields().prop_map(|declared| Check::WritesDeclared { declared }),
        ];
        prop_oneof![
            added.boxed(),
            files.boxed(),
            more_files.boxed(),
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

    /// Any check: one of [`plain`], or one not built holding one -- or
    /// said not built twice, which [`Check::unbuilt`] makes one not built
    /// once.
    fn check() -> impl Strategy<Value = Check> {
        prop_oneof![
            8 => plain(),
            1 => (field(), plain()).prop_map(|(why, claim)| Check::unbuilt(why, claim)),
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
            if let Check::Unbuilt { claim, .. } = check {
                kinds.insert("unbuilt".to_owned());
                check = claim.into_check();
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
    fn a_test_s_steps_and_each_step_are_left_to_the_run_and_every_other_claim_to_a_round() {
        // Requirement: decision 0277 §3 -- a test's steps are asked one by
        // one by the run, never in a round. Technique: example-based,
        // partitions of the id and the kind; oracle: docs/boot/testd.md's
        // rule (a step's id is tests:<name>/<number>, a name holds no `/`).
        let (claims, unreadable) = read(
            "tests:calibration\t3\ttests.steps:9:5\tsteps\tcheck\tact\n\
             tests:calibration/1\t4\ttests.steps.http:10:9\thttp\tlan\tlan\thttps://plant/\t200\t5\tGET\t-\t-\t-\n\
             tests:calibration/2\t3\ttests.steps.restart:15:18\trestart\treadings.service\n\
             tests:plain\t3\ttests.unit:20:11\tcommand-succeeds\ttrue\n\
             services:running/a/b\t3\tservices:4\tcommand-succeeds\ttrue\n",
        );
        assert_eq!(unreadable, Vec::new());
        let stepped: Vec<(&str, bool, bool)> = claims
            .iter()
            .map(|claim| (claim.id.as_str(), claim.stepped(), claim.a_step()))
            .collect();
        assert_eq!(
            stepped,
            [
                ("tests:calibration", true, false),
                ("tests:calibration/1", true, true),
                ("tests:calibration/2", true, true),
                ("tests:plain", false, false),
                ("services:running/a/b", false, false),
            ]
        );
        let rounds: Vec<String> = super::in_rounds(&claims)
            .into_iter()
            .map(|claim| claim.id)
            .collect();
        assert_eq!(rounds, ["tests:plain", "services:running/a/b"]);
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

    /// Verifies: REQ-TEST-875. Technique: partition. Oracle: specification.
    /// What each kind's own string reader refused or kept before the claim
    /// was one type, the one reader refuses or keeps, by kind and field: an
    /// origin from a default keeps its dash; a command keeps its whole
    /// vector; a newline and a backslash come back out of their escapes; a
    /// window scale that is no number is no claim; and each kind with a
    /// field more or one less than it has, the attack's takes word that is
    /// neither, among them.
    #[test]
    fn what_each_kind_s_own_reader_refused_the_one_reader_refuses_at_its_field() {
        let (claims, errors) = read(
            "i\t2\tssh:-\tcommand-contains\tgw01.example\thostname\t--fqdn\n\
             j\t2\tf:-\tfile-equals\t/etc/x\ta\\nb\\\\c\n",
        );
        assert_eq!(errors, []);
        assert_eq!(claims[0].origin, "ssh:-");
        assert_eq!(
            claims[0].check,
            Check::CommandOutputContains {
                argv: Argv::new("hostname".to_owned(), vec!["--fqdn".to_owned()]),
                needle: "gw01.example".to_owned(),
            }
        );
        assert_eq!(
            claims[1].check,
            Check::FileEquals {
                path: "/etc/x".to_owned(),
                content: "a\nb\\c".to_owned(),
            }
        );
        let page = "lan\tlan\thttp://a/\t200\t5\tGET\t-\t-\t-";
        for (line, kind, field, missing) in [
            (
                "synproxied\tlan\ttcp/443\t-1".to_owned(),
                "synproxied",
                7,
                false,
            ),
            (
                "window-scaled\tlan\ttcp/443\tseven".to_owned(),
                "window-scaled",
                7,
                false,
            ),
            (
                "synproxied\tlan\ttcp/443\t".to_owned(),
                "synproxied",
                7,
                false,
            ),
            (format!("http\t{page}\tone\ttwo"), "http", 15, false),
            (format!("http-node\t{page}"), "http-node", 14, true),
            (
                format!("http-node\t{page}\t$.a\tone\ttwo"),
                "http-node",
                16,
                false,
            ),
            (
                "tls\tlan\tlan\twiki\t443\t60\tmore".to_owned(),
                "tls",
                10,
                false,
            ),
            ("xdp-served\tlan\twan".to_owned(), "xdp-served", 6, false),
            (
                "xdp-vlan-remade\tguests".to_owned(),
                "xdp-vlan-remade",
                6,
                true,
            ),
            ("arc-limits\t50\tmore".to_owned(), "arc-limits", 6, false),
            ("udf-read-only".to_owned(), "udf-read-only", 5, true),
            (
                "udf-read-only\t/run\tx".to_owned(),
                "udf-read-only",
                6,
                false,
            ),
            ("attack\tthe pool\ttrue".to_owned(), "attack", 5, false),
            ("attack".to_owned(), "attack", 5, true),
            ("attack\tworkload".to_owned(), "attack", 6, true),
        ] {
            let errors = refused(&format!("i\t2\tf:-\t{line}\n"));
            let [refusal] = errors.as_slice() else {
                panic!("{line:?}: {errors:?}");
            };
            assert_eq!(field_of(refusal), field, "{line:?}: {errors:?}");
            match refusal {
                Error::Missing { kind: refused, .. } => {
                    assert!(missing, "{line:?}: {errors:?}");
                    assert_eq!(refused, kind, "{line:?}");
                }
                Error::Surplus { kind: refused, .. } | Error::Field { kind: refused, .. } => {
                    assert!(!missing, "{line:?}: {errors:?}");
                    assert_eq!(refused, kind, "{line:?}");
                }
                _ => panic!("{line:?}: {errors:?}"),
            }
        }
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
            severity: Some(Severity::Warning),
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
    fn a_list_of_pairs_or_triples_is_refused_where_it_ends_inside_one() {
        // Boundary of each list a kind ends in: one field short of a whole
        // pair or triple -- a keyword without its value, a tunnel without
        // its port, a network without its ports. Oracle: the field each
        // error names and what the kind has there.
        for (rest, field, wanted) in [
            ("sshd-reads\tciphers", 6, "the keyword's value"),
            // None at all: a claim of no keyword, nor of no prefix, asks
            // nothing.
            ("sshd-reads", 5, "a keyword"),
            (
                "wireguard-peer\twg0\t-\texactly",
                8,
                "an address and its prefix length, `<address>/<length>`",
            ),
            ("sockets-attributed\twireguard/office", 6, A_PORT),
            (
                "listeners-declared\tlan\tprovider",
                7,
                "ports apart by commas, or `-`",
            ),
        ] {
            let errors = refused(&format!("i\t2\tf:-\t{rest}\n"));
            let [
                Error::Missing {
                    field: at,
                    wanted: was,
                    ..
                },
            ] = &errors[..]
            else {
                panic!("{rest:?}: {errors:?}");
            };
            assert_eq!((*at, *was), (field, wanted), "{rest:?}");
        }
    }

    #[test]
    fn a_field_that_is_not_what_its_kind_has_there_is_refused_where_it_is() {
        // Partition of the typed fields: a port, an announcement whose host
        // after its `@` is empty, a number, permission bits,
        // each word of a kind's own, a list of ports, and a port a kind may
        // leave out; oracle: the line, the field and what was written.
        let cases: [(&str, usize, &str); 35] = [
            ("capabilities\tsshd.service\t1ff", 6, "1ff"),
            (
                "capabilities\tsshd.service\t00000000000000FF",
                6,
                "00000000000000FF",
            ),
            ("fully-named\tguest\tgw01\texample.org", 5, "guest"),
            ("link-held\twan\tcable\tglobal", 6, "cable"),
            ("listeners-declared\tlan\tserver\ttcp/22", 6, "server"),
            ("listeners-declared\tlan\tprovider\t22", 7, "22"),
            ("sockets-attributed\twireguard/office\t51820", 6, "51820"),
            ("memory-share\tupper\t-1\t90", 6, "-1"),
            ("steps\tcheck\tlook", 6, "look"),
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
            ("tls-audited\twan\tntp.example\twan\t4460\thttp", 9, "http"),
            ("resolves\tlan\tlan\tname\t-\tunsigned", 9, "unsigned"),
            ("exposed\twan\twan\ttcp/22,", 7, "tcp/22,"),
            ("no-route\tlan\tguest\ticmp/8", 7, "icmp/8"),
            ("http\tlan\tlan\thttps://x/\t200\tsoon", 9, "soon"),
            // A port of no protocol is never 0, nor a path no word: read,
            // either would be answered as something else than refused.
            ("tls\twan\twan\tgw.example\t0", 8, "0"),
            ("tls-audited\twan\tntp.example\twan\t0\tnts", 8, "0"),
            ("nts-time\twan\tntp.example\t0", 7, "0"),
            (
                "memory-share\tsys/block/zram0/disksize\t49\t51",
                5,
                "sys/block/zram0/disksize",
            ),
            ("link-held\twan\tcarrier\t10.0.0.1", 7, "10.0.0.1"),
            ("link-held\twan\tcarrier\t10.0.0.1/33", 7, "10.0.0.1/33"),
            ("wireguard-listens\twg0\t0\t51821", 6, "0"),
            ("wireguard-peer\twg0\tAAAA\texactly\t10.0.0.2/32", 6, "AAAA"),
            ("wireguard-peer\twg0\t-\tsome\t10.0.0.2/32", 7, "some"),
            ("wireguard-peer\twg0\t-\tamong\t10.0.0.2", 8, "10.0.0.2"),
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
}

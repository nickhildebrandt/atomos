// SPDX-License-Identifier: Apache-2.0

//! A machine that shows one thing and nothing else (Q-109, Q-113).
//!
//! Absent means the machine puts nothing on a screen of its own accord.
//! Present, the block says *what* the kiosk shows and *who* it runs as, in
//! three dimensions that combine freely:
//!
//! - **What.** A web page, `url` -- on the network, or served on the machine
//!   itself by a service it names with `service` -- shown by Chromium in kiosk
//!   mode, which goes nowhere but the page's own origin and what `allow`
//!   lists, and not to what `deny` lists (Q-153, Q-194). Or **any application**, `command`, installed as `packages` and
//!   `files` put it there.
//! - **On what.** A page on the atomos Desktop's compositor in its kiosk
//!   profile, on Wayland -- nothing atomos ships brings an X server (§12c) --
//!   which follows from `url` and is not written. An application says which
//!   it needs, a fact of the program (decision 0100): `display: graphical`,
//!   the same, or `display: text`, no display server at all, a command that
//!   draws in text on the first console.
//! - **Whether anything leaves it.** Nothing does, by default: no key
//!   switches the console, shows another window or closes the one shown.
//!   `administrator_key` names the one chord that takes an administrator
//!   to the second console, which carries no login (D-20261226-1715;
//!   roadmap M22.623 takes the key out); `blank_after`, how
//!   long the screen stays lit with nobody touching the machine. Both are
//!   of a graphical display, and absent, neither happens (decision 0100's
//!   class *nothing*).
//! - **As whom.** A declared service account, `user`, and never root (Q-226):
//!   what a kiosk shows, and whoever gets at it through the screen, would have
//!   the whole machine.
//!
//! Two things are taken from where they already live rather than written here
//! again: the language the page is shown in is the machine's locale, and the
//! keyboard is the machine's keyboard. Which graphics stack draws it is the
//! machine's `drivers`.

use atomos_kiosk_options::Chord;
use atomos_uri::{Authority, Component, Fault, Host, Reference};
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::units::{Duration, Program};
use super::{Read, at};
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// The unit the kiosk runs in, without `.service`: named once, for the module
/// that writes it and the claims that ask the machine about it. On a
/// graphical display it is the compositor's, in the kiosk's login session;
/// on the console it is the program's.
pub const UNIT: &str = "atomos-kiosk";

/// The unit a graphical kiosk's program runs in, without `.service`: a unit
/// of its own beside the compositor's, bound to it, which starts the
/// program again when it ends, and connects to the compositor by its socket.
/// The compositor starts no program (CONTRIBUTING §3).
pub const PROGRAM_UNIT: &str = "atomos-kiosk-program";

/// The service account a graphical kiosk's compositor runs as, which the
/// kiosk module makes and no configuration declares: never the program's,
/// so that the program a person stands in front of can neither signal the
/// compositor nor end its login session -- logind lets a session's own
/// account alone end it -- and reaches it by its socket alone, as a member
/// of this account's group (least privilege per program, CONTRIBUTING §12b).
pub const SCREEN_ACCOUNT: &str = "atomos-kiosk-screen";

/// The kiosk's state directory under `/var/lib`, its unit's `StateDirectory=`
/// and the browser's `HOME`: named once, for the module that writes the unit,
/// the claim that asks what holds it and the state model that says it is
/// rebuilt ([`crate::state::REBUILT`], decision 0094).
pub const STATE: &str = "atomos-kiosk";

/// The kiosk.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kiosk {
    /// The account it runs as -- on a graphical display, its program, the
    /// compositor running as [`SCREEN_ACCOUNT`] -- which must be declared
    /// under `users`: a requirement, never filled in with an account nobody
    /// declared.
    pub user: Spanned<String>,

    /// The page it shows: an absolute `http` or `https` address. This or
    /// `command`.
    #[serde(default)]
    pub url: Option<Read<Reference>>,

    /// The application it shows instead of a page: an absolute path and its
    /// arguments, run as they are written.
    #[serde(default)]
    pub command: Option<Spanned<Program>>,

    /// Where a page may go besides its own origin: `https://intranet.example.com`,
    /// `https://*.example.com` for a domain and every name under it,
    /// `https://example.com/docs/` for the addresses whose path starts so.
    #[serde(default)]
    pub allow: Vec<Spanned<String>>,

    /// Where it may not go, though `allow` or its own origin would let it:
    /// the same form. The entry that says the most about an address decides
    /// it, and where an allowing and a denying one say as much, it is denied.
    #[serde(default)]
    pub deny: Vec<Spanned<String>>,

    /// What an application is shown on: written beside `command`, and
    /// never beside `url`, whose page is shown on a graphical display.
    #[serde(default)]
    pub display: Option<Spanned<Display>>,

    /// The chord that takes an administrator from a graphical kiosk to the
    /// machine's second console, which carries no login
    /// (D-20261226-1715): `Ctrl+Alt+F12`. Absent, no key leaves the kiosk.
    #[serde(default)]
    pub administrator_key: Option<Spanned<AdministratorKey>>,

    /// How long a graphical kiosk's screen stays lit with nobody touching
    /// the machine, `10min`; the first touch after lights it again and
    /// presses nothing. Absent, it never blanks.
    #[serde(default)]
    pub blank_after: Option<Spanned<Duration>>,
}

/// The longest `blank_after` may be, in seconds: a day, the bound the
/// compositor it is handed to holds `--blank-after` to
/// (`atomos_kiosk_options`).
pub const LONGEST_LIT: u64 = atomos_kiosk_options::LONGEST_BLANK_AFTER_S;

/// The chord that takes an administrator from a graphical kiosk to the
/// machine's second console: a [`Chord`], read by the one grammar the
/// compositor it is handed to reads it by (`atomos_kiosk_options`), so that
/// what the configuration accepts is what the compositor takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdministratorKey(pub Chord);

/// A key chord, read by its own grammar ([`Chord::read`]).
impl Shaped for AdministratorKey {
    const SHAPE: Shape = Shape::Value(Value::Chord);
}

impl std::fmt::Display for AdministratorKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::str::FromStr for AdministratorKey {
    type Err = atomos_kiosk_options::Malformed;

    /// Read by the chord's one grammar, [`Chord::read`].
    fn from_str(written: &str) -> Result<Self, Self::Err> {
        Chord::read(written).map(Self)
    }
}

impl<'de> Deserialize<'de> for AdministratorKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        super::units::read(deserializer, Chord::EXPECTED)
    }
}

impl Described for Kiosk {
    const BLOCK: &'static Block = {
        let (user, url, command, allow, deny, display, administrator_key, blank_after) =
            match None::<&Self> {
                Some(Self {
                    user,
                    url,
                    command,
                    allow,
                    deny,
                    display,
                    administrator_key,
                    blank_after,
                }) => (
                    Some(user),
                    Some(url),
                    Some(command),
                    Some(allow),
                    Some(deny),
                    Some(display),
                    Some(administrator_key),
                    Some(blank_after),
                ),
                None => (None, None, None, None, None, None, None, None),
            };
        &Block {
            name: "Kiosk",
            help: "The kiosk.",
            closed: true,
            fields: &[
                Field::of(
                    user,
                    "user",
                    Kind::Fact,
                    Absence::Refused(
                        "the account the kiosk runs as; never guessed, and never root",
                    ),
                    "The account it runs as -- on a graphical display, its program, the \
                        compositor running as `atomos-kiosk-screen` -- which must be declared \
                        under `users`: a requirement, never filled in with an account nobody \
                        declared.",
                ),
                Field::of(
                    url,
                    "url",
                    Kind::Fact,
                    Absence::Nothing("none; one of `url` and `command` is written"),
                    "The page it shows: an absolute `http` or `https` address. This or `command`.",
                ),
                Field::of(
                    command,
                    "command",
                    Kind::Fact,
                    Absence::Nothing("none; one of `url` and `command` is written"),
                    "The application it shows instead of a page: an absolute path and its \
                        arguments, run as they are written.",
                ),
                Field::of(
                    allow,
                    "allow",
                    Kind::Opening,
                    Absence::Nothing("none: a page goes to its own origin alone"),
                    "Where a page may go besides its own origin: `https://intranet.example.com`, \
                        `https://*.example.com` for a domain and every name under it, \
                        `https://example.com/docs/` for the addresses whose path starts so.",
                ),
                Field::of(
                    deny,
                    "deny",
                    Kind::Narrowing,
                    Absence::Nothing(
                        "none: nothing is denied that `allow` or a page's own origin lets it \
                            reach",
                    ),
                    "Where it may not go, though `allow` or its own origin would let it: the same \
                        form. The entry that says the most about an address decides it, and where \
                        an allowing and a denying one say as much, it is denied.",
                ),
                Field::of(
                    display,
                    "display",
                    Kind::Fact,
                    Absence::Derived(
                        "graphical beside `url`, which a page is shown on, and written there \
                            refused; refused where not written beside `command`, as what a program \
                            draws on is a fact of the program (D4)",
                    ),
                    "What an application is shown on: written beside `command`, and never beside \
                        `url`, whose page is shown on a graphical display.",
                ),
                Field::of(
                    administrator_key,
                    "administrator_key",
                    Kind::Opening,
                    Absence::Nothing(
                        "none: no key leads out of the kiosk; refused on `display: text`, which \
                            has no compositor to read it",
                    ),
                    "The chord that takes an administrator from a graphical kiosk to the \
                        machine's second console, which carries no login: `Ctrl+Alt+F12`. Absent, \
                        no key leaves the kiosk.",
                ),
                Field::of(
                    blank_after,
                    "blank_after",
                    Kind::Narrowing,
                    Absence::Nothing(
                        "none: the screen never blanks; written for a kiosk on `display: text`, \
                            which has no compositor to blank it, an error",
                    ),
                    "How long a graphical kiosk's screen stays lit with nobody touching the \
                        machine, `10min`; the first touch after lights it again and presses \
                        nothing. Absent, it never blanks.",
                ),
            ],
        }
    };
}

/// What a kiosk is shown on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Display {
    /// A graphical screen: the atomos Desktop's compositor in its kiosk
    /// profile, on Wayland. What a page is shown on.
    Graphical,
    /// Text alone, with no display server: the first console.
    Text,
}

impl Shaped for Display {
    const SHAPE: Shape = {
        let (Some(Self::Graphical | Self::Text) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "graphical",
                help: "A graphical screen: Weston's kiosk shell, on Wayland. What a page is shown \
                    on.",
            },
            Word {
                word: "text",
                help: "Text alone, with no display server: the first console.",
            },
        ]))
    };
}

impl Kiosk {
    /// What it is shown on: a page on a graphical display, an application
    /// on what its `display` says -- which coherence refuses an application
    /// without.
    #[must_use]
    pub fn shown_on(&self) -> Display {
        self.display
            .as_ref()
            .map_or(Display::Graphical, |display| display.value)
    }

    /// The account it runs as.
    #[must_use]
    pub fn account(&self) -> &str {
        &self.user.value
    }

    /// The origin of its page, as a browser compares origins: the scheme, the
    /// host, and the port when the address says one.
    #[must_use]
    pub fn origin(&self) -> Option<String> {
        self.url.as_ref().map(|url| {
            url.read()
                .map_or_else(|| url.value.clone(), origin_of_reference)
        })
    }
}

/// An entry of `allow` or `deny`, read: what it says about which addresses,
/// and how much (Q-153, Q-194).
///
/// Its meanings are Chromium's own, so that the browser's policy says what
/// the list says, entry for entry: a host with `*.` is that host and every
/// name under it; one without is that host alone; a path is a prefix of the
/// address's, character for character -- `/docs` is `/docs2` too, and
/// `/docs/` the directory. The port is the scheme's own where none is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// `http` or `https`.
    pub scheme: String,
    /// The host, in lower case, without `*.`.
    pub host: String,
    /// Whether every name under the host is meant as well: `*.example.com`.
    pub below: bool,
    /// The port.
    pub port: u16,
    /// The prefix of the path; empty for every path.
    pub path: String,
}

/// What an entry cannot be, in a phrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unlistable {
    /// No scheme before the host.
    #[error("not an http or https address")]
    Unaddressed,
    /// A query or a fragment.
    #[error("a query or a fragment, which no entry can say")]
    Queried,
    /// Who logs in.
    #[error("who logs in, which is not where a page goes")]
    LoggingIn,
    /// A port that is not a number.
    #[error("not a port")]
    Unported,
    /// A wildcard anywhere but before the host.
    #[error("a wildcard anywhere but before the host")]
    Wildcard,
    /// A wildcard before a single name or an address.
    #[error("a wildcard before a single name or an address")]
    WildcardTooWide,
}

impl Listed {
    /// An entry as the configuration writes it, which the check step has let
    /// through as an address; or what it cannot say.
    ///
    /// # Errors
    ///
    /// [`Unlistable`], what the entry cannot be: a wildcard anywhere but
    /// before the host, or before a host that is a single name or an
    /// address; a query or a fragment; who logs in.
    pub fn read(text: &str) -> Result<Self, Unlistable> {
        let (unwild, below) = unwildcarded(text);
        if unwild.contains('*') {
            return Err(Unlistable::Wildcard);
        }
        let reference = Reference::read(&unwild).map_err(|error| match error.fault {
            Fault::Port(_) => Unlistable::Unported,
            _ => Unlistable::Unaddressed,
        })?;
        if reference.query().is_some() || reference.fragment().is_some() {
            return Err(Unlistable::Queried);
        }
        Self::of(&reference, below)
    }

    /// The entry `reference` names, every name under its host as well
    /// where `below`; its query and fragment, if any, not read.
    fn of(reference: &Reference, below: bool) -> Result<Self, Unlistable> {
        let (Some(scheme), Some(authority)) = (reference.scheme(), reference.authority()) else {
            return Err(Unlistable::Unaddressed);
        };
        if authority.userinfo().is_some() {
            return Err(Unlistable::LoggingIn);
        }
        let host = authority.host().ok_or(Unlistable::Unaddressed)?;
        if below && !matches!(host, Host::Name(name) if name.as_str().contains('.')) {
            return Err(Unlistable::WildcardTooWide);
        }
        let path = reference.path();
        Ok(Self {
            scheme: scheme.to_owned(),
            host: host.to_string(),
            below,
            port: authority
                .port()
                .unwrap_or(if scheme == "https" { 443 } else { 80 }),
            // `/` alone is every path, as nothing after the host is.
            path: if path == "/" {
                String::new()
            } else {
                path.to_owned()
            },
        })
    }

    /// Whether it says anything about `address`, read the same way.
    fn covers(&self, address: &Self) -> bool {
        self.scheme == address.scheme
            && self.port == address.port
            && (self.host == address.host
                || (self.below
                    && address
                        .host
                        .strip_suffix(&self.host)
                        .is_some_and(|name| name.ends_with('.'))))
            && address.path.starts_with(&self.path)
    }

    /// How much it says, as Chromium weighs it: the longer host first, a
    /// host alone before the same host with what is under it, then the longer
    /// path.
    fn weight(&self) -> (usize, bool, usize) {
        (self.host.len(), !self.below, self.path.len())
    }

    /// The entry as Chromium's address filter writes it: a leading dot is
    /// the host alone, and the port is always written, so that no other port
    /// is meant.
    #[must_use]
    pub fn as_filter(&self) -> String {
        format!(
            "{}://{}{}:{}{}",
            self.scheme,
            if self.below { "" } else { "." },
            self.host,
            self.port,
            self.path
        )
    }
}

impl Listed {
    /// The host as Chromium's list of hosts it does not upgrade to `https`
    /// writes it: `[*.]` before it for every name under it too.
    #[must_use]
    pub fn as_plain_host(&self) -> String {
        format!("{}{}", if self.below { "[*.]" } else { "" }, self.host)
    }
}

/// Where a kiosk's page may go: its own origin and `allow`, less `deny`, and
/// nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    /// What allows, its own origin first.
    pub allow: Vec<Listed>,
    /// What denies.
    pub deny: Vec<Listed>,
}

impl Rules {
    /// The kiosk's, where it shows a page. Entries the check step refused are
    /// not among them.
    #[must_use]
    pub fn of(kiosk: &Kiosk) -> Option<Self> {
        let origin = kiosk.origin()?;
        let read = |entries: &[Spanned<String>]| -> Vec<Listed> {
            entries
                .iter()
                .filter_map(|entry| Listed::read(&entry.value).ok())
                .collect()
        };
        Some(Self {
            allow: Listed::read(&origin)
                .into_iter()
                .chain(read(&kiosk.allow))
                .collect(),
            deny: read(&kiosk.deny),
        })
    }

    /// Whether the page may go to `address`: the entry that says the most
    /// about it decides, a denying one where an allowing one says as much,
    /// and with none it may not.
    #[must_use]
    pub fn allows(&self, address: &str) -> bool {
        Reference::read(address).is_ok_and(|reference| self.allows_read(&reference))
    }

    /// Whether the page may go to the address `reference`, read, as
    /// [`Rules::allows`] says it of its text.
    #[must_use]
    pub fn allows_read(&self, reference: &Reference) -> bool {
        let Ok(address) = Listed::of(reference, false) else {
            return false;
        };
        let most = |entries: &[Listed]| {
            entries
                .iter()
                .filter(|entry| entry.covers(&address))
                .map(Listed::weight)
                .max()
        };
        match (most(&self.allow), most(&self.deny)) {
            (Some(allowing), Some(denying)) => allowing > denying,
            (allowing, _) => allowing.is_some(),
        }
    }
}

/// The origin of an address the check step has let through: everything before
/// its path, query or fragment.
#[must_use]
pub fn origin_of(url: &str) -> String {
    Reference::read(url).map_or_else(
        |_| url.to_owned(),
        |reference| origin_of_reference(&reference),
    )
}

/// The origin of the address `reference`, as [`origin_of`] writes it.
fn origin_of_reference(reference: &Reference) -> String {
    format!(
        "{}://{}",
        reference.scheme().unwrap_or_default(),
        reference
            .authority()
            .map_or_else(String::new, ToString::to_string)
    )
}

/// Check the block on its own terms. Whether the account exists, and which
/// fields go together, is coherence.
///
/// # Errors
///
/// [`Error::Invalid`] for an address that is not an absolute `http` or
/// `https` one written as RFC 3986 writes it or that holds a user name or a
/// password, an origin to allow that has a path, a command that is not an
/// absolute path and its arguments, each one line, or a screen lit for less
/// than a second or more than a day.
pub(super) fn validate(path: &str, kiosk: &Kiosk) -> Result<(), Error> {
    if let Some(lit) = kiosk.blank_after.as_ref().filter(|lit| {
        let milliseconds = lit.value.milliseconds();
        !(1_000..=LONGEST_LIT * 1_000).contains(&milliseconds)
    }) {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(lit),
            field: "kiosk.blank_after".to_owned(),
            problem: "a screen lit for less than a second or for more than a day".to_owned(),
            expected: "a duration from 1s to 24h: 10min".to_owned(),
            found: lit.value.to_string(),
            remedy: "say how long the screen stays lit with nobody touching the machine; \
                     leave the field out for a screen that never blanks"
                .to_owned(),
        }
        .at());
    }
    if let Some(url) = &kiosk.url {
        address(path, url.written(), &url.value, "kiosk.url")?;
    }
    for (entries, field) in [(&kiosk.allow, "kiosk.allow"), (&kiosk.deny, "kiosk.deny")] {
        for entry in entries {
            // A `*` anywhere but in the wildcard is said as such by the
            // entry's reader below, not as a byte no address holds.
            let (written, _) = unwildcarded(&entry.value);
            if !written.contains('*') {
                address(path, entry, &written, field)?;
            }
            if let Err(problem) = Listed::read(&entry.value) {
                return Err(crate::error::Invalid {
                    path: path.to_owned(),
                    location: at(entry),
                    field: field.to_owned(),
                    problem: problem.to_string(),
                    expected: "a scheme, a host -- `*.` before it for every name under it \
                               too -- a port if not the scheme's, and the start of a path: \
                               https://*.example.com/docs/"
                        .to_owned(),
                    found: format!("{:?}", entry.value),
                    remedy: "an entry says which addresses, by their host and the start of \
                             their path, and nothing else"
                        .to_owned(),
                }
                .at());
            }
        }
    }
    // The program names the kiosk's unit in its description, where a
    // backslash at the end of the line joins the next line to it.
    if let Some(command) = kiosk.command.as_ref().filter(|command| {
        command
            .value
            .first()
            .is_some_and(|program| program.ends_with('\\'))
    }) {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(command),
            field: "kiosk.command".to_owned(),
            problem: "a program whose path ends in a backslash".to_owned(),
            expected: "the program by its absolute path, then its arguments: \
                       [/usr/bin/foot, --fullscreen]"
                .to_owned(),
            found: format!("{:?}", command.value.words()),
            remedy: "the program's path names the kiosk's unit in its description, where a \
                     backslash at the end joins the next line to it"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// An entry `text` without its wildcard, and whether it had one: the
/// wildcard is the entry's own syntax, `*.` right before the host; the rest
/// is a URI, read by atomos-uri's one reader of references.
fn unwildcarded(text: &str) -> (String, bool) {
    let after = text.find("://").map_or(0, |at| at + 3);
    let (scheme, rest) = text.split_at_checked(after).unwrap_or_default();
    match rest.strip_prefix("*.") {
        Some(rest) => ([scheme, rest].concat(), true),
        None => (text.to_owned(), false),
    }
}

/// What a port is, said where one is not.
const PORT: &str = "a port is a number from 1 to 65535 after the host's colon; with none, the \
                    scheme's own is meant";

/// Why an address holds no user name or password, and what to write
/// instead (RFC 3986 section 3.2.1): the address stands in the image, in
/// the unit and the command line every account reads, and a secret lies in
/// the vault, named there (D-20261224-1424-2, Q-496) -- which no field of a
/// kiosk does yet.
const LOGGING_IN: &str = "leave out what stands between the `//` and the `@`: who logs in is \
                          no part of where a page is, and a kiosk's addresses are written into \
                          the image, where every account can read them. A kiosk page cannot be \
                          given a user name or a password until the vault can name a page's \
                          credentials";

/// What an address holding a user name or a password has wrong.
const CREDENTIALS: &str = "a user name or a password in the address";

/// What is wrong with an address holding the user information `userinfo`,
/// and what it holds, said without a character of it: its user name is the
/// part before its first colon, its password the part after (RFC 3986
/// section 3.2.1); either may be empty.
fn logging_in(userinfo: &str) -> (&'static str, &'static str) {
    let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    match (user.is_empty(), password.is_empty()) {
        (true, true) => (
            "an `@` before the host, where a user name or a password would stand",
            "an address with an `@` and no user name or password before it",
        ),
        (false, true) => (
            CREDENTIALS,
            "an address with a user name before its host (not shown)",
        ),
        (true, false) => (
            CREDENTIALS,
            "an address with a password before its host (not shown)",
        ),
        (false, false) => (
            CREDENTIALS,
            "an address with a user name and a password before its host (not shown)",
        ),
    }
}

/// An absolute `http` or `https` address, as RFC 3986 writes it, with no
/// user name or password: `written`, `value`'s text, an entry's without its
/// wildcard.
fn address(path: &str, value: &Spanned<String>, written: &str, field: &str) -> Result<(), Error> {
    let url = &value.value;
    let refused = |problem: &str, found: String, remedy: &str| {
        crate::error::Invalid {
            path: path.to_owned(),
            location: at(value),
            field: field.to_owned(),
            problem: problem.to_owned(),
            expected: "an absolute http or https address, such as \
                       https://intranet.example.com/lobby"
                .to_owned(),
            found,
            remedy: remedy.to_owned(),
        }
        .at()
    };
    let invalid = |problem: &str, remedy: &str| refused(problem, format!("{url:?}"), remedy);
    // Read by atomos-uri's one reader of references: what it refuses is said
    // as the browser's address bar would have it mended. The user
    // information comes back apart, copied nowhere.
    let reference = match Reference::read_apart(written) {
        Ok((_, Some(userinfo))) => {
            let (problem, found) = logging_in(userinfo);
            return Err(refused(problem, found.to_owned(), LOGGING_IN));
        }
        Ok((reference, None)) => reference,
        // What the reader refuses in the user information is a user name
        // or a password all the same, said without it.
        Err(error) if error.component() == Component::Userinfo => {
            return Err(refused(
                CREDENTIALS,
                "an address with a user name or a password before its host (not shown)".to_owned(),
                LOGGING_IN,
            ));
        }
        Err(error) => {
            let found = written
                .get(error.offset..)
                .and_then(|rest| rest.chars().next());
            return Err(match (&error.fault, found) {
                (Fault::Port(_), _) => invalid("not a port", PORT),
                (Fault::Byte { .. }, Some(character)) => invalid(
                    &format!("{character:?} is not a character an address holds as it is"),
                    "percent-encode it, as a browser's address bar would: a space is %20",
                ),
                _ => invalid(
                    &error.to_string(),
                    "write the address as a browser's address bar has it",
                ),
            });
        }
    };
    if !matches!(reference.scheme(), Some("http" | "https")) {
        return Err(invalid(
            "not an http or https address",
            "a kiosk shows a web page; write the address with its scheme",
        ));
    }
    // A port is a number a socket can have: what the browser is allowed to
    // reach is this origin at this port, and an origin whose port the policy
    // cannot write leaves the page refused with everything else.
    let authority = reference.authority();
    if authority.and_then(Authority::port) == Some(0) {
        return Err(invalid("not a port", PORT));
    }
    if authority.and_then(Authority::host).is_none() {
        return Err(invalid(
            "no host",
            "write the host the page is on after the scheme",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Listed, Unlistable, origin_of};

    #[test]
    fn an_origin_is_the_scheme_the_host_and_its_port() {
        assert_eq!(
            origin_of("https://Intranet.example.com/lobby?x=1#top"),
            "https://intranet.example.com"
        );
        assert_eq!(
            origin_of("http://10.0.2.2:8080/kiosk.html"),
            "http://10.0.2.2:8080"
        );
        // An IPv6 literal is read as one, its port apart from its colons.
        assert_eq!(
            origin_of("http://[FD00::2]:8080/a"),
            "http://[fd00::2]:8080"
        );
        assert_eq!(origin_of("no address"), "no address");
    }

    #[test]
    fn an_entry_is_read_as_a_uri_with_a_wildcard_before_its_host() {
        let entry = Listed::read("https://*.Example.com:8443/a").expect("an entry");
        assert_eq!(
            (
                entry.scheme.as_str(),
                entry.host.as_str(),
                entry.below,
                entry.port,
                entry.path.as_str()
            ),
            ("https", "example.com", true, 8443, "/a")
        );
        let entry = Listed::read("http://[fd00::2]/").expect("an entry");
        assert_eq!(
            (entry.host.as_str(), entry.port, entry.path.as_str()),
            ("[fd00::2]", 80, "")
        );
        for (text, why) in [
            ("example.com", Unlistable::Unaddressed),
            ("https://example.com:port/", Unlistable::Unported),
            ("https://exa mple.com/", Unlistable::Unaddressed),
            ("https://example.com/?q", Unlistable::Queried),
            ("https://example.com/#f", Unlistable::Queried),
            ("https://u@example.com/", Unlistable::LoggingIn),
            ("https://a.*.example.com/", Unlistable::Wildcard),
            ("https://example.com/a://*.b", Unlistable::Wildcard),
            ("https://*.example/", Unlistable::WildcardTooWide),
            ("https://*.[fd00::2]/", Unlistable::WildcardTooWide),
            ("https://*.10.0.0.1/", Unlistable::WildcardTooWide),
            ("https:///a", Unlistable::Unaddressed),
            ("https:/a", Unlistable::Unaddressed),
        ] {
            assert_eq!(Listed::read(text), Err(why), "{text:?}");
        }
    }
}

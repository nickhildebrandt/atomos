// SPDX-License-Identifier: Apache-2.0

//! The validated texts of the vocabulary (decision 0275 point 1; the
//! pluginboundary study's finding, report §10): every name and value a
//! resource holds is a type whose constructor refuses what it may not hold,
//! never a `String`. A newline or a quotation mark in a declared value would
//! otherwise inject a directive, a rule or a line into what its realiser
//! writes, whoever declared it; a type that cannot hold one makes that
//! impossible for every realiser at once.
//!
//! Each type's constructor is its `read`, and a type that has two spellings
//! of one thing takes either and holds the one: a unit's name with its
//! suffix (`nftables` is `nftables.service`, as `systemctl` reads it), a
//! kernel module's `-` as `_` (as the kernel compares them), a sysctl key's
//! `/` and `.` as `sysctl.d(5)` swaps them.

use std::fmt;

/// Why a text is no value of one of the vocabulary's validated types: what
/// it was read as and what is wrong with it, never the text, which may be
/// a secret written in the wrong place (C-SECRET-1, D-20261225-0413-6): the
/// reader that read it says where.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the value is no {what}: {why}")]
pub struct Invalid {
    /// What it was read as: "unit name", "line".
    pub what: &'static str,
    /// What is wrong with it.
    pub why: &'static str,
}

/// The text and its `Display` of a validated type holding a `String`.
macro_rules! text_of {
    ($type:ident) => {
        impl $type {
            /// Its text, in its one spelling.
            #[must_use]
            pub fn text(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $type {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

/// A refusal of a text read as `what`.
fn refusal(what: &'static str) -> impl Fn(&'static str) -> Invalid {
    move |why| Invalid { what, why }
}

/// Whether `character` ends or breaks a line in some reader: a control
/// character (C0, DEL, C1, among them the line feed, the carriage return
/// and NEL), or Unicode's line and paragraph separators.
fn breaks_a_line(character: char) -> bool {
    character.is_control() || matches!(character, '\u{2028}' | '\u{2029}')
}

/// A text one line of any configuration format holds whole: no control
/// character and no line or paragraph separator, no final backslash, which
/// systemd's unit files (systemd.syntax(7)) and modprobe.d(5) read as
/// joining the line to the next, at most [`Line::MAXIMUM`] bytes; it may
/// be empty (`ExecStart=` with nothing resets the list).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Line(String);

text_of!(Line);

impl Line {
    /// The longest line: systemd's own bound on a line of a unit file
    /// (`LONG_LINE_MAX`, 1 MiB).
    pub const MAXIMUM: usize = 1 << 20;

    /// The line `text` is.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text longer than [`Line::MAXIMUM`], holding a
    /// character that breaks a line or ending in a backslash.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let refused = refusal("line");
        if text.len() > Self::MAXIMUM {
            return Err(refused("it is longer than 1 MiB"));
        }
        if text.chars().any(breaks_a_line) {
            return Err(refused("it holds a control character or a line separator"));
        }
        if text.ends_with('\\') {
            return Err(refused(
                "it ends in a backslash, which joins it to the next line",
            ));
        }
        Ok(Self(text.to_owned()))
    }
}

/// A name of the vocabulary: an account, a group, a credential, an
/// alternative, a kernel parameter, a zone, a module instance. One to 255
/// bytes of ASCII letters, digits, `_`, `.`, `+`, `@` and `-`; never `.` or
/// `..`, which name directories, and never starting with `-`, which a
/// program reads as an option.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

text_of!(Name);

impl Name {
    /// The name `text` is, a literal of this crate's own that
    /// [`Name::read`] reads as itself: a name by construction, each such
    /// literal held to it by a test.
    pub(crate) fn built(text: &str) -> Self {
        Self(text.to_owned())
    }

    /// The name `text` is.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for an empty text, one longer than 255 bytes, one with a
    /// character outside the set, `.`, `..`, or one starting with `-`.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let refused = refusal("name");
        if text.is_empty() || text.len() > 255 {
            return Err(refused("it is empty or longer than 255 bytes"));
        }
        if !text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.+@-".contains(&byte))
        {
            return Err(refused(
                "it holds a character other than a letter, a digit, _, ., +, @ and -",
            ));
        }
        if matches!(text, "." | "..") || text.starts_with('-') {
            return Err(refused("it is . or .., or it starts with -"));
        }
        Ok(Self(text.to_owned()))
    }
}

/// A parameter's name on the kernel's command line (`console`,
/// `rd.luks.uuid`, `init_on_alloc`): a [`Name`], each `-` held as `_`,
/// since the kernel (`parameq`) and systemd (`proc_cmdline_key_streq`)
/// read the two as one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ParameterName(String);

text_of!(ParameterName);

impl ParameterName {
    /// The parameter `text` names.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text that is no [`Name`].
    pub fn read(text: &str) -> Result<Self, Invalid> {
        Name::read(text)
            .map(|name| Self(name.0.replace('-', "_")))
            .map_err(|error| Invalid {
                what: "parameter of the kernel's command line",
                ..error
            })
    }
}

/// One word of the kernel's command line: one to 2,048 bytes of graphic
/// ASCII, without white space, which ends a word, or a double quotation
/// mark, which groups words (the kernel's `next_arg`); 2,048 is the x86-64
/// kernel's `COMMAND_LINE_SIZE`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Word(String);

text_of!(Word);

impl Word {
    /// The word `text` is.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for an empty text, one longer than 2,048 bytes, or one
    /// holding anything but graphic ASCII other than `"`.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let refused = refusal("word of the kernel's command line");
        if text.is_empty() || text.len() > 2048 {
            return Err(refused("it is empty or longer than 2,048 bytes"));
        }
        if !text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"')
        {
            return Err(refused(
                "it holds white space, a quotation mark or a character beyond graphic ASCII",
            ));
        }
        Ok(Self(text.to_owned()))
    }
}

/// An environment variable's name, as POSIX names them: a letter or `_`,
/// then letters, digits and `_`, at most 255 bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Variable(String);

text_of!(Variable);

impl Variable {
    /// The variable `text` names.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text that is not a POSIX name of at most 255
    /// bytes.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let refused = refusal("variable name");
        let mut bytes = text.bytes();
        let first = bytes.next();
        if text.len() > 255
            || !first.is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(refused(
                "it is not a letter or _ followed by letters, digits and _, up to 255 bytes",
            ));
        }
        Ok(Self(text.to_owned()))
    }
}

/// A section's name in systemd's unit syntax (`Service`, `Match`,
/// `X-Atomos`): a letter, then letters, digits, `_` and `-`, at most 255
/// bytes -- so never `[`, `]`, `=` or white space, which would open a
/// section or set a directive of their own.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SectionName(String);

text_of!(SectionName);

impl SectionName {
    /// The section `text` names.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text that is not such a name.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        identifier(text, "section name").map(Self)
    }

    /// A section a caller names in its own source (`Service`), as
    /// [`Self::read`] takes it: a name in its one spelling by
    /// construction. A text [`Self::read`] would refuse breaks that
    /// contract, and a test build says so at once.
    #[must_use]
    pub fn built(text: &'static str) -> Self {
        debug_assert!(Self::read(text).is_ok(), "{text} is no section's name");
        Self(text.to_owned())
    }
}

/// A directive's name in systemd's unit syntax (`ExecStart`, `User`), by
/// the same rule as a section's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DirectiveName(String);

text_of!(DirectiveName);

impl DirectiveName {
    /// The directive `text` names.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text that is not such a name.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        identifier(text, "directive name").map(Self)
    }

    /// A directive a caller names in its own source (`User`), as
    /// [`Self::read`] takes it: a name in its one spelling by
    /// construction. A text [`Self::read`] would refuse breaks that
    /// contract, and a test build says so at once.
    #[must_use]
    pub fn built(text: &'static str) -> Self {
        debug_assert!(Self::read(text).is_ok(), "{text} is no directive's name");
        Self(text.to_owned())
    }
}

/// A letter, then letters, digits, `_` and `-`, one to 255 bytes.
fn identifier(text: &str, what: &'static str) -> Result<String, Invalid> {
    let mut bytes = text.bytes();
    if text.len() > 255
        || !bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
    {
        return Err(refusal(what)(
            "it is not a letter followed by letters, digits, _ and -, up to 255 bytes",
        ));
    }
    Ok(text.to_owned())
}

/// The types of systemd's units, by their suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnitType {
    /// `.service`.
    Service,
    /// `.socket`.
    Socket,
    /// `.device`.
    Device,
    /// `.mount`.
    Mount,
    /// `.automount`.
    Automount,
    /// `.swap`.
    Swap,
    /// `.target`.
    Target,
    /// `.path`.
    Path,
    /// `.timer`.
    Timer,
    /// `.slice`.
    Slice,
    /// `.scope`.
    Scope,
}

impl UnitType {
    /// Every type, once.
    pub const EVERY: [Self; 11] = [
        Self::Service,
        Self::Socket,
        Self::Device,
        Self::Mount,
        Self::Automount,
        Self::Swap,
        Self::Target,
        Self::Path,
        Self::Timer,
        Self::Slice,
        Self::Scope,
    ];

    /// The suffix's word, without its dot.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Socket => "socket",
            Self::Device => "device",
            Self::Mount => "mount",
            Self::Automount => "automount",
            Self::Swap => "swap",
            Self::Target => "target",
            Self::Path => "path",
            Self::Timer => "timer",
            Self::Slice => "slice",
            Self::Scope => "scope",
        }
    }

    /// The section a unit of the type reads beside `[Unit]` and
    /// `[Install]` (systemd.unit(5)): none for a target and a device, which
    /// have none of their own.
    #[must_use]
    pub fn section(self) -> Option<&'static str> {
        match self {
            Self::Service => Some("Service"),
            Self::Socket => Some("Socket"),
            Self::Mount => Some("Mount"),
            Self::Automount => Some("Automount"),
            Self::Swap => Some("Swap"),
            Self::Path => Some("Path"),
            Self::Timer => Some("Timer"),
            Self::Slice => Some("Slice"),
            Self::Scope => Some("Scope"),
            Self::Target | Self::Device => None,
        }
    }

    /// Whether systemd starts processes for a unit of the type, its own
    /// section saying how they run (systemd.exec(5): "service, socket, mount
    /// and swap units"); a scope's processes are started by another.
    #[must_use]
    pub fn executes(self) -> bool {
        matches!(
            self,
            Self::Service | Self::Socket | Self::Mount | Self::Swap
        )
    }
}

/// A systemd unit's name, always with its type's suffix
/// (`systemd.unit(5)`): a prefix of letters, digits, `:`, `_`, `.`, `\`
/// and `-`, an `@` and an instance for a template's instance (`getty@tty1`)
/// or an `@` alone for the template, and the suffix; at most 255 bytes. A
/// name read without a type's suffix is a service's, as `systemctl` takes
/// it: `nftables` is `nftables.service`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnitName(String);

text_of!(UnitName);

impl UnitName {
    /// The unit `text` names.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a name longer than 255 bytes with its suffix, an
    /// empty prefix, a character outside systemd's set, or more than one
    /// `@`.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let refused = refusal("unit name");
        let suffixed = UnitType::EVERY.into_iter().any(|kind| {
            text.strip_suffix(kind.word())
                .is_some_and(|rest| rest.ends_with('.'))
        });
        let name = if suffixed {
            text.to_owned()
        } else {
            format!("{text}.service")
        };
        let stem = name.rsplit_once('.').map_or("", |(stem, _)| stem);
        if name.len() > 255 {
            return Err(refused("it is longer than 255 bytes with its suffix"));
        }
        if !stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b":_.\\-@".contains(&byte))
        {
            return Err(refused(
                "it holds a character other than a letter, a digit, :, _, ., \\, - and @",
            ));
        }
        let prefix = stem.split('@').next().unwrap_or_default();
        if prefix.is_empty() || stem.matches('@').count() > 1 {
            return Err(refused("its prefix is empty or it holds more than one @"));
        }
        Ok(Self(name))
    }

    /// The name of the file systemd loads it from when no file of its own
    /// name is there: a template's instance's (`getty@tty1.service`) its
    /// template's (`getty@.service`), any other unit's its own
    /// (systemd.unit(5), "Description").
    #[must_use]
    pub fn file(&self) -> Self {
        match self.0.split_once('@') {
            Some((prefix, rest)) if !rest.starts_with('.') => {
                let suffix = rest.rsplit_once('.').map_or("", |(_, suffix)| suffix);
                Self(format!("{prefix}@.{suffix}"))
            }
            _ => self.clone(),
        }
    }

    /// Its type, by its suffix.
    #[must_use]
    pub fn kind(&self) -> UnitType {
        UnitType::EVERY
            .into_iter()
            .find(|kind| {
                self.0
                    .strip_suffix(kind.word())
                    .is_some_and(|rest| rest.ends_with('.'))
            })
            .unwrap_or(UnitType::Service)
    }
}

/// A kernel parameter under `/proc/sys`, in `sysctl.d(5)`'s dotted
/// spelling: components separated by `.`, a dot inside a component (a
/// VLAN's interface, `eth0.1`) written `/`. A key read in the path's
/// spelling -- its first separator a `/` -- has the two swapped, as
/// `sysctl.d(5)` reads it, so `net/ipv4/ip_forward` is
/// `net.ipv4.ip_forward`. A component holds letters, digits, `_`, `-`,
/// `/`, and `*` for a glob over interfaces (`net.ipv4.conf.*.rp_filter`);
/// at most 255 bytes. It never starts with `-`, which `sysctl.d(5)` reads
/// before a key as "ignore a failure to set it", not as part of it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SysctlKey(String);

text_of!(SysctlKey);

impl SysctlKey {
    /// The key `text` names, in either spelling.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for an empty key, one longer than 255 bytes, an empty
    /// component, a character outside the set, or a `-` first.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let refused = refusal("sysctl key");
        if text.starts_with('-') {
            return Err(refused(
                "it starts with -, which sysctl.d(5) reads as ignoring a failure to set the key",
            ));
        }
        let path = text.find(['.', '/']).map(|at| &text[at..=at]) == Some("/");
        let dotted: String = if path {
            text.chars()
                .map(|character| match character {
                    '/' => '.',
                    '.' => '/',
                    other => other,
                })
                .collect()
        } else {
            text.to_owned()
        };
        if dotted.is_empty() || dotted.len() > 255 {
            return Err(refused("it is empty or longer than 255 bytes"));
        }
        if !dotted
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-/*.".contains(&byte))
        {
            return Err(refused(
                "it holds a character other than a letter, a digit, _, -, *, . and /",
            ));
        }
        if dotted
            .split('.')
            .any(|component| component.is_empty() || component.starts_with('/'))
            || dotted.split('/').any(str::is_empty)
        {
            return Err(refused("a component or a part of one is empty"));
        }
        Ok(Self(dotted))
    }

    /// Whether every parameter `other` names is one this key names: the
    /// two have as many components, and each of this key's matches the
    /// other's as `sysctl.d(5)`'s glob does a directory's name under
    /// `/proc/sys` -- `*` stands for any run of characters within one
    /// component, never across a `.` -- reading the other's `*` as a
    /// character. So `net.ipv4.conf.*.rp_filter` includes
    /// `net.ipv4.conf.eth0.rp_filter` and `net.ipv4.conf.e*.rp_filter`, and
    /// a key without `*` itself alone.
    #[must_use]
    pub fn includes(&self, other: &Self) -> bool {
        let (mut ours, mut theirs) = (self.0.split('.'), other.0.split('.'));
        loop {
            match (ours.next(), theirs.next()) {
                (None, None) => return true,
                (Some(pattern), Some(component)) if glob(pattern, component) => {}
                _ => return false,
            }
        }
    }

    /// Its components as `/proc/sys` names the directories and the file it
    /// is at, in order: the `/` within one the dot it stands for
    /// (`net.ipv4.conf.eth0/1.rp_filter` is `net`, `ipv4`, `conf`, `eth0.1`,
    /// `rp_filter`), a `*` the glob [`Self::matches`] reads.
    #[must_use]
    pub fn components(&self) -> Vec<String> {
        self.0
            .split('.')
            .map(|component| component.replace('/', "."))
            .collect()
    }

    /// Whether `entry`, the name of a directory or a file under `/proc/sys`,
    /// is one `component` -- one of [`Self::components`] -- names, as
    /// `sysctl.d(5)`'s glob matches it: `*` any run of characters, every
    /// other character itself.
    #[must_use]
    pub fn matches(component: &str, entry: &str) -> bool {
        glob(component, entry)
    }
}

/// Whether `pattern`, where `*` stands for any run of characters, matches
/// all of `text`: the last `*` seen takes one character more each time the
/// rest fails, which tries every split once (linear in practice, quadratic
/// at worst).
fn glob(pattern: &str, text: &str) -> bool {
    let (pattern, text) = (pattern.as_bytes(), text.as_bytes());
    let (mut at, mut on) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while on < text.len() {
        match pattern.get(at) {
            Some(b'*') => {
                star = Some((at, on));
                at += 1;
            }
            Some(&byte) if byte == text[on] => {
                at += 1;
                on += 1;
            }
            _ => match star {
                Some((star_at, star_on)) => {
                    at = star_at + 1;
                    on = star_on + 1;
                    star = Some((star_at, star_on + 1));
                }
                None => return false,
            },
        }
    }
    pattern[at..].iter().all(|&byte| byte == b'*')
}

/// A kernel module's name: letters, digits, `_` and `-`, at most 55 bytes
/// (the kernel's `MODULE_NAME_LEN`, less its terminating zero), each `-`
/// held as `_`, as the kernel compares them (`usb-storage` is
/// `usb_storage`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModuleName(String);

text_of!(ModuleName);

impl ModuleName {
    /// The module `text` names, a literal of this crate's own that
    /// [`ModuleName::read`] reads as itself: a name by construction, each
    /// such literal held to it by a test.
    pub(crate) fn built(text: &str) -> Self {
        Self(text.to_owned())
    }

    /// The module `text` names.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for an empty name, one longer than 55 bytes, or a
    /// character outside the set.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let refused = refusal("kernel module name");
        if text.is_empty() || text.len() > 55 {
            return Err(refused("it is empty or longer than 55 bytes"));
        }
        if !text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        {
            return Err(refused(
                "it holds a character other than a letter, a digit, _ and -",
            ));
        }
        Ok(Self(text.replace('-', "_")))
    }
}

/// A D-Bus well-known bus name (the D-Bus specification, "Bus names"): two
/// or more elements separated by `.`, each of letters, digits, `_` and `-`
/// and not starting with a digit, at most 255 bytes. A unique name (`:1.42`)
/// is the bus's to give, never claimed. The grammar is `atomos-namespace`'s,
/// held there once ([`atomos_namespace::bus::well_known`]), which the D-Bus
/// client reads a name off the wire by too (decision 0275 as amended
/// 2026-12-28).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BusName(String);

text_of!(BusName);

impl BusName {
    /// The bus name `text` is.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text that is no well-known bus name.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        atomos_namespace::bus::well_known(text)
            .map_err(|refused| refusal("D-Bus name")(refused.said()))?;
        Ok(Self(text.to_owned()))
    }
}

/// A package's name, real or virtual, in Debian Policy's characters
/// (5.6.1): two or more, lower-case letters, digits, `+`, `-` and `.`,
/// beginning with a letter or a digit -- as `atomos-debian` reads one, once
/// ([`atomos_debian::name::allowed`], decision 0273).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageName(String);

text_of!(PackageName);

impl PackageName {
    /// The package `text` names.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text outside Debian Policy's characters.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        if !atomos_debian::name::allowed(text) {
            return Err(refusal("package name")(
                "it is not two or more lower-case letters, digits, +, - and ., starting with a letter or a digit",
            ));
        }
        Ok(Self(text.to_owned()))
    }
}

/// A recipe's name ([`recipe_name`]): what a base laid from the line's
/// recipes names each recipe it was laid from by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipeName(String);

text_of!(RecipeName);

impl RecipeName {
    /// The recipe `text` names.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text outside the grammar of atomos's names.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        if !recipe_name(text) {
            return Err(refusal("recipe name")(
                "it is not lower-case letters, digits and single hyphens, beginning with a \
                 letter and ending in none of -, at most 64 characters",
            ));
        }
        Ok(Self(text.to_owned()))
    }
}

/// Whether a text is a recipe's name: lower-case letters, digits and
/// single hyphens, beginning with a letter and not ending in a hyphen, at
/// most 64 characters -- the grammar of atomos's names
/// (`docs/schema/rules.md`, N2). The one test of it: the recipe format's
/// and the composition's alike.
#[must_use]
pub fn recipe_name(text: &str) -> bool {
    text.len() <= 64
        && text.starts_with(|first: char| first.is_ascii_lowercase())
        && !text.ends_with('-')
        && !text.contains("--")
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// A recipe's version ([`recipe_version`]): the upstream release a base
/// laid from the line's recipes holds of each.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipeVersion(String);

text_of!(RecipeVersion);

impl RecipeVersion {
    /// The version `text` is.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text outside the grammar of a recipe's version.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        if !recipe_version(text) {
            return Err(refusal("recipe version")(
                "it is not ASCII letters, digits and . _ + ~ -, beginning with a letter or a \
                 digit, at most 128 characters",
            ));
        }
        Ok(Self(text.to_owned()))
    }
}

/// Whether a text is upstream's version of a release as a recipe reads
/// it: ASCII letters, digits and `.`, `_`, `+`, `~`, `-`, beginning with a
/// letter or a digit, 1 to 128 bytes -- the grammar a release index writes
/// a version in. The one test of it: the recipe format's and the
/// composition's alike.
#[must_use]
pub fn recipe_version(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text.starts_with(|first: char| first.is_ascii_alphanumeric())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+~-".contains(&byte))
}

/// A network device's name: one to 15 bytes (`IFNAMSIZ` less its zero) of
/// letters, digits and `_.+@-`, never `.` or `..` -- of what the kernel
/// takes (`dev_valid_name`), the characters device names are made of, so
/// that a socket key's `;` and `=` can never be part of one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceName(String);

text_of!(DeviceName);

impl DeviceName {
    /// The device `text` names.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text that is no device's name.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        if text.is_empty()
            || text.len() > 15
            || matches!(text, "." | "..")
            || !text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.+@-".contains(&byte))
        {
            return Err(refusal("network device name")(
                "it is not one to 15 letters, digits and _.+@-, nor . or ..",
            ));
        }
        Ok(Self(text.to_owned()))
    }
}

/// A file of the project, by its path relative to the project's root: its
/// components neither empty, `.` nor `..`, so that it never leaves the
/// project; no control character; at most 4,095 bytes (`PATH_MAX` less its
/// zero).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProjectPath(String);

text_of!(ProjectPath);

impl ProjectPath {
    /// The project's file `text` names.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for an absolute path, an empty, `.` or `..` component, a
    /// control character, or a path longer than 4,095 bytes.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let refused = refusal("path in the project");
        if text.is_empty() || text.len() > 4095 || text.chars().any(breaks_a_line) {
            return Err(refused(
                "it is empty, longer than 4,095 bytes or holds a control character",
            ));
        }
        if text
            .split('/')
            .any(|component| matches!(component, "" | "." | ".."))
        {
            return Err(refused("it is absolute, or a component is empty, . or .."));
        }
        Ok(Self(text.to_owned()))
    }
}

/// An `https` URL: `https://`, a host -- without credentials, which never
/// stand in a URL -- and a path, at most 2,048 bytes, read by atomos-uri's
/// one reader of URI references (RFC 3986) and held as it writes it: its
/// scheme and host in lower case, an empty port dropped. Only `https`:
/// what atomos fetches or asks is authenticated and encrypted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpsUrl(String, usize);

text_of!(HttpsUrl);

impl HttpsUrl {
    /// The URL `text` is.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text longer than 2,048 bytes, one that is no URI
    /// -- a character beyond graphic ASCII among its bytes -- one whose
    /// scheme is not `https`, one that names no host, and one that names
    /// credentials. Its `why` is static, so atomos-uri's own refusal is
    /// not said with it.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let refused = refusal("https URL");
        if text.len() > 2048 {
            return Err(refused("it is longer than 2,048 bytes"));
        }
        let reference = atomos_uri::Reference::read(text)
            .map_err(|_| refused("it is no URI by RFC 3986's grammar"))?;
        if reference.scheme() != Some("https") {
            return Err(refused("it does not start with https://"));
        }
        let Some(authority) = reference
            .authority()
            .filter(|authority| authority.host().is_some())
        else {
            return Err(refused("it names no host"));
        };
        if authority.userinfo().is_some() {
            return Err(refused("it names credentials"));
        }
        let host_end = "https://".len() + authority.to_string().len();
        Ok(Self(reference.to_string(), host_end))
    }

    /// Its host, with its port where it names one: an IPv6 address in
    /// brackets.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.0["https://".len()..self.1]
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BusName, DeviceName, DirectiveName, HttpsUrl, Invalid, Line, ModuleName, Name, PackageName,
        ParameterName, ProjectPath, RecipeName, RecipeVersion, SectionName, SysctlKey, UnitName,
        UnitType, Variable, Word,
    };

    /// Every control character a text could carry: C0, DEL and C1, and
    /// Unicode's line and paragraph separators.
    fn line_breakers() -> impl Iterator<Item = char> {
        (0..0x20_u32)
            .chain(0x7f..0xa0)
            .chain([0x2028, 0x2029])
            .filter_map(char::from_u32)
    }

    /// Verifies: REQ-RESOURCE-2. Technique: boundary value analysis (empty, the
    /// bound, one past it) and partition over the line breakers and a
    /// backslash, inside and at the end. Oracle: specification
    /// (systemd.syntax(7), modprobe.d(5)).
    #[test]
    fn a_line_holds_any_text_without_a_control_character_up_to_its_bound() {
        // Partition and boundary: empty, Unicode, the bound and one past it;
        // every control character, alone and inside a text. Oracle: the
        // pluginboundary study's rule, report §10.
        for text in [
            "",
            "ExecStart=/usr/bin/x --a \"b\"",
            "Gr\u{fc}\u{df}e [x] = y",
        ] {
            assert_eq!(
                Line::read(text).map(|line| line.to_string()),
                Ok(text.to_owned())
            );
        }
        assert!(Line::read(&"x".repeat(Line::MAXIMUM)).is_ok());
        assert_eq!(
            Line::read(&"x".repeat(Line::MAXIMUM + 1)).map_err(|error| error.why),
            Err("it is longer than 1 MiB")
        );
        for text in ["Environment=X=a\\", "\\"] {
            assert_eq!(
                Line::read(text).map_err(|error| error.why),
                Err("it ends in a backslash, which joins it to the next line"),
                "{text}"
            );
        }
        assert!(Line::read("a\\b").is_ok(), "a backslash inside the line");
        for character in line_breakers() {
            let text = format!("a{character}b");
            assert_eq!(
                Line::read(&text),
                Err(Invalid {
                    what: "line",
                    why: "it holds a control character or a line separator"
                }),
                "{character:?}"
            );
        }
    }

    /// Verifies: REQ-RESOURCE-2. Technique: partition over the characters and
    /// boundary value analysis over the length. Oracle: specification.
    #[test]
    fn a_name_holds_its_set_alone_and_never_a_directory_s_name_or_an_option() {
        // Partition and boundary. Oracle: the type's rule.
        for text in [
            "kea",
            "Debian-exim",
            "_apt",
            "x.y+z@w",
            "a",
            &"n".repeat(255),
        ] {
            assert_eq!(
                Name::read(text).map(|name| name.text().to_owned()),
                Ok(text.to_owned())
            );
        }
        let cases = [
            ("", "it is empty or longer than 255 bytes"),
            (&"n".repeat(256), "it is empty or longer than 255 bytes"),
            (
                "a b",
                "it holds a character other than a letter, a digit, _, ., +, @ and -",
            ),
            (
                "a:b",
                "it holds a character other than a letter, a digit, _, ., +, @ and -",
            ),
            (
                "a/b",
                "it holds a character other than a letter, a digit, _, ., +, @ and -",
            ),
            (
                "a\nb",
                "it holds a character other than a letter, a digit, _, ., +, @ and -",
            ),
            (
                "\u{e9}",
                "it holds a character other than a letter, a digit, _, ., +, @ and -",
            ),
            (".", "it is . or .., or it starts with -"),
            ("..", "it is . or .., or it starts with -"),
            ("-rf", "it is . or .., or it starts with -"),
        ];
        for (text, why) in cases {
            assert_eq!(
                Name::read(text).map_err(|error| error.why),
                Err(why),
                "{text:?}"
            );
        }
        assert_eq!(
            Name::read("a b").map_err(|error| error.to_string()),
            Err(
                "the value is no name: it holds a character other than a letter, a digit, _, ., \
                 +, @ and -"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-RESOURCE-1. Technique: metamorphic -- two spellings.
    /// Oracle: relation (one parameter; the kernel's parameter parser).
    #[test]
    fn a_parameter_s_dash_and_underscore_are_one() {
        // Metamorphic: the kernel and systemd read `-` and `_` in a
        // parameter's name as one. Oracle: the kernel's `parameq`.
        for text in ["init-on-alloc", "init_on_alloc"] {
            assert_eq!(
                ParameterName::read(text).map(|name| name.to_string()),
                Ok("init_on_alloc".to_owned())
            );
        }
        assert_eq!(
            ParameterName::read("a b").map_err(|error| (error.what, error.why)),
            Err((
                "parameter of the kernel's command line",
                "it holds a character other than a letter, a digit, _, ., +, @ and -"
            ))
        );
    }

    /// Verifies: REQ-RESOURCE-2. Technique: partition and boundary value
    /// analysis. Oracle: specification.
    #[test]
    fn a_word_of_the_command_line_has_no_white_space_or_quotation_mark() {
        // Partition and boundary: the kernel's `next_arg` ends a word at
        // white space and groups by `"`. Oracle: the kernel's parser.
        for text in [
            "quiet",
            "console=ttyS0,115200n8",
            "root=UUID=a-b",
            &"w".repeat(2048),
        ] {
            assert!(Word::read(text).is_ok(), "{text}");
        }
        for text in ["", "a b", "a\tb", "a\"b", "\u{e9}", &"w".repeat(2049)] {
            assert!(Word::read(text).is_err(), "{text:?}");
        }
    }

    /// Verifies: REQ-RESOURCE-2. Technique: partition. Oracle: specification
    /// (POSIX.1-2024, Base Definitions 3.216).
    #[test]
    fn a_variable_is_a_posix_name() {
        // Partition. Oracle: POSIX's definition of a name.
        for text in ["PATH", "_x1", "a"] {
            assert!(Variable::read(text).is_ok(), "{text}");
        }
        for text in ["", "1A", "A-B", "A=B", "A B", &"V".repeat(256)] {
            assert!(Variable::read(text).is_err(), "{text:?}");
        }
    }

    /// Verifies: REQ-RESOURCE-2. Technique: partition over `[`, `]`, `=`, white
    /// space and control characters, boundary value analysis over the length.
    /// Oracle: specification (systemd.syntax(7)).
    #[test]
    fn a_section_or_directive_name_cannot_open_a_section_or_set_a_value() {
        // Partition: `[`, `]`, `=` and white space each refused, as the
        // study's report §10 asks. Oracle: systemd.syntax(7).
        for text in ["Service", "X-Atomos", "ExecStart", "A_b-1"] {
            assert!(SectionName::read(text).is_ok(), "{text}");
            assert!(DirectiveName::read(text).is_ok(), "{text}");
        }
        for text in [
            "",
            "[Service]",
            "Service]",
            "User=root",
            "A B",
            "A\nB",
            "1A",
            "-A",
        ] {
            assert!(SectionName::read(text).is_err(), "{text:?}");
            assert!(DirectiveName::read(text).is_err(), "{text:?}");
        }
        assert_eq!(
            DirectiveName::read("A=B").map_err(|error| error.what),
            Err("directive name")
        );
        assert_eq!(
            SectionName::read(&"S".repeat(256)).map_err(|error| error.what),
            Err("section name")
        );
    }

    /// Verifies: REQ-RESOURCE-53, REQ-RESOURCE-54. Technique: exhaustive
    /// over the unit types. Oracle: specification (systemd.unit(5): the
    /// sections each type reads beside `[Unit]` and `[Install]`;
    /// systemd.exec(5): "service, socket, mount and swap units" start
    /// processes their own section says how to run).
    #[test]
    fn each_unit_type_reads_its_own_section_and_four_execute() {
        let read: Vec<(UnitType, Option<&str>, bool)> = UnitType::EVERY
            .into_iter()
            .map(|kind| (kind, kind.section(), kind.executes()))
            .collect();
        assert_eq!(
            read,
            [
                (UnitType::Service, Some("Service"), true),
                (UnitType::Socket, Some("Socket"), true),
                (UnitType::Device, None, false),
                (UnitType::Mount, Some("Mount"), true),
                (UnitType::Automount, Some("Automount"), false),
                (UnitType::Swap, Some("Swap"), true),
                (UnitType::Target, None, false),
                (UnitType::Path, Some("Path"), false),
                (UnitType::Timer, Some("Timer"), false),
                (UnitType::Slice, Some("Slice"), false),
                (UnitType::Scope, Some("Scope"), false),
            ]
        );
    }

    /// Verifies: REQ-RESOURCE-2. Technique: partition -- a section and a
    /// directive named in source. Oracle: relation: a name built from a
    /// text is the name [`SectionName::read`] and [`DirectiveName::read`]
    /// take it as.
    #[test]
    fn a_name_built_in_source_is_the_name_its_text_reads_as() {
        assert_eq!(
            SectionName::read("Service"),
            Ok(SectionName::built("Service"))
        );
        assert_eq!(
            DirectiveName::read("ExecStart"),
            Ok(DirectiveName::built("ExecStart"))
        );
    }

    /// Verifies: REQ-RESOURCE-55. Technique: partition -- a drop-in of each
    /// kind of target in its directory, and paths in none: one too short to
    /// have a directory, one whose directory is no drop-in's, one whose
    /// directory names no target, and a target's directory away from where
    /// systemd reads it. Oracle: specification (systemd.unit(5),
    /// systemd.link(5) and logind.conf(5): where each reads its drop-ins).
    #[test]
    fn a_path_in_a_drop_in_directory_names_the_target_it_changes() {
        let holding = |text: &str| {
            let path = crate::NormalPath::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            crate::DropInTarget::holding(&path).map(|target| target.to_string())
        };
        for (path, target) in [
            (
                "/etc/systemd/system/nftables.service.d/a.conf",
                Some("nftables.service"),
            ),
            ("/etc/systemd/logind.conf.d/a.conf", Some("logind.conf")),
            (
                "/etc/systemd/network/99-default.link.d/a.conf",
                Some("99-default.link"),
            ),
            ("/a.conf", None),
            ("/etc/systemd/system/a.conf", None),
            ("/etc/systemd/system/.service.d/a.conf", None),
            ("/srv/nftables.service.d/a.conf", None),
        ] {
            assert_eq!(holding(path).as_deref(), target, "{path}");
        }
    }

    /// Verifies: REQ-RESOURCE-53. Technique: partition. Oracle: specification.
    ///
    /// The classes of a unit's name -- a template's instance, its dots
    /// among them, a template, a plain unit -- and the file systemd loads
    /// each from (systemd.unit(5), "Description").
    #[test]
    fn a_unit_is_loaded_from_its_own_file_or_its_template_s() {
        for (text, file) in [
            ("getty@tty1.service", "getty@.service"),
            ("a@b.c.socket", "a@.socket"),
            ("getty@.service", "getty@.service"),
            ("nftables.service", "nftables.service"),
        ] {
            let unit = UnitName::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(unit.file().text(), file, "{text}");
        }
    }

    /// Verifies: REQ-RESOURCE-1, REQ-RESOURCE-2. Technique: metamorphic (with
    /// and without `.service`) and partition over the unit types and templates.
    /// Oracle: relation and specification (systemd.unit(5)).
    #[test]
    fn a_unit_name_is_held_with_its_suffix_in_one_spelling() {
        // Metamorphic: a name without a type's suffix and the service's name
        // are one unit, as `systemctl` reads them. Oracle: systemd.unit(5).
        for (text, held, kind) in [
            ("nftables", "nftables.service", UnitType::Service),
            ("nftables.service", "nftables.service", UnitType::Service),
            (
                "getty@tty1.service",
                "getty@tty1.service",
                UnitType::Service,
            ),
            ("getty@.service", "getty@.service", UnitType::Service),
            (
                "dev-disk-by\\x2duuid-a.device",
                "dev-disk-by\\x2duuid-a.device",
                UnitType::Device,
            ),
            ("a.b", "a.b.service", UnitType::Service),
            ("x.automount", "x.automount", UnitType::Automount),
            ("multi-user.target", "multi-user.target", UnitType::Target),
        ] {
            let unit = UnitName::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!((unit.text(), unit.kind()), (held, kind), "{text}");
        }
        let words: Vec<&str> = UnitType::EVERY.into_iter().map(UnitType::word).collect();
        assert_eq!(
            words,
            [
                "service",
                "socket",
                "device",
                "mount",
                "automount",
                "swap",
                "target",
                "path",
                "timer",
                "slice",
                "scope"
            ]
        );
        for kind in UnitType::EVERY {
            let name = format!("u.{}", kind.word());
            assert_eq!(UnitName::read(&name).map(|unit| unit.kind()), Ok(kind));
        }
        let cases = [
            (
                ".service",
                "its prefix is empty or it holds more than one @",
            ),
            (
                "@x.service",
                "its prefix is empty or it holds more than one @",
            ),
            (
                "a@b@c.service",
                "its prefix is empty or it holds more than one @",
            ),
            (
                "a b.service",
                "it holds a character other than a letter, a digit, :, _, ., \\, - and @",
            ),
            (
                "a\n.service",
                "it holds a character other than a letter, a digit, :, _, ., \\, - and @",
            ),
            (
                "a#b",
                "it holds a character other than a letter, a digit, :, _, ., \\, - and @",
            ),
        ];
        for (text, why) in cases {
            assert_eq!(
                UnitName::read(text).map_err(|error| error.why),
                Err(why),
                "{text:?}"
            );
        }
        // Boundary: 255 bytes with the suffix, and one more.
        let longest = format!("{}.service", "u".repeat(247));
        assert!(UnitName::read(&longest).is_ok());
        assert_eq!(
            UnitName::read(&format!("u{longest}")).map_err(|error| error.why),
            Err("it is longer than 255 bytes with its suffix")
        );
        assert_eq!(
            UnitName::read(&"u".repeat(248)).map_err(|error| error.why),
            Err("it is longer than 255 bytes with its suffix")
        );
    }

    /// Verifies: REQ-RESOURCE-15. Technique: decision table over a glob and
    /// the keys beside and below it: the parameter on an interface, on a
    /// VLAN's, another parameter, fewer and more components, a narrower
    /// glob. Oracle: specification (sysctl.d(5): `*` matches within one
    /// component of the path under `/proc/sys`).
    #[test]
    fn a_sysctl_glob_includes_every_key_it_matches_and_no_other() {
        let key = |text: &str| {
            SysctlKey::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let hardening = key("net.ipv4.conf.*.rp_filter");
        for (text, included) in [
            ("net.ipv4.conf.eth0.rp_filter", true),
            ("net/ipv4/conf/eth0.1/rp_filter", true),
            ("net.ipv4.conf.e*.rp_filter", true),
            ("net.ipv4.conf.*.rp_filter", true),
            ("net.ipv4.conf.eth0.accept_redirects", false),
            ("net.ipv4.conf.rp_filter", false),
            ("net.ipv4.conf.a.b.rp_filter", false),
            ("net.ipv6.conf.eth0.rp_filter", false),
        ] {
            assert_eq!(hardening.includes(&key(text)), included, "{text}");
        }
        assert!(!key("net.ipv4.conf.eth0.rp_filter").includes(&hardening));
        assert!(key("kernel.sysrq").includes(&key("kernel.sysrq")));
        assert!(key("a.*b*c").includes(&key("a.xbyyc")));
        assert!(!key("a.*b*c").includes(&key("a.xbyyd")));
        assert!(key("a.**").includes(&key("a.x")));
    }

    /// Verifies: REQ-RESOURCE-2. Technique: equivalence classes of a key's
    /// components -- plain, a VLAN's dot, a glob -- in both spellings, and
    /// of an entry a component's glob matches or not. Oracle: specification
    /// (sysctl.d(5): the path under `/proc/sys`, `*` within one component).
    #[test]
    fn a_sysctl_key_is_the_path_under_proc_sys_its_glob_matches_entries_of() {
        let components = |text: &str| {
            SysctlKey::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .components()
        };
        assert_eq!(
            components("net.ipv4.conf.eth0/10.rp_filter"),
            ["net", "ipv4", "conf", "eth0.10", "rp_filter"]
        );
        assert_eq!(
            components("net/ipv4/conf/eth0.10/rp_filter"),
            ["net", "ipv4", "conf", "eth0.10", "rp_filter"]
        );
        assert_eq!(
            components("net.ipv4.conf.*.accept_redirects"),
            ["net", "ipv4", "conf", "*", "accept_redirects"]
        );
        assert_eq!(components("kernel"), ["kernel"]);
        for (component, entry, matched) in [
            ("*", "", true),
            ("*", "eth0.10", true),
            ("eth*", "eth0", true),
            ("*0", "eth0", true),
            ("e*h*0", "eth0", true),
            ("e**0", "eth0", true),
            ("eth0.10", "eth0.10", true),
            ("eth", "eth0", false),
            ("*1", "eth0", false),
            ("a*b*c", "abxbc", true),
            ("a*b*c", "abxbd", false),
            ("", "", true),
            ("", "a", false),
        ] {
            assert_eq!(
                SysctlKey::matches(component, entry),
                matched,
                "{component:?} {entry:?}"
            );
        }
    }

    /// Verifies: REQ-RESOURCE-1, REQ-RESOURCE-2. Technique: metamorphic -- the
    /// dotted and the path form. Oracle: relation (sysctl.d(5)).
    #[test]
    fn a_sysctl_key_has_one_spelling_for_its_dotted_and_its_path_form() {
        // Metamorphic: sysctl.d(5)'s two spellings of one key are one key,
        // a dot inside a component held as `/`. Oracle: sysctl.d(5).
        for (text, held) in [
            ("net.ipv4.ip_forward", "net.ipv4.ip_forward"),
            ("net/ipv4/ip_forward", "net.ipv4.ip_forward"),
            (
                "net/ipv4/conf/eth0.1/rp_filter",
                "net.ipv4.conf.eth0/1.rp_filter",
            ),
            (
                "net.ipv4.conf.eth0/1.rp_filter",
                "net.ipv4.conf.eth0/1.rp_filter",
            ),
            ("net.ipv4.conf.*.rp_filter", "net.ipv4.conf.*.rp_filter"),
            ("kernel", "kernel"),
        ] {
            assert_eq!(
                SysctlKey::read(text).map(|key| key.to_string()),
                Ok(held.to_owned()),
                "{text}"
            );
        }
        for text in [
            "",
            "net..x",
            ".net",
            "net.",
            "net/",
            "a.b/",
            "a./b",
            "a b",
            "a=b",
            &"k".repeat(256),
        ] {
            assert!(SysctlKey::read(text).is_err(), "{text:?}");
        }
        // Boundary: a `-` first is sysctl.d(5)'s "ignore a failure", never
        // part of the key; within a component it is a letter of it.
        for text in ["-kernel.sysrq", "-net/ipv4/ip_forward"] {
            assert_eq!(
                SysctlKey::read(text).map_err(|error| error.why),
                Err(
                    "it starts with -, which sysctl.d(5) reads as ignoring a failure to set the key"
                ),
                "{text}"
            );
        }
        assert_eq!(
            SysctlKey::read("net.ipv4.conf.wg-0.proxy_arp").map(|key| key.to_string()),
            Ok("net.ipv4.conf.wg-0.proxy_arp".to_owned())
        );
    }

    /// Verifies: REQ-RESOURCE-1. Technique: metamorphic -- two spellings.
    /// Oracle: relation (modprobe(8)).
    #[test]
    fn a_kernel_module_s_dash_and_underscore_are_one() {
        // Metamorphic: the kernel compares `-` and `_` in a module's name as
        // one. Oracle: the kernel's module loader.
        for text in ["usb-storage", "usb_storage"] {
            assert_eq!(
                ModuleName::read(text).map(|name| name.to_string()),
                Ok("usb_storage".to_owned())
            );
        }
        assert!(ModuleName::read(&"m".repeat(55)).is_ok());
        for text in ["", "a.b", "a b", "a/b", &"m".repeat(56)] {
            assert!(ModuleName::read(text).is_err(), "{text:?}");
        }
    }

    /// Verifies: REQ-RESOURCE-2. Technique: partition. Oracle: specification
    /// (the D-Bus specification, bus names).
    #[test]
    fn a_bus_name_is_a_well_known_name_of_the_d_bus_specification() {
        // Partition. Oracle: the D-Bus specification, "Bus names".
        for text in ["org.freedesktop.login1", "a.b", "org.x-y._z"] {
            assert!(BusName::read(text).is_ok(), "{text}");
        }
        for text in [
            "",
            "org",
            ":1.42",
            "org..x",
            "org.1x",
            "org.x y",
            &format!("a.{}", "b".repeat(254)),
        ] {
            assert!(BusName::read(text).is_err(), "{text:?}");
        }
    }

    /// Verifies: REQ-RESOURCE-2. Technique: partition, a well-known name,
    /// a unique one and each class the grammar refuses. Oracle: the D-Bus
    /// specification's grammar as `atomos-namespace` holds it once: a
    /// claimed name is read by it, and refused in the words it gives.
    #[test]
    fn a_bus_name_is_read_by_the_namespace_crate_s_grammar() {
        let long = format!("a.{}", "b".repeat(254));
        for text in [
            "org.freedesktop.login1",
            "-a.b",
            ":1.42",
            "",
            "org",
            "org..x",
            "org.1x",
            "org.x y",
            long.as_str(),
        ] {
            let read = BusName::read(text)
                .as_ref()
                .map(ToString::to_string)
                .map_err(|invalid| (invalid.what, invalid.why));
            let home = atomos_namespace::bus::well_known(text)
                .map(|()| text.to_owned())
                .map_err(|refused| ("D-Bus name", refused.said()));
            assert_eq!(read, home, "{text:?}");
        }
    }

    /// Verifies: REQ-RESOURCE-2. Technique: partition, Debian Policy's
    /// classes. Oracle: `atomos-debian`, Debian's formats read once: a
    /// package's name is read by it.
    #[test]
    fn a_package_name_is_read_as_atomos_debian_reads_one() {
        for text in ["xz", "g++", "0ad", "", "x", "Libc", "-x", "a_b", "x\u{e9}"] {
            assert_eq!(
                PackageName::read(text).is_ok(),
                atomos_debian::name::allowed(text),
                "{text:?}"
            );
        }
    }

    /// Verifies: REQ-RESOURCE-2. Technique: partition. Oracle: specification
    /// (Debian Policy 5.6.1).
    #[test]
    fn a_package_name_is_in_debian_policy_s_characters() {
        // Partition and boundary: two characters, one, upper case, a first
        // character that is no letter or digit. Oracle: Debian Policy 5.6.1.
        for text in ["xz", "libssl3t64", "g++", "0ad"] {
            assert!(PackageName::read(text).is_ok(), "{text}");
        }
        for text in ["", "x", "Libc", "-x", ".x", "a_b"] {
            assert!(PackageName::read(text).is_err(), "{text:?}");
        }
    }

    /// Requirement: a recipe's name and version are read by one test each,
    /// the recipe format's and the composition's alike, so that the
    /// composition spells every recipe the line can hold (the coordinator's
    /// ruling of 2026-12-29 on the review of recipeaccounts, 1 (a)).
    /// Technique: boundary value analysis (one character, 64 and 65; 128
    /// and 129) and partition over the characters and where they stand.
    /// Oracle: specification (`docs/schema/rules.md`, N2; the release
    /// index's word).
    #[test]
    fn a_recipe_s_name_and_version_are_in_the_line_s_grammar() {
        let longest = format!("a{}", "b".repeat(63));
        for text in ["a", "systemd", "libx11-6", longest.as_str()] {
            assert_eq!(
                RecipeName::read(text).map(|name| name.to_string()),
                Ok(text.to_owned())
            );
        }
        let over = format!("{longest}c");
        for text in [
            "",
            "1a",
            "-a",
            "a-",
            "a--b",
            "A",
            "a_b",
            "a.b",
            over.as_str(),
        ] {
            assert_eq!(
                RecipeName::read(text).map_err(|error| error.what),
                Err("recipe name"),
                "{text:?}"
            );
        }
        let longest = "1".repeat(128);
        for text in ["1", "v263", "1_2", "2.41+dfsg~rc1-3", longest.as_str()] {
            assert_eq!(
                RecipeVersion::read(text).map(|version| version.text().to_owned()),
                Ok(text.to_owned())
            );
        }
        let over = "1".repeat(129);
        for text in ["", ".1", "_1", "1:2", "1@2", "1 2", "1/2", over.as_str()] {
            assert_eq!(
                RecipeVersion::read(text).map_err(|error| error.what),
                Err("recipe version"),
                "{text:?}"
            );
        }
    }

    /// Verifies: REQ-RESOURCE-2. Technique: boundary value analysis (15 bytes,
    /// 16) and partition over the characters, a socket key's `;` and `=`
    /// among them. Oracle: specification (IFNAMSIZ, `dev_valid_name`).
    #[test]
    fn a_device_name_is_one_the_kernel_takes() {
        for text in [
            "lo",
            "eth0.1",
            "wg-lan",
            "br_0",
            "veth+1@x",
            &"d".repeat(15),
        ] {
            assert!(DeviceName::read(text).is_ok(), "{text}");
        }
        for text in [
            "",
            ".",
            "..",
            "a/b",
            "a:b",
            "a b",
            "x;reuseport=1",
            "a=b",
            "a\"b",
            "\u{e9}",
            &"d".repeat(16),
        ] {
            assert!(DeviceName::read(text).is_err(), "{text:?}");
        }
    }

    /// Verifies: REQ-RESOURCE-2. Technique: partition over components. Oracle:
    /// specification.
    #[test]
    fn a_project_path_never_leaves_the_project() {
        // Partition and boundary. Oracle: the type's rule.
        for text in ["files/motd", "a", "a b/c#d", &"p".repeat(4095)] {
            assert!(ProjectPath::read(text).is_ok(), "{text}");
        }
        for text in [
            "",
            "/etc/x",
            "a/../b",
            "./a",
            "a//b",
            "a/",
            "a\nb",
            &"p".repeat(4096),
        ] {
            assert!(ProjectPath::read(text).is_err(), "{text:?}");
        }
    }

    /// Verifies: REQ-RESOURCE-2. Technique: partition. Oracle: specification
    /// (RFC 3986's authority).
    #[test]
    fn an_https_url_names_a_host_and_no_credentials() {
        // Partition and boundary. Oracle: RFC 3986's authority, and the
        // rule that only https is fetched.
        for (text, held, host) in [
            (
                "https://deb.example/x?y#z",
                "https://deb.example/x?y#z",
                "deb.example",
            ),
            (
                "https://example:8443",
                "https://example:8443",
                "example:8443",
            ),
            (
                "HTTPS://Deb.Example.:/x",
                "https://deb.example/x",
                "deb.example",
            ),
            // An IPv6 literal, read as one: its colons are no port's.
            (
                "https://[2001:DB8::1]:8443/x",
                "https://[2001:db8::1]:8443/x",
                "[2001:db8::1]:8443",
            ),
        ] {
            let url = HttpsUrl::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!((url.text(), url.host()), (held, host));
        }
        let cases = [
            ("http://x", "it does not start with https://"),
            ("//x/a", "it does not start with https://"),
            ("https:x", "it names no host"),
            ("https://", "it names no host"),
            ("https:///x", "it names no host"),
            ("https://a:b@x/", "it names credentials"),
            ("https://x/a b", "it is no URI by RFC 3986's grammar"),
            (
                "https://[2001:db8::1/x",
                "it is no URI by RFC 3986's grammar",
            ),
            (
                "https://2001:db8::1/x",
                "it is no URI by RFC 3986's grammar",
            ),
        ];
        for (text, why) in cases {
            assert_eq!(
                HttpsUrl::read(text).map_err(|error| error.why),
                Err(why),
                "{text}"
            );
        }
        let longest = format!("https://x/{}", "p".repeat(2038));
        assert!(HttpsUrl::read(&longest).is_ok());
        assert_eq!(
            HttpsUrl::read(&format!("{longest}p")).map_err(|error| error.why),
            Err("it is longer than 2,048 bytes")
        );
    }
}

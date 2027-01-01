// SPDX-License-Identifier: Apache-2.0

//! A component list: the parts of a release that a configure script of
//! FFmpeg's design builds one by one, after every part is turned off
//! (`--disable-everything`), for several builds of the one release -- each
//! a superset of the build before it -- with the purpose that needs each
//! part (decision 0399, point 4: "each component added names the purpose
//! that needs it").
//!
//! It is the one list of what a build carries: the recipes of the builds
//! pass its components to their configure (`components: {list, build}` of
//! a [`crate::system::Configure`] build, resolved as the recipe is read,
//! [`crate::read_with`]), their plans hold the build's record to exactly
//! its set ([`ComponentList::effective`]), and the code that binds the
//! build compares its own table with it, so that a part the list does not
//! name is never built, and a part the code names but the build lacks is
//! found before any program runs.
//!
//! A component is of one class -- FFmpeg's `--enable-<class>=<name>`:
//! `decoder`, `encoder`, `hwaccel`, `parser`, `bsf`, `demuxer`, `muxer`,
//! `protocol` or `filter` -- named once, and is carried from the build it
//! names (`from`) on. A component the script turns on itself, because
//! another needs it (`configure`'s `_select` lists), is listed too, as
//! `selected`: it is not passed, and its build's record must hold it, so
//! that the list is every part the build carries and nothing else.
//!
//! A component left out on purpose is named under `left_out`, with why
//! and the reason: it is passed to no build, so `--disable-everything`
//! keeps it off, and the list says why it is off rather than leaving a
//! gap to be wondered at -- a component is carried or left out, never
//! both.
//!
//! ```yaml
//! builds: [image, corpus]
//! components:
//!   - decoder: vp9
//!     from: image
//!     purpose: VP9 playback
//!     reason: {decision: "0399"}
//!     verified_in: ["libavcodec/allcodecs.c:427"]
//!   - bsf: vp9_superframe_split
//!     from: image
//!     selected: true
//!     purpose: the VP9 decoder's frames split as it needs them
//!     reason: {upstream: ["configure:3313"]}
//!     verified_in: ["configure:3313"]
//! left_out:
//!   - decoder: mp3
//!     why: never chosen, mp3float of the same codec is found first
//!     reason: {decision: "0399"}
//!     verified_in: ["libavcodec/allcodecs.c:506"]
//! ```

use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;

use super::reason::Reason;
use super::value::{Citations, Word};

/// A class of component, as FFmpeg's configure names it in
/// `--enable-<class>=<name>` and its header in `CONFIG_<NAME>_<CLASS>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// A bitstream filter.
    Bsf,
    /// A decoder.
    Decoder,
    /// A demuxer: a container's reader.
    Demuxer,
    /// An encoder.
    Encoder,
    /// A filter of libavfilter.
    Filter,
    /// A hardware acceleration of a decoder.
    Hwaccel,
    /// A muxer: a container's writer.
    Muxer,
    /// A parser of a bitstream.
    Parser,
    /// A protocol of libavformat's input and output.
    Protocol,
}

impl Class {
    /// Every class, in the order of their words.
    pub const ALL: [Self; 9] = [
        Self::Bsf,
        Self::Decoder,
        Self::Demuxer,
        Self::Encoder,
        Self::Filter,
        Self::Hwaccel,
        Self::Muxer,
        Self::Parser,
        Self::Protocol,
    ];

    /// Its word, as configure's option names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Bsf => "bsf",
            Self::Decoder => "decoder",
            Self::Demuxer => "demuxer",
            Self::Encoder => "encoder",
            Self::Filter => "filter",
            Self::Hwaccel => "hwaccel",
            Self::Muxer => "muxer",
            Self::Parser => "parser",
            Self::Protocol => "protocol",
        }
    }

    /// The class `word` names, if it names one.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|class| class.word() == word)
    }

    /// The component a definition of configure's header names, where it
    /// names one: `CONFIG_VP9_DECODER` is the decoder `vp9`. The class is
    /// the name's last part, so a component whose name holds an underscore
    /// (`pcm_s16le`) keeps it.
    #[must_use]
    pub fn defined(definition: &str) -> Option<(Self, String)> {
        let name = definition.strip_prefix("CONFIG_")?;
        Self::ALL.into_iter().find_map(|class| {
            let upper = class.word().to_ascii_uppercase();
            let component = name.strip_suffix(upper.as_str())?.strip_suffix('_')?;
            (!component.is_empty()).then(|| (class, component.to_ascii_lowercase()))
        })
    }

    /// The definition of configure's header that says whether `name` of
    /// this class is built: `CONFIG_VP9_DECODER`.
    #[must_use]
    pub fn definition(self, name: &str) -> String {
        format!(
            "CONFIG_{}_{}",
            name.to_ascii_uppercase(),
            self.word().to_ascii_uppercase()
        )
    }
}

impl fmt::Display for Class {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A set of components as a build's record says it and its list asks it:
/// each as `<class> <name>`, apart by `, `, in the order of the classes'
/// words and then the names -- one spelling for the requested set and the
/// effective one, so that the hold compares them as written.
#[must_use]
pub fn said(set: &BTreeSet<(Class, String)>) -> String {
    set.iter()
        .map(|(class, name)| format!("{class} {name}"))
        .collect::<Vec<_>>()
        .join(", ")
}

atomos_error::error! {
    /// Why a component list is not one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unlisted {
        /// A component that names no class, or more than one.
        #[error("a component names one of {} -- exactly one", Class::ALL.map(Class::word).join(", "))]
        NotOneClass,
        /// A component's or a build's name that its option would not take as
        /// one.
        #[error(
            "{0}: a component's and a build's name is a lowercase letter or digit, then lowercase \
             letters, digits and _, and - in a build's (configure's option takes it as one name)"
        )]
        Name(String),
        /// A list without builds, or a build named twice.
        #[error("a component list names its builds, each once, the smallest first")]
        Builds,
        /// A component carried from a build the list does not name.
        #[error("{0}: from names one of the list's builds")]
        From(String),
        /// A component named twice.
        #[error("{0}: a component is listed once")]
        Twice(String),
        /// A purpose that is not one.
        #[error(
            "{0}: a component's purpose says what needs it: printable ASCII and spaces, 1 to 256 \
             characters"
        )]
        Purpose(String),
        /// A why that is not one.
        #[error(
            "{0}: a left-out component's why says why it is off: printable ASCII and spaces, 1 to \
             256 characters"
        )]
        Why(String),
        /// A component both carried and left out.
        #[error("{0}: a component is carried or left out, not both")]
        CarriedAndLeftOut(String),
    }
}

/// Whether `text` is one line a person reads: printable ASCII and spaces,
/// not blank, at most 256 characters.
fn one_line(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        && !text.trim().is_empty()
        && text.len() <= 256
}

/// What needs a component, as its list says it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Purpose(String);

impl Purpose {
    /// The purpose as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Purpose {
    type Error = Unlisted;

    fn try_from(text: String) -> Result<Self, Unlisted> {
        if one_line(&text) {
            Ok(Self(text))
        } else {
            Err(Unlisted::Purpose(text))
        }
    }
}

/// Why a component is left out, as its list says it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Why(String);

impl Why {
    /// The why as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Why {
    type Error = Unlisted;

    fn try_from(text: String) -> Result<Self, Unlisted> {
        if one_line(&text) {
            Ok(Self(text))
        } else {
            Err(Unlisted::Why(text))
        }
    }
}

/// One component of a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Its class.
    pub class: Class,
    /// Its name, as its class's option takes it.
    pub name: Word,
    /// The build it is carried from: that build and every larger one.
    pub from: Word,
    /// Whether configure turns it on itself, because another component
    /// needs it: not passed, and held all the same.
    pub selected: bool,
    /// What needs it.
    pub purpose: Purpose,
    /// Why it is built.
    pub reason: Reason,
    /// Where the release defines it, or, for a selected one, where its
    /// configure selects it.
    pub verified_in: Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawComponent {
    #[serde(default)]
    bsf: Option<Word>,
    #[serde(default)]
    decoder: Option<Word>,
    #[serde(default)]
    demuxer: Option<Word>,
    #[serde(default)]
    encoder: Option<Word>,
    #[serde(default)]
    filter: Option<Word>,
    #[serde(default)]
    hwaccel: Option<Word>,
    #[serde(default)]
    muxer: Option<Word>,
    #[serde(default)]
    parser: Option<Word>,
    #[serde(default)]
    protocol: Option<Word>,
    from: Word,
    #[serde(default)]
    selected: bool,
    purpose: Purpose,
    reason: Reason,
    verified_in: Citations,
}

/// Whether `name` is one name to configure's component and build options:
/// a lowercase letter or digit, then lowercase letters, digits, `_` and --
/// a build's, never a component's, which is part of a C identifier
/// (`CONFIG_<NAME>_<CLASS>`) -- `-` (FFmpeg's names are lowercase; `,`
/// would make two of one option).
fn one_name(name: &str, build: bool) -> bool {
    let mut bytes = name.bytes();
    let lower = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    bytes.next().is_some_and(lower)
        && bytes.all(|byte| lower(byte) || byte == b'_' || (build && byte == b'-'))
}

/// The one class and name of a component's nine class keys, each of which
/// names it where it is given: exactly one given, its name one option's.
fn one_class(named: [(Class, Option<Word>); 9]) -> Result<(Class, Word), Unlisted> {
    let named: Vec<(Class, Word)> = named
        .into_iter()
        .filter_map(|(class, name)| name.map(|name| (class, name)))
        .collect();
    let [(class, name)] =
        <[(Class, Word); 1]>::try_from(named).map_err(|_| Unlisted::NotOneClass)?;
    if one_name(name.as_str(), false) {
        Ok((class, name))
    } else {
        Err(Unlisted::Name(name.to_string()))
    }
}

impl TryFrom<RawComponent> for Component {
    type Error = Unlisted;

    fn try_from(raw: RawComponent) -> Result<Self, Unlisted> {
        let (class, name) = one_class([
            (Class::Bsf, raw.bsf),
            (Class::Decoder, raw.decoder),
            (Class::Demuxer, raw.demuxer),
            (Class::Encoder, raw.encoder),
            (Class::Filter, raw.filter),
            (Class::Hwaccel, raw.hwaccel),
            (Class::Muxer, raw.muxer),
            (Class::Parser, raw.parser),
            (Class::Protocol, raw.protocol),
        ])?;
        Ok(Self {
            class,
            name,
            from: raw.from,
            selected: raw.selected,
            purpose: raw.purpose,
            reason: raw.reason,
            verified_in: raw.verified_in,
        })
    }
}

impl<'de> Deserialize<'de> for Component {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        RawComponent::deserialize(deserializer)
            .and_then(|raw| Self::try_from(raw).map_err(serde::de::Error::custom))
    }
}

/// A component its list leaves out on purpose: in no build, and named with
/// why, so that the list accounts for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftOut {
    /// Its class.
    pub class: Class,
    /// Its name, as its class's option takes it.
    pub name: Word,
    /// Why it is off.
    pub why: Why,
    /// The decision, row, measurement or open departure that keeps it off.
    pub reason: Reason,
    /// Where the release defines it.
    pub verified_in: Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLeftOut {
    #[serde(default)]
    bsf: Option<Word>,
    #[serde(default)]
    decoder: Option<Word>,
    #[serde(default)]
    demuxer: Option<Word>,
    #[serde(default)]
    encoder: Option<Word>,
    #[serde(default)]
    filter: Option<Word>,
    #[serde(default)]
    hwaccel: Option<Word>,
    #[serde(default)]
    muxer: Option<Word>,
    #[serde(default)]
    parser: Option<Word>,
    #[serde(default)]
    protocol: Option<Word>,
    why: Why,
    reason: Reason,
    verified_in: Citations,
}

impl TryFrom<RawLeftOut> for LeftOut {
    type Error = Unlisted;

    fn try_from(raw: RawLeftOut) -> Result<Self, Unlisted> {
        let (class, name) = one_class([
            (Class::Bsf, raw.bsf),
            (Class::Decoder, raw.decoder),
            (Class::Demuxer, raw.demuxer),
            (Class::Encoder, raw.encoder),
            (Class::Filter, raw.filter),
            (Class::Hwaccel, raw.hwaccel),
            (Class::Muxer, raw.muxer),
            (Class::Parser, raw.parser),
            (Class::Protocol, raw.protocol),
        ])?;
        Ok(Self {
            class,
            name,
            why: raw.why,
            reason: raw.reason,
            verified_in: raw.verified_in,
        })
    }
}

impl<'de> Deserialize<'de> for LeftOut {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        RawLeftOut::deserialize(deserializer)
            .and_then(|raw| Self::try_from(raw).map_err(serde::de::Error::custom))
    }
}

/// A component list, read and held whole.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawList")]
pub struct ComponentList {
    builds: Vec<Word>,
    components: Vec<Component>,
    left_out: Vec<LeftOut>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawList {
    builds: Vec<Word>,
    components: Vec<Component>,
    #[serde(default)]
    left_out: Vec<LeftOut>,
}

impl TryFrom<RawList> for ComponentList {
    type Error = Unlisted;

    fn try_from(raw: RawList) -> Result<Self, Unlisted> {
        let mut seen = BTreeSet::new();
        if raw.builds.is_empty() || !raw.builds.iter().all(|build| seen.insert(build.as_str())) {
            return Err(Unlisted::Builds);
        }
        if let Some(build) = raw
            .builds
            .iter()
            .find(|build| !one_name(build.as_str(), true))
        {
            return Err(Unlisted::Name(build.to_string()));
        }
        let mut named = BTreeSet::new();
        for component in &raw.components {
            if !raw.builds.contains(&component.from) {
                return Err(Unlisted::From(format!(
                    "{} {}",
                    component.class, component.name
                )));
            }
            if !named.insert((component.class, component.name.as_str())) {
                return Err(Unlisted::Twice(format!(
                    "{} {}",
                    component.class, component.name
                )));
            }
        }
        let mut left = BTreeSet::new();
        for off in &raw.left_out {
            let said = format!("{} {}", off.class, off.name);
            if named.contains(&(off.class, off.name.as_str())) {
                return Err(Unlisted::CarriedAndLeftOut(said));
            }
            if !left.insert((off.class, off.name.as_str())) {
                return Err(Unlisted::Twice(said));
            }
        }
        Ok(Self {
            builds: raw.builds,
            components: raw.components,
            left_out: raw.left_out,
        })
    }
}

impl ComponentList {
    /// Its builds, the smallest first: each carries what the one before it
    /// carries.
    #[must_use]
    pub fn builds(&self) -> &[Word] {
        &self.builds
    }

    /// Every component, in the order written.
    #[must_use]
    pub fn components(&self) -> &[Component] {
        &self.components
    }

    /// Every component left out, in the order written: carried by no
    /// build.
    #[must_use]
    pub fn left_out(&self) -> &[LeftOut] {
        &self.left_out
    }

    /// The components `build` carries, in the order written: those carried
    /// from it or from a smaller build. None where the list has no such
    /// build.
    #[must_use]
    pub fn carried(&self, build: &str) -> Option<Vec<&Component>> {
        let rank = self
            .builds
            .iter()
            .position(|named| named.as_str() == build)?;
        let smaller = &self.builds[..=rank];
        Some(
            self.components
                .iter()
                .filter(|component| smaller.contains(&component.from))
                .collect(),
        )
    }

    /// The set `build` carries, said as its build's record is read
    /// ([`said`]): every component it carries, selected ones among them.
    /// None where the list has no such build.
    #[must_use]
    pub fn effective(&self, build: &str) -> Option<String> {
        let set: BTreeSet<(Class, String)> = self
            .carried(build)?
            .into_iter()
            .map(|component| (component.class, component.name.to_string()))
            .collect();
        Some(said(&set))
    }
}

atomos_error::error! {
    /// Why a component list's file is refused.
    #[error("the component list {name} is refused")]
    #[derive(Debug)]
    pub struct Refused {
        /// The list's name, its file's.
        pub name: String,
        /// What the reader said.
        #[source]
        pub cause: Box<atomos_yaml::Error>,
    }
}

/// The component list `text`, from the file named `name`.
///
/// # Errors
///
/// [`Refused`], at the line and column of what is not a list.
pub fn read(name: &str, text: &str) -> Result<ComponentList, Refused> {
    atomos_yaml::read(text).map_err(|cause| Refused {
        name: name.to_owned(),
        cause: Box::new(cause),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{Class, ComponentList, read, said};

    fn listed(text: &str) -> ComponentList {
        read("test", text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn refused(text: &str) -> String {
        atomos_error::said(&read("test", text).expect_err("refused"))
    }

    const TWO: &str = "builds: [image, corpus]\ncomponents:\n  - decoder: vp9\n    from: \
                       image\n    purpose: VP9 playback\n    reason: {decision: \"0399\"}\n    \
                       verified_in: [a:1]\n  - bsf: vp9_superframe_split\n    from: image\n    \
                       selected: true\n    purpose: the VP9 decoder needs it\n    reason: \
                       {upstream: [configure:3313]}\n    verified_in: [configure:3313]\n  - \
                       encoder: rawvideo\n    from: corpus\n    purpose: the corpus's \
                       references\n    reason: {decision: \"0399\"}\n    verified_in: [a:2]\n\
                       left_out:\n  - decoder: mp3\n    why: never chosen\n    reason: \
                       {decision: \"0399\"}\n    verified_in: [a:3]\n";

    /// Requirement: a build carries the components carried from it and from
    /// every smaller build, selected ones among them, and its set is said
    /// in one order whatever the list's; a component left out is in no
    /// build's set and is read with why (decision 0399, point 4: the corpus
    /// build carries the image build's and its own encoders). Technique:
    /// example per build. Oracle: the list's own lines, counted by hand.
    #[test]
    fn a_build_carries_what_every_smaller_build_carries_and_its_own() {
        let list = listed(TWO);
        let image = list.carried("image").expect("a build");
        assert_eq!(image.len(), 2);
        assert_eq!(
            list.effective("image").as_deref(),
            Some("bsf vp9_superframe_split, decoder vp9")
        );
        assert_eq!(
            list.effective("corpus").as_deref(),
            Some("bsf vp9_superframe_split, decoder vp9, encoder rawvideo")
        );
        assert!(list.carried("pool").is_none());
        assert!(list.effective("pool").is_none());
        assert_eq!(list.builds().len(), 2);
        assert_eq!(list.components().len(), 3);
        assert!(list.components()[1].selected);
        assert_eq!(list.components()[0].purpose.as_str(), "VP9 playback");
        let [off] = list.left_out() else {
            panic!("one left out: {:?}", list.left_out());
        };
        assert_eq!((off.class, off.name.as_str()), (Class::Decoder, "mp3"));
        assert_eq!(off.why.as_str(), "never chosen");
        assert_eq!(off.verified_in.iter().count(), 1);
        assert_eq!(
            listed("builds: [image]\ncomponents: []\n").left_out().len(),
            0
        );
    }

    /// Requirement: a component left out names one class and a name of
    /// configure's grammar, says why in a line a person reads, is left out
    /// once, is never carried as well, and takes none of a carried
    /// component's keys (`from`, `selected`, `purpose`) -- so that the list
    /// says of each component exactly one thing (decision 0399, point 9),
    /// and an entry meant as carried is never read as left out. Technique: one
    /// breaker per refusal. Oracle: the format's rules.
    #[test]
    fn a_component_left_out_is_named_once_with_why_and_carried_by_no_build() {
        let carried = "  - decoder: a\n    from: image\n    purpose: p\n    reason: {row: \
                       M24.23}\n    verified_in: [a:1]\n";
        let off = |named: &str, why: &str| {
            format!(
                "  - {named}\n    why: {why}\n    reason: {{row: M24.23}}\n    verified_in: \
                 [a:2]\n"
            )
        };
        let list = |left: &str| format!("builds: [image]\ncomponents:\n{carried}left_out:\n{left}");
        let every: String = Class::ALL
            .iter()
            .map(|class| off(&format!("{class}: b"), "w"))
            .collect();
        assert_eq!(
            listed(&list(&every))
                .left_out()
                .iter()
                .map(|left| (left.class, left.name.as_str()))
                .collect::<Vec<_>>(),
            Class::ALL.map(|class| (class, "b"))
        );
        for (left, said) in [
            (
                off("decoder: a", "w"),
                "a component is carried or left out, not both",
            ),
            (
                format!("{}{}", off("parser: b", "w"), off("parser: b", "v")),
                "a component is listed once",
            ),
            (off("decoder: b\n    parser: b", "w"), "exactly one"),
            (
                off("decoder: b\n    from: image", "w"),
                "found an unknown field",
            ),
            (
                off("decoder: b\n    selected: true", "w"),
                "found an unknown field",
            ),
            (
                off("decoder: b\n    purpose: p", "w"),
                "found an unknown field",
            ),
            (off("decoder: B", "w"), "a component's and a build's name"),
            (off("decoder: b", "' '"), "why says why it is off"),
            (
                off("decoder: b", &"w".repeat(257)),
                "why says why it is off",
            ),
        ] {
            assert!(refused(&list(&left)).contains(said), "{left}");
        }
    }

    /// Requirement: a list is refused where a component names no class or
    /// two, a name that would be two options or none, a build it does not
    /// list, or comes twice, and where its builds are none or named twice
    /// (the list is the allow-list of 0399 point 9: what it says must be
    /// exactly one thing). Technique: one breaker per refusal. Oracle: the
    /// format's rules.
    #[test]
    fn a_list_that_is_not_one_is_refused_naming_why() {
        let base = |component: &str| {
            format!(
                "builds: [free]\ncomponents:\n  - {component}\n    purpose: p\n    reason: \
                 {{row: M24.23}}\n    verified_in: [a:1]\n"
            )
        };
        for (component, said) in [
            ("from: free", "exactly one"),
            ("decoder: a\n    parser: a\n    from: free", "exactly one"),
            (
                "decoder: A\n    from: free",
                "a component's and a build's name",
            ),
            (
                "decoder: a,b\n    from: free",
                "a component's and a build's name",
            ),
            (
                "decoder: a-b\n    from: free",
                "a component's and a build's name",
            ),
            (
                "decoder: a\n    from: corpus",
                "from names one of the list's builds",
            ),
        ] {
            assert!(refused(&base(component)).contains(said), "{component}");
        }
        let twice = format!(
            "{}  - decoder: a\n    from: free\n    purpose: p\n    reason: {{row: M24.23}}\n    \
             verified_in: [a:2]\n",
            base("decoder: a\n    from: free")
        );
        assert!(refused(&twice).contains("a component is listed once"));
        assert!(refused("builds: []\ncomponents: []\n").contains("names its builds"));
        assert!(refused("builds: [a, a]\ncomponents: []\n").contains("names its builds"));
        assert!(refused("builds: [A]\ncomponents: []\n").contains("a build's name"));
        let unpurposed = base("decoder: a\n    from: free").replace("purpose: p", "purpose: ' '");
        assert!(refused(&unpurposed).contains("purpose says what needs it"));
    }

    /// Requirement: the component a definition of configure's header names
    /// is read back as the list names it, and a definition of no component
    /// is none (the hold compares the header's set with the list's).
    /// Technique: examples, one of each kind. Oracle: configure's header.
    #[test]
    fn a_header_s_definition_names_the_component_it_was_made_for() {
        assert_eq!(
            Class::defined("CONFIG_PCM_S16LE_DECODER"),
            Some((Class::Decoder, "pcm_s16le".to_owned()))
        );
        assert_eq!(Class::defined("CONFIG_DECODERS"), None);
        assert_eq!(Class::defined("CONFIG__DECODER"), None);
        assert_eq!(Class::defined("HAVE_VP9_DECODER"), None);
        assert_eq!(Class::named("muxer"), Some(Class::Muxer));
        assert_eq!(Class::named("indev"), None);
        let set: BTreeSet<(Class, String)> = [
            (Class::Parser, "vp9".to_owned()),
            (Class::Bsf, "a".to_owned()),
        ]
        .into();
        assert_eq!(said(&set), "bsf a, parser vp9");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: every class's definition of a name configure's
        /// grammar takes is read back as that class and name (the hold
        /// compares the header's set with the list's). Technique: property
        /// over names of configure's grammar and every class. Oracle:
        /// `Class::definition`, its inverse.
        #[test]
        fn a_class_s_definition_is_read_back_as_its_component(
            name in "[a-z0-9][a-z0-9_]{0,20}",
            index in 0..9_usize,
        ) {
            let class = Class::ALL[index];
            prop_assert_eq!(
                Class::defined(&class.definition(&name)),
                Some((class, name.clone()))
            );
        }
    }
}

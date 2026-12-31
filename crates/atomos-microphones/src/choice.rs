// SPDX-License-Identifier: Apache-2.0

//! Which microphone a recording captures from, and with how many channels
//! -- the Sound Recorder's and the Camera's alike (new in the Sound
//! Recorder's port: upstream recorded from the session's default alone,
//! its D6, which the owner overruled on 2026-12-20; the Camera's
//! microphone, the owner, 2026-12-22).
//!
//! The person chooses in the preferences: the system's default, which
//! the recording follows wherever the session moves it, or one of the
//! sound server's sources by its name. The program reads the sources the
//! sound server has -- each one's name, the name the desktop shows it by,
//! its channels, whether it is the default and whether it is a monitor of
//! an output -- and asks this module four things:
//!
//! - which of them the person may choose ([`offered`]): every source but
//!   a monitor, which records what the machine plays, not a microphone, in
//!   the order of the names they are shown by, whatever order the sound
//!   server listed them in;
//! - what a recording captures ([`capture`]): the chosen source where it
//!   is connected, else the default -- a recording is never lost to a
//!   microphone unplugged since it was chosen, and the program says that
//!   it fell back -- and the channels the source has, which the recording
//!   keeps where the channels follow the microphone (the Sound
//!   Recorder's `Channels::of_device`). A monitor is never
//!   captured for a microphone, though a person may have named one; and
//!   before the sound server's sources are read, nothing says the chosen
//!   one is not connected, so it is asked for by its name;
//! - what the preferences offer ([`items`]): the default first, then each
//!   source offered, by the name its active port has in the desktop's one
//!   list of devices, then the one chosen where it is not connected, by the
//!   name it was chosen by ([`labels`]: the nouns and forms of
//!   `atomos_device_presentation`, the same in both apps);
//! - whether a recording can be made at all ([`unavailable`]): not where
//!   the sources are read and none is a microphone, nor where they cannot
//!   be read, since no sound server answers -- the Sound Recorder's
//!   upstream recorded an empty file then (#33), and its port's Record is
//!   disabled, with the reason said. Before the sources are read, nothing says there is none, and
//!   a recording may start, as upstream's always could. Where a device the
//!   server lists cannot be read, the sources last read stand: a recording
//!   can be made where one of them is a microphone, and where none is, the
//!   reason is that device, not a server that does not answer (the norms
//!   round 26, finding 1).

use atomos_device_presentation::sound::messages;
use atomos_gettext::Message;

/// A source of the sound server, as the program read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Source<'a> {
    /// Its name, which the sound server knows it by and a recording asks
    /// for: stable across starts for the same device.
    pub name: &'a str,
    /// The name the desktop shows it by: its active port's in the
    /// desktop's one list of devices.
    pub label: &'a str,
    /// Its channels, where the sound server says them.
    pub channels: Option<u32>,
    /// Whether it is the session's default source.
    pub default: bool,
    /// Whether it is the monitor of an output: what the machine plays.
    pub monitor: bool,
}

/// What a recording captures from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Capture<'a> {
    /// The source by its name; none for the session's default.
    pub device: Option<&'a str>,
    /// Its channels, where they are known.
    pub channels: Option<u32>,
    /// Whether a source was chosen and is not connected, so that the
    /// recording captures from the default instead.
    pub missing: bool,
}

/// What the program knows of the sound server's sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Listing<'a> {
    /// Not read yet: the sound server has not answered.
    Pending,
    /// Read: the sources the sound server has, monitors among them.
    Listed(&'a [Source<'a>]),
    /// Read last as these sources -- none where they never were -- and
    /// since then not to be read: a device the sound server lists cannot
    /// be read, as one described with bytes that are no UTF-8, until it
    /// goes.
    Unreadable(&'a [Source<'a>]),
    /// Not to be read: the sound server could not be followed, as where
    /// none answers, it refuses the client or it ended the connection.
    Unlistable,
}

/// Why no recording can be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unavailable {
    /// The sound server has no microphone: no source, or monitors of its
    /// outputs alone.
    NoMicrophone,
    /// No sound server answers, so no microphone can be found.
    NoSoundServer,
    /// A device of the sound server's cannot be read, and none of the
    /// sources read before it is a microphone: none can be found until it
    /// goes.
    UnreadableDevice,
}

/// Why no recording can be made where the sources are `listing`; none
/// where one can -- a microphone is listed, also where it was listed
/// before a device that cannot be read came, or the sources are not read
/// yet.
#[must_use]
pub fn unavailable(listing: Listing<'_>) -> Option<Unavailable> {
    match listing {
        Listing::Pending => None,
        Listing::Listed(sources) => sources
            .iter()
            .all(|source| source.monitor)
            .then_some(Unavailable::NoMicrophone),
        Listing::Unreadable(sources) => sources
            .iter()
            .all(|source| source.monitor)
            .then_some(Unavailable::UnreadableDevice),
        Listing::Unlistable => Some(Unavailable::NoSoundServer),
    }
}

/// The sources a person may choose from, by the names they are shown by
/// in the desktop's one order of names ([`atomos_matching::compare_names`],
/// decision 0205) and then the server's: every one but the monitors.
#[must_use]
pub fn offered<'a>(sources: &[Source<'a>]) -> Vec<Source<'a>> {
    let mut offered: Vec<Source<'a>> = sources
        .iter()
        .filter(|source| !source.monitor)
        .copied()
        .collect();
    offered.sort_by(|one, other| {
        atomos_matching::compare_names(one.label, other.label)
            .then_with(|| one.name.cmp(other.name))
    });
    offered
}

/// What a recording captures from where the person chose the source named
/// `chosen` -- empty for the default -- and the sound server has
/// `sources`, none where they are not read yet: the chosen one where it is
/// among them and no monitor, else the default, with the channels of the
/// one captured from; the chosen one by its name, its channels unknown,
/// where nothing is read.
#[must_use]
pub fn capture<'a>(chosen: &'a str, sources: Option<&[Source<'a>]>) -> Capture<'a> {
    let Some(sources) = sources else {
        return Capture {
            device: (!chosen.is_empty()).then_some(chosen),
            channels: None,
            missing: false,
        };
    };
    let named = sources
        .iter()
        .filter(|source| !chosen.is_empty() && !source.monitor && source.name == chosen)
        .min();
    if let Some(source) = named {
        return Capture {
            device: Some(source.name),
            channels: source.channels,
            missing: false,
        };
    }
    Capture {
        device: None,
        channels: sources
            .iter()
            .filter(|source| source.default)
            .min()
            .and_then(|source| source.channels),
        missing: !chosen.is_empty(),
    }
}

/// An item of the preferences' choice of microphone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Item<'a> {
    /// The session's default, which a recording follows wherever the
    /// session moves it.
    Default,
    /// A source offered ([`offered`]).
    Offered(Source<'a>),
    /// The source chosen, by its name and the name it was shown by as it
    /// was chosen, where it is not connected.
    Gone {
        /// Its name.
        name: &'a str,
        /// The name it was shown by as it was chosen.
        description: &'a str,
    },
}

impl Item<'_> {
    /// The name the item chooses: empty for the default.
    #[must_use]
    pub const fn name(&self) -> &str {
        match self {
            Self::Default => "",
            Self::Offered(source) => source.name,
            Self::Gone { name, .. } => name,
        }
    }

    /// The name the item is shown by, kept as it is chosen: empty for the
    /// default.
    #[must_use]
    pub const fn description(&self) -> &str {
        match self {
            Self::Default => "",
            Self::Offered(source) => source.label,
            Self::Gone { description, .. } => description,
        }
    }
}

/// The preferences' items where the person chose the source named `chosen`
/// -- empty for the default -- by the name `described` it was shown by, and the
/// sources `sources` are connected: the default, each source offered
/// ([`offered`]), and the chosen one where it is none of them; with the
/// place of the chosen one.
#[must_use]
pub fn items<'a>(
    chosen: &'a str,
    described: &'a str,
    sources: &[Source<'a>],
) -> (Vec<Item<'a>>, usize) {
    let mut items = vec![Item::Default];
    items.extend(offered(sources).into_iter().map(Item::Offered));
    if !items.iter().any(|item| item.name() == chosen) {
        items.push(Item::Gone {
            name: chosen,
            description: described,
        });
    }
    let place = items
        .iter()
        .position(|item| item.name() == chosen)
        .unwrap_or_default();
    (items, place)
}

/// What a person reads of `items`, in the app's language by `translated`:
/// the default's one name, each source by the name the desktop shows it by,
/// and the one not connected by the name it was chosen by, said so.
#[must_use]
pub fn labels(items: &[Item<'_>], translated: impl Fn(Message) -> String) -> Vec<String> {
    items
        .iter()
        .map(|item| match item {
            Item::Default => translated(messages::DEFAULT_MICROPHONE),
            Item::Offered(source) => source.label.to_owned(),
            Item::Gone { description, .. } => {
                atomos_gettext::filled(&translated(messages::NOT_CONNECTED), &[description])
            }
        })
        .collect()
}

/// What the toast says where the source chosen by the name `described` is
/// not connected as a recording starts, in the app's language by
/// `translated`.
#[must_use]
pub fn missing(described: &str, translated: impl Fn(Message) -> String) -> String {
    atomos_gettext::filled(&translated(messages::MICROPHONE_MISSING), &[described])
}

// SPDX-License-Identifier: Apache-2.0

//! What the person chose, kept over restarts and reboots in the policy's
//! state directory, and given back when a card, a route or a program's
//! stream comes again: each card's profile, the routes chosen on it, each
//! route's volumes, each kind of stream's volumes, and the sink and the
//! source the person made the defaults -- what WirePlumber keeps in its
//! `default-profile`, `default-routes`, `stream-properties` and
//! `default-nodes` state files.
//!
//! The file is the policy's own, read only by it ([`Choices::read`]) and
//! written whole through `atomos_syscall_process::replacement` (§5d rule
//! 52): a table of tab-separated values in its four columns, `kind`,
//! `subject`, `part` and `value`, one row a choice:
//!
//! | kind | subject | part | value |
//! | --- | --- | --- | --- |
//! | `profile` | a card | `-` | the profile's name |
//! | `routes` | a card | the profile's name | the chosen routes' names, `,` between |
//! | `volume` | a card | a route's name | `muted` or `unmuted`, then each channel's volume |
//! | `stream` | a kind of stream | `-` | the same |
//! | `default` | `audio.sink` or `audio.source` | `-` | the node's name |
//!
//! A row the file holds that is none of these -- a line a crash cannot
//! leave, as the file is replaced whole, but a hand or another version may
//! -- is said back with its line and passed over; the rest is kept (detect
//! and warn, never repair).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_tsv::{Form, Refused};

/// The file's name in the policy's state directory.
pub const FILE: &str = "choices.tsv";

/// The file's form.
const FORM: Form<4> = Form::new(["kind", "subject", "part", "value"]);

/// What `-` stands for in a part no choice has.
const NONE: &str = "-";

/// A node's volumes: its mute and each channel's volume, linear.
#[derive(Debug, Clone, PartialEq)]
pub struct Volumes {
    /// Whether it is muted.
    pub muted: bool,
    /// Each channel's volume, 1.0 unattenuated.
    pub channels: Vec<f32>,
}

impl Volumes {
    /// The value the file holds of it.
    fn written(&self) -> String {
        let mut out = String::from(if self.muted { "muted" } else { "unmuted" });
        for channel in &self.channels {
            let _ = write!(out, " {channel}");
        }
        out
    }

    /// The volumes `value` says, each a finite, non-negative number.
    fn read(value: &str) -> Option<Self> {
        let mut words = value.split(' ');
        let muted = match words.next()? {
            "muted" => true,
            "unmuted" => false,
            _ => return None,
        };
        let channels = words
            .map(|word| {
                word.parse::<f32>()
                    .ok()
                    .filter(|volume| volume.is_finite() && *volume >= 0.0)
            })
            .collect::<Option<Vec<f32>>>()?;
        Some(Self { muted, channels })
    }
}

/// Which default a person chose: the sink or the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Endpoint {
    /// `audio.sink`.
    Sink,
    /// `audio.source`.
    Source,
}

impl Endpoint {
    /// Its word in the file, the `default` metadata's key without its
    /// `default.configured.`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Sink => "audio.sink",
            Self::Source => "audio.source",
        }
    }

    /// The default of the word `word`.
    fn of_word(word: &str) -> Option<Self> {
        [Self::Sink, Self::Source]
            .into_iter()
            .find(|default| default.word() == word)
    }
}

/// Why a row of the file was passed over.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Passed {
    /// A line that is no row of the file's form.
    #[error(transparent)]
    Form(#[from] Refused),
    /// A row of a kind the file has not, or whose value is not of its kind.
    #[error("line {line} is no choice the policy keeps: `{kind}` `{value}`")]
    Unknown {
        /// The line, from one.
        line: usize,
        /// Its kind, as written.
        kind: String,
        /// Its value, as written.
        value: String,
    },
}

/// Everything the person chose.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Choices {
    /// Each card's profile, by the card's name.
    pub profiles: BTreeMap<String, String>,
    /// The routes chosen on each card's profile, by the card's and the
    /// profile's names.
    pub routes: BTreeMap<(String, String), Vec<String>>,
    /// Each route's volumes, by the card's and the route's names.
    pub volumes: BTreeMap<(String, String), Volumes>,
    /// Each kind of stream's volumes, by its key ([`stream_key`]).
    pub streams: BTreeMap<String, Volumes>,
    /// The defaults the person chose: each node's name.
    pub defaults: BTreeMap<Endpoint, String>,
}

impl Choices {
    /// The choices the file's `text` holds, and every row passed over.
    #[must_use]
    pub fn read(text: &str) -> (Self, Vec<Passed>) {
        let mut choices = Self::default();
        let mut passed = Vec::new();
        for row in FORM.rows(text) {
            let fields = match row {
                Ok(fields) => fields,
                Err(refused) => {
                    passed.push(Passed::Form(refused));
                    continue;
                }
            };
            let [kind, subject, part, value] = fields.values;
            if !choices.take(kind, subject, part, value) {
                passed.push(Passed::Unknown {
                    line: fields.line,
                    kind: kind.to_owned(),
                    value: value.to_owned(),
                });
            }
        }
        (choices, passed)
    }

    /// The row `kind`, `subject`, `part`, `value` taken in: whether it is
    /// one.
    fn take(&mut self, kind: &str, subject: &str, part: &str, value: &str) -> bool {
        let (subject, part) = (subject.to_owned(), part.to_owned());
        match (kind, part.as_str()) {
            ("profile", NONE) => {
                self.profiles.insert(subject, value.to_owned());
                true
            }
            ("routes", _) => {
                let routes = value.split(',').map(str::to_owned).collect();
                self.routes.insert((subject, part), routes);
                true
            }
            ("volume", _) => Volumes::read(value)
                .map(|volumes| self.volumes.insert((subject, part), volumes))
                .is_some(),
            ("stream", NONE) => Volumes::read(value)
                .map(|volumes| self.streams.insert(subject, volumes))
                .is_some(),
            ("default", NONE) => Endpoint::of_word(&subject)
                .map(|default| self.defaults.insert(default, value.to_owned()))
                .is_some(),
            _ => false,
        }
    }

    /// The file's text, and every choice that could not be written -- a
    /// name with a tab or a line's end, which a card or a program may say
    /// of itself -- by its kind and subject, left out.
    #[must_use]
    pub fn written(&self) -> (String, Vec<(&'static str, String)>) {
        let mut text = String::from(
            "# The sound choices of this person, kept by atomos-media-policy.\n\
             # columns:\tkind\tsubject\tpart\tvalue\n",
        );
        let mut unwritten = Vec::new();
        let mut row = |kind: &'static str, subject: &str, part: &str, value: &str| match FORM
            .write([kind, subject, part, value])
        {
            Ok(line) => {
                text.push_str(&line);
                text.push('\n');
            }
            Err(_) => unwritten.push((kind, subject.to_owned())),
        };
        for (card, profile) in &self.profiles {
            row("profile", card, NONE, profile);
        }
        for ((card, profile), routes) in &self.routes {
            row("routes", card, profile, &routes.join(","));
        }
        for ((card, route), volumes) in &self.volumes {
            row("volume", card, route, &volumes.written());
        }
        for (key, volumes) in &self.streams {
            row("stream", key, NONE, &volumes.written());
        }
        for (default, name) in &self.defaults {
            row("default", default.word(), NONE, name);
        }
        (text, unwritten)
    }
}

/// The key a stream's volumes are kept by, as WirePlumber's
/// `state-stream.lua` keys them: its media class's last two words, then
/// `media.role` where the stream says one, else `application.id`, else
/// `application.name`, else `node.name`; none for a stream that says none of
/// them.
#[must_use]
pub fn stream_key(class: &str, property: impl Fn(&str) -> Option<String>) -> Option<String> {
    let class = class.strip_prefix("Stream/").unwrap_or(class);
    [
        "media.role",
        "application.id",
        "application.name",
        "node.name",
    ]
    .into_iter()
    .find_map(|key| {
        property(key)
            .filter(|value| !value.is_empty())
            .map(|value| format!("{class}:{key}:{value}"))
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Choices, Endpoint, NONE, Passed, Volumes, stream_key};

    fn kept() -> Choices {
        let mut choices = Choices::default();
        choices.profiles.insert(
            "alsa_card.pci-0000_00_1f.3".to_owned(),
            "output:analog-stereo+input:analog-stereo".to_owned(),
        );
        choices.routes.insert(
            (
                "alsa_card.pci-0000_00_1f.3".to_owned(),
                "output:analog-stereo+input:analog-stereo".to_owned(),
            ),
            vec![
                "analog-output-speaker".to_owned(),
                "analog-input-mic".to_owned(),
            ],
        );
        choices.volumes.insert(
            (
                "alsa_card.pci-0000_00_1f.3".to_owned(),
                "analog-output-speaker".to_owned(),
            ),
            Volumes {
                muted: false,
                channels: vec![0.4, 0.45],
            },
        );
        choices.streams.insert(
            "Output/Audio:media.role:Music".to_owned(),
            Volumes {
                muted: true,
                channels: vec![1.0],
            },
        );
        choices.defaults.insert(
            Endpoint::Sink,
            "alsa_output.pci-0000_00_1f.3.analog-stereo".to_owned(),
        );
        choices
    }

    /// Verifies: REQ-MEDIAPOLICY-8. Technique: partition, one choice of each
    /// kind. Oracle: relation, a round trip.
    #[test]
    fn what_is_written_is_read_back_whole() {
        let (text, unwritten) = kept().written();
        assert_eq!(unwritten, vec![]);
        let (read, passed) = Choices::read(&text);
        assert_eq!(passed, vec![]);
        assert_eq!(read, kept());
    }

    /// Verifies: REQ-MEDIAPOLICY-8. Technique: partition, a name holding a tab.
    /// Oracle: specification.
    #[test]
    fn a_name_that_cannot_be_written_is_left_out_and_said() {
        let mut choices = kept();
        choices
            .profiles
            .insert("a\tcard".to_owned(), "off".to_owned());
        let (text, unwritten) = choices.written();
        assert_eq!(unwritten, vec![("profile", "a\tcard".to_owned())]);
        assert_eq!(Choices::read(&text).0, kept());
    }

    /// Verifies: REQ-MEDIAPOLICY-10. Technique: fault injection, a row of an
    /// unknown kind and one of a wrong form. Oracle: specification.
    #[test]
    fn a_row_the_policy_does_not_keep_is_said_by_its_line_and_the_rest_kept() {
        let (text, _) = kept().written();
        let text = format!(
            "{text}colour\tx\t-\tred\nvolume\tcard\troute\tloud 2\nprofile\tcard\n\
             default\taudio.camera\t-\tx\nstream\tkey\t-\tunmuted -1\n"
        );
        let (read, passed) = Choices::read(&text);
        assert_eq!(read, kept());
        let lines: Vec<usize> = passed
            .iter()
            .map(|passed| match passed {
                Passed::Form(refused) => refused.line,
                Passed::Unknown { line, .. } => *line,
            })
            .collect();
        assert_eq!(lines, vec![8, 9, 10, 11, 12]);
        assert!(
            passed[0].to_string().contains("`colour` `red`"),
            "{}",
            passed[0]
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-8. Technique: decision table, each key a
    /// stream may be kept by. Oracle: specification.
    #[test]
    fn a_stream_is_kept_by_its_role_then_its_program_then_its_name() {
        let says = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert_eq!(
            stream_key(
                "Stream/Output/Audio",
                says(&[("media.role", "Music"), ("application.name", "Firefox")])
            )
            .as_deref(),
            Some("Output/Audio:media.role:Music")
        );
        assert_eq!(
            stream_key(
                "Stream/Output/Audio",
                says(&[("media.role", ""), ("application.name", "Firefox")])
            )
            .as_deref(),
            Some("Output/Audio:application.name:Firefox")
        );
        assert_eq!(
            stream_key("Stream/Input/Audio", says(&[("node.name", "rec")])).as_deref(),
            Some("Input/Audio:node.name:rec")
        );
        assert_eq!(stream_key("Stream/Input/Audio", says(&[])), None);
    }

    /// Verifies: REQ-MEDIAPOLICY-8. Technique: partition, the sink and the
    /// source. Oracle: specification, the metadata's keys.
    #[test]
    fn the_defaults_are_named_by_the_metadata_s_words() {
        assert_eq!(Endpoint::Sink.word(), "audio.sink");
        assert_eq!(Endpoint::of_word("audio.source"), Some(Endpoint::Source));
        assert_eq!(Endpoint::of_word("video.source"), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-MEDIAPOLICY-8. Technique: property, any names and
        /// volumes. Oracle: relation, a round trip.
        /// Whatever names and volumes the person's cards and programs
        /// bring, what can be written is read back as it was.
        #[test]
        fn any_choices_written_are_read_back(
            profiles in proptest::collection::btree_map("[^\t\n\r#]{1,12}", "[^\t\n\r]{1,12}", 0..4),
            volumes in proptest::collection::btree_map(
                ("[^\t\n\r#]{1,12}", "[^\t\n\r]{1,12}"),
                (any::<bool>(), proptest::collection::vec(atomos_testkit::floats::within(0.0_f32..4.0), 0..8)),
                0..4,
            ),
        ) {
            let mut choices = Choices::default();
            for (card, profile) in profiles {
                if !card.trim().is_empty() && !profile.trim().is_empty() {
                    choices.profiles.insert(card, profile);
                }
            }
            for ((card, route), (muted, channels)) in volumes {
                if !card.trim().is_empty() && !route.trim().is_empty() && route != NONE {
                    choices.volumes.insert((card, route), Volumes { muted, channels });
                }
            }
            let (text, unwritten) = choices.written();
            prop_assert!(unwritten.is_empty());
            let (read, passed) = Choices::read(&text);
            prop_assert!(passed.is_empty());
            prop_assert_eq!(read, choices);
        }

        /// Verifies: REQ-MEDIAPOLICY-10. Technique: property, any text. Oracle:
        /// invariant, no panic and every line a choice or said.
        /// Any text is read without a panic, every line a choice or said.
        #[test]
        fn any_text_is_read_or_said(text in "[a-z\t\n -]{0,200}") {
            let (read, passed) = Choices::read(&text);
            let rows = text.lines().filter(|line| !line.trim().is_empty() && !line.starts_with('#')).count();
            let kept = read.profiles.len() + read.routes.len() + read.volumes.len()
                + read.streams.len() + read.defaults.len();
            prop_assert!(kept + passed.len() <= rows);
        }
    }
}

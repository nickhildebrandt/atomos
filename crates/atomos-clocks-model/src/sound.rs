// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-sound-model.vala`, `data/ui/sound-chooser.ui`; ported to
//! Rust, a sound named by its word rather than a file's URI.
//!
//! The sounds an alarm rings with: `Alarm.SoundModel` of
//! `src/alarm-sound-model.vala:22-124` and the silent choice of
//! `data/ui/sound-chooser.ui:14-21`.
//!
//! Upstream stored an alarm's sound as a file's URI, which a sound moved by
//! a new version no longer matched (issue 449). A sound is named here by
//! its word -- `toys`, `beep-beep`, `silent` -- which the settings store
//! (the porting specification, section 9, F16); its file is the program's.

use atomos_gettext::Message;

use crate::text::{
    BEEP_BEEP, BIRD, BONFIRE, BOUDOIR, BOUNCING, CAUTIOUS_STEPS, CHIRPING, CLASS_ACT,
    CROSSING_BELL, DAYDREAMING, DIGITONE, ENCHANTING, GLASS_BELL, GUITAR, JOLLY, MYSTERY,
    PING_PING, SCHOOL_BELL, SILENT, SONAR, SPARKLING, TINGLING, TOYS,
};

/// The sound a timer rings with when it ends (`data/sounds/complete.oga`).
pub const TIMER_SOUND: &str = "complete.oga";

/// An alarm's sound: one of upstream's 22, or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Sound {
    /// No sound: the alarm shows itself alone.
    Silent,
    /// `beep-beep`, the alarm sound before upstream 50.
    BeepBeep,
    /// `bird`.
    Bird,
    /// `bonfire`.
    Bonfire,
    /// `boudoir`.
    Boudoir,
    /// `bouncing`.
    Bouncing,
    /// `cautious-steps`.
    CautiousSteps,
    /// `chirping`.
    Chirping,
    /// `class-act`.
    ClassAct,
    /// `crossing-bell`.
    CrossingBell,
    /// `daydreaming`.
    Daydreaming,
    /// `digitone`.
    Digitone,
    /// `enchanting`.
    Enchanting,
    /// `glass-bell`.
    GlassBell,
    /// `guitar`.
    Guitar,
    /// `jolly`.
    Jolly,
    /// `mystery`.
    Mystery,
    /// `ping-ping`.
    PingPing,
    /// `school-bell`.
    SchoolBell,
    /// `sonar`.
    Sonar,
    /// `sparkling`.
    Sparkling,
    /// `tingling`.
    Tingling,
    /// `toys`, a new alarm's sound (`build_default_file`).
    #[default]
    Toys,
}

/// A sound's word, its file and its label, in the order of [`Sound::ALL`].
const ENTRIES: [(Sound, &str, Option<&str>, Message); 23] = [
    (Sound::Silent, "silent", None, SILENT),
    (
        Sound::BeepBeep,
        "beep-beep",
        Some("beep-beep.oga"),
        BEEP_BEEP,
    ),
    (Sound::Bird, "bird", Some("bird.oga"), BIRD),
    (Sound::Bonfire, "bonfire", Some("bonfire.oga"), BONFIRE),
    (Sound::Boudoir, "boudoir", Some("boudoir.oga"), BOUDOIR),
    (Sound::Bouncing, "bouncing", Some("bouncing.oga"), BOUNCING),
    (
        Sound::CautiousSteps,
        "cautious-steps",
        Some("cautious-steps.oga"),
        CAUTIOUS_STEPS,
    ),
    (Sound::Chirping, "chirping", Some("chirping.oga"), CHIRPING),
    (
        Sound::ClassAct,
        "class-act",
        Some("class-act.oga"),
        CLASS_ACT,
    ),
    (
        Sound::CrossingBell,
        "crossing-bell",
        Some("crossing-bell.oga"),
        CROSSING_BELL,
    ),
    (
        Sound::Daydreaming,
        "daydreaming",
        Some("daydreaming.oga"),
        DAYDREAMING,
    ),
    (Sound::Digitone, "digitone", Some("digitone.oga"), DIGITONE),
    (
        Sound::Enchanting,
        "enchanting",
        Some("enchanting.oga"),
        ENCHANTING,
    ),
    (
        Sound::GlassBell,
        "glass-bell",
        Some("glass-bell.oga"),
        GLASS_BELL,
    ),
    (Sound::Guitar, "guitar", Some("guitar.oga"), GUITAR),
    (Sound::Jolly, "jolly", Some("jolly.oga"), JOLLY),
    (Sound::Mystery, "mystery", Some("mystery.oga"), MYSTERY),
    (
        Sound::PingPing,
        "ping-ping",
        Some("ping-ping.oga"),
        PING_PING,
    ),
    (
        Sound::SchoolBell,
        "school-bell",
        Some("school-bell.oga"),
        SCHOOL_BELL,
    ),
    (Sound::Sonar, "sonar", Some("sonar.oga"), SONAR),
    (
        Sound::Sparkling,
        "sparkling",
        Some("sparkling.oga"),
        SPARKLING,
    ),
    (Sound::Tingling, "tingling", Some("tingling.oga"), TINGLING),
    (Sound::Toys, "toys", Some("toys.oga"), TOYS),
];

impl Sound {
    /// Every sound, silence first, then upstream's in the order of their
    /// English names.
    pub const ALL: [Sound; 23] = [
        Sound::Silent,
        Sound::BeepBeep,
        Sound::Bird,
        Sound::Bonfire,
        Sound::Boudoir,
        Sound::Bouncing,
        Sound::CautiousSteps,
        Sound::Chirping,
        Sound::ClassAct,
        Sound::CrossingBell,
        Sound::Daydreaming,
        Sound::Digitone,
        Sound::Enchanting,
        Sound::GlassBell,
        Sound::Guitar,
        Sound::Jolly,
        Sound::Mystery,
        Sound::PingPing,
        Sound::SchoolBell,
        Sound::Sonar,
        Sound::Sparkling,
        Sound::Tingling,
        Sound::Toys,
    ];

    /// The sound's entry.
    fn entry(self) -> &'static (Sound, &'static str, Option<&'static str>, Message) {
        let index = Self::ALL
            .iter()
            .position(|sound| *sound == self)
            .unwrap_or_default();
        &ENTRIES[index]
    }

    /// The word the settings store the sound by: its file's name without
    /// the extension, `silent` for none.
    #[must_use]
    pub fn word(self) -> &'static str {
        self.entry().1
    }

    /// The sound a word names, if any.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        ENTRIES
            .iter()
            .find(|(_, known, _, _)| *known == word)
            .map(|(sound, _, _, _)| *sound)
    }

    /// The sound's label in the chooser, upstream's message.
    #[must_use]
    pub fn label(self) -> Message {
        self.entry().3
    }

    /// The name of the sound's file among the program's sounds; `None` for
    /// silence.
    #[must_use]
    pub fn file(self) -> Option<&'static str> {
        self.entry().2
    }
}

#[cfg(test)]
mod tests {
    use super::{ENTRIES, Sound, TIMER_SOUND};

    #[test]
    fn every_sound_has_its_word_file_and_label() {
        for (index, sound) in Sound::ALL.into_iter().enumerate() {
            assert_eq!(ENTRIES[index].0, sound, "the table's order is ALL's");
            assert_eq!(Sound::of_word(sound.word()), Some(sound));
            assert_ne!(sound.label().identifier, "");
        }
        assert_eq!(Sound::default(), Sound::Toys);
        assert_eq!(Sound::Toys.file(), Some("toys.oga"));
        assert_eq!(Sound::Silent.file(), None);
        assert_eq!(Sound::BeepBeep.word(), "beep-beep");
        assert_eq!(Sound::PingPing.label().identifier, "Ping Ping");
        assert_eq!(Sound::of_word("Toys"), None, "words are lower case");
        assert_eq!(TIMER_SOUND, "complete.oga");
    }

    #[test]
    fn every_file_is_its_word_as_ogg() {
        for sound in Sound::ALL
            .into_iter()
            .filter(|sound| *sound != Sound::Silent)
        {
            assert_eq!(sound.file(), Some(format!("{}.oga", sound.word()).as_str()));
        }
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! The appearance a window is drawn in, and the resolution of the look's
//! tones and transitions in it: what of the appearance each read, so that a
//! change of the appearance re-resolves only what read the part that
//! changed (the user interface library's design, U19).
//!
//! The appearance is the person's: light or dark, chosen centrally
//! (D-20261224-1421-2), reduced motion, as its key says (the rulebook's
//! R20.10), scroll bars over the content or beside it, and the pointer's
//! size -- GNOME's Accessibility settings for sight and the hand. No app
//! chooses a scheme of its own (no per-app colour scheme: there is no API
//! for one here), and the accent is the look's, fixed when atomos is built
//! (D-20261223-0742): it is no part of the appearance. The appearance
//! reaches an app through its application layer; this crate only defines
//! it and resolves by it.

use crate::colour::{Colour, Tone};
use crate::look;
use crate::transition::{Timing, Transition};

/// Light or dark: libadwaita's two colour schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// The light scheme, libadwaita's default.
    Light,
    /// The dark scheme.
    Dark,
}

/// How scroll bars show: over the content while it scrolls, GNOME's
/// default, or always, beside it -- taking room of its own, so a change
/// lays the window out again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScrollBars {
    /// Over the content, shown while it scrolls.
    Overlay,
    /// Always shown, beside the content.
    Always,
}

/// A part of the appearance a resolution may read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Aspect {
    /// Light or dark.
    Scheme,
    /// Reduced motion.
    Motion,
    /// Scroll bars over the content or beside it.
    ScrollBars,
    /// The pointer's size.
    Cursor,
}

impl Aspect {
    /// The aspect's bit in a set of aspects.
    const fn bit(self) -> u8 {
        match self {
            Self::Scheme => 1,
            Self::Motion => 2,
            Self::ScrollBars => 4,
            Self::Cursor => 8,
        }
    }
}

/// A set of [`Aspect`]s: what a resolution read, or what a change of the
/// appearance changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Aspects(u8);

impl Aspects {
    /// No aspect.
    pub const NONE: Self = Self(0);

    /// The set of `aspect` alone.
    #[must_use]
    pub const fn of(aspect: Aspect) -> Self {
        Self(aspect.bit())
    }

    /// This set and `other` together.
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether `aspect` is in the set.
    #[must_use]
    pub const fn contains(self, aspect: Aspect) -> bool {
        self.0 & aspect.bit() != 0
    }

    /// Whether this set and `other` have an aspect in common: whether
    /// what read this set is to be resolved again after a change of
    /// `other`.
    #[must_use]
    pub const fn meets(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Whether the set holds no aspect.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// The appearance a window is drawn in: the person's scheme, whether they
/// asked for reduced motion, how scroll bars show, and the pointer's size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Appearance {
    /// Light or dark.
    pub scheme: Scheme,
    /// Whether the person asked for reduced motion: a transition then
    /// lies at its end at once (R20.10).
    pub reduced_motion: bool,
    /// How scroll bars show.
    pub scroll_bars: ScrollBars,
    /// The pointer's size over the window, in logical pixels.
    pub cursor_size: u32,
}

impl Appearance {
    /// GNOME's and libadwaita's default: the light scheme, with motion,
    /// scroll bars over the content, a pointer of 24 logical pixels.
    pub const DEFAULT: Self = Self {
        scheme: Scheme::Light,
        reduced_motion: false,
        scroll_bars: ScrollBars::Overlay,
        cursor_size: 24,
    };

    /// What changed from this appearance to `other`: the aspects whose
    /// readers are to be resolved again.
    #[must_use]
    pub fn changed(self, other: Self) -> Aspects {
        let mut changed = Aspects::NONE;
        if self.scheme != other.scheme {
            changed = changed.with(Aspects::of(Aspect::Scheme));
        }
        if self.reduced_motion != other.reduced_motion {
            changed = changed.with(Aspects::of(Aspect::Motion));
        }
        if self.scroll_bars != other.scroll_bars {
            changed = changed.with(Aspects::of(Aspect::ScrollBars));
        }
        if self.cursor_size != other.cursor_size {
            changed = changed.with(Aspects::of(Aspect::Cursor));
        }
        changed
    }
}

impl Default for Appearance {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The resolution of tones and transitions in an appearance, recording
/// what of it each resolution read. Where a fragment is recorded, its
/// tones are resolved
/// by one resolver; the aspects it read ([`Self::read`]) are kept beside
/// the fragment, and a change of the appearance records again only the
/// fragments whose aspects meet what changed ([`Aspects::meets`]).
#[derive(Debug, Clone)]
pub struct Resolver {
    appearance: Appearance,
    read: Aspects,
}

impl Resolver {
    /// A resolver in `appearance` that has read nothing yet.
    #[must_use]
    pub const fn new(appearance: Appearance) -> Self {
        Self {
            appearance,
            read: Aspects::NONE,
        }
    }

    /// The colour of `tone` in the appearance's scheme, recording what of
    /// the appearance it read.
    pub fn tone(&mut self, tone: Tone) -> Colour {
        self.read = self.read.with(tone.reads());
        look::tone(tone, self.appearance.scheme)
    }

    /// The timing of `transition` under the appearance's motion,
    /// recording that it read the motion.
    pub fn transition(&mut self, transition: Transition) -> Timing {
        self.read = self.read.with(Aspects::of(Aspect::Motion));
        look::transition(transition, self.appearance.reduced_motion)
    }

    /// How scroll bars show, recording that it read them.
    pub fn scroll_bars(&mut self) -> ScrollBars {
        self.read = self.read.with(Aspects::of(Aspect::ScrollBars));
        self.appearance.scroll_bars
    }

    /// The pointer's size, recording that it read it.
    pub fn cursor_size(&mut self) -> u32 {
        self.read = self.read.with(Aspects::of(Aspect::Cursor));
        self.appearance.cursor_size
    }

    /// What of the appearance the resolutions so far read.
    #[must_use]
    pub const fn read(&self) -> Aspects {
        self.read
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_palette::Accent;
    use proptest::prelude::*;

    use super::{Appearance, Aspect, Aspects, Resolver, Scheme, ScrollBars};
    use crate::{Colour, Timing, Tone, Transition};

    /// What a fragment may resolve: a tone, a transition, the scroll bars
    /// or the pointer's size.
    #[derive(Debug, Clone, Copy)]
    enum Token {
        Tone(Tone),
        Transition(Transition),
        ScrollBars,
        Cursor,
    }

    /// What a token resolves to.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Resolved {
        Colour(Colour),
        Timing(Timing),
        ScrollBars(ScrollBars),
        Size(u32),
    }

    /// `token` resolved by `resolver`.
    fn resolved(resolver: &mut Resolver, token: Token) -> Resolved {
        match token {
            Token::Tone(tone) => Resolved::Colour(resolver.tone(tone)),
            Token::Transition(transition) => Resolved::Timing(resolver.transition(transition)),
            Token::ScrollBars => Resolved::ScrollBars(resolver.scroll_bars()),
            Token::Cursor => Resolved::Size(resolver.cursor_size()),
        }
    }

    /// Every tone, the nine accents' among them.
    fn tones() -> Vec<Tone> {
        let mut tones = vec![
            Tone::AccentBackground,
            Tone::AccentForeground,
            Tone::Accent,
            Tone::DestructiveBackground,
            Tone::DestructiveForeground,
            Tone::Destructive,
            Tone::SuccessBackground,
            Tone::SuccessForeground,
            Tone::Success,
            Tone::WarningBackground,
            Tone::WarningForeground,
            Tone::Warning,
            Tone::ErrorBackground,
            Tone::ErrorForeground,
            Tone::Error,
            Tone::WindowBackground,
            Tone::WindowForeground,
            Tone::ViewBackground,
            Tone::ViewForeground,
            Tone::HeaderBarBackground,
            Tone::HeaderBarForeground,
            Tone::HeaderBarBorder,
            Tone::HeaderBarBackdrop,
            Tone::HeaderBarShade,
            Tone::HeaderBarDarkerShade,
            Tone::SidebarBackground,
            Tone::SidebarForeground,
            Tone::SidebarBackdrop,
            Tone::SidebarBorder,
            Tone::SidebarShade,
            Tone::SecondarySidebarBackground,
            Tone::SecondarySidebarForeground,
            Tone::SecondarySidebarBackdrop,
            Tone::SecondarySidebarBorder,
            Tone::SecondarySidebarShade,
            Tone::CardBackground,
            Tone::CardForeground,
            Tone::CardShade,
            Tone::DialogBackground,
            Tone::DialogForeground,
            Tone::PopoverBackground,
            Tone::PopoverForeground,
            Tone::PopoverShade,
            Tone::ThumbnailBackground,
            Tone::ThumbnailForeground,
            Tone::Shade,
            Tone::ScrollbarOutline,
            Tone::ActiveToggleBackground,
            Tone::ActiveToggleForeground,
            Tone::OverviewBackground,
            Tone::OverviewForeground,
            Tone::Banner,
        ];
        for accent in Accent::ALL {
            tones.push(Tone::AccentBackgroundOf(accent));
            tones.push(Tone::AccentOf(accent));
        }
        tones
    }

    fn appearances() -> impl Strategy<Value = Appearance> {
        (any::<bool>(), any::<bool>(), any::<bool>(), 24_u32..26).prop_map(
            |(dark, reduced_motion, always, cursor_size)| Appearance {
                scheme: if dark { Scheme::Dark } else { Scheme::Light },
                reduced_motion,
                scroll_bars: if always {
                    ScrollBars::Always
                } else {
                    ScrollBars::Overlay
                },
                cursor_size,
            },
        )
    }

    /// A reader: what a recorded fragment resolved, any few tones and
    /// transitions.
    fn readers() -> impl Strategy<Value = Vec<Vec<Token>>> {
        let mut tokens: Vec<Token> = tones().into_iter().map(Token::Tone).collect();
        tokens.extend([Transition::Fade, Transition::Move].map(Token::Transition));
        tokens.extend([Token::ScrollBars, Token::Cursor]);
        proptest::collection::vec(
            proptest::collection::vec(proptest::sample::select(tokens), 0..6),
            0..24,
        )
    }

    /// Verifies: M22.505, R20.10. Technique: exhaustive. Oracle:
    /// specification (each aspect changes alone, both together, neither).
    #[test]
    fn a_change_of_the_appearance_is_the_aspects_that_differ() {
        let dark = Appearance {
            scheme: Scheme::Dark,
            ..Appearance::DEFAULT
        };
        let reduced = Appearance {
            reduced_motion: true,
            ..Appearance::DEFAULT
        };
        let both = Appearance {
            scheme: Scheme::Dark,
            reduced_motion: true,
            ..Appearance::DEFAULT
        };
        let always = Appearance {
            scroll_bars: ScrollBars::Always,
            ..Appearance::DEFAULT
        };
        let larger = Appearance {
            cursor_size: 48,
            ..Appearance::DEFAULT
        };
        assert_eq!(Appearance::default(), Appearance::DEFAULT);
        assert!(Appearance::DEFAULT.changed(Appearance::DEFAULT).is_empty());
        assert_eq!(
            Appearance::DEFAULT.changed(dark),
            Aspects::of(Aspect::Scheme)
        );
        assert_eq!(
            Appearance::DEFAULT.changed(reduced),
            Aspects::of(Aspect::Motion)
        );
        assert_eq!(
            Appearance::DEFAULT.changed(always),
            Aspects::of(Aspect::ScrollBars)
        );
        assert_eq!(
            Appearance::DEFAULT.changed(larger),
            Aspects::of(Aspect::Cursor)
        );
        assert!(!Aspects::of(Aspect::ScrollBars).meets(Aspects::of(Aspect::Cursor)));
        let changed = Appearance::DEFAULT.changed(both);
        assert!(changed.contains(Aspect::Scheme) && changed.contains(Aspect::Motion));
        assert!(!Aspects::of(Aspect::Scheme).meets(Aspects::of(Aspect::Motion)));
        assert!(changed.meets(Aspects::of(Aspect::Motion)));
        assert!(!Aspects::NONE.meets(changed));
    }

    /// Verifies: R20.10. Technique: exhaustive. Oracle: invariant (a tone
    /// reads the scheme exactly where its two colours differ; none reads
    /// reduced motion).
    #[test]
    fn a_tone_reads_the_scheme_exactly_where_its_colours_differ() {
        let mut light_and_dark = 0;
        for tone in tones() {
            let mut light = Resolver::new(Appearance::DEFAULT);
            let mut dark = Resolver::new(Appearance {
                scheme: Scheme::Dark,
                reduced_motion: true,
                ..Appearance::DEFAULT
            });
            let differ = light.tone(tone) != dark.tone(tone);
            assert_eq!(tone.reads().contains(Aspect::Scheme), differ, "{tone:?}");
            assert!(!tone.reads().contains(Aspect::Motion), "{tone:?}");
            assert_eq!(light.read(), tone.reads());
            light_and_dark += usize::from(differ);
        }
        // The window's colours differ, the accent's own do not.
        assert!(Tone::WindowBackground.reads().contains(Aspect::Scheme));
        assert!(Tone::AccentBackground.reads().is_empty());
        assert!(light_and_dark > 0);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: M22.505, R20.10. Technique: property. Oracle:
        /// relation (a change of the appearance -- the scheme, reduced
        /// motion, the scroll bars, the pointer's size, or several -- marks
        /// a reader exactly where one of the colours, timings, scroll bars
        /// or sizes it resolved is another in the new appearance: every
        /// reader whose values changed, and only those).
        #[test]
        fn a_change_of_the_appearance_marks_only_the_readers_of_what_changed(
            readers in readers(),
            before in appearances(),
            after in appearances(),
        ) {
            let changed = before.changed(after);
            let mut marked = BTreeSet::new();
            let mut differing = BTreeSet::new();
            for (index, tokens) in readers.iter().enumerate() {
                let mut old = Resolver::new(before);
                let mut new = Resolver::new(after);
                let mut differs = false;
                for token in tokens {
                    differs |= resolved(&mut old, *token) != resolved(&mut new, *token);
                }
                if old.read().meets(changed) {
                    marked.insert(index);
                }
                if differs {
                    differing.insert(index);
                }
            }
            prop_assert_eq!(marked, differing);
        }
    }
}

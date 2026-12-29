// SPDX-License-Identifier: Apache-2.0

//! The look: the one symbol, the few colours, and how a time, a size and a
//! line are written.
//!
//! Every line any command shows is put together here, so that two commands
//! cannot write a duration two ways. Colour is a second carrier and never the
//! only one: a finished step has its check mark, a failed one says "failed",
//! a warning says "warning" -- in a log file, on a terminal that takes no
//! colour, and with `NO_COLOR` set, the words are all still there.

use std::time::Duration;

/// The one symbol a step carries: it finished. Not an emoji -- a character
/// every terminal font has.
pub(crate) const CHECK: &str = "\u{2713}";

/// The mark of what did not hold.
pub(crate) const CROSS: &str = "\u{2717}";

/// The activity indicator of a running step, frame by frame.
pub(crate) const SPINNER: &[&str] = &[
    "\u{280b}", "\u{2819}", "\u{2839}", "\u{2838}", "\u{283c}", "\u{2834}", "\u{2826}", "\u{2827}",
    "\u{2807}", "\u{280f}",
];

/// How wide a line is when nothing says: a log file, a pipe. Wide enough for
/// a digest and its label on one line, which is what a script looks for. On
/// a terminal a line is as wide as the terminal, whatever that is.
pub(crate) const PLAIN_WIDTH: usize = 100;

/// The narrowest a terminal is taken to be: a step's place, a short name and
/// its time, which a narrower one cuts anyway.
pub(crate) const NARROWEST: usize = 40;

/// What a running step is doing now, under it: the line's start.
pub(crate) const ACTIVITY: &str = "\u{2570}\u{2500}";

/// Whether colour is used, and the styles when it is: what a line is
/// coloured by, the same for every tool. Coloured only where atomos's one
/// colour policy says so ([`crate::answer_look`]); plain wherever asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Look {
    colour: bool,
}

impl Look {
    /// With colour or without.
    pub(crate) fn new(colour: bool) -> Self {
        Self { colour }
    }

    /// Without colour: what a log file and a test read.
    #[must_use]
    pub const fn plain() -> Self {
        Self { colour: false }
    }

    /// `text` in the terminal's own colours: its select graphic rendition,
    /// `parameters` and then all of it reset (ECMA-48).
    fn styled(self, parameters: &str, text: &str) -> String {
        if self.colour {
            format!("\u{1b}[{parameters}m{text}\u{1b}[0m")
        } else {
            text.to_owned()
        }
    }

    /// Finished: green.
    #[must_use]
    pub fn good(self, text: &str) -> String {
        self.styled("32", text)
    }

    /// Failed: red, and bold.
    #[must_use]
    pub fn bad(self, text: &str) -> String {
        self.styled("1;31", text)
    }

    /// Something to know: yellow, and bold.
    #[must_use]
    pub fn warn(self, text: &str) -> String {
        self.styled("1;33", text)
    }

    /// What frames, counts and times: dim.
    pub(crate) fn dim(self, text: &str) -> String {
        self.styled("2", text)
    }

    /// A title: bold.
    pub(crate) fn strong(self, text: &str) -> String {
        self.styled("1", text)
    }

    /// The activity indicator of a running step: cyan.
    pub(crate) fn turning(self, text: &str) -> String {
        self.styled("36", text)
    }

    /// A step's place on the route, `[ 9/41]`, dim; `[9]` while the length of
    /// the route is not known yet.
    pub(crate) fn place(self, index: usize, total: Option<usize>) -> String {
        let place = match total {
            Some(total) => {
                let width = total.to_string().len();
                format!("[{:>width$}/{total}]", index + 1)
            }
            None => format!("[{}]", index + 1),
        };
        self.dim(&place)
    }
}

/// What [`duration`] writes after a number of seconds.
const SECONDS: &str = " s";

/// What [`duration`] writes between its minutes and its seconds.
const MINUTES: &str = " min ";

/// A duration as a person reads it: `0.4 s`, `42.3 s`, `3 min 07 s`.
#[must_use]
pub fn duration(took: Duration) -> String {
    let seconds = took.as_secs_f64();
    if seconds < 60.0 {
        return format!("{seconds:.1}{SECONDS}");
    }
    let whole = took.as_secs();
    format!("{}{MINUTES}{:02}{SECONDS}", whole / 60, whole % 60)
}

/// How many bytes of the start of `text` are a duration as [`duration`]
/// writes one -- `0.4 s`, `3 min 07 s`, white space and all --, none where
/// what starts it is none: what a transcript's one field stands for where
/// a time stands (`atomos_testkit::transcript`), so that a step of a minute
/// reads as one of a second. Read through [`duration`] itself: the number
/// it starts with is taken as a duration, written again, and holds only
/// where it is written so.
#[must_use]
pub fn duration_at(text: &str) -> Option<usize> {
    let digits = |text: &str| {
        text.find(|character: char| !character.is_ascii_digit())
            .unwrap_or(text.len())
    };
    let whole = digits(text);
    let number: u64 = text.get(..whole)?.parse().ok()?;
    let after = &text[whole..];
    let took = if let Some(tenths) = after.strip_prefix('.') {
        let tenth: u64 = tenths.get(..1)?.parse().ok()?;
        // A tenth of a millisecond below the time written, which `{:.1}`
        // writes as it: `60.0 s` is written of 59.96 s, never of 60 s.
        let millis = number.checked_mul(1000)?.checked_add(tenth * 100)?;
        Duration::from_millis(millis).saturating_sub(Duration::from_micros(100))
    } else {
        let seconds: u64 = after.strip_prefix(MINUTES)?.get(..2)?.parse().ok()?;
        Duration::from_secs(number.checked_mul(60)?.checked_add(seconds)?)
    };
    let written = duration(took);
    text.starts_with(&written).then_some(written.len())
}

/// A span of time as a person reads it at a glance, in its largest unit and
/// the one below: `0.4 ms`, `250 ms`, `42 s`, `12 min`, `3 h 12 min`,
/// `21 d 4 h` -- an age, a clock's offset, a certificate's days. A step's
/// own time, which runs to the tenth of a second, is [`duration`]'s.
#[must_use]
pub fn span(took: Duration) -> String {
    const MINUTE: u64 = 60;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;
    let seconds = took.as_secs();
    if seconds == 0 {
        let micros = took.as_micros();
        if micros < 10_000 {
            // In tenths of a millisecond, rounded, and in integers.
            let tenths = (micros + 50) / 100;
            return format!("{}.{} ms", tenths / 10, tenths % 10);
        }
        return format!("{} ms", took.as_millis());
    }
    let (larger, unit, smaller, small) = if seconds < MINUTE {
        return format!("{seconds} s");
    } else if seconds < HOUR {
        return format!("{} min", seconds / MINUTE);
    } else if seconds < DAY {
        (seconds / HOUR, "h", seconds % HOUR / MINUTE, "min")
    } else {
        (seconds / DAY, "d", seconds % DAY / HOUR, "h")
    };
    if smaller == 0 {
        format!("{larger} {unit}")
    } else {
        format!("{larger} {unit} {smaller} {small}")
    }
}

/// A size in bytes as a person reads it: `512 B`, `93.7 MiB`, `1.2 GiB`.
#[must_use]
pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    // In tenths of the unit, rounded, and in integers: no float to lose a
    // digit a reader sees.
    let mut unit = 0;
    let mut divisor: u128 = 1024;
    while u128::from(bytes) >= divisor * 1024 && unit + 1 < UNITS.len() {
        divisor *= 1024;
        unit += 1;
    }
    let tenths = (u128::from(bytes) * 10 + divisor / 2) / divisor;
    format!("{}.{} {}", tenths / 10, tenths % 10, UNITS[unit])
}

/// How wide a text is on a terminal, its own colour codes not counted.
///
/// A text here is escaped already, and the escape sequences in it are the
/// display's own: `ESC [`, its parameters and its final character, or ESC
/// and one character, none of it drawn. The rest is measured by the one
/// width table (`atomos_terminal_text::width`) as one text, as the terminal
/// draws it -- a variation selector after a colour code still widens the
/// emoji before it -- which never measures a text narrower than a terminal
/// draws it, so that a line drawn to fit is never wrapped.
pub(crate) fn width(text: &str) -> usize {
    let mut drawn = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('\u{1b}') {
        drawn.push_str(&rest[..at]);
        let mut sequence = rest[at + 1..].chars();
        rest = match sequence.next() {
            Some('[') => {
                let inside = sequence.as_str();
                inside
                    .find(|character| ('\u{40}'..='\u{7e}').contains(&character))
                    .map_or("", |end| &inside[end + 1..])
            }
            _ => sequence.as_str(),
        };
    }
    drawn.push_str(rest);
    atomos_terminal_text::width(&drawn)
}

/// `text` cut to at most `width` columns, with `\u{2026}` where it was cut.
/// Plain text: colour is put on afterwards.
pub(crate) fn cut(text: &str, width: usize) -> String {
    if self::width(text) <= width {
        return text.to_owned();
    }
    let mut out = String::new();
    let mut used = 0;
    for (character, next) in atomos_terminal_text::advances(text) {
        if used + next + 1 > width {
            break;
        }
        used += next;
        out.push(character);
    }
    if width > 0 {
        out.push('\u{2026}');
    }
    out
}

/// A line with `left` at its start and `right` at its end, `width` wide; when
/// both do not fit, one space between them rather than a line cut short.
pub(crate) fn spread(left: &str, right: &str, width: usize) -> String {
    let used = self::width(left) + self::width(right);
    let gap = width.saturating_sub(used).max(1);
    format!("{left}{}{right}", " ".repeat(gap))
}

/// A text broken into lines of at most `width` columns, at its spaces and
/// never inside a word. A word wider than a line -- a path, a digest, a name
/// -- is a line of its own, whole, and runs past `width`: a value cut in two
/// is one nobody can copy or search for (decision 0028, 2026-12-13).
pub(crate) fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let mut line = String::new();
        for word in paragraph.split(' ') {
            if !line.is_empty() && self::width(&line) + 1 + self::width(word) > width {
                lines.push(std::mem::take(&mut line));
            } else if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        lines.push(line);
    }
    lines
}

/// How wide the widest word of `text` is: the narrowest a column can be that
/// shows it without cutting one.
pub(crate) fn widest_word(text: &str) -> usize {
    text.split([' ', '\n']).map(width).max().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{Look, cut, duration, duration_at, size, span, spread, widest_word, width, wrap};

    #[test]
    fn a_duration_reads_as_seconds_and_then_as_minutes() {
        assert_eq!(duration(Duration::from_millis(40)), "0.0 s");
        assert_eq!(duration(Duration::from_millis(4_250)), "4.2 s");
        assert_eq!(duration(Duration::from_millis(59_940)), "59.9 s");
        assert_eq!(duration(Duration::from_millis(59_960)), "60.0 s");
        assert_eq!(duration(Duration::from_secs(187)), "3 min 07 s");
    }

    /// Verifies: REQ-DOCS-272. Technique: partition. Oracle: specification.
    ///
    /// A duration is read where it is written as [`duration`] writes one,
    /// to its unit and no further; anything else written like one is none.
    #[test]
    fn a_duration_is_read_as_it_is_written_and_nothing_else_is() {
        for (text, read) in [
            ("0.4 s", Some(5)),
            ("0.4 s and on", Some(5)),
            ("60.0 s", Some(6)),
            ("3 min 07 s", Some(10)),
            ("75 min 00 s cached", Some(11)),
            ("0.4", None),
            ("0.45 s", None),
            ("75.0 s", None),
            (".4 s", None),
            ("3 min 7 s", None),
            ("3 min 60 s", None),
            ("03 min 07 s", None),
            ("3 min", None),
            ("3 s", None),
            ("s", None),
            ("", None),
            ("99999999999999999999 min 00 s", None),
        ] {
            assert_eq!(duration_at(text), read, "{text:?}");
        }
    }

    /// Verifies: REQ-STATUS-11. Technique: boundary. Oracle: specification.
    ///
    /// Each unit's bounds and the value past them: the tenths of a
    /// millisecond up to ten, whole milliseconds, seconds, minutes, hours
    /// with their minutes and days with their hours, the smaller unit left
    /// out where it is nought.
    #[test]
    fn a_span_reads_in_its_largest_unit_and_the_one_below() {
        let cases = [
            (Duration::ZERO, "0.0 ms"),
            (Duration::from_micros(449), "0.4 ms"),
            (Duration::from_micros(9_949), "9.9 ms"),
            (Duration::from_micros(9_950), "10.0 ms"),
            (Duration::from_millis(10), "10 ms"),
            (Duration::from_millis(999), "999 ms"),
            (Duration::from_secs(1), "1 s"),
            (Duration::from_secs(59), "59 s"),
            (Duration::from_mins(1), "1 min"),
            (Duration::from_secs(3_599), "59 min"),
            (Duration::from_hours(1), "1 h"),
            (Duration::from_secs(3 * 3_600 + 12 * 60 + 5), "3 h 12 min"),
            (Duration::from_secs(86_399), "23 h 59 min"),
            (Duration::from_hours(24), "1 d"),
            (Duration::from_hours(21 * 24 + 4), "21 d 4 h"),
        ];
        for (took, said) in cases {
            assert_eq!(span(took), said, "{took:?}");
        }
    }

    #[test]
    fn a_size_reads_in_the_unit_that_fits() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(1023), "1023 B");
        assert_eq!(size(1024), "1.0 KiB");
        assert_eq!(size(98_252_800), "93.7 MiB");
        assert_eq!(size(3 << 30), "3.0 GiB");
        assert_eq!(size(u64::MAX), "16384.0 PiB");
    }

    #[test]
    fn a_place_says_where_on_the_route() {
        let look = Look::new(false);
        assert_eq!(look.place(8, Some(41)), "[ 9/41]");
        assert_eq!(look.place(0, Some(5)), "[1/5]");
        assert_eq!(look.place(2, None), "[3]");
    }

    #[test]
    fn colour_is_there_only_when_asked_for() {
        assert_eq!(Look::plain(), Look::new(false));
        let plain = Look::plain();
        let coloured = Look::new(true);
        for (plain, coloured) in [
            (plain.good("x"), coloured.good("x")),
            (plain.bad("x"), coloured.bad("x")),
            (plain.warn("x"), coloured.warn("x")),
            (plain.dim("x"), coloured.dim("x")),
            (plain.strong("x"), coloured.strong("x")),
        ] {
            assert_eq!(plain, "x");
            assert!(coloured.contains('\u{1b}') && coloured.contains('x'));
        }
    }

    /// Verifies: REQ-OUT-4. Technique: partition (plain text, colour, box
    /// drawing, combining marks, wide characters, emoji, escapes of one
    /// character and at the end, a colour code inside an emoji sequence).
    /// Oracle: specification (the columns a terminal draws).
    #[test]
    fn a_text_is_as_wide_as_the_terminal_draws_it() {
        assert_eq!(width("plain"), 5);
        assert_eq!(
            width(&Look::new(true).bad("failed")),
            6,
            "colour is no column"
        );
        assert_eq!(width("\u{2713} [1/5] \u{2570}\u{2500}"), 10);
        assert_eq!(width("e\u{301}t\u{e9}"), 3, "a combining mark takes none");
        assert_eq!(width("\u{65e5}\u{672c}"), 4, "two wide characters");
        assert_eq!(width("\u{1f4e6} box"), 6, "an emoji takes two");
        assert_eq!(
            width("\u{1b}7done"),
            4,
            "a two-character escape draws nothing"
        );
        assert_eq!(width("end\u{1b}"), 3, "nor does an escape the text ends in");
        assert_eq!(
            width("\u{2764}\u{1b}[0m\u{fe0f}"),
            2,
            "a variation selector after a colour code widens the emoji before it"
        );
    }

    #[test]
    fn a_cut_text_ends_where_it_was_cut() {
        assert_eq!(cut("short", 10), "short");
        assert_eq!(cut("a longer name", 6), "a lon\u{2026}");
        assert_eq!(
            width(&cut("\u{65e5}\u{672c}\u{8a9e}", 4)),
            3,
            "a wide one not split"
        );
        assert_eq!(cut("abc", 0), "");
    }

    #[test]
    fn a_spread_line_keeps_both_ends() {
        assert_eq!(spread("ab", "cd", 8), "ab    cd");
        assert_eq!(spread("abcdef", "gh", 4), "abcdef gh", "never cut short");
    }

    #[test]
    fn text_wraps_at_spaces_and_a_word_too_long_stands_whole_on_its_own_line() {
        assert_eq!(wrap("the quick brown fox", 9), ["the quick", "brown fox"]);
        assert_eq!(wrap("abcdefghij", 4), ["abcdefghij"], "never cut");
        assert_eq!(
            wrap("in /var/tmp/a-long-path/image.raw now", 12),
            ["in", "/var/tmp/a-long-path/image.raw", "now"],
            "a path wider than the line on a line of its own"
        );
        assert_eq!(wrap("one\ntwo", 10), ["one", "two"]);
        assert_eq!(wrap("", 10), [""]);
        assert_eq!(wrap("a b", 0), ["a", "b"], "a width of nothing is one");
        assert_eq!(wrap("a  b", 10), ["a  b"], "two spaces kept where it fits");
    }

    #[test]
    fn the_widest_word_is_measured_across_lines() {
        assert_eq!(widest_word("a /long/path b"), 10);
        assert_eq!(widest_word("short\nlongest"), 7);
        assert_eq!(widest_word(""), 0);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DOCS-272. Technique: property. Oracle: round trip.
        ///
        /// Every duration [`duration`] writes, below a minute, above it and
        /// above an hour, is read whole, and with words after it.
        #[test]
        fn every_duration_written_is_read_whole(millis in 0_u64..30_000_000) {
            let written = duration(Duration::from_millis(millis));
            prop_assert_eq!(duration_at(&written), Some(written.len()));
            let followed = format!("{written} cached");
            prop_assert_eq!(duration_at(&followed), Some(written.len()));
        }

        /// Whatever the width, every word comes back whole and in its place:
        /// the lines, joined by the spaces the breaks took, are the text; and
        /// a line wider than the width is one word that is.
        #[test]
        fn wrapping_never_cuts_a_word(
            words in proptest::collection::vec("[a-z/.:-]{1,30}", 0..20),
            width in 0_usize..40,
        ) {
            let text = words.join(" ");
            let lines = wrap(&text, width);
            prop_assert_eq!(lines.join(" "), text);
            for line in &lines {
                prop_assert!(
                    super::width(line) <= width.max(1) || !line.contains(' '),
                    "{:?} at {}", line, width
                );
            }
        }
    }
}

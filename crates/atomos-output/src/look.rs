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

use console::Style;

/// The one symbol a step carries: it finished. Not an emoji -- a character
/// every terminal font has.
pub(crate) const CHECK: &str = "\u{2713}";

/// The activity indicator of a running step.
pub(crate) const SPINNER: &[&str] = &[
    "\u{280b}", "\u{2819}", "\u{2839}", "\u{2838}", "\u{283c}", "\u{2834}", "\u{2826}", "\u{2827}",
    "\u{2807}", "\u{280f}", " ",
];

/// The bar: done, the edge of done, still to come.
pub(crate) const BAR: &str = "\u{2501}\u{2578}\u{2500}";

/// How wide a line is when nothing says: a log file, a pipe. Wide enough for
/// a digest and its label on one line, which is what a script looks for. On
/// a terminal a line is as wide as the terminal, whatever that is.
pub(crate) const PLAIN_WIDTH: usize = 100;

/// The narrowest a terminal is taken to be: a step's place, a short name and
/// its time, which a narrower one cuts anyway.
pub(crate) const NARROWEST: usize = 40;

/// What a running step is doing now, under it: the line's start.
pub(crate) const ACTIVITY: &str = "\u{2570}\u{2500}";

/// Whether colour is used, and the styles when it is.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Look {
    colour: bool,
}

impl Look {
    /// With colour or without.
    pub(crate) fn new(colour: bool) -> Self {
        Self { colour }
    }

    /// Whether colour is used: an indicatif template is told separately.
    pub(crate) fn colour(self) -> bool {
        self.colour
    }

    fn styled(self, style: Style, text: &str) -> String {
        style.force_styling(self.colour).apply_to(text).to_string()
    }

    /// Finished: green.
    pub(crate) fn good(self, text: &str) -> String {
        self.styled(Style::new().green(), text)
    }

    /// Failed: red, and bold.
    pub(crate) fn bad(self, text: &str) -> String {
        self.styled(Style::new().red().bold(), text)
    }

    /// Something to know: yellow, and bold.
    pub(crate) fn warn(self, text: &str) -> String {
        self.styled(Style::new().yellow().bold(), text)
    }

    /// What frames, counts and times: dim.
    pub(crate) fn dim(self, text: &str) -> String {
        self.styled(Style::new().dim(), text)
    }

    /// A title: bold.
    pub(crate) fn strong(self, text: &str) -> String {
        self.styled(Style::new().bold(), text)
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

/// A duration as a person reads it: `0.4 s`, `42.3 s`, `3 min 07 s`.
#[must_use]
pub fn duration(took: Duration) -> String {
    let seconds = took.as_secs_f64();
    if seconds < 60.0 {
        return format!("{seconds:.1} s");
    }
    let whole = took.as_secs();
    format!("{} min {:02} s", whole / 60, whole % 60)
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

/// How wide a text is on a terminal, colour codes not counted.
pub(crate) fn width(text: &str) -> usize {
    console::measure_text_width(text)
}

/// A line with `left` at its start and `right` at its end, `width` wide; when
/// both do not fit, one space between them rather than a line cut short.
pub(crate) fn spread(left: &str, right: &str, width: usize) -> String {
    let used = self::width(left) + self::width(right);
    let gap = width.saturating_sub(used).max(1);
    format!("{left}{}{right}", " ".repeat(gap))
}

/// A text broken into lines of at most `width` columns, at spaces where it has
/// them and inside a word where a word is longer than a line.
pub(crate) fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let mut line = String::new();
        for word in paragraph.split(' ') {
            let needed = if line.is_empty() {
                self::width(word)
            } else {
                self::width(&line) + 1 + self::width(word)
            };
            if needed <= width {
                if !line.is_empty() {
                    line.push(' ');
                }
                line.push_str(word);
                continue;
            }
            if !line.is_empty() {
                lines.push(std::mem::take(&mut line));
            }
            // A word longer than a line -- a path, a digest -- is cut where
            // the line ends, and goes on in the next.
            for character in word.chars() {
                let next = self::width(character.encode_utf8(&mut [0; 4]));
                if !line.is_empty() && self::width(&line) + next > width {
                    lines.push(std::mem::take(&mut line));
                }
                line.push(character);
            }
        }
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Look, duration, size, spread, wrap};

    #[test]
    fn a_duration_reads_as_seconds_and_then_as_minutes() {
        assert_eq!(duration(Duration::from_millis(40)), "0.0 s");
        assert_eq!(duration(Duration::from_millis(4_250)), "4.2 s");
        assert_eq!(duration(Duration::from_millis(59_940)), "59.9 s");
        assert_eq!(duration(Duration::from_secs(187)), "3 min 07 s");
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
        let plain = Look::new(false);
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

    #[test]
    fn a_spread_line_keeps_both_ends() {
        assert_eq!(spread("ab", "cd", 8), "ab    cd");
        assert_eq!(spread("abcdef", "gh", 4), "abcdef gh", "never cut short");
    }

    #[test]
    fn text_wraps_at_spaces_and_inside_words_too_long() {
        assert_eq!(wrap("the quick brown fox", 9), ["the quick", "brown fox"]);
        assert_eq!(wrap("abcdefghij", 4), ["abcd", "efgh", "ij"]);
        assert_eq!(wrap("one\ntwo", 10), ["one", "two"]);
        assert_eq!(wrap("", 10), [""]);
        assert_eq!(wrap("a b", 0), ["a", "b"], "a width of nothing is one");
    }
}

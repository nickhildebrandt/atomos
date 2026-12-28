// SPDX-License-Identifier: Apache-2.0

//! The matching itself: glibc 2.41's `internal_fnmatch`
//! (`posix/fnmatch_loop.c`) carried over step for step, for a C locale
//! (no collating rules, so a collating symbol is its one character and a
//! range compares the characters' values) and without `FNM_EXTMATCH`,
//! `FNM_CASEFOLD` and `FNM_LEADING_DIR`, which atomos does not use. Its
//! `'\0'`, the end of a C string, is `None` here.

use crate::Flags;

/// The longest name of a class glibc reads (`CHARCLASS_NAME_MAX`).
const CLASS_NAME_LIMIT: usize = 2048;

/// A text a pattern or a name is: its characters, each found by the place
/// it begins at.
pub(crate) trait Text {
    /// The character that begins at `at` and the place of the next; none
    /// at the end.
    fn at(&self, at: usize) -> Option<(char, usize)>;

    /// The place of the end.
    fn length(&self) -> usize;
}

impl Text for str {
    fn at(&self, at: usize) -> Option<(char, usize)> {
        let character = self.get(at..)?.chars().next()?;
        Some((character, at + character.len_utf8()))
    }

    fn length(&self) -> usize {
        self.len()
    }
}

impl Text for [u8] {
    fn at(&self, at: usize) -> Option<(char, usize)> {
        self.get(at).map(|&byte| (char::from(byte), at + 1))
    }

    fn length(&self) -> usize {
        self.len()
    }
}

/// Where matching goes on after the `*` a part of the pattern ended at:
/// glibc's `struct STRUCT`.
#[derive(Debug, Clone, Copy)]
struct Resumption {
    /// The `*`'s place in the pattern.
    pattern: usize,
    /// The place in the name the part reached.
    name: usize,
    /// Whether a `.` there is a leading one.
    leading_period: bool,
}

/// What a set, `[...]`, came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Set {
    /// It took the name's character; the pattern goes on at this place.
    Taken(usize),
    /// Nothing matches here: the character is not in it, or the set is
    /// malformed in a way glibc answers with no match.
    Refused,
    /// No `]` closes it, so its `[` is the character itself.
    Unclosed,
}

/// A class's name, `[:name:]`, as read.
#[derive(Debug, Clone, Copy)]
enum ClassName {
    /// One of the twelve, which the character is in or not; the set goes
    /// on after the `:]`.
    Known { holds: bool, after: usize },
    /// No class of that name: glibc answers with no match.
    Unknown,
    /// No name at all -- a character other than a lowercase letter before
    /// the `:]` -- so its `[` is a member of the set.
    Absent,
}

/// One match of a name against a pattern, counting its steps.
#[derive(Debug)]
pub(crate) struct Matcher<'a, T: Text + ?Sized> {
    /// The pattern.
    pattern: &'a T,
    /// The name.
    name: &'a T,
    /// How many characters of the pattern have been read and places of the
    /// name tried: what the time a match takes is bounded by, which the
    /// tests hold it to.
    #[cfg(test)]
    steps: usize,
}

impl<'a, T: Text + ?Sized> Matcher<'a, T> {
    /// A match of `name` against `pattern`, not yet made.
    pub(crate) fn new(pattern: &'a T, name: &'a T) -> Self {
        Self {
            pattern,
            name,
            #[cfg(test)]
            steps: 0,
        }
    }

    /// How many characters of the pattern the match has read and places
    /// of the name it has tried so far.
    #[cfg(test)]
    pub(crate) fn steps(&self) -> usize {
        self.steps
    }

    /// One step more: a character of the pattern read, or a place of the
    /// name tried.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "the steps are counted in a test's build alone, which holds a match to its bound"
        )
    )]
    fn step(&mut self) {
        #[cfg(test)]
        {
            self.steps += 1;
        }
    }

    /// Whether the name matches the pattern whole: glibc's `fnmatch`.
    pub(crate) fn matched(&mut self, flags: Flags) -> bool {
        self.part(0, 0, flags.contains(Flags::PERIOD), flags, None)
    }

    /// The pattern's character at `at`.
    fn pattern_at(&self, at: usize) -> Option<char> {
        self.pattern.at(at).map(|(character, _)| character)
    }

    /// The place after the pattern's character at `at`; `at` at the end.
    fn pattern_after(&self, at: usize) -> usize {
        self.pattern.at(at).map_or(at, |(_, after)| after)
    }

    /// The pattern's character at `at`, and `at` moved past it: C's
    /// `c = *p++`.
    fn take(&mut self, at: &mut usize) -> Option<char> {
        self.step();
        let (character, after) = self.pattern.at(*at)?;
        *at = after;
        Some(character)
    }

    /// The name's character at `at`.
    fn name_at(&self, at: usize) -> Option<char> {
        self.name.at(at).map(|(character, _)| character)
    }

    /// The place after the name's character at `at`.
    fn name_after(&self, at: usize) -> usize {
        self.name.at(at).map_or(at, |(_, after)| after)
    }

    /// The place of the name's first `/` from `at`.
    fn slash_from(&mut self, mut at: usize) -> Option<usize> {
        while let Some((character, after)) = self.name.at(at) {
            self.step();
            if character == '/' {
                return Some(at);
            }
            at = after;
        }
        None
    }

    /// Whether the name from `n` matches the pattern from `p`: glibc's
    /// `FCT`. With `resume` given, a `*` of the pattern ends the part, its
    /// place written there, as glibc's `ends`.
    fn part(
        &mut self,
        mut p: usize,
        mut n: usize,
        mut leading_period: bool,
        flags: Flags,
        mut resume: Option<&mut Option<Resumption>>,
    ) -> bool {
        let pathname = flags.contains(Flags::PATHNAME);
        let noescape = flags.contains(Flags::NOESCAPE);
        loop {
            let star = p;
            let Some(c) = self.take(&mut p) else {
                return n == self.name.length();
            };
            let mut next_leading_period = false;
            match c {
                '?' => match self.name_at(n) {
                    None => return false,
                    Some('/') if pathname => return false,
                    Some('.') if leading_period => return false,
                    Some(_) => {}
                },
                '\\' if !noescape => {
                    let Some(escaped) = self.take(&mut p) else {
                        // A trailing `\` matches nothing.
                        return false;
                    };
                    if self.name_at(n) != Some(escaped) {
                        return false;
                    }
                }
                '*' => {
                    if let Some(resume) = resume.as_mut() {
                        **resume = Some(Resumption {
                            pattern: star,
                            name: n,
                            leading_period,
                        });
                        return true;
                    }
                    match self.star(p, n, leading_period, flags) {
                        Star::Answered(answer) => return answer,
                        Star::Resumed(resumption) => {
                            p = resumption.pattern;
                            n = resumption.name;
                            leading_period = resumption.leading_period;
                            continue;
                        }
                    }
                }
                '[' => {
                    let Some(character) = self.name_at(n) else {
                        return false;
                    };
                    if (character == '.' && leading_period) || (character == '/' && pathname) {
                        return false;
                    }
                    match self.set(p, character, flags) {
                        Set::Taken(after) => p = after,
                        Set::Refused => return false,
                        Set::Unclosed => {
                            if character != '[' {
                                return false;
                            }
                        }
                    }
                }
                '/' if pathname && flags.contains(Flags::PERIOD) => {
                    if self.name_at(n) != Some('/') {
                        return false;
                    }
                    next_leading_period = true;
                }
                literal => {
                    if self.name_at(n) != Some(literal) {
                        return false;
                    }
                }
            }
            leading_period = next_leading_period;
            n = self.name_after(n);
        }
    }
}

/// What a `*` came to.
#[derive(Debug, Clone, Copy)]
enum Star {
    /// The whole match's answer.
    Answered(bool),
    /// The part after the `*` matched up to the next `*`, where matching
    /// goes on.
    Resumed(Resumption),
}

impl<T: Text + ?Sized> Matcher<'_, T> {
    /// A `*` met at the name's `n`, the pattern going on at `p`: glibc's
    /// `case L_('*')` once no part's end is asked for.
    fn star(&mut self, mut p: usize, mut n: usize, leading_period: bool, flags: Flags) -> Star {
        let pathname = flags.contains(Flags::PATHNAME);
        if leading_period && self.name_at(n) == Some('.') {
            return Star::Answered(false);
        }
        // The `?` and `*` that follow: each `?` takes a character.
        let (c, place) = loop {
            let at = p;
            match self.take(&mut p) {
                Some('?') => match self.name_at(n) {
                    None => return Star::Answered(false),
                    Some('/') if pathname => return Star::Answered(false),
                    Some(_) => n = self.name_after(n),
                },
                Some('*') => {}
                Some(c) => break (c, at),
                None => {
                    // The wildcards end the pattern: under `PATHNAME` they
                    // take no `/`.
                    return Star::Answered(!pathname || self.slash_from(n).is_none());
                }
            }
        };
        let end = if pathname {
            self.slash_from(n).unwrap_or_else(|| self.name.length())
        } else {
            self.name.length()
        };
        let part_flags = if pathname {
            flags
        } else {
            flags.without(Flags::PERIOD)
        };
        if c == '/' && pathname {
            let Some(slash) = self.slash_from(n) else {
                return Star::Answered(false);
            };
            let rest = self.pattern_after(place);
            let next = self.name_after(slash);
            return Star::Answered(self.part(
                rest,
                next,
                flags.contains(Flags::PERIOD),
                flags,
                None,
            ));
        }
        // The character the part after the `*` must begin with; any where
        // it begins with a set.
        let first = if c == '[' {
            None
        } else if c == '\\' && !flags.contains(Flags::NOESCAPE) {
            Some(self.pattern_at(self.pattern_after(place)))
        } else {
            Some(Some(c))
        };
        let mut leading_period = leading_period;
        let mut resumption = None;
        while n < end {
            self.step();
            let begins = first.is_none_or(|first| first == self.name_at(n));
            if begins && self.part(place, n, leading_period, part_flags, Some(&mut resumption)) {
                return resumption.map_or(Star::Answered(true), Star::Resumed);
            }
            n = self.name_after(n);
            leading_period = false;
        }
        Star::Answered(false)
    }

    /// The set whose `[` the pattern's `p` follows, against the name's
    /// `character`: glibc's `case L_('[')`.
    fn set(&mut self, mut p: usize, character: char, flags: Flags) -> Set {
        let noescape = flags.contains(Flags::NOESCAPE);
        let negated = matches!(self.pattern_at(p), Some('!' | '^'));
        if negated {
            p = self.pattern_after(p);
        }
        let mut c = self.take(&mut p);
        loop {
            // The member a plain character makes, and with it the first
            // character of a range.
            let mut plain = None;
            // A range's first character, where a member may begin one.
            let mut first = None;
            match c {
                None => return Set::Unclosed,
                Some('\\') if !noescape => {
                    let Some(escaped) = self.take(&mut p) else {
                        return Set::Refused;
                    };
                    plain = Some(escaped);
                }
                Some('[') if self.pattern_at(p) == Some(':') => match self.class(p, character) {
                    ClassName::Known { holds: true, after } => {
                        return self.rest_of_set(after, negated, noescape);
                    }
                    ClassName::Known {
                        holds: false,
                        after,
                    } => {
                        p = after;
                        c = self.take(&mut p);
                    }
                    ClassName::Unknown => return Set::Refused,
                    ClassName::Absent => plain = Some('['),
                },
                Some('[') if self.pattern_at(p) == Some('=') => match self.equivalence(p) {
                    Some((member, after)) => {
                        if member == character {
                            return self.rest_of_set(after, negated, noescape);
                        }
                        p = after;
                        c = self.take(&mut p);
                    }
                    None => plain = Some('['),
                },
                Some('[') if self.pattern_at(p) == Some('.') => {
                    let Some((symbol, after)) = self.collating(p) else {
                        return Set::Refused;
                    };
                    p = after;
                    let ranged = self.pattern_at(p) == Some('-')
                        && self.pattern_at(self.pattern_after(p)).is_some();
                    if !ranged && symbol == character {
                        return self.rest_of_set(p, negated, noescape);
                    }
                    first = Some(symbol);
                    c = self.take(&mut p);
                }
                Some(other) => plain = Some(other),
            }
            if let Some(member) = plain {
                let next = self.pattern_at(self.pattern_after(p));
                let ranged = self.pattern_at(p) == Some('-') && next.is_some() && next != Some(']');
                if !ranged && member == character {
                    return self.rest_of_set(p, negated, noescape);
                }
                first = Some(member);
                c = self.take(&mut p);
            }
            if let Some(low) = first
                && c == Some('-')
                && self.pattern_at(p) != Some(']')
            {
                let mut high = self.take(&mut p);
                if high == Some('[') && self.pattern_at(p) == Some('.') {
                    let Some((symbol, after)) = self.collating(p) else {
                        return Set::Refused;
                    };
                    p = after;
                    high = Some(symbol);
                } else if high == Some('\\') && !noescape {
                    high = self.take(&mut p);
                }
                let Some(high) = high else {
                    return Set::Refused;
                };
                if low <= character && character <= high {
                    return self.rest_of_set(p, negated, noescape);
                }
                c = self.take(&mut p);
            }
            if c == Some(']') {
                break;
            }
        }
        if negated { Set::Taken(p) } else { Set::Refused }
    }

    /// The class whose `[:` the pattern's `p` (at the `:`) follows, and
    /// whether `character` is in it.
    fn class(&mut self, colon: usize, character: char) -> ClassName {
        let mut name = [0_u8; 8];
        let mut length = 0;
        let mut p = colon;
        loop {
            if length == CLASS_NAME_LIMIT {
                return ClassName::Unknown;
            }
            p = self.pattern_after(p);
            self.step();
            let letter = self.pattern_at(p);
            if letter == Some(':') && self.pattern_at(self.pattern_after(p)) == Some(']') {
                let after = self.pattern_after(self.pattern_after(p));
                let name = name.get(..length).unwrap_or_default();
                return match class_holds(name, character) {
                    Some(holds) => ClassName::Known { holds, after },
                    None => ClassName::Unknown,
                };
            }
            // glibc's test, `c < 'a' || c >= 'z'`, which keeps a `z` out of
            // a name: no class has one.
            let Some(letter) = letter.filter(|letter| ('a'..='y').contains(letter)) else {
                return ClassName::Absent;
            };
            if let Some(slot) = name.get_mut(length) {
                // A letter, so one byte.
                *slot = u8::try_from(letter).unwrap_or_default();
            }
            length += 1;
        }
    }

    /// The equivalence class whose `[=` the pattern's `p` (at the `=`)
    /// follows: its one character and the place after its `=]`; none where
    /// it is no such class, its `[` then a member.
    fn equivalence(&mut self, equals: usize) -> Option<(char, usize)> {
        let at = self.pattern_after(equals);
        let member = self.pattern_at(at)?;
        let closing = self.pattern_after(at);
        self.step();
        self.step();
        (self.pattern_at(closing) == Some('=')
            && self.pattern_at(self.pattern_after(closing)) == Some(']'))
        .then(|| (member, self.pattern_after(self.pattern_after(closing))))
    }

    /// The collating symbol whose `[.` the pattern's `p` (at the `.`)
    /// follows: its one character and the place after its `.]`; none where
    /// it never closes or names more than one character, which glibc
    /// answers with no match.
    fn collating(&mut self, period: usize) -> Option<(char, usize)> {
        let mut p = period;
        let mut length = 0_usize;
        loop {
            p = self.pattern_after(p);
            self.step();
            let character = self.pattern_at(p)?;
            if character == '.' && self.pattern_at(self.pattern_after(p)) == Some(']') {
                break;
            }
            length += 1;
        }
        let symbol = self.pattern_at(self.pattern_after(period))?;
        (length == 1).then(|| (symbol, self.pattern_after(self.pattern_after(p))))
    }

    /// The rest of a set that took the name's character, from `p`, passed
    /// over to its `]`: glibc's `matched:`.
    fn rest_of_set(&mut self, mut p: usize, negated: bool, noescape: bool) -> Set {
        loop {
            match self.take(&mut p) {
                Some(']') => break,
                None => return Set::Unclosed,
                Some('\\') if !noescape => {
                    if self.pattern_at(p).is_none() {
                        return Set::Refused;
                    }
                    p = self.pattern_after(p);
                }
                Some('[') if self.pattern_at(p) == Some(':') => {
                    let colon = p;
                    let mut length = 0;
                    loop {
                        p = self.pattern_after(p);
                        self.step();
                        length += 1;
                        if length == CLASS_NAME_LIMIT {
                            return Set::Refused;
                        }
                        let letter = self.pattern_at(p);
                        if letter == Some(':')
                            && self.pattern_at(self.pattern_after(p)) == Some(']')
                        {
                            p = self.pattern_after(self.pattern_after(p));
                            break;
                        }
                        if !letter.is_some_and(|letter| ('a'..='y').contains(&letter)) {
                            p = colon;
                            break;
                        }
                    }
                }
                Some('[') if self.pattern_at(p) == Some('=') => {
                    let member = self.pattern_after(p);
                    let closing = self.pattern_after(member);
                    self.step();
                    self.step();
                    if self.pattern_at(member).is_none()
                        || self.pattern_at(closing) != Some('=')
                        || self.pattern_at(self.pattern_after(closing)) != Some(']')
                    {
                        return Set::Refused;
                    }
                    p = self.pattern_after(self.pattern_after(closing));
                }
                Some('[') if self.pattern_at(p) == Some('.') => loop {
                    p = self.pattern_after(p);
                    self.step();
                    let Some(character) = self.pattern_at(p) else {
                        return Set::Refused;
                    };
                    if character == '.' && self.pattern_at(self.pattern_after(p)) == Some(']') {
                        p = self.pattern_after(self.pattern_after(p));
                        break;
                    }
                },
                Some(_) => {}
            }
        }
        if negated { Set::Refused } else { Set::Taken(p) }
    }
}

/// Whether `character` is in the class `name` as the POSIX locale defines
/// it; none for a name that is no class.
fn class_holds(name: &[u8], character: char) -> Option<bool> {
    let holds = match name {
        b"alnum" => character.is_ascii_alphanumeric(),
        b"alpha" => character.is_ascii_alphabetic(),
        b"blank" => matches!(character, ' ' | '\t'),
        b"cntrl" => character.is_ascii_control(),
        b"digit" => character.is_ascii_digit(),
        b"graph" => character.is_ascii_graphic(),
        b"lower" => character.is_ascii_lowercase(),
        b"print" => character.is_ascii_graphic() || character == ' ',
        b"punct" => character.is_ascii_punctuation(),
        // C's `isspace`: the vertical tab too, which Rust's
        // `is_ascii_whitespace` leaves out.
        b"space" => matches!(character, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r'),
        b"upper" => character.is_ascii_uppercase(),
        b"xdigit" => character.is_ascii_hexdigit(),
        _ => return None,
    };
    Some(holds)
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31.
//! Follows `rust-pcre2`: `src/regex_impl.rs`; a failed JIT compilation passed
//! over without a log; a refused newline option and the groups' count
//! returned or read rather than by `expect`; the deprecated
//! `disable_utf_check` cut; its examples matched on UTF-32 text; its names
//! atomos's; a substitution's output that names no character refused as an
//! error rather than by a panic.

use std::{
    borrow::Cow,
    collections::HashMap,
    fmt,
    marker::PhantomData,
    ops::Index,
    panic::{RefUnwindSafe, UnwindSafe},
    sync::Arc,
};

use crate::{
    error::Error,
    ffi::{Code, CodeUnitWidth, CompileContext, MatchConfig, MatchData},
    pool::{Pool, PoolGuard},
    sys::{
        PCRE2_CASELESS, PCRE2_DOTALL, PCRE2_ERROR_NOMEMORY, PCRE2_ERROR_UTF32_ERR1,
        PCRE2_ERROR_UTF32_ERR2, PCRE2_EXTENDED, PCRE2_MATCH_INVALID_UTF, PCRE2_MULTILINE,
        PCRE2_NEVER_UTF, PCRE2_NEWLINE_ANYCRLF, PCRE2_SUBSTITUTE_EXTENDED, PCRE2_SUBSTITUTE_GLOBAL,
        PCRE2_SUBSTITUTE_OVERFLOW_LENGTH, PCRE2_SUBSTITUTE_UNSET_EMPTY, PCRE2_UCP, PCRE2_UNSET,
        PCRE2_UTF,
    },
};

/// Match represents a single match of a regex in a subject string.
///
/// The lifetime parameter `'s` refers to the lifetime of the matched portion
/// of the subject string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match<'s, W: CodeUnitWidth> {
    subject: &'s [W::SubjectChar],
    start: usize,
    end: usize,
}

impl<'s, W: CodeUnitWidth> Match<'s, W> {
    /// Returns the offset in code units at which the match starts in the
    /// subject.
    #[inline]
    #[must_use]
    pub fn start(&self) -> usize {
        self.start
    }

    /// Returns the offset in code units at which the match ends in the
    /// subject.
    #[inline]
    #[must_use]
    pub fn end(&self) -> usize {
        self.end
    }

    /// Returns the matched portion of the subject string.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &'s [W::SubjectChar] {
        &self.subject[self.start..self.end]
    }

    /// Creates a new match from the given subject string and code unit
    /// offsets.
    fn new(subject: &'s [W::SubjectChar], start: usize, end: usize) -> Self {
        Match {
            subject,
            start,
            end,
        }
    }

    #[cfg(test)]
    pub(crate) fn as_pair(&self) -> (usize, usize) {
        (self.start, self.end)
    }
}

#[derive(Debug, Clone, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each switch is one of PCRE2's compile options, set by the builder's method of its \
              name and read once by `build`"
)]
struct Config {
    /// `PCRE2_CASELESS`
    caseless: bool,
    /// `PCRE2_DOTALL`
    dotall: bool,
    /// `PCRE2_EXTENDED`
    extended: bool,
    /// `PCRE2_MULTILINE`
    multi_line: bool,
    /// `PCRE2_NEWLINE_ANYCRLF`
    crlf: bool,
    /// `PCRE2_UCP`
    ucp: bool,
    /// `PCRE2_UTF`
    utf: bool,
    /// `PCRE2_NEVER_UTF`
    block_utf_pattern_directive: bool,
    /// Whether `pcre2_jit_compile` is used.
    jit: JitChoice,
    /// Match-time specific configuration knobs.
    matching: MatchConfig,
}

#[derive(Debug, Clone, Default)]
enum JitChoice {
    /// Never do JIT compilation.
    #[default]
    Never,
    /// Always do JIT compilation and return an error if it fails.
    Always,
    /// Attempt to do JIT compilation but silently fall back to non-JIT.
    Attempt,
}

/// A builder for configuring the compilation of a PCRE2 regex.
/// This takes a phantom parameter to aid type inference.
#[derive(Debug, Clone)]
pub struct RegexBuilder<W: CodeUnitWidth> {
    config: Config,
    width: PhantomData<W>,
}

impl<W: CodeUnitWidth> Default for RegexBuilder<W> {
    fn default() -> Self {
        RegexBuilder {
            config: Config::default(),
            width: PhantomData,
        }
    }
}

impl<W: CodeUnitWidth> RegexBuilder<W> {
    /// Create a new builder with a default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Compile the given pattern into a PCRE regex using the current
    /// configuration.
    ///
    /// # Errors
    ///
    /// PCRE2's refusal of the pattern (an [`ErrorKind::Compile`] error that
    /// names its offset), of the JIT compilation it was told to do
    /// ([`ErrorKind::Jit`]), of a query of the compiled pattern
    /// ([`ErrorKind::Info`]), or of the newline convention `crlf` asks for
    /// ([`ErrorKind::Option`]).
    ///
    /// [`ErrorKind::Compile`]: crate::ErrorKind::Compile
    /// [`ErrorKind::Option`]: crate::ErrorKind::Option
    /// [`ErrorKind::Jit`]: crate::ErrorKind::Jit
    /// [`ErrorKind::Info`]: crate::ErrorKind::Info
    pub fn build<Pat: Into<W::Pattern>>(&self, pattern: Pat) -> Result<Regex<W>, Error> {
        let mut options = 0;
        if self.config.caseless {
            options |= PCRE2_CASELESS;
        }
        if self.config.dotall {
            options |= PCRE2_DOTALL;
        }
        if self.config.extended {
            options |= PCRE2_EXTENDED;
        }
        if self.config.multi_line {
            options |= PCRE2_MULTILINE;
        }
        if self.config.ucp {
            options |= PCRE2_UCP;
            options |= PCRE2_UTF;
            options |= PCRE2_MATCH_INVALID_UTF;
        }
        if self.config.utf {
            options |= PCRE2_UTF;
        }
        if self.config.block_utf_pattern_directive {
            options |= PCRE2_NEVER_UTF;
        }

        let mut context = CompileContext::new();
        if self.config.crlf {
            context.set_newline(PCRE2_NEWLINE_ANYCRLF)?;
        }

        let pattern = pattern.into();
        let mut code = Code::new(&pattern, options, context)?;
        match self.config.jit {
            JitChoice::Never => {}
            JitChoice::Always => {
                code.jit_compile()?;
            }
            JitChoice::Attempt => {
                // Without the JIT the interpreter matches the same: a
                // failed compilation only costs speed, and nothing logs here
                // (the Shell's log is not this crate's).
                let _ = code.jit_compile();
            }
        }
        let capture_names = code.capture_names()?;
        let mut indices = HashMap::new();
        for (index, group) in capture_names.iter().enumerate() {
            if let Some(name) = group {
                indices.insert(name.clone(), index);
            }
        }
        let code = Arc::new(code);
        let match_data = {
            let config = self.config.matching.clone();
            let code = Arc::clone(&code);
            let create: MatchDataPoolFn<W> =
                Box::new(move || MatchData::new(config.clone(), &code));
            Pool::new(create)
        };
        Ok(Regex {
            config: Arc::new(self.config.clone()),
            pattern,
            code,
            capture_names: Arc::new(capture_names),
            capture_indices: Arc::new(indices),
            match_data,
        })
    }

    /// Enables case insensitive matching.
    ///
    /// If the `utf` option is also set, then Unicode case folding is used
    /// to determine case insensitivity. When the `utf` option is not set,
    /// then only standard ASCII case insensitivity is considered.
    ///
    /// This option corresponds to the `i` flag.
    pub fn caseless(&mut self, yes: bool) -> &mut Self {
        self.config.caseless = yes;
        self
    }

    /// Enables "dot all" matching.
    ///
    /// When enabled, the `.` metacharacter in the pattern matches any
    /// character, include `\n`. When disabled (the default), `.` will match
    /// any character except for `\n`.
    ///
    /// This option corresponds to the `s` flag.
    pub fn dotall(&mut self, yes: bool) -> &mut Self {
        self.config.dotall = yes;
        self
    }

    /// Enable "extended" mode in the pattern, where whitespace is ignored.
    ///
    /// This option corresponds to the `x` flag.
    pub fn extended(&mut self, yes: bool) -> &mut Self {
        self.config.extended = yes;
        self
    }

    /// Enable multiline matching mode.
    ///
    /// When enabled, the `^` and `$` anchors will match both at the beginning
    /// and end of a subject string, in addition to matching at the start of
    /// a line and the end of a line. When disabled, the `^` and `$` anchors
    /// will only match at the beginning and end of a subject string.
    ///
    /// This option corresponds to the `m` flag.
    pub fn multi_line(&mut self, yes: bool) -> &mut Self {
        self.config.multi_line = yes;
        self
    }

    /// Enable matching of CRLF as a line terminator.
    ///
    /// When enabled, anchors such as `^` and `$` will match any of the
    /// following as a line terminator: `\r`, `\n` or `\r\n`.
    ///
    /// This is disabled by default, in which case, only `\n` is recognized as
    /// a line terminator.
    pub fn crlf(&mut self, yes: bool) -> &mut Self {
        self.config.crlf = yes;
        self
    }

    /// Enable Unicode matching mode.
    ///
    /// When enabled, the following patterns become Unicode aware: `\b`, `\B`,
    /// `\d`, `\D`, `\s`, `\S`, `\w`, `\W`.
    ///
    /// When set, this implies UTF matching mode. It is not possible to enable
    /// Unicode matching mode without enabling UTF matching mode.
    ///
    /// This is disabled by default.
    pub fn ucp(&mut self, yes: bool) -> &mut Self {
        self.config.ucp = yes;
        self
    }

    /// Enable UTF matching mode.
    ///
    /// When enabled, the pattern and the subject are read as UTF, each
    /// character a code point; when disabled, as code units. In the 32-bit
    /// library one code unit holds one code point either way, so `.` matches
    /// one character in both modes (except for `\n`, unless "dot all" mode
    /// is enabled); the mode changes which code points are valid.
    ///
    /// This is disabled by default.
    pub fn utf(&mut self, yes: bool) -> &mut Self {
        self.config.utf = yes;
        self
    }

    /// Prevent patterns from opting in to UTF matching mode in spite of any flags.
    ///
    /// This causes the directive `(*UTF)` in the pattern to emit an error.
    /// This does not affect any other flags controlling UTF matching mode;
    /// it merely disables a particular syntax item in the pattern.
    pub fn block_utf_pattern_directive(&mut self, yes: bool) -> &mut Self {
        self.config.block_utf_pattern_directive = yes;
        self
    }

    /// Enable PCRE2's JIT and return an error if it's not available.
    ///
    /// This generally speeds up matching quite a bit. The downside is that it
    /// can increase the time it takes to compile a pattern.
    ///
    /// If the JIT isn't available or if JIT compilation returns an error, then
    /// regex compilation will fail with the corresponding error.
    ///
    /// This is disabled by default, and always overrides `jit_if_available`.
    pub fn jit(&mut self, yes: bool) -> &mut Self {
        if yes {
            self.config.jit = JitChoice::Always;
        } else {
            self.config.jit = JitChoice::Never;
        }
        self
    }

    /// Enable PCRE2's JIT if it's available.
    ///
    /// This generally speeds up matching quite a bit. The downside is that it
    /// can increase the time it takes to compile a pattern.
    ///
    /// If the JIT isn't available or if JIT compilation returns an error,
    /// then the regex silently falls back to non-JIT matching.
    ///
    /// This is disabled by default, and always overrides `jit`.
    pub fn jit_if_available(&mut self, yes: bool) -> &mut Self {
        if yes {
            self.config.jit = JitChoice::Attempt;
        } else {
            self.config.jit = JitChoice::Never;
        }
        self
    }

    /// Set the maximum size of PCRE2's JIT stack, in bytes. If the JIT is
    /// not enabled, then this has no effect.
    ///
    /// When `None` is given, no custom JIT stack will be created, and instead,
    /// the default JIT stack is used. When the default is used, its maximum
    /// size is 32 KB.
    ///
    /// When this is set, then a new JIT stack will be created with the given
    /// maximum size as its limit.
    ///
    /// Increasing the stack size can be useful for larger regular expressions.
    ///
    /// By default, this is set to `None`.
    pub fn max_jit_stack_size(&mut self, bytes: Option<usize>) -> &mut Self {
        self.config.matching.max_jit_stack_size = bytes;
        self
    }
}

/// A compiled PCRE2 regular expression.
///
/// This regex is safe to use from multiple threads simultaneously. For top
/// performance, it is better to clone a new regex for each thread.
pub struct Regex<W: CodeUnitWidth> {
    /// The configuration used to build the regex.
    config: Arc<Config>,
    /// The original pattern string.
    pattern: W::Pattern,
    /// The underlying compiled PCRE2 object.
    code: Arc<Code<W>>,
    /// The capture group names for this regex.
    capture_names: Arc<Vec<Option<String>>>,
    /// A map from capture group name to capture group index.
    capture_indices: Arc<HashMap<String, usize>>,
    /// A pool of mutable scratch data used by PCRE2 during matching.
    match_data: MatchDataPool<W>,
}

impl<W: CodeUnitWidth> Clone for Regex<W> {
    fn clone(&self) -> Self {
        let match_data = {
            let config = self.config.matching.clone();
            let code = Arc::clone(&self.code);
            let create: MatchDataPoolFn<W> =
                Box::new(move || MatchData::new(config.clone(), &code));
            Pool::new(create)
        };
        Self {
            config: Arc::clone(&self.config),
            pattern: self.pattern.clone(),
            code: Arc::clone(&self.code),
            capture_names: Arc::clone(&self.capture_names),
            capture_indices: Arc::clone(&self.capture_indices),
            match_data,
        }
    }
}

impl<W: CodeUnitWidth> fmt::Debug for Regex<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Regex({:?})", self.pattern)
    }
}

impl<W: CodeUnitWidth> Regex<W> {
    /// Compiles a regular expression using the default configuration.
    ///
    /// Once compiled, it can be used repeatedly to search, split or replace
    /// text in a string.
    ///
    /// To configure compilation options for the regex, use the
    /// [`RegexBuilder`].
    ///
    /// # Errors
    ///
    /// As [`RegexBuilder::build`]: PCRE2's refusal of the pattern.
    pub fn new<Pat: Into<W::Pattern>>(pattern: Pat) -> Result<Self, Error> {
        RegexBuilder::new().build(pattern)
    }

    /// Returns true if and only if the regex matches the subject string given.
    ///
    /// # Errors
    ///
    /// PCRE2's failure to finish the match ([`ErrorKind::Match`]): a limit
    /// of its reached, as `PCRE2_ERROR_MATCHLIMIT`.
    ///
    /// [`ErrorKind::Match`]: crate::ErrorKind::Match
    ///
    /// # Example
    ///
    /// Test if some text contains at least one word with exactly 13 ASCII word
    /// characters:
    ///
    /// ```rust
    /// use atomos_aosh_pcre2::utf32::Regex;
    ///
    /// let text: Vec<char> = "I categorically deny having triskaidekaphobia.".chars().collect();
    /// let pattern: Vec<char> = r"\b\w{13}\b".chars().collect();
    /// assert!(Regex::new(pattern)?.is_match(&text)?);
    /// # Ok::<(), atomos_aosh_pcre2::Error>(())
    /// ```
    pub fn is_match(&self, subject: &[W::SubjectChar]) -> Result<bool, Error> {
        self.is_match_at(subject, 0)
    }

    /// Returns the start and end code unit range of the leftmost-first match
    /// in `subject`. If no match exists, then `None` is returned.
    ///
    /// # Errors
    ///
    /// As [`Regex::is_match`]: PCRE2's failure to finish the match.
    ///
    /// # Example
    ///
    /// Find the start and end location of the first word with exactly 13
    /// ASCII word characters:
    ///
    /// ```rust
    /// use atomos_aosh_pcre2::utf32::Regex;
    ///
    /// let text: Vec<char> = "I categorically deny having triskaidekaphobia.".chars().collect();
    /// let pattern: Vec<char> = r"\b\w{13}\b".chars().collect();
    /// let found = Regex::new(pattern)?.find(&text)?.map(|found| (found.start(), found.end()));
    /// assert_eq!(found, Some((2, 15)));
    /// # Ok::<(), atomos_aosh_pcre2::Error>(())
    /// ```
    pub fn find<'s>(&self, subject: &'s [W::SubjectChar]) -> Result<Option<Match<'s, W>>, Error> {
        self.find_at(subject, 0)
    }

    /// Returns an iterator for each successive non-overlapping match in
    /// `subject`, returning the start and end code unit indices with respect
    /// to `subject`.
    ///
    /// # Example
    ///
    /// Find the start and end location of every word with exactly 13 ASCII
    /// word characters:
    ///
    /// ```rust
    /// use atomos_aosh_pcre2::utf32::Regex;
    ///
    /// let text: Vec<char> =
    ///     "Retroactively relinquishing remunerations is reprehensible.".chars().collect();
    /// let pattern: Vec<char> = r"\b\w{13}\b".chars().collect();
    /// let regex = Regex::new(pattern)?;
    /// let mut found = Vec::new();
    /// for result in regex.find_iter(&text) {
    ///     let word = result?;
    ///     found.push((word.start(), word.end()));
    /// }
    /// assert_eq!(found, [(0, 13), (14, 27), (28, 41), (45, 58)]);
    /// # Ok::<(), atomos_aosh_pcre2::Error>(())
    /// ```
    #[must_use]
    pub fn find_iter<'r, 's>(&'r self, subject: &'s [W::SubjectChar]) -> Matches<'r, 's, W> {
        Matches {
            regex: self,
            match_data: self.match_data(),
            subject,
            last_end: 0,
            last_match: None,
        }
    }

    /// Returns the capture groups corresponding to the leftmost-first
    /// match in `subject`. Capture group `0` always corresponds to the entire
    /// match. If no match is found, then `None` is returned.
    ///
    /// # Errors
    ///
    /// As [`Regex::is_match`]: PCRE2's failure to finish the match.
    ///
    /// # Examples
    ///
    /// Say you have some text with movie names and their release years,
    /// like "'Citizen Kane' (1941)". It'd be nice if we could search for text
    /// looking like that, while also extracting the movie name and its release
    /// year separately.
    ///
    /// ```rust
    /// use atomos_aosh_pcre2::utf32::Regex;
    ///
    /// let chars = |text: &str| text.chars().collect::<Vec<char>>();
    /// let regex = Regex::new(chars(r"'([^']+)'\s+\((\d{4})\)"))?;
    /// let text = chars("Not my favorite movie: 'Citizen Kane' (1941).");
    /// let groups = regex.captures(&text)?.expect("the text holds a title and its year");
    /// let title = groups.get(1).map(|group| group.as_bytes());
    /// assert_eq!(title, Some(&chars("Citizen Kane")[..]));
    /// let year = groups.get(2).map(|group| group.as_bytes());
    /// assert_eq!(year, Some(&chars("1941")[..]));
    /// // You can also access the groups by index using the Index notation.
    /// // Note that this will panic on an invalid index.
    /// assert_eq!(&groups[1], &chars("Citizen Kane")[..]);
    /// assert_eq!(&groups[2], &chars("1941")[..]);
    /// assert_eq!(&groups[0], &chars("'Citizen Kane' (1941)")[..]);
    /// # Ok::<(), atomos_aosh_pcre2::Error>(())
    /// ```
    ///
    /// Note that the full match is at capture group `0`. Each subsequent
    /// capture group is indexed by the order of its opening `(`.
    ///
    /// We can make this example a bit clearer by using *named* capture groups:
    ///
    /// ```rust
    /// use atomos_aosh_pcre2::utf32::Regex;
    ///
    /// let chars = |text: &str| text.chars().collect::<Vec<char>>();
    /// let regex = Regex::new(chars(r"'(?P<title>[^']+)'\s+\((?P<year>\d{4})\)"))?;
    /// let text = chars("Not my favorite movie: 'Citizen Kane' (1941).");
    /// let groups = regex.captures(&text)?.expect("the text holds a title and its year");
    /// let title = groups.name("title").map(|group| group.as_bytes());
    /// assert_eq!(title, Some(&chars("Citizen Kane")[..]));
    /// let year = groups.name("year").map(|group| group.as_bytes());
    /// assert_eq!(year, Some(&chars("1941")[..]));
    /// // You can also access the groups by name using the Index notation.
    /// // Note that this will panic on an invalid group name.
    /// assert_eq!(&groups["title"], &chars("Citizen Kane")[..]);
    /// assert_eq!(&groups["year"], &chars("1941")[..]);
    /// assert_eq!(&groups[0], &chars("'Citizen Kane' (1941)")[..]);
    /// # Ok::<(), atomos_aosh_pcre2::Error>(())
    /// ```
    ///
    /// Here we name the capture groups, which we can access with the `name`
    /// method or the `Index` notation with a `&str`. Note that the named
    /// capture groups are still accessible with `get` or the `Index` notation
    /// with a `usize`.
    ///
    /// The `0`th capture group is always unnamed, so it must always be
    /// accessed with `get(0)` or `[0]`.
    pub fn captures<'s>(
        &self,
        subject: &'s [W::SubjectChar],
    ) -> Result<Option<Captures<'s, W>>, Error> {
        let mut locations = self.capture_locations();
        Ok(self
            .captures_read(&mut locations, subject)?
            .map(move |_| Captures {
                subject,
                locations,
                indices: Arc::clone(&self.capture_indices),
            }))
    }

    /// Returns an iterator over all the non-overlapping capture groups matched
    /// in `subject`. This is operationally the same as `find_iter`, except it
    /// yields information about capturing group matches.
    ///
    /// # Example
    ///
    /// We can use this to find all movie titles and their release years in
    /// some text, where the movie is formatted like "'Title' (xxxx)":
    ///
    /// ```rust
    /// use atomos_aosh_pcre2::utf32::Regex;
    ///
    /// let chars = |text: &str| text.chars().collect::<Vec<char>>();
    /// let regex = Regex::new(chars(r"'(?P<title>[^']+)'\s+\((?P<year>\d{4})\)"))?;
    /// let text = chars("'Citizen Kane' (1941), 'The Wizard of Oz' (1939), 'M' (1931).");
    /// let mut movies = Vec::new();
    /// for result in regex.captures_iter(&text) {
    ///     let groups = result?;
    ///     let title: String = groups["title"].iter().collect();
    ///     let year: String = groups["year"].iter().collect();
    ///     movies.push((title, year));
    /// }
    /// let movie = |title: &str, year: &str| (title.to_owned(), year.to_owned());
    /// assert_eq!(
    ///     movies,
    ///     [movie("Citizen Kane", "1941"), movie("The Wizard of Oz", "1939"), movie("M", "1931")]
    /// );
    /// # Ok::<(), atomos_aosh_pcre2::Error>(())
    /// ```
    #[must_use]
    pub fn captures_iter<'r, 's>(
        &'r self,
        subject: &'s [W::SubjectChar],
    ) -> CaptureMatches<'r, 's, W> {
        CaptureMatches {
            regex: self,
            subject,
            last_end: 0,
            last_match: None,
        }
    }

    /// Test helper to access the capture groups' indices by their names.
    #[cfg(test)]
    pub(crate) fn capture_indices(&self) -> &HashMap<String, usize> {
        &self.capture_indices
    }

    /// Replace the first match in the subject string with the replacement.
    /// If `extended` is true, enable PCRE2's extended replacement syntax.
    ///
    /// # Errors
    ///
    /// As [`Regex::is_match`], and PCRE2's refusal of the replacement
    /// ([`ErrorKind::Match`]): a malformed one, as
    /// `PCRE2_ERROR_BADREPLACEMENT`, or one whose extended syntax names a
    /// code point that is no character, as `PCRE2_ERROR_UTF32_ERR1` (a
    /// surrogate) or `PCRE2_ERROR_UTF32_ERR2` (beyond U+10FFFF).
    ///
    /// [`ErrorKind::Match`]: crate::ErrorKind::Match
    pub fn replace<'s>(
        &self,
        subject: &'s [W::SubjectChar],
        replacement: &[W::SubjectChar],
        extended: bool,
    ) -> Result<Cow<'s, [W::SubjectChar]>, Error>
    where
        [<W as CodeUnitWidth>::PCRE2_CHAR]: ToOwned,
        W::PCRE2_CHAR: Into<u32>,
    {
        self.substitute_matches(subject, replacement, false, extended)
    }

    /// Replace all non-overlapping matches in the subject string with the
    /// replacement. If `extended` is true, enable PCRE2's extended
    /// replacement syntax.
    ///
    /// # Errors
    ///
    /// As [`Regex::replace`].
    pub fn replace_all<'s>(
        &self,
        subject: &'s [W::SubjectChar],
        replacement: &[W::SubjectChar],
        extended: bool,
    ) -> Result<Cow<'s, [W::SubjectChar]>, Error>
    where
        [<W as CodeUnitWidth>::PCRE2_CHAR]: ToOwned,
        W::PCRE2_CHAR: Into<u32>,
    {
        self.substitute_matches(subject, replacement, true, extended)
    }

    #[inline]
    fn substitute_matches<'s>(
        &self,
        subject: &'s [W::SubjectChar],
        replacement: &[W::SubjectChar],
        replace_all: bool,
        extended: bool,
    ) -> Result<Cow<'s, [W::SubjectChar]>, Error>
    where
        [<W as CodeUnitWidth>::PCRE2_CHAR]: ToOwned,
        W::PCRE2_CHAR: Into<u32>,
    {
        let mut options: u32 = 0;
        options |= PCRE2_SUBSTITUTE_OVERFLOW_LENGTH;
        // TODO: this should probably be configurable from user-side
        options |= PCRE2_SUBSTITUTE_UNSET_EMPTY;
        if extended {
            options |= PCRE2_SUBSTITUTE_EXTENDED;
        }
        if replace_all {
            options |= PCRE2_SUBSTITUTE_GLOBAL;
        }

        // We prefer to allocate on the stack but fall back to the heap.
        // Note that PCRE2 has the following behavior with PCRE2_SUBSTITUTE_OVERFLOW_LENGTH:
        //   - We supply the initial output buffer size in `capacity`. This should have sufficient
        //     capacity for the terminating NUL character.
        //   - If the capacity is NOT sufficient, PCRE2 returns the new required capacity, also
        //     including the terminating NUL character.
        //   - If the capacity IS sufficient, PCRE2 returns the number of characters written, NOT
        //     including the terminating NUL character.
        // Example: our initial capacity is 256. If the returned string needs to be of length 512,
        // then PCRE2 will report NOMEMORY and set capacity to 513. After reallocating we pass in
        // a capacity of 513; it succeeds and sets capacity to 512, which is the length of the result.
        let mut stack_storage: [W::PCRE2_CHAR; 256] = [W::PCRE2_CHAR::default(); 256];
        let mut heap_storage = Vec::new();
        let mut output = stack_storage.as_mut();
        let mut capacity = output.len();

        let mut substituted = unsafe {
            self.code
                .substitute(subject, replacement, 0, options, output, &mut capacity)
        };

        if let Err(error) = &substituted
            && error.code() == PCRE2_ERROR_NOMEMORY
            && heap_storage.try_reserve_exact(capacity).is_ok()
        {
            heap_storage.resize(capacity, W::PCRE2_CHAR::default());
            output = &mut heap_storage;
            capacity = output.len();
            substituted = unsafe {
                self.code
                    .substitute(subject, replacement, 0, options, output, &mut capacity)
            };
        }

        if substituted? == 0 {
            return Ok(Cow::Borrowed(subject));
        }
        // capacity has been updated with the length of the result (excluding nul terminator).
        output
            .iter()
            .take(capacity)
            .map(|&unit| character::<W>(unit))
            .collect::<Result<Vec<W::SubjectChar>, Error>>()
            .map(Cow::Owned)
    }
}

/// The character a code unit of a substitution's output is, or PCRE2's error
/// for a code point that is no character: the extended replacement syntax
/// writes any code point a `\x{...}` names, and in non-UTF mode the library
/// checks none of them (pcre2api(3), "Creating a new string with
/// substitutions").
fn character<W: CodeUnitWidth>(unit: W::PCRE2_CHAR) -> Result<W::SubjectChar, Error>
where
    W::PCRE2_CHAR: Into<u32>,
{
    unit.try_into().map_err(|_| {
        let code_point: u32 = unit.into();
        Error::matching(if (0xd800..=0xdfff).contains(&code_point) {
            PCRE2_ERROR_UTF32_ERR1
        } else {
            PCRE2_ERROR_UTF32_ERR2
        })
    })
}

/// Advanced or "lower level" search methods.
impl<W: CodeUnitWidth> Regex<W> {
    /// Returns the same as `is_match`, but starts the search at the given
    /// offset.
    ///
    /// The significance of the starting point is that it takes the surrounding
    /// context into consideration. For example, the `\A` anchor can only
    /// match when `start == 0`.
    ///
    /// # Errors
    ///
    /// As [`Regex::is_match`]: PCRE2's failure to finish the match.
    ///
    /// # Panics
    ///
    /// If `start` lies beyond the end of `subject`.
    pub fn is_match_at(&self, subject: &[W::SubjectChar], start: usize) -> Result<bool, Error> {
        assert!(
            start <= subject.len(),
            "start ({start}) must be <= subject.len() ({})",
            subject.len()
        );

        let options = 0;
        let mut match_data = self.match_data();
        // SAFETY: We don't use any dangerous PCRE2 options.
        let matched = unsafe { match_data.find(&self.code, subject, start, options) };
        PoolGuard::put(match_data);
        matched
    }

    /// Returns the same as `find`, but starts the search at the given
    /// offset.
    ///
    /// The significance of the starting point is that it takes the surrounding
    /// context into consideration. For example, the `\A` anchor can only
    /// match when `start == 0`.
    ///
    /// # Errors
    ///
    /// As [`Regex::is_match`]: PCRE2's failure to finish the match.
    ///
    /// # Panics
    ///
    /// If `start` lies beyond the end of `subject`.
    pub fn find_at<'s>(
        &self,
        subject: &'s [W::SubjectChar],
        start: usize,
    ) -> Result<Option<Match<'s, W>>, Error> {
        let mut match_data = self.match_data();
        let found = self.find_at_with_match_data(&mut match_data, subject, start);
        PoolGuard::put(match_data);
        found
    }

    /// Like `find_at`, but accepts match data instead of acquiring one itself.
    ///
    /// This is useful for implementing the iterator, which permits avoiding
    /// the synchronization overhead of acquiring the match data.
    #[inline]
    fn find_at_with_match_data<'s>(
        &self,
        match_data: &mut MatchDataPoolGuard<'_, W>,
        subject: &'s [W::SubjectChar],
        start: usize,
    ) -> Result<Option<Match<'s, W>>, Error> {
        assert!(
            start <= subject.len(),
            "start ({start}) must be <= subject.len() ({})",
            subject.len()
        );

        let options = 0;
        // SAFETY: We don't use any dangerous PCRE2 options.
        if unsafe { !match_data.find(&self.code, subject, start, options)? } {
            return Ok(None);
        }
        let ovector = match_data.ovector();
        Ok(Some(Match::new(subject, ovector[0], ovector[1])))
    }

    /// This is like `captures`, but uses
    /// `CaptureLocations`
    /// instead of
    /// [`Captures`] in order to amortize allocations.
    ///
    /// To create a `CaptureLocations` value, use the
    /// `Regex::capture_locations` method.
    ///
    /// This returns the overall match if this was successful, which is always
    /// equivalent to the `0`th capture group.
    ///
    /// # Errors
    ///
    /// As [`Regex::is_match`]: PCRE2's failure to finish the match.
    pub fn captures_read<'s>(
        &self,
        locations: &mut CaptureLocations<W>,
        subject: &'s [W::SubjectChar],
    ) -> Result<Option<Match<'s, W>>, Error> {
        self.captures_read_at(locations, subject, 0)
    }

    /// Returns the same as `captures_read`, but starts the search at the given
    /// offset and populates the capture locations given.
    ///
    /// The significance of the starting point is that it takes the surrounding
    /// context into consideration. For example, the `\A` anchor can only
    /// match when `start == 0`.
    ///
    /// # Errors
    ///
    /// As [`Regex::is_match`]: PCRE2's failure to finish the match.
    ///
    /// # Panics
    ///
    /// If `start` lies beyond the end of `subject`.
    pub fn captures_read_at<'s>(
        &self,
        locations: &mut CaptureLocations<W>,
        subject: &'s [W::SubjectChar],
        start: usize,
    ) -> Result<Option<Match<'s, W>>, Error> {
        assert!(
            start <= subject.len(),
            "start ({start}) must be <= subject.len() ({})",
            subject.len()
        );

        let options = 0;
        // SAFETY: We don't use any dangerous PCRE2 options.
        if unsafe { !locations.data.find(&self.code, subject, start, options)? } {
            return Ok(None);
        }
        let ovector = locations.data.ovector();
        Ok(Some(Match::new(subject, ovector[0], ovector[1])))
    }
}

/// Auxiliary methods.
impl<W: CodeUnitWidth> Regex<W> {
    /// Returns the original pattern string for this regex.
    #[must_use]
    pub fn as_str(&self) -> &W::Pattern {
        &self.pattern
    }

    /// Returns a sequence of all capturing groups and their names, if present.
    ///
    /// The length of the slice returned is always equal to the result of
    /// `captures_len`, which is the number of capturing groups (including the
    /// capturing group for the entire pattern).
    ///
    /// Each entry in the slice is the name of the corresponding capturing
    /// group, if one exists. The first capturing group (at index `0`) is
    /// always unnamed.
    ///
    /// Capturing groups are indexed by the order of the opening parenthesis.
    #[must_use]
    pub fn capture_names(&self) -> &[Option<String>] {
        &self.capture_names
    }

    /// Returns the number of capturing groups in the pattern.
    ///
    /// This is always 1 more than the number of syntactic groups in the
    /// pattern, since the first group always corresponds to the entire match.
    #[must_use]
    pub fn captures_len(&self) -> usize {
        // `build` read the names of every group, the whole match's first.
        self.capture_names.len()
    }

    /// Returns an empty set of capture locations that can be reused in
    /// multiple calls to `captures_read` or `captures_read_at`.
    #[must_use]
    pub fn capture_locations(&self) -> CaptureLocations<W> {
        CaptureLocations {
            code: Arc::clone(&self.code),
            data: self.new_match_data(),
        }
    }

    fn match_data(&self) -> MatchDataPoolGuard<'_, W> {
        self.match_data.get()
    }

    fn new_match_data(&self) -> MatchData<W> {
        MatchData::new(self.config.matching.clone(), &self.code)
    }
}

/// `CaptureLocations` is a low level representation of the raw offsets of each
/// submatch.
///
/// Primarily, this type is useful when using `Regex` APIs such as
/// `captures_read`, which permits amortizing the allocation in which capture
/// match locations are stored.
///
/// In order to build a value of this type, you'll need to call the
/// `capture_locations` method on the `Regex` being used to execute the search.
/// The value returned can then be reused in subsequent searches.
pub struct CaptureLocations<W: CodeUnitWidth> {
    code: Arc<Code<W>>,
    data: MatchData<W>,
}

impl<W: CodeUnitWidth> Clone for CaptureLocations<W> {
    fn clone(&self) -> Self {
        CaptureLocations {
            code: Arc::clone(&self.code),
            data: MatchData::new(self.data.config().clone(), &self.code),
        }
    }
}

impl<W: CodeUnitWidth> fmt::Debug for CaptureLocations<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut offsets: Vec<Option<usize>> = vec![];
        for &offset in self.data.ovector() {
            if offset == PCRE2_UNSET {
                offsets.push(None);
            } else {
                offsets.push(Some(offset));
            }
        }
        write!(f, "CaptureLocations(")?;
        f.debug_list().entries(offsets).finish()?;
        write!(f, ")")
    }
}

impl<W: CodeUnitWidth> CaptureLocations<W> {
    /// Returns the start and end positions of the Nth capture group.
    ///
    /// This returns `None` if `group` is not a valid capture group or if the
    /// capture group did not match anything.
    ///
    /// The positions returned are always code unit indices with respect to
    /// the original subject string matched.
    #[inline]
    #[must_use]
    pub fn get(&self, group: usize) -> Option<(usize, usize)> {
        let ovector = self.data.ovector();
        let start = ovector.get(group * 2).copied()?;
        let end = ovector.get(group * 2 + 1).copied()?;
        (start != PCRE2_UNSET && end != PCRE2_UNSET).then_some((start, end))
    }

    /// Returns the total number of capturing groups.
    ///
    /// This is always at least `1` since every regex has at least `1`
    /// capturing group that corresponds to the entire match.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.data.ovector().len() / 2
    }
}

/// `Captures` represents a group of captured strings for a single match.
///
/// The 0th capture always corresponds to the entire match. Each subsequent
/// index corresponds to the next capture group in the regex. If a capture
/// group is named, then the matched string is *also* available via the
/// `name` method. (Note that the 0th capture is always unnamed and so must be
/// accessed with the `get` method.)
///
/// Positions returned from a capture group are always code unit indices.
///
/// `'s` is the lifetime of the matched subject string.
pub struct Captures<'s, W: CodeUnitWidth> {
    subject: &'s [W::SubjectChar],
    locations: CaptureLocations<W>,
    indices: Arc<HashMap<String, usize>>,
}

impl<'s, W: CodeUnitWidth> Captures<'s, W> {
    /// Returns the match associated with the capture group at index `group`.
    /// If `group` does not correspond to a capture group, or if the capture
    /// group did not participate in the match, then `None` is returned.
    ///
    /// # Examples
    ///
    /// Get the text of the match with a default of an empty string if this
    /// group didn't participate in the match:
    ///
    /// ```rust
    /// use atomos_aosh_pcre2::utf32::Regex;
    ///
    /// let chars = |text: &str| text.chars().collect::<Vec<char>>();
    /// let regex = Regex::new(chars(r"[a-z]+(?:([0-9]+)|([A-Z]+))"))?;
    /// let subject = chars("abc123");
    /// let groups = regex.captures(&subject)?.expect("letters and digits match");
    ///
    /// let text1 = groups.get(1).map_or(&[][..], |group| group.as_bytes());
    /// let text2 = groups.get(2).map_or(&[][..], |group| group.as_bytes());
    /// assert_eq!(text1, &chars("123")[..]);
    /// assert_eq!(text2, &[][..]);
    /// # Ok::<(), atomos_aosh_pcre2::Error>(())
    /// ```
    #[must_use]
    pub fn get(&self, group: usize) -> Option<Match<'s, W>> {
        self.locations
            .get(group)
            .map(|(start, end)| Match::new(self.subject, start, end))
    }

    /// Returns the match for the capture group named `name`. If `name` isn't a
    /// valid capture group or didn't match anything, then `None` is returned.
    #[must_use]
    pub fn name(&self, name: &str) -> Option<Match<'s, W>> {
        self.indices.get(name).and_then(|&group| self.get(group))
    }

    /// Returns the number of captured groups.
    ///
    /// This is always at least `1`, since every regex has at least one capture
    /// group that corresponds to the full match.
    #[inline]
    #[must_use]
    #[expect(
        clippy::len_without_is_empty,
        reason = "every pattern has its group 0, the whole match, so the groups are never none"
    )]
    pub fn len(&self) -> usize {
        self.locations.len()
    }
}

impl<W: CodeUnitWidth> fmt::Debug for Captures<'_, W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Captures")
            .field(&CapturesDebug(self))
            .finish()
    }
}

/// The groups of a [`Captures`] as its `Debug` shows them: each by its name
/// where it has one, else by its index, with the text it matched.
struct CapturesDebug<'c, 's: 'c, W: CodeUnitWidth>(&'c Captures<'s, W>);

impl<W: CodeUnitWidth> fmt::Debug for CapturesDebug<'_, '_, W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // We'd like to show something nice here, even if it means an
        // allocation to build a reverse index.
        let slot_to_name: HashMap<&usize, &String> = self
            .0
            .indices
            .iter()
            .map(|(name, slot)| (slot, name))
            .collect();
        let mut map = f.debug_map();
        for slot in 0..self.0.len() {
            let text = self
                .0
                .locations
                .get(slot)
                .map(|(start, end)| W::escape_subject(&self.0.subject[start..end]));
            if let Some(name) = slot_to_name.get(&slot) {
                map.entry(&name, &text);
            } else {
                map.entry(&slot, &text);
            }
        }
        map.finish()
    }
}

/// Get a group by index.
///
/// `'s` is the lifetime of the matched subject string.
///
/// The subject can't outlive the `Captures` object if this method is
/// used, because of how `Index` is defined (normally `a[i]` is part
/// of `a` and can't outlive it); to do that, use `get()` instead.
///
/// # Panics
///
/// If there is no group at the given index.
impl<W: CodeUnitWidth> Index<usize> for Captures<'_, W> {
    type Output = [W::SubjectChar];

    fn index(&self, group: usize) -> &Self::Output {
        self.get(group).map_or_else(
            || panic!("no group at index '{group}'"),
            |found| found.as_bytes(),
        )
    }
}

/// Get a group by name.
///
/// `'s` is the lifetime of the matched subject string and `'i` is the lifetime
/// of the group name (the index).
///
/// The text can't outlive the `Captures` object if this method is
/// used, because of how `Index` is defined (normally `a[i]` is part
/// of `a` and can't outlive it); to do that, use `name` instead.
///
/// # Panics
///
/// If there is no group named by the given value.
impl<'i, W: CodeUnitWidth> Index<&'i str> for Captures<'_, W> {
    type Output = [W::SubjectChar];

    fn index<'a>(&'a self, name: &'i str) -> &'a [W::SubjectChar] {
        self.name(name).map_or_else(
            || panic!("no group named '{name}'"),
            |found| found.as_bytes(),
        )
    }
}

/// An iterator over all non-overlapping matches for a particular subject
/// string.
///
/// The iterator yields matches (if no error occurred while searching)
/// corresponding to the start and end of the match. The indices are code
/// unit offsets. The iterator stops when no more matches can be found.
///
/// `'r` is the lifetime of the compiled regular expression and `'s` is the
/// lifetime of the subject string.
pub struct Matches<'r, 's, W: CodeUnitWidth> {
    regex: &'r Regex<W>,
    match_data: MatchDataPoolGuard<'r, W>,
    subject: &'s [W::SubjectChar],
    last_end: usize,
    last_match: Option<usize>,
}

impl<W: CodeUnitWidth> fmt::Debug for Matches<'_, '_, W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Matches")
            .field("regex", self.regex)
            .field("subject", &W::escape_subject(self.subject))
            .field("last_end", &self.last_end)
            .field("last_match", &self.last_match)
            .finish_non_exhaustive()
    }
}

impl<'s, W: CodeUnitWidth> Iterator for Matches<'_, 's, W> {
    type Item = Result<Match<'s, W>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.last_end > self.subject.len() {
            return None;
        }
        let found =
            self.regex
                .find_at_with_match_data(&mut self.match_data, self.subject, self.last_end);
        let found = match found {
            Err(error) => return Some(Err(error)),
            Ok(None) => return None,
            Ok(Some(found)) => found,
        };
        if found.start() == found.end() {
            // This is an empty match. To ensure we make progress, start
            // the next search at the smallest possible starting position
            // of the next match following this one.
            self.last_end = found.end() + 1;
            // Don't accept empty matches immediately following a match.
            // Just move on to the next match.
            if Some(found.end()) == self.last_match {
                return self.next();
            }
        } else {
            self.last_end = found.end();
        }
        self.last_match = Some(found.end());
        Some(Ok(found))
    }
}

/// An iterator that yields all non-overlapping capture groups matching a
/// particular regular expression.
///
/// The iterator stops when no more matches can be found.
///
/// `'r` is the lifetime of the compiled regular expression and `'s` is the
/// lifetime of the subject string.
pub struct CaptureMatches<'r, 's, W: CodeUnitWidth> {
    regex: &'r Regex<W>,
    subject: &'s [W::SubjectChar],
    last_end: usize,
    last_match: Option<usize>,
}

impl<W: CodeUnitWidth> fmt::Debug for CaptureMatches<'_, '_, W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureMatches")
            .field("regex", self.regex)
            .field("subject", &W::escape_subject(self.subject))
            .field("last_end", &self.last_end)
            .field("last_match", &self.last_match)
            .finish()
    }
}

impl<'s, W: CodeUnitWidth> Iterator for CaptureMatches<'_, 's, W> {
    type Item = Result<Captures<'s, W>, Error>;

    fn next(&mut self) -> Option<Result<Captures<'s, W>, Error>> {
        if self.last_end > self.subject.len() {
            return None;
        }
        let mut locations = self.regex.capture_locations();
        let found = self
            .regex
            .captures_read_at(&mut locations, self.subject, self.last_end);
        let found = match found {
            Err(error) => return Some(Err(error)),
            Ok(None) => return None,
            Ok(Some(found)) => found,
        };
        if found.start() == found.end() {
            // This is an empty match. To ensure we make progress, start
            // the next search at the smallest possible starting position
            // of the next match following this one.
            self.last_end = found.end() + 1;
            // Don't accept empty matches immediately following a match.
            // Just move on to the next match.
            if Some(found.end()) == self.last_match {
                return self.next();
            }
        } else {
            self.last_end = found.end();
        }
        self.last_match = Some(found.end());
        Some(Ok(Captures {
            subject: self.subject,
            locations,
            indices: Arc::clone(&self.regex.capture_indices),
        }))
    }
}

/// A type alias for our pool of `MatchData` that fixes the type parameters to
/// what we actually use in practice.
type MatchDataPool<W> = Pool<MatchData<W>, MatchDataPoolFn<W>>;

/// Same as above, but for the guard returned by a pool.
type MatchDataPoolGuard<'a, W> = PoolGuard<'a, MatchData<W>, MatchDataPoolFn<W>>;

/// The type of the closure we use to create new caches. We need to spell out
/// all of the marker traits or else we risk leaking !MARKER impls.
type MatchDataPoolFn<W> = Box<dyn Fn() -> MatchData<W> + Send + Sync + UnwindSafe + RefUnwindSafe>;

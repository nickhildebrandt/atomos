// SPDX-License-Identifier: LGPL-2.0-or-later
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (LGPLv2 2(b) notice).
//! Follows `fish-shell`: `crates/wgetopt/src/lib.rs`; the standard `matches!`
//! in place of the `assert_matches` crate, its items documented and named by
//! atomos's rules, tests added that hold every line, and its tests named as
//! the sentences they prove.
//!
//! A version of the getopt library for use with wide character strings, rewritten in
//! Rust.
//!
//! Note wgetopter expects an mutable array of const strings. It modifies the order of the
//! strings, but not their contents.
//!
//! ```
//! use atomos_aosh_wgetopt::{ArgType, WGetopter, wopt};
//! use atomos_aosh_widestring::{L, wstr};
//!
//! let long_options = [wopt(L!("name"), ArgType::RequiredArgument, 'n')];
//! let mut argv: Vec<&wstr> = vec![L!("greet"), L!("-v"), L!("--name=fish"), L!("world")];
//! let mut getopter = WGetopter::new(L!("vn:"), &long_options, &mut argv);
//! assert_eq!(getopter.next_opt(), Some('v'));
//! assert_eq!(getopter.next_opt(), Some('n'));
//! assert_eq!(getopter.woptarg, Some(L!("fish")));
//! assert_eq!(getopter.next_opt(), None);
//! // The words that are no option follow the options.
//! assert_eq!(getopter.argv[getopter.wopt_index..], [L!("world")]);
//! ```

#![forbid(unsafe_code)]

/* Declarations for getopt.
   Copyright (C) 1989, 90, 91, 92, 93, 94 Free Software Foundation, Inc.

This file is part of the GNU C Library.  Its master source is NOT part of
the C library, however.  The master source lives in /gd/gnu/lib.

The GNU C Library is free software; you can redistribute it and/or
modify it under the terms of the GNU Library General Public License as
published by the Free Software Foundation; either version 2 of the
License, or (at your option) any later version.

The GNU C Library is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
Library General Public License for more details.

You should have received a copy of the GNU Library General Public
License along with the GNU C Library; see the file COPYING.LIB.  If
not, write to the Free Software Foundation, Inc., 675 Mass Ave,
Cambridge, MA 02139, USA.  */

use std::borrow::Cow;

use atomos_aosh_widestring::{L, WExt as _, wstr};

/// Special char used with `Ordering::ReturnInOrder`.
pub const NON_OPTION_CHAR: char = '\x01';

/// Utility function to quickly return a reference to an empty wstr.
fn empty_wstr() -> &'static wstr {
    Default::default()
}

/// Describes how to deal with options that follow non-option elements in `argv`.
///
/// Note that any arguments passed after `--` will be treated as non-option elements,
/// regardless of `Ordering`.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
enum Ordering {
    /// Stop processing options when the first non-option element is encountered.
    /// Traditionally used by Unix systems.
    ///
    /// Indicated by using `+` as the first character in the optstring.
    RequireOrder,
    /// The elements in `argv` are reordered so that non-option arguments end up
    /// at the end. This allows options to be given in any order, even with programs
    /// that were not written to expect this.
    #[default]
    Permute,
    /// Return both options and non-options in the order. Non-option arguments are
    /// treated as if they were arguments to an option identified by [`NON_OPTION_CHAR`].
    ///
    /// Indicated by using `-` as the first character in the optstring.
    ReturnInOrder,
}

/// Indicates whether an option takes an argument, and whether that argument
/// is optional.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum ArgType {
    /// The option takes no arguments.
    #[default]
    NoArgument,
    /// The option takes a required argument.
    RequiredArgument,
    /// The option takes an optional argument.
    OptionalArgument,
}

/// Used to describe the properties of a long-named option.
#[derive(Debug, Clone, Copy)]
pub struct WOption<'a> {
    /// The long name of the option.
    pub name: &'a wstr,
    /// Whether the option takes an argument.
    pub arg_type: ArgType,
    /// If the option is found during scanning, this value will be returned to identify it.
    pub val: char,
}

/// Helper function to create a `WOption`.
#[must_use]
pub const fn wopt(name: &wstr, arg_type: ArgType, val: char) -> WOption<'_> {
    WOption {
        name,
        arg_type,
        val,
    }
}

/// Used internally by [`WGetopter::find_matching_long_opt`]. See there for further
/// details.
#[derive(Default)]
enum LongOptMatch<'a> {
    Exact(WOption<'a>, usize),
    NonExact(WOption<'a>, usize),
    Ambiguous,
    #[default]
    NoMatch,
}

/// Used internally by [`WGetopter::next_argv`]. See there for further details.
enum NextArgv {
    Finished,
    UnpermutedNonOption,
    FoundOption,
}

/// The reader of one builtin's options: it reads `argv` an option at a time, by
/// [`WGetopter::next_opt`], as `getopt_long` does.
///
/// A builtin reads the option's argument (`woptarg`) and, once the options end, the words that
/// are no option from `wopt_index` on, through the public fields; the scan's own state
/// (`shortopts` after its first call, `longopts`, `ordering`, `initialised`, the option not
/// recognised) is private, written by the reader alone; its ordering is no part of the crate's
/// interface either:
///
/// ```compile_fail
/// use atomos_aosh_wgetopt::Ordering;
/// ```
#[derive(Debug)]
#[expect(
    clippy::partial_pub_fields,
    reason = "the builtins read and set the public fields in some 230 places; the scan's state stays private because it holds the scan's invariant, until the reader moves to atomos-arguments behind accessors"
)]
pub struct WGetopter<'opts, 'args, 'argarray> {
    /// List of arguments. Will not be resized, but can be modified.
    pub argv: &'argarray mut [&'args wstr],
    /// Stores the arg of an argument-taking option, including the pseudo-arguments
    /// used by `Ordering::ReturnInOrder`.
    pub woptarg: Option<&'args wstr>,
    /// Stores the optstring for short-named options, its leading `+` or `-` stripped by the
    /// first call.
    shortopts: &'opts wstr,
    /// Stores the data for long options.
    longopts: &'opts [WOption<'opts>],
    /// The remaining text of the current element, recorded so that we can pick up the
    /// scan from where we left off.
    pub remaining_text: &'args wstr,
    /// Index of the next element in `argv` to be scanned. If the value is `0`, then
    /// the next call will initialise. When scanning is finished, this marks the index
    /// of the first non-option element that should be parsed by the caller.
    // XXX 1003.2 says this must be 1 before any call.
    pub wopt_index: usize,
    /// Set when a (short) option is unrecognised.
    unrecognised_opt: char,
    /// How to deal with non-option elements following options, read from `shortopts` by the
    /// first call.
    ordering: Ordering,
    /// Used when reordering elements. After scanning is finished, indicates the index
    /// of the first non-option skipped during parsing.
    pub first_nonopt: usize,
    /// Used when reordering elements. After scanning is finished, indicates the index
    /// after the final non-option skipped during parsing.
    pub last_nonopt: usize,
    /// Prevents redundant initialisation.
    initialised: bool,
    /// Makes parsing long options more strict (long options must have their full name specified,
    /// and cannot be given with a single hyphen).
    pub strict_long_opts: bool,
    /// This will be populated with the elements of the original args that were interpreted
    /// as options and arguments to options
    pub argv_opts: Vec<Cow<'args, wstr>>,
}

impl<'opts, 'args, 'argarray> WGetopter<'opts, 'args, 'argarray> {
    /// A reader of `argv`, its first element the program's name, by the short options of
    /// `shortopts` (a character each, `:` after one that takes an argument, `::` after one
    /// whose argument is optional; a leading `+` stops at the first word that is no option, a
    /// leading `-` returns such words in order) and the long options of `longopts`.
    pub fn new(
        shortopts: &'opts wstr,
        longopts: &'opts [WOption],
        argv: &'argarray mut [&'args wstr],
    ) -> Self {
        Self {
            argv,
            woptarg: None,
            shortopts,
            longopts,
            remaining_text: Default::default(),
            wopt_index: 0,
            unrecognised_opt: '?',
            ordering: Ordering::Permute,
            first_nonopt: 0,
            last_nonopt: 0,
            initialised: false,
            strict_long_opts: false,
            argv_opts: Vec::new(),
        }
    }

    /// Try to get the next option, returning:
    /// * None if there are no more options
    /// * `Some(`[`NON_OPTION_CHAR`]`)` for a non-option when using `Ordering::ReturnInOrder`
    /// * `Some('?')` for unrecognised options
    /// * `Some(':')` for options missing an argument,
    /// * `Some(';')` for options with an unexpected argument (this is only possible when using the
    ///   --long=value or -long=value syntax where long was declared as taking no arguments).
    /// * Otherwise, `Some(c)`, where `c` is the option's short character
    ///
    /// # Panics
    ///
    /// Where `wopt_index` was set past the end of `argv`.
    pub fn next_opt(&mut self) -> Option<char> {
        assert!(
            self.wopt_index <= self.argv.len(),
            "wopt_index is out of range"
        );

        let mut ignored = 0;
        self.wgetopt_inner(&mut ignored)
    }

    /// Tries to get the next option, as [`WGetopter::next_opt`] does, additionally returning
    /// the index in `longopts` of the long option if found.
    pub fn next_opt_indexed(&mut self) -> Option<(char, Option<usize>)> {
        let mut longopt_index = usize::MAX;
        let option = self.wgetopt_inner(&mut longopt_index);
        if longopt_index == usize::MAX {
            option.map(|c| (c, None))
        } else {
            option.map(|c| (c, Some(longopt_index)))
        }
    }

    /// Swaps two subsequences in `argv`, one which contains all non-options skipped
    /// during scanning (defined by the range `[first_nonopt, last_nonopt)`), and
    /// the other containing all options scanned after (defined by the range
    /// `[last_nonopt, wopt_index)`).
    ///
    /// Elements are then swapped between the list so that all options end up
    /// in the former list, and non-options in the latter.
    fn exchange(&mut self) {
        let left = self.first_nonopt;
        let middle = self.last_nonopt;
        let right = self.wopt_index;
        debug_assert!(left <= middle && middle <= right, "Indexes out of order");
        self.argv[left..right].rotate_left(middle - left);

        // Update the indices to indicate the new positions of the non-option
        // arguments.
        self.first_nonopt += self.wopt_index - self.last_nonopt;
        self.last_nonopt = self.wopt_index;
    }

    /// Initialise the internal data when the first call is made.
    fn initialise(&mut self) {
        // Skip the first element since it's just the program name.
        self.first_nonopt = 1;
        self.last_nonopt = 1;
        self.wopt_index = 1;
        self.remaining_text = empty_wstr();

        let mut optstring = self.shortopts;

        // Set ordering and strip markers.
        if optstring.char_at(0) == '-' {
            self.ordering = Ordering::ReturnInOrder;
            optstring = &optstring[1..];
        } else if optstring.char_at(0) == '+' {
            self.ordering = Ordering::RequireOrder;
            optstring = &optstring[1..];
        } else {
            self.ordering = Ordering::Permute;
        }

        self.shortopts = optstring;
        self.initialised = true;
    }

    /// Advance to the next element in `argv`.
    fn next_argv(&mut self) -> NextArgv {
        let argc = self.argv.len();

        if self.ordering == Ordering::Permute {
            // Permute the args if we've found options following non-options.
            if self.last_nonopt != self.wopt_index {
                if self.first_nonopt == self.last_nonopt {
                    self.first_nonopt = self.wopt_index;
                } else {
                    self.exchange();
                }
            }

            // Skip any further non-options, adjusting the relevant indices as
            // needed.
            while self.wopt_index < argc
                && (self.argv[self.wopt_index].char_at(0) != '-'
                    || self.argv[self.wopt_index].len() == 1)
            {
                self.wopt_index += 1;
            }

            self.last_nonopt = self.wopt_index;
        }

        // The `--` element prevents any further scanning of options. We skip it like
        // a null option, then swap with non-options as if were an option, then skip
        // everything else like a non-option.
        if self.wopt_index != argc && self.argv[self.wopt_index] == "--" {
            self.wopt_index += 1;

            if self.first_nonopt == self.last_nonopt {
                self.first_nonopt = self.wopt_index;
            } else if self.last_nonopt != self.wopt_index {
                self.exchange();
            }

            self.last_nonopt = argc;
            self.wopt_index = argc;
        }

        // If we're done with all the elements, stop scanning and back over any
        // non-options that were skipped and permuted.
        if self.wopt_index == argc {
            // Set `wopt_index` to point at the skipped non-options so that the
            // caller knows where to begin.
            if self.first_nonopt != self.last_nonopt {
                self.wopt_index = self.first_nonopt;
            }

            return NextArgv::Finished;
        }

        // If we find a non-option and don't permute it, either stop the scan or signal
        // it to the caller and pass it by.
        if self.argv[self.wopt_index].char_at(0) != '-' || self.argv[self.wopt_index].len() == 1 {
            if self.ordering == Ordering::RequireOrder {
                return NextArgv::Finished;
            }

            self.woptarg = Some(self.argv[self.wopt_index]);
            self.wopt_index += 1;
            return NextArgv::UnpermutedNonOption;
        }

        let opt = self.argv[self.wopt_index];
        self.argv_opts.push(Cow::Borrowed(opt));

        // We've found an option, so we need to skip the initial punctuation.
        let skip = if !self.longopts.is_empty() && opt.char_at(1) == '-' {
            2
        } else {
            1
        };

        self.remaining_text = opt[skip..].into();
        NextArgv::FoundOption
    }

    /// Check for a matching short-named option.
    fn handle_short_opt(&mut self) -> char {
        // Look at and handle the next short-named option
        let mut c = self.remaining_text.char_at(0);
        self.remaining_text = &self.remaining_text[1..];

        let temp = self
            .shortopts
            .chars()
            .position(|sc| sc == c)
            .map_or(L!(""), |pos| &self.shortopts[pos..]);

        // Increment `wopt_index' when we run out of text.
        if self.remaining_text.is_empty() {
            self.wopt_index += 1;
        }

        if temp.is_empty() || c == ':' {
            self.unrecognised_opt = c;
            if !self.remaining_text.is_empty() {
                self.wopt_index += 1;
            }
            return '?';
        }

        if temp.char_at(1) != ':' {
            return c;
        }

        if temp.char_at(2) == ':' {
            // This option accepts an optional argument.
            if self.remaining_text.is_empty() {
                self.woptarg = None;
            } else {
                // Consume the remaining text.
                self.woptarg = Some(self.remaining_text);
                self.wopt_index += 1;
            }
        } else {
            // This option requires an argument.
            if !self.remaining_text.is_empty() {
                // Consume the remaining text.
                self.woptarg = Some(self.remaining_text);
                self.wopt_index += 1;
            } else if self.wopt_index == self.argv.len() {
                // If there's nothing in `remaining_text` and there's
                // no following element to consume, then the option
                // has no argument.
                self.unrecognised_opt = c;
                c = ':';
            } else {
                // Consume the next element.
                let val = self.argv[self.wopt_index];
                self.argv_opts.push(Cow::Borrowed(val));
                self.woptarg = Some(val);
                self.wopt_index += 1;
            }
        }

        self.remaining_text = empty_wstr();
        c
    }

    fn update_long_opt(
        &mut self,
        opt_found: &WOption,
        name_end: usize,
        longopt_index: &mut usize,
        option_index: usize,
    ) -> char {
        self.wopt_index += 1;
        assert!(matches!(self.remaining_text.char_at(name_end), '\0' | '='));

        if self.remaining_text.char_at(name_end) == '=' {
            if opt_found.arg_type == ArgType::NoArgument {
                self.remaining_text = empty_wstr();
                return ';';
            }
            self.woptarg = Some(self.remaining_text[(name_end + 1)..].into());
        } else if opt_found.arg_type == ArgType::RequiredArgument {
            if self.wopt_index < self.argv.len() {
                let val = self.argv[self.wopt_index];
                self.argv_opts.push(Cow::Borrowed(val));
                self.woptarg = Some(val);
                self.wopt_index += 1;
            } else {
                self.remaining_text = empty_wstr();
                return ':';
            }
        }

        self.remaining_text = empty_wstr();
        *longopt_index = option_index;
        opt_found.val
    }

    /// Find a matching long-named option.
    fn find_matching_long_opt(&self, name_end: usize) -> LongOptMatch<'opts> {
        let mut opt = None;
        let mut index = 0;
        let mut exact = false;
        let mut ambiguous = false;

        // Test all long options for either exact match or abbreviated matches.
        for (i, potential_match) in self.longopts.iter().enumerate() {
            // Check if current option is prefix of long opt
            if potential_match
                .name
                .starts_with(&self.remaining_text[..name_end])
            {
                if name_end == potential_match.name.len() {
                    // The option matches the text exactly, so we're finished.
                    opt = Some(*potential_match);
                    index = i;
                    exact = true;
                    break;
                } else if !self.strict_long_opts {
                    // It didn't match exactly, which counts only without strict long options.
                    if opt.is_none() {
                        // The option begins with the matching text, but is not
                        // exactly equal.
                        opt = Some(*potential_match);
                        index = i;
                    } else {
                        // There are multiple options that match the text non-exactly.
                        ambiguous = true;
                    }
                }
            }
        }

        opt.map_or(LongOptMatch::NoMatch, |opt| {
            if exact {
                LongOptMatch::Exact(opt, index)
            } else if ambiguous {
                LongOptMatch::Ambiguous
            } else {
                LongOptMatch::NonExact(opt, index)
            }
        })
    }

    /// Check for a matching long-named option.
    fn handle_long_opt(&mut self, longopt_index: &mut usize) -> Option<char> {
        let name_end = if let Some(index) = self.remaining_text.find(['=']) {
            index
        } else {
            self.remaining_text.len()
        };

        match self.find_matching_long_opt(name_end) {
            LongOptMatch::Exact(opt, index) | LongOptMatch::NonExact(opt, index) => {
                return Some(self.update_long_opt(&opt, name_end, longopt_index, index));
            }
            LongOptMatch::Ambiguous => {
                self.remaining_text = empty_wstr();
                self.wopt_index += 1;
                return Some('?');
            }
            LongOptMatch::NoMatch => {}
        }

        // If we can't find a long option, try to interpret it as a short option.
        // If it isn't a short option either, return an error.
        if self.argv[self.wopt_index].char_at(1) == '-'
            || !self
                .shortopts
                .as_char_slice()
                .contains(&self.remaining_text.char_at(0))
        {
            // Unknown option, assume remaining text is its argument
            // (it needs to be saved somewhere for argparse, but we cant save it in
            // self.remaining_text as that will break further parsing)
            self.woptarg = Some(&self.remaining_text[1..]);
            self.remaining_text = empty_wstr();
            self.wopt_index += 1;

            return Some('?');
        }

        None
    }

    /// Goes through `argv` to try and find options.
    ///
    /// Any element that begins with `-` or `--` and is not just `-` or `--` is an option
    /// element. The characters of this element (aside from the initial `-` or `--`) are
    /// option characters. Repeated calls return each option character successively.
    ///
    /// Options that begin with `--` are long-named. Long-named options can be abbreviated
    /// so long as the abbreviation is unique or is an exact match for some defined option.
    ///
    /// Arguments to options follow their option name, optionally separated by an `=`.
    ///
    /// `longopt_index` contains the index of the most recent long-named option
    /// found by the most recent call. Returns the next short-named option if
    /// found.
    fn wgetopt_inner(&mut self, longopt_index: &mut usize) -> Option<char> {
        if !self.initialised {
            self.initialise();
        }

        self.woptarg = None;
        if self.remaining_text.is_empty() {
            match self.next_argv() {
                NextArgv::UnpermutedNonOption => return Some(NON_OPTION_CHAR),
                NextArgv::Finished => return None,
                NextArgv::FoundOption => (),
            }
        }

        // We set things up so that `-f` is parsed as a short-named option if there
        // is a valid option to match it to, otherwise, if self.strict_long_opts is false,
        // we parse it as a long-named option. We also make sure that `-fu` is *not* parsed as
        // `-f` with an arg `u`.
        if !self.longopts.is_empty() && self.wopt_index < self.argv.len() {
            let arg = self.argv[self.wopt_index];

            let try_long =
                // matches options like `--foo`
                arg.char_at(0) == '-' && arg.char_at(1) == '-'
                // matches options like `-f` if `f` is not a valid shortopt.
                || (!self.strict_long_opts
                    && !self.shortopts.as_char_slice().contains(&arg.char_at(1)));

            if try_long {
                let retval = self.handle_long_opt(longopt_index);
                if retval.is_some() {
                    return retval;
                }
            }
        }

        Some(self.handle_short_opt())
    }
}

#[cfg(test)]
mod tests {
    use atomos_aosh_wcstringutil::join_strings;
    use atomos_aosh_widestring::{L, WString, wstr};

    use super::{ArgType, NON_OPTION_CHAR, WGetopter, WOption, wopt};

    /// What one reading of options found: each option with its argument, and the words that
    /// are no option, in the order the reader left them after the options.
    struct Read {
        options: Vec<(char, Option<WString>)>,
        operands: Vec<WString>,
    }

    /// Reads every option of `argv` by `shortopts` and `longopts`, strictly where `strict`.
    fn read_options(
        shortopts: &wstr,
        longopts: &[WOption<'_>],
        argv: &[&wstr],
        strict: bool,
    ) -> Read {
        let mut argv = argv.to_vec();
        let mut getopter = WGetopter::new(shortopts, longopts, &mut argv);
        getopter.strict_long_opts = strict;
        let mut options = vec![];
        while let Some(option) = getopter.next_opt() {
            options.push((option, getopter.woptarg.map(ToOwned::to_owned)));
        }
        let operands = getopter.argv[getopter.wopt_index..]
            .iter()
            .map(|word| (*word).to_owned())
            .collect();
        Read { options, operands }
    }

    /// The words of `texts`, as `read_options` lists those that are no option.
    fn words(texts: &[&str]) -> Vec<WString> {
        texts.iter().map(WString::from_str).collect()
    }

    /// An option and its argument, as `read_options` lists them.
    fn option(name: char, argument: Option<&str>) -> (char, Option<WString>) {
        (name, argument.map(WString::from_str))
    }

    /// Verifies: REQ-SHELL-458. Technique: exhaustive. Oracle: invariant.
    ///
    /// Exchanging moves the non-options skipped before the options scanned after them, for every
    /// split of every range of seven words, and leaves the indices at the moved words.
    #[test]
    fn exchanging_moves_the_skipped_non_options_after_the_options() {
        let base_argv = [
            L!("0"),
            L!("1"),
            L!("2"),
            L!("3"),
            L!("4"),
            L!("5"),
            L!("6"),
        ];
        let count = base_argv.len();
        for start in 0..=count {
            for mid in start..=count {
                for end in mid..=count {
                    let mut argv: Vec<&wstr> = base_argv.to_vec();
                    // After exchange, we expect the start..mid and mid..end ranges to be swapped.
                    let mut expected = argv[mid..end].to_vec();
                    expected.extend(argv[start..mid].iter());

                    let mut getopter = WGetopter::new(L!(""), &[], &mut argv);

                    getopter.first_nonopt = start;
                    getopter.last_nonopt = mid;
                    getopter.wopt_index = end;
                    getopter.exchange();

                    // Non-options were permuted to the end.
                    let options_scanned = end - mid;
                    assert_eq!(getopter.first_nonopt, start + options_scanned);
                    assert_eq!(getopter.last_nonopt, mid + options_scanned);
                    assert_eq!(getopter.wopt_index, end);
                    assert_eq!(&getopter.argv[start..end], expected);
                }
            }
        }
    }

    /// Verifies: REQ-SHELL-458. Technique: scenario. Oracle: specification.
    ///
    /// Under a leading `-` the words that are no option come back in order as arguments of the
    /// non-option character, and an option the reader does not know is said by `?` -- as `abbr
    /// --add emacsnw emacs -nw` reads, which once crashed the reader.
    #[test]
    fn words_in_order_come_back_with_an_unknown_option_among_them() {
        // Regression test for a crash.
        let short_options = L!("-a");
        let long_options = &[wopt(L!("add"), ArgType::NoArgument, 'a')];
        let mut argv = [
            L!("abbr"),
            L!("--add"),
            L!("emacsnw"),
            L!("emacs"),
            L!("-nw"),
        ];
        let mut getopter = WGetopter::new(short_options, long_options, &mut argv);
        let mut read = vec![];
        while let Some(opt) = getopter.next_opt() {
            // An unknown option is named by its word, the one before the reader's index.
            let word = if opt == '?' {
                Some(getopter.argv[getopter.wopt_index - 1])
            } else {
                getopter.woptarg
            };
            read.push((opt, word.map(ToOwned::to_owned)));
        }
        assert_eq!(
            read,
            [
                option('a', None),
                option(NON_OPTION_CHAR, Some("emacsnw")),
                option(NON_OPTION_CHAR, Some("emacs")),
                option('?', Some("-nw")),
            ]
        );
        let arguments: Vec<WString> = read[1..]
            .iter()
            .filter_map(|(_, word)| word.clone())
            .collect();
        assert_eq!(join_strings(&arguments, ' '), "emacsnw emacs -nw");
    }

    /// Verifies: REQ-SHELL-458. Technique: decision-table. Oracle: specification.
    ///
    /// Short options read as `getopt` reads them: bundled in one word, a required argument
    /// attached or in the next word, an optional one only attached, `--` ending the options,
    /// and the words that are no option -- what follows `--` among them, `--` itself not --
    /// kept in order after the options.
    #[test]
    fn short_options_bundle_and_take_their_arguments_attached_or_after() {
        let read = read_options(
            L!("ab:c::"),
            &[],
            &[
                L!("prog"),
                L!("-ab"),
                L!("x"),
                L!("-bvalue"),
                L!("-c"),
                L!("-cval"),
                L!("file"),
                L!("--"),
                L!("-a"),
            ],
            false,
        );
        assert_eq!(
            read.options,
            [
                option('a', None),
                option('b', Some("x")),
                option('b', Some("value")),
                option('c', None),
                option('c', Some("val")),
            ]
        );
        assert_eq!(read.operands, words(&["file", "-a"]));
    }

    /// Verifies: REQ-SHELL-458. Technique: decision-table. Oracle: specification.
    ///
    /// The words that are no option are moved after the options, a lone `-` among them; a
    /// leading `+` stops at the first of them; a leading `-` returns each in its place; an
    /// unknown option is `?` and a required argument missing at the end `:`.
    #[test]
    fn words_that_are_no_option_follow_the_options_as_the_ordering_says() {
        let permuted = read_options(
            L!("a"),
            &[],
            &[L!("prog"), L!("one"), L!("-a"), L!("-"), L!("two")],
            false,
        );
        assert_eq!(permuted.options, [option('a', None)]);
        assert_eq!(permuted.operands, words(&["one", "-", "two"]));

        let in_order = read_options(L!("+a"), &[], &[L!("prog"), L!("one"), L!("-a")], false);
        assert_eq!(in_order.options, Vec::new());
        assert_eq!(in_order.operands, words(&["one", "-a"]));

        let returned = read_options(
            L!("-a"),
            &[],
            &[L!("prog"), L!("one"), L!("-a"), L!("two")],
            false,
        );
        assert_eq!(
            returned.options,
            [
                option(NON_OPTION_CHAR, Some("one")),
                option('a', None),
                option(NON_OPTION_CHAR, Some("two")),
            ]
        );
        assert_eq!(returned.operands, Vec::<WString>::new());

        let refused = read_options(L!("ab:"), &[], &[L!("prog"), L!("-x"), L!("-b")], false);
        assert_eq!(refused.options, [option('?', None), option(':', None)]);
    }

    /// Verifies: REQ-SHELL-97, REQ-SHELL-458. Technique: decision-table. Oracle: specification.
    ///
    /// A long option is read by its full name or an unambiguous prefix, with one dash where its
    /// first letter is no short option, its argument after `=` or, where required, in the next
    /// word, an optional one only after `=`; an ambiguous prefix is `?`, a value given to an
    /// option that takes none `;` and a required argument missing at the end `:`.
    #[test]
    fn long_options_take_unambiguous_prefixes_and_their_arguments() {
        let long_options = [
            wopt(L!("add"), ArgType::NoArgument, 'a'),
            wopt(L!("all"), ArgType::NoArgument, 'A'),
            wopt(L!("name"), ArgType::RequiredArgument, 'n'),
            wopt(L!("colour"), ArgType::OptionalArgument, 'c'),
        ];
        let read = read_options(
            L!("an:"),
            &long_options,
            &[
                L!("prog"),
                L!("--name=x"),
                L!("--name"),
                L!("y"),
                L!("--na=z"),
                L!("--colour"),
                L!("--colour=red"),
                L!("-colour=blue"),
                L!("--a"),
                L!("--add=1"),
                L!("--name"),
            ],
            false,
        );
        assert_eq!(
            read.options,
            [
                option('n', Some("x")),
                option('n', Some("y")),
                option('n', Some("z")),
                option('c', None),
                option('c', Some("red")),
                option('c', Some("blue")),
                option('?', None),
                option(';', None),
                option(':', None),
            ]
        );
        assert_eq!(read.operands, Vec::<WString>::new());
    }

    /// Verifies: REQ-SHELL-97. Technique: decision-table. Oracle: specification.
    ///
    /// Under strict long options a long option is read by its full name alone and only after
    /// two dashes, and the index of the long option found is told beside it.
    #[test]
    fn strict_long_options_take_full_names_after_two_dashes_only() {
        let long_options = [
            wopt(L!("name"), ArgType::RequiredArgument, 'n'),
            wopt(L!("colour"), ArgType::NoArgument, 'c'),
        ];
        let read = read_options(
            L!("n:"),
            &long_options,
            &[L!("prog"), L!("--na=z"), L!("--name=v")],
            true,
        );
        let options: Vec<char> = read.options.iter().map(|(name, _)| *name).collect();
        assert_eq!(options, ['?', 'n']);
        assert_eq!(read.options[1], option('n', Some("v")));

        let mut argv = [L!("prog"), L!("-colour")];
        let mut getopter = WGetopter::new(L!("n:"), &long_options, &mut argv);
        getopter.strict_long_opts = true;
        assert_eq!(getopter.next_opt(), Some('?'));
        assert_eq!(getopter.unrecognised_opt, 'c');

        let mut argv = [L!("prog"), L!("--colour"), L!("-n"), L!("v")];
        let mut getopter = WGetopter::new(L!("n:"), &long_options, &mut argv);
        getopter.strict_long_opts = true;
        assert_eq!(getopter.next_opt_indexed(), Some(('c', Some(1))));
        assert_eq!(getopter.next_opt_indexed(), Some(('n', None)));
        assert_eq!(getopter.woptarg, Some(L!("v")));
        assert_eq!(getopter.next_opt_indexed(), None);
        assert!(format!("{getopter:?}").starts_with("WGetopter"));
    }

    /// Verifies: REQ-SHELL-458. Technique: state-transition. Oracle: invariant.
    ///
    /// Once `--` has ended the options, reading again finds no option and leaves the index at
    /// the first word after `--`, a second `--` there read as a word, whether a leading `+`
    /// stops at the first word that is no option or a leading `-` returns such words in place.
    #[test]
    fn reading_again_after_the_options_ended_finds_none_and_keeps_the_words() {
        for shortopts in [L!("+a"), L!("-a")] {
            let mut argv = [L!("prog"), L!("-a"), L!("--"), L!("--")];
            let mut getopter = WGetopter::new(shortopts, &[], &mut argv);
            assert_eq!(getopter.next_opt(), Some('a'), "{shortopts}");
            for _ in 0..2 {
                assert_eq!(getopter.next_opt(), None, "{shortopts}");
                assert_eq!(getopter.wopt_index, 3, "{shortopts}");
                assert_eq!(getopter.argv[3..], [L!("--")], "{shortopts}");
            }
        }
    }

    /// Verifies: REQ-SHELL-458. Technique: scenario. Oracle: specification.
    ///
    /// After an unknown option inside a bundle the reader's index stands past the bundle's
    /// word, so that the word can be named, and the bundle's further characters are still read
    /// as its short options -- not, with the next word, as a long option.
    #[test]
    fn a_bundle_goes_on_as_short_options_after_an_unknown_one() {
        let long_options = [wopt(L!("long"), ArgType::NoArgument, 'l')];
        let mut argv = [L!("prog"), L!("-azb"), L!("-xy")];
        let mut getopter = WGetopter::new(L!("ab"), &long_options, &mut argv);
        assert_eq!(getopter.next_opt(), Some('a'));
        assert_eq!(getopter.next_opt(), Some('?'));
        assert_eq!(getopter.unrecognised_opt, 'z');
        assert_eq!(getopter.argv[getopter.wopt_index - 1], L!("-azb"));
        assert_eq!(getopter.next_opt(), Some('b'));
        assert_eq!(getopter.woptarg, None);
    }
}

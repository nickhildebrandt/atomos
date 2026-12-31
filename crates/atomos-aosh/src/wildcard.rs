// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/wildcard.rs`; the message catalogue's look-up and
//! every other platform's code cut, English only; a file's description read by
//! its path.
//!
//! Wildcard matching and expansion: `*`, `**` and `?` matched against file
//! names and expanded over the file tree, and the wildcard completion of a
//! word's tail (fish 4.10.0 `doc_src/language.rst`, "Wildcards").
//!
//! A module of its own because both expansion (`expand`'s last stage) and
//! completion (`complete`) match wildcards, each in its own way: expansion
//! wants every path a pattern names, completion every name a partial word
//! may become.

use std::{
    borrow::Cow,
    cell::{Cell, LazyCell, RefCell},
    cmp::Ordering,
    collections::HashMap,
};

use atomos_aosh_common::{UnescapeFlags, UnescapeStringStyle, unescape_string};
use atomos_aosh_fallback::wcscasecmp;
use atomos_aosh_feature_flags::{FeatureFlag, feature_test};
use atomos_aosh_wcstringutil::{CaseSensitivity, StringFuzzyMatch, string_fuzzy_match_string};
use atomos_aosh_widestring::{ANY_CHAR, ANY_STRING, ANY_STRING_RECURSIVE};
use atomos_syscall::fs::Access;

use crate::{
    complete::{
        CompleteFlags, Completion, CompletionReceiver, PROG_COMPLETE_SEP, ReplacementScope,
        WantsSuffix, WillReplaceToken,
    },
    expand::ExpandFlags,
    prelude::*,
    wutil::{
        dir_iter::{DirEntry, DirEntryType},
        lwstat, waccess,
    },
};

const COMPLETE_EXEC_DESC: &wstr = L!("command");
const COMPLETE_EXEC_LINK_DESC: &wstr = L!("command link");
const COMPLETE_FILE_DESC: &wstr = L!("file");
const COMPLETE_SYMLINK_DESC: &wstr = L!("symlink");
const COMPLETE_DIRECTORY_SYMLINK_DESC: &wstr = L!("dir symlink");
const COMPLETE_DIRECTORY_DESC: &wstr = L!("directory");

/// How a wildcard's matching or expansion ended: what expansion and
/// completion report to their callers, who turn a cancel or an overflow
/// into their own result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WildcardResult {
    /// The wildcard did not match.
    NoMatch,
    /// The wildcard did match.
    Match,
    /// Expansion was cancelled (e.g. control-C).
    Cancel,
    /// Expansion produced too many results.
    Overflow,
}

/// The description of a completion: the one embedded after
/// `PROG_COMPLETE_SEP` in the completion itself (which is cut off it), or
/// the description function's, where descriptions are asked for.
fn resolve_description(
    full_completion: &wstr,
    completion: &mut &wstr,
    expand_flags: ExpandFlags,
    description_func: Option<&dyn Fn(&wstr) -> WString>,
) -> WString {
    if let Some(complete_sep_loc) = completion.find_char(PROG_COMPLETE_SEP) {
        // This completion has an embedded description, do not use the generic description.
        let description = completion[complete_sep_loc + 1..].to_owned();
        *completion = &completion[..complete_sep_loc];
        return description;
    }

    if let Some(f) = description_func
        && expand_flags.gen_descriptions
    {
        return f(full_completion);
    }

    WString::new()
}

/// What every step of one wildcard completion shares: the whole string
/// being completed, the description function and the expansion's flags.
struct WcCompletePack<'orig, 'f> {
    orig: &'orig wstr,
    desc_func: Option<&'f dyn Fn(&wstr) -> WString>,
    expand_flags: ExpandFlags,
    /// The flags the completion began with; within it, a case-insensitive
    /// literal changes them to replace the token.
    flags: CompleteFlags,
    /// What each place tried gave. A place is a suffix of the string and
    /// one of the wildcard, by their lengths, and whether a literal matched
    /// ignoring case on the way to it; it gives the same whatever way the
    /// walk reached it, so it is tried once and its completions added once:
    /// the walk tries each place at most once, where every `*` trying every
    /// split again took exponential time (security review S2's S2-17:
    /// `*a*a*a*b` against a name of 200 characters took more than 20 s).
    tried: RefCell<HashMap<(usize, usize, bool), Tried>>,
    /// How many exact or prefix matches of the same case the walk has
    /// reached, a place tried before counting its own again: the minimal
    /// match a `*` stops at (fish-shell issue 929).
    prefix_matches: Cell<usize>,
}

/// What a place of a wildcard completion gave.
#[derive(Clone, Copy)]
enum Tried {
    /// It matched nothing.
    NoMatch,
    /// It matched, and reached `prefix_matches` matches of the same case
    /// that are exact or a prefix.
    Match { prefix_matches: usize },
}

/// Matches the string against the wildcard, and if the wildcard is a possible completion of the
/// string, the remainder of the string is inserted into the out vector.
///
/// We ignore `ANY_STRING_RECURSIVE` here. The consequence is that you cannot tab complete `**`
/// wildcards. This is historic behaviour. `is_first_call` is true only for the outermost call.
fn wildcard_complete_internal(
    s: &wstr,
    wc: &wstr,
    params: &WcCompletePack,
    flags: CompleteFlags,
    // it is easier to recurse with this over taking it by value
    out: Option<&mut CompletionReceiver>,
    is_first_call: bool,
) -> WildcardResult {
    // Maybe early out for hidden files. We require that the wildcard match these exactly (i.e. a
    // dot); ANY_STRING not allowed.
    if is_first_call
        && !params.expand_flags.allow_nonliteral_leading_dot
        && s.char_at(0) == '.'
        && wc.char_at(0) != '.'
    {
        return WildcardResult::NoMatch;
    }

    let place = (s.len(), wc.len(), flags != params.flags);
    let tried = params.tried.borrow().get(&place).copied();
    match tried {
        Some(Tried::NoMatch) => return WildcardResult::NoMatch,
        Some(Tried::Match { prefix_matches }) => {
            params
                .prefix_matches
                .set(params.prefix_matches.get() + prefix_matches);
            return WildcardResult::Match;
        }
        None => {}
    }
    let before = params.prefix_matches.get();
    let result = wildcard_complete_at(s, wc, params, flags, out);
    let tried = match result {
        WildcardResult::NoMatch => Tried::NoMatch,
        WildcardResult::Match => Tried::Match {
            prefix_matches: params.prefix_matches.get() - before,
        },
        WildcardResult::Cancel | WildcardResult::Overflow => return result,
    };
    params.tried.borrow_mut().insert(place, tried);
    result
}

/// [`wildcard_complete_internal`] past its hidden file's check and its
/// memory of the places tried.
fn wildcard_complete_at(
    s: &wstr,
    wc: &wstr,
    params: &WcCompletePack,
    flags: CompleteFlags,
    out: Option<&mut CompletionReceiver>,
) -> WildcardResult {
    // Locate the next wildcard character and its position, e.g. ANY_CHAR or ANY_STRING.
    let next_wildcard = wc
        .chars()
        .enumerate()
        .find(|&(_, c)| matches!(c, ANY_CHAR | ANY_STRING | ANY_STRING_RECURSIVE));

    match next_wildcard {
        // No more wildcards at all. This includes the empty string.
        None => complete_without_wildcard(s, wc, params, flags, out),
        Some((0, ANY_CHAR)) => {
            if s.is_empty() {
                return WildcardResult::NoMatch;
            }
            wildcard_complete_internal(s.slice_from(1), wc.slice_from(1), params, flags, out, false)
        }
        Some((0, ANY_STRING)) => complete_any_string(s, wc, params, flags, out),
        // The one wildcard left, ANY_STRING_RECURSIVE: we don't even try with this one.
        Some((0, _)) => WildcardResult::NoMatch,
        Some((literal_len, _)) => {
            complete_after_literal_prefix(s, wc, literal_len, params, flags, out)
        }
    }
}

/// The wildcard has no wildcard character left: match it against the string
/// as a prefix (or fuzzily, where allowed), and add the completion.
fn complete_without_wildcard(
    s: &wstr,
    wc: &wstr,
    params: &WcCompletePack,
    flags: CompleteFlags,
    out: Option<&mut CompletionReceiver>,
) -> WildcardResult {
    // Try matching
    let Some(m) = string_fuzzy_match_string(wc, s, false) else {
        return WildcardResult::NoMatch;
    };

    // If we're not allowing fuzzy match, then we require a prefix match.
    let needs_prefix_match = !params.expand_flags.fuzzy_match;
    if needs_prefix_match && !m.is_exact_or_prefix() {
        return WildcardResult::NoMatch;
    }

    // The match was successful. If the string is not requested we're done.
    let Some(out) = out else {
        return WildcardResult::Match;
    };

    add_completion(s, wc, params, flags, out, m)
}

/// Add the completion of `s` by the wildcard `wc`, which matched it as `m`.
fn add_completion(
    s: &wstr,
    wc: &wstr,
    params: &WcCompletePack,
    flags: CompleteFlags,
    out: &mut CompletionReceiver,
    m: StringFuzzyMatch,
) -> WildcardResult {
    let full_replacement = m.requires_full_replacement() || flags.replaces_token();

    // If we are not replacing the token, be careful to only store the part of the string after
    // the wildcard.
    assert!(
        !full_replacement || wc.len() <= s.len(),
        "a match that replaces its token is no longer than the string it matched"
    );
    let mut out_completion = if full_replacement {
        params.orig
    } else {
        s.slice_from(wc.len())
    };
    let out_desc = resolve_description(
        params.orig,
        &mut out_completion,
        params.expand_flags,
        params.desc_func,
    );

    if m.is_exact_or_prefix() && m.case_fold == CaseSensitivity::Sensitive {
        params.prefix_matches.set(params.prefix_matches.get() + 1);
    }
    // Note: out_completion may be empty if the completion really is empty, e.g. tab-completing
    // 'foo' when a file 'foo' exists.
    if out
        .add(Completion::new(
            out_completion.to_owned(),
            out_desc,
            m,
            flags,
        ))
        .is_err()
    {
        return WildcardResult::Overflow;
    }
    WildcardResult::Match
}

/// The wildcard begins with `literal_len` ordinary characters: match them
/// against the string's start, exactly or ignoring case, then go on after
/// them.
fn complete_after_literal_prefix(
    s: &wstr,
    wc: &wstr,
    literal_len: usize,
    params: &WcCompletePack,
    flags: CompleteFlags,
    out: Option<&mut CompletionReceiver>,
) -> WildcardResult {
    // The literal portion of a wildcard cannot be longer than the string itself,
    // e.g. `abc*` can never match a string that is only two characters long.
    if literal_len >= s.len() {
        return WildcardResult::NoMatch;
    }

    let (s_pre, s_suf) = s.split_at(literal_len);
    let (wc_pre, wc_suf) = wc.split_at(literal_len);

    // Here we have a non-wildcard prefix. Note that we don't do fuzzy matching for stuff before
    // a wildcard, so just do case comparison and then recurse.
    if s_pre == wc_pre {
        // Normal match.
        return wildcard_complete_internal(s_suf, wc_suf, params, flags, out, false);
    }

    if wcscasecmp(s_pre, wc_pre) == Ordering::Equal {
        // Case insensitive match.
        return wildcard_complete_internal(
            s_suf,
            wc_suf,
            params,
            CompleteFlags {
                replaces: Some(ReplacementScope::Token(WillReplaceToken::default())),
                ..flags
            },
            out,
            false,
        );
    }

    WildcardResult::NoMatch
}

/// The wildcard begins with `*`: try every place in the string its rest
/// could start at.
fn complete_any_string(
    s: &wstr,
    wc: &wstr,
    params: &WcCompletePack,
    flags: CompleteFlags,
    mut out: Option<&mut CompletionReceiver>,
) -> WildcardResult {
    // Hackish. If this is the last character of the wildcard, then just complete with
    // the empty string. This fixes cases like "f*<tab>" -> "f*o".
    if wc.len() == 1 {
        return wildcard_complete_internal(L!(""), L!(""), params, flags, out, false);
    }

    // Try all submatches. fish-shell issue 929: if the recursive call gives us a prefix match,
    // just stop. This is sloppy - what we really want to do is say, once we've seen a
    // match of a particular type, ignore all matches of that type further down the
    // string, such that the wildcard produces the "minimal match.".
    let mut has_match = false;
    for i in 0..s.len() {
        let before_count = params.prefix_matches.get();
        let submatch_res = wildcard_complete_internal(
            s.slice_from(i),
            wc.slice_from(1),
            params,
            flags,
            out.as_deref_mut(),
            false,
        );

        match submatch_res {
            WildcardResult::NoMatch => {}
            WildcardResult::Match => {
                has_match = true;
                // If out is NULL, we don't care about the actual matches. If out is not
                // NULL but we have a prefix match, stop there.
                if out.is_none() || params.prefix_matches.get() > before_count {
                    return WildcardResult::Match;
                }
            }
            // Note early return
            WildcardResult::Cancel | WildcardResult::Overflow => return submatch_res,
        }
    }

    if has_match {
        WildcardResult::Match
    } else {
        WildcardResult::NoMatch
    }
}

/// Complete the string `s` by the wildcard `wc`: whether the wildcard
/// matches `s` as a possible completion, and where `out` is given, the
/// completion added to it, its description from `desc_func` or the one
/// embedded in `s`. `complete` asks it of every candidate a completion
/// rule offers.
#[expect(
    clippy::must_use_candidate,
    reason = "complete.rs's caller reads the completions it adds to `out`, not the result"
)]
pub fn wildcard_complete(
    s: &wstr,
    wc: &wstr,
    desc_func: Option<&dyn Fn(&wstr) -> WString>,
    out: Option<&mut CompletionReceiver>,
    expand_flags: ExpandFlags,
    flags: CompleteFlags,
) -> WildcardResult {
    let params = WcCompletePack {
        orig: s,
        desc_func,
        expand_flags,
        flags,
        tried: RefCell::new(HashMap::new()),
        prefix_matches: Cell::new(0),
    };

    wildcard_complete_internal(s, wc, &params, flags, out, true)
}

/// The description of the file at `path` a completion names: a command, a
/// link to one, a link, a link to a directory, a directory or a file.
///
/// It assumes the file exists and won't run `stat()` to confirm. `is_dir`
/// says whether the file is a directory (perhaps behind a link), `is_link`
/// whether it is a link, and `definitely_executable` whether it is known to
/// be executable (otherwise it is asked of `path`).
fn file_get_desc(
    path: &wstr,
    is_dir: bool,
    is_link: bool,
    definitely_executable: bool,
) -> &'static wstr {
    let is_executable =
        |path: &wstr| -> bool { definitely_executable || waccess(path, Access::EXEC_OK).is_ok() };

    if is_link {
        if is_dir {
            COMPLETE_DIRECTORY_SYMLINK_DESC
        } else if is_executable(path) {
            COMPLETE_EXEC_LINK_DESC
        } else {
            COMPLETE_SYMLINK_DESC
        }
    } else if is_dir {
        COMPLETE_DIRECTORY_DESC
    } else if is_executable(path) {
        COMPLETE_EXEC_DESC
    } else {
        COMPLETE_FILE_DESC
    }
}

/// Test if the given file is an executable (if `executables_only`) or directory (if
/// `directories_only`). If it matches, call `wildcard_complete()` with some description that we
/// make up. Note that the filename came from a `readdir()` call, so we know it exists.
fn wildcard_test_flags_then_complete(
    filepath: &wstr,
    filename: &wstr,
    wc: &wstr,
    expand_flags: ExpandFlags,
    out: &mut CompletionReceiver,
    entry: &DirEntry,
) -> bool {
    let executables_only = expand_flags.executables_only();
    let need_directory = expand_flags.directories_only();
    let mut flags = CompleteFlags::default();
    if expand_flags.no_space_for_unclosed_brace {
        flags.wants_suffix = WantsSuffix::No;
    }

    // Check if it will match before stat().
    if wildcard_complete(filename, wc, None, None, expand_flags, flags) != WildcardResult::Match {
        return false;
    }

    if need_directory && !entry.is_dir() {
        return false;
    }

    // regular file *excludes* broken links - we have no use for them as commands.
    let is_regular_file = LazyCell::new(|| {
        entry
            .check_type()
            .is_some_and(|x| x == DirEntryType::Regular)
    });
    let is_executable =
        LazyCell::new(|| *is_regular_file && waccess(filepath, Access::EXEC_OK).is_ok());
    if executables_only && !*is_executable {
        return false;
    }

    let filepath_stat = LazyCell::new(|| lwstat(filepath));

    // Compute the description.
    // This is effectively only for command completions,
    // because we disable descriptions for regular file completions.
    let desc = if expand_flags.gen_descriptions {
        let is_link: bool = match entry.is_possible_link() {
            Some(n) => n,
            None => {
                // We do not know it's a link from the d_type,
                // so we will have to do an lstat().
                if let Ok(md) = filepath_stat.as_ref() {
                    md.is_symlink()
                } else {
                    // This file is no longer be usable, skip it.
                    return false;
                }
            }
        };
        // If we have executables_only, we already checked waccess above,
        // so we tell file_get_desc that this file is definitely executable so it can skip the check.
        // Its path, not its name alone: fish 4.10.0 asked whether the name was executable
        // relative to the Shell's working directory, not the file's.
        Some(file_get_desc(filepath, entry.is_dir(), is_link, executables_only).to_owned())
    } else {
        None
    };

    // Append a / if this is a directory. Note this requirement may be the only reason we have to
    // call stat() in some cases.
    let desc_func = |_: &wstr| match desc.as_ref() {
        Some(d) => d.to_owned(),
        None => WString::new(),
    };
    let desc_func: Option<&dyn Fn(&wstr) -> WString> = Some(&desc_func);

    let filename = if entry.is_dir() {
        flags.wants_suffix = WantsSuffix::No;
        Cow::Owned(filename.to_owned() + L!("/"))
    } else {
        Cow::Borrowed(filename)
    };

    wildcard_complete(&filename, wc, desc_func, Some(out), expand_flags, flags)
        == WildcardResult::Match
}

/// The expansion of a wildcard over the file tree, its state private to it.
mod expander {
    use std::collections::HashSet;

    use atomos_aosh_wcstringutil::string_fuzzy_match_string;
    use atomos_aosh_widestring::ANY_STRING_RECURSIVE;
    use atomos_syscall::fs::Access;

    use super::{
        WildcardResult, wildcard_has_internal, wildcard_match, wildcard_test_flags_then_complete,
    };
    use crate::{
        complete::CompletionReceiver,
        expand::{ExpandFlags, ForCdArgument, PathFilter},
        path::append_path_component,
        prelude::*,
        wutil::{
            DevInode,
            dir_iter::{DirEntry, DirIter, HeldDirectory, Links},
            lwstat, normalise_path, waccess,
        },
    };

    /// The wildcard `wc` split at its first slash: its first segment, and what follows the slash,
    /// where there is one.
    fn split_segment(wc: &wstr) -> (&wstr, Option<&wstr>) {
        match wc.find_char('/') {
            Some(next_slash) => {
                let (segment, remainder) = wc.split_at(next_slash);
                (segment, Some(remainder.slice_from(1)))
            }
            None => (wc, None),
        }
    }

    /// State associated with expanding a path.
    /// This may be different for different paths discovered during expansion,
    /// and so it is passed along in the recursive invocations and not stored.
    #[derive(Clone, Copy, Default)]
    pub(super) struct ParentInfo {
        /// Whether some parent expansion is fuzzy, and therefore completions always prepend their
        /// prefix.
        has_fuzzy_ancestor: bool,
    }

    /// A stateful object for expanding wildcards.
    pub(super) struct WildCardExpander<'e> {
        /// A function to call to check cancellation.
        cancel_checker: &'e mut dyn FnMut() -> bool,
        /// The working directory to resolve paths against
        working_directory: &'e wstr,
        /// The set of items we have resolved, used to efficiently avoid duplication.
        completion_set: HashSet<WString>,
        /// The set of (device, inode) pairs we have visited, used to avoid symlink loops.
        visited_files: HashSet<DevInode>,
        /// Flags controlling expansion.
        flags: ExpandFlags,
        /// Resolved items get inserted into here. This is transient of course.
        resolved_completions: &'e mut CompletionReceiver,
        /// Whether we have been interrupted.
        did_interrupt: bool,
        /// Whether we have overflowed.
        did_overflow: bool,
        /// Whether we have successfully added any completions.
        did_add: bool,
    }

    impl<'e> WildCardExpander<'e> {
        /// An expander of wildcards relative to `working_directory`, adding what it finds to
        /// `resolved_completions` (never one that is there already).
        pub(super) fn new(
            working_directory: &'e wstr,
            flags: ExpandFlags,
            cancel_checker: &'e mut dyn FnMut() -> bool,
            resolved_completions: &'e mut CompletionReceiver,
        ) -> Self {
            Self {
                cancel_checker,
                working_directory,
                completion_set: resolved_completions
                    .iter()
                    .map(|c| c.completion.clone())
                    .collect(),
                visited_files: HashSet::new(),
                flags,
                resolved_completions,
                did_add: false,
                did_interrupt: false,
                did_overflow: false,
            }
        }

        /// The real implementation of wildcard expansion is in this function. Other functions are just
        /// wrappers around this one.
        ///
        /// This function traverses the relevant directory tree looking for matches, and recurses when
        /// needed to handle wildcards spanning multiple components and recursive wildcards.
        ///
        /// `base_dir` is the "working directory" against which the wildcard is to be resolved, `wc`
        /// the wildcard string itself, e.g. `foo*bar/baz` (where `*` is actually `ANY_STRING`).
        /// `effective_prefix` is the string that should be prepended for completions that replace
        /// their token: usually the same thing as the original wildcard, but for fuzzy matching,
        /// we expand intermediate segments; it is always either empty, or ends with a slash.
        /// `info` is the parent info for expansion of this path, such as whether we have a fuzzy
        /// ancestor. `held` is `base_dir` held open where the walk went into it from its parent:
        /// what is read or opened in `base_dir` is then read or opened in that directory, never
        /// looked up by its path again (security review S2's S2-05).
        pub(super) fn expand(
            &mut self,
            base_dir: &wstr,
            wc: &wstr,
            effective_prefix: &wstr,
            info: ParentInfo,
            held: Option<&HeldDirectory>,
        ) {
            if self.interrupted_or_overflowed() {
                return;
            }

            // Get the current segment and compute interesting properties about it.
            let (wc_segment, wc_remainder) = split_segment(wc);

            let segment_has_wildcards = wildcard_has_internal(wc_segment);

            match wc_remainder {
                None if wc_segment.is_empty() => {
                    self.expand_trailing_slash(base_dir, effective_prefix, info, held);
                }
                Some(wc_remainder) if wc_segment.is_empty() => {
                    let mut prefix = effective_prefix.to_owned();
                    prefix.push('/');
                    self.expand(base_dir, wc_remainder, &prefix, info, held);
                }
                Some(wc_remainder) if !segment_has_wildcards => {
                    self.expand_literal_intermediate_segment(
                        base_dir,
                        wc_segment,
                        wc_remainder,
                        effective_prefix,
                        info,
                        held,
                    );
                }
                // Either a wildcard intermediate segment or the last segment.
                _ => self.expand_wildcard_segment(base_dir, wc, effective_prefix, info, held),
            }
        }

        /// Expand a literal intermediate segment, falling back to a fuzzy match where nothing was
        /// found and fuzzy matching is asked for. Note that we may not be able to actually read
        /// the directory (fish-shell issue 2099). Inside a directory the walk holds, the segment
        /// is opened in it, a link it names followed as written; one that cannot be opened there
        /// holds nothing the walk could find.
        fn expand_literal_intermediate_segment(
            &mut self,
            base_dir: &wstr,
            wc_segment: &wstr,
            wc_remainder: &wstr,
            effective_prefix: &wstr,
            info: ParentInfo,
            held: Option<&HeldDirectory>,
        ) {
            // Absolute path of the intermediate directory
            let intermediate_dirpath: WString = base_dir.to_owned() + wc_segment + L!("/");

            // This just trumps everything
            let before = self.resolved_completions.len();
            let prefix: WString = effective_prefix.to_owned() + wc_segment + L!("/");
            match held {
                None => self.expand(&intermediate_dirpath, wc_remainder, &prefix, info, None),
                Some(held) => {
                    if let Ok(intermediate) =
                        HeldDirectory::beneath(held.fd(), wc_segment, Links::Followed)
                    {
                        self.expand(
                            &intermediate_dirpath,
                            wc_remainder,
                            &prefix,
                            info,
                            Some(&intermediate),
                        );
                    }
                }
            }

            // Maybe try a fuzzy match (fish-shell issue 94) if nothing was found with the
            // literal match. Respect EXPAND_NO_DIRECTORY_ABBREVIATIONS (fish-shell issue 2413).
            // Don't do fuzzy matches if the literal segment was valid (fish-shell issue 3211)
            if self.flags.fuzzy_match
                && self.resolved_completions.len() == before
                && waccess(&intermediate_dirpath, Access::empty()).is_err()
            {
                assert!(
                    self.flags.for_completions,
                    "fuzzy matching is asked for completions alone"
                );
                if let Ok(mut base_dir_iter) = self.open_dir(base_dir, false, held) {
                    self.expand_literal_intermediate_segment_with_fuzz(
                        base_dir,
                        &mut base_dir_iter,
                        wc_segment,
                        wc_remainder,
                        effective_prefix,
                        info,
                    );
                }
            }
        }

        /// Expand a nonempty segment that holds a wildcard or is the last one; `wc` is the whole
        /// wildcard this segment begins.
        fn expand_wildcard_segment(
            &mut self,
            base_dir: &wstr,
            wc: &wstr,
            effective_prefix: &wstr,
            info: ParentInfo,
            held: Option<&HeldDirectory>,
        ) {
            let (wc_segment, wc_remainder) = split_segment(wc);
            if let Some(wc_remainder) = wc_remainder
                && matches!(wc_segment.as_char_slice(), [ANY_STRING_RECURSIVE])
            {
                // Hack for fish-shell issue 7222. This is an intermediate wc segment that is
                // exactly **. The tail matches in subdirectories as normal, but also the current
                // directory.
                // That is, '**/bar' may match 'bar' and 'foo/bar'.
                // Implement this by matching the wildcard tail only, in this directory.
                // Note if the segment is not exactly ANY_STRING_RECURSIVE then the segment may only
                // match subdirectories.
                self.expand(base_dir, wc_remainder, effective_prefix, info, held);
                if self.interrupted_or_overflowed() {
                    return;
                }
            }

            // return "." and ".." entries if we're doing completions
            let Ok(mut dir) = self.open_dir(
                base_dir, /* return . and .. */
                self.flags.for_completions,
                held,
            ) else {
                return;
            };

            if let Some(wc_remainder) = wc_remainder {
                // Not the last segment, nonempty wildcard.
                self.expand_intermediate_segment(
                    base_dir,
                    &mut dir,
                    wc_segment,
                    wc_remainder,
                    effective_prefix,
                    info,
                );
            } else {
                // Last wildcard segment, nonempty wildcard.
                self.expand_last_segment(base_dir, &mut dir, wc_segment, effective_prefix, info);
            }

            let Some(recursive_at) = wc_segment.find_char(ANY_STRING_RECURSIVE) else {
                return;
            };

            // Apply the recursive **.
            // Construct a "head + any" wildcard for matching stuff in this directory, and an
            // "any + tail" wildcard for matching stuff in subdirectories. Note that the
            // ANY_STRING_RECURSIVE character is present in both the head and the tail.
            let head_any = wc_segment.slice_to(recursive_at + 1);
            let any_tail = wc.slice_from(recursive_at);

            dir.rewind();
            self.expand_intermediate_segment(
                base_dir,
                &mut dir,
                head_any,
                any_tail,
                effective_prefix,
                info,
            );
        }

        /// How the expansion ended: cancelled, overflowed, matched or not.
        pub(super) fn status_code(&self) -> WildcardResult {
            if self.did_interrupt {
                WildcardResult::Cancel
            } else if self.did_overflow {
                WildcardResult::Overflow
            } else if self.did_add {
                WildcardResult::Match
            } else {
                WildcardResult::NoMatch
            }
        }
    }

    impl WildCardExpander<'_> {
        /// We are a trailing slash - expand at the end.
        fn expand_trailing_slash(
            &mut self,
            base_dir: &wstr,
            prefix: &wstr,
            info: ParentInfo,
            held: Option<&HeldDirectory>,
        ) {
            if self.interrupted_or_overflowed() {
                return;
            }

            if !self.flags.for_completions {
                // Trailing slash and not accepting incomplete, e.g. `echo /xyz/`. Insert this file
                // after checking it exists: a directory the walk holds does.
                if held.is_some() || waccess(base_dir, Access::empty()).is_ok() {
                    self.add_expansion_result(base_dir.to_owned());
                }
                return;
            }
            // Trailing slashes and accepting incomplete, e.g. `echo /xyz/<tab>`. Everything is added.
            let Ok(mut dir) = self.open_dir(base_dir, false, held) else {
                return;
            };

            self.expand_last_segment(base_dir, &mut dir, L!(""), prefix, info);
        }

        /// Given a directory `base_dir`, which is opened as `base_dir_iter`, expand an intermediate
        /// segment of the wildcard. Treat `ANY_STRING_RECURSIVE` as `ANY_STRING`. `wc_segment` is
        /// the wildcard segment for this directory, `wc_remainder` is the wildcard for
        /// subdirectories, `prefix` is the prefix for completions.
        fn expand_intermediate_segment(
            &mut self,
            base_dir: &wstr,
            base_dir_iter: &mut DirIter,
            wc_segment: &wstr,
            wc_remainder: &wstr,
            prefix: &wstr,
            info: ParentInfo,
        ) {
            let recursive = wc_segment.contains(ANY_STRING_RECURSIVE);
            let is_final = wc_remainder.is_empty() && !recursive;
            // A directory `**` goes into is opened in this one with no link followed, so that a
            // name swapped for a link after the look below is not walked: the open refuses it
            // (security review S2's S2-05). `*` follows links, as it always did.
            let links = if recursive {
                Links::Refused
            } else {
                Links::Followed
            };
            while !self.interrupted_or_overflowed() {
                let Some(Ok(entry)) = base_dir_iter.next() else {
                    break;
                };
                // Note that it's critical we ignore leading dots here, else we may descend into . and ..
                if !wildcard_match(entry.name(), wc_segment, true) {
                    // Doesn't match the wildcard for this segment, skip it.
                    continue;
                }
                if !entry.is_dir() {
                    continue;
                }
                // `**` lists a symbolically linked directory by its name (the last segment
                // matches it) but does not descend into it, as bash's `globstar` does since
                // 4.3: a link anyone can make no longer multiplies the walk, nor leads a
                // recursive glob out of the tree it was given (security review S2's S2-05;
                // the coordinator's answer to S2's Q1, 2026-12-31). A link the pattern names
                // itself is a literal segment, followed as written.
                if recursive && self.is_link(base_dir, entry) {
                    // `**/` lists the directories below by name, a link among them, which
                    // it names without going into it (where it completes, it lists what
                    // each directory holds, so a link adds nothing).
                    if wc_remainder.is_empty() && !self.flags.for_completions {
                        self.add_expansion_result(base_dir.to_owned() + entry.name() + L!("/"));
                    }
                    continue;
                }

                // Fast path: If this entry can't be a link (we know via d_type),
                // we don't need to protect against symlink loops.
                // This is *not* deduplication, we just don't want a loop.
                //
                // We only do this when we are the last `*/` component,
                // because we're a bit inconsistent on when we will enter loops.
                let dev_inode = if is_final && entry.is_possible_link() == Some(false) {
                    None
                } else {
                    let Some(dev_inode) = entry.dev_inode() else {
                        continue;
                    };
                    Some(dev_inode)
                };
                let name = entry.name().to_owned();
                let Some(child) = Self::opened_in(base_dir_iter, &name, links) else {
                    continue;
                };

                if let Some(dev_inode) = dev_inode
                    && !self.visited_files.insert(dev_inode)
                {
                    // Symlink loop! This directory was already visited, so skip it.
                    continue;
                }

                let full_path: WString = base_dir.to_owned() + name.as_utfstr() + L!("/");
                let prefix: WString = prefix.to_owned() + wc_segment + L!("/");

                self.expand(&full_path, wc_remainder, &prefix, info, Some(&child));

                // Now remove the visited file. This is for fish-shell issue 2414: only
                // directories "beneath" us should be considered visited.
                if let Some(dev_inode) = dev_inode {
                    self.visited_files.remove(&dev_inode);
                }
            }
        }

        /// The directory `name` in the directory `parent` reads, held for the walk to go into,
        /// symbolic links followed or refused as `links` says; none where it cannot be opened
        /// there (gone, no directory, or a link refused).
        fn opened_in(parent: &DirIter, name: &wstr, links: Links) -> Option<HeldDirectory> {
            HeldDirectory::beneath(parent.fd()?, name, links).ok()
        }

        /// Given a directory `base_dir`, which is opened as `base_dir_iter`, expand an intermediate
        /// literal segment. Use a fuzzy matching algorithm.
        fn expand_literal_intermediate_segment_with_fuzz(
            &mut self,
            base_dir: &wstr,
            base_dir_iter: &mut DirIter,
            wc_segment: &wstr,
            wc_remainder: &wstr,
            prefix: &wstr,
            mut info: ParentInfo,
        ) {
            // Mark that all children of this directory have a fuzzy ancestor.
            info.has_fuzzy_ancestor = true;
            while !self.interrupted_or_overflowed() {
                let Some(Ok(entry)) = base_dir_iter.next() else {
                    break;
                };

                // Don't bother with . and ..
                if entry.name() == "." || entry.name() == ".." {
                    continue;
                }

                let Some(m) = string_fuzzy_match_string(wc_segment, entry.name(), false) else {
                    continue;
                };
                if m.is_samecase_exact() {
                    continue;
                }

                // Only a directory is gone into: the open, a link followed, answers whether the
                // name is one (no stat before it), and leaves out what is gone or no directory.
                let name = entry.name().to_owned();
                let Some(child) = Self::opened_in(base_dir_iter, &name, Links::Followed) else {
                    continue;
                };

                // Determine the effective prefix for our children.
                // Normally this would be the wildcard segment, but here we know our segment doesn't have
                // wildcards ("literal") and we are doing fuzzy expansion, which means we replace the
                // segment with files found through fuzzy matching.
                let child_prefix: WString = prefix.to_owned() + name.as_utfstr() + L!("/");
                let new_full_path: WString = base_dir.to_owned() + name.as_utfstr() + L!("/");

                // Ok, this directory matches. Recurse to it. Then mark each resulting completion as fuzzy.
                let before = self.resolved_completions.len();
                self.expand(
                    &new_full_path,
                    wc_remainder,
                    &child_prefix,
                    info,
                    Some(&child),
                );
                let after = self.resolved_completions.len();

                assert!(before <= after, "expansion only adds completions");
                for c in &mut self.resolved_completions[before..after] {
                    // Mark the completion as replacing.
                    if c.set_replaces_token() {
                        c.prepend_token_prefix(&child_prefix);
                    }

                    // And every match must be made at least as fuzzy as ours.
                    // TODO: justify this, tests do not exercise it yet.
                    if m.rank() > c.r#match.rank() {
                        // Our match is fuzzier.
                        c.r#match = m;
                    }
                }
            }
        }

        /// Given a directory `base_dir`, which is opened as `base_dir_iter`, expand the last segment
        /// of the wildcard. Treat `ANY_STRING_RECURSIVE` as `ANY_STRING`. `wc` is the wildcard
        /// segment to use for matching, `prefix` is the prefix for completions.
        fn expand_last_segment(
            &mut self,
            base_dir: &wstr,
            base_dir_iter: &mut DirIter,
            wc: &wstr,
            prefix: &wstr,
            info: ParentInfo,
        ) {
            // wreaddir_resolving without the out argument is just wreaddir.
            // So we can use the information in case we need it.
            let need_dir = self.flags.directories_only();

            while !self.interrupted_or_overflowed() {
                let Some(Ok(entry)) = base_dir_iter.next() else {
                    break;
                };

                // Note that is_dir() may cause a stat() call.
                if need_dir && !entry.is_dir() {
                    continue;
                }

                if self.flags.for_completions {
                    self.try_add_completion_result(
                        &(base_dir.to_owned() + entry.name()),
                        entry.name(),
                        wc,
                        prefix,
                        entry,
                        info,
                    );
                } else {
                    // Normal wildcard expansion, not for completions.
                    if wildcard_match(
                        entry.name(),
                        wc,
                        true, /* skip files with leading dots */
                    ) {
                        self.add_expansion_result(base_dir.to_owned() + entry.name());
                    }
                }
            }
        }

        /// Indicate whether we should cancel wildcard expansion. This latches the interrupt.
        fn interrupted_or_overflowed(&mut self) -> bool {
            self.did_interrupt |= (self.cancel_checker)();
            self.did_interrupt || self.did_overflow
        }

        /// Add a path the wildcard expanded to, once.
        fn add_expansion_result(&mut self, result: WString) {
            // This function is only for the non-completions case.
            assert!(
                !self.flags.for_completions,
                "an expansion result is added outside completion alone"
            );
            if self.completion_set.insert(result.clone())
                && self.resolved_completions.add(result).is_err()
            {
                self.did_overflow = true;
            }
        }

        /// Given a start point as an absolute path, for any directory that has exactly one
        /// non-hidden entity in it which is itself a directory, return that. The result is a
        /// relative path. For example, if `start_point` is `/usr` we may return `local/bin/`.
        ///
        /// The result does not have a leading slash, but does have a trailing slash if non-empty.
        fn descend_unique_hierarchy(&mut self, start_point: &mut WString) -> WString {
            assert!(
                !start_point.is_empty() && start_point.starts_with('/'),
                "the unique hierarchy is descended from an absolute path"
            );

            let mut unique_hierarchy = WString::new();
            let abs_unique_hierarchy = start_point;

            // Ensure we don't fall into a symlink loop.
            // Ideally we would compare both devices and inodes, but devices require a stat call, so we
            // use inodes exclusively.
            let mut visited_inodes: HashSet<libc::ino_t> = HashSet::new();

            loop {
                let mut unique_entry = WString::new();
                let Ok(mut dir) = DirIter::new(abs_unique_hierarchy) else {
                    break;
                };

                while let Some(Ok(entry)) = dir.next() {
                    if entry.name().is_empty() || entry.name().starts_with('.') {
                        // either hidden, or . and .. entries -- skip them
                        continue;
                    }
                    if !visited_inodes.insert(entry.inode()) {
                        // Either we've visited this inode already or there's multiple files;
                        // either way stop.
                        break;
                    } else if entry.is_dir() && unique_entry.is_empty() {
                        // first candidate
                        unique_entry = entry.name().to_owned();
                    } else {
                        // We either have two or more candidates, or the child is not a directory. We're
                        // done.
                        unique_entry.clear();
                        break;
                    }
                }

                // We stop if we got two or more entries; also stop if we got zero or were interrupted
                if unique_entry.is_empty() || self.interrupted_or_overflowed() {
                    break;
                }

                append_path_component(&mut unique_hierarchy, &unique_entry);
                unique_hierarchy.push('/');

                append_path_component(abs_unique_hierarchy, &unique_entry);
                abs_unique_hierarchy.push('/');
            }

            unique_hierarchy
        }

        /// Add the completion of the directory entry `entry` at `filepath` by the wildcard, its
        /// prefix prepended, and for a `cd` autosuggestion the unique hierarchy below it.
        fn try_add_completion_result(
            &mut self,
            filepath: &wstr,
            filename: &wstr,
            wildcard: &wstr,
            prefix: &wstr,
            entry: &DirEntry,
            info: ParentInfo,
        ) {
            // This function is only for the completions case.
            assert!(
                self.flags.for_completions,
                "a completion result is added in completion alone"
            );
            let mut abs_path = self.working_directory.to_owned();
            append_path_component(&mut abs_path, filepath);

            // We must normalize the path to allow 'cd ..' to operate on logical paths.
            if self.flags.is_cd_argument() {
                abs_path = normalise_path(&abs_path, true);
            }

            let before = self.resolved_completions.len();

            if wildcard_test_flags_then_complete(
                &abs_path,
                filename,
                wildcard,
                self.flags,
                self.resolved_completions,
                entry,
            ) {
                // Hack. We added this completion result based on the last component of the wildcard.
                // Prepend our prefix to each wildcard that replaces its token.
                // Note that prepend_token_prefix is a no-op unless COMPLETE_REPLACES_TOKEN is set
                let after = self.resolved_completions.len();
                for c in &mut self.resolved_completions[before..after] {
                    if info.has_fuzzy_ancestor && c.set_replaces_token() {
                        c.prepend_token_prefix(wildcard);
                    }
                    c.prepend_token_prefix(prefix);
                }

                // Autosuggestions for cd. Descend the deepest unique hierarchy we can, and
                // then append any components to each new result. Not for cd tab completion
                // (fish-shell issue 4402).
                if matches!(
                    self.flags.path_filter,
                    Some(PathFilter::Directory {
                        for_cd_argument: Some(ForCdArgument {
                            for_autosuggestion: true,
                        })
                    })
                ) {
                    let unique_hierarchy = self.descend_unique_hierarchy(&mut abs_path);
                    if !unique_hierarchy.is_empty() {
                        for c in &mut self.resolved_completions[before..after] {
                            c.completion.push_utfstr(&unique_hierarchy);
                        }
                    }
                }

                self.did_add = true;
            }
        }

        /// Open `base_dir` relative to the working directory, with its `.` and `..` entries where
        /// `dotdot` is set: where the walk holds it, the directory held, not its path.
        fn open_dir(
            &self,
            base_dir: &wstr,
            dotdot: bool,
            held: Option<&HeldDirectory>,
        ) -> Result<DirIter, std::io::Error> {
            if let Some(held) = held {
                return held.read(dotdot);
            }
            let path = self.directory_path(base_dir);
            if dotdot {
                DirIter::new_with_dots(&path)
            } else {
                DirIter::new(&path)
            }
        }

        /// The path the directory `base_dir` is opened at: below the working directory, and
        /// for `cd`'s argument a logical path.
        fn directory_path(&self, base_dir: &wstr) -> WString {
            let mut path = self.working_directory.to_owned();
            append_path_component(&mut path, base_dir);
            if self.flags.is_cd_argument() {
                // cd operates on logical paths.
                // for example, cd ../<tab> should complete "without resolving symlinks".
                path = normalise_path(&path, true);
            }
            path
        }

        /// Whether `entry` of the directory `base_dir` is a symbolic link: none where the type
        /// the directory gave rules a link out, else as `lstat` finds it now; an entry gone by
        /// then counts as one, so that nothing unknown is descended into.
        fn is_link(&self, base_dir: &wstr, entry: &DirEntry) -> bool {
            entry.is_possible_link() != Some(false) && {
                let mut path = self.directory_path(base_dir);
                append_path_component(&mut path, entry.name());
                lwstat(&path).map_or(true, |metadata| metadata.is_symlink())
            }
        }
    }
}

/// Expand the wildcard `wc` by matching it against the file system, relative to
/// `working_directory`, adding each match to `output`; `cancel_checker` says
/// when to stop.
///
/// It divides the wildcard into segments at each directory boundary. Each
/// segment is processed separately. All except the last segment are handled
/// by matching the wildcard segment against all subdirectories of matching
/// directories, and recursing for matches. On the last segment, matching is
/// made to any file, and all matches are added.
///
/// An error met while matching (such as a directory it may not read) prints
/// nothing: the matching goes on.
///
/// # Panics
///
/// If `flags` ask for fuzzy matching outside completion, or for a `cd`
/// argument's expansion other than a completion of directories alone without
/// descriptions: either is the caller's programming error.
pub fn wildcard_expand_string<'closure>(
    wc: &wstr,
    working_directory: &wstr,
    flags: ExpandFlags,
    mut cancel_checker: impl FnMut() -> bool + 'closure,
    output: &mut CompletionReceiver,
) -> WildcardResult {
    use expander::{ParentInfo, WildCardExpander};
    // Fuzzy matching only if we're doing completions.
    assert!(
        flags.for_completions || !flags.fuzzy_match,
        "fuzzy matching is asked for completions alone"
    );

    // CD expansion requires directories-only completion without descriptions.
    assert!(
        !flags.is_cd_argument()
            || (flags.directories_only() && flags.for_completions && !flags.gen_descriptions),
        "a cd argument is completed as directories alone, without descriptions"
    );

    // Hackish fix for fish-shell issue 1631. Embedded nulls are never allowed in a filename,
    // so we just check for them and return 0 (no matches) if there is an embedded null.
    if wc.contains('\0') {
        return WildcardResult::NoMatch;
    }

    // We do not support tab-completing recursive (**) wildcards. This is historic behavior.
    // Do not descend any directories if there is a ** wildcard.
    if flags.for_completions && wc.contains(ANY_STRING_RECURSIVE) {
        return WildcardResult::NoMatch;
    }

    // Compute the prefix and base dir. The prefix is what we prepend for filesystem operations
    // (i.e. the working directory), the base_dir is the part of the wildcard consumed thus far,
    // which we also have to append. The difference is that the base_dir is returned as part of the
    // expansion, and the prefix is not.
    //
    // Check for a leading slash. If we find one, we have an absolute path: the prefix is empty, the
    // base dir is /, and the wildcard is the remainder. If we don't find one, the prefix is the
    // working directory, the base dir is empty.
    let (prefix, base_dir, effective_wc) = if wc.starts_with(L!("/")) {
        (L!(""), L!("/"), wc.slice_from(1))
    } else {
        (working_directory, L!(""), wc)
    };

    let mut expander = WildCardExpander::new(prefix, flags, &mut cancel_checker, output);
    expander.expand(
        base_dir,
        effective_wc,
        base_dir,
        ParentInfo::default(),
        None,
    );
    expander.status_code()
}

/// Test whether the given wildcard matches the string. Does not perform any I/O.
///
/// Where `leading_dots_fail_to_match` is set, a name beginning with a dot
/// (a hidden file) is matched only by a pattern with a literal dot in that
/// place, and `.` and `..` only by themselves.
#[must_use]
pub fn wildcard_match(
    name: impl AsRef<wstr>,
    pattern: impl AsRef<wstr>,
    leading_dots_fail_to_match: bool,
) -> bool {
    let name = name.as_ref();
    let pattern = pattern.as_ref();
    // Hackish fix for fish-shell issue 270. Prevent wildcards from matching . or .., but we
    // must still allow literal matches.
    if leading_dots_fail_to_match && (name == "." || name == "..") {
        // The string is '.' or '..' so the only possible match is an exact match.
        return name == pattern;
    }

    // Near Linear implementation as proposed here https://research.swtch.com/glob.
    let mut pattern_at = 0;
    let mut name_at = 0;
    let mut restart_pattern_at = 0;
    let mut restart_name_at = 0;

    while pattern_at < pattern.len() || name_at < name.len() {
        if pattern_at < pattern.len() {
            match pattern.char_at(pattern_at) {
                ANY_STRING | ANY_STRING_RECURSIVE => {
                    // Ignore hidden file
                    if leading_dots_fail_to_match && name_at == 0 && name.char_at(0) == '.' {
                        return false;
                    }

                    // Common case of * at the end. In that case we can early out since we know it will
                    // match.
                    if pattern_at == pattern.len() - 1 {
                        return true;
                    }

                    // Try to match at name_at.
                    // If that doesn't work out, restart at name_at + 1 next.
                    restart_pattern_at = pattern_at;
                    restart_name_at = name_at + 1;
                    pattern_at += 1;
                    continue;
                }
                ANY_CHAR => {
                    if name_at < name.len() {
                        if name_at == 0 && name.char_at(name_at) == '.' {
                            return false;
                        }

                        pattern_at += 1;
                        name_at += 1;
                        continue;
                    }
                }
                c => {
                    // ordinary char
                    if name_at < name.len() && name.char_at(name_at) == c {
                        pattern_at += 1;
                        name_at += 1;
                        continue;
                    }
                }
            }
        }

        // Mismatch. Maybe restart.
        if 0 < restart_name_at && restart_name_at <= name.len() {
            pattern_at = restart_pattern_at;
            name_at = restart_name_at;
            continue;
        }
        return false;
    }
    // Matched all of pattern to all of name. Success.
    true
}

/// Whether the string, already unescaped, holds a wildcard character
/// (`ANY_STRING`, `ANY_STRING_RECURSIVE` or `ANY_CHAR`): what expansion asks
/// before it matches against the file system.
#[inline]
#[must_use]
pub fn wildcard_has_internal(s: impl AsRef<wstr>) -> bool {
    s.as_ref()
        .chars()
        .any(|c| matches!(c, ANY_STRING | ANY_STRING_RECURSIVE | ANY_CHAR))
}

/// Whether the string, as written, holds a wildcard (an unquoted, unescaped
/// `*`, or `?` where the `qmark-noglob` feature is off).
#[must_use]
pub fn wildcard_has(s: impl AsRef<wstr>) -> bool {
    let s = s.as_ref();
    let qmark_is_wild = !feature_test(FeatureFlag::QuestionMarkNoGlob);
    // Fast check for * or ?; if none there is no wildcard.
    // Note some strings contain * but no wildcards, e.g. if they are quoted.
    if !s.contains('*') && (!qmark_is_wild || !s.contains('?')) {
        return false;
    }
    let unescaped = unescape_string(
        s,
        UnescapeStringStyle::Script(UnescapeFlags {
            special: true,
            ..Default::default()
        }),
    )
    .unwrap_or_default();
    wildcard_has_internal(unescaped)
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        collections::{BTreeMap, HashMap},
        os::unix::fs::symlink,
    };

    use atomos_aosh_common::{UnescapeFlags, UnescapeStringStyle, escape, unescape_string};
    use atomos_aosh_feature_flags::{FeatureFlag, with_overridden_feature};
    use atomos_aosh_wcstringutil::ContainType;
    use atomos_aosh_widestring::{ANY_CHAR, ANY_STRING, ANY_STRING_RECURSIVE};
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{
        WcCompletePack, WildcardResult, wildcard_complete, wildcard_complete_internal,
        wildcard_expand_string, wildcard_has, wildcard_has_internal, wildcard_match,
    };
    use crate::{
        complete::{CompleteFlags, Completion, CompletionReceiver},
        expand::{ExpandFlags, PathFilter},
        io::IoChain,
        prelude::*,
        tests::prelude::{TestParser, serial, test_init},
    };

    /// `pattern` with `**`, `*` and `?` made the wildcard characters an
    /// unescaped word holds.
    fn internal(pattern: &str) -> WString {
        let mut out = WString::new();
        let mut chars = pattern.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '*' if chars.next_if_eq(&'*').is_some() => out.push(ANY_STRING_RECURSIVE),
                '*' => out.push(ANY_STRING),
                '?' => out.push(ANY_CHAR),
                _ => out.push(c),
            }
        }
        out
    }

    /// Complete `candidate` by the token `token` with `flags`: how it
    /// ended and the completions made.
    fn complete(
        candidate: &str,
        token: &str,
        flags: ExpandFlags,
    ) -> (WildcardResult, Vec<Completion>) {
        let mut out = CompletionReceiver::new(16);
        let result = wildcard_complete(
            &WString::from(candidate),
            &internal(token),
            None,
            Some(&mut out),
            flags,
            CompleteFlags::default(),
        );
        (result, out.take())
    }

    /// The completions' texts.
    fn texts(completions: &[Completion]) -> Vec<WString> {
        completions.iter().map(|c| c.completion.clone()).collect()
    }

    /// Verifies: REQ-SHELL-53, REQ-SHELL-48. Technique: decision-table. Oracle: specification.
    ///
    /// A candidate completes a token it begins with, adding the rest; one
    /// it begins with ignoring case replaces the token; one holding it
    /// elsewhere only where fuzzy matching is asked. The token's `*` and
    /// `?` match as in a wildcard, its `**` never, and a hidden name only
    /// a token with the dot.
    #[test]
    fn a_candidate_completes_a_token_by_prefix_case_or_wildcard() {
        /// A candidate, a token, the flags, the completions made (none for
        /// no match) and whether they replace the token.
        type Case<'c> = (&'c str, &'c str, ExpandFlags, Option<&'c [&'c str]>, bool);
        let plain = ExpandFlags::default();
        let fuzzy = ExpandFlags {
            fuzzy_match: true,
            ..plain
        };
        let dotted = ExpandFlags {
            allow_nonliteral_leading_dot: true,
            ..plain
        };
        let cases: &[Case] = &[
            ("foobar", "foo", plain, Some(&["bar"]), false),
            ("foo", "foo", plain, Some(&[""]), false),
            ("FOOBAR", "foo", plain, Some(&["FOOBAR"]), true),
            ("barfoo", "foo", plain, None, false),
            ("barfoo", "foo", fuzzy, Some(&["barfoo"]), true),
            ("xyz", "foo", fuzzy, None, false),
            ("foobar", "f*", plain, Some(&[""]), false),
            ("foobar", "*bar", plain, Some(&[""]), false),
            ("foobar", "*o", plain, Some(&["obar"]), false),
            ("foobar", "*x", plain, None, false),
            ("foobar", "f?o", plain, Some(&["bar"]), false),
            ("Foobar", "f*bar", plain, Some(&["Foobar"]), true),
            ("foobar", "x*", plain, None, false),
            ("f", "f?", plain, None, false),
            ("", "?", plain, None, false),
            ("foobar", "**", plain, None, false),
            (".hidden", "*", plain, None, false),
            (".hidden", ".h", plain, Some(&["idden"]), false),
            (".hidden", "*", dotted, Some(&[""]), false),
        ];
        for (candidate, token, flags, expected, replaces) in cases {
            let (result, completions) = complete(candidate, token, *flags);
            let why = format!("{candidate} by {token}");
            match expected {
                None => {
                    assert_eq!(result, WildcardResult::NoMatch, "{why}");
                    assert_eq!(texts(&completions), Vec::<WString>::new(), "{why}");
                }
                Some(expected) => {
                    assert_eq!(result, WildcardResult::Match, "{why}");
                    let expected: Vec<WString> =
                        expected.iter().map(|text| WString::from(*text)).collect();
                    assert_eq!(texts(&completions), expected, "{why}");
                    for completion in &completions {
                        assert_eq!(completion.replaces_token(), *replaces, "{why}");
                    }
                }
            }
        }
        let (_, completions) = complete("barfoo", "foo", fuzzy);
        assert_eq!(completions[0].r#match.typ, ContainType::Substr);
        // A `*` goes on past a fuzzy match to the first prefix match.
        let (result, completions) = complete("foobar", "*b", fuzzy);
        assert_eq!(result, WildcardResult::Match);
        assert_eq!(texts(&completions).last(), Some(&WString::from("ar")));
        let (result, completions) = complete("axb", "*ab", fuzzy);
        assert_eq!(result, WildcardResult::Match);
        assert_eq!(texts(&completions), ["axb"].map(WString::from));
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    ///
    /// A candidate carries its own description after a tab; otherwise it
    /// is described only where descriptions are asked for. Asked whether
    /// it matches alone, the completion says so and makes none; a
    /// completion beyond the caller's limit is refused as an overflow.
    #[test]
    fn a_completion_carries_its_description_and_its_limit() {
        let described = |_: &wstr| L!("described").to_owned();
        let asking = ExpandFlags {
            gen_descriptions: true,
            ..ExpandFlags::default()
        };
        for (candidate, flags, description) in [
            ("foobar\tits own", ExpandFlags::default(), "its own"),
            ("foobar", ExpandFlags::default(), ""),
            ("foobar", asking, "described"),
        ] {
            let candidate = WString::from(candidate);
            let mut out = CompletionReceiver::new(4);
            let result = wildcard_complete(
                &candidate,
                L!("foo"),
                Some(&described),
                Some(&mut out),
                flags,
                CompleteFlags::default(),
            );
            assert_eq!(result, WildcardResult::Match, "{candidate}");
            let completions = out.take();
            assert_eq!(texts(&completions), [WString::from("bar")], "{candidate}");
            assert_eq!(completions[0].description, description, "{candidate}");
        }

        for token in ["foo", "*o"] {
            let flags = ExpandFlags::default();
            let wc = internal(token);
            let result = wildcard_complete(
                L!("foobar"),
                &wc,
                None,
                None,
                flags,
                CompleteFlags::default(),
            );
            assert_eq!(result, WildcardResult::Match, "{token}");
            let mut full = CompletionReceiver::new(0);
            let result = wildcard_complete(
                L!("foobar"),
                &wc,
                None,
                Some(&mut full),
                flags,
                CompleteFlags::default(),
            );
            assert_eq!(result, WildcardResult::Overflow, "{token}");
        }
    }

    /// A directory of the entries named, made for one test: a name ending
    /// in `/` a directory, `*` an executable file, else a file; each link
    /// given a symbolic link to its target.
    fn tree(
        entries: &[&str],
        links: &[(&str, &str)],
    ) -> atomos_syscall_process::temporary::TemporaryDirectory {
        let root = crate::tests::prelude::scratch_directory();
        for entry in entries {
            if let Some(directory) = entry.strip_suffix('/') {
                std::fs::create_dir_all(root.path().join(directory)).unwrap();
            } else if let Some(command) = entry.strip_suffix('*') {
                // Written by a process of its own, `sh`, which the Shell
                // starts, never through a descriptor of this one: a fork
                // another test thread makes would keep it open for writing
                // (CONTRIBUTING §5d rule 36).
                let path = root.path().join(command);
                let path = WString::from_str(&path.to_string_lossy());
                let mut parser = TestParser::new();
                parser.eval(
                    &WString::from_str(&format!(
                        "command sh -c 'printf \"#!/bin/sh\\n\" > \"$1\" && chmod 755 \"$1\"' sh {}",
                        escape(&path)
                    )),
                    &IoChain::new(),
                );
                assert_eq!(parser.last_status(), 0, "sh wrote {path}");
            } else {
                std::fs::write(root.path().join(entry), []).unwrap();
            }
        }
        for (link, target) in links {
            symlink(target, root.path().join(link)).unwrap();
        }
        root
    }

    /// Complete the empty token in `root` with `flags`: each completion's
    /// text with its description.
    fn completed_in(
        root: &atomos_syscall_process::temporary::TemporaryDirectory,
        flags: ExpandFlags,
    ) -> BTreeMap<String, String> {
        let working_directory = WString::from(format!("{}/", root.path().to_str().unwrap()));
        let mut out = CompletionReceiver::new(64);
        let result = wildcard_expand_string(L!(""), &working_directory, flags, || false, &mut out);
        assert_eq!(result, WildcardResult::Match);
        out.take()
            .into_iter()
            .map(|c| (c.completion.to_string(), c.description.to_string()))
            .collect()
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: reference.
    ///
    /// fish 4.10.0's `localization/po/de.po` (the texts' meanings: a
    /// command, a link to a command, a link, a link to a directory, a
    /// directory, a file) and `tests/checks/complete.fish` (a command is
    /// described "command"): a file is described by its kind; a command's
    /// completion offers the executable files alone, a directory's the
    /// directories alone.
    #[test]
    fn a_file_is_described_by_its_kind() {
        let _serial = serial();
        test_init();
        let root = tree(
            &["plain", "tool*", "dir/"],
            &[
                ("link_file", "plain"),
                ("link_tool", "tool"),
                ("link_dir", "dir"),
            ],
        );
        let describing = ExpandFlags {
            for_completions: true,
            gen_descriptions: true,
            ..ExpandFlags::default()
        };
        let owned = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(name, kind)| ((*name).to_owned(), (*kind).to_owned()))
                .collect()
        };
        assert_eq!(
            completed_in(&root, describing),
            owned(&[
                ("plain", "file"),
                ("tool", "command"),
                ("dir/", "directory"),
                ("link_file", "symlink"),
                ("link_tool", "command link"),
                ("link_dir/", "dir symlink"),
            ])
        );
        let commands = ExpandFlags {
            path_filter: Some(PathFilter::ExecutableFile),
            ..describing
        };
        assert_eq!(
            completed_in(&root, commands),
            owned(&[("tool", "command"), ("link_tool", "command link")])
        );
        let directories = ExpandFlags {
            path_filter: Some(PathFilter::Directory {
                for_cd_argument: None,
            }),
            ..describing
        };
        assert_eq!(
            completed_in(&root, directories),
            owned(&[("dir/", "directory"), ("link_dir/", "dir symlink")])
        );
    }

    /// Verifies: REQ-SHELL-48. Technique: boundary. Oracle: specification.
    ///
    /// A wildcard's matches beyond the caller's limit end the expansion as
    /// an overflow, a cancel ends it as cancelled, a path the caller holds
    /// already is not added again, `**` is not completed, and a pattern
    /// with a null character matches nothing.
    #[test]
    fn an_expansion_ends_at_its_limit_its_cancel_and_its_duplicates() {
        let root = tree(&["a", "b", "c"], &[]);
        let working_directory = WString::from(format!("{}/", root.path().to_str().unwrap()));
        let any = internal("*");
        let expand = |out: &mut CompletionReceiver, flags: ExpandFlags, cancel: bool| {
            wildcard_expand_string(&any, &working_directory, flags, move || cancel, out)
        };
        let plain = ExpandFlags::default();

        let mut out = CompletionReceiver::new(2);
        assert_eq!(expand(&mut out, plain, false), WildcardResult::Overflow);
        let mut out = CompletionReceiver::new(8);
        assert_eq!(expand(&mut out, plain, true), WildcardResult::Cancel);
        assert_eq!(out.len(), 0);

        // Expansion (not completion) reports no match even where it added paths: its caller
        // goes by the paths it received (fish 4.10.0's behaviour).
        let mut out =
            CompletionReceiver::from_list(vec![Completion::from_completion(L!("a").into())], 8);
        assert_eq!(expand(&mut out, plain, false), WildcardResult::NoMatch);
        let mut received = texts(&out.take());
        received.sort();
        assert_eq!(received, ["a", "b", "c"].map(WString::from));

        let completing = ExpandFlags {
            for_completions: true,
            ..plain
        };
        let mut out = CompletionReceiver::new(8);
        let result = wildcard_expand_string(
            &internal("**"),
            &working_directory,
            completing,
            || false,
            &mut out,
        );
        assert_eq!(result, WildcardResult::NoMatch);
        let result =
            wildcard_expand_string(L!("a\0"), &working_directory, plain, || false, &mut out);
        assert_eq!(result, WildcardResult::NoMatch);
        assert_eq!(out.len(), 0);
    }

    /// `name` completed by `token` as [`wildcard_complete`] completes it:
    /// how it ended, how many completions it added, and how many places
    /// (a suffix of the name, one of the token, a case-folded literal on
    /// the way or none) its walk tried.
    fn completed_places(name: &str, token: &str) -> (WildcardResult, usize, usize) {
        let name = WString::from(name);
        let token = internal(token);
        let params = WcCompletePack {
            orig: &name,
            desc_func: None,
            expand_flags: ExpandFlags::default(),
            flags: CompleteFlags::default(),
            tried: RefCell::new(HashMap::new()),
            prefix_matches: Cell::new(0),
        };
        let mut out = CompletionReceiver::new(16);
        let result = wildcard_complete_internal(
            &name,
            &token,
            &params,
            CompleteFlags::default(),
            Some(&mut out),
            true,
        );
        let tried = params.tried.borrow().len();
        (result, out.len(), tried)
    }

    /// Verifies: REQ-SHELL-504 (S2-17, its reproduction: probe 6, E-F8,
    /// `*a*a*a*b` against a name of 200 characters took more than 20 s).
    /// Technique: boundary (ten `*` against 200 characters, matching
    /// nothing and matching at the end). Oracle: specification (a token
    /// completes a name where its wildcards match a prefix of the name,
    /// trying each place at most once: no more places than the pairs of a
    /// suffix of each, twice).
    #[test]
    fn many_stars_complete_a_long_name_in_polynomial_time() {
        let stars = "*a".repeat(10) + "*b";
        let long = "a".repeat(200);
        for (name, result, completions) in [
            (long.clone(), WildcardResult::NoMatch, 0),
            (format!("{long}b"), WildcardResult::Match, 1),
        ] {
            let places = (name.len() + 1) * (stars.len() + 1) * 2;
            let (ended, added, tried) = completed_places(&name, &stars);
            assert_eq!((ended, added), (result, completions), "{name}");
            assert!(tried <= places, "{tried} places tried, of {places}");
        }
    }

    /// Verifies: REQ-SHELL-504 (S2-17, matching places: the name's last
    /// letter matches the token's ignoring case alone, which stops no `*`,
    /// so every split of the ten `*` reaches a match). Technique: boundary
    /// (ten `*` against 201 characters, room for a million completions; as
    /// written and fuzzily). Oracle: specification (each place's completion
    /// is added once: as written the one place that matches, fuzzily no
    /// more completions than places of the name).
    #[test]
    fn many_stars_matching_a_long_name_add_each_place_once() {
        let stars = internal(&("*a".repeat(10) + "*b"));
        let name = WString::from("a".repeat(200) + "B");
        for (fuzzy_match, most) in [(false, 1), (true, name.len())] {
            let mut out = CompletionReceiver::new(1 << 20);
            let result = wildcard_complete(
                &name,
                &stars,
                None,
                Some(&mut out),
                ExpandFlags {
                    fuzzy_match,
                    ..ExpandFlags::default()
                },
                CompleteFlags::default(),
            );
            assert_eq!(result, WildcardResult::Match, "{fuzzy_match}");
            let completions = out.take();
            assert!(
                (1..=most).contains(&completions.len()),
                "{fuzzy_match}: {}",
                completions.len()
            );
        }
    }

    /// `pattern` expanded in `root`, cancelled where `cancel` says so from
    /// its `count`th poll on: how it ended, the paths relative to `root`,
    /// sorted, and the polls, one for each directory entry the walk read
    /// and each directory it went into.
    fn walked(
        root: &atomos_syscall_process::temporary::TemporaryDirectory,
        pattern: &str,
        cancel_from: usize,
    ) -> (WildcardResult, Vec<String>, usize) {
        let working_directory = WString::from(format!("{}/", root.path().to_str().unwrap()));
        let mut polls = 0;
        let mut out = CompletionReceiver::new(4096);
        let result = wildcard_expand_string(
            &internal(pattern),
            &working_directory,
            ExpandFlags::default(),
            || {
                polls += 1;
                polls >= cancel_from
            },
            &mut out,
        );
        let mut paths: Vec<String> = texts(&out.take()).iter().map(ToString::to_string).collect();
        paths.sort();
        (result, paths, polls)
    }

    /// S2-05's tree: `depth` levels, each a directory `d` and a link `s`
    /// to it beside it, `d/` holding the next level.
    fn linked_levels(depth: usize) -> atomos_syscall_process::temporary::TemporaryDirectory {
        let root = crate::tests::prelude::scratch_directory();
        let mut level = root.path().to_path_buf();
        for _ in 0..depth {
            std::fs::create_dir(level.join("d")).unwrap();
            symlink("d", level.join("s")).unwrap();
            level.push("d");
        }
        root
    }

    /// Verifies: REQ-SHELL-503 (S2-05, its reproduction: probe 4, E-F3, 2^depth
    /// paths walked for `**/nomatch`). Technique: boundary (16 levels: 65,536
    /// paths through the links). Oracle: specification (bash's `globstar`,
    /// the coordinator's answer to S2's Q1: `**` does not descend into a
    /// linked directory); the walk's work counted by its polls.
    #[test]
    fn a_recursive_wildcard_walks_no_linked_directory() {
        let polls_at = |depth: usize| {
            let root = linked_levels(depth);
            let (result, paths, polls) = walked(&root, "**/nomatch", usize::MAX);
            assert_eq!(result, WildcardResult::NoMatch);
            assert_eq!(paths, Vec::<String>::new());
            polls
        };
        let (half, whole) = (polls_at(8), polls_at(16));
        // Twice the levels, twice the work (and its start): linear in the
        // depth, where each link walked doubled it per level, 256 times over
        // these eight levels more.
        assert!(
            whole <= 2 * half + 16,
            "{half} polls for 8 levels, {whole} for 16"
        );
    }

    /// `pattern` expanded in `root` as [`walked`] expands it, each directory
    /// of `swapped` moved into `aside` at the walk's `at`th poll and its name
    /// given to a link to `aside`'s `outside`: the paths, sorted.
    fn walked_with_swap(
        root: &atomos_syscall_process::temporary::TemporaryDirectory,
        aside: &atomos_syscall_process::temporary::TemporaryDirectory,
        pattern: &str,
        at: usize,
        swapped: &[&str],
    ) -> Vec<String> {
        let working_directory = WString::from(format!("{}/", root.path().to_str().unwrap()));
        let mut polls = 0;
        let mut out = CompletionReceiver::new(4096);
        let result = wildcard_expand_string(
            &internal(pattern),
            &working_directory,
            ExpandFlags::default(),
            || {
                polls += 1;
                if polls == at {
                    for name in swapped {
                        let (from, to) = (root.path().join(name), aside.path().join(name));
                        moved(Name::path(&from), Name::path(&to), Existing::Refused).unwrap();
                        symlink(aside.path().join("outside"), &from).unwrap();
                    }
                }
                false
            },
            &mut out,
        );
        assert!(polls >= at, "the walk polled {polls} times, no swap made");
        // Not cancelled; whether it matched is not what its result says --
        // an expansion that is no completion reports `NoMatch` whatever it
        // found -- but what its paths say.
        assert!(
            !matches!(result, WildcardResult::Cancel | WildcardResult::Overflow),
            "{result:?}"
        );
        let mut paths: Vec<String> = texts(&out.take()).iter().map(ToString::to_string).collect();
        paths.sort();
        paths
    }

    /// Verifies: REQ-SHELL-503 (S2-05, its other half: a directory swapped
    /// for a link after the walk went into it). Technique: state transition
    /// (the swap made at the poll the walk makes as it enters the directory,
    /// after its look and its open: the fifth, for a root holding `d`
    /// alone). Oracle: specification (the coordinator's answer to S2's Q1:
    /// `**` does not descend into a linked directory, so what the link leads
    /// to is never listed; the walk reads the directory it went into).
    #[test]
    fn a_directory_swapped_for_a_link_as_the_walk_goes_in_is_not_walked() {
        let root = tree(&["d/", "d/inside"], &[]);
        let aside = tree(&["outside/", "outside/secret"], &[]);
        // `d/inside`: the directory the walk went into, now in `aside`,
        // never the link's `secret`.
        assert_eq!(
            walked_with_swap(&root, &aside, "**", 5, &["d"]),
            ["d", "d/inside"]
        );
    }

    /// Verifies: REQ-SHELL-503 (S2-05: a directory swapped for a link
    /// between the walk's look at it and its open). Technique: state
    /// transition (two directories, whose entries the walk reads at once
    /// before it goes into the first; both swapped at the poll it makes as
    /// it enters the first, the sixth, so that the second's entry, read
    /// before, still says directory when the walk opens it). Oracle:
    /// specification (the coordinator's answer to S2's Q1: what a link leads
    /// to is never listed under `**`; the open refuses the link).
    #[test]
    fn a_directory_swapped_for_a_link_between_the_look_and_the_open_is_not_walked() {
        let root = tree(&["a/", "a/inside", "b/", "b/inside"], &[]);
        let aside = tree(&["outside/", "outside/secret"], &[]);
        let paths = walked_with_swap(&root, &aside, "**", 6, &["a", "b"]);
        // The first held as it was gone into and read; the second, a link
        // when opened, not walked: neither `secret` nor its own `inside`.
        assert!(
            paths == ["a", "a/inside", "b"] || paths == ["a", "b", "b/inside"],
            "{paths:?}"
        );
    }

    /// Verifies: REQ-SHELL-48, REQ-SHELL-503 (S2-05). Technique: partition
    /// (a literal segment below a wildcard: a directory, a link to one, no
    /// such name). Oracle: specification (`doc_src/language.rst`
    /// (Wildcards); the coordinator's answer to S2's Q1: a link the pattern
    /// names itself is followed as written).
    #[test]
    fn a_literal_segment_below_a_wildcard_is_opened_in_the_directory_held() {
        let root = tree(
            &["a/", "a/lit/", "a/lit/f", "b/", "c/"],
            &[("c/lit", "../a/lit")],
        );
        let (_, paths, _) = walked(&root, "*/lit/*", usize::MAX);
        assert_eq!(paths, ["a/lit/f", "c/lit/f"]);
    }

    /// Verifies: REQ-SHELL-503 (S2-05). Technique: partition (a link under
    /// `**` and `**/`, one level down too, the link named in the pattern, a
    /// link under `*`). Oracle: specification (the coordinator's answer to
    /// S2's Q1: `**` lists a linked directory by its name and does not
    /// descend into it, as directories alone too; a link the pattern names
    /// is followed as written; `*` is unchanged).
    #[test]
    fn a_linked_directory_is_listed_by_name_and_followed_only_where_named() {
        let root = tree(
            &["real/", "real/file", "real/inner/"],
            &[("link", "real"), ("real/back", "..")],
        );
        let (_, paths, _) = walked(&root, "**", usize::MAX);
        assert_eq!(
            paths,
            ["link", "real", "real/back", "real/file", "real/inner"]
        );
        // Written from the root: a directory `**/` lists is asked after by its
        // path as written, which the process's working directory reads.
        let absolute = format!("{}/", root.path().to_str().unwrap());
        let (_, paths, _) = walked(&root, &format!("{absolute}**/"), usize::MAX);
        let paths: Vec<&str> = paths
            .iter()
            .filter_map(|path| path.strip_prefix(&absolute))
            .collect();
        // The root itself first: `**` matches no directory as well.
        assert_eq!(paths, ["", "link/", "real/", "real/back/", "real/inner/"]);
        let (_, paths, _) = walked(&root, "**/file", usize::MAX);
        assert_eq!(paths, ["real/file"]);
        // The named link is followed; the link within it is listed, not
        // descended into, as anywhere else.
        let (_, paths, _) = walked(&root, "link/**", usize::MAX);
        assert_eq!(paths, ["link/back", "link/file", "link/inner"]);
        let (_, paths, _) = walked(&root, "*/file", usize::MAX);
        assert_eq!(paths, ["link/file", "real/file"]);
    }

    /// Verifies: REQ-SHELL-503 (S2-05). Technique: state-transition (a cancel
    /// at the walk's 50th poll, 12 levels deep). Oracle: specification
    /// (a cancelled expansion ends with `WildcardResult::Cancel`; Ctrl-C ends
    /// a walk at any depth); the whole walk's polls the measure.
    #[test]
    fn a_recursive_walk_ends_at_its_cancel_at_any_depth() {
        // Twelve levels, each with twenty files beside the next level.
        let mut entries = vec![];
        let mut level = String::new();
        for name in ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"] {
            level.push_str(name);
            level.push('/');
            entries.push(level.clone());
            entries.extend((0..20).map(|file| format!("{level}file{file}")));
        }
        let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
        let root = tree(&entries, &[]);
        let (result, _, whole) = walked(&root, "**/nomatch", usize::MAX);
        assert_eq!(result, WildcardResult::NoMatch);
        let (result, _, polls) = walked(&root, "**/nomatch", 50);
        assert_eq!(result, WildcardResult::Cancel);
        assert!(polls < whole, "{polls} polls of the whole walk's {whole}");
    }

    /// Verifies: REQ-SHELL-48. Technique: partition. Oracle: specification.
    ///
    /// `doc_src/language.rst` (Wildcards): `*` any characters (none
    /// included), `?` one, neither a leading dot nor `.` or `..`, which only
    /// themselves match.
    #[test]
    fn a_name_matches_a_pattern_as_the_wildcards_say() {
        let cases: &[(&str, &str, bool, bool)] = &[
            ("foobar", "foo*", true, true),
            ("foo", "foo*", true, true),
            ("foobar", "*bar", true, true),
            ("foobar", "f*o*r", true, true),
            ("foobar", "f*x*r", true, false),
            ("foo", "f?o", true, true),
            ("fo", "f?o", true, false),
            (".hidden", "*", true, false),
            (".hidden", "*", false, true),
            (".hidden", "?hidden", true, false),
            (".", ".", true, true),
            ("..", "*", true, false),
            ("..", "..", true, true),
            ("abc", "abd", true, false),
            ("abc", "ab", true, false),
        ];
        for (name, pattern, leading_dots_fail, expected) in cases {
            assert_eq!(
                wildcard_match(WString::from(*name), internal(pattern), *leading_dots_fail),
                *expected,
                "{name} by {pattern}"
            );
        }
    }

    /// Verifies: REQ-SHELL-48. Technique: partition. Oracle: specification.
    #[test]
    fn a_wildcard_is_seen_only_where_unquoted_and_unescaped() {
        assert!(!wildcard_has(L!("")));
        assert!(wildcard_has(L!("*")));
        assert!(!wildcard_has(L!("\\*")));

        let wc = L!("foo*bar");
        assert!(wildcard_has(wc) && !wildcard_has_internal(wc));
        let wc = unescape_string(
            wc,
            UnescapeStringStyle::Script(UnescapeFlags {
                special: true,
                ..Default::default()
            }),
        )
        .unwrap();
        assert!(!wildcard_has(&wc) && wildcard_has_internal(&wc));

        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
            assert!(wildcard_has(L!("?")));
            assert!(!wildcard_has(L!("\\?")));
        });

        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, true, || {
            assert!(!wildcard_has(L!("?")));
            assert!(!wildcard_has(L!("\\?")));
        });
    }
}

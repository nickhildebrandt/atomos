// SPDX-License-Identifier: Apache-2.0

//! The one reader of Git's configuration file -- a repository's
//! `.git/config` -- read as Git reads it, and a value written in its
//! grammar, so that what atomos tells a repository reads back as it was
//! meant (archreview-r19 R19-12, roadmap M3.231).
//!
//! `atomos admin init --sign-commits` tells the project's repository to
//! sign every commit and tag with the administrator's key, by writing
//! `gpg.format`, `user.signingKey`, `commit.gpgSign` and `tag.gpgSign`
//! into its configuration without running Git (CONTRIBUTING §3). Whether
//! the repository already signs is decided by what the file says, as Git
//! reads it: [`Configuration::read`] reads every assignment, and
//! [`Configuration::last`] gives the one Git takes, the last of a variable.
//! What is written is a value [`quoted`] in the grammar git-config(1)
//! gives, put after what the file holds by [`appended`], so that nothing
//! the file said before reads otherwise.
//!
//! **The grammar is Git's own**, `config.c`'s parser character by
//! character (git 2.47): a byte order mark at the start passed over; a
//! carriage return before a line feed read as the line feed; a comment from
//! `#` or `;`; a section `[section]` -- letters, digits, `-` and `.`, the
//! dot the deprecated `[section.subsection]`, whose subsection is read in
//! lower case -- or `[section "subsection"]`, the subsection as written, a
//! backslash taking the character after it as it is; after the `]` the
//! line goes on, so that `[core] bare = true` is a section and a variable.
//! A variable's name begins with a letter, goes on with letters, digits and
//! `-`, and is read in lower case; then the line's end -- the variable
//! alone, which Git reads as true -- or `=` and its value: white space at
//! either end left out outside quotes, white space inside kept, `"` opening
//! and closing quotes, `#` and `;` outside quotes beginning a comment, the
//! escapes `\\`, `\"`, `\n`, `\t` and `\b`, and a backslash at the line's
//! end going on with the next line. Anything else is refused at the line
//! Git names in its own refusal, "bad config line N".
//!
//! **What is not read.** Git follows `include.path` and `includeIf` into
//! other files, and reads `config.worktree` after this file where a
//! repository asks for it; this reader reads one file, includes as plain
//! assignments, and follows nothing: the file is all it judges. A NUL
//! character is refused, where Git would read a value only up to it.
//!
//! **Bounds.** A text holds at most [`MOST_BYTES`]: what reading costs is
//! bounded by the text's length, and the reader keeps no stack.
//!
//! ```
//! use atomos_git_configuration::{Configuration, appended, quoted, truth};
//!
//! let text = "[commit]\n\tgpgSign = false\n[Commit]\n\tgpgsign\n";
//! let configuration = Configuration::read(text)?;
//! // Git takes the last assignment: the variable alone, which reads as true.
//! let sign = configuration.last("commit.gpgSign").expect("commit.gpgSign is assigned");
//! assert_eq!((sign.line, sign.value.as_deref()), (4, None));
//! assert_eq!(truth(sign.value.as_deref()), Some(true));
//!
//! // A value written in quotes reads back as it was meant, `#` and all.
//! let more = format!("[user]\n\tsigningKey = {}\n", quoted("key #1 \"admin\"")?);
//! let written = Configuration::read(&appended(text, &more))?;
//! let key = written.last("user.signingKey").and_then(|assignment| assignment.value.as_deref());
//! assert_eq!(key, Some("key #1 \"admin\""));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod read;
mod truth;
mod write;

pub use crate::read::{Assignment, Configuration, Error, Kind, MOST_BYTES};
pub use crate::truth::truth;
pub use crate::write::{Unquotable, appended, quoted};

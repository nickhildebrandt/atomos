// SPDX-License-Identifier: Apache-2.0

//! Text: shaping, fonts and outlines, segmentation, bidi, paragraph layout
//! -- the text of atomos's user interface library (decision 0393), built a
//! block at a time.
//!
//! Every property of Unicode the text stack reads is of the tree's one
//! version (decision 0205), which the Unicode Character Database
//! `atomos-terminal-text` carries states. The libraries read their own
//! tables of it -- ICU4X its compiled data, which unicode-bidi reads
//! through [`bidirectional::Properties`], and harfrust its own -- and this
//! crate's tests hold each of them to the database, code point by code
//! point, through the table the database's one generator makes of it
//! (`atomos_conformance::character_database::properties`): a library of
//! another version fails them the day it is taken in.
//!
//! The bidirectional algorithm is run by unicode-bidi alone on
//! [`bidirectional::Properties`] -- here, through
//! [`bidirectional::Paragraphs`], and in the terminal's emulator,
//! `atomos-terminal-emulator`, through [`bidirectional::SingleParagraph`]
//! (REQ-TEXT-3), where the console's VTE runs fribidi until the Console
//! leaves it (roadmap M22.593):
//!
//! ```
//! use atomos_text::bidirectional::Paragraphs;
//!
//! // "abc", a space, and HEBREW LETTER ALEF and BET: one paragraph,
//! // left to right, whose last two characters run right to left.
//! let text = "abc \u{5d0}\u{5d1}";
//! let paragraphs = Paragraphs::new(text, None);
//! assert!(!paragraphs.paragraphs()[0].is_right_to_left());
//! let runs = paragraphs.line(0..text.len());
//! assert_eq!(runs.len(), 2);
//! assert_eq!((runs[1].range.clone(), runs[1].is_right_to_left()), (4..8, true));
//! ```
//!
//! [`segmentation`] says where a line may end and what a text's
//! graphemes, words and sentences are (UAX #14 and #29), by ICU4X's
//! segmenters, with ICU's dictionaries for Thai, Lao, Khmer and Burmese
//! (decision 0426):
//!
//! ```
//! use atomos_text::segmentation::{Break, line_breaks};
//!
//! let breaks = line_breaks("Hello world\n");
//! let offsets: Vec<(usize, Break)> = breaks.iter().map(|at| (at.offset, at.kind)).collect();
//! assert_eq!(offsets, [(6, Break::Allowed), (12, Break::Mandatory)]);
//! ```
//!
//! [`joining`] gives the form each character of a joining script takes --
//! Arabic's, Syriac's, N'Ko's, Mongolian's and the others' -- by its
//! `Joining_Type` of the tree's version, for a view that shows each
//! character apart, as the terminal shows a cell.

#![forbid(unsafe_code)]

pub mod bidirectional;
pub mod joining;
pub mod segmentation;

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
//! [`bidirectional::Properties`] -- here, and in the terminal once its own
//! emulator replaces VTE, which runs fribidi meanwhile (REQ-TEXT-3, owed
//! by the queued block 06-termemulator2):
//!
//! ```
//! use atomos_text::bidirectional::Properties;
//! use unicode_bidi::BidiInfo;
//!
//! // "abc", a space, and HEBREW LETTER ALEF and BET: one paragraph,
//! // left to right, whose last two characters run right to left.
//! let text = "abc \u{5d0}\u{5d1}";
//! let info = BidiInfo::new_with_data_source(&Properties, text, None);
//! let paragraph = &info.paragraphs[0];
//! assert!(paragraph.level.is_ltr());
//! let (_, runs) = info.visual_runs(paragraph, paragraph.range.clone());
//! assert_eq!(runs, [0..4, 4..8]);
//! assert!(info.levels[4].is_rtl());
//! ```

#![forbid(unsafe_code)]

pub mod bidirectional;

// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/defaults/editor-page-defaults.c`; ported to Rust, its
//! values typed.
//!
//! The settings a language has by default: src/defaults/editor-page-defaults.c
//! of GNOME Text Editor, whose table [`DEFAULTS`] holds row for row,
//! each with the comment that names its style guide.
//!
//! A row answers the right margin where its column is above nought, the tab
//! width, whether spaces are inserted, and the indent width where it is
//! above nought, -1 leaving it to the tab width; a language without a row
//! answers none of them. Every document, of any language or none, has an
//! implicit trailing newline by this layer, as upstream's provider answers.

use crate::settings::{IndentWidth, Layer, MarginPosition, Width};

/// One row of the table: upstream's `Defaults`, its numbers as upstream
/// writes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Defaults {
    /// GtkSourceView's identifier of the language.
    pub language: &'static str,
    /// The column of the right margin; 0 answers none.
    pub right_margin_position: u32,
    /// The tab width.
    pub tab_width: u32,
    /// The indent width; -1 answers none, leaving it to the tab width.
    pub indent_width: i32,
    /// Whether spaces are inserted.
    pub insert_spaces_instead_of_tabs: bool,
}

/// Upstream's table, in its order.
pub const DEFAULTS: &[Defaults] = &[
    // https://www.python.org/dev/peps/pep-0008/
    Defaults {
        language: "python",
        right_margin_position: 79,
        tab_width: 4,
        indent_width: -1,
        insert_spaces_instead_of_tabs: true,
    },
    Defaults {
        language: "python3",
        right_margin_position: 79,
        tab_width: 4,
        indent_width: -1,
        insert_spaces_instead_of_tabs: true,
    },
    // GNOME/GNU style
    Defaults {
        language: "c",
        right_margin_position: 80,
        tab_width: 8,
        indent_width: 2,
        insert_spaces_instead_of_tabs: true,
    },
    Defaults {
        language: "chdr",
        right_margin_position: 80,
        tab_width: 8,
        indent_width: 2,
        insert_spaces_instead_of_tabs: true,
    },
    // https://llvm.org/docs/CodingStandards.html
    Defaults {
        language: "cpp",
        right_margin_position: 80,
        tab_width: 8,
        indent_width: 2,
        insert_spaces_instead_of_tabs: true,
    },
    Defaults {
        language: "cpphdr",
        right_margin_position: 80,
        tab_width: 8,
        indent_width: 2,
        insert_spaces_instead_of_tabs: true,
    },
    // GNOME JS Style
    Defaults {
        language: "js",
        right_margin_position: 80,
        tab_width: 4,
        indent_width: -1,
        insert_spaces_instead_of_tabs: true,
    },
    // http://www.mono-project.com/community/contributing/coding-guidelines
    Defaults {
        language: "c-sharp",
        right_margin_position: 80,
        tab_width: 8,
        indent_width: -1,
        insert_spaces_instead_of_tabs: false,
    },
    // https://google.github.io/styleguide/javaguide.html
    Defaults {
        language: "java",
        right_margin_position: 100,
        tab_width: 2,
        indent_width: -1,
        insert_spaces_instead_of_tabs: true,
    },
    // https://github.com/rubocop-hq/ruby-style-guide
    Defaults {
        language: "ruby",
        right_margin_position: 80,
        tab_width: 2,
        indent_width: -1,
        insert_spaces_instead_of_tabs: true,
    },
    // https://github.com/rust-lang/rustfmt
    Defaults {
        language: "rust",
        right_margin_position: 100,
        tab_width: 4,
        indent_width: -1,
        insert_spaces_instead_of_tabs: true,
    },
    // Others
    Defaults {
        language: "css",
        right_margin_position: 80,
        tab_width: 2,
        indent_width: -1,
        insert_spaces_instead_of_tabs: true,
    },
    Defaults {
        language: "html",
        right_margin_position: 80,
        tab_width: 2,
        indent_width: -1,
        insert_spaces_instead_of_tabs: true,
    },
    Defaults {
        language: "makefile",
        right_margin_position: 80,
        tab_width: 8,
        indent_width: -1,
        insert_spaces_instead_of_tabs: false,
    },
    Defaults {
        language: "meson",
        right_margin_position: 80,
        tab_width: 2,
        indent_width: -1,
        insert_spaces_instead_of_tabs: true,
    },
    Defaults {
        language: "markdown",
        right_margin_position: 0,
        tab_width: 4,
        indent_width: -1,
        insert_spaces_instead_of_tabs: true,
    },
    Defaults {
        language: "vala",
        right_margin_position: 100,
        tab_width: 4,
        indent_width: -1,
        insert_spaces_instead_of_tabs: false,
    },
    Defaults {
        language: "xml",
        right_margin_position: 80,
        tab_width: 2,
        indent_width: -1,
        insert_spaces_instead_of_tabs: true,
    },
];

/// The row of a language, by GtkSourceView's identifier of it.
#[must_use]
pub fn of(language: &str) -> Option<&'static Defaults> {
    DEFAULTS
        .iter()
        .find(|defaults| defaults.language == language)
}

/// What the layer of a document's language answers: the language's row,
/// and the implicit trailing newline, which it answers for a document of
/// any language or none.
#[must_use]
pub fn layer(language: Option<&str>) -> Layer {
    let defaults = language.and_then(of);
    Layer {
        right_margin_position: defaults
            .and_then(|defaults| MarginPosition::new(defaults.right_margin_position)),
        tab_width: defaults.and_then(|defaults| Width::new(defaults.tab_width)),
        indent_width: defaults
            .and_then(|defaults| u32::try_from(defaults.indent_width).ok())
            .and_then(Width::new)
            .map(IndentWidth::Columns),
        insert_spaces_instead_of_tabs: defaults
            .map(|defaults| defaults.insert_spaces_instead_of_tabs),
        implicit_trailing_newline: Some(true),
        ..Layer::default()
    }
}

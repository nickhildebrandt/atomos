// SPDX-License-Identifier: Apache-2.0

//! The release document's typefaces (decision 0314 §5): Liberation Sans,
//! regular and bold, with Arial's widths, and Liberation Mono, with Courier
//! New's, as the Liberation project released them in 2.1.5
//! (`liberation-fonts-ttf-2.1.5.tar.gz`, SHA-256
//! `7191c669bf38899f73a2094ed00f7b800553364f90e2637010a69c0e268f25d0`),
//! under the SIL Open Font License 1.1 (`data/liberation/LICENSE`); and a
//! face cut to the characters a page sets ([`subset`]) and written as WOFF
//! 1.0 ([`woff`]), which the page carries inside itself.
//!
//! ```
//! use std::collections::BTreeSet;
//!
//! use atomos_font::{Face, subset, woff};
//!
//! let characters: BTreeSet<char> = "Sound".chars().collect();
//! let cut = subset::cut(Face::SansRegular.program(), &characters, Face::SansRegular.renamed())
//!     .expect("a subset");
//! let page_font = woff::write(&cut).expect("a WOFF file");
//! assert_eq!(&page_font[..4], b"wOFF");
//! ```

#![forbid(unsafe_code)]

pub mod subset;
pub mod woff;

/// One of the release document's faces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Face {
    /// Liberation Sans Regular: the page's text.
    SansRegular,
    /// Liberation Sans Bold: its headings and its emphasis.
    SansBold,
    /// Liberation Mono Regular: addresses, fingerprints and digests, which
    /// tell 0 from O and 1 from l and I.
    MonoRegular,
}

impl Face {
    /// Every face, in the order a page declares them.
    pub const ALL: [Self; 3] = [Self::SansRegular, Self::SansBold, Self::MonoRegular];

    /// The face's font program: the release's TrueType file, byte for byte.
    #[must_use]
    pub fn program(self) -> &'static [u8] {
        match self {
            Self::SansRegular => include_bytes!("../data/liberation/LiberationSans-Regular.ttf"),
            Self::SansBold => include_bytes!("../data/liberation/LiberationSans-Bold.ttf"),
            Self::MonoRegular => include_bytes!("../data/liberation/LiberationMono-Regular.ttf"),
        }
    }

    /// The names a subset of the face is given: the licence reserves the
    /// name "Liberation" for the release's own files (its Reserved Font
    /// Name), and a subset is a Modified Version of it (OFL 1.1, condition
    /// 3), so a page declares its subset under a name of its own.
    #[must_use]
    pub fn renamed(self) -> &'static subset::Names {
        match self {
            Self::SansRegular => &subset::Names {
                family: "atomos Document Sans",
                style: "Regular",
                postscript: "atomosDocumentSans-Regular",
            },
            Self::SansBold => &subset::Names {
                family: "atomos Document Sans",
                style: "Bold",
                postscript: "atomosDocumentSans-Bold",
            },
            Self::MonoRegular => &subset::Names {
                family: "atomos Document Mono",
                style: "Regular",
                postscript: "atomosDocumentMono-Regular",
            },
        }
    }

    /// The licence every face is released under: the release's `LICENSE`,
    /// its copyright lines and the SIL Open Font License 1.1, whole.
    #[must_use]
    pub fn licence() -> &'static str {
        include_str!("../data/liberation/LICENSE")
    }
}

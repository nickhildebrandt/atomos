// SPDX-License-Identifier: Apache-2.0

//! Who does a piece of media's work -- decodes, converts or encodes it: the
//! graphics processor or the processor.

/// Who works on a frame or a sound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unit {
    /// The graphics processor: its fixed-function or shader engines,
    /// through VA-API or OpenGL.
    Graphics,
    /// The processor.
    Processor,
}

impl Unit {
    /// Its name in a sentence of the journal.
    #[must_use]
    pub const fn named(self) -> &'static str {
        match self {
            Self::Graphics => "the graphics processor",
            Self::Processor => "the processor",
        }
    }
}

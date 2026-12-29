// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The scanners as the scan service names them (decision 0224;
//! `crates/atomos-scand/data/de.ts13.atomos.Scanner.varlink`): a scanner,
//! what one can do, a scan asked for and its progress, and every refusal
//! the service names -- the records alone, each word as the interface
//! writes it. The interface's wire, its calls and the reading of its
//! replies, is `atomos-scanner-interface`'s, which takes these records.

/// Where a page is scanned from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Input {
    /// The glass.
    Platen,
    /// The document feeder.
    Feeder,
}

impl Input {
    /// The word the interface writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Platen => "platen",
            Self::Feeder => "feeder",
        }
    }

    /// The input `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        [Self::Platen, Self::Feeder]
            .into_iter()
            .find(|input| input.word() == word)
    }
}

/// How a page's pixels are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// One bit a pixel.
    BlackAndWhite1,
    /// Eight bits of grey.
    Greyscale8,
    /// Sixteen bits of grey.
    Greyscale16,
    /// Eight bits of each of red, green and blue.
    Rgb24,
    /// Sixteen bits of each.
    Rgb48,
}

impl Mode {
    /// Every mode, in the interface's order.
    pub const ALL: [Self; 5] = [
        Self::BlackAndWhite1,
        Self::Greyscale8,
        Self::Greyscale16,
        Self::Rgb24,
        Self::Rgb48,
    ];

    /// The word the interface writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::BlackAndWhite1 => "blackAndWhite1",
            Self::Greyscale8 => "greyscale8",
            Self::Greyscale16 => "greyscale16",
            Self::Rgb24 => "rgb24",
            Self::Rgb48 => "rgb48",
        }
    }

    /// The mode `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.word() == word)
    }
}

/// A scanner the service found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scanner {
    /// What every other method names it by.
    pub id: String,
    /// Its name, as it announces itself.
    pub name: String,
    /// Its address.
    pub address: String,
    /// Whether it speaks TLS, which the service requires.
    pub secure: bool,
    /// Whether a person confirmed the key it shows.
    pub key_confirmed: bool,
}

impl Scanner {
    /// Its name as a dialog shows it: without the characters that move,
    /// hide or break the text around them -- controls, the bidirectional
    /// marks and overrides, the separators of lines and paragraphs, and
    /// the characters of no width -- so that a name can never pass for a
    /// line of the fingerprints shown below it.
    #[must_use]
    pub fn shown_name(&self) -> String {
        self.name
            .chars()
            .filter(|character| {
                !character.is_control()
                    && !matches!(
                        character,
                        '\u{061C}'
                            | '\u{200B}'..='\u{200F}'
                            | '\u{2028}'..='\u{202E}'
                            | '\u{2060}'..='\u{206F}'
                            | '\u{FEFF}'
                    )
            })
            .collect()
    }
}

/// What one input of a scanner can do. Lengths in 1/300 inch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The input.
    pub input: Input,
    /// Whether it scans both sides of a sheet.
    pub duplex: bool,
    /// Its colour modes.
    pub modes: Vec<Mode>,
    /// Its resolutions in dots per inch.
    pub resolutions: Vec<u32>,
    /// The narrowest region it scans.
    pub min_width: u32,
    /// The widest.
    pub max_width: u32,
    /// The shortest.
    pub min_height: u32,
    /// The tallest.
    pub max_height: u32,
    /// The media types it hands a page over in.
    pub formats: Vec<String>,
    /// Whether it hands any page over without lossy compression; where it
    /// does not, the app says so (SC-11).
    pub lossless: bool,
}

/// What a scanner can do, as it says itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    /// Its make and model.
    pub make_and_model: String,
    /// Its inputs.
    pub sources: Vec<Source>,
}

impl Capabilities {
    /// The source of `input`, where the scanner has one.
    #[must_use]
    pub fn source(&self, input: Input) -> Option<&Source> {
        self.sources.iter().find(|source| source.input == input)
    }
}

/// Part of the input, in 1/300 inch from its top left corner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    /// From the left edge.
    pub x: u32,
    /// From the top edge.
    pub y: u32,
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
}

/// A scan asked for; what is left out the service chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The scanner's id.
    pub scanner: String,
    /// Where the paper is.
    pub input: Input,
    /// Both sides, where asked.
    pub duplex: Option<bool>,
    /// The colour mode, where asked.
    pub mode: Option<Mode>,
    /// The resolution, where asked.
    pub resolution: Option<u32>,
    /// The region, where asked.
    pub region: Option<Region>,
}

/// A reply of a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// A page's first byte came: its pipe is the descriptor at `descriptor`
    /// beside the reply.
    Began {
        /// The page, counted from one.
        page: u32,
        /// The index of its descriptor among the reply's.
        descriptor: usize,
    },
    /// The page is whole.
    Ended {
        /// The page.
        page: u32,
        /// Its media type.
        format: String,
        /// Its length.
        bytes: u64,
    },
    /// The scan is done.
    Finished {
        /// The pages scanned.
        pages: u32,
        /// Whether their format compresses with loss.
        lossy: bool,
    },
}

/// A scanner's state that stops a scan (SC-21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Condition {
    /// It is busy with other work.
    Busy,
    /// The feeder holds no paper.
    FeederEmpty,
    /// Paper is jammed in the feeder.
    FeederJammed,
    /// The feeder's cover is open.
    FeederOpen,
    /// The feeder took no sheet, or two.
    FeederMispick,
    /// It is calibrating.
    Calibrating,
    /// It stopped.
    Stopped,
    /// It is out of order.
    Down,
}

impl Condition {
    /// Every condition.
    pub const ALL: [Self; 8] = [
        Self::Busy,
        Self::FeederEmpty,
        Self::FeederJammed,
        Self::FeederOpen,
        Self::FeederMispick,
        Self::Calibrating,
        Self::Stopped,
        Self::Down,
    ];

    /// The word the interface writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::FeederEmpty => "feederEmpty",
            Self::FeederJammed => "feederJammed",
            Self::FeederOpen => "feederOpen",
            Self::FeederMispick => "feederMispick",
            Self::Calibrating => "calibrating",
            Self::Stopped => "stopped",
            Self::Down => "down",
        }
    }
}

/// The forms a person compares a scanner's key in (`KeyUnconfirmed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The key as atomos writes it, `SHA256:` and base64, which
    /// `ConfirmKey` takes.
    pub fingerprint: String,
    /// The SHA-256 of the key, colon-separated hexadecimal, as Chrome
    /// shows it.
    pub key_sha256: String,
    /// The SHA-256 of the whole certificate, as Firefox and most
    /// scanners' own pages show it.
    pub certificate_sha256: String,
}

/// An error the service answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// No scanner of that id was found.
    NoSuchScanner,
    /// Another of the machine's users scans with it.
    Busy {
        /// That user's id.
        user: u32,
    },
    /// The scanner showed a key nobody confirmed yet.
    KeyUnconfirmed(Key),
    /// The scanner showed another key than the one confirmed.
    KeyChanged {
        /// What it showed.
        shown: Key,
        /// The fingerprint confirmed before.
        confirmed: String,
    },
    /// The scanner speaks only unencrypted eSCL.
    Unencrypted,
    /// The scanner could not be reached.
    Unreachable,
    /// The scanner answered with something no eSCL scanner says.
    DeviceFailed,
    /// A setting the scanner does not offer, by its name in the interface.
    Unsupported {
        /// `input`, `duplex`, `mode`, `resolution`, `region` or `format`.
        setting: String,
    },
    /// The scanner's state stops the scan; `None` for a condition the
    /// interface does not name yet.
    Condition(Option<Condition>),
    /// The scan was ended by the app.
    Cancelled,
    /// The app stopped reading a page for longer than the service waits.
    ReaderStalled,
    /// The keys confirmed could not be read or written.
    KeysUnavailable,
    /// An error the interface does not name: a newer service's.
    Other {
        /// Its full name.
        error: String,
    },
}

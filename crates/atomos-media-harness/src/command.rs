// SPDX-License-Identifier: Apache-2.0

//! The media program's command line: the claim asked, the corpus it reads
//! and how many samples it takes (decision 0263, amended 2026-12-24).
//!
//! `atomos-media-harness <claim> [--corpus <directory>] [--samples <n>]
//! [--root <directory>]`, `list`, or `--version`. The record is said to
//! the journal and written to standard output as one JSON line, as the
//! hardware harness says its own, and the program ends with its status
//! ([`atomos_hardware_harness::record::status`]), or 2 where the command
//! line does not read. `cargo xtask hardware run --program <this program>`
//! copies it to the machine under test and asks it as it asks the
//! harness.

use std::path::PathBuf;
use std::str::FromStr;

/// The most samples a run takes: a corpus's clips, or an animation's
/// runs -- the harness's own bound.
pub const MOST_SAMPLES: u32 = atomos_hardware_harness::command::MOST_SAMPLES;

/// A claim the media program asks the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The card's encoders against the processor's, and the size
    /// estimator's error and time.
    Encoding,
    /// HDR video decoded and made SDR, by the card and by the processor.
    Hdr,
    /// The compositor's frames while a 4K software encode runs.
    EncodeFluidity,
}

impl Claim {
    /// Every claim, in the order `list` says them.
    pub const ALL: [Self; 3] = [Self::Encoding, Self::Hdr, Self::EncodeFluidity];

    /// The word the claim is asked by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Encoding => "encoding",
            Self::Hdr => "hdr",
            Self::EncodeFluidity => "encode-fluidity",
        }
    }

    /// The measures a trend of the claim is drawn by: its bounded number.
    #[must_use]
    pub const fn headline(self) -> &'static [&'static str] {
        match self {
            Self::Encoding => &["estimate-12-time-max"],
            Self::Hdr => &["sdr-card-realtime-min", "sdr-processor-realtime-min"],
            Self::EncodeFluidity => &["dropped"],
        }
    }
}

/// A word that names no claim.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no claim is called {0:?} (encoding, hdr or encode-fluidity)")]
pub struct Unknown(String);

impl FromStr for Claim {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|claim| claim.word() == word)
            .ok_or_else(|| Unknown(word.to_owned()))
    }
}

/// What a run was given.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settings {
    /// The corpus: a directory whose `sdr/` holds the clips encoded and
    /// whose `hdr/` holds the HDR clips, each a whole file.
    pub corpus: Option<PathBuf>,
    /// How many samples: the clips encoded, or the animation's runs.
    pub samples: Option<u32>,
}

/// What the command line asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// A claim of the machine under `root`, `/` where none is given.
    Claim {
        /// The claim.
        claim: Claim,
        /// Its settings.
        settings: Settings,
        /// The root the machine's files are under.
        root: Option<PathBuf>,
    },
    /// The claims, a line each.
    List,
}

/// Why a command line does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No claim was named.
    #[error("the command line names no claim (atomos-media-harness list says them)")]
    Nothing,
    /// The claim is unknown.
    #[error(transparent)]
    Unknown(#[from] Unknown),
    /// An option the program does not take.
    #[error("{0} is no option of the program (--corpus, --samples, --root)")]
    Option(String),
    /// A directory option given nothing.
    #[error("{0} takes a directory")]
    Directory(String),
    /// `--samples` given no positive integer up to its most.
    #[error("--samples takes a positive integer up to {MOST_SAMPLES}, and was given {0:?}")]
    Samples(Option<String>),
    /// An option given twice.
    #[error("{0} is given twice")]
    Twice(String),
    /// A second claim.
    #[error("a run asks one claim, and {0} is a second")]
    Second(String),
}

/// The command line after the program's name, read.
///
/// # Errors
///
/// [`Error`] where it does not read.
pub fn read(words: &[String]) -> Result<Asked, Error> {
    let mut claim = None;
    let mut settings = Settings::default();
    let mut root = None;
    let mut words = words.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--corpus" | "--root" => {
                let directory = words
                    .next()
                    .map(PathBuf::from)
                    .ok_or_else(|| Error::Directory(word.clone()))?;
                let slot = if word == "--corpus" {
                    &mut settings.corpus
                } else {
                    &mut root
                };
                if slot.replace(directory).is_some() {
                    return Err(Error::Twice(word.clone()));
                }
            }
            "--samples" => {
                let given = words.next();
                let value = given
                    .and_then(|text| text.parse::<u32>().ok())
                    .filter(|value| (1..=MOST_SAMPLES).contains(value))
                    .ok_or_else(|| Error::Samples(given.cloned()))?;
                if settings.samples.replace(value).is_some() {
                    return Err(Error::Twice(word.clone()));
                }
            }
            "list" if claim.is_none() => return Ok(Asked::List),
            option if option.starts_with('-') => return Err(Error::Option(option.to_owned())),
            other if claim.is_some() => return Err(Error::Second(other.to_owned())),
            other => claim = Some(other.parse()?),
        }
    }
    Ok(Asked::Claim {
        claim: claim.ok_or(Error::Nothing)?,
        settings,
        root,
    })
}

/// The status of a list that could not be written: `EX_IOERR`.
pub const UNWRITTEN: u8 = 74;

/// `list` answered: every claim's word a line on `out`, its status 0; a
/// list `out` refuses said on `errors`, its status [`UNWRITTEN`].
pub fn listed(out: &mut impl std::io::Write, errors: &mut impl std::io::Write) -> u8 {
    let written = Claim::ALL
        .iter()
        .try_for_each(|claim| writeln!(out, "{}", claim.word()))
        .and_then(|()| out.flush());
    match written {
        Ok(()) => 0,
        Err(error) => {
            let _ = writeln!(
                errors,
                "atomos-media-harness: the list was not written: {}",
                atomos_error::said(&error)
            );
            UNWRITTEN
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Asked, Claim, Error, Settings, UNWRITTEN, Unknown, listed, read};

    /// A writer a full device stands behind: it refuses the bytes at
    /// once, or takes them and refuses them when flushed.
    struct Full {
        /// Whether it takes the bytes and refuses them at the flush.
        at_flush: bool,
    }

    impl std::io::Write for Full {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.at_flush {
                Ok(bytes.len())
            } else {
                Err(std::io::ErrorKind::StorageFull.into())
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::StorageFull.into())
        }
    }

    /// The list written, and a list its output refuses, at once or at the
    /// flush, said with 74 (equivalence classes of the output).
    #[test]
    fn the_list_is_written_or_its_refusal_said() {
        let (mut out, mut errors) = (Vec::new(), Vec::new());
        assert_eq!(listed(&mut out, &mut errors), 0);
        assert_eq!(
            String::from_utf8_lossy(&out),
            "encoding\nhdr\nencode-fluidity\n"
        );
        assert_eq!(String::from_utf8_lossy(&errors), "");
        // Refused at the first byte, or at the flush: said either way.
        for at_flush in [false, true] {
            let mut errors = Vec::new();
            assert_eq!(listed(&mut Full { at_flush }, &mut errors), UNWRITTEN);
            assert!(
                String::from_utf8_lossy(&errors)
                    .starts_with("atomos-media-harness: the list was not written: "),
                "{}",
                String::from_utf8_lossy(&errors)
            );
        }
    }

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn a_claim_reads_with_its_corpus_samples_and_root() {
        assert_eq!(
            read(&words(
                "encoding --corpus /srv/work/corpus --samples 9 --root /m"
            )),
            Ok(Asked::Claim {
                claim: Claim::Encoding,
                settings: Settings {
                    corpus: Some(PathBuf::from("/srv/work/corpus")),
                    samples: Some(9),
                },
                root: Some(PathBuf::from("/m")),
            })
        );
        assert_eq!(
            read(&words("encode-fluidity")),
            Ok(Asked::Claim {
                claim: Claim::EncodeFluidity,
                settings: Settings::default(),
                root: None,
            })
        );
        assert_eq!(read(&words("list")), Ok(Asked::List));
        for claim in Claim::ALL {
            assert_eq!(claim.word().parse::<Claim>(), Ok(claim));
        }
        assert_eq!(
            Claim::ALL.map(Claim::headline),
            [
                &["estimate-12-time-max"][..],
                &["sdr-card-realtime-min", "sdr-processor-realtime-min"][..],
                &["dropped"][..],
            ]
        );
    }

    #[test]
    fn what_does_not_read_is_said() {
        assert_eq!(read(&[]), Err(Error::Nothing));
        assert_eq!(
            read(&words("transcode")),
            Err(Error::Unknown(Unknown("transcode".to_owned())))
        );
        assert_eq!(
            read(&words("hdr --cycles 3")),
            Err(Error::Option("--cycles".to_owned()))
        );
        assert_eq!(
            read(&words("hdr --corpus")),
            Err(Error::Directory("--corpus".to_owned()))
        );
        assert_eq!(
            read(&words("hdr --root /a --root /b")),
            Err(Error::Twice("--root".to_owned()))
        );
        assert_eq!(
            read(&words("hdr --samples 0")),
            Err(Error::Samples(Some("0".to_owned())))
        );
        assert_eq!(read(&words("hdr --samples")), Err(Error::Samples(None)));
        assert_eq!(
            read(&words("hdr --samples 2 --samples 3")),
            Err(Error::Twice("--samples".to_owned()))
        );
        assert_eq!(
            read(&words("hdr encoding")),
            Err(Error::Second("encoding".to_owned()))
        );
    }
}

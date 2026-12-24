// SPDX-License-Identifier: Apache-2.0

//! The elements measured, as data: who does the work -- the graphics card
//! through VA-API, or the processor -- with the decoders, the converter and
//! the frames each works in, and the encoders by codec, the elements the
//! encoding catalogue names (convertdesign §8.2: H.264 `vah264enc` then
//! `x264enc`, HEVC `vah265enc` then `x265enc`, AV1 `vaav1enc` then
//! `svtav1enc`), with Intel's low-power variants of the card's, which the
//! `va` plugin registers in their place where the card encodes only in its
//! fixed-function unit.
//!
//! The claims take a [`Table`]: the machine is asked [`TABLE`], and the
//! tests ask stand-in tables of the elements a build machine has, so that
//! every path a claim takes on the laptop -- the card's among them -- runs
//! in a test (a seam its tests replace, decision 0263).
//!
//! The settings are the measurement's starting values, not the
//! catalogue's quality steps, which row M22.213 measures: the processor's
//! encoders at measurement 0211's constant quality (x264 medium CRF 23,
//! SVT-AV1 preset 8 CRF 35) and x265 medium at its default CRF 28; the
//! card's at the first constant-quality mode its driver lists --
//! intelligent constant quality, else a constant quantizer -- at factor 26;
//! each at an average or variable bit rate where a size is asked of it.
//!
//! Which of them a machine has is asked of its GStreamer registry: the
//! `va` plugin registers an element only where the card does that work
//! (convertdesign §8.2), so a machine offers what it really can.

/// A video codec the catalogue writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// H.264.
    H264,
    /// HEVC.
    Hevc,
    /// AV1.
    Av1,
}

impl Codec {
    /// Every codec, in the order measured.
    pub const ALL: [Self; 3] = [Self::H264, Self::Hevc, Self::Av1];

    /// The codec's word in a measure's name.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::Hevc => "hevc",
            Self::Av1 => "av1",
        }
    }

    /// The codec's place in a [`Worker`]'s decoders.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::H264 => 0,
            Self::Hevc => 1,
            Self::Av1 => 2,
        }
    }

    /// The codec's media type, as a demuxer's caps name it.
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::H264 => "video/x-h264",
            Self::Hevc => "video/x-h265",
            Self::Av1 => "video/x-av1",
        }
    }

    /// The codec of a media type.
    #[must_use]
    pub fn of(media_type: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|codec| codec.media_type() == media_type)
    }

    /// The codec's parser.
    #[must_use]
    pub const fn parser(self) -> &'static str {
        match self {
            Self::H264 => "h264parse",
            Self::Hevc => "h265parse",
            Self::Av1 => "av1parse",
        }
    }

    /// The one stream format its parser hands on wherever its bytes are
    /// counted -- into Matroska for the truth, into nothing for a window --
    /// so that both count the same bytes: H.264 and HEVC with length
    /// prefixes and their parameter sets out of band, as Matroska takes
    /// them; AV1 as OBUs a temporal unit at a time.
    #[must_use]
    pub const fn stream(self) -> &'static str {
        match self {
            Self::H264 => "video/x-h264,stream-format=avc,alignment=au",
            Self::Hevc => "video/x-h265,stream-format=hvc1,alignment=au",
            Self::Av1 => "video/x-av1,stream-format=obu-stream,alignment=tu",
        }
    }
}

/// Who does the work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The graphics card.
    Card,
    /// The processor.
    Processor,
}

impl Side {
    /// Both, the card first, as the catalogue orders them.
    pub const ALL: [Self; 2] = [Self::Card, Self::Processor];

    /// The side's word in a measure's name.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Card => "card",
            Self::Processor => "processor",
        }
    }
}

/// The elements one side decodes and converts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Worker {
    /// Which side.
    pub side: Side,
    /// Its decoders of each codec, by [`Codec::index`], the first a
    /// machine has taken.
    pub decoders: [&'static [&'static str]; 3],
    /// The element that scales and converts frames.
    pub converter: &'static str,
    /// The caps the converter's frames are held to.
    pub frames: &'static str,
    /// The converter's switch that maps HDR to SDR, and its value, where
    /// the side has one: the card's driver offers it or not.
    pub tone_mapping: Option<(&'static str, &'static str)>,
}

/// How an encoder is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// By properties of its own: those for constant quality, and those
    /// for a rate where the encoder is ever asked one -- a processor's
    /// encoder never is, being the yardstick the card is read against.
    Fixed {
        /// For constant quality.
        quality: &'static [(&'static str, &'static str)],
        /// For a rate, where it is asked one.
        rate: Option<Rated>,
    },
    /// By the rate-control modes its driver lists, as VA-API's encoders,
    /// with its own properties for constant quality.
    Modes {
        /// The quality factor's properties, which the driver reads as a
        /// constant quantizer or as intelligent constant quality's factor.
        quality: &'static [(&'static str, &'static str)],
    },
}

/// A software encoder's properties for a rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rated {
    /// Its properties beside the rate's own.
    pub settings: &'static [(&'static str, &'static str)],
    /// The property the rate in kilobits a second goes to.
    pub kilobits: &'static str,
}

/// How an encoder is asked to spend its bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rate {
    /// At a constant quality: the measurement's starting value.
    Quality,
    /// At a rate of so many kilobits a second.
    Kilobits(u32),
}

/// One encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Encoder {
    /// Its element factories, the first a machine has taken.
    pub factories: &'static [&'static str],
    /// What it writes.
    pub codec: Codec,
    /// Who does the work.
    pub side: Side,
    /// How it is set.
    pub control: Control,
}

/// The card's constant-quality modes, the first its driver lists taken:
/// intelligent constant quality, else a constant quantizer.
pub const CARD_QUALITY_MODES: [&str; 2] = ["icq", "cqp"];

/// The card's quality for H.264 and HEVC: GStreamer's VA encoders' own
/// default quantizer, 26, for each kind of frame.
pub const CARD_QUALITY: &[(&str, &str)] = &[("qpi", "26"), ("qpp", "26"), ("qpb", "26")];

/// The card's quality for AV1, on AV1's quantizer index of 0 to 255: 140,
/// the index SVT-AV1's CRF 35 -- the processor's -- stands for (its CRF is
/// the index's quarter).
pub const CARD_AV1_QUALITY: &[(&str, &str)] = &[("qp", "140")];

/// The card's bit-rate modes for a size, the first its driver lists taken.
pub const CARD_RATE_MODES: [&str; 2] = ["vbr", "cbr"];

impl Encoder {
    /// The properties the encoder is set with for `rate`, as GStreamer
    /// reads them from text; `modes` are the rate-control modes its
    /// element lists. None where it offers no mode the rate needs.
    #[must_use]
    pub fn settings(&self, rate: Rate, modes: &[String]) -> Option<Vec<(&'static str, String)>> {
        let owned = |set: &[(&'static str, &str)]| -> Vec<(&'static str, String)> {
            set.iter()
                .map(|(property, value)| (*property, (*value).to_owned()))
                .collect()
        };
        let offered = |wanted: &[&'static str]| {
            wanted
                .iter()
                .copied()
                .find(|mode| modes.iter().any(|listed| listed == mode))
        };
        match (self.control, rate) {
            (Control::Fixed { quality, .. }, Rate::Quality) => Some(owned(quality)),
            (Control::Fixed { rate, .. }, Rate::Kilobits(value)) => {
                let Rated { settings, kilobits } = rate?;
                let mut set = owned(settings);
                set.push((kilobits, value.to_string()));
                Some(set)
            }
            (Control::Modes { quality }, Rate::Quality) => {
                let mode = offered(&CARD_QUALITY_MODES)?;
                let mut set = owned(&[("rate-control", mode)]);
                set.extend(owned(quality));
                Some(set)
            }
            (Control::Modes { .. }, Rate::Kilobits(value)) => {
                let mode = offered(&CARD_RATE_MODES)?;
                let mut set = owned(&[("rate-control", mode)]);
                set.push(("bitrate", value.to_string()));
                Some(set)
            }
        }
    }
}

/// What the claims measure with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Table {
    /// The card's elements, then the processor's.
    pub workers: [Worker; 2],
    /// Every encoder, the card's of each codec before the processor's.
    pub encoders: &'static [Encoder],
    /// The codec delivered to others -- "Send" and "Plays everywhere":
    /// the HDR clips' SDR is made in it, and §11's estimate budgets are
    /// held for it.
    pub delivered: Codec,
    /// The frame height §11's estimate budgets are held at: a clip of
    /// fewer lines encodes faster and would hold them more easily.
    pub budget_lines: u32,
}

impl Table {
    /// The elements of `side`.
    #[must_use]
    pub const fn worker(&self, side: Side) -> &Worker {
        match side {
            Side::Card => &self.workers[0],
            Side::Processor => &self.workers[1],
        }
    }
}

/// The machine's table: VA-API's elements on the card, FFmpeg's decoders,
/// `videoconvertscale` and the software encoders on the processor. AV1 is
/// decoded on the processor by dav1d's element where built, else libaom's:
/// Debian 13's GStreamer has no `dav1ddec`, and FFmpeg's AV1 decoder needs
/// a card.
pub const TABLE: Table = Table {
    workers: [
        Worker {
            side: Side::Card,
            decoders: [&["vah264dec"], &["vah265dec"], &["vaav1dec"]],
            converter: "vapostproc",
            frames: "video/x-raw(memory:VAMemory)",
            tone_mapping: Some(("hdr-tone-mapping", "true")),
        },
        Worker {
            side: Side::Processor,
            decoders: [&["avdec_h264"], &["avdec_h265"], &["dav1ddec", "av1dec"]],
            converter: "videoconvertscale",
            frames: "video/x-raw,format=I420",
            tone_mapping: None,
        },
    ],
    encoders: &[
        Encoder {
            factories: &["vah264enc", "vah264lpenc"],
            codec: Codec::H264,
            side: Side::Card,
            control: Control::Modes {
                quality: CARD_QUALITY,
            },
        },
        Encoder {
            factories: &["x264enc"],
            codec: Codec::H264,
            side: Side::Processor,
            control: Control::Fixed {
                quality: &[
                    ("speed-preset", "medium"),
                    ("pass", "qual"),
                    ("quantizer", "23"),
                ],
                rate: None,
            },
        },
        Encoder {
            factories: &["vah265enc", "vah265lpenc"],
            codec: Codec::Hevc,
            side: Side::Card,
            control: Control::Modes {
                quality: CARD_QUALITY,
            },
        },
        Encoder {
            factories: &["x265enc"],
            codec: Codec::Hevc,
            side: Side::Processor,
            control: Control::Fixed {
                quality: &[("speed-preset", "medium"), ("option-string", "crf=28")],
                rate: None,
            },
        },
        Encoder {
            factories: &["vaav1enc", "vaav1lpenc"],
            codec: Codec::Av1,
            side: Side::Card,
            control: Control::Modes {
                quality: CARD_AV1_QUALITY,
            },
        },
        Encoder {
            factories: &["svtav1enc"],
            codec: Codec::Av1,
            side: Side::Processor,
            control: Control::Fixed {
                quality: &[("preset", "8"), ("crf", "35")],
                rate: None,
            },
        },
    ],
    delivered: Codec::H264,
    budget_lines: 1080,
};

#[cfg(test)]
mod tests {
    use super::{CARD_QUALITY_MODES, Codec, Control, Encoder, Rate, Rated, Side, TABLE};

    fn listed(modes: &[&str]) -> Vec<String> {
        modes.iter().map(|m| (*m).to_owned()).collect()
    }

    fn encoder(factory: &str) -> Encoder {
        *TABLE
            .encoders
            .iter()
            .find(|encoder| encoder.factories.contains(&factory))
            .expect("in the table")
    }

    #[test]
    fn every_codec_has_the_card_s_encoder_then_the_processor_s() {
        for codec in Codec::ALL {
            let sides: Vec<Side> = TABLE
                .encoders
                .iter()
                .filter(|encoder| encoder.codec == codec)
                .map(|encoder| encoder.side)
                .collect();
            assert_eq!(sides, Side::ALL, "{}", codec.word());
            assert_eq!(Codec::of(codec.media_type()), Some(codec));
            assert_eq!(Codec::ALL[codec.index()], codec);
            assert!(
                codec
                    .stream()
                    .starts_with(&format!("{},stream-format=", codec.media_type())),
                "{}",
                codec.stream()
            );
        }
        assert_eq!(Codec::of("video/x-vp9"), None);
        assert_eq!(
            Codec::ALL.map(Codec::parser),
            ["h264parse", "h265parse", "av1parse"]
        );
        assert_eq!(TABLE.worker(Side::Card).converter, "vapostproc");
        assert_eq!(
            TABLE.worker(Side::Processor).decoders[Codec::Av1.index()],
            ["dav1ddec", "av1dec"]
        );
        assert_eq!(TABLE.delivered, Codec::H264);
    }

    #[test]
    fn the_card_takes_the_first_mode_its_driver_lists() {
        let card = encoder("vah264enc");
        assert_eq!(
            card.settings(Rate::Quality, &listed(&["cbr", "vbr", "cqp", "icq"])),
            Some(vec![
                ("rate-control", "icq".to_owned()),
                ("qpi", "26".to_owned()),
                ("qpp", "26".to_owned()),
                ("qpb", "26".to_owned()),
            ])
        );
        assert_eq!(
            encoder("vaav1enc").settings(Rate::Quality, &listed(&["cqp"])),
            Some(vec![
                ("rate-control", "cqp".to_owned()),
                ("qp", "140".to_owned())
            ])
        );
        assert_eq!(
            card.settings(Rate::Quality, &listed(&["cbr", "cqp"])),
            Some(vec![
                ("rate-control", "cqp".to_owned()),
                ("qpi", "26".to_owned()),
                ("qpp", "26".to_owned()),
                ("qpb", "26".to_owned()),
            ])
        );
        assert_eq!(card.settings(Rate::Quality, &listed(&["cbr"])), None);
        assert_eq!(
            card.settings(Rate::Kilobits(4_000), &listed(&["cbr", "vbr"])),
            Some(vec![
                ("rate-control", "vbr".to_owned()),
                ("bitrate", "4000".to_owned())
            ])
        );
        assert_eq!(
            card.settings(Rate::Kilobits(4_000), &listed(&["cqp"])),
            None
        );
        assert_eq!(CARD_QUALITY_MODES[0], "icq");
    }

    #[test]
    fn the_processor_s_encoders_take_measurement_0211_s_quality_and_a_rate() {
        assert_eq!(
            encoder("x264enc").settings(Rate::Quality, &[]),
            Some(vec![
                ("speed-preset", "medium".to_owned()),
                ("pass", "qual".to_owned()),
                ("quantizer", "23".to_owned()),
            ])
        );
        assert_eq!(
            encoder("svtav1enc").settings(Rate::Quality, &[]),
            Some(vec![("preset", "8".to_owned()), ("crf", "35".to_owned())])
        );
        // The processor's encoders are the yardstick, never set to a rate.
        for factory in ["x264enc", "x265enc", "svtav1enc"] {
            assert_eq!(encoder(factory).settings(Rate::Kilobits(900), &[]), None);
        }
        let rated = Encoder {
            control: Control::Fixed {
                quality: &[],
                rate: Some(Rated {
                    settings: &[("preset", "12")],
                    kilobits: "target-bitrate",
                }),
            },
            ..encoder("svtav1enc")
        };
        assert_eq!(
            rated.settings(Rate::Kilobits(900), &[]),
            Some(vec![
                ("preset", "12".to_owned()),
                ("target-bitrate", "900".to_owned())
            ])
        );
    }
}

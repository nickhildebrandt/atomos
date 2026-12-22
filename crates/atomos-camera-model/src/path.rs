// SPDX-License-Identifier: GPL-3.0-or-later

//! The way a camera's frames take to the screen, chosen by what the camera,
//! its decoder and GTK can do, and said once the first frame is shown.
//!
//! The best way hands the camera's own buffer to GTK: a DMA-BUF -- a frame
//! the kernel holds for the device that wrote it, which the graphics
//! processor reads where it lies -- turned and mirrored by GTK as it draws
//! (the rulebook, R22.17 and R22.18; the owner, 2026-12-22: "always the
//! best way available, for every camera"). The program offers every step
//! in that order and `GStreamer`'s negotiation takes the first one both
//! sides of it can do; one way of building the pipeline, no case per
//! camera. What is left to the processor, each said as a notice:
//!
//! - **a decoder:** a camera that sends JPEG frames is decoded by the
//!   graphics processor through VA-API where it decodes JPEG
//!   ([`JPEG_DECODERS`]), into a DMA-BUF, and by the processor otherwise;
//!   a decoder of the graphics processor that fails before the first frame
//!   is left for the processor's;
//! - **a conversion:** a format GTK takes neither as a DMA-BUF nor from
//!   system memory is converted by the graphics processor where it can
//!   ([`CONVERTERS`]: VA-API's post-processor, then `GStreamer`'s GL), and
//!   by the processor only where neither can;
//! - **a copy:** frames in system memory -- a camera that hands over shared
//!   memory, or a decoder of the processor's -- are copied to the graphics
//!   processor, by GTK or by `GStreamer`'s GL upload;
//! - **the drawing:** GTK draws the window with the processor where its
//!   renderer is Cairo, and Mesa does where the compositor takes no
//!   DMA-BUF ([`drawing`]).
//!
//! [`Path`] is what was negotiated, read back from the pipeline and the
//! window, and [`Path::said`] the line the journal is told: which way, and
//! why not a better one (the diagnostics standard, the owner, 2026-12-22).

use std::fmt;

/// Who decodes a camera's JPEG frames, the first that can taken first:
/// the graphics processor through VA-API (`vajpegdec`, `GStreamer`'s VA
/// plugin, which registers it where the machine's VA driver decodes JPEG),
/// then the processor (`jpegdec`).
pub const JPEG_DECODERS: [(&str, Unit); 2] =
    [("vajpegdec", Unit::Graphics), ("jpegdec", Unit::Processor)];

/// The graphics processor's converters of a format GTK takes neither as a
/// DMA-BUF nor from system memory, the first that can taken first: VA-API's
/// post-processor (`vapostproc`, registered where the machine's VA driver
/// processes video), which hands GTK a DMA-BUF, then `GStreamer`'s GL
/// (`glupload ! glcolorconvert`), which hands GTK a texture of the
/// graphics processor's. Where neither can, the processor converts
/// (`videoconvert`).
pub const CONVERTERS: [(&[&str], Unit); 2] = [
    (&["vapostproc"], Unit::Graphics),
    (&["glupload", "glcolorconvert"], Unit::Graphics),
];

/// Who works on a frame: decodes or converts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Unit {
    /// The graphics processor.
    Graphics,
    /// The processor.
    Processor,
}

impl Unit {
    /// The unit's name in a sentence.
    const fn named(self) -> &'static str {
        match self {
            Self::Graphics => "the graphics processor",
            Self::Processor => "the processor",
        }
    }
}

/// Where a frame is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Memory {
    /// A DMA-BUF: memory the kernel shares between devices, read by the
    /// graphics processor where it lies.
    Dmabuf,
    /// System memory, the processor's own, or shared memory a client
    /// handed over.
    System,
}

impl Memory {
    /// Where a frame is held whose every memory is, or is not, a DMA-BUF.
    #[must_use]
    pub const fn of(dmabuf: bool) -> Self {
        if dmabuf { Self::Dmabuf } else { Self::System }
    }
}

/// What the viewfinder's sink receives, in the format named.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Shown {
    /// A DMA-BUF in the DRM format named, which GTK imports.
    Dmabuf(String),
    /// A texture of the graphics processor's, in the `GStreamer` format
    /// named, which GTK draws as it is.
    Texture(String),
    /// A frame in system memory in the `GStreamer` format named, which GTK
    /// uploads.
    System(String),
}

impl Shown {
    /// The format named.
    #[must_use]
    pub fn format(&self) -> &str {
        match self {
            Self::Dmabuf(format) | Self::Texture(format) | Self::System(format) => format,
        }
    }
}

/// How GTK's window, the viewfinder in it, reaches the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Drawing {
    /// Drawn by the graphics processor, and handed to the compositor as a
    /// DMA-BUF.
    Graphics,
    /// Drawn by the processor: GTK's renderer is Cairo.
    Cairo,
    /// Drawn by the processor: the compositor takes no DMA-BUF, and Mesa
    /// renders a Wayland client's GL with its software rasteriser and
    /// hands the frame over in shared memory (Mesa's Wayland platform uses
    /// the graphics processor only where the compositor offers
    /// `zwp_linux_dmabuf_v1` or `wl_drm`).
    Software,
}

/// How GTK's window reaches the screen, where its renderer is, or is not,
/// `cairo`, and the compositor does, or does not, take DMA-BUFs.
#[must_use]
pub const fn drawing(cairo: bool, compositor_takes_dmabuf: bool) -> Drawing {
    if cairo {
        Drawing::Cairo
    } else if compositor_takes_dmabuf {
        Drawing::Graphics
    } else {
        Drawing::Software
    }
}

/// The way a camera's frames take to the viewfinder.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Path {
    /// The camera's frames as it sends them: a raw format's name, such as
    /// `YUY2`, or `JPEG`.
    pub sent: String,
    /// Who decoded them, where they are JPEG.
    pub decoder: Option<Unit>,
    /// Where the frames the viewfinder's branch is fed -- the camera's or
    /// the decoder's -- are held.
    pub fed: Memory,
    /// Who converted them to the format shown, where anyone did.
    pub converter: Option<Unit>,
    /// What the viewfinder's sink receives.
    pub shown: Shown,
    /// How the window reaches the screen.
    pub drawing: Drawing,
}

impl Path {
    /// Whether the processor decodes, converts, copies or draws a frame on
    /// the way: a way better hardware or a better format would spare, said
    /// as a notice rather than as information.
    #[must_use]
    pub fn uses_processor(&self) -> bool {
        self.decoder == Some(Unit::Processor)
            || self.converter == Some(Unit::Processor)
            || self.fed == Memory::System
            || !matches!(self.shown, Shown::Dmabuf(_) | Shown::Texture(_))
            || self.drawing != Drawing::Graphics
    }

    /// The line the journal is told: the way, and the reason it is not a
    /// better one.
    #[must_use]
    pub fn said(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for Path {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let held = match self.fed {
            Memory::Dmabuf => "DMA-BUFs",
            Memory::System => "system memory",
        };
        let decoded = self.decoder.map_or_else(
            || format!(" as {held}"),
            |unit| format!(", decoded by {} into {held}", unit.named()),
        );
        let format = self.shown.format();
        let uploaded = if self.fed == Memory::System && !matches!(self.shown, Shown::System(_)) {
            ", uploaded to the graphics processor from system memory"
        } else {
            ""
        };
        let converted = self.converter.map_or_else(String::new, |unit| {
            format!(", converted to {format} by {}", unit.named())
        });
        let shown = match &self.shown {
            Shown::Dmabuf(_) => format!(", handed to GTK as DMA-BUF {format}"),
            Shown::Texture(_) => {
                format!(", handed to GTK as the graphics processor's texture in {format}")
            }
            Shown::System(_) => {
                let reason = match (self.fed, self.decoder) {
                    (Memory::Dmabuf, _) => "GTK takes no DMA-BUF in the format they are in",
                    (Memory::System, Some(_)) => "the decoder hands over no DMA-BUF",
                    (Memory::System, None) => "the camera hands over no DMA-BUF",
                };
                format!(", uploaded by GTK from system memory in {format}: {reason}")
            }
        };
        let drawn = match self.drawing {
            Drawing::Graphics if !self.uses_processor() => ", not copied by the processor",
            Drawing::Graphics => "",
            Drawing::Cairo => "; GTK draws the window with the processor: its renderer is Cairo",
            Drawing::Software => {
                "; the compositor takes no DMA-BUF: Mesa draws the window with the processor"
            }
        };
        write!(
            formatter,
            "the viewfinder's frames: {} from the camera{decoded}{uploaded}{converted}{shown}{drawn}",
            self.sent
        )
    }
}

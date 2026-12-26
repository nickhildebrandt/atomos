// SPDX-License-Identifier: GPL-3.0-or-later

//! A picture decoded by the confined decode helper (decision 0247), as
//! Loupe 48.1 decodes through glycin (`src/widgets/image/loading.rs`): the
//! helper started on the file, asked first for a frame the size of the
//! screen, and, when the view is zoomed past it, for the whole picture --
//! the same helper, which stays for the picture's further frames and ends
//! when the picture is let go.
//!
//! The helper's client blocks, so each request runs on a thread of GIO's
//! pool (`gio::spawn_blocking`) and is awaited on the main loop (the
//! rulebook, §12). Its frame's pixels are read from the sealed memory the
//! helper wrote into bytes GDK takes as they are, with the colour state the
//! helper named: sRGB, Display P3, or BT.2020's primaries with sRGB's
//! transfer, each as its code points of ITU-T H.273 (CICP) say it.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atomos_confinement::launch;
use atomos_image_viewer_model::geometry::Orientation;
use atomos_image_viewer_model::picture::LONGEST_SIDE;
use atomos_picture::client::{self, Frame, Loader};
use atomos_picture::protocol::{Colour, Header, MemoryFormat, Refusal, Request, Space};
use gtk::gdk;

use crate::messages;

/// How long the helper is given for a frame: the whole of the largest
/// picture it decodes, `MOST_PIXELS`, many times over -- a 24-megapixel
/// photo's screen-sized frame takes about 0.1 s (measurement 0173). A helper
/// silent past it is ended, and the picture said unreadable.
pub const WITHIN: Duration = Duration::from_secs(30);

/// A frame of a picture, as GDK takes it, with what the view needs of the
/// picture.
#[derive(Debug, Clone)]
pub struct Decoded {
    /// The frame, its pixels in GDK's memory format of the same name and
    /// its colour state.
    pub texture: gdk::Texture,
    /// The picture's size as it is stored, before its orientation.
    pub stored: (u32, u32),
    /// The orientation the file asks for, the one the picture is shown in.
    pub orientation: Orientation,
}

/// Why a picture is not shown: what the window says, and the failure
/// whole, which the journal says.
#[derive(Debug, thiserror::Error)]
#[error("the picture could not be shown")]
pub struct Failure {
    /// What a person is told: one of the program's messages.
    pub said: atomos_gettext::Message,
    /// What failed, said whole in the journal.
    #[source]
    pub cause: Cause,
}

/// What failed.
#[derive(Debug, thiserror::Error)]
pub enum Cause {
    /// The helper, its channel or its answer.
    #[error("the decode helper gave no frame")]
    Helper(#[from] client::Error),
    /// The thread the request ran on ended in a panic.
    #[error("the thread that asked the decode helper panicked")]
    Thread,
    /// GDK made no colour state of the frame's space.
    #[error("GDK made no colour state of the frame's space")]
    Colour(#[source] glib::Error),
}

impl From<Cause> for Failure {
    fn from(cause: Cause) -> Self {
        let said = match &cause {
            Cause::Helper(client::Error::Refused { refusal }) => match refusal {
                Refusal::Unsupported => messages::UNSUPPORTED,
                Refusal::Corrupt | Refusal::Colour => messages::DAMAGED,
                Refusal::TooLarge | Refusal::TooManyPixels => messages::TOO_LARGE,
                Refusal::Request | Refusal::Unreadable => messages::UNREADABLE,
            },
            Cause::Helper(client::Error::File(launch::Input::TooLarge { .. })) => {
                messages::TOO_LARGE
            }
            Cause::Helper(_) | Cause::Thread | Cause::Colour(_) => messages::UNREADABLE,
        };
        Self { said, cause }
    }
}

/// A picture's helper: started on its file, kept for the picture's further
/// frames, ended when the last clone is dropped.
#[derive(Debug, Clone)]
pub struct Source {
    loader: Arc<Mutex<Loader>>,
}

impl Source {
    /// The helper at `program` started on the picture at `path`, and its
    /// first frame: the picture fitted into a box of `width` by `height`
    /// pixels, the screen's.
    ///
    /// # Errors
    ///
    /// A [`Failure`] where the helper could not be started or made no
    /// frame, or GDK took none.
    pub async fn open(
        program: PathBuf,
        path: PathBuf,
        (width, height): (u32, u32),
    ) -> Result<(Self, Decoded), Failure> {
        let joined = gio::spawn_blocking(move || {
            let mut loader = Loader::start(&program, &path)?;
            let frame = loader.frame(screen_request(width, height), WITHIN)?;
            Ok::<_, Cause>((loader, frame))
        })
        .await;
        let (loader, frame) = finished(joined)?;
        let decoded = decoded(&frame)?;
        Ok((
            Self {
                loader: Arc::new(Mutex::new(loader)),
            },
            decoded,
        ))
    }

    /// The whole picture, every stored pixel, from the same helper.
    ///
    /// # Errors
    ///
    /// A [`Failure`] where the helper made no frame.
    pub async fn whole(&self) -> Result<Decoded, Failure> {
        let loader = Arc::clone(&self.loader);
        let joined = gio::spawn_blocking(move || {
            // A lock poisoned by a panic of an earlier request is the
            // thread's panic again.
            let mut loader = loader.lock().map_err(|_| Cause::Thread)?;
            Ok::<_, Cause>(loader.frame(Request::whole(Colour::Native), WITHIN)?)
        })
        .await;
        decoded(&finished(joined)?)
    }
}

/// The request for a frame fitted into a box of `width` by `height`, each
/// side held to the protocol's 1 to `LONGEST_SIDE`.
fn screen_request(width: u32, height: u32) -> Request {
    let side = |length: u32| length.clamp(1, LONGEST_SIDE);
    // Within the bounds, the request is always one: no other refusal is
    // made of a box.
    Request::fitted(side(width), side(height), Colour::Native)
        .unwrap_or(Request::whole(Colour::Native))
}

/// Where the helper is installed: its role's place in the table of
/// programs, as the client names it (`atomos_picture::client::PROGRAM`).
#[must_use]
pub fn installed() -> &'static Path {
    Path::new(client::PROGRAM)
}

/// The answer of a request run on one of GIO's threads: the request's
/// own, or the thread's panic.
///
/// # Errors
///
/// The request's [`Cause`], or [`Cause::Thread`] where the thread
/// panicked.
pub fn finished<T>(
    joined: Result<Result<T, Cause>, Box<dyn std::any::Any + Send + 'static>>,
) -> Result<T, Cause> {
    match joined {
        Ok(answer) => answer,
        Err(_) => Err(Cause::Thread),
    }
}

/// `frame` as GDK takes it.
fn decoded(frame: &Frame) -> Result<Decoded, Failure> {
    let header = frame.header();
    Ok(Decoded {
        texture: texture(header, frame.pixels())?,
        stored: (header.stored_width, header.stored_height),
        orientation: frame.record().file_orientation(),
    })
}

/// The frame `header` describes, of `pixels` -- the helper's memory as
/// read --, as GDK takes it: its memory format and colour state named.
///
/// # Errors
///
/// A [`Failure`] where the memory could not be read, or GDK made no
/// colour state of the frame's space.
pub fn texture(
    header: &Header,
    pixels: Result<Vec<u8>, io::Error>,
) -> Result<gdk::Texture, Failure> {
    let pixels = pixels.map_err(|error| Cause::Helper(client::Error::Memory(error)))?;
    let colour = colour_state(header.space).map_err(Cause::Colour)?;
    let bytes = glib::Bytes::from_owned(pixels);
    Ok(gdk::MemoryTextureBuilder::new()
        .set_bytes(Some(&bytes))
        .set_width(i32::try_from(header.width).unwrap_or(i32::MAX))
        .set_height(i32::try_from(header.height).unwrap_or(i32::MAX))
        .set_stride(usize::try_from(header.stride).unwrap_or(usize::MAX))
        .set_format(memory_format(header.memory))
        .set_color_state(&colour)
        .build())
}

/// GDK's memory format of the same name: straight alpha, sixteen-bit
/// samples in the machine's order, which is little-endian on every
/// machine atomos runs on.
#[must_use]
pub fn memory_format(format: MemoryFormat) -> gdk::MemoryFormat {
    match format {
        MemoryFormat::G8 => gdk::MemoryFormat::G8,
        MemoryFormat::G8a8 => gdk::MemoryFormat::G8a8,
        MemoryFormat::R8g8b8 => gdk::MemoryFormat::R8g8b8,
        MemoryFormat::R8g8b8a8 => gdk::MemoryFormat::R8g8b8a8,
        MemoryFormat::G16 => gdk::MemoryFormat::G16,
        MemoryFormat::G16a16 => gdk::MemoryFormat::G16a16,
        MemoryFormat::R16g16b16 => gdk::MemoryFormat::R16g16b16,
        MemoryFormat::R16g16b16a16 => gdk::MemoryFormat::R16g16b16a16,
    }
}

/// The colour state of `space`: its primaries by their code point of
/// ITU-T H.273 -- 1 BT.709 (sRGB's), 12 SMPTE EG 432-1 (Display P3), 9
/// BT.2020 -- with sRGB's transfer (13), RGB unconverted (matrix 0) and the
/// full range.
///
/// # Errors
///
/// GDK's error where it makes no colour state of the parameters.
pub fn colour_state(space: Space) -> Result<gdk::ColorState, glib::Error> {
    let primaries = match space {
        Space::Srgb => return Ok(gdk::ColorState::srgb()),
        Space::DisplayP3 => 12,
        Space::Rec2020 => 9,
    };
    let parameters = gdk::CicpParams::new();
    parameters.set_color_primaries(primaries);
    parameters.set_transfer_function(13);
    parameters.set_matrix_coefficients(0);
    parameters.set_range(gdk::CicpRange::Full);
    parameters.build_color_state()
}

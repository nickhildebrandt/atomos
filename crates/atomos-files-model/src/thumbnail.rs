// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's thumbnails: which files get one, how large it is made, and the
//! thumbnail asked of the decode helper (decisions 0235 and 0247).
//!
//! GNOME Files 49 decodes an image for its thumbnail through glycin, whose
//! loaders run in a sandbox of their own (`nautilus-thumbnails.c`). atomos
//! asks the one decode helper of every program that shows a picture,
//! `atomos-picture-loader`, through its client (`atomos_picture::client`):
//! a program of the picture, started per picture on the parent's side of
//! the desktop's helpers (decision 0350) with the picture and its channel
//! as its only descriptors, which confines itself -- its limits, no new
//! privileges, a Landlock domain without paths, a seccomp list made from
//! its trace -- before it reads a byte of the picture. Whatever the picture
//! does to the decoder, it does it in a process that can open nothing,
//! reach nobody and use no more than its limits; Files sees a refusal or a
//! helper that ended, never a crash of its own.
//!
//! # Which files, and how large
//!
//! As upstream's `nautilus_file_should_show_thumbnail` has it: a file of a
//! content type the helper decodes ([`decodes`], [`CONTENT_TYPES`]: PNG
//! and JPEG), at most the size of the `thumbnail-limit` setting (50
//! megabytes, upstream's default) -- and never more than the helper reads,
//! `MAXIMUM_IMAGE_BYTES` of the protocol ([`thumbnailed`]). Its size is
//! upstream's `get_thumbnail_scale`: the freedesktop thumbnail
//! specification's *large* (256 pixels), *x-large* (512) or *xx-large*
//! (1024) for the largest scale factor of the monitors, never the zoom
//! level, which shows the one thumbnail at each of its icon sizes
//! ([`size_for_scale`]); the specification's *normal*, 128, is no size
//! Files asks for.
//!
//! # The thumbnail
//!
//! A thumbnail is the picture fitted into a square box of that size, in
//! sRGB ([`make`]): as large as fits with its proportions kept, never
//! enlarged. The helper resizes nothing (decision 0247 §6 and §8 as
//! amended 2026-12-31): its frame is the picture at the codec's smallest
//! reduced scale that holds the box -- a JPEG's eighth, quarter, half or
//! whole, a PNG's whole -- and Files resizes it in its own process by the
//! one resampler in linear light (`atomos_resample`), so that a folder's
//! thumbnails hold no more than their boxes. That resize is interim
//! (decisions 0235 and 0247 as amended 2026-12-30): Files scales the frame
//! on the card once 02-uirenderer3 and 25-thumbnailcache take it. The
//! helper never turns the pixels (decision 0247 §5): Files turns the frame
//! by the orientation the one metadata engine read in the helper
//! ([`oriented`], decisions 0233 and 0315), EXIF's, else XMP's, so that a
//! thumbnail shows a photo as the Image Viewer does. Its pixels are
//! interleaved grey or RGB, an alpha after them where the picture has one,
//! straight, of eight bits or sixteen, little-endian (`atomos_raster`'s
//! one description).

use std::fs::File;
use std::io::{self, Read as _};
use std::num::{NonZeroU16, NonZeroUsize};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use atomos_metadata::Orientation;
use atomos_picture::client::{self, Loader};
use atomos_picture::protocol::{self, Colour, Pixels, Request};
use atomos_raster::{Channels, CodePoints, Layout, Raster, Sample};
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall::process::pidfd_send_signal;
use atomos_syscall_process::process::Signal;

/// The longest side of a thumbnail, in pixels: the freedesktop thumbnail
/// specification's largest size, *xx-large*.
pub const MAXIMUM_SIZE: u32 = 1024;

/// The most a thumbnail's decode may hold, in mebibytes (attack-r30-1):
/// what `atomos-files-thumbnailer` let a picture hold before the helper
/// made thumbnails -- 2^27 pixels at eight bits RGBA, 512 MiB -- so that a
/// picture the person only lets a folder show holds no more than it did.
/// A picture past it is refused by its count before its pixels are
/// allocated; the Image Viewer's requests keep the helper's own bound.
pub const MOST_MEBIBYTES: NonZeroU16 = NonZeroU16::MIN.saturating_add(511);

/// The most bytes of a frame Files takes from the helper, which the client
/// holds the frame to before a pixel is read (`Loader::frame`): the bound
/// of its decode, [`MOST_MEBIBYTES`], since the frame is a part of what
/// the decode holds.
pub const MOST_FRAME_BYTES: u64 = (MOST_MEBIBYTES.get() as u64) << 20;

/// How long a decode helper may take for a thumbnail Files asks before it
/// is ended: Files's wait, which a picture the person only lets a folder
/// show is held to, whatever it holds.
pub const WITHIN: Duration = Duration::from_secs(5);

/// The content types the helper decodes: PNG and JPEG (decision 0247).
pub const CONTENT_TYPES: [&str; 2] = ["image/png", "image/jpeg"];

/// Whether a file of `content_type`, `bytes` long, is thumbnailed under a
/// `limit` of bytes: a type the helper decodes, and no longer than the
/// limit or than the helper reads.
#[must_use]
pub fn thumbnailed(content_type: &str, bytes: u64, limit: u64) -> bool {
    decodes(content_type) && bytes <= limit.min(protocol::MAXIMUM_IMAGE_BYTES)
}

/// Whether the helper decodes a file of `content_type`: one of
/// [`CONTENT_TYPES`].
#[must_use]
pub fn decodes(content_type: &str) -> bool {
    CONTENT_TYPES.contains(&content_type)
}

/// The size thumbnails are made at for monitors whose largest scale factor
/// is `scale`: 256 pixels at 1 (or none), 512 at 2, 1024 above.
#[must_use]
pub fn size_for_scale(scale: u32) -> u32 {
    match scale {
        0 | 1 => 256,
        2 => 512,
        _ => MAXIMUM_SIZE,
    }
}

/// A thumbnail: the helper's frame fitted into its box, turned as the
/// picture is shown.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Thumbnail {
    /// Its width in pixels, 1 to [`MAXIMUM_SIZE`].
    pub width: u32,
    /// Its height in pixels, 1 to [`MAXIMUM_SIZE`].
    pub height: u32,
    /// The bytes from one row to the next: exactly a row's.
    pub stride: u32,
    /// Its channels, interleaved: grey or RGB, an alpha after them where
    /// it has one, straight.
    pub channels: Channels,
    /// Its samples: eight bits or sixteen, little-endian.
    pub sample: Sample,
    /// Its rows, `stride` bytes each, `height` of them.
    pub pixels: Vec<u8>,
}

impl Thumbnail {
    /// The bytes of one of its pixels.
    #[must_use]
    pub fn pixel_bytes(&self) -> usize {
        self.channels.count() * self.sample.bytes()
    }
}

/// A thumbnail that could not be made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The size asked for is outside 1 to [`MAXIMUM_SIZE`].
    #[error("a thumbnail of {size} pixels was asked for; its longest side is 1 to 1024")]
    Size {
        /// The size.
        size: u32,
    },
    /// The decode helper made no frame: the picture could not be handed to
    /// it, it refused the picture, or it failed and was ended.
    #[error(transparent)]
    Helper(#[from] client::Error),
    /// The picture could not be read to be handed to the helper: it could
    /// not be opened or read, is no regular file, or is longer than the
    /// helper reads.
    #[error("the picture could not be read for the decode helper")]
    File(#[source] io::Error),
    /// The helper's frame could not be fitted into the thumbnail's box: a
    /// form the one resampler does not read, which the client's checked
    /// frame of finished sRGB pixels never is.
    #[error("the decode helper's frame could not be fitted into the thumbnail's box")]
    Fitted(#[source] atomos_resample::Unfit),
    /// The thumbnail's asker had gone ([`Stop::stop`]): no helper was
    /// started for it.
    #[error("the thumbnail's asker had gone: no decode helper was started")]
    Stopped,
    /// The helper could not be noted to be ended with its asker: no
    /// descriptor was left to name it by.
    #[error("the decode helper could not be noted to be ended with its asker")]
    Noted(#[source] io::Error),
}

/// What ends the thumbnails being made for one asker -- a window -- as the
/// asker goes: once [`Stop::stop`] is called, each decode helper running
/// for it is ended at once, by `SIGKILL`, and none is started for it any
/// more. The call that started a helper still waits for it, as the client
/// waits for every helper ([`make`]): a stop ends work, it waits for none.
/// Clones are the same stop.
#[derive(Debug, Clone, Default)]
pub struct Stop(Arc<Mutex<Stopping>>);

/// What a [`Stop`] knows.
#[derive(Debug, Default)]
struct Stopping {
    /// Whether it was called.
    stopped: bool,
    /// The helpers running for its asker, each by a pidfd of its own and
    /// the number its note was given.
    running: Vec<(u64, OwnedFd)>,
    /// The number the next note is given.
    next: u64,
}

impl Stop {
    /// Ends each decode helper running for the asker, and starts none any
    /// more.
    pub fn stop(&self) {
        let mut stopping = self.locked();
        stopping.stopped = true;
        for (_, helper) in &stopping.running {
            // One that has ended meanwhile is ended already; its call
            // waits for it.
            let _ = pidfd_send_signal(helper, Signal::KILL);
        }
    }

    /// The loader `start` starts, its helper noted as running for the
    /// asker -- one lock around both, so that a stop finds it noted or the
    /// start not begun -- unless the asker has gone.
    fn started(
        &self,
        start: impl FnOnce() -> Result<Loader, Error>,
    ) -> Result<(Loader, Running<'_>), Error> {
        let mut stopping = self.locked();
        if stopping.stopped {
            return Err(Error::Stopped);
        }
        let loader = start()?;
        let pidfd = loader
            .pidfd()
            .ok_or(Error::Noted(io::ErrorKind::NotFound.into()))?
            .try_clone_to_owned()
            .map_err(Error::Noted)?;
        let number = stopping.next;
        stopping.next += 1;
        stopping.running.push((number, pidfd));
        Ok((loader, Running { stop: self, number }))
    }

    /// What it knows, whatever a thread that panicked holding it left.
    fn locked(&self) -> MutexGuard<'_, Stopping> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A helper's note as running for its asker, taken away as its call ends.
struct Running<'stop> {
    /// The stop it is noted for.
    stop: &'stop Stop,
    /// Its note's number.
    number: u64,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.stop
            .locked()
            .running
            .retain(|(number, _)| *number != self.number);
    }
}

/// The thumbnail of `image` fitted into a square of `size` pixels, asked of
/// the decode helper at `helper` -- an absolute path -- within `within`,
/// or for as long as it takes where `within` reaches past the clock's end,
/// and turned as the helper's metadata says the picture is shown. Blocking: the
/// program calls it from a thread of its own.
///
/// The request holds the decode to [`MOST_MEBIBYTES`], and the client the
/// frame to [`MOST_FRAME_BYTES`]. Files reads the picture itself
/// ([`read`]) -- read-only, without taking a terminal or waiting on a
/// pipe, a regular file of at most `MAXIMUM_IMAGE_BYTES` -- and hands the
/// helper a sealed copy of its bytes (`Loader::start_copied`), so that no
/// helper holds a file of the person's; the client holds the frame to the
/// request and its memory to the frame's header before a pixel is read
/// (`atomos_picture::client`). The frame, at the codec's reduced scale, is
/// resized into the box in Files's process. The helper is ended once the
/// frame is read, where anything fails, or as its asker goes (`stop`):
/// none outlives the call.
///
/// # Errors
///
/// [`Error::Size`] before anything is read; [`Error::File`] before
/// anything is started; [`Error::Stopped`] where `stop` was called;
/// [`Error::Noted`]; [`Error::Helper`] with the client's error: the copy
/// not made, the helper's refusal -- whose kind says the bound a picture
/// met -- or its failure, an end by `stop` among them; [`Error::Fitted`].
pub fn make(
    helper: &Path,
    image: &Path,
    size: u32,
    within: Duration,
    stop: &Stop,
) -> Result<Thumbnail, Error> {
    let request = request(size)?;
    let picture = read(image).map_err(Error::File)?;
    // Noted as running for its asker while the call lasts.
    let (mut loader, running) = stop.started(|| Ok(Loader::start_copied(helper, &picture)?))?;
    drop(picture);
    let frame = loader.frame(request, within, MOST_FRAME_BYTES);
    // The helper is ended and waited for whether or not a frame came: a
    // failed frame ended it already, and ending it again finds none.
    let ended = loader.end();
    drop(running);
    let frame = frame?;
    ended?;
    fitted(&frame, size)
}

/// The thumbnail of `frame` fitted into a square of `size` pixels: the
/// frame, at the codec's reduced scale, resized into the box by the one
/// resampler in linear light, and turned as the helper's metadata says the
/// picture is shown.
///
/// # Errors
///
/// [`Error::Helper`] where the frame's memory does not read;
/// [`Error::Fitted`] for a frame the resampler does not read, which a
/// checked frame of finished sRGB pixels never is.
pub fn fitted(frame: &client::Frame, size: u32) -> Result<Thumbnail, Error> {
    let raster = frame.raster().map_err(client::Error::Memory)?;
    let (width, height) = protocol::fitted(raster.width(), raster.height(), size, size);
    // One thread: Files makes each thumbnail on a thread of its own.
    let resized = atomos_resample::resized(raster, width, height, NonZeroUsize::MIN)
        .map_err(Error::Fitted)?;
    Ok(oriented(&thumbnail_of(&resized)?, frame.orientation()))
}

/// The thumbnail of `raster`'s pixels: interleaved, its rows packed.
///
/// # Errors
///
/// [`Error::Fitted`] for a raster not interleaved, which a finished frame
/// never is.
fn thumbnail_of(raster: &Raster<'_>) -> Result<Thumbnail, Error> {
    let form = raster.form();
    let Layout::Interleaved(channels) = form.layout else {
        return Err(Error::Fitted(atomos_resample::Unfit::Layout {
            layout: form.layout,
            sample: form.sample,
        }));
    };
    let pixels = raster.packed_bytes();
    let row = pixels.len()
        / usize::try_from(raster.height())
            .unwrap_or(usize::MAX)
            .max(1);
    Ok(Thumbnail {
        width: raster.width(),
        height: raster.height(),
        // A row of at most 1024 pixels of at most eight bytes.
        stride: u32::try_from(row).unwrap_or(u32::MAX),
        channels,
        sample: form.sample,
        pixels,
    })
}

/// The bytes of the picture at `path`, read to be handed to the decode
/// helper as a sealed copy: opened read-only, without taking a terminal
/// and without waiting where it is a pipe, a regular file of at most
/// `MAXIMUM_IMAGE_BYTES`, and no more read of it than that, however it
/// grows meanwhile.
///
/// # Errors
///
/// What opening or reading it answered; `InvalidInput` for a file that is
/// not regular, `FileTooLarge` for one longer than the helper reads.
pub fn read(path: &Path) -> Result<Vec<u8>, io::Error> {
    let flags = OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK;
    let file =
        File::from(atomos_syscall::fs::open(path, flags, Mode::empty()).map_err(io::Error::from)?);
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if metadata.len() > protocol::MAXIMUM_IMAGE_BYTES {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    let mut bytes = Vec::new();
    file.take(protocol::MAXIMUM_IMAGE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > protocol::MAXIMUM_IMAGE_BYTES {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(bytes)
}

/// The request Files asks the decode helper for a thumbnail fitted into
/// a square of `size` pixels: a frame in sRGB, its decode held to
/// [`MOST_MEBIBYTES`].
///
/// # Errors
///
/// [`Error::Size`] for a size outside 1 to [`MAXIMUM_SIZE`].
pub fn request(size: u32) -> Result<Request, Error> {
    Request::fitted(size, size, Pixels::Finished(Colour::Into(CodePoints::SRGB)))
        .ok()
        .filter(|_| size <= MAXIMUM_SIZE)
        .map(|request| request.holding_at_most(MOST_MEBIBYTES))
        .ok_or(Error::Size { size })
}

/// `thumbnail` turned as `orientation` says to show it: mirrored left to
/// right first, where it is, then turned a quarter clockwise as many times
/// as it says -- EXIF's 2 mirrored, 3 turned half round, 6 a quarter
/// clockwise, 8 a quarter anticlockwise, 5 and 7 their mirrored turns, 5 to
/// 8 with width and height swapped, and 1 as it is (CIPA DC-008-2023, tag
/// 0x0112). Each pixel is moved whole, whatever its channels and samples; rows
/// packed. A pixel its rows do not hold -- which the client's checked frame
/// never lacks -- is nought.
#[must_use]
pub fn oriented(thumbnail: &Thumbnail, orientation: Orientation) -> Thumbnail {
    let (wide, high) = (thumbnail.width as usize, thumbnail.height as usize);
    let (width, height) = if orientation.transposes() {
        (high, wide)
    } else {
        (wide, high)
    };
    let bytes = thumbnail.pixel_bytes().max(1);
    let row = bytes * width;
    let mut pixels = vec![0; row * height];
    let rows = thumbnail.pixels.chunks(thumbnail.stride.max(1) as usize);
    for (y, line) in rows.take(high).enumerate() {
        for (x, pixel) in line.chunks_exact(bytes).take(wide).enumerate() {
            let (mut to_x, mut to_y) = if orientation.mirrored() {
                (wide - 1 - x, y)
            } else {
                (x, y)
            };
            // A quarter turn clockwise takes a picture `across` wide and
            // `down` high to one `down` wide: its pixel (x, y) to
            // (down - 1 - y, x).
            let (mut across, mut down) = (wide, high);
            for _ in 0..orientation.quarter_turns() {
                (to_x, to_y) = (down - 1 - to_y, to_x);
                (across, down) = (down, across);
            }
            let at = to_y * row + to_x * bytes;
            pixels[at..at + bytes].copy_from_slice(pixel);
        }
    }
    Thumbnail {
        // Each at most the thumbnail's own sides, which are u32s.
        width: u32::try_from(width).unwrap_or(u32::MAX),
        height: u32::try_from(height).unwrap_or(u32::MAX),
        stride: u32::try_from(row).unwrap_or(u32::MAX),
        channels: thumbnail.channels,
        sample: thumbnail.sample,
        pixels,
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's picture, which the Users page shows (decision 0241),
//! decoded in the confined decode helper (decision 0247), never in the
//! Settings' process: a picture a person chose may come from anywhere,
//! and no decoder of the Settings' reads it (decision 0235).
//!
//! The picture's file is read as before -- opened once, without waiting on
//! a pipe, a regular file of at most [`PICTURE`] bytes -- and looked at for
//! GNOME's mark of the initials, which upstream leaves to the avatar to
//! draw (`users::generated`). What was read is then handed to the helper
//! as a sealed copy (`Loader::start_copied`): the helper decodes exactly
//! those bytes and never holds the person's file. It is asked for a
//! finished frame in sRGB that holds the avatar's square: the picture at
//! its decoder's nearest reduced scale at or above the square, its
//! proportions kept, which the client holds to the request and its
//! memory's seals before a pixel is read (`atomos_picture::client`), and
//! which the avatar scales on the card as it draws it -- the helper
//! resizes nothing. The helper is started and asked on GIO's pool of
//! threads (the rulebook, R12.4), as its client blocks; the frame becomes a
//! texture on the main thread.
//!
//! Every format and every bound is the helper's: what it does not decode,
//! a picture of more pixels than it takes, or one it does not finish
//! within the services' deadline, is refused with its error, and the
//! avatar shows the initials. A helper that crashes on a picture ends as a
//! process of its own; the Settings say so and go on.

use std::path::Path;

use atomos_picture::client::{self, Loader};
use atomos_picture::protocol::{Colour, Header, Pixels, Request};
use atomos_raster::{Channels, CodePoints, Layout, Sample};
use atomos_syscall_process::Errno;
use atomos_system_settings_model::users;
use gtk::prelude::*;

use crate::feeds::{self, Error};
use crate::sources::Sources;

/// The most bytes of a person's picture read: accountsservice keeps one
/// at 96 by 96 pixels, a few kilobytes, and takes none larger than a
/// mebibyte (its `SetIconFile`).
pub const PICTURE: usize = 1024 * 1024;

/// The most bytes of a frame the avatar takes: a picture of 4,096 by
/// 4,096 pixels of eight-bit RGBA. The helper resizes nothing, and a PNG
/// has no reduced scale, so a picture of a mebibyte that holds far more
/// pixels would otherwise be read whole into the Settings' memory for an
/// avatar of 120; a JPEG reduces to an eighth before it comes near.
pub const LARGEST_FRAME: u64 = 4096 * 4096 * 4;

// The helper's sixteen-bit samples are little-endian, GDK's are the
// machine's own: the two are one on every architecture atomos is built for.
const _: () = assert!(
    cfg!(target_endian = "little"),
    "a frame's sixteen-bit samples are little-endian, as GDK reads them here"
);

/// The person's picture in the file at `path`, as upstream's
/// `setup_avatar_for_user` (`user-utils.c`) takes it: decoded by the decode
/// helper of `sources` within their deadline, at the decoder's nearest
/// reduced scale that holds a square of `side` pixels -- the whole picture
/// where it is smaller -- its proportions kept, for the avatar to scale;
/// none where the
/// file is not there, or holds the picture GNOME made of the initials,
/// which the avatar draws itself.
///
/// # Errors
///
/// [`Error::Opened`] where it cannot be opened, [`Error::Irregular`] where
/// it is no regular file, [`Error::File`] where it cannot be read and
/// [`Error::TooLong`] past [`PICTURE`] (`feeds::bounded`); [`Error::Side`]
/// for a side the helper is never asked for; [`Error::Frame`] for a frame
/// past [`LARGEST_FRAME`]; [`Error::Format`] for a frame GDK has no format
/// of; [`Error::Picture`] with the
/// client's error where the helper refuses the picture, breaks its
/// protocol, does not answer in time or ends before it answers; and
/// [`Error::Panicked`] where the work on the pool panicked.
pub async fn portrait(
    sources: &Sources,
    path: &Path,
    side: u32,
) -> Result<Option<gtk::gdk::Texture>, Error> {
    let finished = Pixels::Finished(Colour::Into(CodePoints::SRGB));
    let request = Request::fitted(side, side, finished).map_err(Error::Side)?;
    let bytes = match feeds::bounded(path, PICTURE).await {
        Err(Error::Opened(Errno::NOENT)) => return Ok(None),
        read => read?,
    };
    if users::generated(&bytes) {
        return Ok(None);
    }
    let helper = sources.decode_helper.clone();
    let within = sources.answer;
    match pooled(move || decoded(&helper, &bytes, request, within))
        .await?
        .map_err(Error::Picture)?
    {
        Decoded::Read(header, pixels) => texture(&header, pixels).map(Some),
        Decoded::Large(bytes) => Err(Error::Frame(bytes)),
    }
}

/// A frame the helper answered.
enum Decoded {
    /// Its header and its pixels.
    Read(Header, Vec<u8>),
    /// Its bytes, past [`LARGEST_FRAME`]: not read.
    Large(u64),
}

/// The frame `request` asks of `picture`, by the decode helper at `helper`
/// within `within`: its header and its pixels, or its length where it is
/// past [`LARGEST_FRAME`]. Blocking.
fn decoded(
    helper: &Path,
    picture: &[u8],
    request: Request,
    within: std::time::Duration,
) -> Result<Decoded, client::Error> {
    let frame = Loader::start_copied(helper, picture)?.frame(request, within)?;
    let bytes = frame.header().length();
    if bytes > LARGEST_FRAME {
        return Ok(Decoded::Large(bytes));
    }
    let pixels = frame.pixels().map_err(client::Error::Memory)?;
    Ok(Decoded::Read(*frame.header(), pixels))
}

/// What `work` returns, run on GIO's pool of threads (the rulebook, R12.4);
/// matched three ways (R12.2): its value, and its panic as
/// [`Error::Panicked`].
///
/// # Errors
///
/// [`Error::Panicked`].
pub(crate) async fn pooled<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Error> {
    match gio::spawn_blocking(work).await {
        Ok(value) => Ok(value),
        Err(_) => Err(Error::Panicked),
    }
}

/// The texture of a frame of `header`, its `pixels` as the helper laid
/// them: packed rows, in sRGB, the alpha straight.
///
/// # Errors
///
/// [`Error::Format`] for a layout or sample GDK has no format of: a frame
/// the client let through that the avatar cannot show is said, never shown
/// as the initials of no picture.
pub(crate) fn texture(header: &Header, pixels: Vec<u8>) -> Result<gtk::gdk::Texture, Error> {
    let unshown = || Error::Format(header.layout, header.sample);
    let format = memory_format(header.layout, header.sample).ok_or_else(unshown)?;
    let (_, row) = header.form().packed_plane(0).ok_or_else(unshown)?;
    // A frame's sides are at most `LONGEST_SIDE`, 65,535: each fits.
    Ok(gtk::gdk::MemoryTexture::new(
        i32::try_from(header.width).unwrap_or(i32::MAX),
        i32::try_from(header.height).unwrap_or(i32::MAX),
        format,
        &glib::Bytes::from_owned(pixels),
        row,
    )
    .upcast())
}

/// GDK's name for a finished frame's `layout` of `sample`: the same samples
/// in the same order, the alpha straight -- GDK's formats without
/// `_PREMULTIPLIED` -- and sixteen bits in the machine's order; none for
/// any other.
#[must_use]
pub(crate) fn memory_format(layout: Layout, sample: Sample) -> Option<gtk::gdk::MemoryFormat> {
    use gtk::gdk::MemoryFormat;
    let Layout::Interleaved(channels) = layout else {
        return None;
    };
    let wide = match sample {
        Sample::U8 => false,
        whole if whole == Sample::U16_WHOLE => true,
        _ => return None,
    };
    Some(match (channels, wide) {
        (Channels::Grey, false) => MemoryFormat::G8,
        (Channels::GreyAlpha, false) => MemoryFormat::G8a8,
        (Channels::Rgb, false) => MemoryFormat::R8g8b8,
        (Channels::Rgba, false) => MemoryFormat::R8g8b8a8,
        (Channels::Grey, true) => MemoryFormat::G16,
        (Channels::GreyAlpha, true) => MemoryFormat::G16a16,
        (Channels::Rgb, true) => MemoryFormat::R16g16b16,
        (Channels::Rgba, true) => MemoryFormat::R16g16b16a16,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use atomos_picture::protocol::{Format, Header};
    use atomos_raster::{
        Alpha, Channels, ChromaLocation, CodePoints, Layout, Planar, Region, Sample, Significant,
        Subsampling,
    };

    use super::{memory_format, pooled, texture};
    use crate::feeds::Error;

    /// Every finished frame's layout is GDK's format of the same samples in
    /// the same order; a layout or sample GDK has no straight format of --
    /// another order, planes, a depth of fewer significant bits, floats --
    /// has none: a decision table.
    #[test]
    fn a_finished_frame_s_layout_is_gdk_s_format_of_the_same_samples() {
        use gtk::gdk::MemoryFormat;
        let interleaved = Layout::Interleaved;
        for (channels, narrow, wide) in [
            (Channels::Grey, MemoryFormat::G8, MemoryFormat::G16),
            (
                Channels::GreyAlpha,
                MemoryFormat::G8a8,
                MemoryFormat::G16a16,
            ),
            (Channels::Rgb, MemoryFormat::R8g8b8, MemoryFormat::R16g16b16),
            (
                Channels::Rgba,
                MemoryFormat::R8g8b8a8,
                MemoryFormat::R16g16b16a16,
            ),
        ] {
            assert_eq!(
                memory_format(interleaved(channels), Sample::U8),
                Some(narrow)
            );
            assert_eq!(
                memory_format(interleaved(channels), Sample::U16_WHOLE),
                Some(wide)
            );
        }
        let twelve = Significant::new(12).expect("twelve bits");
        let planar = Layout::Planar(Planar {
            subsampling: Subsampling::Chroma420,
            siting: ChromaLocation::Left,
            alpha: false,
        });
        for (layout, sample) in [
            (interleaved(Channels::Bgr), Sample::U8),
            (interleaved(Channels::Cmyk), Sample::U8),
            (interleaved(Channels::Rgb), Sample::U16(twelve)),
            (interleaved(Channels::Rgb), Sample::F32),
            (planar, Sample::U8),
        ] {
            assert_eq!(memory_format(layout, sample), None, "{layout} of {sample}");
        }
    }

    /// A finished frame GDK has no format of -- RGB in another order -- is
    /// an error that names its layout and sample, not the initials of no
    /// picture: a decision table's refusing row.
    #[test]
    fn a_frame_gdk_has_no_format_of_is_an_error_not_no_picture() {
        let layout = Layout::Interleaved(Channels::Bgr);
        let header = Header {
            format: Format::Png,
            stored_width: 2,
            stored_height: 1,
            region: Region::whole(2, 1),
            reduction: 1,
            width: 2,
            height: 1,
            layout,
            sample: Sample::U8,
            alpha: Alpha::None,
            colour: CodePoints::SRGB,
            more_images: false,
        };
        let refused = texture(&header, vec![0; 6]).err();
        assert!(
            matches!(refused, Some(Error::Format(said, Sample::U8)) if said == layout),
            "{refused:?}"
        );
    }

    #[test]
    fn work_on_the_pool_answers_its_value_and_its_panic_as_an_error() {
        let context = glib::MainContext::new();
        let answered = context.block_on(pooled(|| 7));
        assert!(matches!(answered, Ok(7)));
        let panicked = context.block_on(pooled(|| -> u8 { panic!("the work's own panic") }));
        assert!(matches!(panicked, Err(Error::Panicked)));
    }
}

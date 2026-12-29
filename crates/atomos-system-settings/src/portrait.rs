// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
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
//! those bytes and never holds the person's file. It answers a frame fitted
//! into the avatar's square, its proportions kept, in sRGB, which the
//! client holds to the request and its memory's seals before a pixel is
//! read (`atomos_picture::client`). The helper is started and asked on
//! GIO's pool of threads (the rulebook, R12.4), as its client blocks; the
//! frame becomes a texture on the main thread.
//!
//! Every format and every bound is the helper's: what it does not decode,
//! a picture of more pixels than it takes, or one it does not finish
//! within the services' deadline, is refused with its error, and the
//! avatar shows the initials. A helper that crashes on a picture ends as a
//! process of its own; the Settings say so and go on.

use std::path::Path;

use atomos_picture::client::{self, Loader};
use atomos_picture::protocol::{Colour, Header, MemoryFormat, Request, Space};
use atomos_syscall_process::Errno;
use atomos_system_settings_model::users;
use gtk::prelude::*;

use crate::feeds::{self, Error};
use crate::sources::Sources;

/// The most bytes of a person's picture read: accountsservice keeps one
/// at 96 by 96 pixels, a few kilobytes, and takes none larger than a
/// mebibyte (its `SetIconFile`).
pub const PICTURE: usize = 1024 * 1024;

// The helper's sixteen-bit samples are little-endian, GDK's are the
// machine's own: the two are one on every architecture atomos is built for.
const _: () = assert!(
    cfg!(target_endian = "little"),
    "a frame's sixteen-bit samples are little-endian, as GDK reads them here"
);

/// The person's picture in the file at `path`, as upstream's
/// `setup_avatar_for_user` (`user-utils.c`) takes it: decoded by the decode
/// helper of `sources` within their deadline, fitted into a square of
/// `side` pixels, its proportions kept and never enlarged; none where the
/// file is not there, or holds the picture GNOME made of the initials,
/// which the avatar draws itself.
///
/// # Errors
///
/// [`Error::Opened`] where it cannot be opened, [`Error::Irregular`] where
/// it is no regular file, [`Error::File`] where it cannot be read and
/// [`Error::TooLong`] past [`PICTURE`] (`feeds::bounded`); [`Error::Side`]
/// for a side the helper is never asked for; [`Error::Picture`] with the
/// client's error where the helper refuses the picture, breaks its
/// protocol, does not answer in time or ends before it answers; and
/// [`Error::Panicked`] where the work on the pool panicked.
pub async fn portrait(
    sources: &Sources,
    path: &Path,
    side: u32,
) -> Result<Option<gtk::gdk::Texture>, Error> {
    let request = Request::fitted(side, side, Colour::Into(Space::Srgb)).map_err(Error::Side)?;
    let bytes = match feeds::bounded(path, PICTURE).await {
        Err(Error::Opened(Errno::NOENT)) => return Ok(None),
        read => read?,
    };
    if users::generated(&bytes) {
        return Ok(None);
    }
    let helper = sources.decode_helper.clone();
    let within = sources.answer;
    let (header, pixels) = pooled(move || decoded(&helper, &bytes, request, within))
        .await?
        .map_err(Error::Picture)?;
    Ok(Some(texture(&header, pixels)))
}

/// The frame `request` asks of `picture`, by the decode helper at `helper`
/// within `within`: its header and its pixels. Blocking.
fn decoded(
    helper: &Path,
    picture: &[u8],
    request: Request,
    within: std::time::Duration,
) -> Result<(Header, Vec<u8>), client::Error> {
    let frame = Loader::start_copied(helper, picture)?.frame(request, within)?;
    let pixels = frame.pixels().map_err(client::Error::Memory)?;
    Ok((*frame.header(), pixels))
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
/// them: rows of `header.stride` bytes, in sRGB, the alpha straight.
#[must_use]
pub(crate) fn texture(header: &Header, pixels: Vec<u8>) -> gtk::gdk::Texture {
    // A frame's sides are at most `LONGEST_SIDE`, 65,535, and its stride a
    // row's bytes: each fits.
    gtk::gdk::MemoryTexture::new(
        i32::try_from(header.width).unwrap_or(i32::MAX),
        i32::try_from(header.height).unwrap_or(i32::MAX),
        memory_format(header.memory),
        &glib::Bytes::from_owned(pixels),
        usize::try_from(header.stride).unwrap_or(usize::MAX),
    )
    .upcast()
}

/// GDK's name for the helper's memory format `format`: the same samples in
/// the same order, the alpha straight -- GDK's formats without
/// `_PREMULTIPLIED` -- and sixteen bits in the machine's order.
#[must_use]
pub(crate) fn memory_format(format: MemoryFormat) -> gtk::gdk::MemoryFormat {
    match format {
        MemoryFormat::G8 => gtk::gdk::MemoryFormat::G8,
        MemoryFormat::G8a8 => gtk::gdk::MemoryFormat::G8a8,
        MemoryFormat::R8g8b8 => gtk::gdk::MemoryFormat::R8g8b8,
        MemoryFormat::R8g8b8a8 => gtk::gdk::MemoryFormat::R8g8b8a8,
        MemoryFormat::G16 => gtk::gdk::MemoryFormat::G16,
        MemoryFormat::G16a16 => gtk::gdk::MemoryFormat::G16a16,
        MemoryFormat::R16g16b16 => gtk::gdk::MemoryFormat::R16g16b16,
        MemoryFormat::R16g16b16a16 => gtk::gdk::MemoryFormat::R16g16b16a16,
    }
}

#[cfg(test)]
mod tests {
    use super::pooled;
    use crate::feeds::Error;

    #[test]
    fn work_on_the_pool_answers_its_value_and_its_panic_as_an_error() {
        let context = glib::MainContext::new();
        let answered = context.block_on(pooled(|| 7));
        assert!(matches!(answered, Ok(7)));
        let panicked = context.block_on(pooled(|| -> u8 { panic!("the work's own panic") }));
        assert!(matches!(panicked, Err(Error::Panicked)));
    }
}

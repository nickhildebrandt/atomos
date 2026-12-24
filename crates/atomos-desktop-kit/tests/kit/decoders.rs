// SPDX-License-Identifier: Apache-2.0

//! The decoders the owner table refuses (`ci/owners.tsv`, written into
//! `clippy.toml`), each one named once under an `expect` and shown to
//! decode a picture: a check of class S (decision 0279, section 2) of rule
//! R22.16 and decisions 0235 and 0247 -- a picture a program must not
//! trust is decoded in the confined decode helper, never by a C decoder in
//! the program's own process. Each `expect` proves
//! on every lint run that its entry still names a function and still
//! fires: were the function renamed, this would not compile; were the
//! entry dead, the expectation would be unfulfilled. Each decode proves
//! that what the entry refuses is a decoder, the oracle being the picture
//! the test wrote, three pixels by two.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use gtk::gdk_pixbuf::{Pixbuf, PixbufAnimation, PixbufLoader};

use atomos_desktop_testkit::wait::until_undrained;

/// The picture's width.
const WIDTH: i32 = 3;
/// The picture's height.
const HEIGHT: i32 = 2;

/// The tests of this module.
pub(crate) fn decoders_tests() -> Vec<Test> {
    vec![Test::new(
        "every_decoder_the_workspace_refuses_is_named_and_decodes_a_picture",
        refused_decoders,
    )]
}

/// The size of `pixbuf`.
fn size(pixbuf: &Pixbuf) -> (i32, i32) {
    (pixbuf.width(), pixbuf.height())
}

/// The size of `paintable`.
fn paintable_size(paintable: Option<gtk::gdk::Paintable>) -> Option<(i32, i32)> {
    paintable.map(|paintable| (paintable.intrinsic_width(), paintable.intrinsic_height()))
}

/// What a callback hands back, once the main context has run it, an
/// answer's timeout at most.
fn called_back<T>(start: impl FnOnce(Rc<RefCell<Option<T>>>)) -> T {
    let answered = Rc::new(RefCell::new(None));
    start(Rc::clone(&answered));
    until_undrained("the callback answered", || answered.borrow().is_some());
    answered
        .take()
        .unwrap_or_else(|| panic!("the callback answered"))
}

/// The picture every decoder is handed: its file and its bytes.
struct Written {
    path: std::path::PathBuf,
    file: gio::File,
    bytes: glib::Bytes,
}

impl Written {
    /// A stream of the picture's bytes.
    fn stream(&self) -> gio::MemoryInputStream {
        gio::MemoryInputStream::from_bytes(&self.bytes)
    }
}

/// The picture's size, as each decoder is to say it.
const PICTURE: (i32, i32) = (WIDTH, HEIGHT);

/// No cancellable.
const NONE: Option<&gio::Cancellable> = None;

fn refused_decoders() {
    let directory = tempfile::Builder::new()
        .prefix("decoders-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let path = directory.path().join("picture.png");
    let bytes = gtk::gdk::MemoryTexture::new(
        WIDTH,
        HEIGHT,
        gtk::gdk::MemoryFormat::R8g8b8a8,
        &glib::Bytes::from_owned(vec![0x80_u8; 24]),
        12,
    )
    .save_to_png_bytes();
    std::fs::write(&path, &bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let written = Written {
        file: gio::File::for_path(&path),
        path,
        bytes,
    };
    loaders(&written);
    pixbufs(&written);
    animations(&written);
    textures(&written);
    widgets(&written);
}

/// `GdkPixbuf`'s progressive loader, each way it is made.
fn loaders(written: &Written) {
    let fed = |loader: Result<PixbufLoader, glib::Error>| {
        let loader = loader.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        loader
            .write(&written.bytes)
            .and_then(|()| loader.close())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        loader.pixbuf().map(|pixbuf| size(&pixbuf))
    };
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let loader = PixbufLoader::new();
    assert_eq!(fed(Ok(loader)), Some(PICTURE));
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let loader = PixbufLoader::with_type("png");
    assert_eq!(fed(loader), Some(PICTURE));
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let loader = PixbufLoader::with_mime_type("image/png");
    assert_eq!(fed(loader), Some(PICTURE));
}

/// The size of a `GdkPixbuf` decode, which is to have made one.
fn decoded(pixbuf: Result<Pixbuf, glib::Error>) -> (i32, i32) {
    size(&pixbuf.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
}

/// `GdkPixbuf`'s whole decodes, of a file, a stream and a reader, at once
/// and on the main loop.
fn pixbufs(written: &Written) {
    let path = &written.path;
    let context = glib::MainContext::default();
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let pixbuf = Pixbuf::from_file(path);
    assert_eq!(decoded(pixbuf), PICTURE);
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let pixbuf = Pixbuf::from_file_at_size(path, WIDTH, HEIGHT);
    assert_eq!(decoded(pixbuf), PICTURE);
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let pixbuf = Pixbuf::from_file_at_scale(path, WIDTH, HEIGHT, true);
    assert_eq!(decoded(pixbuf), PICTURE);
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let pixbuf = Pixbuf::from_stream(&written.stream(), NONE);
    assert_eq!(decoded(pixbuf), PICTURE);
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let pixbuf = Pixbuf::from_stream_at_scale(&written.stream(), WIDTH, HEIGHT, true, NONE);
    assert_eq!(decoded(pixbuf), PICTURE);
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let pixbuf = context.block_on(Pixbuf::from_stream_future(&written.stream()));
    assert_eq!(decoded(pixbuf), PICTURE);
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let pixbuf = context.block_on(Pixbuf::from_stream_at_scale_future(
        &written.stream(),
        WIDTH,
        HEIGHT,
        true,
    ));
    assert_eq!(decoded(pixbuf), PICTURE);
    let pixbuf = called_back(|answered| {
        #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
        Pixbuf::from_stream_async(&written.stream(), NONE, move |pixbuf| {
            *answered.borrow_mut() = Some(pixbuf);
        });
    });
    assert_eq!(decoded(pixbuf), PICTURE);
    let pixbuf = called_back(|answered| {
        #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
        Pixbuf::from_stream_at_scale_async(
            &written.stream(),
            WIDTH,
            HEIGHT,
            true,
            NONE,
            move |pixbuf| {
                *answered.borrow_mut() = Some(pixbuf);
            },
        );
    });
    assert_eq!(decoded(pixbuf), PICTURE);
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let pixbuf = Pixbuf::from_read(std::io::Cursor::new(written.bytes.to_vec()));
    assert_eq!(decoded(pixbuf), PICTURE);
}

/// The size of a `GdkPixbuf` animation, which is to have been made.
fn animated(animation: Result<PixbufAnimation, glib::Error>) -> (i32, i32) {
    let animation = animation.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (animation.width(), animation.height())
}

/// `GdkPixbuf`'s animations, which a still picture is one frame of.
fn animations(written: &Written) {
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let animation = PixbufAnimation::from_file(&written.path);
    assert_eq!(animated(animation), PICTURE);
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let animation = PixbufAnimation::from_stream(&written.stream(), NONE);
    assert_eq!(animated(animation), PICTURE);
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let animation = glib::MainContext::default()
        .block_on(PixbufAnimation::from_stream_future(&written.stream()));
    assert_eq!(animated(animation), PICTURE);
    let animation = called_back(|answered| {
        #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
        PixbufAnimation::from_stream_async(&written.stream(), NONE, move |animation| {
            *answered.borrow_mut() = Some(animation);
        });
    });
    assert_eq!(animated(animation), PICTURE);
}

/// GDK's textures of a file and of bytes.
fn textures(written: &Written) {
    let textured = |texture: Result<gtk::gdk::Texture, glib::Error>| {
        let texture = texture.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (texture.width(), texture.height())
    };
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let texture = gtk::gdk::Texture::from_bytes(&written.bytes);
    assert_eq!(textured(texture), PICTURE);
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let texture = gtk::gdk::Texture::from_file(&written.file);
    assert_eq!(textured(texture), PICTURE);
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let texture = gtk::gdk::Texture::from_filename(&written.path);
    assert_eq!(textured(texture), PICTURE);
}

/// GTK's widgets that decode the file they are given.
fn widgets(written: &Written) {
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let shown = gtk::Picture::for_file(&written.file);
    assert_eq!(paintable_size(shown.paintable()), Some(PICTURE));
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let shown = gtk::Picture::for_filename(&written.path);
    assert_eq!(paintable_size(shown.paintable()), Some(PICTURE));
    let shown = gtk::Picture::new();
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    shown.set_file(Some(&written.file));
    assert_eq!(paintable_size(shown.paintable()), Some(PICTURE));
    let shown = gtk::Picture::new();
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    shown.set_filename(Some(&written.path));
    assert_eq!(paintable_size(shown.paintable()), Some(PICTURE));
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    let image = gtk::Image::from_file(&written.path);
    assert_eq!(paintable_size(image.paintable()), Some(PICTURE));
    let image = gtk::Image::new();
    #[expect(clippy::disallowed_methods, reason = "the proof of the ban (R22.16)")]
    image.set_from_file(Some(&written.path));
    assert_eq!(paintable_size(image.paintable()), Some(PICTURE));
}

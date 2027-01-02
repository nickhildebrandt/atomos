// SPDX-License-Identifier: GPL-3.0-or-later

//! The Users page as a person and a screen reader meet it, fed by
//! accountsservice on the harness's private bus: the person's picture and
//! name, a change accountsservice says, a picture that cannot be read, an
//! accountsservice that refuses the account and one that is not there; and
//! the picture decoded by the decode helper (decision 0247) -- this test
//! program started under the helper's name -- held to `GdkPixbuf`'s pixels,
//! refused where malformed, and a helper's crash ended in its own process.

use std::path::Path;

use adw::prelude::*;
use atomos_confinement::launch::Ending;
use atomos_confinement::parent::Failure;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_journal::Priority;
use atomos_picture::client;
use atomos_picture::protocol::Refusal;
use atomos_syscall::fs::{self, FileType, Mode};
use atomos_syscall::process::ChildStatus;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_system_settings::feeds::Error;
use atomos_system_settings::page::Page;
use atomos_system_settings::portrait::{self, PICTURE};
use atomos_system_settings::sources::Sources;
use atomos_system_settings_model::panel::Panel;
use atomos_system_settings_model::users::{self, Person};
use atomos_system_settings_model::view::Kind;

use super::pages::fed;
use super::services::PERSON_NAME;
use super::{
    Buses, crashes, crashing_helper_in, descendants, drained, drawn_and_named, gate,
    gated_helper_in, gated_starts, helpers_until, let_through, nowhere, scratch, texts, until,
    window_on,
};

/// The tests of this module.
pub(crate) fn users_tests() -> Vec<Test> {
    vec![
        Test::new("the_users_page_shows_the_person_s_picture_and_name", person),
        Test::new(
            "a_picture_that_cannot_be_read_leaves_the_initials",
            unread_picture,
        ),
        Test::new(
            "a_person_said_changed_is_read_again_their_picture_too",
            rewritten,
        ),
        Test::new(
            "a_picture_is_read_only_where_it_is_a_small_regular_file_and_decoded_by_the_helper",
            pictures,
        ),
        Test::new(
            "a_malformed_picture_is_refused_by_the_helper_and_its_crash_ends_it_alone",
            refused_pictures,
        ),
        Test::new(
            "a_window_whose_decode_helper_crashes_shows_the_initials_and_goes_on",
            a_crashing_helper_leaves_the_window,
        ),
        Test::new(
            "pictures_said_in_turn_are_decoded_in_turn_and_the_last_is_shown",
            said_in_turn,
        ),
        Test::new(
            "a_page_made_without_its_sources_decodes_no_picture",
            sourceless,
        ),
        Test::new(
            "every_format_decodes_to_the_pixels_gdkpixbuf_decoded",
            every_format_decodes_to_gdkpixbuf_s_pixels,
        ),
        Test::new(
            "an_accountsservice_that_refuses_the_account_is_said_so",
            accounts_refusing,
        ),
        Test::new(
            "without_accountsservice_the_users_page_says_it_does_not_answer",
            accounts_absent,
        ),
    ]
}

/// The person's avatar on the page.
fn avatar(page: &impl IsA<gtk::Widget>) -> adw::Avatar {
    descendants(page.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<adw::Avatar>().ok())
        .unwrap_or_else(|| panic!("no avatar"))
}

/// The person's name and initials, then a picture of theirs and a new
/// name, as accountsservice says them.
fn person() {
    let buses = Buses::get();
    let directory = scratch("users-");
    let window = window_on(nowhere(directory.path()));
    let page = fed(&window, Panel::Users);
    until("the name is shown", || {
        texts(&page).iter().any(|text| text == PERSON_NAME)
    });
    assert_eq!(avatar(&page).text().as_deref(), Some(PERSON_NAME));
    assert!(avatar(&page).custom_image().is_none());
    drawn_and_named(&window, "users");
    // A picture: a square of one colour, larger than the avatar.
    let picture = directory.path().join("ada.png");
    square(&picture, 300, 300);
    buses.person("IconFile", &picture.to_string_lossy());
    until("the picture is shown", || {
        avatar(&page).custom_image().is_some()
    });
    buses.person("RealName", "Augusta Ada King");
    until("the new name is shown", || {
        texts(&page).iter().any(|text| text == "Augusta Ada King")
    });
    // A person without a name is shown by their account's, and where
    // accountsservice says no account's name either, by the one the
    // Settings run as.
    buses.person("RealName", "");
    until("the account's name is shown", || {
        texts(&page).iter().any(|text| text == "ada")
    });
    buses.person("UserName", "");
    let running = glib::user_name().to_string_lossy().into_owned();
    until("the running account's name is shown", || {
        texts(&page).contains(&running)
    });
    buses.person("UserName", "ada");
    buses.person("RealName", PERSON_NAME);
    buses.person("IconFile", "");
    until("the picture is gone", || {
        avatar(&page).custom_image().is_none()
    });
    window.destroy();
}

/// The size of the picture the avatar shows, at the display's scale.
fn shown_size(page: &impl IsA<gtk::Widget>) -> Option<(i32, i32)> {
    avatar(page)
        .custom_image()
        .map(|image| (image.intrinsic_width(), image.intrinsic_height()))
}

/// accountsservice says only that the person changed, by its `Changed`
/// signal: a picture written anew at the same place is read again, and a
/// name changed with it is read.
fn rewritten() {
    let buses = Buses::get();
    let directory = scratch("users-");
    let picture = directory.path().join("ada.png");
    square(&picture, 300, 300);
    buses.person("IconFile", &picture.to_string_lossy());
    let window = window_on(nowhere(directory.path()));
    let page = fed(&window, Panel::Users);
    until("the square picture is shown", || {
        shown_size(&page).is_some_and(|(width, height)| width == height)
    });
    square(&picture, 300, 150);
    buses.person_rewritten("IconFile", &picture.to_string_lossy());
    until("the picture written anew is shown", || {
        shown_size(&page).is_some_and(|(width, height)| width == 2 * height)
    });
    buses.person_rewritten("RealName", "Augusta Ada King");
    until("the name changed with it is shown", || {
        texts(&page).iter().any(|text| text == "Augusta Ada King")
    });
    // Where the person cannot be read again, the page keeps what it holds,
    // and the journal notes the refusal: a picture said by a property's
    // change after the refusal is shown with the name read before.
    buses.person_refusing(true);
    let refusals = buses.refusals();
    buses.person_rewritten("RealName", "Unread Name");
    until("the reading again is refused", || {
        buses.refusals() > refusals
    });
    let unread = journal::awaited(Sought::Failure(
        "AccountsService could not read the person's properties again",
    ));
    assert_eq!(unread.priority, Priority::Notice);
    // Every reading the change asked for refused and taken in, not only
    // the first: a page's reading after the refusal is lifted would read
    // the name.
    buses.answered();
    buses.person_refusing(false);
    let other = directory.path().join("other.png");
    square(&other, 300, 300);
    buses.person("IconFile", &other.to_string_lossy());
    until("the picture said after the refusal is shown", || {
        shown_size(&page).is_some_and(|(width, height)| width == height)
    });
    assert!(
        texts(&page).iter().any(|text| text == "Augusta Ada King"),
        "{:?}",
        texts(&page)
    );
    buses.person("RealName", PERSON_NAME);
    buses.person("IconFile", "");
    window.destroy();
}

/// A square picture of one colour, `width` by `height`, written to `path`
/// as a PNG.
fn square(path: &Path, width: i32, height: i32) {
    let pixels = glib::Bytes::from_owned(
        [0x35_u8, 0x84, 0xe4, 0xff].repeat(usize::try_from(width * height).unwrap_or(0)),
    );
    let stride = usize::try_from(width * 4).unwrap_or(0);
    gtk::gdk::MemoryTexture::new(
        width,
        height,
        gtk::gdk::MemoryFormat::R8g8b8a8,
        &pixels,
        stride,
    )
    .save_to_png(path)
    .unwrap_or_else(|error| panic!("{}", super::said(&error)));
}

/// A picture file that is not one, in place of a picture shown: once it
/// is read, the initials stand in its place.
fn unread_picture() {
    let buses = Buses::get();
    let directory = scratch("users-");
    let picture = directory.path().join("ada.png");
    square(&picture, 96, 96);
    buses.person("IconFile", &picture.to_string_lossy());
    let window = window_on(nowhere(directory.path()));
    let page = fed(&window, Panel::Users);
    until("the picture is shown", || {
        avatar(&page).custom_image().is_some()
    });
    let broken = directory.path().join("broken.png");
    std::fs::write(&broken, b"no picture")
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    buses.person("IconFile", &broken.to_string_lossy());
    until("the picture's file is the page's", || {
        matches!(
            page.view()
                .row("picture", "picture")
                .map(|row| row.kind.clone()),
            Some(Kind::Picture(Some(file))) if file == broken.to_string_lossy()
        )
    });
    // The picture shown stays until the file is read, and goes as it fails.
    until("the initials are shown", || {
        avatar(&page).custom_image().is_none()
    });
    buses.person("IconFile", "");
    window.destroy();
}

/// The person's picture in the file at `path`, decoded as the page
/// decodes it, by the decode helper of `sources`, at the scale that holds
/// 120 pixels.
fn read(sources: &Sources, path: &Path) -> Result<Option<gtk::gdk::Texture>, Error> {
    glib::MainContext::default().block_on(portrait::portrait(sources, path, 120))
}

/// Only a regular file of at most `PICTURE` bytes is read, and only what
/// the decode helper decodes is shown, at the scale that holds the
/// avatar's square, for the avatar to scale; a file that is not there, and
/// the picture GNOME made of the initials, are no picture -- the latter
/// told before any helper is started.
fn pictures() {
    let directory = scratch("pictures-");
    let sources = nowhere(directory.path());
    let at = |name: &str| directory.path().join(name);
    let large = at("large.png");
    square(&large, 300, 150);
    let texture = read(&sources, &large)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)))
        .unwrap_or_else(|| panic!("no picture"));
    // A PNG has no reduced scale: the whole picture, which the avatar
    // scales into its square.
    assert_eq!((texture.width(), texture.height()), (300, 150));
    assert!(matches!(read(&sources, &at("missing.png")), Ok(None)));
    assert!(matches!(
        read(&sources, &large.join("inside")),
        Err(Error::Opened(Errno::NOTDIR))
    ));
    assert!(matches!(
        read(&sources, directory.path()),
        Err(Error::Irregular)
    ));
    // A pipe no one writes: opened without waiting for a writer, and
    // refused by what was opened.
    let pipe = at("pipe.png");
    fs::mknodat(
        fs::CWD,
        &pipe,
        FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap_or_else(|error| panic!("{}", super::said(&std::io::Error::from(error))));
    assert!(matches!(read(&sources, &pipe), Err(Error::Irregular)));
    let long = at("long.png");
    std::fs::write(&long, vec![0; PICTURE + 1])
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert!(matches!(
        read(&sources, &long),
        Err(Error::TooLong(PICTURE))
    ));
    // A frame larger than an avatar takes -- a PNG has no reduced scale --
    // is refused before its pixels are read into the Settings' memory.
    let huge = at("huge.png");
    square(&huge, 4800, 4800);
    assert!(matches!(
        read(&sources, &huge),
        Err(Error::Frame(bytes)) if bytes > portrait::LARGEST_FRAME
    ));
    // A side the helper is never asked for: refused before anything is
    // read or started.
    assert!(matches!(
        glib::MainContext::default().block_on(portrait::portrait(&sources, &large, 0)),
        Err(Error::Side(_))
    ));
    // GNOME's own picture of the initials, which upstream leaves to the
    // avatar to draw: told without a helper -- none is there to start.
    let generated = at("generated.png");
    pixbuf_decoded(&large)
        .1
        .savev(&generated, "png", &[("tEXt::source", "gnome-generated")])
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    let mut helperless = nowhere(directory.path());
    helperless.decode_helper = at("no-helper");
    assert!(matches!(read(&helperless, &generated), Ok(None)));
    assert!(matches!(
        read(&helperless, &large),
        Err(Error::Picture(client::Error::Helper(Failure::Start { .. })))
    ));
}

/// Pictures said while a decode runs: one decode at a time, and the last
/// picture said is the one shown (a state transition test: idle, decoding,
/// a picture said meanwhile, decoding again). A burst said before the
/// first decode begins starts one helper, on the last picture said; a
/// picture said while one is in flight is decoded once that one ends, and
/// the one in flight is never shown. The oracle is the gated helper, which
/// says the picture each decode began on, by its length, and is held in
/// flight until the test lets it through.
fn said_in_turn() {
    let directory = scratch("turn-");
    let at = |name: &str| directory.path().join(name);
    let (square_picture, wide, tall) = (at("square.png"), at("wide.png"), at("tall.png"));
    square(&square_picture, 300, 300);
    square(&wide, 300, 150);
    square(&tall, 100, 300);
    let length = |path: &Path| std::fs::metadata(path).map_or(0, |metadata| metadata.len());
    let (square_length, wide_length, tall_length) =
        (length(&square_picture), length(&wide), length(&tall));
    // The oracle tells the pictures apart by their lengths.
    assert!(
        square_length != wide_length && wide_length != tall_length && square_length != tall_length,
        "the pictures' lengths are not apart: {square_length}, {wide_length}, {tall_length}"
    );
    let mut gate = gate(directory.path());
    let mut sources = nowhere(directory.path());
    sources.decode_helper = gated_helper_in(directory.path());
    let page = Page::new(Panel::Users, sources);
    let person = |picture: &Path| {
        users::view(&Person {
            name: String::from(PERSON_NAME),
            account: String::from("ada"),
            picture: Some(picture.to_string_lossy().into_owned()),
        })
    };
    let starts = || gated_starts(directory.path());
    // Said at once, the second a change of the first's row before the
    // first decode began: one helper, on the second.
    page.show(person(&square_picture));
    page.show(person(&wide));
    helpers_until(directory.path(), "a decode began", || !starts().is_empty());
    assert_eq!(starts(), [wide_length]);
    let_through(&mut gate);
    // A PNG's frame is the picture whole, which the avatar scales.
    until("the picture said last is shown", || {
        shown_size(&page) == Some((300, 150))
    });
    assert_eq!(starts(), [wide_length]);
    // Said while the square is decoded: the tall one is decoded once the
    // square's decode ends, and the square is never shown.
    page.show(person(&square_picture));
    helpers_until(directory.path(), "the square's decode began", || {
        starts().len() == 2
    });
    page.show(person(&tall));
    let_through(&mut gate);
    helpers_until(directory.path(), "the tall picture's decode began", || {
        starts().len() == 3
    });
    let mut began = vec![square_length, wide_length, tall_length];
    began.sort_unstable();
    assert_eq!(starts(), began);
    assert_eq!(shown_size(&page), Some((300, 150)));
    let_through(&mut gate);
    until("the picture said last is shown", || {
        shown_size(&page) == Some((100, 300))
    });
    drained();
    assert_eq!(starts(), began);
}

/// A page made as any GObject, not by `Page::new`, has no sources: it
/// starts no decode helper -- the machine's least of all -- and shows the
/// person's initials, a picture said or not (a decision table: sources
/// given or not).
fn sourceless() {
    let directory = scratch("sourceless-");
    let picture = directory.path().join("ada.png");
    square(&picture, 96, 96);
    let page: Page = glib::Object::new();
    page.show(users::view(&Person {
        name: String::from(PERSON_NAME),
        account: String::from("ada"),
        picture: Some(picture.to_string_lossy().into_owned()),
    }));
    drained();
    let shown = avatar(&page);
    assert_eq!(shown.text().as_deref(), Some(PERSON_NAME));
    assert!(shown.custom_image().is_none());
    // The same page made with its sources decodes the picture: the
    // difference is the sources alone.
    let page = Page::new(Panel::Users, nowhere(directory.path()));
    page.show(users::view(&Person {
        name: String::from(PERSON_NAME),
        account: String::from("ada"),
        picture: Some(picture.to_string_lossy().into_owned()),
    }));
    until("the picture is shown", || {
        shown_size(&page) == Some((96, 96))
    });
}

/// A malformed picture is refused with the decode helper's own reason --
/// no picture at all, a PNG's signature without one after it, a PNG cut
/// short -- and a helper that crashes on a picture ends alone: the
/// Settings' process, which started it, says how it ended and decodes the
/// next picture (a test across the process boundary).
fn refused_pictures() {
    let directory = scratch("refused-");
    let sources = nowhere(directory.path());
    let at = |name: &str| directory.path().join(name);
    let refusal = |path: &Path| match read(&sources, path) {
        Err(Error::Picture(client::Error::Refused { refusal })) => refusal,
        other => panic!("not refused by the helper: {other:?}"),
    };
    let broken = at("broken.png");
    std::fs::write(&broken, b"no picture")
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert_eq!(refusal(&broken), Refusal::Unsupported);
    let signature = at("signature.png");
    std::fs::write(&signature, b"\x89PNG\r\n\x1a\nno picture")
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert_eq!(refusal(&signature), Refusal::Corrupt);
    let whole = at("whole.png");
    square(&whole, 64, 64);
    let bytes = std::fs::read(&whole).unwrap_or_else(|error| panic!("{}", super::said(&error)));
    let cut = at("cut.png");
    std::fs::write(&cut, &bytes[..bytes.len() / 2])
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert_eq!(refusal(&cut), Refusal::Corrupt);
    let mut crashing = nowhere(directory.path());
    crashing.decode_helper = crashing_helper_in(directory.path());
    match read(&crashing, &whole) {
        Err(Error::Picture(client::Error::Helper(Failure::Ended {
            ending: Ending(ChildStatus::Killed(Signal::ABRT)),
            ..
        }))) => {}
        other => panic!("not ended by its abort: {other:?}"),
    }
    assert!(matches!(read(&sources, &whole), Ok(Some(_))));
}

/// A window whose decode helper crashes on the person's picture shows the
/// initials and goes on: a name accountsservice says after it is shown,
/// and a page made with a helper that decodes shows the picture. The
/// helpers, links in the test's own directory, go with it.
fn a_crashing_helper_leaves_the_window() {
    let buses = Buses::get();
    let directory = scratch("users-");
    let picture = directory.path().join("ada.png");
    square(&picture, 96, 96);
    buses.person("IconFile", &picture.to_string_lossy());
    let mut sources = nowhere(directory.path());
    sources.decode_helper = crashing_helper_in(directory.path());
    let crashed = crashes(directory.path());
    let window = window_on(sources);
    let page = fed(&window, Panel::Users);
    until("the helper has crashed on the picture", || {
        crashes(directory.path()) > crashed
    });
    buses.person("RealName", "Augusta Ada King");
    until("the name said after the crash is shown", || {
        texts(&page).iter().any(|text| text == "Augusta Ada King")
    });
    assert!(avatar(&page).custom_image().is_none());
    window.destroy();
    let window = window_on(nowhere(directory.path()));
    let page = fed(&window, Panel::Users);
    until("the picture is shown", || {
        avatar(&page).custom_image().is_some()
    });
    buses.person("RealName", PERSON_NAME);
    buses.person("IconFile", "");
    window.destroy();
    // The helpers are links into the test's own directory, gone with it:
    // none keeps a test binary a later build replaced.
    let helper = crashing_helper_in(directory.path());
    assert!(helper.exists());
    drop(directory);
    assert!(!helper.exists(), "{} outlived its test", helper.display());
}

/// A picture of each kind the decode helper decodes, at most the avatar's
/// size, shows the pixels `GdkPixbuf` -- the Settings' decoder before
/// decision 0247 -- decodes it to, the oracle: PNGs of every colour type
/// at eight and sixteen bits, their alpha from none to full, a palette
/// with transparencies and grey of four bits, each exactly, as both
/// decoders are exact and sixteen-bit samples of the form `v * 257` round
/// to `v` in both; and a JPEG within `JPEG_DIFFERENCE` of each sample, as
/// libjpeg-turbo's and zune-jpeg's inverse transforms and chroma
/// upsampling round differently. A picture larger than the avatar keeps
/// its proportions, and one of a single colour keeps its colour.
fn every_format_decodes_to_gdkpixbuf_s_pixels() {
    let directory = scratch("formats-");
    let sources = nowhere(directory.path());
    for (memory, bytes_per_pixel) in [
        (gtk::gdk::MemoryFormat::G8, 1),
        (gtk::gdk::MemoryFormat::G8a8, 2),
        (gtk::gdk::MemoryFormat::R8g8b8, 3),
        (gtk::gdk::MemoryFormat::R8g8b8a8, 4),
        (gtk::gdk::MemoryFormat::G16, 2),
        (gtk::gdk::MemoryFormat::G16a16, 4),
        (gtk::gdk::MemoryFormat::R16g16b16, 6),
        (gtk::gdk::MemoryFormat::R16g16b16a16, 8),
    ] {
        let path = directory.path().join(format!("{memory:?}.png"));
        written(&path, memory, bytes_per_pixel, 48, 40);
        let decoded = read(&sources, &path)
            .unwrap_or_else(|error| panic!("{memory:?}: {}", super::said(&error)))
            .unwrap_or_else(|| panic!("{memory:?}: no picture"));
        // The helper kept the file's samples, and the texture lays them as
        // GDK's format of the same name.
        assert_eq!(decoded.format(), memory);
        let (expected, _) = pixbuf_decoded(&path);
        assert_eq!(
            rgba(&decoded),
            rgba(&expected),
            "{memory:?}: the helper's pixels are GdkPixbuf's"
        );
    }
    palette_and_grey_of_four_bits(&sources, directory.path());
    let photograph = directory.path().join("photograph.jpg");
    let gradient = directory.path().join("gradient.png");
    written(&gradient, gtk::gdk::MemoryFormat::R8g8b8, 3, 96, 64);
    pixbuf_decoded(&gradient)
        .1
        .savev(&photograph, "jpeg", &[("quality", "90")])
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    let decoded = read(&sources, &photograph)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)))
        .unwrap_or_else(|| panic!("no photograph"));
    let (expected, _) = pixbuf_decoded(&photograph);
    let (ours, theirs) = (rgba(&decoded), rgba(&expected));
    assert_eq!(ours.len(), theirs.len());
    let largest = ours
        .iter()
        .zip(&theirs)
        .map(|(ours, theirs)| ours.abs_diff(*theirs))
        .max()
        .unwrap_or(0);
    assert!(
        largest <= JPEG_DIFFERENCE,
        "a JPEG's samples differ by {largest} from GdkPixbuf's"
    );
    // Larger than the avatar: at the decoder's nearest scale that holds
    // the avatar -- a PNG's own -- for the avatar to scale, proportions
    // kept, the colour kept.
    let wide = directory.path().join("wide.png");
    square(&wide, 360, 240);
    let fitted = read(&sources, &wide)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)))
        .unwrap_or_else(|| panic!("no picture"));
    assert_eq!((fitted.width(), fitted.height()), (360, 240));
    assert!(
        rgba(&fitted)
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| pixel == &[0x35, 0x84, 0xe4, 0xff]),
        "a picture of one colour keeps it"
    );
}

/// The colour types GDK does not write, each expanded by both decoders: a
/// palette with a transparency per entry, and grey of four bits a sample,
/// written into `directory` and decoded by the helper of `sources`.
fn palette_and_grey_of_four_bits(sources: &Sources, directory: &Path) {
    let palette = [
        0x10, 0x20, 0x30, 0x80, 0x90, 0xa0, 0xf0, 0xe0, 0xd0, 0x35, 0x84, 0xe4,
    ];
    let indexed = (0..6_u8)
        .flat_map(|row| std::iter::once(0).chain((0..8_u8).map(move |x| (x + row) % 4)))
        .collect::<Vec<u8>>();
    let grey = (0..6_u8)
        .flat_map(|row| std::iter::once(0).chain((0..4_u8).map(move |x| (x * 0x22 + row) | 0x10)))
        .collect::<Vec<u8>>();
    for (name, bytes, memory) in [
        (
            "palette.png",
            framed_png(
                8,
                6,
                (8, 3),
                &indexed,
                &[(*b"PLTE", &palette), (*b"tRNS", &[0x00, 0x40, 0xc0])],
            ),
            gtk::gdk::MemoryFormat::R8g8b8a8,
        ),
        (
            "grey4.png",
            framed_png(8, 6, (4, 0), &grey, &[]),
            gtk::gdk::MemoryFormat::G8,
        ),
    ] {
        let path = directory.join(name);
        std::fs::write(&path, bytes).unwrap_or_else(|error| panic!("{}", super::said(&error)));
        let decoded = read(sources, &path)
            .unwrap_or_else(|error| panic!("{name}: {}", super::said(&error)))
            .unwrap_or_else(|| panic!("{name}: no picture"));
        assert_eq!(decoded.format(), memory, "{name}");
        let (expected, _) = pixbuf_decoded(&path);
        assert_eq!(
            rgba(&decoded),
            rgba(&expected),
            "{name}: the helper's pixels are GdkPixbuf's"
        );
    }
}

/// The most a JPEG's sample decoded by the helper differs from `GdkPixbuf`'s.
const JPEG_DIFFERENCE: u8 = 3;

/// A picture of `width` by `height` written to `path` as a PNG in GDK's
/// `memory` format of `bytes_per_pixel`: a gradient of every channel, its
/// alpha, where it has one, from none to full, sixteen-bit samples
/// `v * 257` of the eight-bit `v`.
fn written(
    path: &Path,
    memory: gtk::gdk::MemoryFormat,
    bytes_per_pixel: usize,
    width: usize,
    height: usize,
) {
    let mut pixels = Vec::with_capacity(width * height * bytes_per_pixel);
    for y in 0..height {
        for x in 0..width {
            let samples = [
                u8::try_from((x * 255) / width.max(1)).unwrap_or(0),
                u8::try_from((y * 255) / height.max(1)).unwrap_or(0),
                u8::try_from(((x + y) * 127) / (width + height).max(1)).unwrap_or(0),
            ];
            // Every opacity from none to full across the picture.
            let alpha = u8::try_from(((x + y) * 255) / (width + height - 2).max(1)).unwrap_or(0xff);
            let (channels, sixteen) = match bytes_per_pixel {
                1 => (vec![samples[0]], false),
                2 if memory == gtk::gdk::MemoryFormat::G16 => (vec![samples[0]], true),
                2 => (vec![samples[0], alpha], false),
                3 => (samples.to_vec(), false),
                4 if memory == gtk::gdk::MemoryFormat::G16a16 => (vec![samples[0], alpha], true),
                4 => (vec![samples[0], samples[1], samples[2], alpha], false),
                6 => (samples.to_vec(), true),
                _ => (vec![samples[0], samples[1], samples[2], alpha], true),
            };
            for channel in channels {
                if sixteen {
                    pixels.extend_from_slice(&(u16::from(channel) * 257).to_ne_bytes());
                } else {
                    pixels.push(channel);
                }
            }
        }
    }
    let width = i32::try_from(width).unwrap_or(0);
    let height = i32::try_from(height).unwrap_or(0);
    let stride = usize::try_from(width).unwrap_or(0) * bytes_per_pixel;
    gtk::gdk::MemoryTexture::new(
        width,
        height,
        memory,
        &glib::Bytes::from_owned(pixels),
        stride,
    )
    .save_to_png(path)
    .unwrap_or_else(|error| panic!("{}", super::said(&error)));
}

/// A PNG of `width` by `height` at `(depth, colour type)` (W3C PNG, third
/// edition, 11.2.1), `rows` its filtered rows, each led by its filter
/// type, and `before` the chunks between its header and its pixels:
/// framed by the one framing writer, `atomos_png`, its data in one block
/// stored without compression (RFC 1950; RFC 1951, section 3.2.4).
fn framed_png(
    width: u32,
    height: u32,
    (depth, colour): (u8, u8),
    rows: &[u8],
    before: &[([u8; 4], &[u8])],
) -> Vec<u8> {
    let length = u16::try_from(rows.len()).unwrap_or(u16::MAX);
    let (mut a, mut b) = (1_u32, 0_u32);
    for byte in rows {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    let mut zlib = vec![0x78, 0x01, 0x01];
    zlib.extend_from_slice(&length.to_le_bytes());
    zlib.extend_from_slice(&(!length).to_le_bytes());
    zlib.extend_from_slice(rows);
    zlib.extend_from_slice(&((b << 16) | a).to_be_bytes());
    let mut header = Vec::new();
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[depth, colour, 0, 0, 0]);
    let mut png = atomos_png::SIGNATURE.to_vec();
    let chunks = std::iter::once((*b"IHDR", header.as_slice()))
        .chain(before.iter().copied())
        .chain([(*b"IDAT", zlib.as_slice()), (*b"IEND", [].as_slice())]);
    for (kind, data) in chunks {
        png.extend(atomos_png::framed(kind, data).unwrap_or_else(|| panic!("a chunk")));
    }
    png
}

/// The picture at `path` decoded by `GdkPixbuf`, the oracle: as a texture,
/// and as the pixbuf.
#[expect(
    clippy::disallowed_methods,
    reason = "the oracle: GdkPixbuf's decode, the Settings' path before decision 0247, of pictures the test wrote"
)]
fn pixbuf_decoded(path: &Path) -> (gtk::gdk::Texture, gtk::gdk_pixbuf::Pixbuf) {
    let pixbuf = gtk::gdk_pixbuf::Pixbuf::from_file(path)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    (gtk::gdk::Texture::for_pixbuf(&pixbuf), pixbuf)
}

/// `texture`'s pixels as eight-bit RGBA, rows packed.
fn rgba(texture: &gtk::gdk::Texture) -> Vec<u8> {
    let mut downloader = gtk::gdk::TextureDownloader::new(texture);
    downloader.set_format(gtk::gdk::MemoryFormat::R8g8b8a8);
    let (bytes, stride) = downloader.download_bytes();
    let row = usize::try_from(texture.width()).unwrap_or(0) * 4;
    bytes
        .chunks(stride)
        .flat_map(|line| line[..row].iter().copied())
        .collect()
}

/// accountsservice refuses to find the person: the page says it does not
/// let this account read it, and the journal notes it.
fn accounts_refusing() {
    let buses = Buses::get();
    buses.refusing(true);
    let directory = scratch("users-");
    let window = window_on(nowhere(directory.path()));
    let page = fed(&window, Panel::Users);
    assert!(
        texts(&page)
            .iter()
            .any(|text| text
                == "The service that owns this setting does not let this account read it."),
        "{:?}",
        texts(&page)
    );
    // The bus's refusal by its D-Bus name, its text withheld (CONTRIBUTING
    // §12d).
    let refused = journal::awaited(Sought::Text(
        "the service of the page users could not be followed: \
         the service on the bus could not be asked: \
         org.freedesktop.DBus.Error.AccessDenied (its text withheld)",
    ));
    assert_eq!(refused.priority, Priority::Notice);
    buses.refusing(false);
    window.destroy();
}

/// A bus without accountsservice: the page says it does not answer, and
/// the journal notes it.
fn accounts_absent() {
    let directory = scratch("users-");
    let mut sources = nowhere(directory.path());
    // The starter bus, which no process of the tests' was started by.
    sources.bus = gio::BusType::Starter;
    let window = window_on(sources);
    let page = fed(&window, Panel::Users);
    assert!(
        texts(&page)
            .iter()
            .any(|text| text == "The service that owns this setting does not answer."),
        "{:?}",
        texts(&page)
    );
    // GIO's error by its code's name, its text withheld (CONTRIBUTING
    // §12d).
    let unanswered = journal::awaited(Sought::Text(
        "the service of the page users could not be followed: \
         the service on the bus could not be asked: \
         G_IO_ERROR_INVALID_ARGUMENT (its text withheld)",
    ));
    assert_eq!(unanswered.priority, Priority::Notice);
    window.destroy();
}

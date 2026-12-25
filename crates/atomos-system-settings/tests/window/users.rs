// SPDX-License-Identifier: GPL-3.0-or-later

//! The Users page as a person and a screen reader meet it, fed by
//! accountsservice on the harness's private bus: the person's picture and
//! name, a change accountsservice says, a picture that cannot be read, an
//! accountsservice that refuses the account and one that is not there.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_journal::Priority;
use atomos_syscall::fs::{self, FileType, Mode};
use atomos_syscall_process::Errno;
use atomos_system_settings::feeds::{self, Error, PICTURE, PICTURE_SIDE};
use atomos_system_settings_model::panel::Panel;
use atomos_system_settings_model::view::Kind;

use super::pages::fed;
use super::services::PERSON_NAME;
use super::{Buses, descendants, drawn_and_named, nowhere, scratch, texts, until, window_on};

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
            "a_picture_is_read_only_where_it_is_a_small_regular_picture",
            pictures,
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
        "the person's properties could not be read again",
    ));
    assert_eq!(unread.priority(), Priority::Notice);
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

/// Only a regular file of a picture of at most `PICTURE_SIDE` pixels a
/// side, `PICTURE` bytes at most, is decoded, at the avatar's size; a file
/// that is not there, and the picture GNOME made of the initials, are no
/// picture.
fn pictures() {
    let directory = scratch("pictures-");
    let at = |name: &str| directory.path().join(name);
    let read = |path: &Path| glib::MainContext::default().block_on(feeds::portrait(path, 120));
    let large = at("large.png");
    square(&large, 300, 150);
    let texture = read(&large)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)))
        .unwrap_or_else(|| panic!("no picture"));
    assert_eq!((texture.width(), texture.height()), (120, 60));
    assert!(matches!(read(&at("missing.png")), Ok(None)));
    assert!(matches!(
        read(&large.join("inside")),
        Err(Error::Opened(Errno::NOTDIR))
    ));
    assert!(matches!(read(directory.path()), Err(Error::Irregular)));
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
    assert!(matches!(read(&pipe), Err(Error::Irregular)));
    let long = at("long.png");
    std::fs::write(&long, vec![0; PICTURE + 1])
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert!(matches!(read(&long), Err(Error::TooLong(PICTURE))));
    let broken = at("broken.png");
    std::fs::write(&broken, b"no picture")
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert!(matches!(read(&broken), Err(Error::Unknown)));
    // A PNG's first bytes, and no picture after them.
    let cut = at("cut.png");
    std::fs::write(&cut, b"\x89PNG\r\n\x1a\nno picture")
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert!(matches!(read(&cut), Err(Error::Picture(_))));
    // A JPEG, as a camera writes one.
    let photograph = at("photograph.jpg");
    gtk::gdk_pixbuf::Pixbuf::from_file(&large)
        .and_then(|pixbuf| pixbuf.savev(&photograph, "jpeg", &[]))
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert!(matches!(read(&photograph), Ok(Some(_))));
    let wide = at("wide.png");
    square(&wide, PICTURE_SIDE + 1, 1);
    assert!(matches!(read(&wide), Err(Error::Picture(_))));
    // GNOME's own picture of the initials, which upstream leaves to the
    // avatar to draw.
    let generated = at("generated.png");
    gtk::gdk_pixbuf::Pixbuf::from_file(&large)
        .and_then(|pixbuf| pixbuf.savev(&generated, "png", &[("tEXt::source", "gnome-generated")]))
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    assert!(matches!(read(&generated), Ok(None)));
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
    let refused = journal::awaited(Sought::Failure(
        "a setting's service could not be followed: the service on the bus could not be asked: \
         GDBus.Error:org.freedesktop.DBus.Error.AccessDenied",
    ));
    assert_eq!(refused.priority(), Priority::Notice);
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
    let unanswered = journal::awaited(Sought::Field(
        "MESSAGE",
        "a setting's service could not be followed: the service on the bus could not be asked: \
         Cannot determine bus address because the DBUS_STARTER_BUS_TYPE environment variable is \
         not set",
    ));
    assert_eq!(unanswered.priority(), Priority::Notice);
    window.destroy();
}

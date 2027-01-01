// SPDX-License-Identifier: Apache-2.0

//! Help (the desktop's rulebook, R23.11): F1 and the primary menu's Help
//! open the app's page of the one atomos manual, installed on the machine,
//! in the person's default browser -- offline, with the manual's own
//! search. There is no Help app and no online fallback, ever (the owner,
//! 2026-12-20).
//!
//! The manual's HTML is installed under [`DIRECTORY`] (Q-407), and an app's
//! page is `<DIRECTORY>/<Program::manual>.html`. The page is looked for
//! first, so that a machine without the manual says so rather than showing
//! a browser's "file not found"; it is then handed to `GtkUriLauncher`,
//! which goes through the `OpenURI` portal where the app is confined and to
//! the default handler of the page's type where it is not. A failure is a
//! toast in the window and a line in the journal (R13.2).

use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_HELP_NOT_SHOWN;

use crate::program::Program;
use crate::{toast, translation};

/// Where the manual's HTML is installed (Q-407): where a desktop session's
/// module lays it (`atomos_config::schema::desktop::MANUAL`, which the
/// contract stage holds this to).
pub const DIRECTORY: &str = "/usr/share/doc/atomos/html";

atomos_error::error! {
    /// Why the manual's page could not be opened.
    #[derive(Debug)]
    pub enum Error {
        /// The page is not on the machine.
        #[error("the manual's page {page} is not installed")]
        Missing {
            /// The page.
            page: String,
            /// What GIO said.
            #[source]
            source: glib::Error,
        },
        /// The page is there, and nothing could show it.
        #[error("the manual's page {uri} could not be opened")]
        Unopened {
            /// The page.
            uri: String,
            /// What GTK said.
            #[source]
            source: glib::Error,
        },
    }
}

impl Error {
    /// What the person reads of it, untranslated: a message of the kit's.
    #[must_use]
    pub const fn message(&self) -> atomos_gettext::Message {
        match self {
            Self::Missing { .. } => translation::MANUAL_MISSING,
            Self::Unopened { .. } => translation::MANUAL_UNOPENED,
        }
    }
}

/// The file of `program`'s page of the manual installed under `directory`.
#[must_use]
pub fn page(directory: &Path, program: &Program) -> PathBuf {
    directory.join(format!("{}.html", program.manual))
}

/// Opens `program`'s page of the manual over `window`, in the background;
/// a failure is said in a toast in it and in the journal.
pub fn open(window: Option<&gtk::Window>, program: &'static Program) {
    glib::spawn_future_local(said(
        window.cloned(),
        program,
        page(Path::new(DIRECTORY), program),
    ));
}

/// Opens `page`, `program`'s page of the manual, over `window`, and says a
/// failure in a toast in it and in the journal: what [`open`] runs, which
/// a test runs with a page of its own.
pub async fn said(window: Option<gtk::Window>, program: &'static Program, page: PathBuf) {
    if let Err(error) = opened(window.as_ref(), &page).await {
        atomos_journal::say(
            Priority::Warning,
            &APP_HELP_NOT_SHOWN,
            crate::journal::said(&error),
        );
        if let Some(window) = &window {
            toast::show(
                window,
                &translation::message(program.domain, &error.message()),
            );
        }
    }
}

/// Opens `page` in the default browser over `window`, once it is known to
/// be there.
///
/// # Errors
///
/// [`Error::Missing`] where the page is not on the machine, and
/// [`Error::Unopened`] where nothing could show it.
pub async fn opened(window: Option<&gtk::Window>, page: &Path) -> Result<(), Error> {
    let file = gio::File::for_path(page);
    file.query_info_future(
        gio::FILE_ATTRIBUTE_STANDARD_TYPE,
        gio::FileQueryInfoFlags::NONE,
        glib::Priority::DEFAULT,
    )
    .await
    .map_err(|source| Error::Missing {
        page: page.display().to_string(),
        source,
    })?;
    let uri = file.uri().to_string();
    gtk::UriLauncher::new(&uri)
        .launch_future(window)
        .await
        .map_err(|source| Error::Unopened { uri, source })
}

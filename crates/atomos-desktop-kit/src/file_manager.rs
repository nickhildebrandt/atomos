// SPDX-License-Identifier: Apache-2.0

//! Show in Files: a folder, or an item in its folder, shown in the app that
//! opens folders -- Files, on the desktop. It is the one way every app
//! shows one: the Text Editor's "Open in Files" and "Open Folder", the
//! Console's "Show in Files" and the Archive Manager's "Show the Files" and
//! its properties' location.
//!
//! The folder is handed to GTK's file launcher as a file of its type,
//! `inode/directory`: it goes through the `OpenURI` portal where the app is
//! confined and to the default app of folders where it is not, which the
//! desktop reaches by D-Bus activation, as it reaches every app (decisions
//! 0238 and 0239). GTK's own way to show an item in its folder,
//! `FileLauncher::open_containing_folder`, asks the freedesktop.org file
//! manager interface, `org.freedesktop.FileManager1`, which no program of
//! atomos serves yet: the workspace refuses that call (the owner table,
//! `ci/owners.tsv`, by Clippy's `disallowed-methods`), and an item's folder
//! opens here without the item marked in it, until Files serves the
//! interface and this module asks it (Files's port, roadmap M22.23).
//!
//! A person who dismisses the portal's choice of an app has not met a
//! failure: it is no error here.

use gtk::prelude::*;

atomos_error::error! {
    /// Why a folder could not be shown. Its text names no folder: a folder's
    /// address is a person's content, which no journal entry holds
    /// (CONTRIBUTING §12d); it is kept as a field, for its caller to show.
    #[error("a folder could not be opened in the app that opens folders")]
    #[derive(Debug)]
    pub struct Error {
        /// The folder, by its address.
        pub folder: String,
        /// What GTK said.
        #[source]
        pub source: glib::Error,
    }
}

/// Shows `folder` open in the app that opens folders, over `window`.
///
/// # Errors
///
/// [`Error`] where no app opened it.
pub async fn show_folder(window: Option<&gtk::Window>, folder: &gio::File) -> Result<(), Error> {
    let launched = gtk::FileLauncher::new(Some(folder))
        .launch_future(window)
        .await;
    undismissed(launched).map_err(|source| Error {
        folder: folder.uri().to_string(),
        source,
    })
}

/// Shows `item` in its folder -- the folder opened, the item not yet marked
/// in it -- in the app that opens folders, over `window`; an item that is
/// no folder's, the root, is shown itself.
///
/// # Errors
///
/// [`Error`] where no app opened its folder.
pub async fn show_item(window: Option<&gtk::Window>, item: &gio::File) -> Result<(), Error> {
    let folder = item.parent().unwrap_or_else(|| item.clone());
    show_folder(window, &folder).await
}

/// What a launch came to, a choice the person dismissed counted as no
/// failure.
fn undismissed(launched: Result<(), glib::Error>) -> Result<(), glib::Error> {
    match launched {
        Err(error) if error.matches(gtk::DialogError::Dismissed) => Ok(()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::undismissed;

    #[test]
    fn a_dismissed_choice_is_no_failure_and_any_other_error_is() {
        let dismissed = glib::Error::new(gtk::DialogError::Dismissed, "dismissed");
        assert!(undismissed(Err(dismissed)).is_ok());
        assert!(undismissed(Ok(())).is_ok());
        let failed = glib::Error::new(gtk::DialogError::Failed, "failed");
        assert!(
            undismissed(Err(failed)).is_err_and(|error| error.matches(gtk::DialogError::Failed))
        );
        let refused = glib::Error::new(gio::IOErrorEnum::NotFound, "no app");
        assert!(
            undismissed(Err(refused)).is_err_and(|error| error.matches(gio::IOErrorEnum::NotFound))
        );
    }
}

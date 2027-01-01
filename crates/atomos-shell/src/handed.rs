// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The person's settings a part's unit was handed -- her settings'
//! directory, which systemd binds in read-only below the unit's own runtime
//! directory, as root, from a path through directories of hers --, judged
//! as the part starts, before it reads them: the object mounted there must
//! be a directory, and the person's, the part's own user's
//! ([`atomos_syscall::fs::handed`]), whatever path it was bound from.
//!
//! Settings that are not hers are not read, and said in one line: the part
//! runs on their defaults, the shell's own settings opened on GSettings'
//! memory backend. GSettings opens the database by its path after the
//! judgment: the same mount, which nothing can change in between -- the
//! unit's namespace is made before the part runs, and none of its
//! processes may mount.
//!
//! Her bus is not judged: it is in her runtime directory, which is bound
//! whole from `/run/user/<uid>` -- a mount point she cannot replace --, so
//! the part resolves it itself, as the person: a link of hers there leads
//! only where she could go herself. Nor could the part keep from it: GTK
//! and `GApplication` connect by `DBUS_SESSION_BUS_ADDRESS`, which only
//! setting the environment would withhold, a call Rust 2024 makes
//! `unsafe`; and judged as the part starts, a socket her service manager
//! has not made yet would count as foreign.

use std::path::Path;

use atomos_desktop_kit::settings;
use atomos_journal::message::shell::SHELL_SETTINGS_NOT_OWN;
use atomos_journal::{Journal, Priority};
use atomos_syscall::fs::{FileType, handed};
use atomos_syscall::process::Uid;

/// Whether the person's settings handed to the part are hers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handed {
    /// Her settings' directory is hers.
    settings: bool,
}

impl Handed {
    /// Hers: a part a test starts without a unit, on the harness's own
    /// settings.
    pub const HERS: Self = Self { settings: true };

    /// The settings' directory this part was handed -- `dconf` in GLib's
    /// user configuration directory, where GSettings reads it --, judged
    /// for the part's own user.
    #[must_use]
    pub fn judged() -> Self {
        Self::of(
            &glib::user_config_dir().join("dconf"),
            atomos_syscall::process::geteuid(),
            &mut atomos_journal::Process,
        )
    }

    /// The settings' directory at `settings`, judged for `user`: where it
    /// is not theirs, said to `journal` in one entry, at a warning -- by
    /// its role, never by its path, which may be below the person's home
    /// (CONTRIBUTING §12d).
    #[must_use]
    pub fn of(settings: &Path, user: Uid, journal: &mut dyn Journal) -> Self {
        let hers = handed(settings, FileType::Directory, user)
            .inspect_err(|unfit| {
                journal.say(
                    Priority::Warning,
                    &SHELL_SETTINGS_NOT_OWN,
                    format_args!(
                        "the settings handed as the person's dconf directory are not the \
                         person's own, and the part runs on their defaults: {}",
                        atomos_desktop_kit::journal::said(unfit)
                    ),
                );
            })
            .is_ok();
        Self { settings: hers }
    }

    /// The settings of the schema `identifier`: the person's, where her
    /// settings' directory is hers; else their defaults alone.
    ///
    /// # Errors
    ///
    /// [`settings::Error`]: where the schema is not installed, or has no
    /// path.
    pub fn settings(
        self,
        identifier: atomos_namespace::ReverseDomainName,
    ) -> Result<gio::Settings, settings::Error> {
        if self.settings {
            settings::open(identifier)
        } else {
            settings::open_at_defaults(identifier)
        }
    }
}

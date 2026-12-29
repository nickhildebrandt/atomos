// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Where recordings are kept (new in the port: upstream kept them in its
//! own data directory, invisible in Files and to every other program, its
//! D2).
//!
//! The owner decided on 2026-12-20 (Q10) that they are kept in
//! `Recordings` in the person's music directory -- XDG's `MUSIC`, which
//! xdg-user-dirs names in the person's language when the account is made
//! -- visible in Files and backed up with the person's files, and that
//! the preferences may choose another folder.
//!
//! The folder's own name is not translated: a name in the session's
//! language would move the recordings out of sight whenever the language
//! changes, or a translation of the word arrives -- as Android's
//! `DIRECTORY_RECORDINGS` and Windows's "Sound recordings" folder are
//! named one way in every language. The music directory around it is the
//! person's own, in their language.

use std::path::{Path, PathBuf};

/// The name of the folder of recordings in the music directory.
pub const FOLDER: &str = "Recordings";

/// The folder recordings are kept in by default: [`FOLDER`] in `music`,
/// the person's music directory, or in `Music` in `home` where the
/// session names none.
#[must_use]
pub fn default(music: Option<&Path>, home: &Path) -> PathBuf {
    music
        .map_or_else(|| home.join("Music"), Path::to_path_buf)
        .join(FOLDER)
}

/// The folder recordings are kept in where the preferences hold `chosen`:
/// that folder where it is an absolute path, and `default` where nothing
/// was chosen -- the empty path -- or the setting holds a path relative to
/// nothing.
#[must_use]
pub fn chosen(chosen: &Path, default: PathBuf) -> PathBuf {
    if chosen.is_absolute() {
        chosen.to_path_buf()
    } else {
        default
    }
}

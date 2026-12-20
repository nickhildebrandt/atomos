// SPDX-License-Identifier: GPL-3.0-or-later

//! Where recordings are kept: `Recordings` in the person's music
//! directory, unless the preferences chose another folder.

use std::path::{Path, PathBuf};

use atomos_sound_recorder_model::location::{FOLDER, chosen, default};

#[test]
fn recordings_are_kept_in_the_music_directory() {
    assert_eq!(FOLDER, "Recordings");
    assert_eq!(
        default(Some(Path::new("/home/anna/Musik")), Path::new("/home/anna")),
        PathBuf::from("/home/anna/Musik/Recordings")
    );
    // A session that names no music directory: Music in the home.
    assert_eq!(
        default(None, Path::new("/home/anna")),
        PathBuf::from("/home/anna/Music/Recordings")
    );
}

#[test]
fn a_chosen_folder_is_kept_where_it_is_a_whole_path() {
    let fallback = || PathBuf::from("/home/anna/Music/Recordings");
    assert_eq!(
        chosen(Path::new("/home/anna/Podcast"), fallback()),
        PathBuf::from("/home/anna/Podcast")
    );
    assert_eq!(chosen(Path::new(""), fallback()), fallback(), "none chosen");
    assert_eq!(
        chosen(Path::new("Podcast"), fallback()),
        fallback(),
        "relative to nothing"
    );
}

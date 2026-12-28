// SPDX-License-Identifier: Apache-2.0

//! The updater's settings as the image carries them, `/etc/atomos/update`,
//! as `atomos-update` reads them to know the project and the machine an
//! update must be signed for, and on a server of a site's cluster the
//! cluster whose quorum its restarts are admitted by (§7: every parser
//! boundary; decisions 0067, 0098, REQ-UPDATE-186): a line for each
//! setting, its name, a space and its value, after the header every file
//! atomos writes carries. The build writes them from the project's file,
//! which is anyone's who commits to it.
//!
//! Settings read are written again by their one writer,
//! `atomos_update::settings::Settings::written`, which writes whatever the
//! updater reads and reads back as the same settings; a name refused for
//! the white space in it is refused at a line the text has, and the form's
//! own refusals are `atomos_setting_lines`', which `read_setting_lines`
//! holds (decision 0367). Its seeds are the file
//! as the build writes it, with and without a cluster, a setting with no
//! value, a value with a space in it, a setting the updater has not, one
//! said twice, a file that says no project, and the empty file.
//!
//! Checksums: none.

use atomos_update::settings::{Error, read};

fn exercise(data: &[u8]) {
    match read(data) {
        Ok(settings) => {
            let written = settings
                .written()
                .expect("settings the updater reads are written");
            assert_eq!(
                read(written.as_bytes()).ok(),
                Some(settings),
                "settings written again that read as others"
            );
        }
        Err(Error::Spaced { line, .. } | Error::Restart { line }) => {
            assert!(
                (1..=data.split(|byte| *byte == b'\n').count()).contains(&line),
                "a refusal at a line the file does not have: {line}"
            );
        }
        Err(Error::Lines(_)) => {}
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

// SPDX-License-Identifier: Apache-2.0

//! The one way the command line replaces a file: by the editor's writer
//! ([`atomos_yaml_edit::replaced_saying`], decision 0101), held to what each
//! file held where the command read it, and saying so -- and who -- where
//! another atomos command's write holds a directory this one writes in and
//! it has waited for it a write's moment ([`atomos_yaml_edit::TELLING`];
//! roadmap M0.646).

use std::path::Path;

use atomos_output::Output;
use atomos_yaml_edit::{Error, Holder, Replacement};

/// Every one of `replacements` made together, or none
/// ([`atomos_yaml_edit::replaced`]), the person told on `output`, the
/// command's display, where it waits for another command's write.
///
/// # Errors
///
/// As [`atomos_yaml_edit::replaced`].
pub(crate) fn replaced(replacements: &[Replacement], output: &Output) -> Result<(), Error> {
    atomos_yaml_edit::replaced_saying(replacements, &|directory, holder| {
        waiting(output, directory, holder);
    })
}

/// The person told on `output` that this command waits for another's
/// write in `directory`, held by `holder` where the kernel says who: a note
/// of its status, never a line of its answer.
fn waiting(output: &Output, directory: &Path, holder: Option<&Holder>) {
    output.note(&waiting_said(directory, holder));
}

/// What [`waiting`] says.
fn waiting_said(directory: &Path, holder: Option<&Holder>) -> String {
    let whose = holder.map_or_else(
        || "another atomos command".to_owned(),
        |holder| format!("{} (process {})", holder.name, holder.pid),
    );
    format!(
        "waiting for {whose}, which holds {} for a write it has not ended: a write takes a \
         moment, and one stopped in the middle of it -- by Ctrl-Z -- holds it until it goes on \
         (`fg` in its terminal, or `kill -CONT` its process); this command writes once it is let \
         go, and never without it",
        directory.display()
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_output::Output;
    use atomos_yaml_edit::Holder;

    use super::{replaced, waiting, waiting_said};

    #[test]
    fn a_wait_for_another_command_s_write_names_its_directory_who_holds_it_and_why() {
        let directory = Path::new("/home/ada/office");
        let said = waiting_said(
            directory,
            Some(&Holder {
                pid: 4242,
                name: "atomos".to_owned(),
            }),
        );
        assert!(
            said.starts_with("waiting for atomos (process 4242), which holds /home/ada/office")
                && said.contains("Ctrl-Z")
                && said.contains("never without it"),
            "{said}"
        );
        // Where the kernel does not say who: another command, all the same.
        let said = waiting_said(directory, None);
        assert!(
            said.starts_with("waiting for another atomos command, which holds /home/ada/office"),
            "{said}"
        );
        // Said on the command's display, as a note of its status: its
        // answers, JSON where it answers in JSON, hold nothing of it.
        let (output, kept) = Output::kept(false);
        waiting(&output, directory, None);
        let status = kept.status();
        assert!(
            status.starts_with("note: waiting for another atomos command")
                && status.contains("/home/ada/office"),
            "{status}"
        );
        assert_eq!(kept.answered(), "");
    }

    #[test]
    fn a_file_is_replaced_through_the_editor_s_writer() {
        let at = tempfile::Builder::new()
            .prefix("writing-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = at.path().join("notes");
        replaced(
            &[atomos_yaml_edit::Replacement {
                path: file.clone(),
                before: None,
                after: Some("first".to_owned()),
                mode: 0o644,
            }],
            &Output::kept(false).0,
        )
        .expect("written");
        assert_eq!(std::fs::read_to_string(&file).expect("read"), "first");
    }
}

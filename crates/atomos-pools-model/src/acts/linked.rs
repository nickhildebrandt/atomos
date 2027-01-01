// SPDX-License-Identifier: Apache-2.0

//! The diagnostic record's place in the journal's directory (decision
//! 0352, section 6): journald's namespace `atomos-record` keeps its files
//! in `<machine-id>.atomos-record` beside the journal's, a name no unit of
//! a build can write, as the machine's ID is its own. Where the image
//! raises detail that place is a link to the record's own dataset,
//! mounted at [`LINKED_TO`]; where it raises none, no link is there. The
//! state pool's reserve act lays it at every start, before the record's
//! journald opens it -- the one unit that prepares the record's dataset,
//! both ways, in the same order at every start:
//!
//! - the right link is left as it is, and a link to another place is set
//!   anew;
//! - where the image raises no detail, the link is taken away;
//! - anything there that is no link -- a directory journald filled while
//!   the link was missing -- is never removed or written over: it is
//!   refused and said, and the act fails.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::pools::{POOL_RECORD_PLACE_LAID, POOL_RECORD_PLACE_REFUSED};

use super::Told;

/// Where journald keeps a journal that outlives a boot, each namespace's
/// directory in it.
pub const JOURNALS: &str = "/var/log/journal";

/// The diagnostic record's namespace of journald, whose directory in
/// [`JOURNALS`] is `<machine-id>.atomos-record`.
pub const NAMESPACE: &str = "atomos-record";

/// Where the record's dataset is mounted: the place its directory in
/// [`JOURNALS`] links to.
pub const LINKED_TO: &str = "/var/log/atomos-record";

/// Where the machine's ID is read, which names the record's directory.
pub const MACHINE_ID: &str = "/etc/machine-id";

/// The reserve act's word where the image raises detail: the record's
/// place is a link to its dataset.
pub const RECORD: &str = "record";

/// The reserve act's word where the image raises none: no link is there.
pub const NO_RECORD: &str = "no-record";

/// Whether `word` says the image raises detail, where it is one of the
/// reserve act's two words.
#[must_use]
pub fn recorded(word: &str) -> Option<bool> {
    match word {
        RECORD => Some(true),
        NO_RECORD => Some(false),
        _ => None,
    }
}

/// The record's place in `journals` of the machine whose ID `written`
/// holds, as systemd writes `/etc/machine-id`: 32 lower-case hexadecimal
/// digits and a line's end. None where it holds anything else.
#[must_use]
pub fn place(journals: &Path, written: &str) -> Option<PathBuf> {
    let id = written.strip_suffix('\n').unwrap_or(written);
    let hexadecimal = id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    hexadecimal.then(|| journals.join(format!("{id}.{NAMESPACE}")))
}

/// The record's place in `journals`, named by the machine's ID in
/// `machine_id`, laid as a link to `to` where the image raises detail, and
/// taken away where `to` is none: said, the act failed where anything
/// there is no link or a call failed. What is there and right is left
/// untouched, and said nothing of.
#[must_use]
pub fn laid(journals: &Path, machine_id: &Path, to: Option<&Path>) -> Told {
    let mut told = Told::default();
    let Some(place) = named(journals, machine_id, &mut told) else {
        return told;
    };
    let shown = format!("<machine-id>.{NAMESPACE} in {}", journals.display());
    let found = match std::fs::symlink_metadata(&place) {
        Ok(found) => Some(found.file_type()),
        Err(why) if why.kind() == ErrorKind::NotFound => None,
        Err(why) => {
            told.fail(
                &POOL_RECORD_PLACE_REFUSED,
                format!(
                    "the diagnostic record's place {shown} could not be read: {}",
                    said(&why)
                ),
            );
            return told;
        }
    };
    if let Some(kind) = found.filter(|kind| !kind.is_symlink()) {
        let what = if kind.is_dir() {
            "a directory"
        } else {
            "a file"
        };
        told.fail(
            &POOL_RECORD_PLACE_REFUSED,
            format!(
                "the diagnostic record's place {shown} is {what}, not a link: it is left as it \
                 is, never removed or written over -- what journald kept there is read with \
                 journalctl --namespace={NAMESPACE}, and removed by an administrator"
            ),
        );
        return told;
    }
    let linked = found.is_some();
    let named = if linked {
        std::fs::read_link(&place).ok()
    } else {
        None
    };
    match (to, linked) {
        (Some(to), true) if named.as_deref() == Some(to) => {}
        (Some(to), linked) => linked_to(&place, (to, linked, named.as_deref()), &shown, &mut told),
        (None, true) => match std::fs::remove_file(&place) {
            Ok(()) => told.say(
                Priority::Info,
                &POOL_RECORD_PLACE_LAID,
                format!(
                    "the diagnostic record's place {shown} taken away: the image raises no \
                     detail"
                ),
            ),
            Err(why) => told.fail(
                &POOL_RECORD_PLACE_REFUSED,
                format!(
                    "the diagnostic record's place {shown} could not be taken away: {}",
                    said(&why)
                ),
            ),
        },
        (None, false) => {}
    }
    told
}

/// The record's place in `journals`, named by the machine's ID `machine_id`
/// holds; none, said to `told` and the act failed, where it holds none.
fn named(journals: &Path, machine_id: &Path, told: &mut Told) -> Option<PathBuf> {
    let refused = |why: String| {
        format!(
            "{why}; the diagnostic record's place in {} is left as it is",
            journals.display()
        )
    };
    let written = match std::fs::read_to_string(machine_id) {
        Ok(written) => written,
        Err(why) => {
            told.fail(
                &POOL_RECORD_PLACE_REFUSED,
                refused(format!(
                    "the machine's ID could not be read from {}: {}",
                    machine_id.display(),
                    said(&why)
                )),
            );
            return None;
        }
    };
    let place = place(journals, &written);
    if place.is_none() {
        told.fail(
            &POOL_RECORD_PLACE_REFUSED,
            refused(format!("{} holds no machine's ID", machine_id.display())),
        );
    }
    place
}

/// `place`, shown as `shown`, linked to `to`: made where nothing is there
/// -- `linked` false -- and set anew where a link is there to another
/// place, the place it `named` where it could be read; said to `told`.
fn linked_to(
    place: &Path,
    (to, linked, named): (&Path, bool, Option<&Path>),
    shown: &str,
    told: &mut Told,
) {
    let done = if linked {
        let was = named.map_or_else(
            || "a place not read".to_owned(),
            |named| named.display().to_string(),
        );
        format!("set anew to {}, where it named {was}", to.display())
    } else {
        format!("linked to {}", to.display())
    };
    let made = if linked {
        std::fs::remove_file(place)
    } else {
        Ok(())
    }
    .and_then(|()| std::os::unix::fs::symlink(to, place));
    match made {
        Ok(()) => told.say(
            Priority::Info,
            &POOL_RECORD_PLACE_LAID,
            format!("the diagnostic record's place {shown} {done}"),
        ),
        Err(why) => told.fail(
            &POOL_RECORD_PLACE_REFUSED,
            format!(
                "the diagnostic record's place {shown} could not be linked to {}: {}",
                to.display(),
                said(&why)
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{LINKED_TO, laid, place, recorded};

    /// A machine's ID as systemd writes it.
    const ID: &str = "0123456789abcdef0123456789abcdef\n";

    /// A journal's directory of its own, the machine's ID beside it, and
    /// the record's place in it.
    fn machine() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let root = tempfile::tempdir().expect("a directory");
        let journals = root.path().join("journal");
        std::fs::create_dir(&journals).expect("the journal's directory");
        let machine_id = root.path().join("machine-id");
        std::fs::write(&machine_id, ID).expect("the machine's ID");
        let at = journals.join("0123456789abcdef0123456789abcdef.atomos-record");
        (root, journals, at)
    }

    /// Verifies: decision 0352 section 6 (the record's link laid by the
    /// state pool's reserve act). Technique: equivalence partitioning over
    /// the words and the machine's ID. Oracle: specification
    /// (`machine-id(5)`: 32 lower-case hexadecimal digits and a newline).
    #[test]
    fn the_record_s_place_is_named_by_the_machine_s_id_as_systemd_writes_it() {
        assert_eq!(recorded("record"), Some(true));
        assert_eq!(recorded("no-record"), Some(false));
        assert_eq!(recorded("raised"), None);
        assert_eq!(
            place(Path::new("/var/log/journal"), ID),
            Some(
                Path::new("/var/log/journal/0123456789abcdef0123456789abcdef.atomos-record")
                    .to_path_buf()
            )
        );
        for refused in [
            "",
            "0123456789ABCDEF0123456789ABCDEF\n",
            "0123456789abcdef0123456789abcde\n",
            "0123456789abcdef0123456789abcdef0\n",
            "uninitialized\n",
            "../../../etc/passwd0123456789abcd\n",
        ] {
            assert_eq!(
                place(Path::new("/var/log/journal"), refused),
                None,
                "{refused:?}"
            );
        }
    }

    /// Verifies: decision 0352 section 6 (one unit, both ways, the same
    /// at every start; a non-link never removed). Technique: state
    /// transitions over what the place holds -- nothing, the right link,
    /// a link elsewhere, a directory with records, a file -- raised and
    /// lowered, each act run twice. Oracle: specification (the
    /// coordinator's ruling of 2027-01-01 on diagnosticdetail (b)).
    #[test]
    fn the_record_s_link_is_laid_raised_and_taken_away_lowered_and_a_non_link_is_refused() {
        let (_root, journals, at) = machine();
        let id = journals.parent().expect("its parent").join("machine-id");
        let to = Path::new(LINKED_TO);
        // Raised: made, then left as it is.
        let made = laid(&journals, &id, Some(to));
        assert!(!made.failed(), "{made:?}");
        assert_eq!(made.lines().len(), 1, "{made:?}");
        assert_eq!(std::fs::read_link(&at).expect("a link"), to);
        let again = laid(&journals, &id, Some(to));
        assert!(!again.failed() && again.lines().is_empty(), "{again:?}");
        // A link to another place is set anew.
        std::fs::remove_file(&at).expect("removed");
        std::os::unix::fs::symlink("/elsewhere", &at).expect("a link elsewhere");
        let anew = laid(&journals, &id, Some(to));
        assert!(!anew.failed(), "{anew:?}");
        assert!(anew.lines()[0].2.contains("/elsewhere"), "{anew:?}");
        assert_eq!(std::fs::read_link(&at).expect("a link"), to);
        // Lowered: taken away, then nothing to do.
        let away = laid(&journals, &id, None);
        assert!(!away.failed() && away.lines().len() == 1, "{away:?}");
        assert!(std::fs::symlink_metadata(&at).is_err(), "the link stayed");
        let nothing = laid(&journals, &id, None);
        assert!(
            !nothing.failed() && nothing.lines().is_empty(),
            "{nothing:?}"
        );
        // Raised again: made again.
        let raised = laid(&journals, &id, Some(to));
        assert!(!raised.failed(), "{raised:?}");
        assert_eq!(std::fs::read_link(&at).expect("a link"), to);
        // A directory with records, raised or lowered: refused, untouched.
        std::fs::remove_file(&at).expect("removed");
        std::fs::create_dir(&at).expect("a directory");
        std::fs::write(at.join("system.journal"), "records").expect("a record");
        for to in [Some(to), None] {
            let refused = laid(&journals, &id, to);
            assert!(refused.failed(), "{refused:?}");
            assert!(
                refused.lines()[0].2.contains("a directory, not a link"),
                "{refused:?}"
            );
            assert_eq!(
                std::fs::read_to_string(at.join("system.journal")).expect("kept"),
                "records"
            );
        }
        // A file: refused, untouched.
        std::fs::remove_dir_all(&at).expect("removed");
        std::fs::write(&at, "a file").expect("a file");
        let file = laid(&journals, &id, Some(to));
        assert!(
            file.failed() && file.lines()[0].2.contains("a file, not a link"),
            "{file:?}"
        );
        assert_eq!(std::fs::read_to_string(&at).expect("kept"), "a file");
    }

    /// Verifies: decision 0352 section 6 (nothing laid without the
    /// machine's ID). Technique: error guessing. Oracle: specification.
    #[test]
    fn without_the_machine_s_id_nothing_is_laid_and_the_act_fails() {
        let (_root, journals, at) = machine();
        let missing = journals.join("no-such-id");
        let told = laid(&journals, &missing, Some(Path::new(LINKED_TO)));
        assert!(told.failed(), "{told:?}");
        assert!(std::fs::symlink_metadata(&at).is_err());
        let id = journals.join("empty-id");
        std::fs::write(&id, "uninitialized\n").expect("written");
        let told = laid(&journals, &id, Some(Path::new(LINKED_TO)));
        assert!(
            told.failed() && told.lines()[0].2.contains("holds no machine's ID"),
            "{told:?}"
        );
    }
}

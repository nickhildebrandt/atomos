// SPDX-License-Identifier: Apache-2.0

//! What a line learnt, kept across a restart and a reboot: its deadline,
//! the row of its provider's endings, whether renewing ended on it, and
//! the week's costs -- one file a network in [`DIRECTORY`], in the
//! Network Manager's state directory, the kept place the profiles are in
//! (decision 0094).
//!
//! - **A file is the line's only while its account is.** It names the
//!   account it was learnt on by the SHA-256 of its name, so that a line
//!   given another account -- another provider, another contract -- learns
//!   anew rather than renewing by a deadline that was another's (Q-588's
//!   Q3: no renewal where none is forced).
//! - **One form, read or refused** (decision 0082: no migration; Q-535:
//!   no number of a version in it): a file of another form -- a field
//!   this reader does not know among them --, or one that does not hold
//!   together, is said and the line learns anew.
//! - **Written whole and put over its file**, so that a crash leaves
//!   the old state or the new one.
//! - **It holds no address** ([`crate::renewal::activity`]): numbers of a
//!   session's age, moments and costs alone.
//!
//! [`read`] is pure, and fuzzed (`read_renewal_state`, §7).

use std::fs::{self, File};
use std::io::{self, Write as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

use atomos_network_plan::InterfaceName;
use atomos_syscall_process::{bounded, replacement};
use serde::{Deserialize, Serialize};

use crate::renewal::activity::{CEILING, SLOTS, Week};
use crate::renewal::deadline::{self, Learner};

/// Where the lines' learnt state is kept: in the reconciler's state
/// directory, a kept place of decision 0094.
pub const DIRECTORY: &str = "/var/lib/atomos-network-manager/renewal";

/// The longest file read, in bytes: far more than the longest written,
/// which the week's 672 costs make about 20 KiB.
pub const LONGEST: u64 = 64 * 1024;

/// What a line learnt, as it is kept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    /// The SHA-256 of the account's name, in hexadecimal: whose line.
    pub account: String,
    /// What the line taught.
    pub learner: Learner,
    /// The week's costs.
    pub week: Week,
}

atomos_error::error! {
    /// Why a file holds no line's state.
    #[derive(Debug)]
    pub enum Error {
        /// Longer than [`LONGEST`].
        #[error("the kept renewal state is longer than {LONGEST} bytes")]
        Long,
        /// No JSON of its form: where it breaks.
        #[error("the kept renewal state is no JSON of its form at line {line}, column {column}")]
        Malformed {
            /// The line.
            line: usize,
            /// The column.
            column: usize,
        },
        /// A value that cannot be.
        #[error("the kept renewal state does not hold together: {0}")]
        Unsound(&'static str),
        /// The file could not be read or written.
        #[error("the kept renewal state's file {path} failed", path = path.display())]
        Io {
            /// Which.
            path: PathBuf,
            /// How.
            #[source]
            source: io::Error,
        },
    }
}

/// The account's name as a file names it: the SHA-256 of its bytes.
#[must_use]
pub fn account(username: &str) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(username.as_bytes()))
}

impl Kept {
    /// A line's state, learnt on the account `username`.
    #[must_use]
    pub fn new(username: &str, learner: Learner, week: Week) -> Self {
        Self {
            account: account(username),
            learner,
            week,
        }
    }

    /// Whether it was learnt on the account `username`.
    #[must_use]
    pub fn of(&self, username: &str) -> bool {
        self.account == account(username)
    }

    /// Its bytes, as a file holds them.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        // A struct of numbers, strings and vectors: atomos-json writes every
        // one of them.
        atomos_json::to_vec(self).unwrap_or_default()
    }
}

/// The state `input` holds.
///
/// # Errors
///
/// [`Error`]: bytes past [`LONGEST`], no JSON of its form -- another
/// form's among them --, or a state that does not hold together -- a week
/// of another length, a cost no number, below nought or past [`CEILING`],
/// a deadline or an ending's age past [`deadline::LONGEST`], an account no
/// SHA-256's.
pub fn read(input: &[u8]) -> Result<Kept, Error> {
    if input.len() as u64 > LONGEST {
        return Err(Error::Long);
    }
    let kept: Kept = atomos_json::from_slice(input).map_err(|error| Error::Malformed {
        line: error.line(),
        column: error.column(),
    })?;
    if kept.account.len() != 64
        || !kept
            .account
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::Unsound(
            "an account that is no SHA-256 in small hexadecimal",
        ));
    }
    let longest = deadline::LONGEST.as_secs();
    if kept
        .learner
        .deadline
        .is_some_and(|deadline| deadline.seconds > longest)
        || kept.learner.previous.iter().any(|age| *age > longest)
    {
        return Err(Error::Unsound(
            "a deadline or an ending's age past the longest deadline",
        ));
    }
    if kept.learner.previous.len() >= deadline::ENDINGS {
        return Err(Error::Unsound(
            "a row of endings as long as one that teaches a deadline",
        ));
    }
    let week = &kept.week;
    if week.costs.len() != SLOTS || week.seen.len() != SLOTS {
        return Err(Error::Unsound("a week of another number of quarters"));
    }
    if !week.costs.iter().all(|cost| (0.0..=CEILING).contains(cost)) {
        return Err(Error::Unsound(
            "a cost that is no number from nought to the ceiling",
        ));
    }
    if let Some((slot, sum, count)) = week.current
        && (usize::from(slot) >= SLOTS
            || count == 0
            || !(0.0..=CEILING * f64::from(count)).contains(&sum))
    {
        return Err(Error::Unsound("a quarter being sampled that cannot be"));
    }
    Ok(kept)
}

/// The file `network`'s state is kept in, in `directory`.
#[must_use]
pub fn path(directory: &Path, network: &InterfaceName) -> PathBuf {
    directory.join(format!("{network}.json"))
}

/// The state kept for `network` in `directory`, its file read through the
/// one bounded read (`atomos_syscall_process::bounded`) and refused past
/// [`LONGEST`]: none where no file is.
///
/// # Errors
///
/// [`Error`]: the file could not be read, or holds no state.
pub fn load(directory: &Path, network: &InterfaceName) -> Result<Option<Kept>, Error> {
    let path = path(directory, network);
    let failed = |source| Error::Io {
        path: path.clone(),
        source,
    };
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failed(error)),
    };
    let bytes = bounded::read(file, LONGEST).map_err(|error| match error {
        bounded::Error::Longer { .. } => Error::Long,
        bounded::Error::Unread { .. } => failed(error.into()),
    })?;
    read(&bytes).map(Some)
}

/// `kept` written as `network`'s state in `directory`, which is made where
/// it is not yet -- the service's alone, as the place it is in leaves it to
/// the service: whole, synced and then put over its file by the one way a
/// file's content is replaced (`atomos_syscall_process::replacement`, §5d
/// rule 52), readable by the service alone.
///
/// # Errors
///
/// [`Error::Io`]: the directory could not be made or the file written.
pub fn store(directory: &Path, network: &InterfaceName, kept: &Kept) -> Result<(), Error> {
    let path = path(directory, network);
    let failed = |source| Error::Io {
        path: path.clone(),
        source,
    };
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(failed)?;
    replacement::replace(
        &path,
        replacement::Attributes::mode(0o600),
        replacement::Existing::Replaced,
        |mut file| file.write_all(&kept.bytes()),
    )
    .map_err(failed)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::Duration;

    use atomos_network_plan::InterfaceName;
    use proptest::prelude::{any, proptest};

    use super::{Error, Kept, LONGEST, account, load, path, read, store};
    use crate::renewal::activity::{CEILING, Week};
    use crate::renewal::deadline::{
        Deadline, ENDINGS, LONGEST as LONGEST_DEADLINE, Learner, Source,
    };

    fn learnt() -> Learner {
        let mut learner = Learner::default();
        learner.provider_ended(86_400, Duration::from_hours(24), true);
        learner.provider_ended(172_800, Duration::from_hours(24), true);
        learner.provider_ended(259_200, Duration::from_secs(86_000), true);
        learner
    }

    fn week() -> Week {
        let mut week = Week::default();
        week.record(1_000, 10, 3.5);
        week.record(1_900, 25, 1.0);
        week
    }

    /// Verifies: REQ-NET-808. Technique: property of the round trip. Oracle:
    /// invariant -- kept state survives a restart.
    #[test]
    fn a_line_s_state_is_read_back_as_it_was_written() {
        let kept = Kept::new("ada@provider.example", learnt(), week());
        let back = read(&kept.bytes()).expect("read back");
        assert_eq!(back, kept);
        assert!(back.of("ada@provider.example"));
        assert!(!back.of("grace@provider.example"));
        assert_eq!(back.learner.deadline(), Some(Duration::from_secs(86_000)));
        assert_eq!(
            account("ada@provider.example"),
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(
                b"ada@provider.example"
            ))
        );
        // The account's name is not in the file, only its digest; and the
        // file carries no number of a version (Q-535).
        let text = String::from_utf8(kept.bytes()).expect("JSON");
        assert!(text.contains(&account("ada@provider.example")));
        assert!(!text.contains("version"), "{text}");
    }

    /// Verifies: REQ-NET-808. Technique: partition. Oracle: specification --
    /// decision 0082: one form, read or refused.
    #[test]
    fn a_state_that_does_not_hold_together_is_refused_with_why() {
        let good = Kept::new("ada", learnt(), week());
        let refused = |kept: &Kept| read(&kept.bytes()).expect_err("refused").to_string();
        // Another form: a field this reader does not know, a version's
        // number among them (Q-535), refuses the file whole.
        let text = String::from_utf8(good.bytes()).expect("JSON");
        let other = text.replacen('{', "{\"version\":2,", 1);
        assert!(matches!(
            read(other.as_bytes()),
            Err(Error::Malformed { line: 1, .. })
        ));
        assert!(
            refused(&Kept {
                account: "AB".repeat(32),
                ..good.clone()
            })
            .contains("SHA-256")
        );
        assert!(
            refused(&Kept {
                account: "ab".to_owned(),
                ..good.clone()
            })
            .contains("SHA-256")
        );
        let mut short = good.clone();
        short.week.costs.pop();
        assert!(refused(&short).contains("quarters"));
        let mut seen = good.clone();
        seen.week.seen.push(0);
        assert!(refused(&seen).contains("quarters"));
        for cost in [-1.0, CEILING * 2.0] {
            let mut unsound = good.clone();
            unsound.week.costs[3] = cost;
            assert!(
                refused(&unsound).contains("nought to the ceiling"),
                "{cost}"
            );
        }
        let mut ceiling = good.clone();
        ceiling.week.costs[3] = CEILING;
        ceiling.week.current = Some((3, 2.0 * CEILING, 2));
        assert_eq!(read(&ceiling.bytes()).expect("at the ceiling"), ceiling);
        let longest = LONGEST_DEADLINE.as_secs();
        for (deadline, previous) in [(longest + 1, 0), (0, longest + 1)] {
            let mut long = good.clone();
            long.learner.deadline = Some(Deadline {
                seconds: deadline,
                source: Source::TimeRemaining,
            });
            long.learner.previous = vec![previous];
            assert!(refused(&long).contains("longest deadline"), "{deadline}");
        }
        let mut longest_kept = good.clone();
        longest_kept.learner.deadline = Some(Deadline {
            seconds: longest,
            source: Source::TimeRemaining,
        });
        longest_kept.learner.previous = vec![longest, longest];
        assert_eq!(
            read(&longest_kept.bytes()).expect("the longest"),
            longest_kept
        );
        let mut row = good.clone();
        row.learner.previous = vec![86_000; ENDINGS];
        assert!(refused(&row).contains("a row of endings"));
        for current in [
            (672, 1.0, 1),
            (3, -1.0, 1),
            (3, 1.0, 0),
            (3, 2.0 * CEILING + 1.0e6, 2),
        ] {
            let mut sampled = good.clone();
            sampled.week.current = Some(current);
            assert!(refused(&sampled).contains("being sampled"), "{current:?}");
        }
        let malformed = read(b"{\"account\": \"ab\",\n  \"learner\": 7}").expect_err("malformed");
        assert!(
            matches!(malformed, Error::Malformed { line: 2, .. }),
            "{}",
            atomos_error::said(&malformed)
        );
        let long = vec![b' '; usize::try_from(LONGEST).expect("small") + 1];
        assert!(matches!(read(&long), Err(Error::Long)));
        assert!(Error::Long.to_string().contains("65536"));
    }

    /// Verifies: REQ-NET-808. Technique: scenario. Oracle: specification -- kept
    /// across a restart: written whole, renamed, the service's alone.
    #[test]
    fn a_line_s_state_is_stored_and_loaded_and_none_where_none_was() {
        let directory = tempfile::tempdir().expect("a directory");
        let network = InterfaceName::try_from("uplink".to_owned()).expect("a name");
        assert!(
            load(directory.path(), &network)
                .expect("nothing kept")
                .is_none()
        );
        let kept = Kept::new("ada", learnt(), week());
        store(directory.path(), &network, &kept).expect("stored");
        assert_eq!(
            load(directory.path(), &network).expect("loaded"),
            Some(kept)
        );
        let file = path(directory.path(), &network);
        assert_eq!(
            file.file_name().and_then(|name| name.to_str()),
            Some("uplink.json")
        );
        let mode = std::fs::metadata(&file)
            .expect("a file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::write(&file, b"no state").expect("written");
        assert!(matches!(
            load(directory.path(), &network),
            Err(Error::Malformed { .. })
        ));
        // One byte past the longest: refused as read, read no further.
        let long = vec![b' '; usize::try_from(LONGEST).expect("small") + 1];
        std::fs::write(&file, long).expect("written");
        assert!(matches!(load(directory.path(), &network), Err(Error::Long)));
        // A directory not made yet is made, the service's alone: the place
        // holds no `renewal/` until the first state is kept.
        let gone = directory.path().join("place").join("renewal");
        store(&gone, &network, &Kept::new("ada", learnt(), week())).expect("stored");
        let directory_mode = std::fs::metadata(&gone).expect("made").permissions().mode();
        assert_eq!(directory_mode & 0o777, 0o700);
        assert!(load(&gone, &network).expect("loaded").is_some());
        std::fs::remove_file(path(&gone, &network)).expect("removed");
        std::fs::create_dir(path(&gone, &network)).expect("a directory where the file goes");
        assert!(matches!(load(&gone, &network), Err(Error::Io { .. })));
        let under_a_file = directory.path().join("plain-place").join("renewal");
        std::fs::write(directory.path().join("plain-place"), b"").expect("written");
        let failed = store(&under_a_file, &network, &Kept::new("ada", learnt(), week()));
        assert!(matches!(failed, Err(Error::Io { .. })));
        // A directory that is a file: the file cannot be opened, and that is
        // no absent state.
        let plain = directory.path().join("plain");
        std::fs::write(&plain, b"").expect("written");
        assert!(matches!(load(&plain, &network), Err(Error::Io { .. })));
    }

    /// Verifies: REQ-NET-808. Technique: partition. Oracle: specification -- each
    /// seed is a state that holds together, written back as it reads -- §7: the
    /// fuzz target starts from states that read.
    #[test]
    fn the_fuzz_target_s_seeds_are_states_that_read() {
        let seeds = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fuzz/corpus/read_renewal_state"
        );
        for name in ["learnt.json", "fixed_cut.json"] {
            let bytes = std::fs::read(format!("{seeds}/{name}")).expect("a seed");
            let kept = read(&bytes).expect(name);
            assert_eq!(read(&kept.bytes()).expect("again"), kept, "{name}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NET-808. Technique: property. Oracle: invariant -- no bytes
        /// panic it -- §7: a reader of input reads or refuses.
        #[test]
        fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = read(&bytes);
        }
    }
}

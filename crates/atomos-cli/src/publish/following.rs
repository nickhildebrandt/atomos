// SPDX-License-Identifier: Apache-2.0

//! What a publication follows (the coordinator's R10-1): the publication
//! the machine took last, as its report says it, held to this project's
//! record of what was published to it before anything is built
//! ([`read_since`]); `--following`, the acknowledged way out where that
//! record does not hold it ([`following`], decision 0097, amended
//! 2026-12-31); and what the next hop follows once the machine settled on
//! one ([`took_last`]). The machine's writer checks the same where it
//! takes the publication in ([`atomos_update::published`]); a machine that
//! holds none is checked by neither side -- a gap, open until roadmap
//! M4.322.

use std::path::Path;

use atomos_brake::class::Class;
use atomos_error::Error;
use atomos_output::Output;
use atomos_terminal_text::Foreign;
use atomos_update::published::Published;
use atomos_update::report::Report;

use super::store::Hop;

/// What the next hop follows: the publication `settled`, the machine as
/// it settled on `hop`, says it took last -- the one of the hop's version
/// pushed, whose manifest's statement is `statement`, or the one that
/// hop followed, `follows`, where it is of that version too: a hop laid
/// and cut before its restart, by whoever published it, is started into
/// with nothing recorded again, the publication it was laid under still
/// the machine's last ([`atomos_update::written::Newest::Unstarted`]),
/// and nothing was taken since.
///
/// # Errors
///
/// Where it says another, or none: another administrator's publication
/// taken since, which the next hop would replace unseen.
pub(super) fn took_last(
    settled: &Report,
    machine: &str,
    (hop, statement, follows): (&Hop, [u8; 32], Option<[u8; 32]>),
) -> Result<[u8; 32], Error> {
    let version = hop.version.as_str();
    let last = settled.published.as_ref();
    if last.is_some_and(|last| last.statement == statement) {
        return Ok(statement);
    }
    if let Some(last) =
        last.filter(|last| Some(last.statement) == follows && last.version == version)
    {
        return Ok(last.statement);
    }
    let says = last.map_or_else(
        || "none".to_owned(),
        |last| {
            format!(
                "{} ({})",
                last.said(),
                atomos_hexadecimal::encode(last.statement)
            )
        },
    );
    Err(Error::message(format!(
        "{machine} took {version} ({}), and says the publication it took last is {says}: \
         another came since, and nothing more is done here -- read the machine again, compare \
         what was published with your project, then publish",
        atomos_hexadecimal::encode(statement)
    )))
}

/// The statement of the manifest the hop to `version`, written by a run
/// before and not yet restarted into (M9.63), was written under: the
/// publication the machine `machine` took as it wrote it, as `report` says
/// it took last, which the next hop follows.
///
/// # Errors
///
/// Where it says none, or one of another version: nothing the hop written
/// follows is known, and nothing more is done here.
pub(super) fn written_under(
    report: &Report,
    machine: &str,
    version: &str,
) -> Result<[u8; 32], Error> {
    match report.published.as_ref() {
        Some(last) if last.version == version => Ok(last.statement),
        last => Err(Error::message(format!(
            "{machine} has {version} written, and says the publication it took last is {}: \
             nothing more is done here -- read the machine again, compare what was published \
             with your project, then publish",
            last.map_or_else(|| "none".to_owned(), Published::said)
        ))),
    }
}

/// That the publication the machine `machine` took last, `last`, is one
/// the record of the project whose file is `project` holds of what was
/// published to it ([`crate::brake::record`]), which every administrator's
/// publication appends to and the project's repository shares: the
/// machine as this project read it last. None taken holds. One the record
/// does not hold is replaced only where `following` names it -- the
/// administrator compared it with the project, the record lost or never
/// shared -- said to `output` with whose it is and when it was made
/// (decision 0097, amended 2026-12-31).
///
/// # Errors
///
/// `following` that names another publication than `last`, or names one
/// where the machine holds none; a record that does not read; or one that
/// does not hold `last` -- another administrator published since -- where
/// `following` does not name it, saying who published what and when.
pub(super) fn read_since(
    project: &Path,
    machine: &str,
    (last, following): (Option<&Published>, Option<&[u8; 32]>),
    output: &Output,
) -> Result<(), Error> {
    if let Some(following) = following
        && last.is_none_or(|last| &last.statement != following)
    {
        return Err(Error::message(format!(
            "`--following` names the publication {}, and {machine} {}: nothing is built or \
             pushed -- read the machine again, compare what was published with this project, \
             then publish",
            atomos_hexadecimal::encode(following),
            last.map_or_else(
                || "holds none now".to_owned(),
                |last| format!(
                    "took another last: {} ({})",
                    last.said(),
                    atomos_hexadecimal::encode(last.statement)
                )
            )
        )));
    }
    let Some(last) = last else {
        return Ok(());
    };
    let held = crate::brake::record(project, machine)?
        .entries()
        .iter()
        .filter_map(atomos_brake::ledger::Entry::acted)
        .any(|acted| acted.class == Class::Publications && acted.statement == last.statement);
    if held {
        return Ok(());
    }
    let statement = atomos_hexadecimal::encode(last.statement);
    if following.is_none() {
        return Err(Error::message(format!(
            "{} to {machine} ({statement}), and this project's record of what was published to it, \
         {}, does not hold it: another publication for {machine} came since this project was \
         read, and nothing is built or pushed -- read the project again where its \
         administrators share it, whose record holds each publication they made, compare what \
         {} published with it, then publish; where the record is lost or was never shared, \
         compare, then publish with `--following {statement}`, which replaces it",
            last.said(),
            crate::brake::record_at(project, machine).display(),
            last.by
        )));
    }
    output.alert(&format!(
        "{} to {machine} ({statement}) is replaced by this publication, as `--following` \
         acknowledges: this project's record of what was published to it does not hold it",
        last.said()
    ));
    Ok(())
}

/// What a version laid on a stick follows: the last publication to
/// `machine` the record of the project whose file is `project` holds
/// ([`crate::brake::record`]) -- the project's own word of what it gave
/// the machine last, as a stick is written where no machine is asked.
/// None where the record holds none.
///
/// # Errors
///
/// A record that does not read.
pub(super) fn recorded_last(project: &Path, machine: &str) -> Result<Option<[u8; 32]>, Error> {
    Ok(crate::brake::record(project, machine)?
        .entries()
        .iter()
        .rev()
        .filter_map(atomos_brake::ledger::Entry::acted)
        .find(|acted| acted.class == Class::Publications)
        .map(|acted| acted.statement))
}

/// The publication `--following` names, `text`: the SHA-256 of its
/// manifest, as the machine's report and every refusal write it.
///
/// # Errors
///
/// Where it is not 64 lowercase hexadecimal digits.
pub(super) fn following(text: Option<&str>) -> Result<Option<[u8; 32]>, Error> {
    text.map(|text| {
        atomos_update::published::statement(text).ok_or_else(|| {
            Error::message(format!(
                "`--following` takes the SHA-256 a refusal names -- 64 lowercase hexadecimal \
                 digits -- and was given {}",
                Foreign::new(text.as_bytes()).quoted()
            ))
        })
    })
    .transpose()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::Path;

    use atomos_brake::class::Class;
    use atomos_brake::ledger::Outcome;
    use atomos_error::Error;
    use atomos_monotonic::Moved;
    use atomos_output::Output;
    use atomos_update::published::Published;
    use atomos_update::push::{Files, OnQuorum, Verdict};

    use super::super::link::Link;
    use super::super::tests::{Check, Machine, Project, TAKEN_AT};
    use super::super::{Asked, Image, Patience, published};

    impl Project {
        /// [`Project::published`] from beside the project's own run, over
        /// `link`: a second administrator's publication of the build at
        /// `image` from the project as they read it, its store of what it
        /// published its own, as on a computer of their own.
        fn published_beside(&self, image: &Path, link: &dyn Link) -> Result<String, Error> {
            let place = self.place();
            let keys = self.at.join("keys-beside");
            published(
                &Asked {
                    place: &place,
                    image: Image::Finished(image),
                    keys: &keys,
                    key: &self.key,
                    patience: Patience::MACHINE,
                    clock: &Moved::new(),
                    planned: false,
                    on_quorum: OnQuorum::Kept,
                    following: None,
                },
                link,
                &Output::new(false),
            )
        }
    }

    /// [`Machine`] as a second administrator reaches it: its first answer --
    /// their read of the machine -- said, and only then, before they go on,
    /// `meanwhile` run: another administrator's publication, whole.
    struct ReadBefore<'a> {
        machine: &'a Machine,
        meanwhile: RefCell<Option<Box<dyn FnOnce() + 'a>>>,
    }

    impl Link for ReadBefore<'_> {
        fn report(&self) -> Result<Vec<u8>, Error> {
            let read = self.machine.report();
            if let Some(meanwhile) = self.meanwhile.borrow_mut().take() {
                meanwhile();
            }
            read
        }

        fn push(&self, files: &dyn Files) -> Result<Verdict, Error> {
            self.machine.push(files)
        }
    }

    /// [`Machine`] behind one that answers each question for its report with
    /// `answer`, an answer it gave before, replayed.
    struct Replayed<'a> {
        machine: &'a Machine,
        answer: Vec<u8>,
    }

    impl Link for Replayed<'_> {
        fn report(&self) -> Result<Vec<u8>, Error> {
            Ok(self.answer.clone())
        }

        fn push(&self, files: &dyn Files) -> Result<Verdict, Error> {
            self.machine.push(files)
        }
    }

    /// [`Machine`] as reached where something between misreports it: once it
    /// wrote a version, its reports say it took `published` last.
    struct Misreported<'a> {
        machine: &'a Machine,
        published: Option<Published>,
    }

    impl Link for Misreported<'_> {
        fn report(&self) -> Result<Vec<u8>, Error> {
            let report = self.machine.report()?;
            if self.machine.written().is_empty() {
                return Ok(report);
            }
            let mut read = atomos_update::report::read(&report)?;
            read.published.clone_from(&self.published);
            Ok(read.text().into_bytes())
        }

        fn push(&self, files: &dyn Files) -> Result<Verdict, Error> {
            self.machine.push(files)
        }
    }

    /// What `said` says, with what differs from run to run made alike: each
    /// SHA-256 -- of a manifest a key made for the run signed -- and the
    /// project's directory.
    fn alike(said: &str, project: &Project) -> String {
        let said = said.replace(&project.at.display().to_string(), "<project>");
        let mut alike = String::new();
        let mut digits = 0;
        for character in said.chars() {
            alike.push(character);
            digits = if character.is_ascii_hexdigit() && !character.is_ascii_uppercase() {
                digits + 1
            } else {
                0
            };
            if digits == 64 {
                alike.truncate(alike.len() - 64);
                alike.push_str("<sha256>");
                digits = 0;
            }
        }
        alike
    }

    /// The statement the manifest `project` pushed last follows, as its
    /// `follows` line says it: the SHA-256 or `none`.
    fn followed_by_the_last(project: &Project) -> String {
        let manifest =
            std::fs::read_to_string(project.store().join("manifest")).expect("a manifest");
        manifest
            .lines()
            .find_map(|line| line.strip_prefix("follows "))
            .expect("a follows line")
            .to_owned()
    }

    /// Verifies: REQ-FLEET-338. Technique: scenario over a machine that took
    /// none and then one, read again. Oracle: the coordinator's R10-1.
    #[test]
    fn a_publication_follows_what_the_machine_took_last_hop_after_hop_and_run_after_run() {
        // The coordinator's R10-1: each manifest signed follows the
        // publication the machine took last as its report says it -- none on
        // a machine that took none -- and each later hop the one before it.
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        let image = project.built("20240101t0000z", "13.1", 1);
        project.published(&image, &machine).expect("published");
        assert_eq!(followed_by_the_last(&project), "none");
        let first = machine.state.borrow().published.clone().expect("taken");
        assert_eq!(
            (first.by.as_str(), first.version.as_str()),
            ("nick", "20240101t0000z")
        );
        // Fresh: read again, the record holding the first -- followed.
        let next = project.built("20240201t0000z", "13.1", 2);
        project.published(&next, &machine).expect("published");
        assert_eq!(
            followed_by_the_last(&project),
            atomos_hexadecimal::encode(first.statement)
        );
        assert_eq!(machine.written().len(), 2);
    }

    /// Verifies: REQ-FLEET-338. Technique: partition -- a publication the
    /// project's record does not hold -- against a golden of what is said.
    /// Oracle: the coordinator's R10-1.
    #[test]
    fn a_publication_the_project_s_record_does_not_hold_is_said_and_nothing_is_built_or_pushed() {
        // The coordinator's R10-1: another administrator published since the
        // project was read -- the machine took a publication its record does
        // not hold: who published what and when said, and nothing kept or
        // pushed.
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        machine.state.borrow_mut().published = Some(Published {
            statement: [9; 32],
            by: "ada".to_owned(),
            version: "20231201t0000z".to_owned(),
            at: TAKEN_AT,
        });
        let image = project.built("20240101t0000z", "13.1", 1);
        let said = atomos_error::said(
            project
                .published(&image, &machine)
                .expect_err("refused")
                .as_ref(),
        );
        assert!(
            said.starts_with("ada published 20231201t0000z at 2026-12-31 01:02 UTC to gw"),
            "{said}"
        );
        assert_eq!(machine.written(), []);
        assert!(!project.store().join("20240101t0000z").exists());
        // Once the project holds it -- read again where its administrators
        // share it --: published, following it.
        recorded(&project, ("ada", "20231201t0000z", [9; 32]));
        project.published(&image, &machine).expect("published");
        assert_eq!(followed_by_the_last(&project), "09".repeat(32));
        // The refusal as a person reads it, held to its golden.
        let golden = format!("read since the project was:\n{}\n", alike(&said, &project));
        atomos_testkit::golden::held(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/publish/read-since.txt"),
            golden,
        );
    }

    /// Two publications to `machine` begun from one read of it, of the
    /// project's two builds: the second administrator's run, beside, reads
    /// the machine first, and the first's whole run is made before the second
    /// goes on. What each ended with: the first's, then the second's.
    fn begun_from_one_read(
        project: &Project,
        machine: &Machine,
    ) -> (Result<String, Error>, Result<String, Error>) {
        let first = project.built("20240101t0000z", "13.1", 1);
        let second = project.built("20240102t0000z", "13.1", 2);
        let taken = RefCell::new(None);
        let beside = ReadBefore {
            machine,
            meanwhile: RefCell::new(Some(Box::new(|| {
                *taken.borrow_mut() = Some(project.published(&first, machine));
            }))),
        };
        let second = project.published_beside(&second, &beside);
        let first = taken.borrow_mut().take();
        (first.expect("the first was run"), second)
    }

    /// Verifies: REQ-UPDATE-280, REQ-FLEET-338. Technique: scenario of two
    /// administrators' publications begun from one read, against a golden of
    /// the refusal. Oracle: the coordinator's R10-1, "two at the same moment
    /// cannot both win".
    #[test]
    fn of_two_publications_begun_from_one_read_the_machine_takes_one_and_refuses_the_other() {
        // The coordinator's R10-1, "two at the same moment cannot both win":
        // both read a machine that took none; the first is taken, and the
        // machine refuses the second, which follows none, naming the first --
        // checked where the publication is taken in, as the second's own read
        // held.
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        let (first, second) = begun_from_one_read(&project, &machine);
        assert_eq!(first.expect("taken"), "20240101t0000z");
        let said = atomos_error::said(second.expect_err("refused").as_ref());
        assert!(
            said.starts_with("gw refused 20240102t0000z: ")
                && said.contains("following no publication, and nick published 20240101t0000z at"),
            "{said}"
        );
        assert_eq!(
            machine.written(),
            [("20240101t0000z".to_owned(), None)],
            "the machine keeps the first"
        );
        // Read again, the first one held: published, following it.
        let image = project.built("20240103t0000z", "13.1", 3);
        project
            .published_beside(&image, &machine)
            .expect("published");
        assert_eq!(machine.written().len(), 2);
        atomos_testkit::golden::held(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/publish/taken-meanwhile.txt"),
            format!("taken meanwhile:\n{}\n", alike(&said, &project)),
        );
    }

    /// Verifies: REQ-UPDATE-280. Technique: contrast -- the test writer's check
    /// left out, both publications are taken. Oracle: the coordinator's R10-1.
    #[test]
    fn without_the_machine_s_check_both_publications_begun_from_one_read_would_be_taken() {
        // The contrast of the test above: a writer that does not hold what a
        // manifest follows takes both -- the second replacing the first
        // unseen -- for the publisher's own check passed the second as it
        // read the machine: what stops it is the machine's.
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        machine.state.borrow_mut().follows = Check::LeftOut;
        let (first, second) = begun_from_one_read(&project, &machine);
        assert_eq!(first.expect("taken"), "20240101t0000z");
        assert_eq!(second.expect("taken as well"), "20240102t0000z");
        assert_eq!(machine.written().len(), 2);
    }

    /// Verifies: REQ-UPDATE-280. Technique: fault injection -- an answer of the
    /// machine's replayed. Oracle: the coordinator's R10-1.
    #[test]
    fn a_publication_read_from_an_old_answer_replayed_is_refused_by_the_machine() {
        // An answer of the machine's given before its last publication was
        // taken, replayed to the publisher: what it follows is the
        // publication before, which the project holds, and the machine,
        // having taken another since, refuses it naming that one.
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        let first = project.built("20240101t0000z", "13.1", 1);
        project.published(&first, &machine).expect("published");
        let answer = machine.report().expect("an answer");
        let second = project.built("20240201t0000z", "13.1", 2);
        project.published(&second, &machine).expect("published");
        let third = project.built("20240301t0000z", "13.1", 3);
        let replayed = Replayed {
            machine: &machine,
            answer,
        };
        let said = atomos_error::said(
            project
                .published_beside(&third, &replayed)
                .expect_err("refused")
                .as_ref(),
        );
        assert!(
            said.contains(
                "nick published 20240201t0000z at 2026-12-31 01:02 UTC, which gw took last"
            ),
            "{said}"
        );
        assert_eq!(machine.written().len(), 2);
    }

    /// Verifies: REQ-FLEET-338. Technique: equivalence partitioning over what
    /// a machine settled on a hop says it took last: another publication, and
    /// none. Oracle: the coordinator's R10-1 -- the next hop follows what the
    /// machine took, which is the hop pushed, or another came between.
    #[test]
    fn a_machine_that_says_it_took_another_than_the_hop_pushed_is_left_as_it_is() {
        let other = Published {
            statement: [9; 32],
            by: "ada".to_owned(),
            version: "20240101t0000z".to_owned(),
            at: TAKEN_AT,
        };
        for (published, says) in [
            (
                Some(other),
                format!(
                    "says the publication it took last is ada published 20240101t0000z at \
                     2026-12-31 01:02 UTC ({}): another came since",
                    "09".repeat(32)
                ),
            ),
            (
                None,
                "says the publication it took last is none: another came since".to_owned(),
            ),
        ] {
            let project = Project::new();
            let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
            let image = project.built("20240101t0000z", "13.1", 1);
            let link = Misreported {
                machine: &machine,
                published,
            };
            let said = atomos_error::said(
                project
                    .published_beside(&image, &link)
                    .expect_err("left")
                    .as_ref(),
            );
            assert!(said.contains("gw took 20240101t0000z ("), "{said}");
            assert!(said.contains(&says), "{said}");
            assert_eq!(machine.written().len(), 1);
        }
    }

    impl Project {
        /// [`Project::published`] over `link` acknowledging the publication
        /// `following` names as replaced (`--following`): what it ended
        /// with, and what it said, its words each one space apart.
        fn published_following(
            &self,
            (image, link): (&Path, &dyn Link),
            following: [u8; 32],
        ) -> (Result<String, Error>, String) {
            let place = self.place();
            let keys = self.keys();
            let (output, kept) = Output::kept(false);
            let published = published(
                &Asked {
                    place: &place,
                    image: Image::Finished(image),
                    keys: &keys,
                    key: &self.key,
                    patience: Patience::MACHINE,
                    clock: &Moved::new(),
                    planned: false,
                    on_quorum: OnQuorum::Kept,
                    following: Some(following),
                },
                link,
                &output,
            );
            let said = kept
                .status()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            (published, said)
        }
    }

    /// Verifies: REQ-FLEET-338. Technique: equivalence partitioning over what
    /// `--following` names -- nothing, another publication than the machine
    /// took last, the one it took last, one where it holds none. Oracle:
    /// decision 0097, amended 2026-12-31: the acknowledged way out of a
    /// record that does not hold the publication, saying whose it was and
    /// when it was made.
    #[test]
    fn a_publication_the_record_does_not_hold_is_replaced_only_where_following_names_it() {
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        machine.state.borrow_mut().published = Some(Published {
            statement: [9; 32],
            by: "ada".to_owned(),
            version: "20231201t0000z".to_owned(),
            at: TAKEN_AT,
        });
        let image = project.built("20240101t0000z", "13.1", 1);
        // Unnamed: refused, the way out said.
        let said = atomos_error::said(
            project
                .published(&image, &machine)
                .expect_err("refused")
                .as_ref(),
        );
        assert!(
            said.ends_with(&format!(
                "compare, then publish with `--following {}`, which replaces it",
                "09".repeat(32)
            )),
            "{said}"
        );
        // Another named: refused, the one the machine took said.
        let (refused, _) = project.published_following((&image, &machine), [8; 32]);
        let said = atomos_error::said(refused.expect_err("refused").as_ref());
        assert!(
            said.starts_with(&format!(
                "`--following` names the publication {}, and gw took another last: ada published \
                 20231201t0000z at 2026-12-31 01:02 UTC ({})",
                "08".repeat(32),
                "09".repeat(32)
            )),
            "{said}"
        );
        assert_eq!(machine.written(), []);
        // The one it took named: replaced, said whose and when, and followed.
        let (published, said) = project.published_following((&image, &machine), [9; 32]);
        assert_eq!(published.expect("published"), "20240101t0000z");
        assert!(
            said.contains(&format!(
                "ALERT: ada published 20231201t0000z at 2026-12-31 01:02 UTC to gw ({}) is replaced \
                 by this publication, as `--following` acknowledges",
                "09".repeat(32)
            )),
            "{said}"
        );
        assert_eq!(followed_by_the_last(&project), "09".repeat(32));
        // A machine that holds none: refused, as it names one it did not take.
        let none = Machine::running(project.administrators.clone(), "20230101t0000z");
        let (refused, _) = project.published_following((&image, &none), [9; 32]);
        let said = atomos_error::said(refused.expect_err("refused").as_ref());
        assert!(said.contains("and gw holds none now"), "{said}");
        assert_eq!(none.written(), []);
    }

    /// Verifies: REQ-FLEET-338. Technique: equivalence partitioning over what
    /// `--following` is given. Oracle: the form a report writes a statement in.
    #[test]
    fn following_takes_the_sha256_a_refusal_names_and_nothing_else() {
        assert!(super::following(None).expect("none").is_none());
        assert_eq!(
            super::following(Some(&"ab".repeat(32))).expect("read"),
            Some([0xab; 32])
        );
        for given in ["AB".repeat(32), "ab".repeat(31), "gw".to_owned()] {
            let said = atomos_error::said(
                super::following(Some(&given))
                    .expect_err("refused")
                    .as_ref(),
            );
            assert!(
                said.starts_with("`--following` takes the SHA-256 a refusal names"),
                "{said}"
            );
        }
    }

    /// `project`'s record of what was published to `gw` holding the
    /// publication `statement` of `version`, made by `by`.
    fn recorded(project: &Project, (by, version, statement): (&str, &str, [u8; 32])) {
        let file = project.file();
        let mut record = crate::brake::record(&file, "gw").expect("it reads");
        record
            .append(
                crate::brake::now(),
                atomos_brake::ledger::Record::Act(atomos_brake::ledger::Acted {
                    class: Class::Publications,
                    actor: by.to_owned(),
                    weight: 1,
                    objects: vec![version.to_owned()],
                    statement,
                    outcome: Outcome::Executed,
                }),
            )
            .expect("appended");
        crate::brake::keep(&file, "gw", &record).expect("kept");
    }

    /// Verifies: REQ-FLEET-338. Technique: equivalence partitioning over a
    /// machine settled on a hop that says it took last the publication the
    /// hop followed, of the hop's version -- laid by this administrator or
    /// by another, the project's record holding it or `--following` naming
    /// it -- and over one that says it took a publication of the version
    /// the hop did not follow, or the one it followed, of an older version.
    /// Oracle: the reviews of 2026-12-31 (finding 4,
    /// and round 2's finding 1) -- a hop laid and cut before its restart is
    /// started into with nothing recorded again, the publication it was
    /// laid under still the machine's last, whoever laid it.
    #[test]
    fn a_machine_that_says_it_took_the_publication_the_hop_followed_of_its_version_goes_on() {
        let laid = |by: &str| Published {
            statement: [7; 32],
            by: by.to_owned(),
            version: "20240101t0000z".to_owned(),
            at: TAKEN_AT,
        };
        for (by, named) in [("nick", false), ("ada", false), ("nick", true)] {
            let project = Project::new();
            let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
            machine.state.borrow_mut().published = Some(laid(by));
            if !named {
                recorded(&project, (by, "20240101t0000z", [7; 32]));
            }
            let image = project.built("20240101t0000z", "13.1", 1);
            // Settled, the machine still says the publication the hop was
            // laid under: started into, nothing recorded again.
            let link = Misreported {
                machine: &machine,
                published: Some(laid(by)),
            };
            let published = if named {
                project.published_following((&image, &link), [7; 32]).0
            } else {
                project.published_beside(&image, &link)
            };
            assert_eq!(
                published.expect("went on"),
                "20240101t0000z",
                "{by}, named {named}"
            );
            // Taken by a machine that holds what a manifest follows: the
            // hop followed the publication it was laid under.
            assert_eq!(machine.written().len(), 1);
        }
        // A hop that followed none, the machine saying a publication of its
        // version since: another came between.
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        recorded(&project, ("nick", "20240101t0000z", [7; 32]));
        let image = project.built("20240101t0000z", "13.1", 1);
        let link = Misreported {
            machine: &machine,
            published: Some(laid("nick")),
        };
        let said = atomos_error::said(
            project
                .published_beside(&image, &link)
                .expect_err("left")
                .as_ref(),
        );
        assert!(said.contains("another came since"), "{said}");
        assert_eq!(machine.written().len(), 1);
        // A hop that followed the machine's publication of an older
        // version, the machine settled on the hop still saying that one:
        // the hop it wrote is not what it says it took -- a push taken
        // unrecorded, or a ledger's write lost -- and nothing more is done.
        let older = Published {
            statement: [6; 32],
            by: "nick".to_owned(),
            version: "20231201t0000z".to_owned(),
            at: TAKEN_AT,
        };
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        machine.state.borrow_mut().published = Some(older.clone());
        recorded(&project, ("nick", "20231201t0000z", [6; 32]));
        let image = project.built("20240101t0000z", "13.1", 1);
        let link = Misreported {
            machine: &machine,
            published: Some(older),
        };
        let said = atomos_error::said(
            project
                .published_beside(&image, &link)
                .expect_err("left")
                .as_ref(),
        );
        assert!(
            said.contains(
                "says the publication it took last is nick published 20231201t0000z at \
                 2026-12-31 01:02 UTC"
            ) && said.contains("another came since"),
            "{said}"
        );
        assert_eq!(machine.written().len(), 1);
    }
}

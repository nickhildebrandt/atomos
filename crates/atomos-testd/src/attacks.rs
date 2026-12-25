// SPDX-License-Identifier: Apache-2.0

//! The attack round (decision 0152): the claims that freeze, kill or starve
//! the workload to prove the base keeps serving, asked after every other
//! claim of a start that asks for them -- each once the machine is back as
//! it was before the round's first, so that no attack meets what the one
//! before it left: a unit of the workload still waiting for its restart,
//! k3s still starting. A machine that does not come back within
//! [`BACK_WITHIN`] is that attack's failure, said by its name.

use std::time::Duration;

use crate::answer::{self, Answer};
use crate::claim::Claim;

/// How long the machine is given to be back as it was before an attack:
/// k3s killed answers ready again within about two minutes of its start
/// (`k3s:below_the_base` gives it four), and every unit's start job ends
/// within its own `TimeoutStartSec=`, systemd's default 90 s.
pub(crate) const BACK_WITHIN: Duration = Duration::from_secs(240);

/// How long systemd is given to say what runs.
const SAID_WITHIN: Duration = Duration::from_secs(30);

/// The slice the workload runs in; the slices beneath it are named after
/// it, `workload-<name>.slice`.
const WORKLOAD: &str = "workload";

/// k3s's unit, which a machine of a cluster runs in its workload.
const K3S: &str = "k3s.service";

/// What ran in the workload before the round's first attack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Before {
    /// Every service of the workload that was running, starting or
    /// waiting for its restart.
    pub(crate) units: Vec<String>,
}

/// How a program is run for the round, within a time: whether it ended
/// well, and what it printed where it did -- what it said, where not.
pub(crate) type Runner = fn(&[&str], Duration) -> Result<(bool, String), String>;

/// The machine's own: the program run once ([`answer::ran_once`]).
fn on_the_machine(argv: &[&str], patience: Duration) -> Result<(bool, String), String> {
    answer::ran_once(argv, patience).map(|ran| {
        if ran.worked {
            (true, ran.printed)
        } else {
            (false, ran.said)
        }
    })
}

/// The start's claims as the round asks them: an attack once the machine
/// is back as it was before the round's first, every other claim as it is.
pub(crate) struct Round {
    /// What ran before the first, read as it is asked.
    before: std::cell::OnceCell<Result<Before, String>>,
    /// Since when the machine has not been back, where it once was not:
    /// no attack after that waits for it again, each its own failure at
    /// once, so that a machine that does not come back costs the round one
    /// wait, not one an attack -- each up to minutes, which would outlast
    /// what the harness waits for the round's summary.
    gone: std::cell::RefCell<Option<String>>,
    /// What runs systemd's and k3s's programs.
    run: Runner,
}

impl Round {
    /// A round none of whose attacks was made yet, on the machine.
    pub(crate) const fn begun() -> Self {
        Self::run_by(on_the_machine)
    }

    /// A round none of whose attacks was made yet, its programs run by
    /// `run`.
    const fn run_by(run: Runner) -> Self {
        Self {
            before: std::cell::OnceCell::new(),
            gone: std::cell::RefCell::new(None),
            run,
        }
    }

    /// `claim` asked by `ask`: where it is an attack, once the machine is
    /// back as it was before the round's first -- its failure, naming why,
    /// where it is not, and the attack not made -- and waited for to be
    /// back again after it, so that the round ends with the machine as it
    /// was: what comes after it, a disturbance of `atomos test`'s among
    /// them, meets no unit still on its way back (the cluster's QEMU run of
    /// 2026-12-25: k3s still starting as another member was paused). A
    /// machine not back after the attack is the attack's failure, whatever
    /// it answered -- its own failure kept beside it -- and every attack
    /// after it fails at once, not made, naming the one it was not back
    /// after.
    pub(crate) fn ask(&self, claim: &Claim, ask: impl Fn(&Claim) -> Answer) -> Answer {
        if !claim.attack() {
            return ask(claim);
        }
        if let Some(since) = self.gone.borrow().as_ref() {
            return Answer::Failed(format!(
                "not made: the machine has not been back as it was before the attack round \
                 since {since}"
            ));
        }
        let before = match self.before.get_or_init(|| self.taken()) {
            Ok(before) => before,
            Err(why) => {
                return Answer::Failed(format!(
                    "not made: what ran before the attack round could not be read: {why}"
                ));
            }
        };
        if let Err(why) = self.back(before) {
            *self.gone.borrow_mut() = Some(format!("before {}", claim.id));
            return Answer::Failed(format!(
                "not made: the machine was not back as it was before the attack round within \
                 {} s: {why}",
                BACK_WITHIN.as_secs()
            ));
        }
        let answered = ask(claim);
        match self.back(before) {
            Ok(()) => answered,
            Err(why) => {
                *self.gone.borrow_mut() = Some(claim.id.clone());
                let not_back = format!(
                    "the machine was not back as it was before the attack round within {} s \
                     after the attack: {why}",
                    BACK_WITHIN.as_secs()
                );
                Answer::Failed(match answered {
                    Answer::Failed(own) => format!("{own}; and {not_back}"),
                    _ => not_back,
                })
            }
        }
    }

    /// `ask` as the round asks it: each claim by [`Round::ask`] -- what a
    /// start hands its round.
    pub(crate) fn asking<'a>(
        &'a self,
        ask: impl Fn(&Claim) -> Answer + 'a,
    ) -> impl Fn(&Claim) -> Answer + 'a {
        move |claim| self.ask(claim, &ask)
    }

    /// What runs in the workload now, as systemd says it.
    fn taken(&self) -> Result<Before, String> {
        let listed = self.said(
            &[
                "systemctl",
                "list-units",
                "--all",
                "--type=service",
                "--no-legend",
                "--plain",
            ],
            SAID_WITHIN,
        )?;
        let names: Vec<&str> = listed
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        if names.is_empty() {
            return Ok(Before { units: Vec::new() });
        }
        let mut argv = vec![
            "systemctl",
            "show",
            "--property=Id,Slice,ActiveState,SubState,Transient",
        ];
        argv.extend(names);
        Ok(Before {
            units: running_in_the_workload(&self.said(&argv, SAID_WITHIN)?),
        })
    }

    /// Whether the machine is back as it was `before`: each unit that ran
    /// running again -- started where it is not, `systemctl start`
    /// returning once its job is done, as systemd says it -- and k3s, where
    /// it ran, ready: the machine's own node said ready by its API, which
    /// `kubectl wait` watches.
    fn back(&self, before: &Before) -> Result<(), String> {
        if before.units.is_empty() {
            return Ok(());
        }
        let mut argv = vec!["systemctl", "start"];
        argv.extend(before.units.iter().map(String::as_str));
        self.said(&argv, BACK_WITHIN)
            .map_err(|why| format!("the workload's units did not start again: {why}"))?;
        if before.units.iter().any(|unit| unit == K3S) {
            // Its own node, by the name k3s gives it, the machine's: another
            // member paused or on its way back is no business of this one's.
            // k3s lowers a name's capitals; a machine's name holds none
            // (S-NAME-1, atomos-config's
            // `machine_names_that_cannot_work_are_rejected`), and a hostname
            // of its own is refused.
            let named = self.said(&["uname", "-n"], SAID_WITHIN)?;
            let node = format!("node/{}", named.trim());
            let bound = format!("--timeout={}s", BACK_WITHIN.as_secs());
            self.said(
                &[
                    "/usr/bin/k3s",
                    "kubectl",
                    "wait",
                    "--for=condition=Ready",
                    &node,
                    &bound,
                ],
                BACK_WITHIN,
            )
            .map_err(|why| format!("k3s did not answer ready again: {why}"))?;
        }
        Ok(())
    }

    /// What `argv` printed, where it ended well within `patience`; why not,
    /// where it did not.
    fn said(&self, argv: &[&str], patience: Duration) -> Result<String, String> {
        match (self.run)(argv, patience)? {
            (true, printed) => Ok(printed),
            (false, said) => Err(said.trim().to_owned()),
        }
    }
}

/// The services `shown` -- `systemctl show` of each, `Id`, `Slice`,
/// `ActiveState`, `SubState` and `Transient`, a blank line apart -- says
/// are in the workload's slice or one beneath it and running, starting, or
/// waiting for their restart: each a unit of a file, which a start finds
/// again -- not one made for a while, which is gone once it ends.
pub(crate) fn running_in_the_workload(shown: &str) -> Vec<String> {
    shown
        .split("\n\n")
        .filter_map(|unit| {
            let property = |name: &str| {
                unit.lines()
                    .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
                    .unwrap_or_default()
            };
            let slice = property("Slice");
            let in_the_workload = slice
                .strip_suffix(".slice")
                .is_some_and(|slice| slice == WORKLOAD || slice.starts_with("workload-"));
            let running = matches!(
                property("ActiveState"),
                "active" | "reloading" | "activating" | "refreshing"
            ) || property("SubState").starts_with("auto-restart");
            let kept = property("Transient") != "yes";
            (in_the_workload && running && kept).then(|| property("Id").to_owned())
        })
        .filter(|id| !id.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::time::Duration;

    use super::{BACK_WITHIN, Round, SAID_WITHIN, on_the_machine, running_in_the_workload};
    use crate::answer::Answer;
    use crate::claim::Claim;

    /// How the stand-in answers a program that begins so -- once a claim
    /// was made, where it begins `after:` -- ended well or not, with what it
    /// said.
    type Answered = (&'static str, bool, &'static str);

    /// A program the stand-in was asked to run, with its patience.
    type Asked = (String, Duration);

    thread_local! {
        /// What the stand-in for the machine was asked, and how it answers.
        static ASKED: RefCell<(Vec<Asked>, Vec<Answered>)> =
            const { RefCell::new((Vec::new(), Vec::new())) };
    }

    /// The machine stood in for: `argv` recorded with its patience, and
    /// answered as the answers set for its beginning say -- ended well with
    /// nothing said, where none is set.
    fn stood_in(argv: &[&str], patience: Duration) -> Result<(bool, String), String> {
        ASKED.with_borrow_mut(|(asked, answers)| {
            let run = argv.join(" ");
            let after = asked.iter().any(|(run, _)| run.starts_with(MADE));
            asked.push((run.clone(), patience));
            Ok(answers
                .iter()
                .find(|(begins, _, _)| match begins.strip_prefix("after:") {
                    Some(begins) => after && run.starts_with(begins),
                    None => run.starts_with(begins),
                })
                .map_or((true, String::new()), |(_, worked, said)| {
                    (*worked, (*said).to_owned())
                }))
        })
    }

    /// What the record of the programs run says where a claim was made.
    const MADE: &str = "made ";

    /// How the id of a claim the stand-in fails ends.
    const FAILS: &str = "_fails";

    /// What the machine's name is, as `uname -n` says it.
    const NAMED: Answered = ("uname -n", true, "node2\n");

    /// A round on the stand-in, its programs answered as `answers` says,
    /// and the claims `ids` asked of it in turn, each held but one whose id
    /// ends in [`FAILS`]: what each was answered, the claims asked, and the
    /// programs run, each claim made among them where it was.
    fn asked_of(
        answers: Vec<Answered>,
        ids: &[(&str, &str)],
    ) -> (Vec<Answer>, Vec<String>, Vec<Asked>) {
        ASKED.with_borrow_mut(|asked| *asked = (Vec::new(), answers));
        let round = Round::run_by(stood_in);
        let made = RefCell::new(Vec::new());
        let answered = ids
            .iter()
            .map(|(id, kind)| {
                let claim = Claim {
                    id: (*id).to_owned(),
                    origin: "x:-".to_owned(),
                    live: true,
                    kind: (*kind).to_owned(),
                    fields: vec!["true".to_owned()],
                };
                round.asking(|claim: &Claim| {
                    made.borrow_mut().push(claim.id.clone());
                    ASKED.with_borrow_mut(|(asked, _)| {
                        asked.push((format!("{MADE}{}", claim.id), Duration::ZERO));
                    });
                    if claim.id.ends_with(FAILS) {
                        Answer::Failed("its own failure".to_owned())
                    } else {
                        Answer::Ok(crate::answer::content(""))
                    }
                })(&claim)
            })
            .collect();
        let ran = ASKED.with_borrow_mut(|(asked, _)| std::mem::take(asked));
        (answered, made.into_inner(), ran)
    }

    /// What `systemctl show` says of k3s waiting for its restart and of a
    /// service running, both in the workload.
    const SHOWN: &str = "Id=k3s.service\nSlice=workload.slice\nActiveState=activating\n\
                         SubState=auto-restart\nTransient=no\n\n\
                         Id=web.service\nSlice=workload.slice\nActiveState=active\n\
                         SubState=running\nTransient=no\n";

    #[test]
    fn each_attack_is_made_once_the_workload_and_k3s_are_back() {
        // Requirement: decision 0152, amended 2026-12-25 -- each attack once
        // the machine is back as it was before the round's first. Technique:
        // state transition over the round: what ran read once, before the
        // first attack; each attack then waits for the units started again
        // and for k3s ready; a claim that is no attack is asked as it is.
        // Oracle: systemctl(1)'s start returning once its jobs are done, and
        // kubectl wait's condition.
        let (answered, made, ran) = asked_of(
            vec![
                (
                    "systemctl list-units",
                    true,
                    "k3s.service loaded activating auto-restart k3s\n\
                                               web.service loaded active running web\n",
                ),
                ("systemctl show", true, SHOWN),
                NAMED,
            ],
            &[
                ("system:hostname", "file-exists"),
                ("exhaustion:fork_bomb", "attack"),
                ("layers:lower_layers_serve", "attack"),
            ],
        );
        assert_eq!(
            answered,
            [
                Answer::Ok(crate::answer::content("")),
                Answer::Ok(crate::answer::content("")),
                Answer::Ok(crate::answer::content(""))
            ]
        );
        assert_eq!(
            made,
            [
                "system:hostname",
                "exhaustion:fork_bomb",
                "layers:lower_layers_serve"
            ]
        );
        let read = |run: &str| (run.to_owned(), SAID_WITHIN);
        let back = [
            (
                "systemctl start k3s.service web.service".to_owned(),
                BACK_WITHIN,
            ),
            ("uname -n".to_owned(), SAID_WITHIN),
            (
                "/usr/bin/k3s kubectl wait --for=condition=Ready node/node2 --timeout=240s"
                    .to_owned(),
                BACK_WITHIN,
            ),
        ];
        let made = |id: &str| (format!("{MADE}{id}"), Duration::ZERO);
        // What ran read once; the machine back before each attack and after
        // it; a claim that is no attack made as it is.
        let expected: Vec<Asked> = [
            made("system:hostname"),
            read("systemctl list-units --all --type=service --no-legend --plain"),
            read(
                "systemctl show --property=Id,Slice,ActiveState,SubState,Transient \
                 k3s.service web.service",
            ),
        ]
        .into_iter()
        .chain(back.clone())
        .chain([made("exhaustion:fork_bomb")])
        .chain(back.clone())
        .chain(back.clone())
        .chain([made("layers:lower_layers_serve")])
        .chain(back)
        .collect();
        assert_eq!(ran, expected);
    }

    #[test]
    fn a_machine_not_back_fails_the_attack_unmade_and_an_empty_workload_waits_for_nothing() {
        // Technique: error guessing over each program the round runs:
        // systemd's list unread, a unit that does not start again, k3s not
        // ready, before the attack or after it; and a workload with nothing
        // in it, which nothing is waited for. Oracle: the attack's failure
        // names why, and before it, it is not made.
        let not_made = |answered: &[Answer], why: &str| match answered {
            [Answer::Failed(said)] => assert!(said.contains(why), "{said}"),
            other => panic!("{other:?}"),
        };
        let attack = [("exhaustion:fork_bomb", "attack")];
        let (answered, made, _) =
            asked_of(vec![("systemctl list-units", false, "no bus\n")], &attack);
        not_made(
            &answered,
            "what ran before the attack round could not be read: no bus",
        );
        assert_eq!(made, Vec::<String>::new());
        let listed = (
            "systemctl list-units",
            true,
            "k3s.service loaded\nweb.service loaded\n",
        );
        let (answered, made, _) = asked_of(
            vec![
                listed,
                ("systemctl show", true, SHOWN),
                NAMED,
                ("systemctl start", false, "web failed\n"),
            ],
            &attack,
        );
        not_made(
            &answered,
            "the workload's units did not start again: web failed",
        );
        assert_eq!(made, Vec::<String>::new());
        let (answered, made, _) = asked_of(
            vec![
                listed,
                ("systemctl show", true, SHOWN),
                NAMED,
                ("/usr/bin/k3s", false, "timed out\n"),
            ],
            &attack,
        );
        not_made(
            &answered,
            "within 240 s: k3s did not answer ready again: timed out",
        );
        assert_eq!(made, Vec::<String>::new());
        let web = "Id=web.service\nSlice=workload.slice\nActiveState=active\nSubState=running\n";
        let (answered, _, ran) = asked_of(vec![listed, ("systemctl show", true, web)], &attack);
        assert_eq!(answered, [Answer::Ok(crate::answer::content(""))]);
        assert_eq!(
            ran.last(),
            Some(&("systemctl start web.service".to_owned(), BACK_WITHIN)),
            "no k3s waited for where none ran: {ran:?}"
        );
        for listed in ["", "web.service loaded\n"] {
            let (answered, made, ran) = asked_of(
                vec![
                    ("systemctl list-units", true, listed),
                    ("systemctl show", true, ""),
                ],
                &attack,
            );
            assert_eq!(
                (answered, made),
                (
                    vec![Answer::Ok(crate::answer::content(""))],
                    vec!["exhaustion:fork_bomb".to_owned()]
                )
            );
            assert!(
                ran.iter()
                    .all(|(run, _)| !run.starts_with("systemctl start")),
                "{ran:?}"
            );
        }
    }

    #[test]
    fn an_attack_the_machine_is_not_back_after_fails_and_none_after_it_is_made() {
        // Requirement: decision 0152, amended 2026-12-25 -- a machine that
        // does not come back is that attack's failure, said by name; one
        // that does not come back costs the round one wait. Technique:
        // error guessing, k3s not ready after an attack that failed itself.
        // Oracle: the attack's own failure kept, and the next failing at
        // once with nothing run.
        let listed = (
            "systemctl list-units",
            true,
            "k3s.service loaded\nweb.service loaded\n",
        );
        // Made, and the machine not back after it: the attack's failure,
        // its own kept beside it; and the attack after it not made, at
        // once, with nothing run to wait for the machine again.
        let (answered, made, ran) = asked_of(
            vec![
                listed,
                ("systemctl show", true, SHOWN),
                NAMED,
                ("after:/usr/bin/k3s", false, "timed out\n"),
            ],
            &[
                ("exhaustion:fork_bomb_fails", "attack"),
                ("exhaustion:log_flood", "attack"),
            ],
        );
        assert_eq!(
            answered,
            [
                Answer::Failed(
                    "its own failure; and the machine was not back as it was before the attack \
                     round within 240 s after the attack: k3s did not answer ready again: timed \
                     out"
                    .to_owned()
                ),
                Answer::Failed(
                    "not made: the machine has not been back as it was before the attack round \
                     since exhaustion:fork_bomb_fails"
                        .to_owned()
                )
            ]
        );
        assert_eq!(made, ["exhaustion:fork_bomb_fails"]);
        // One that held, and the machine not back after it: its failure
        // for that alone.
        let (answered, _, _) = asked_of(
            vec![
                listed,
                ("systemctl show", true, SHOWN),
                NAMED,
                ("after:/usr/bin/k3s", false, "timed out\n"),
            ],
            &[("exhaustion:log_flood", "attack")],
        );
        assert_eq!(
            answered,
            [Answer::Failed(
                "the machine was not back as it was before the attack round within 240 s after \
                 the attack: k3s did not answer ready again: timed out"
                    .to_owned()
            )]
        );
        assert!(
            ran.last()
                .is_some_and(|(run, _)| run.starts_with("/usr/bin/k3s kubectl wait")),
            "nothing run after the machine stayed gone: {ran:?}"
        );
    }

    #[test]
    fn on_the_machine_a_program_says_what_it_printed_or_why_it_failed() {
        // Technique: equivalence partitioning over how a program ends: well,
        // with what it printed, or not, with what it complained of. Oracle:
        // echo(1) and cat(1) on a file that is not there.
        assert_eq!(
            on_the_machine(&["echo", "back"], SAID_WITHIN),
            Ok((true, "back\n".to_owned()))
        );
        let failed = on_the_machine(&["cat", "/nonexistent/atomos-attack-round"], SAID_WITHIN);
        assert!(
            matches!(&failed, Ok((false, said)) if said.contains("/nonexistent/atomos-attack-round")),
            "{failed:?}"
        );
    }

    #[test]
    fn the_workload_s_running_units_are_its_own_and_its_slices_waiting_ones_among_them() {
        // Requirement: decision 0152, amended 2026-12-25 -- each attack is
        // made once the machine is back as it was. Technique: equivalence
        // partitioning over the slice (the workload's, one beneath it, the
        // base's, one whose name only begins alike), the state (running,
        // starting, waiting for its restart -- k3s killed by the attack
        // before, the cluster's QEMU run of 2026-12-25 -- stopped, failed)
        // and a unit made for a while, which no start finds again.
        // Oracle: systemd.unit(5), the slice's name its path.
        let shown = "Id=k3s.service\nSlice=workload.slice\nActiveState=activating\n\
                     SubState=auto-restart\n\n\
                     Id=web.service\nSlice=workload.slice\nActiveState=active\nSubState=running\n\n\
                     Id=pod.service\nSlice=workload-pods.slice\nActiveState=activating\n\
                     SubState=start\n\n\
                     Id=old.service\nSlice=workload.slice\nActiveState=deactivating\n\
                     SubState=auto-restart-queued\n\n\
                     Id=done.service\nSlice=workload.slice\nActiveState=inactive\nSubState=dead\n\n\
                     Id=broken.service\nSlice=workload.slice\nActiveState=failed\n\
                     SubState=failed\n\n\
                     Id=journald.service\nSlice=base-storage.slice\nActiveState=active\n\
                     SubState=running\n\n\
                     Id=look.service\nSlice=workloads.slice\nActiveState=active\nSubState=running\n\n\
                     Id=run-u7.service\nSlice=workload.slice\nActiveState=active\nSubState=running\n\
                     Transient=yes\n";
        assert_eq!(
            running_in_the_workload(shown),
            ["k3s.service", "web.service", "pod.service", "old.service"]
        );
        assert_eq!(running_in_the_workload(""), Vec::<String>::new());
    }
}

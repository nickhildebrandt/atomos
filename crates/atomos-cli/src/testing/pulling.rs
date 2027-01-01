// SPDX-License-Identifier: Apache-2.0

//! The backup hub booted beside the machine it pulls (Q-454), pulling it as
//! the test goes on.
//!
//! A hub pulls on its own clock -- once a day, by its timer -- and a
//! machine's claims of its backups ask what the hub holds of the moment
//! they just snapshotted. A test does not wait a day: the hub, a machine of
//! the project booted beside the machine under test with a line to its
//! daemon, is asked its claim that it pulled the machine, which starts its
//! own unit to pull it, again and again while the machine is tested -- an
//! ask at a time, [`PAUSE`] after the last was answered. Nothing stands for
//! the hub: its pull, its receiving account, its holds and its endpoint are
//! the ones it ships with, on its own ZFS.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Error, anyhow};
use atomos_config::expectations::wire::Pulling;
use atomos_config::schema::backup::pulled_claim;

use super::qemu;

/// The pause between the answer to one pull the hub was asked for and the
/// next ask: a few seconds, so that a claim that snapshotted is fetched back
/// within a few pulls, and the hub is never asked faster than it pulls.
pub(super) const PAUSE: Duration = Duration::from_secs(5);

/// How long one ask is waited for: a pull of a test's machine, once the
/// hub's daemon has answered its own claims and reads its line. An ask not
/// answered by then -- the daemon still answering its own claims -- is
/// followed by the next, which its daemon reads after it.
pub(super) const PATIENCE: Duration = Duration::from_secs(30);

/// The lines of the neighbour `name`: one to its daemon where it is `hub`,
/// the hub that pulls the machine under test, which is asked on it to pull.
pub(super) fn lines(hub: Option<&Pulling>, name: &str) -> qemu::Lines {
    qemu::Lines {
        asked: hub.is_some_and(|hub| hub.name == name),
        timekeeping: None,
    }
}

/// The lines of the neighbour `name` of the image `carried` as it starts
/// beside it: to its daemon where it is the hub that pulls the image
/// ([`lines`]), and where it is a member of the image's cluster whose
/// reconnects `measurements` ask for, which are counted on that line.
pub(super) fn lines_of(
    carried: &super::Carried,
    name: &str,
    measurements: &[crate::command_line::arguments::Measurement],
) -> qemu::Lines {
    let mut lines = lines(carried.hub.as_ref(), name);
    lines.asked |= super::disturbing::reconnects_measured(measurements)
        && carried.cluster.iter().any(|member| member == name);
    lines
}

/// The hub that pulls the machine under test, of the neighbours `running`,
/// started in the order `names` names them: its line, and its claim that it
/// pulled the machine -- none where nothing pulls it.
pub(super) fn hub<'a, 'n, L>(
    pulling: Option<&Pulling>,
    names: impl IntoIterator<Item = &'n str>,
    running: &'a mut [L],
) -> Option<Hub<'a, L>> {
    let pulling = pulling?;
    let index = names.into_iter().position(|name| name == pulling.name)?;
    Some(Hub {
        line: running.get_mut(index)?,
        claim: pulled_claim(&pulling.pulled),
        pause: PAUSE,
    })
}

/// The hub's line, the claim it is asked on it, and the pause after each
/// answer.
pub(super) struct Hub<'a, L> {
    line: &'a mut L,
    claim: String,
    pause: Duration,
}

/// What watches what the hub says -- typing its vault's passphrase where it
/// asks for it -- until a test of it is true or a patience is over:
/// everything it said, or why it stopped or halted.
pub(super) type Watch<L> =
    fn(&mut L, &str, Duration, &mut dyn FnMut(&str) -> bool) -> Result<String, Error>;

/// What says a line to the hub's daemon, and what watches it:
/// [`qemu::Running::tell`] and [`qemu::Running::watch`], or a test's.
pub(super) type Line<L> = (fn(&mut L, &str) -> Result<(), Error>, Watch<L>);

/// The line to the daemon of a machine QEMU runs: [`qemu::Running::tell`]
/// and [`qemu::Running::watch`].
pub(super) const LINE: Line<qemu::Running> = (qemu::Running::tell, qemu::Running::watch);

/// Whether `said`, what the hub said since it was asked, answers the ask of
/// `claim`: the claim held, or did not -- why is the hub's own to say.
fn answered(said: &str, claim: &str) -> bool {
    ["ok", "failed"]
        .iter()
        .any(|verdict| said.contains(&format!("TESTD {verdict} {claim} ")))
}

/// `during` run while `hub`, where there is one, is asked on its line to
/// pull the machine, an ask at a time: what `during` came to, and how the
/// asking ended -- an error where the hub stopped or halted. Once `during`
/// has ended -- or panicked -- nothing more is asked, and no answer is
/// waited for.
pub(super) fn meanwhile<L: Send, R>(
    hub: Option<Hub<'_, L>>,
    line: Line<L>,
    during: impl FnOnce() -> R,
) -> (R, Result<(), Error>) {
    let Some(hub) = hub else {
        return (during(), Ok(()));
    };
    let over = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let asking = scope.spawn(|| asking(hub, line, &over));
        let came = {
            let _over = Over(&over);
            during()
        };
        let asked = asking
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        (came, asked)
    })
}

/// [`meanwhile`], for a test that comes to a result: what it came to and how
/// the asking ended, as one ([`together`]).
pub(super) fn pulled<L: Send, T>(
    hub: Option<Hub<'_, L>>,
    line: Line<L>,
    during: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    let (came, asked) = meanwhile(hub, line, during);
    together(came, asked)
}

/// What a test of the machine came to, `came`, and how the asking of the
/// hub that pulls it ended, `asked`, as one: the hub's stop or halt is the
/// run's failure too -- a machine whose hub went away cannot have its
/// backups fetched -- said beside the machine's own, where it has one.
fn together<T>(came: Result<T, Error>, asked: Result<(), Error>) -> Result<T, Error> {
    match (came, asked) {
        (came, Ok(())) => came,
        (Ok(_), Err(hub)) => Err(hub.context("the hub that pulls the machine")),
        (Err(machine), Err(hub)) => Err(anyhow!(
            "{}\nand the hub that pulls the machine: {}",
            atomos_error::said(machine.as_ref()),
            atomos_error::said(hub.as_ref())
        )),
    }
}

/// Sets what it holds once dropped: the test over, however `during` ended.
struct Over<'a>(&'a AtomicBool);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        // Ordering: Release -- pairs with the Acquire load in `is`; the flag publishes no data
        // -- on seeing it the asking thread only stops, and its result returns through `join`.
        self.0.store(true, Ordering::Release);
    }
}

/// `hub` asked its claim on its line, watched until it answers or
/// [`PATIENCE`] is over, and asked again its pause after, until `over` is:
/// what it says watched all along, as a machine under test is -- a
/// passphrase it asks for typed, its stop or halt the end of the asking. A
/// line that cannot be said to yet -- the hub's hypervisor still making its
/// socket -- is said to again after the pause.
fn asking<L>(hub: Hub<'_, L>, (tell, watched): Line<L>, over: &AtomicBool) -> Result<(), Error> {
    let Hub { line, claim, pause } = hub;
    let ask = format!("ask {claim}");
    let waiting_for = format!("an answer to {ask:?}");
    while !is(over) {
        let from = watched(line, &waiting_for, Duration::ZERO, &mut |_| true)?.len();
        if tell(line, &ask).is_ok() {
            let answer = |said: &str| {
                said.get(from..)
                    .is_some_and(|since| answered(since, &claim))
            };
            watched(line, &waiting_for, PATIENCE, &mut |said| {
                is(over) || answer(said)
            })?;
        }
        watched(line, "its next ask", pause, &mut |_| is(over))?;
    }
    Ok(())
}

/// Whether the test is over.
fn is(over: &AtomicBool) -> bool {
    // Ordering: Acquire -- pairs with the Release store in `Over::drop`; the flag publishes no
    // data -- on seeing it the asking only stops.
    over.load(Ordering::Acquire)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use atomos_config::expectations::wire::Pulling;
    use atomos_testkit::timeout::Timeout;

    use super::{Hub, Line, answered, hub, lines, meanwhile, pulled, together};

    fn keeper() -> Pulling {
        Pulling {
            name: "keeper".to_owned(),
            pulled: "files".to_owned(),
        }
    }

    /// A hub's daemon as a test stands for it: what it was told, what it
    /// said -- an answer to each ask where it answers, as the daemon says
    /// one on its console -- how many tells its line refuses first, whether
    /// it halted, and how often it was told and watched, which the test
    /// follows while the asking goes on.
    #[derive(Default)]
    struct Daemon {
        told: Vec<String>,
        said: String,
        answers: bool,
        refuses: usize,
        halted: bool,
        asked: Arc<AtomicUsize>,
        watched: Arc<AtomicUsize>,
    }

    /// The test's daemon's line: told as the daemon is, watched as
    /// [`crate::testing::qemu::Running::watched`] watches -- until the test
    /// is true or the patience over, a halted hub an error.
    const SAID: Line<Daemon> = (
        |daemon, line| {
            if daemon.refuses > 0 {
                daemon.refuses -= 1;
                anyhow::bail!("no line to its daemon yet");
            }
            daemon.told.push(line.to_owned());
            if daemon.answers {
                let claim = line.trim_start_matches("ask ");
                daemon
                    .said
                    .push_str("[  101.97] atomos-testd[915]: TESTD ok ");
                daemon.said.push_str(claim);
                daemon.said.push_str(" [pools.holds:20]\n");
            }
            daemon.asked.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        |daemon, waiting_for, patience, enough| {
            let until = Instant::now() + patience;
            loop {
                daemon.watched.fetch_add(1, Ordering::SeqCst);
                if daemon.halted {
                    anyhow::bail!("keeper halted before {waiting_for}");
                }
                if enough(&daemon.said) || Instant::now() >= until {
                    return Ok(daemon.said.clone());
                }
                std::thread::yield_now();
            }
        },
    );

    /// Waits, within a bound of the tests' own, until `counted` has
    /// counted `times`.
    fn until_counted(counted: &AtomicUsize, times: usize) {
        let until = Instant::now() + Timeout::Answer.duration();
        while counted.load(Ordering::SeqCst) < times {
            assert!(Instant::now() < until, "counted {counted:?}");
            std::thread::yield_now();
        }
    }

    /// The test's hub: `daemon`'s line, asked the pull of `files`, after
    /// `pause`.
    fn on(daemon: &mut Daemon, pause: Duration) -> Hub<'_, Daemon> {
        Hub {
            line: daemon,
            claim: "backup:pulled/files".to_owned(),
            pause,
        }
    }

    #[test]
    fn the_hub_alone_of_the_neighbours_has_a_line_to_its_daemon() {
        // Partition: the hub that pulls the machine, another neighbour, and
        // a machine nothing pulls. Oracle: Q-454 as this module states it --
        // only the hub is asked on a line, and it keeps no time for the world.
        assert!(lines(Some(&keeper()), "keeper").asked);
        assert!(!lines(Some(&keeper()), "router").asked);
        assert!(!lines(None, "keeper").asked);
        assert_eq!(lines(Some(&keeper()), "keeper").timekeeping, None);
    }

    /// Verifies: M5.157, Q-454. Technique: partition. Oracle: specification.
    /// Inputs: a member measured, a member not measured, a neighbour of no
    /// cluster, the hub, and an image nothing pulls.
    ///
    /// A line opens to the daemon of each other member of the image's
    /// cluster only where `atomos test --measure reconnects` asks, and to the
    /// hub's as Q-454 has it whatever is measured.
    #[test]
    fn a_member_of_the_image_s_cluster_has_a_line_to_its_daemon_where_its_reconnects_are_measured()
    {
        use crate::command_line::arguments::Measurement;
        let measured = [Measurement::Reconnects];
        let mut image = crate::testing::tests::wired("", "", Vec::new());
        image.cluster = vec!["node1".to_owned(), "node3".to_owned()];
        let asked = |image: &crate::testing::Carried, name: &str, measurements: &[Measurement]| {
            super::lines_of(image, name, measurements).asked
        };
        assert!(asked(&image, "node3", &measured));
        assert!(!asked(&image, "node3", &[]));
        assert!(!asked(&image, "router", &measured));
        assert!(!asked(&image, "keeper", &measured), "no hub pulls it");
        image.hub = Some(keeper());
        assert!(asked(&image, "keeper", &[]));
        assert!(asked(&image, "node1", &measured));
        assert_eq!(
            super::lines_of(&image, "node1", &measured).timekeeping,
            None
        );
    }

    #[test]
    fn the_hub_is_found_among_the_neighbours_by_its_name_and_asked_its_pull() {
        // Partition: the hub among the neighbours (first, last), not among
        // them, named but not started, and nothing pulling the machine.
        // Oracle: the claim `pulled_claim` names, on the hub's own line.
        let mut running = [10_u8, 20, 30];
        let found =
            hub(Some(&keeper()), ["router", "desk", "keeper"], &mut running).expect("the hub");
        assert_eq!(*found.line, 30);
        assert_eq!(found.claim, "backup:pulled/files");
        assert_eq!(found.pause, super::PAUSE);
        let first = hub(Some(&keeper()), ["keeper"], &mut running).expect("the hub");
        assert_eq!(*first.line, 10);
        assert!(hub(Some(&keeper()), ["router"], &mut running).is_none());
        assert!(hub(None, ["keeper"], &mut running).is_none());
        assert!(hub(Some(&keeper()), ["router", "keeper"], &mut [1_u8]).is_none());
    }

    #[test]
    fn an_answer_is_the_hub_s_verdict_on_its_pull_of_this_machine_and_nothing_else() {
        // Partition of what the daemon says on its console (docs/boot/
        // testd.md, "Asked on its line"): held, failed, a longer id, another
        // machine's pull, another claim, a summary, and the id alone.
        // Oracle: the daemon's line format, `TESTD <verdict> <id> [<origin>]`.
        let claim = "backup:pulled/files";
        assert!(answered(
            "[  101.97] atomos-testd[915]: TESTD ok backup:pulled/files [pools.holds:20]\n",
            claim
        ));
        assert!(answered(
            "TESTD failed backup:pulled/files [pools.holds:20]\tnothing to pull",
            claim
        ));
        assert!(!answered(
            "TESTD ok backup:pulled/files-and-more [pools.holds:20]",
            claim
        ));
        assert!(!answered(
            "TESTD ok backup:pulled/desk [pools.holds:20]",
            claim
        ));
        assert!(!answered("TESTD ok backup:current/files [x]", claim));
        assert!(!answered("TESTD summary 40 answered, 0 failed", claim));
        assert!(!answered("backup:pulled/files", claim));
    }

    #[test]
    fn the_hub_is_asked_again_and_again_while_the_test_goes_on() {
        // State transition: asked while `during` runs, an ask after each
        // answer, and over once `during` ended. Oracle: what the hub was
        // told -- each the ask of its pull -- at least three times while
        // `during` waited for it, `during`'s result handed back, and the
        // asking ended well.
        let asked = Arc::new(AtomicUsize::new(0));
        let mut daemon = Daemon {
            answers: true,
            asked: Arc::clone(&asked),
            ..Daemon::default()
        };
        let (came, ended) = meanwhile(Some(on(&mut daemon, Duration::ZERO)), SAID, || {
            until_counted(&asked, 3);
            "tested"
        });
        assert_eq!(came, "tested");
        ended.expect("the asking ended as the test did");
        assert!(daemon.told.len() >= 3, "{:?}", daemon.told);
        assert!(
            daemon
                .told
                .iter()
                .all(|line| line == "ask backup:pulled/files")
        );
    }

    #[test]
    fn a_test_that_panics_ends_the_asking_and_its_panic_is_what_is_said() {
        // State transition: `during` panics. Oracle: the panic reaches the
        // test -- the asking over, not waited for without end.
        let asked = Arc::new(AtomicUsize::new(0));
        let mut daemon = Daemon {
            answers: true,
            asked: Arc::clone(&asked),
            ..Daemon::default()
        };
        let hub = on(&mut daemon, Duration::ZERO);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            meanwhile(Some(hub), SAID, || {
                until_counted(&asked, 1);
                panic!("a claim the test waits for never came");
            })
        }))
        .expect_err("the panic, said");
        assert_eq!(
            panicked.downcast_ref::<&str>(),
            Some(&"a claim the test waits for never came")
        );
    }

    #[test]
    fn a_hub_s_line_that_panics_is_a_panic_of_the_run_once_the_test_ends() {
        // State transition: the asking panics -- the hub's line broke under
        // it. Oracle: the test goes on to its own end, and the asking's
        // panic is the run's, never a hub that seems to have been asked.
        let watched = Arc::new(AtomicUsize::new(0));
        let mut daemon = Daemon {
            watched: Arc::clone(&watched),
            ..Daemon::default()
        };
        let hub = on(&mut daemon, Duration::ZERO);
        let breaking: Line<Daemon> = (|_, _| panic!("the hub's line broke"), SAID.1);
        let tested = AtomicBool::new(false);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            meanwhile(Some(hub), breaking, || {
                // Watched before its first ask: the ask follows, whenever
                // the test ends.
                until_counted(&watched, 1);
                tested.store(true, Ordering::SeqCst);
                Ok::<_, anyhow::Error>(())
            })
        }))
        .expect_err("the asking's panic, said");
        assert!(tested.load(Ordering::SeqCst));
        assert_eq!(
            panicked.downcast_ref::<&str>(),
            Some(&"the hub's line broke")
        );
    }

    #[test]
    fn where_nothing_pulls_the_machine_nothing_is_asked() {
        // Partition: no hub. Oracle: `during`'s own result, handed back
        // with no line to ask on, and nothing that could have failed.
        let (came, ended) = meanwhile(None::<Hub<'_, Daemon>>, SAID, || 7);
        assert_eq!(came, 7);
        ended.expect("nothing was asked");
    }

    #[test]
    fn an_ask_unanswered_is_given_up_once_the_test_is_over() {
        // Boundary: a hub that never answers, and the module's own pause.
        // Oracle: `meanwhile` returns once `during` ended -- the hub watched
        // again and again while its answer was waited for, the wait and the
        // pause cut short -- having asked once.
        let (asked, watched) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let mut daemon = Daemon {
            asked: Arc::clone(&asked),
            watched: Arc::clone(&watched),
            ..Daemon::default()
        };
        let ((), ended) = meanwhile(Some(on(&mut daemon, super::PAUSE)), SAID, || {
            until_counted(&asked, 1);
            until_counted(&watched, 3);
        });
        ended.expect("the asking ended as the test did");
        assert_eq!(daemon.told, ["ask backup:pulled/files"]);
    }

    #[test]
    fn a_line_that_cannot_be_said_to_yet_is_said_to_again() {
        // State transition: a hub whose hypervisor has not made its line's
        // socket yet, then has. Oracle: the ask told once the line takes it,
        // after the tells it refused.
        let asked = Arc::new(AtomicUsize::new(0));
        let mut daemon = Daemon {
            refuses: 2,
            answers: true,
            asked: Arc::clone(&asked),
            ..Daemon::default()
        };
        let (came, _) = meanwhile(Some(on(&mut daemon, Duration::ZERO)), SAID, || {
            until_counted(&asked, 1);
            "tested"
        });
        assert_eq!(came, "tested");
        assert_eq!(daemon.refuses, 0);
        assert_eq!(
            daemon.told.first().map(String::as_str),
            Some("ask backup:pulled/files")
        );
    }

    #[test]
    fn a_hub_is_watched_while_its_line_is_not_up_so_that_its_passphrase_is_typed() {
        // State transition: a hub that waits at its vault's passphrase
        // prompt, its line not taking an ask. Oracle: its console watched
        // again and again all the same -- where
        // `qemu::Running::watched` types a passphrase it is asked for --
        // and nothing told.
        let watched = Arc::new(AtomicUsize::new(0));
        let mut daemon = Daemon {
            refuses: usize::MAX,
            watched: Arc::clone(&watched),
            ..Daemon::default()
        };
        let ((), ended) = meanwhile(Some(on(&mut daemon, Duration::ZERO)), SAID, || {
            until_counted(&watched, 3);
        });
        ended.expect("the asking ended as the test did");
        assert!(daemon.told.is_empty(), "{:?}", daemon.told);
    }

    #[test]
    fn a_hub_that_halted_ends_the_asking_and_is_said_with_the_run() {
        // State transition: the hub halts (a failed unit's
        // `FailureAction=halt`). Oracle: the asking ends with the hub's
        // halt, `during` goes on to its own end, and the two are said as one
        // -- the machine's own failure first where it has one.
        let watched = Arc::new(AtomicUsize::new(0));
        let mut daemon = Daemon {
            halted: true,
            answers: true,
            watched: Arc::clone(&watched),
            ..Daemon::default()
        };
        let halted = pulled(Some(on(&mut daemon, Duration::ZERO)), SAID, || {
            until_counted(&watched, 1);
            Ok("tested")
        })
        .expect_err("a run whose hub halted fails");
        assert!(daemon.told.is_empty(), "{:?}", daemon.told);
        assert_eq!(
            atomos_error::said(halted.as_ref()),
            "the hub that pulls the machine: keeper halted before an answer to \"ask \
             backup:pulled/files\""
        );
        // Each said with the causes under it.
        assert_eq!(
            together(
                Err::<(), _>(anyhow::anyhow!("no answer in 30 s").context("files did not answer")),
                Err(anyhow::anyhow!("power off").context("keeper halted"))
            )
            .expect_err("both")
            .to_string(),
            "files did not answer: no answer in 30 s\nand the hub that pulls the machine: \
             keeper halted: power off"
        );
        assert_eq!(together(Ok(7), Ok(())).expect("held"), 7);
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What the checks of the units around the ingress program ask of the
//! machine (decision 0086): an interface's index and its port's, a script
//! of a claim's run, what each network's Kea runs and holds, a network's
//! statement, what the boot's assessment said, when a unit became active,
//! what a device upholds, a card taken off its bus and found again, and the
//! processes of atomos's units -- and how the checks that wait pace
//! themselves, and how what systemd says of a unit's job and of a device's
//! upheld units is read.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use atomos_peer::unit::Placement;

/// A network's Kea, as it runs now.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Kea {
    /// The run of its unit: systemd's invocation, new at every start.
    pub(crate) invocation: String,
    /// When that start began, in the machine's monotonic microseconds:
    /// before what runs ahead of Kea's own program.
    pub(crate) started: u64,
    /// The indices of the interfaces its packet sockets are bound to.
    pub(crate) sockets: BTreeSet<u32>,
    /// Whether systemd holds a job of its unit: a stop, a start or a
    /// restart queued, which a transaction that moves it out of the start
    /// it runs in queues as it is made -- the restart of a unit it is bound
    /// to queues a restart of it at once (systemd.unit(5), `BindsTo=`).
    pub(crate) job: bool,
}

/// A process of one of the machine's own units of atomos's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Process {
    /// Its unit.
    pub(crate) unit: String,
    /// Its identifier.
    pub(crate) pid: u32,
    /// Whether it holds a right to the `bpf` call -- `CAP_BPF`, or
    /// `CAP_SYS_ADMIN`, which permits it too -- in its permitted or its
    /// effective set, in the machine's user namespace, where the call asks
    /// for it.
    pub(crate) bpf: bool,
}

/// What the checks ask of the machine, or a test's stand-in.
pub(crate) trait Units {
    /// The kernel's index of `interface`: none where it has none.
    fn index(&mut self, interface: &str) -> Option<u32>;

    /// The index of the port of `interface` -- its own, or the one a VLAN's
    /// is on: none where the kernel has no `interface`.
    fn port(&mut self, interface: &str) -> Option<u32>;

    /// `script` run, by `sh -c` as root: a claim's.
    ///
    /// # Errors
    ///
    /// Why it did not run, or failed.
    fn run(&mut self, script: &str) -> Result<(), String>;

    /// Each network's Kea that runs now, by its network.
    ///
    /// # Errors
    ///
    /// Why they were not seen.
    fn keas(&mut self) -> Result<BTreeMap<String, Kea>, String>;

    /// The statement of the network of `interface` that the program
    /// protects it: none where there is none.
    ///
    /// # Errors
    ///
    /// Why it was not read.
    fn statement(&mut self, interface: &str) -> Result<Option<String>, String>;

    /// What the boot's assessment said critically, a message each.
    ///
    /// # Errors
    ///
    /// Why the journal was not read.
    fn said(&mut self) -> Result<Vec<String>, String>;

    /// When `unit` last became active, in the machine's monotonic
    /// microseconds: none where it is not active.
    ///
    /// # Errors
    ///
    /// Why it was not asked.
    fn active_since(&mut self, unit: &str) -> Result<Option<u64>, String>;

    /// The units systemd's device of `interface` upholds (`Upholds=`,
    /// systemd.unit(5)) -- which it starts whenever it finds them stopped
    /// while the device is there -- once systemd has the device: none
    /// while it has it not.
    ///
    /// # Errors
    ///
    /// Why it was not asked.
    fn upheld(&mut self, interface: &str) -> Result<Option<BTreeSet<String>>, String>;

    /// The card the port of `interface` is on taken off its bus.
    ///
    /// # Errors
    ///
    /// Why it was not: the port is no card's, or the kernel refused.
    fn unplug(&mut self, interface: &str) -> Result<(), String>;

    /// The buses looked through again, a card taken off found again.
    ///
    /// # Errors
    ///
    /// Why they were not.
    fn rescan(&mut self) -> Result<(), String>;

    /// The processes of the machine's own units of atomos's: none of the
    /// test's, which run in its slice ([`machine_s_unit`]) -- the daemon's
    /// among them.
    ///
    /// # Errors
    ///
    /// Why they were not seen.
    fn processes(&mut self) -> Result<Vec<Process>, String>;
}

/// The unit of the machine's own a process runs in, as the one reader of
/// its control group places it (`atomos_peer::unit::holder`, decision 0216
/// amended 2026-12-22): a service of atomos's that holds the process --
/// its own group, or one below it the unit made --, outside the test's own
/// slice ([`atomos_test_world::TEST_SLICE`]). None for a process of any
/// other unit, a person's manager's among them whatever its own unit is
/// called, and none for one of the test's, whatever its unit is called --
/// placed apart by where it runs, which no unit of the image's is, never
/// by its name.
pub(crate) fn machine_s_unit(placement: &Placement) -> Option<&str> {
    let unit = placement.unit.as_str();
    let atomos_s = unit.starts_with("atomos") && unit.ends_with(".service");
    let test_s = placement
        .slices
        .iter()
        .any(|slice| slice == atomos_test_world::TEST_SLICE);
    (atomos_s && !test_s).then_some(unit)
}

/// Whether systemd holds a job of a unit, from the properties
/// `systemctl show -p Job` said of it: `Job=` and the job's number while
/// there is one, the property left out, or said empty or `0`, while there
/// is none (systemctl(1): a struct property with no job is printed only by
/// `--all`, and then as `0`).
pub(crate) fn queued(shown: &BTreeMap<String, String>) -> bool {
    shown
        .get("Job")
        .is_some_and(|job| !job.is_empty() && job != "0")
}

/// The units a device unit upholds, from the properties
/// `systemctl show -p ActiveState -p Upholds` said of it: none while it is
/// not active -- systemd has not the device, and upholds nothing for it --,
/// else each unit `Upholds=` names, separated by spaces (systemd.unit(5)),
/// none where it names none.
pub(crate) fn upholding(shown: &BTreeMap<String, String>) -> Option<BTreeSet<String>> {
    (shown.get("ActiveState").map(String::as_str) == Some("active")).then(|| {
        shown.get("Upholds").map_or_else(BTreeSet::new, |units| {
            units.split_whitespace().map(str::to_owned).collect()
        })
    })
}

/// How a check paces itself: how often it looks, how long it watches what
/// must not happen, and how long it waits for what must.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pace {
    /// How often it looks.
    pub(crate) look: Duration,
    /// How long it watches.
    pub(crate) held: Duration,
    /// How long it waits.
    pub(crate) patience: Duration,
}

/// The machine's: a look every tenth of a second, three seconds watched --
/// Kea opens its sockets within the first of its start -- and a minute
/// waited, an emulated processor's start of a unit and a card's coming back
/// among it.
pub(crate) const PACE: Pace = Pace {
    look: Duration::from_millis(100),
    held: Duration::from_secs(3),
    patience: Duration::from_mins(1),
};

/// What `look` comes to within `pace.patience`, looked at every
/// `pace.look`: the first answer `look` gives, or why the last look gave
/// none.
///
/// # Errors
///
/// What the last look said, where none answered in time.
pub(crate) fn within<T>(
    pace: &Pace,
    mut look: impl FnMut() -> Result<Option<T>, String>,
) -> Result<T, String> {
    let started = std::time::Instant::now();
    loop {
        match look() {
            Ok(Some(answer)) => return Ok(answer),
            Err(why) => return Err(why),
            Ok(None) if started.elapsed() >= pace.patience => {
                return Err(format!("not within {} s", pace.patience.as_secs()));
            }
            Ok(None) => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/polls.tsv): a poll of the units' state `look` reads; the event would be \
                              systemd's PropertiesChanged signal of the unit on the system bus, \
                              where `look` reads a unit's start (a socket a Kea opens has none)"
                )]
                std::thread::sleep(pace.look);
            }
        }
    }
}

/// The Kea of `network` now: none where it does not run.
///
/// # Errors
///
/// Why it was not seen.
pub(crate) fn kea_of(units: &mut dyn Units, network: &str) -> Result<Option<Kea>, String> {
    Ok(units.keas()?.remove(network))
}

/// That every Kea of `before` but those of `left` runs still in the start
/// it ran in then: a network's DHCP never stopped by another's.
///
/// # Errors
///
/// The first that does not, or why they were not seen.
pub(crate) fn undisturbed(
    units: &mut dyn Units,
    before: &BTreeMap<String, Kea>,
    left: &[&str],
) -> Result<(), String> {
    let now = units.keas()?;
    for (network, kea) in before {
        if left.contains(&network.as_str()) {
            continue;
        }
        match now.get(network) {
            Some(running) if running.invocation == kea.invocation => {}
            Some(_) => {
                return Err(format!(
                    "the Kea of {network} was started again: another network's stopped it"
                ));
            }
            None => {
                return Err(format!(
                    "the Kea of {network} stopped: another network's stopped it"
                ));
            }
        }
    }
    Ok(())
}

/// A check's answer: held where it came to nothing wrong, else failed,
/// saying why.
pub(crate) fn answered(checked: Result<(), String>) -> crate::answer::Answer {
    match checked {
        Ok(()) => crate::answer::Answer::Ok,
        Err(why) => crate::answer::Answer::Failed(why),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{Units, answered, kea_of, machine_s_unit, queued, undisturbed, upholding, within};
    use crate::answer::Answer;
    use stand::{AT_ONCE, Looks, Machine, PATIENT};

    pub(crate) mod stand {
        //! A stand-in for the machine, shared by the checks' tests: what it is
        //! asked, and what it says it sees, a look at a time -- the last for
        //! good.

        use std::collections::{BTreeMap, BTreeSet, VecDeque};
        use std::time::Duration;

        use crate::ingress::units::{Kea, Pace, Process, Units};

        /// Looks that end at once: what is not so at the first look fails.
        pub(crate) const AT_ONCE: Pace = Pace {
            look: Duration::ZERO,
            held: Duration::ZERO,
            patience: Duration::ZERO,
        };

        /// Looks one after another, for as long as something answering is
        /// given.
        pub(crate) const PATIENT: Pace = Pace {
            patience: atomos_testkit::timeout::Timeout::Answer.duration(),
            ..AT_ONCE
        };

        /// Patient, and watching long enough to look more than once.
        pub(crate) const WATCHING: Pace = Pace {
            held: Duration::from_millis(50),
            ..PATIENT
        };

        /// What a stand-in says, a look at a time: the front popped while more
        /// than one is left, the last kept.
        #[derive(Debug, Clone)]
        pub(crate) struct Looks<T>(pub(crate) VecDeque<T>);

        impl<T> Default for Looks<T> {
            fn default() -> Self {
                Self(VecDeque::new())
            }
        }

        impl<T: Clone> Looks<T> {
            /// Looks of `each`, in order.
            pub(crate) fn of(each: impl IntoIterator<Item = T>) -> Self {
                Self(each.into_iter().collect())
            }

            /// The next look: none where none is given.
            pub(crate) fn next(&mut self) -> Option<T> {
                if self.0.len() > 1 {
                    self.0.pop_front()
                } else {
                    self.0.front().cloned()
                }
            }
        }

        /// The stand-in.
        #[derive(Debug, Default)]
        pub(crate) struct Machine {
            /// What it was asked to run or do, in order.
            pub(crate) asked: Vec<String>,
            /// The script, or the act, it refuses.
            pub(crate) refusing: Option<&'static str>,
            /// The interfaces' indices, a look at a time.
            pub(crate) indices: BTreeMap<String, Looks<Option<u32>>>,
            /// The ports' indices, by interface.
            pub(crate) ports: BTreeMap<String, u32>,
            /// Each network's Kea, a look at a time.
            pub(crate) keas: Looks<Result<BTreeMap<String, Kea>, String>>,
            /// The statements, by interface.
            pub(crate) statements: BTreeMap<String, Result<Option<String>, String>>,
            /// What the boot's assessment said.
            pub(crate) said: Option<Result<Vec<String>, String>>,
            /// When each unit became active.
            pub(crate) active: BTreeMap<String, Result<Option<u64>, String>>,
            /// What each interface's device upholds, by interface: none,
            /// systemd not having the device, where the stand-in says nothing.
            pub(crate) upheld: BTreeMap<String, Result<Option<BTreeSet<String>>, String>>,
            /// The processes of the machine's own units of atomos's.
            pub(crate) processes: Option<Result<Vec<Process>, String>>,
        }

        impl Units for Machine {
            fn index(&mut self, interface: &str) -> Option<u32> {
                self.indices
                    .get_mut(interface)
                    .and_then(Looks::next)
                    .flatten()
            }

            fn port(&mut self, interface: &str) -> Option<u32> {
                self.ports.get(interface).copied()
            }

            fn run(&mut self, script: &str) -> Result<(), String> {
                self.asked.push(script.to_owned());
                if self.refusing == Some(script) {
                    return Err(format!("{script} refused"));
                }
                Ok(())
            }

            fn keas(&mut self) -> Result<BTreeMap<String, Kea>, String> {
                self.keas
                    .next()
                    .unwrap_or_else(|| Err("Kea is not looked at".to_owned()))
            }

            fn statement(&mut self, interface: &str) -> Result<Option<String>, String> {
                self.statements.get(interface).cloned().unwrap_or(Ok(None))
            }

            fn said(&mut self) -> Result<Vec<String>, String> {
                self.said.clone().unwrap_or_else(|| Ok(Vec::new()))
            }

            fn active_since(&mut self, unit: &str) -> Result<Option<u64>, String> {
                self.active.get(unit).cloned().unwrap_or(Ok(None))
            }

            fn upheld(&mut self, interface: &str) -> Result<Option<BTreeSet<String>>, String> {
                self.upheld.get(interface).cloned().unwrap_or(Ok(None))
            }

            fn unplug(&mut self, interface: &str) -> Result<(), String> {
                self.run(&format!("unplug {interface}"))
            }

            fn rescan(&mut self) -> Result<(), String> {
                self.run("rescan")
            }

            fn processes(&mut self) -> Result<Vec<Process>, String> {
                self.processes.clone().unwrap_or_else(|| Ok(Vec::new()))
            }
        }

        /// The Keas of a look: each network's, by its name.
        pub(crate) fn running(keas: &[(&str, Kea)]) -> BTreeMap<String, Kea> {
            keas.iter()
                .map(|(network, kea)| ((*network).to_owned(), kea.clone()))
                .collect()
        }

        /// Kea in its run `invocation`, begun at `started`, with sockets on
        /// `sockets`.
        pub(crate) fn kea(invocation: &str, started: u64, sockets: &[u32]) -> Kea {
            Kea {
                invocation: invocation.to_owned(),
                started,
                sockets: sockets.iter().copied().collect(),
                job: false,
            }
        }
    }

    #[test]
    fn another_network_s_kea_is_undisturbed_only_in_the_start_it_ran_in() {
        use stand::{kea, running};
        let before = running(&[("lan", kea("a", 1, &[3])), ("guests", kea("b", 1, &[5]))]);
        let mut machine = Machine {
            keas: Looks::of([
                Ok(running(&[("guests", kea("b", 1, &[5]))])),
                Ok(running(&[("lan", kea("c", 2, &[3]))])),
                Ok(BTreeMap::new()),
                Err("unseen".to_owned()),
            ]),
            ..Machine::default()
        };
        assert_eq!(undisturbed(&mut machine, &before, &["lan"]), Ok(()));
        assert_eq!(
            undisturbed(&mut machine, &before, &["guests"]),
            Err("the Kea of lan was started again: another network's stopped it".to_owned())
        );
        assert_eq!(
            undisturbed(&mut machine, &before, &[]),
            Err("the Kea of guests stopped: another network's stopped it".to_owned())
        );
        assert_eq!(kea_of(&mut machine, "lan"), Err("unseen".to_owned()));
    }

    #[test]
    fn a_check_that_came_to_nothing_wrong_holds_and_one_that_did_says_why() {
        assert_eq!(answered(Ok(())), Answer::Ok);
        assert_eq!(
            answered(Err("why".to_owned())),
            Answer::Failed("why".to_owned())
        );
    }

    #[test]
    fn what_comes_within_its_time_is_taken_and_what_does_not_is_said() {
        let mut looks = vec![Ok(None), Ok(Some(3))].into_iter();
        assert_eq!(within(&PATIENT, || looks.next().unwrap_or(Ok(None))), Ok(3));
        assert_eq!(
            within::<u8>(&AT_ONCE, || Ok(None)),
            Err("not within 0 s".to_owned())
        );
        assert_eq!(
            within::<u8>(&PATIENT, || Err("unseen".to_owned())),
            Err("unseen".to_owned())
        );
    }

    #[test]
    fn a_look_is_the_front_while_more_are_left_and_the_last_for_good() {
        let mut looks = Looks::of([1, 2]);
        assert_eq!(looks.next(), Some(1));
        assert_eq!(looks.next(), Some(2));
        assert_eq!(looks.next(), Some(2));
        assert_eq!(Looks::<u8>::default().next(), None);
        let mut machine = Machine::default();
        assert_eq!(machine.index("lan"), None);
        assert_eq!(machine.port("lan"), None);
        assert!(machine.keas().is_err());
        assert_eq!(machine.statement("lan"), Ok(None));
        assert_eq!(machine.said(), Ok(Vec::new()));
        assert_eq!(machine.active_since("x.service"), Ok(None));
        assert_eq!(machine.processes(), Ok(Vec::new()));
        assert_eq!(machine.rescan(), Ok(()));
        machine.refusing = Some("rescan");
        assert_eq!(machine.rescan(), Err("rescan refused".to_owned()));
    }

    /// The unit of the machine's own that a process whose group file
    /// says `text` runs in, as the daemon places it.
    fn of(text: &str) -> Option<String> {
        let placement = atomos_peer::unit::group(text).ok()?.holder()?;
        machine_s_unit(&placement).map(str::to_owned)
    }

    // Requirement: the daemon counts each process of the machine's own to
    // the atomos unit that holds it, and none of the test's (decision 0086,
    // decision 0216 amended 2026-12-22). Technique: equivalence classes of
    // systemd's group layout (systemd.unit(5), "Slice=", "Delegate=");
    // oracle: the unit whose group, or a group below it, holds the process.
    #[test]
    fn a_process_is_the_machine_s_by_its_unit_and_the_test_s_by_its_slice() {
        assert_eq!(
            of("0::/system.slice/atomos-ingress-clients.service\n").as_deref(),
            Some("atomos-ingress-clients.service")
        );
        assert_eq!(
            of("1:name=x:/\n0::/system.slice/system-atomos\\x2dkea.slice/atomos-kea@lan.service\n")
                .as_deref(),
            Some("atomos-kea@lan.service")
        );
        // A group a unit made below its own is that unit's.
        assert_eq!(
            of("0::/system.slice/atomos-a.service/payload\n").as_deref(),
            Some("atomos-a.service")
        );
        // A person's unit of an atomos name is their manager's, never the
        // machine's.
        assert_eq!(
            of("0::/user.slice/user-0.slice/user@0.service/app.slice/atomos-a.service\n"),
            None
        );
        // The test's own, by where they run: whatever their unit is called.
        for unit in [
            "atomos-testd.service",
            "atomos-test-radios.service",
            "atomos-x.service",
        ] {
            assert_eq!(
                of(&format!(
                    "0::/atomos.slice/{}/{unit}\n",
                    atomos_test_world::TEST_SLICE
                )),
                None,
                "{unit}"
            );
        }
        // Another's unit, a scope, a slice of its own and no unified line.
        assert_eq!(of("0::/system.slice/unbound.service\n"), None);
        assert_eq!(of("0::/user.slice/user-0.slice/session-1.scope\n"), None);
        assert_eq!(of("0::/atomos.slice\n"), None);
        assert_eq!(of("1:name=x:/system.slice/atomos-a.service\n"), None);
    }

    /// The properties `systemctl show` said, a `name=value` line each.
    fn shown(lines: &[&str]) -> BTreeMap<String, String> {
        lines
            .iter()
            .filter_map(|line| line.split_once('='))
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect()
    }

    /// Verifies: REQ-TEST-877. Technique: partition. Oracle: systemctl(1),
    /// a unit's `Job` printed with its number while systemd holds one, left
    /// out without `--all` and `0` with it while it holds none.
    #[test]
    fn a_unit_s_job_is_queued_only_where_systemd_says_its_number() {
        for (said, held) in [
            (&["Job=1234"][..], true),
            (&["Job=7", "MainPID=12"][..], true),
            (&[][..], false),
            (&["MainPID=12"][..], false),
            (&["Job="][..], false),
            (&["Job=0"][..], false),
        ] {
            assert_eq!(queued(&shown(said)), held, "{said:?}");
        }
    }

    /// Verifies: REQ-TEST-878. Technique: partition. Oracle: systemd.unit(5),
    /// `Upholds=` a space-separated list of units, and a device unit
    /// `active` only while systemd has the device.
    #[test]
    fn a_device_upholds_what_it_names_only_while_systemd_has_it() {
        let set = |units: &[&str]| -> BTreeSet<String> {
            units.iter().map(|unit| (*unit).to_owned()).collect()
        };
        for (said, upheld) in [
            (
                &["ActiveState=active", "Upholds=atomos-ingress@lan.service"][..],
                Some(set(&["atomos-ingress@lan.service"])),
            ),
            (
                &["ActiveState=active", "Upholds=a.service  b.service"][..],
                Some(set(&["a.service", "b.service"])),
            ),
            (&["ActiveState=active", "Upholds="][..], Some(set(&[]))),
            (&["ActiveState=active"][..], Some(set(&[]))),
            (&["ActiveState=inactive", "Upholds=a.service"][..], None),
            (&["ActiveState=activating", "Upholds=a.service"][..], None),
            (&["Upholds=a.service"][..], None),
        ] {
            assert_eq!(upholding(&shown(said)), upheld, "{said:?}");
        }
    }
}

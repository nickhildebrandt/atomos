// SPDX-License-Identifier: Apache-2.0

//! Emergency and rescue mode, as atomos says them: what systemd's two
//! modes run in place of `systemd-sulogin-shell`, whose words invite a
//! login that no console has (D-20261226-1715) and whose `sulogin` opens
//! none -- `atomos-init emergency` and `atomos-init rescue`, over
//! `emergency.service` and `rescue.service` by a drop-in of every image's.
//!
//! What a person at the screen and at any console the kernel writes its
//! messages to reads there ([`consoles`]), and nothing else:
//!
//! - the version that runs, in the one form `atomos-init` says it in at a
//!   start ([`atomos_boot_disk::slot::version_said`]);
//! - what failed -- the units systemd holds failed, by their descriptions
//!   -- and, in emergency mode, the one step a person can take, in the one
//!   sentence of a boot that cannot start ([`crate::boot::cannot_start`]):
//!   the boot menu's version before or its atomos Setup, or the
//!   installation medium ([`NextStep::Menu`], atomos Setup's start
//!   [`NextStep::Medium`]); or, on a version on trial, whose unit restarts
//!   the machine as it ends (decision 0067), that the machine starts again
//!   by itself within the unit's time and what a person may do sooner
//!   ([`NextStep::VersionBefore`], [`again`]); in rescue mode, which only a
//!   request starts, and where no unit failed, that the mode was asked for,
//!   with the trial's step where there is one;
//! - and what the machine does: no login and no shell there; off trial, it
//!   waits, and Enter tries its start again, as `systemd-sulogin-shell`
//!   tries it -- the target the start started isolated ([`target`]).
//!
//! Each is a pure function here; the program asks the manager, reads the
//! files and waits for Enter.

use std::ffi::OsStr;

use atomos_boot_disk::boot::SETUP_TARGET;
use atomos_boot_disk::slot::RESCUE_UNITS;
use atomos_terminal_text::Foreign;

use crate::boot::{Again, Cause, NextStep, cannot_start, minutes};

/// One of systemd's two modes of a start that cannot go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Emergency mode: what a failed `local-fs.target` or `sysinit.target`
    /// starts, the machine's own file systems not all there.
    Emergency,
    /// Rescue mode: the machine's file systems mounted, its services not
    /// started.
    Rescue,
}

impl Mode {
    /// Both, in the order of [`RESCUE_UNITS`].
    pub const ALL: [Self; 2] = [Self::Emergency, Self::Rescue];

    /// The word `atomos-init` is asked by, which is the mode's name as
    /// systemd says it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Emergency => "emergency",
            Self::Rescue => "rescue",
        }
    }

    /// The unit systemd runs it in, one of [`RESCUE_UNITS`].
    #[must_use]
    pub const fn unit(self) -> &'static str {
        match self {
            Self::Emergency => RESCUE_UNITS[0],
            Self::Rescue => RESCUE_UNITS[1],
        }
    }

    /// The mode `word` asks for, where it is one's.
    #[must_use]
    pub fn named(word: &OsStr) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| word == mode.word())
    }
}

/// Where the kernel lists the consoles it writes its messages to: the
/// `console=` of its line, the screen's virtual terminal `tty0` where it
/// names none.
pub const KERNEL_CONSOLES: &str = "/sys/class/tty/console/active";

/// Where each of [`consoles`] is, by its name.
pub const DEVICES: &str = "/dev";

/// The screen's virtual terminal, the one in front: said to on every
/// machine, whatever the kernel's line names -- a person in front of a
/// screen reads it there. Every shipped image's kernel lists it already, by
/// its own line or by none; a test image's line names the serial line alone
/// (`atomos_test_image::fitting::Fitting::Console`).
pub const SCREEN: &str = "tty0";

/// The devices, by their names below [`DEVICES`], that are said to: the
/// [`SCREEN`] and each console the kernel lists in `active`,
/// [`KERNEL_CONSOLES`]'s text, once each, a name that is not a device's
/// alone, of letters and digits, passed over. Where the list is not read
/// or names none, the kernel's console, `console`, which systemd gives the
/// mode's unit, beside the screen.
#[must_use]
pub fn consoles(active: Option<&str>) -> Vec<String> {
    let listed: Vec<&str> = active
        .unwrap_or_default()
        .split_whitespace()
        .filter(|name| name.bytes().all(|byte| byte.is_ascii_alphanumeric()))
        .collect();
    let mut named = vec![SCREEN.to_owned()];
    for name in &listed {
        if !named.iter().any(|known| known == name) {
            named.push((*name).to_owned());
        }
    }
    if listed.is_empty() {
        named.push("console".to_owned());
    }
    named
}

/// What a boot that stops in emergency mode was doing, as
/// [`cannot_start`] says it.
pub const STARTING: &str = "starting the system";

/// The target the machine's start is tried again by off atomos Setup's
/// start: what a start starts.
pub const DEFAULT_TARGET: &str = "default.target";

/// The target the machine's start is tried again by: what the kernel's line
/// started -- atomos Setup's target where it asks for Setup (`setup`,
/// [`atomos_boot_disk::boot::asks_for_setup`]), which `default.target` is not, else the
/// default target, as `systemd-sulogin-shell` tries it.
#[must_use]
pub const fn target(setup: bool) -> &'static str {
    if setup { SETUP_TARGET } else { DEFAULT_TARGET }
}

/// Whether the manager's `SuccessAction=` of the mode's unit, `action`,
/// starts the machine again once the unit ends: what a version on trial
/// is given (decision 0067).
#[must_use]
pub fn restarts(action: &str) -> bool {
    matches!(action, "reboot" | "reboot-force" | "reboot-immediate")
}

/// What a person may do in either mode to have a version on trial start
/// the machine again sooner.
pub const SOONER: &str = "pressing Enter starts it again sooner";

/// When the mode's unit on a version on trial starts the machine again: by
/// itself within the unit's `RuntimeMaxSec=` (`runtime`, as the manager
/// holds it, the time the unit was started with, which this says at once),
/// Enter sooner; where it has none, when Enter is pressed.
#[must_use]
pub fn again(runtime: Option<std::time::Duration>) -> Again {
    match runtime {
        Some(runtime) => Again {
            when: format!("within {}", minutes(runtime)),
            sooner: Some(SOONER.to_owned()),
        },
        None => Again {
            when: "when Enter is pressed".to_owned(),
            sooner: None,
        },
    }
}

/// The manager's `RuntimeMaxUSec`, `microseconds`, as a time the unit
/// ends by: none where it is infinite (`u64::MAX`) or nought.
#[must_use]
pub fn runtime(microseconds: u64) -> Option<std::time::Duration> {
    (microseconds != 0 && microseconds != u64::MAX)
        .then(|| std::time::Duration::from_micros(microseconds))
}

/// What is said in `mode`: `version`, the line of the version that runs
/// ([`atomos_boot_disk::slot::version_said`], either), what `failed` -- the units'
/// descriptions, or why the manager could not be asked -- and what the
/// machine does, on a version on trial (`trial`, when it starts again) or
/// where it waits. A line each, every one ended, what it does the last;
/// one step in all.
///
/// Emergency mode is what a start that failed enters: what failed is said
/// in the one sentence of a boot that cannot start, with the step a person
/// can take -- the boot menu's, or, where it is atomos Setup's start that
/// failed (`setup`), Setup's own, or, on trial, that the machine starts
/// again by itself and what a person may do sooner ([`NextStep::after`]).
/// Where no unit failed, and in rescue mode, which only a request starts,
/// the mode was asked for, and what failed is said beside it, with the
/// trial's step where there is one. Off trial the last line says that the
/// machine waits and what Enter does.
#[must_use]
pub fn said(
    mode: Mode,
    version: &str,
    failed: Result<&[String], &str>,
    trial: Option<&Again>,
    setup: bool,
) -> String {
    let because = match failed {
        Ok(units) => units
            .split_last()
            .map(|(last, rest)| format!("{} failed", listed(rest, last))),
        Err(why) => Some(format!("which units failed is not known: {why}")),
    };
    let what = match (mode, because) {
        (Mode::Emergency, Some(because)) => cannot_start(
            STARTING,
            &because,
            &NextStep::after(setup, trial.cloned(), Cause::Version),
        ),
        (_, because) => format!(
            "atomos-init: {} mode was asked for, and {}{}",
            mode.word(),
            because.as_deref().unwrap_or("no unit failed"),
            trial.map_or_default(|again| format!("; {}", again.said()))
        ),
    };
    let does = if trial.is_some() {
        NO_LOGIN
    } else {
        "there is no login and no shell here; the machine waits, and Enter tries its start again"
    };
    format!(
        "{version}{what}\natomos-init: {} mode: {does}\n",
        mode.word()
    )
}

/// What either mode's last line says first: no console has a login.
const NO_LOGIN: &str = "there is no login and no shell here";

/// What is said once Enter is pressed, where the mode's unit restarts the
/// machine as it ends ([`restarts`]).
pub const RESTARTING: &str = "atomos-init: Enter: the machine starts again\n";

/// What is said once Enter is pressed where the machine waits: before the
/// manager is asked, which stops the mode's unit as it does it.
pub const TRYING_AGAIN: &str = "atomos-init: Enter: the machine's start is tried again\n";

/// What is said where the manager did not try the start again, and `why`.
#[must_use]
pub fn not_tried_again(why: &str) -> String {
    format!("atomos-init: the machine's start could not be tried again: {why}; Enter asks again\n")
}

/// What is said where the terminal's keys that signal could not be
/// blocked, and `why`: first, as a key may then end what the mode says.
#[must_use]
pub fn keys_not_blocked(why: &str) -> String {
    format!("atomos-init: the terminal's keys that end a program could not be blocked: {why}\n")
}

/// What is said where a console the kernel writes to, `path`, could not be
/// opened, and `why`: before what the mode says, which ends in what the
/// machine does.
#[must_use]
pub fn not_said_on(path: &str, why: &str) -> String {
    format!("atomos-init: nothing is said on {path}, which could not be opened: {why}\n")
}

/// The descriptions `rest` and `last` as a list in a sentence, each as a
/// terminal shows another's text as one value on a line, quoted and
/// escaped ([`Foreign::quoted`]) -- a line feed of a transient unit's
/// description too: `"A"`, `"A" and "B"`, `"A", "B" and "C"`.
fn listed(rest: &[String], last: &str) -> String {
    let shown = |unit: &str| Foreign::from(unit).quoted();
    if rest.is_empty() {
        return shown(last);
    }
    let rest: Vec<String> = rest.iter().map(|unit| shown(unit)).collect();
    format!("{} and {}", rest.join(", "), shown(last))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::{
        Mode, again, consoles, keys_not_blocked, not_said_on, not_tried_again, restarts, runtime,
        said, target,
    };

    /// The version's line, as a start says it.
    const VERSION: &str = "atomos-init: the version is 20261228T1200Z, as its image says\n";

    #[test]
    fn each_mode_is_asked_by_its_word_and_runs_in_its_unit() {
        assert_eq!(Mode::named(OsStr::new("emergency")), Some(Mode::Emergency));
        assert_eq!(Mode::named(OsStr::new("rescue")), Some(Mode::Rescue));
        for other in ["", "Emergency", "rescue ", "consoles-onto-the-screen"] {
            assert_eq!(Mode::named(OsStr::new(other)), None, "{other:?}");
        }
        // Oracle: systemd's units, `units/emergency.service.in` and
        // `units/rescue.service.in` at v257.13.
        assert_eq!(Mode::Emergency.unit(), "emergency.service");
        assert_eq!(Mode::Rescue.unit(), "rescue.service");
    }

    #[test]
    fn the_screen_and_every_console_the_kernel_lists_are_said_to_once_each() {
        // Oracle: the kernel's `/sys/class/tty/console/active`, as
        // Documentation/ABI/testing/sysfs-tty gives it -- names of devices,
        // a space between.
        assert_eq!(consoles(Some("tty0 ttyS0\n")), ["tty0", "ttyS0"]);
        assert_eq!(consoles(Some("ttyS0 ttyS0 tty0")), ["tty0", "ttyS0"]);
        assert_eq!(consoles(Some("ttyS0")), ["tty0", "ttyS0"]);
        // A name that is not a device's alone is passed over.
        assert_eq!(consoles(Some("../tty1 tty1 pts/3")), ["tty0", "tty1"]);
        // Where the kernel lists none, its own console beside the screen.
        for none in [None, Some(""), Some(" \n"), Some("../x")] {
            assert_eq!(consoles(none), ["tty0", "console"], "{none:?}");
        }
    }

    #[test]
    fn only_a_restart_is_a_restart() {
        // Oracle: systemd.unit(5)'s `SuccessAction=`.
        for action in ["reboot", "reboot-force", "reboot-immediate"] {
            assert!(restarts(action), "{action}");
        }
        for action in ["none", "poweroff", "exit", "soft-reboot", ""] {
            assert!(!restarts(action), "{action}");
        }
    }

    #[test]
    fn what_failed_is_said_with_the_boot_menu_s_step_and_the_machine_waits() {
        let units = ["Local File Systems".to_owned()];
        assert_eq!(
            said(Mode::Emergency, VERSION, Ok(&units), None, false),
            format!(
                "{VERSION}atomos cannot start: starting the system failed (\"Local File \
                 Systems\" failed); choose the version before or its atomos Setup in the boot menu, which \
                 holding the space bar shows as the machine starts; if neither starts, start the \
                 machine from an atomos installation medium.\natomos-init: emergency mode: there \
                 is no login and no shell here; the machine waits, and Enter tries its start \
                 again\n"
            )
        );
    }

    #[test]
    fn several_units_are_listed_in_a_sentence_and_no_control_character_reaches_a_console() {
        let units = [
            "/srv".to_owned(),
            "Swap".to_owned(),
            "A\u{1b}[2Jb".to_owned(),
        ];
        let text = said(Mode::Emergency, VERSION, Ok(&units), None, false);
        // Oracle: atomos-terminal-text's quoted form, ESC as `\x1b`.
        assert!(
            text.contains(
                r#"starting the system failed ("/srv", "Swap" and "A\x1b[2Jb" failed); choose"#
            ),
            "{text}"
        );
        assert!(!text.contains('\u{1b}'), "{text}");
        let two = ["/srv".to_owned(), "Swap".to_owned()];
        assert!(
            said(Mode::Emergency, VERSION, Ok(&two), None, false)
                .contains(r#"("/srv" and "Swap" failed)"#)
        );
    }

    #[test]
    fn atomos_setup_s_start_that_failed_says_setup_s_step_and_is_tried_again_as_setup() {
        let units = ["Local File Systems".to_owned()];
        let text = said(Mode::Emergency, VERSION, Ok(&units), None, true);
        assert!(
            text.contains(
                "atomos Setup cannot start: starting the system failed (\"Local File \
                 Systems\" failed); choose the version before or its atomos Setup in the boot menu"
            ),
            "{text}"
        );
        // Oracle: the kernel's line Setup's profile adds, `boot::SETUP_PARAMETER`.
        assert_eq!(target(true), "atomos-setup.target");
        assert_eq!(target(false), "default.target");
    }

    #[test]
    fn rescue_mode_is_asked_for_and_says_what_failed_beside_it() {
        let units = ["/srv".to_owned(), "Swap".to_owned()];
        assert_eq!(
            said(Mode::Rescue, VERSION, Ok(&units), None, false),
            format!(
                "{VERSION}atomos-init: rescue mode was asked for, and \"/srv\" and \"Swap\" \
                 failed\n\
                 atomos-init: rescue mode: there is no login and no shell here; the machine \
                 waits, and Enter tries its start again\n"
            )
        );
        assert!(
            said(Mode::Rescue, VERSION, Err("no manager"), None, true).contains(
                "atomos-init: rescue mode was asked for, and which units failed is not known: \
                 no manager\n"
            )
        );
    }

    #[test]
    fn where_the_manager_could_not_be_asked_it_says_why_and_where_nothing_failed_it_says_so() {
        let text = said(Mode::Emergency, VERSION, Err("no manager"), None, false);
        assert!(
            text.contains(
                "atomos cannot start: starting the system failed (which units failed is not \
                 known: no manager); choose the version before"
            ),
            "{text}"
        );
        // Asked for by root, nothing failed: no sentence of a start that
        // cannot go on.
        assert_eq!(
            said(Mode::Emergency, VERSION, Ok(&[]), None, false),
            format!(
                "{VERSION}atomos-init: emergency mode was asked for, and no unit failed\n\
                 atomos-init: emergency mode: there is no login and no shell here; the machine \
                 waits, and Enter tries its start again\n"
            )
        );
    }

    #[test]
    fn on_trial_one_sentence_says_the_machine_goes_back_by_itself_and_enter_only_sooner() {
        // Requirement: the coordinator's ruling of 2026-12-28 -- one
        // sentence, one step; on trial the machine goes back by itself,
        // said first, the act only as what a person may do sooner; no time
        // but the place's own. Technique: partition -- emergency mode with
        // a failed unit, rescue mode, a unit with no time of its end.
        // Oracle: the unit's `RuntimeMaxUSec` (15 minutes, the trial
        // generator's `RuntimeMaxSec=15min`).
        let units = ["Local File Systems".to_owned()];
        let fifteen = again(runtime(900_000_000));
        assert_eq!(
            said(Mode::Emergency, VERSION, Ok(&units), Some(&fifteen), false),
            format!(
                "{VERSION}This version of atomos cannot start: starting the system failed \
                 (\"Local File Systems\" failed); the machine starts again within 15 minutes and, \
                 once this version's tries are used up, starts the version before; pressing Enter \
                 starts it again sooner.\natomos-init: emergency mode: there is no login and no \
                 shell here\n"
            )
        );
        assert_eq!(
            said(Mode::Rescue, VERSION, Ok(&[]), Some(&fifteen), false),
            format!(
                "{VERSION}atomos-init: rescue mode was asked for, and no unit failed; the machine \
                 starts again within 15 minutes and, once this version's tries are used up, \
                 starts the version before; pressing Enter starts it again sooner\n\
                 atomos-init: rescue mode: there is no login and no shell here\n"
            )
        );
        // A unit with no end of its own: Enter alone starts it again.
        for none in [0, u64::MAX] {
            assert_eq!(runtime(none), None, "{none}");
        }
        let text = said(
            Mode::Emergency,
            VERSION,
            Ok(&units),
            Some(&again(None)),
            false,
        );
        assert!(
            text.contains(
                "the machine starts again when Enter is pressed and, once this version's tries \
                 are used up, starts the version before.\n"
            ),
            "{text}"
        );
        // One step: the boot menu's is not said beside it.
        assert!(!text.contains("boot menu"), "{text}");
    }

    #[test]
    fn what_cannot_be_done_is_said_in_its_own_words() {
        assert_eq!(
            not_tried_again("refused"),
            "atomos-init: the machine's start could not be tried again: refused; Enter asks \
             again\n"
        );
        assert_eq!(
            keys_not_blocked("refused"),
            "atomos-init: the terminal's keys that end a program could not be blocked: refused\n"
        );
        assert_eq!(
            not_said_on("/dev/ttyS1", "absent"),
            "atomos-init: nothing is said on /dev/ttyS1, which could not be opened: absent\n"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Technique: property. Oracle: relation -- whatever the kernel's
        /// list holds, the screen is said to first, every console once, and
        /// no name reaches outside the device directory.
        #[test]
        fn any_kernel_list_gives_the_screen_first_and_each_device_once(active in "\\PC*") {
            let named = consoles(Some(&active));
            proptest::prop_assert_eq!(named.first().map(String::as_str), Some("tty0"));
            for (index, name) in named.iter().enumerate() {
                proptest::prop_assert!(!name.is_empty());
                proptest::prop_assert!(name.bytes().all(|byte| byte.is_ascii_alphanumeric()));
                proptest::prop_assert!(!named.iter().skip(index + 1).any(|other| other == name));
            }
        }

        /// Technique: property. Oracle: relation -- whatever the units'
        /// descriptions hold, nothing of them steers a terminal: the only
        /// control character said is each line's end.
        #[test]
        fn no_description_puts_a_control_character_on_a_console(
            units in proptest::collection::vec("\\PC*|[\\x00-\\x1f\\x7f\\u{80}-\\u{9f}a]{0,8}", 0..4),
            mode in proptest::sample::select(Mode::ALL.to_vec()),
        ) {
            let text = said(mode, VERSION, Ok(&units), None, false);
            proptest::prop_assert!(
                text.chars().all(|character| character == '\n' || !character.is_control()),
                "{:?}",
                text
            );
            proptest::prop_assert_eq!(text.lines().count(), 3, "{:?}", text);
        }
    }
}

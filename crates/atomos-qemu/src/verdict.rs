// SPDX-License-Identifier: Apache-2.0

//! What a machine's kernel says it found of Secure Boot, held to what its
//! firmware's store says it is (decision 0063: every machine starts under
//! it; decision 0102: a test of a machine whose owner switched it off
//! starts on a store that says so) -- by both sides that start a machine,
//! `atomos test` and the acceptance tests' harness, on every boot.
//!
//! Linux's EFI stub reads the firmware's own answer as it starts --
//! `SecureBoot` and `SetupMode` (`efi_get_secureboot`) -- and the kernel
//! says what it found on its console, once a boot (`arch/x86/kernel/setup.c`):
//! `Secure boot enabled`, `Secure boot disabled`, or `Secure boot could not
//! be determined`. A test image's command line puts the console on the
//! serial line (atomos-engine's test fitting), which both sides read; so
//! every boot of every test image is held to it, however the firmware was
//! chosen -- not only the firmware [`crate::machine::Machine`] names, but
//! whatever else a machine could come to start on. And it is held
//! positively: a boot -- from the kernel's banner -- that shows it started
//! (its first program, systemd's greeting, the test daemon's answers)
//! before its kernel said a verdict is refused as well, so that a kernel
//! told to be `quiet`, or a console moved off the serial line, fails every
//! test rather than passing it unseen ([`breach`]). A firmware that refuses
//! its image before Linux starts says nothing it is held to, and a machine
//! of the harness's whose serial line its test never reads is never asked.
//!
//! Its rule, as decision 0279's draft of classes has it until the registry
//! of rules lands: roadmap M20.5, decision 0063, class S, a security
//! invariant -- no machine under test runs without the Secure Boot its
//! firmware's store enforces, since a test passed on a machine that starts
//! whatever it is given proves nothing of one that does not.

use crate::variables::SecureBoot;

/// What a kernel says it found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// `SecureBoot` 1 and `SetupMode` 0: the firmware enforces it.
    Enabled,
    /// Either not so: the firmware starts whatever it is given.
    Disabled,
    /// The variables could not be read.
    Undetermined,
}

impl Verdict {
    /// What the kernel says of it, as its line ends.
    const fn said(self) -> &'static str {
        match self {
            Self::Enabled => "Secure boot enabled",
            Self::Disabled => "Secure boot disabled",
            Self::Undetermined => "Secure boot could not be determined",
        }
    }

    /// What a kernel started on a firmware that does `secure_boot` says:
    /// enabled where it is enforced, disabled in setup mode and where it is
    /// switched off -- the stub reads `SetupMode` 1 as disabled.
    #[must_use]
    pub const fn of(secure_boot: SecureBoot) -> Self {
        match secure_boot {
            SecureBoot::Enforced => Self::Enabled,
            SecureBoot::SetupMode | SecureBoot::SwitchedOff => Self::Disabled,
        }
    }
}

/// The verdict `line` says, where it is the kernel's: a verdict is the end
/// of its line, past the kernel's time stamp; the undetermined one may be
/// followed by the mode the firmware gave, in parentheses.
fn verdict_of(line: &str) -> Option<Verdict> {
    let line = line.trim_end();
    [Verdict::Enabled, Verdict::Disabled, Verdict::Undetermined]
        .into_iter()
        .find(|verdict| {
            line.rfind(verdict.said()).is_some_and(|at| {
                let rest = &line[at + verdict.said().len()..];
                rest.is_empty() || (*verdict == Verdict::Undetermined && rest.starts_with(" ("))
            })
        })
}

/// Every verdict a kernel said in `whole`, whole lines of a serial line, in
/// the order said -- one a boot -- each with its line.
pub fn said(whole: &str) -> impl Iterator<Item = (Verdict, &str)> {
    whole
        .lines()
        .filter_map(|line| verdict_of(line).map(|verdict| (verdict, line.trim_end())))
}

/// What the kernel says first of every start, its banner: the beginning of
/// a boot, past its time stamp.
const BANNER: &str = "Linux version ";

/// What shows a boot past its kernel's start -- its first program run,
/// systemd's greeting, the test daemon's answers -- each of which comes
/// after the kernel has said its verdict, on every boot.
const STARTED: [&str; 3] = [" as init process", "Welcome to ", "TESTD "];

/// Whether `line` is the kernel's banner: its words after the time stamp,
/// where it has one, never the same words inside another program's line.
fn bannered(line: &str) -> bool {
    let words = line
        .strip_prefix('[')
        .and_then(|stamped| stamped.split_once("] "))
        .map_or(line, |(_, words)| words);
    words.starts_with(BANNER)
}

/// How a machine fails the claim: its kernel said another verdict than its
/// firmware's store gives, or a boot of it went on without its kernel
/// saying one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Breach<'a> {
    /// The kernel's line saying another verdict.
    Contradicted(&'a str),
    /// The first line of a boot past its kernel's start, said before the
    /// kernel said any verdict in that boot: a command line whose console
    /// is not the serial line or whose kernel is told to be `quiet`, or a
    /// kernel that no longer says it -- which proves nothing of Secure Boot.
    Unsaid(&'a str),
}

/// How `serial`, what a machine said on its serial line so far, fails the
/// claim that every boot of it runs under the Secure Boot its firmware's
/// store gives, `expected`, if it does: of its whole lines alone, so that a
/// line read before its end is never taken for another. A boot begins at
/// the kernel's banner, and must say its verdict before anything shows it
/// started (`STARTED`); what the firmware says before any kernel starts --
/// a store that refuses the image -- holds nothing to it.
#[must_use]
pub fn breach(expected: Verdict, serial: &str) -> Option<Breach<'_>> {
    let whole = &serial[..serial.rfind('\n').map_or(0, |end| end + 1)];
    let mut verdict_said = false;
    for line in whole.lines() {
        let line = line.trim_end();
        if bannered(line) {
            verdict_said = false;
        } else if let Some(verdict) = verdict_of(line) {
            if verdict != expected {
                return Some(Breach::Contradicted(line));
            }
            verdict_said = true;
        } else if !verdict_said && STARTED.iter().any(|started| line.contains(started)) {
            return Some(Breach::Unsaid(line));
        }
    }
    None
}

/// Why a machine is refused: its kernel's `breach` where its firmware's
/// store, `variables`, has it say `expected`.
#[must_use]
pub fn refusal(expected: Verdict, breach: Breach<'_>, variables: &std::path::Path) -> String {
    let what = match breach {
        Breach::Contradicted(line) => format!("the machine's kernel said {line:?}"),
        Breach::Unsaid(line) => format!(
            "the machine went as far as {line:?} without its kernel saying what it found of \
             Secure Boot -- a console not on the serial line, or a kernel told to be quiet --"
        ),
    };
    format!(
        "{what}, where its firmware's store {} has it say {:?}: every machine starts under \
         Secure Boot (decision 0063), and only one on a store its test switched off starts \
         without (decision 0102)",
        variables.display(),
        expected.said()
    )
}

#[cfg(test)]
mod tests {
    use super::{Breach, Verdict, breach, refusal, said};
    use crate::variables::SecureBoot;

    /// A boot as a test image's serial line shows it, the kernel's verdict
    /// `verdict` among its lines.
    fn booted(verdict: &str) -> String {
        format!(
            "BdsDxe: starting Boot0001\r\n[    0.000000] Linux version 6.12.0\r\n[    0.000000] \
             {verdict}\r\n[    1.234567] systemd[1]: Reached target sysinit.target.\r\n"
        )
    }

    #[test]
    fn each_verdict_the_kernel_says_is_read_from_its_line() {
        // Requirement: the harness reads what the kernel found (decision
        // 0063). Technique: partition of the kernel's three verdicts, and
        // none said yet. Oracle: the kernel's own words (arch/x86/kernel/
        // setup.c), as the boots of tests/qemu.rs have shown them.
        for (line, verdict) in [
            ("Secure boot enabled", Verdict::Enabled),
            ("Secure boot disabled", Verdict::Disabled),
            ("Secure boot could not be determined", Verdict::Undetermined),
            (
                "Secure boot could not be determined (mode 0)",
                Verdict::Undetermined,
            ),
        ] {
            let text = booted(line);
            let read: Vec<(Verdict, &str)> = said(&text).collect();
            assert_eq!(read, [(verdict, format!("[    0.000000] {line}").as_str())]);
        }
        assert_eq!(said(&booted("Linux version 6.12.0")).count(), 0);
        // A machine started twice says it twice, each read.
        let twice = format!(
            "{}{}",
            booted("Secure boot enabled"),
            booted("Secure boot disabled")
        );
        assert_eq!(
            said(&twice).map(|(verdict, _)| verdict).collect::<Vec<_>>(),
            [Verdict::Enabled, Verdict::Disabled]
        );
    }

    #[test]
    fn a_line_that_only_names_secure_boot_is_no_verdict() {
        // Boundary: the words inside another line -- a test's marker, a
        // program's sentence, the kernel's line read before its end -- are
        // not the kernel's verdict.
        for line in [
            "Secure boot enabled, as atomos doctor says",
            "Secure boot disabled; the entry's options are taken",
            "Secure boot could not be determined: mode 3",
            "[    0.000000] Secure boot",
            "[    0.000000] Secure boot en",
            "Secure Boot: enabled (user)",
        ] {
            assert_eq!(said(line).count(), 0, "{line}");
        }
    }

    #[test]
    fn a_firmware_s_store_has_the_kernel_say_enabled_only_where_it_enforces() {
        // Oracle: the x86 stub reads `SetupMode` 1 or `SecureBoot` 0 as
        // disabled (efi_get_secureboot).
        assert_eq!(Verdict::of(SecureBoot::Enforced), Verdict::Enabled);
        assert_eq!(Verdict::of(SecureBoot::SwitchedOff), Verdict::Disabled);
        assert_eq!(Verdict::of(SecureBoot::SetupMode), Verdict::Disabled);
    }

    #[test]
    fn a_machine_whose_kernel_contradicts_its_firmware_is_refused_by_the_line() {
        // The breaker: a machine on a firmware that enforces Secure Boot
        // whose kernel says it found it off -- as on Debian's plain OVMF, or
        // its store as it ships -- is refused, by the kernel's line; and the
        // pair: the same line on a store its test switched off holds.
        let off = booted("Secure boot disabled");
        let refused_off = Breach::Contradicted("[    0.000000] Secure boot disabled");
        assert_eq!(breach(Verdict::Enabled, &off), Some(refused_off));
        assert_eq!(breach(Verdict::Disabled, &off), None);
        let on = booted("Secure boot enabled");
        assert_eq!(breach(Verdict::Enabled, &on), None);
        assert_eq!(
            breach(Verdict::Disabled, &on),
            Some(Breach::Contradicted("[    0.000000] Secure boot enabled"))
        );
        assert!(matches!(
            breach(
                Verdict::Enabled,
                &booted("Secure boot could not be determined")
            ),
            Some(Breach::Contradicted(_))
        ));
        // A line read before its end is not yet the kernel's: its verdict
        // is read once the line is whole.
        assert_eq!(
            breach(Verdict::Enabled, "[    0.000000] Secure boot disabled"),
            None
        );
        // Nothing said yet breaches nothing; and a second boot that says
        // otherwise is refused though the first held.
        assert_eq!(breach(Verdict::Enabled, ""), None);
        assert_eq!(
            breach(Verdict::Enabled, &format!("{on}{off}")),
            Some(refused_off)
        );
        assert_eq!(
            refusal(
                Verdict::Enabled,
                refused_off,
                std::path::Path::new("/w/enrolled.vars.fd")
            ),
            "the machine's kernel said \"[    0.000000] Secure boot disabled\", where its \
             firmware's store /w/enrolled.vars.fd has it say \"Secure boot enabled\": every \
             machine starts under Secure Boot (decision 0063), and only one on a store its test \
             switched off starts without (decision 0102)"
        );
    }

    #[test]
    fn a_boot_that_goes_on_without_its_kernel_s_verdict_is_refused() {
        // Requirement: every boot of every machine says it runs under Secure
        // Boot, positively, not only that it does not say otherwise
        // (decision 0063, roadmap M20.5). Technique: state transition over
        // the boots of one serial line -- the banner, the verdict, what
        // shows the boot started -- and the breaker of each way the verdict
        // can be missing. Oracle: the kernel's order of its lines (the
        // banner first, the verdict in setup_arch, the first program after
        // both).
        let started = [
            "[    3.517078] Run /init as init process",
            "[    4.1] Welcome to gw!",
            "[   41.2] TESTD summary 1 answered, 0 failed",
        ];
        for line in started {
            // A kernel told to be quiet, or a console elsewhere: the boot
            // shows it started, and no verdict was said.
            let unsaid = format!("BdsDxe: starting Boot0001\n{line}\n");
            assert_eq!(
                breach(Verdict::Enabled, &unsaid),
                Some(Breach::Unsaid(line)),
                "{line}"
            );
            let bannered = format!("[    0.000000] Linux version 6.12.0\n{line}\n");
            assert_eq!(
                breach(Verdict::Enabled, &bannered),
                Some(Breach::Unsaid(line))
            );
            // Said first, the boot goes on as it likes.
            let held = format!(
                "[    0.000000] Linux version 6.12.0\n[    0.000000] Secure boot enabled\n{line}\n"
            );
            assert_eq!(breach(Verdict::Enabled, &held), None);
        }
        // A machine started again begins a boot of its own, which must say
        // it again: the first boot's verdict holds nothing of the second.
        let first = booted("Secure boot enabled");
        let second = format!(
            "{first}[    0.000000] Linux version 6.12.0\n{}\n",
            started[0]
        );
        assert_eq!(
            breach(Verdict::Enabled, &second),
            Some(Breach::Unsaid(started[0]))
        );
        // The banner's words inside another program's line begin no boot.
        let quoted = format!(
            "{first}[   41.2] TESTD ok system:kernel\tLinux version 6.12.0\n[   41.3] TESTD summary\n"
        );
        assert_eq!(breach(Verdict::Enabled, &quoted), None);
        // A firmware that refuses its image before any kernel starts says
        // nothing it is held to.
        assert_eq!(
            breach(
                Verdict::Enabled,
                "BdsDxe: failed to load Boot0001: Access Denied\n"
            ),
            None
        );
        assert_eq!(
            refusal(
                Verdict::Enabled,
                Breach::Unsaid(started[2]),
                std::path::Path::new("/w/enrolled.vars.fd")
            ),
            "the machine went as far as \"[   41.2] TESTD summary 1 answered, 0 failed\" without \
             its kernel saying what it found of Secure Boot -- a console not on the serial line, \
             or a kernel told to be quiet --, where its firmware's store /w/enrolled.vars.fd has \
             it say \"Secure boot enabled\": every machine starts under Secure Boot (decision \
             0063), and only one on a store its test switched off starts without (decision 0102)"
        );
    }
}

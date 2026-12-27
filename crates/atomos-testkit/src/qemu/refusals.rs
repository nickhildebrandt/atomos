// SPDX-License-Identifier: Apache-2.0

//! What `AppArmor` refused a machine, as its serial line shows it: the
//! kernel's audit records, which it prints to its console -- `[<seconds>]
//! audit: type=...` -- read by the one reader of the record and of a
//! console's lines ([`atomos_test_world::refusal::Console`]). Any refusal
//! fails the test that booted the machine (the owner, 2026-12-06; roadmap
//! M4.97), and so does a record that does not read, the kernel's word that
//! it lost records or lines, and a console that could not show them all:
//! where it shows the kernel's notices -- the level its records are printed
//! at -- a serial of its records missing, the first among them; where it
//! shows the kernel's lines and not its notices, that alone.
//!
//! The serial line is the reading of a machine that runs no test daemon:
//! a machine the kit builds of a kernel and a program of its own, which the
//! kit's tests boot with the kit's own words on its command line
//! ([`FITTING`]). Where the daemon runs, `hardening:apparmor/nothing_denied`
//! reads the journal too -- the kernel's own records told from what a
//! process wrote -- which a serial line cannot do: anything that writes to
//! the console itself can write any line there. A line journald forwarded
//! there is a process's, and never read as the kernel's.

use atomos_test_world::refusal::Console;

/// The words every machine the kit's tests boot carries on its kernel's
/// command line, beside its console's: the printk rate limit off -- with no
/// audit daemon `kauditd` prints each record under it, and past ten lines
/// in five seconds drops the rest, saying so only at the next record after
/// the interval, which may never come -- as a test image's command line
/// turns it off (roadmap M4.97).
pub const FITTING: &str = "sysctl.kernel.printk_ratelimit=0";

/// What a machine's serial line shows that fails the test that booted it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// `AppArmor` refused, a record of the kernel's does not read, the
    /// kernel lost records, or the console could not show them all: each
    /// said a line, the refusals first, under the profile that refused.
    #[error("{}", .lines.join("\n"))]
    OnTheSerialLine {
        /// What was seen, a line each.
        lines: Vec<String>,
    },
}

/// The kernel's records in `said`, a machine's serial line: none refused,
/// none lost.
///
/// # Errors
///
/// [`Refused::OnTheSerialLine`]: what `AppArmor` refused, what could not be
/// read, and what was or could have been lost ([`Console::failures`]).
pub fn refused_nothing(said: &str) -> Result<(), Refused> {
    let lines = Console::read(said).failures();
    if lines.is_empty() {
        Ok(())
    } else {
        Err(Refused::OnTheSerialLine { lines })
    }
}

#[cfg(test)]
mod tests {
    use super::{Refused, refused_nothing};

    const DENIED: &str = "audit: type=1400 audit(1798123974.596:2): apparmor=\"DENIED\" \
                          operation=\"open\" profile=\"/usr/sbin/unbound\" name=\"/etc/shadow\" \
                          pid=812 comm=\"unbound\" requested_mask=\"r\" denied_mask=\"r\"";

    /// A boot's start as its console shows it: the banner and the first
    /// record.
    const BOOTED: &str = "[    0.000000] Linux version 6.12.48+deb13-amd64\r\n\
                          [    0.512345] audit: type=2000 audit(1798123975.738:1): \
                          state=initialized audit_enabled=0 res=1\r\nPROBE done\n";

    fn failed(said: &str) -> Vec<String> {
        let Err(Refused::OnTheSerialLine { lines }) = refused_nothing(said) else {
            panic!("it held:\n{said}");
        };
        lines
    }

    /// Verifies: M4.97.
    ///
    /// M4.97 (every QEMU test fails on a refusal). Technique:
    /// partition (none; one printed twice; one unreadable; the kernel's
    /// notice of loss). Oracle: the kernel's console line, `[time] text`,
    /// and the audit record's format.
    #[test]
    fn a_refusal_on_the_serial_line_fails_naming_it_once_and_a_quiet_line_holds() {
        assert_eq!(refused_nothing(BOOTED), Ok(()));
        // Not the kernel's at all: a machine whose QEMU ended first.
        assert_eq!(refused_nothing("PROBE done\n"), Ok(()));
        let said = format!(
            "{BOOTED}[   12.000001] {DENIED}\r\n[  12.000002] {DENIED}\n\
             [  13.0] audit: type=1400 audit(1.000:3): operation=\"open\"\n\
             [  14.0] kauditd_printk_skb: 3 callbacks suppressed\n"
        );
        assert_eq!(
            failed(&said),
            vec![
                "AppArmor refused, on the serial line:\nprofile /usr/sbin/unbound:\n  open \
                 /etc/shadow (asked r, refused r) by unbound (812) at \
                 audit(1798123974.596:2)"
                    .to_owned(),
                "a record is unreadable: a record of type 1400 without AppArmor's verdict: \
                 operation=\"open\""
                    .to_owned(),
                "the kernel said: kauditd_printk_skb: 3 callbacks suppressed".to_owned(),
            ]
        );
        let cut = format!("{BOOTED}[ 1.0] audit: type=1400 audit(1.000");
        assert!(failed(&cut)[0].starts_with("a record is unreadable"));
    }

    /// Verifies: M4.97.
    ///
    /// M4.97 (none lost unseen on a serial line). Technique:
    /// partition over what a console shows (its notices and every record;
    /// its notices and a gap; its notices and no record; the kernel's lines
    /// and not its notices; the console's own word of lines dropped).
    /// Oracle: the banner and the records share `KERN_NOTICE`
    /// (`init/main.c`, `kernel/audit.c`); the serials count from one.
    #[test]
    fn a_console_that_could_not_show_every_record_fails_saying_why() {
        let gap = format!("{BOOTED}[ 2.0] audit: type=1400 audit(1.000:3): apparmor=\"STATUS\"\n");
        assert_eq!(
            failed(&gap),
            vec!["the kernel's audit records 2 are not on the console: lost".to_owned()]
        );
        let gaps = format!("{BOOTED}[ 2.0] audit: type=1400 audit(1.000:5): apparmor=\"STATUS\"\n");
        assert_eq!(
            failed(&gaps),
            vec!["the kernel's audit records 2 to 4 are not on the console: lost".to_owned()]
        );
        assert_eq!(
            failed("[    0.000000] Linux version 6.12\n"),
            vec![
                "the console shows the kernel's notices and not its first audit record, which \
                 it makes as its audit subsystem starts: its records were not read"
                    .to_owned()
            ]
        );
        assert_eq!(
            failed("[    1.000000] Kernel panic - not syncing\n"),
            vec![
                "the console shows the kernel's lines and not its notices, which its audit \
                 records are printed at (a loglevel below 6): no refusal on it could be read"
                    .to_owned()
            ]
        );
        assert_eq!(
            failed(&format!("{BOOTED}[ 3.0] ** 4 printk messages dropped **\n")),
            vec!["the kernel said: ** 4 printk messages dropped **".to_owned()]
        );
    }

    /// Verifies: M4.97.
    ///
    /// M4.97 (a forged line counts for nothing; a line another
    /// writer broke into is read). Technique: partition over lines (the
    /// kernel's; after a status systemd redrew in place, coloured; a
    /// process's journald forwarded, timed, naming a record with a time in
    /// its text; a program's own line). Oracle: the kernel begins its lines
    /// with its time; journald forwards a process's with its name and
    /// process before the text.
    #[test]
    fn only_the_kernel_s_lines_are_read_and_a_forwarded_one_never() {
        let redrawn = format!(
            "{BOOTED}\r\u{1b}[K[\u{1b}[0;31m*\u{1b}[0;1;31m*\u{1b}[0m\u{1b}[0;31m*   \u{1b}[0m] \
             A start job is running for x (12s / 1min 30s)[   12.300000] {DENIED}\n"
        );
        assert!(failed(&redrawn)[0].starts_with("AppArmor refused, on the serial line:"));
        let forwarded = format!(
            "{BOOTED}[   12.300000] x[90]: x [1.0] {}\n",
            DENIED.replace(":2)", ":5)")
        );
        assert_eq!(refused_nothing(&forwarded), Ok(()));
        assert_eq!(
            refused_nothing(&format!("{BOOTED}PROBE {DENIED}\n")),
            Ok(())
        );
    }
}

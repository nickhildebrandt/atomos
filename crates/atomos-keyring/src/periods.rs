// SPDX-License-Identifier: Apache-2.0

//! The periods the keyring keeps (Q-266): as an image ships -- a year's
//! intermediate, renewed a month before it ends, what stands looked at
//! again every day -- or,
//! in the long run's test image, short ones, so that the hours of a
//! machine's time on the virtual clock renew it several times. Short where
//! its environment says `ATOMOS_PERIODS=short`, which systemd gives every
//! unit where the kernel's command line says `systemd.setenv=` with it --
//! which only the test fitting writes into an image's: an image as built
//! never has it. Not read off `/proc/cmdline`, which the keyring's sandbox
//! does not show it (`ProcSubset=pid`).

use std::time::Duration;

use atomos_cryptography::policy::INTERNAL_CERTIFICATES;

/// The variable that makes the periods short.
pub const VARIABLE: &str = "ATOMOS_PERIODS";

/// The word on the kernel's command line that has systemd give every unit
/// [`VARIABLE`], saying `short`.
pub const SHORT_WORD: &str = "systemd.setenv=ATOMOS_PERIODS=short";

/// A day, in the seconds certificates count in.
const DAY: i64 = 24 * 60 * 60;

/// What the keyring times by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Periods {
    /// How long a certificate the keyring issues lasts, in seconds from the
    /// hour before it is issued, never past the authority it is issued
    /// from.
    pub lasts: i64,
    /// How long before it ends another is issued, in seconds.
    pub renewed: i64,
    /// How often the watch looks again at what stands: a root that ends,
    /// said again; what was not issued or not restarted, tried again.
    pub every: Duration,
}

impl Periods {
    /// As an image ships them.
    pub const SHIPPED: Self = Self {
        lasts: INTERNAL_CERTIFICATES.intermediate_days * DAY,
        renewed: crate::watch::RENEWED * DAY,
        every: crate::watch::EVERY,
    };

    /// The long run's: an intermediate ending an hour after it is issued --
    /// two from the hour before, which a clock behind still takes -- renewed
    /// five minutes before it ends, what stands looked at again every
    /// minute.
    pub const SHORT: Self = Self {
        lasts: 2 * 60 * 60,
        renewed: 5 * 60,
        every: Duration::from_mins(1),
    };

    /// As [`VARIABLE`] says, where it is `said`: short where it says
    /// `short`, as shipped otherwise.
    #[must_use]
    pub fn of(said: Option<&str>) -> Self {
        if said == Some("short") {
            Self::SHORT
        } else {
            Self::SHIPPED
        }
    }

    /// As the keyring's environment says.
    #[must_use]
    pub fn running() -> Self {
        Self::of(std::env::var(VARIABLE).ok().as_deref())
    }
}

// The short intermediate is renewed before it ends: it lasts longer than the
// hour it is issued back from, by more than the renewal's lead.
const _: () = assert!(Periods::SHORT.lasts - 60 * 60 > Periods::SHORT.renewed);

#[cfg(test)]
mod tests {
    use super::Periods;

    #[test]
    fn the_periods_are_short_only_where_the_environment_says_so() {
        assert_eq!(Periods::of(None), Periods::SHIPPED);
        assert_eq!(Periods::of(Some("")), Periods::SHIPPED);
        assert_eq!(Periods::of(Some("shortly")), Periods::SHIPPED);
        assert_eq!(Periods::of(Some("short")), Periods::SHORT);
        assert!(super::SHORT_WORD.ends_with(&format!("{}=short", super::VARIABLE)));
        assert_eq!(Periods::SHIPPED.lasts, 365 * 24 * 60 * 60);
    }

    /// Where the test, run again as its own process, says which periods it
    /// expects of its environment.
    const EXPECTED: &str = "ATOMOS_TEST_PERIODS_EXPECTED";

    /// The keyring reads its own process's environment, which a test does
    /// not change in place (`set_var` is unsafe): the test runs itself again
    /// with the environment each case gives, and the run checks it.
    #[test]
    fn the_running_keyring_reads_its_own_environment() {
        if let Some(expected) = std::env::var_os(EXPECTED) {
            let expected = if expected == "short" {
                Periods::SHORT
            } else {
                Periods::SHIPPED
            };
            assert_eq!(Periods::running(), expected);
            return;
        }
        let name = "periods::tests::the_running_keyring_reads_its_own_environment";
        for (said, expected) in [
            (Some("short"), "short"),
            (Some("long"), "shipped"),
            (None, "shipped"),
        ] {
            let mut again = atomos_testkit::run::command(std::env::current_exe().expect("a test"));
            again
                .args(["--exact", name, "--test-threads=1"])
                .env(EXPECTED, expected)
                .env_remove(super::VARIABLE);
            if let Some(said) = said {
                again.env(super::VARIABLE, said);
            }
            let ran = again.output().expect("the test again");
            let stdout = String::from_utf8_lossy(&ran.stdout);
            // Passed, and as the one test it names: a filter that matched
            // nothing would pass too.
            assert!(
                ran.status.success() && stdout.contains("1 passed"),
                "{said:?}: {stdout}{}",
                String::from_utf8_lossy(&ran.stderr)
            );
        }
    }
}

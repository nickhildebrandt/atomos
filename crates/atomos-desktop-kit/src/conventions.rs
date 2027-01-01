// SPDX-License-Identifier: Apache-2.0

//! The locale's conventions, read once for the program: the locale the
//! environment names, which GTK runs the program in. Where the C library
//! has no such locale, GTK runs it in the C locale, and so do these; the
//! journal says why, once.

use std::sync::OnceLock;

use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_CONVENTIONS_NOT_READ;
use atomos_textdomain::{Conventions, Unread};

/// The conventions, once read.
static READ: OnceLock<Conventions> = OnceLock::new();

/// The program's conventions, read at the first call.
pub(crate) fn read() -> Conventions {
    *READ.get_or_init(|| held(atomos_textdomain::conventions()))
}

/// The conventions `read` holds, or the C locale's, the failure said.
fn held(read: Result<Conventions, Unread>) -> Conventions {
    read.unwrap_or_else(|error| {
        atomos_journal::say(
            Priority::Warning,
            &APP_CONVENTIONS_NOT_READ,
            format_args!(
                "the locale's conventions could not be read, and the C locale's are used: {}",
                crate::journal::said(&error)
            ),
        );
        Conventions::C
    })
}

#[cfg(test)]
mod tests {
    use atomos_textdomain::{Conventions, Unread, Weekday};

    use super::held;
    use crate::{calendar, numbers};

    /// Set in the test run again, in the C locale or in one the C library
    /// lacks, where the C locale's conventions hold.
    const AGAIN: &str = "ATOMOS_DESKTOP_KIT_CONVENTIONS_AGAIN";

    /// This test's name, by which it runs itself again.
    const NAME: &str =
        "conventions::tests::a_program_writes_numbers_and_weeks_in_the_locale_it_runs_in";

    #[test]
    fn a_program_writes_numbers_and_weeks_in_the_locale_it_runs_in() {
        if std::env::var_os(AGAIN).is_some() {
            // The C locale's, as glibc's C-translit and POSIX state them:
            // a full stop, no grouping, and weeks from Sunday.
            assert_eq!(numbers::radix(), '.');
            assert_eq!(numbers::group_separator(), None);
            assert_eq!(
                atomos_quantity_notation::Share::tenths(12.25).written(&numbers::notation()),
                "12.3%"
            );
            assert_eq!(
                atomos_quantity_notation::Count(12_345).written(&numbers::notation()),
                "12345"
            );
            assert_eq!(calendar::first_weekday(), Weekday::Sunday);
            return;
        }
        // Each run reads the conventions once, for the locale it starts in.
        for locale in ["C.UTF-8", "xx_NOWHERE.UTF-8"] {
            let ran = atomos_testkit::run::Run::new(
                std::env::current_exe()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            )
            .args(["--exact", NAME, "--test-threads=1"])
            .env("LC_ALL", locale)
            .env(AGAIN, "1")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let stdout = String::from_utf8_lossy(&ran.stdout);
            assert!(
                ran.status.success() && stdout.contains("1 passed"),
                "{locale}: {stdout}{}",
                String::from_utf8_lossy(&ran.stderr)
            );
        }
    }

    #[test]
    fn a_locale_the_c_library_lacks_has_the_c_locale_s_conventions() {
        let unknown = Unread::Unknown(std::io::Error::from_raw_os_error(2));
        assert_eq!(held(Err(unknown)), Conventions::C);
        let german = Conventions {
            numbers: atomos_quantity_notation::Numbers {
                radix: ',',
                group_separator: Some('.'),
            },
            measurement: atomos_quantity_notation::Measurement::Metric,
            first_weekday: Weekday::Monday,
            digits: Conventions::C.digits,
        };
        assert_eq!(held(Ok(german)), german);
    }
}

// SPDX-License-Identifier: GPL-2.0-only
//! atomos's own.
//!
//! A moment written in a time zone by a `strftime` format: what
//! `history --show-time=FORMAT` prints before each item
//! (`doc_src/cmds/history.rst`: "Any strftime format is allowed"). The
//! calendar and the zones are jiff's, atomos's one time home (decision 0107;
//! the coordinator's ruling 4 of 2026-12-29 on aoshm7), read with no help of
//! the C library: no `tzset`, no `localtime_r`, no `strftime`.
//!
//! - **The zone** is the Shell's own `$TZ`, read as POSIX reads `TZ`: unset,
//!   the system's (`/etc/localtime`); a leading `:` dropped; an absolute
//!   path, the `TZif` file there; a name of the tz database
//!   (`/usr/share/zoneinfo`); else a POSIX zone (`UTC-2`,
//!   `EST5EDT,M3.2.0,M11.1.0`); else UTC. The process's own environment is
//!   never read for it: the Shell changes that never (ruling 3).
//! - **The directives** are jiff's `strtime`, whose conversions are the C
//!   library's, written as the POSIX locale writes them (`%c`, `%x`, `%X`,
//!   `%r` by jiff's `PosixCustom`; the English names of days and months).
//!   The Shell's messages are English (D-20261227-1936-3), so no locale is
//!   read. The C library's alternative forms `%E` and `%O` jiff lacks: they
//!   are written here, once, as the POSIX locale writes them, the same as
//!   the conversion without them (`%Ec` is `%c`).
//! - **The text** is none where it is empty, or would take more than
//!   [`LOCAL_TIME_CAPACITY`] bytes with a terminating NUL, the bound fish
//!   4.10.0 gave `history --show-time`; or where the format holds a NUL or
//!   a directive jiff does not know, or the moment has no time in jiff's
//!   calendar.

use std::path::Path;

use jiff::Timestamp;
use jiff::fmt::strtime::{BrokenDownTime, Config, PosixCustom};
use jiff::tz::TimeZone;

use crate::env::Environment;
use crate::prelude::*;

/// The room, in bytes and with a terminating NUL, a local time is written
/// in: the bound fish 4.10.0 gave `history --show-time`, so that a format
/// whose text would be longer writes nothing, as there.
pub(crate) const LOCAL_TIME_CAPACITY: usize = 100;

/// The file the system's own zone is in, where `$TZ` names none (POSIX:
/// the zone "implementation-defined"; tzfile(5) on Linux).
const SYSTEM_ZONE: &str = "/etc/localtime";

/// The zone the Shell's `$TZ` names in `vars` (see the module).
pub(crate) fn zone_of(vars: &dyn Environment) -> TimeZone {
    let value = vars
        .get_unless_empty(L!("TZ"))
        .map(|zone| zone.as_string().to_string());
    zone_named(value.as_deref())
}

/// The zone `$TZ`'s value `value` names, or the system's where there is
/// none (see the module).
pub(crate) fn zone_named(value: Option<&str>) -> TimeZone {
    let Some(value) = value else {
        return zone_in_file(Path::new(SYSTEM_ZONE));
    };
    let name = value.strip_prefix(':').unwrap_or(value);
    if name.starts_with('/') {
        return zone_in_file(Path::new(name));
    }
    TimeZone::get(name)
        .or_else(|_| TimeZone::posix(name))
        .unwrap_or(TimeZone::UTC)
}

/// The zone of the `TZif` file at `path`, or UTC where it cannot be read as
/// one (as the C library falls back to UTC).
fn zone_in_file(path: &Path) -> TimeZone {
    std::fs::read(path)
        .ok()
        .and_then(|data| TimeZone::tzif(&path.display().to_string(), &data).ok())
        .unwrap_or(TimeZone::UTC)
}

/// `format` with the C library's alternative forms `%E` and `%O` taken off
/// their conversions, which the POSIX locale writes as the conversion alone
/// (POSIX `strftime`: "If the alternative format or specification does not
/// exist for the current locale, the behavior shall be as if the unmodified
/// conversion specification were used"). A modifier at the format's end is
/// kept, for jiff to refuse.
fn without_alternatives(format: &str) -> String {
    let mut written = String::with_capacity(format.len());
    let mut characters = format.chars().peekable();
    while let Some(character) = characters.next() {
        written.push(character);
        if character != '%' {
            continue;
        }
        if characters.next_if_eq(&'%').is_some() {
            written.push('%');
            continue;
        }
        while let Some(flag) = characters.next_if(|next: &char| {
            matches!(*next, '-' | '_' | '0' | '^' | '#') || next.is_ascii_digit()
        }) {
            written.push(flag);
        }
        if let Some(modifier) = characters.next_if(|next: &char| matches!(*next, 'E' | 'O'))
            && characters.peek().is_none()
        {
            written.push(modifier);
        }
    }
    written
}

/// `moment`, in seconds since the epoch, written in `zone` by the
/// `strftime` format `format`: the text, or none (see the module).
pub(crate) fn format_local_time(moment: i64, format: &str, zone: &TimeZone) -> Option<String> {
    if format.contains('\0') {
        return None;
    }
    let moment = Timestamp::from_second(moment).ok()?;
    let broken_down = BrokenDownTime::from(&moment.to_zoned_datetime(zone.clone()));
    let config = Config::new().custom(PosixCustom::new());
    let mut text = String::new();
    broken_down
        .format_with_config(&config, without_alternatives(format), &mut text)
        .ok()?;
    (!text.is_empty() && text.len() < LOCAL_TIME_CAPACITY).then_some(text)
}

#[cfg(test)]
mod tests {
    mod zones {
        use std::path::Path;

        use crate::env::{EnvMode, EnvSetMode, EnvStack};
        use crate::local_time::{format_local_time, zone_in_file, zone_named, zone_of};
        use crate::prelude::*;

        /// 2026-07-01T00:00:00Z, a moment of summer in the north.
        const MIDSUMMER: i64 = 1_782_864_000;

        /// The hour and the zone's abbreviation at [`MIDSUMMER`] in the zone
        /// `$TZ`'s value `value` names.
        fn hour_and_abbreviation(value: Option<&str>) -> Option<String> {
            format_local_time(MIDSUMMER, "%H %Z", &zone_named(value))
        }

        /// Verifies: REQ-SHELL-308. Technique: partition. Oracle: POSIX
        /// `TZ` (a zone `std offset`: `UTC-2` is two hours east of UTC; a
        /// leading `:` names the zone by the implementation's own rule).
        #[test]
        fn a_posix_zone_converts_the_moment_by_its_offset() {
            assert_eq!(
                hour_and_abbreviation(Some("UTC0")).as_deref(),
                Some("00 UTC")
            );
            assert_eq!(
                hour_and_abbreviation(Some("UTC-2")).as_deref(),
                Some("02 UTC")
            );
            assert_eq!(
                hour_and_abbreviation(Some(":UTC-2")).as_deref(),
                Some("02 UTC")
            );
        }

        /// Verifies: REQ-SHELL-308. Technique: partition. Oracle: the IANA
        /// time zone database (Europe/Berlin keeps CEST, UTC+2, in July)
        /// and tzfile(5) (a zone named by its file's path).
        #[test]
        fn a_named_zone_and_its_file_convert_by_the_tz_database() {
            assert_eq!(
                hour_and_abbreviation(Some("Europe/Berlin")).as_deref(),
                Some("02 CEST")
            );
            assert_eq!(
                hour_and_abbreviation(Some("/usr/share/zoneinfo/Europe/Berlin")).as_deref(),
                Some("02 CEST")
            );
        }

        /// Verifies: REQ-SHELL-308. Technique: partition. Oracle: the GNU C
        /// library's `TZ` (a zone it cannot read is UTC) and tzfile(5)
        /// (`/etc/localtime`, the system's zone where `TZ` names none).
        #[test]
        fn an_unreadable_zone_is_utc_and_none_is_the_system_s() {
            assert_eq!(
                hour_and_abbreviation(Some("Not a zone")).as_deref(),
                Some("00 UTC")
            );
            assert_eq!(
                hour_and_abbreviation(Some("/aosh/no/such/zone")).as_deref(),
                Some("00 UTC")
            );
            assert_eq!(
                format_local_time(
                    MIDSUMMER,
                    "%H %Z",
                    &zone_in_file(Path::new("/aosh/no/such/zone"))
                ),
                Some("00 UTC".to_owned())
            );
            assert_eq!(
                hour_and_abbreviation(None),
                format_local_time(
                    MIDSUMMER,
                    "%H %Z",
                    &zone_in_file(Path::new("/etc/localtime"))
                )
            );
        }

        /// Verifies: REQ-SHELL-308. Technique: state-transition. Oracle:
        /// POSIX `TZ` and fish 4.10.0's manual, the language page (`TZ`
        /// changes the Shell's idea of local time at once; fish's own test
        /// `test_timezone_env_vars`, which this one takes over).
        #[test]
        fn the_shell_s_own_tz_variable_names_the_zone() {
            // A local of a stack of its own: the global scope, which every
            // stack shares, is left alone.
            let vars = EnvStack::new();
            let local = EnvSetMode::new(EnvMode::LOCAL, false);
            _ = vars.set_one(L!("TZ"), local, L!("UTC-3").to_owned());
            assert_eq!(
                format_local_time(MIDSUMMER, "%H", &zone_of(&vars)).as_deref(),
                Some("03")
            );
            _ = vars.set_one(L!("TZ"), local, L!("UTC0").to_owned());
            assert_eq!(
                format_local_time(MIDSUMMER, "%H", &zone_of(&vars)).as_deref(),
                Some("00")
            );
        }
    }

    mod directives {
        use crate::local_time::{LOCAL_TIME_CAPACITY, format_local_time, zone_named};

        /// 2025-07-01T17:30:00Z, a Tuesday afternoon.
        const AFTERNOON: i64 = 1_751_391_000;

        /// `format` at [`AFTERNOON`] in UTC.
        fn written(format: &str) -> Option<String> {
            format_local_time(AFTERNOON, format, &zone_named(Some("UTC0")))
        }

        /// Verifies: REQ-SHELL-308. Technique: partition. Oracle:
        /// `doc_src/cmds/history.rst` (`%s`, the seconds since the epoch;
        /// the default `# %c%n`) and POSIX `strftime` in the POSIX locale
        /// (`d_t_fmt` "%a %b %e %H:%M:%S %Y", `d_fmt` "%m/%d/%y", `t_fmt`
        /// "%H:%M:%S", `t_fmt_ampm` "%I:%M:%S %p").
        #[test]
        fn each_directive_is_written_as_the_posix_locale_writes_it() {
            assert_eq!(written("%s").as_deref(), Some("1751391000"));
            assert_eq!(
                format_local_time(-86_400, "%s", &zone_named(Some("UTC0"))).as_deref(),
                Some("-86400")
            );
            assert_eq!(
                written("# %c%n").as_deref(),
                Some("# Tue Jul  1 17:30:00 2025\n")
            );
            assert_eq!(
                written("%x|%X|%r|%p").as_deref(),
                Some("07/01/25|17:30:00|05:30:00 PM|PM")
            );
            assert_eq!(written("%A %B %-d %%").as_deref(), Some("Tuesday July 1 %"));
        }

        /// Verifies: REQ-SHELL-308. Technique: partition. Oracle: POSIX
        /// `strftime` (an `E` or `O` modifier the locale has no alternative
        /// for writes the unmodified conversion).
        #[test]
        fn an_alternative_form_is_written_as_its_conversion() {
            assert_eq!(written("%Ec"), written("%c"));
            assert_eq!(written("%EY %Oy %_5Od"), written("%Y %y %_5d"));
            assert_eq!(written("%%E").as_deref(), Some("%E"));
            assert_eq!(written("%E"), None);
        }

        /// Verifies: REQ-SHELL-308. Technique: boundary. Oracle: fish
        /// 4.10.0's `history --show-time` (a text that does not fit 100
        /// bytes with its NUL is written as nothing) and POSIX `strftime`
        /// (0 for an empty text).
        #[test]
        fn a_text_that_fills_the_room_is_written_and_a_longer_or_empty_one_is_not() {
            let fits = "x".repeat(LOCAL_TIME_CAPACITY - 1);
            assert_eq!(written(&fits), Some(fits));
            assert_eq!(written(&"x".repeat(LOCAL_TIME_CAPACITY)), None);
            assert_eq!(written(""), None);
        }

        /// Verifies: REQ-SHELL-308. Technique: boundary. Oracle: fish
        /// 4.10.0's `history --show-time` (a format with a NUL writes
        /// nothing) and jiff's calendar (years -9999 to 9999).
        #[test]
        fn a_format_with_a_nul_or_a_moment_past_the_calendar_writes_nothing() {
            assert_eq!(written("%Y\0"), None);
            assert_eq!(
                format_local_time(i64::MAX, "%Y", &zone_named(Some("UTC0"))),
                None
            );
        }
    }
}

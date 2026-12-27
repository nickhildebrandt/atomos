// SPDX-License-Identifier: Apache-2.0

//! A certificate's horizon (a test's `tls` with `valid_for`, roadmap
//! M3.150): the certificate a server serves for a name, trusted by the
//! roots a client of it holds, stays valid at least so many seconds from
//! the moment it is asked -- the renewal horizon that matters in operation,
//! where "valid now" says nothing of tomorrow.
//!
//! Run as `horizon <host> <port> <name> <roots> <seconds> [--at
//! <instant>]`: by the prober,
//! inside the namespace it asks from, at the machine's address; and on a
//! machine that asks another (`by`), by the name its resolver answers,
//! after OpenSSL's client has judged the certificate trusted. Both read the
//! certificate through the TLS checker's own handshake
//! ([`crate::tls::ends`]), which offers TLS 1.2 and 1.3 here as a client
//! does, and is verified to the roots and the name before its end is read:
//! the horizon of a certificate nobody trusts says nothing. What touches
//! OpenSSL is the TLS checker's, which judges a certificate's lifetime
//! already; this module holds the verb and its judgment alone.
//!
//! A certificate is valid up to and including its `notAfter` (RFC 5280,
//! section 4.1.2.5), so one that ends at `ends` lasts `valid_for` from
//! `at` where `ends - at >= valid_for`. That a horizon can fail is shown
//! where a certificate is served: one of two days fails a horizon of three
//! (the test of the TLS checker's); and the breaking run asks the prober's
//! claim at `--at` one second past the last instant it lasts, `ends -
//! valid_for + 1`, where it must fail by this judgment -- and again with
//! its port closed, as its `tls` is broken.

use std::net::SocketAddrV4;
use std::num::NonZeroU64;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use atomos_error::said;

/// `horizon [--at=INSTANT] HOST PORT NAME ROOTS SECONDS`: whether the
/// certificate the server at the host serves for the name, trusted by the
/// roots, lasts that many seconds from now -- or from the instant, in
/// seconds since the Unix epoch, where one is given: the breaking run's,
/// one second past the last at which it lasts. Where it does, its end is
/// printed, in seconds since the Unix epoch; where it does not, why, on
/// standard error.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn verb(
    server: (&str, u16),
    trusted: (&str, &Path),
    seconds: NonZeroU64,
    at: Option<i64>,
) -> ExitCode {
    match asked(server, trusted, seconds, at) {
        Ok(ends) => {
            println!("{ends}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("horizon: {why}");
            ExitCode::FAILURE
        }
    }
}

/// [`verb`]'s answer: the certificate's end where it lasts, and why where
/// it does not or could not be asked.
pub(crate) fn asked(
    (host, port): (&str, u16),
    (name, roots): (&str, &Path),
    seconds: NonZeroU64,
    at: Option<i64>,
) -> Result<i64, String> {
    // Past `i64`'s seconds no certificate lasts: as long as a horizon gets.
    let valid_for = i64::try_from(seconds.get()).unwrap_or(i64::MAX);
    let at = match at {
        Some(at) => at,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|since| i64::try_from(since.as_secs()).ok())
            .ok_or("the clock is before 1970")?,
    };
    let address = address_of(host, port)?;
    held(address, (name, roots), valid_for, at)
}

/// Whether the certificate the server at `address` serves for `name`,
/// trusted by `roots`, lasts `valid_for` seconds from `at` -- its end where
/// it does, or why not.
pub(crate) fn held(
    address: SocketAddrV4,
    (name, roots): (&str, &Path),
    valid_for: i64,
    at: i64,
) -> Result<i64, String> {
    let ends = crate::tls::ends(address, name, roots)?;
    judged(ends, at, valid_for).map(|()| ends)
}

/// Where `host` is on `port`: an address, or a name resolved as every
/// client of the machine resolves it ([`atomos_https::socket_addresses`]),
/// within the checker's own patience ([`crate::tls::WITHIN`]) -- its first
/// IPv4 address.
fn address_of(host: &str, port: u16) -> Result<SocketAddrV4, String> {
    atomos_https::socket_addresses(host, port, Some(crate::tls::WITHIN))
        .map_err(|error| format!("{host}: {}", said(&error)))?
        .into_iter()
        .find_map(|address| match address {
            std::net::SocketAddr::V4(address) => Some(address),
            std::net::SocketAddr::V6(_) => None,
        })
        .ok_or_else(|| format!("{host} has no IPv4 address"))
}

/// Whether a certificate that ends at `ends` lasts `valid_for` seconds at
/// `at`: valid up to and including its end.
fn lasts(ends: i64, at: i64, valid_for: i64) -> bool {
    ends.checked_sub(at).is_some_and(|left| left >= valid_for)
}

/// The judgment: the certificate lasts `valid_for` from `now` -- or why
/// not, with how long it has left.
fn judged(ends: i64, now: i64, valid_for: i64) -> Result<(), String> {
    if lasts(ends, now, valid_for) {
        return Ok(());
    }
    Err(format!(
        "the certificate ends in {}, within its horizon of {}",
        spoken(ends.saturating_sub(now)),
        spoken(valid_for)
    ))
}

/// A number of seconds as a person reads it: whole days, hours, minutes and
/// seconds, the largest first and none that is nought -- `29d 23h 59min
/// 59s` -- or `0s`, and a sign before a time already past.
fn spoken(seconds: i64) -> String {
    let sign = if seconds < 0 { "-" } else { "" };
    let mut rest = seconds.unsigned_abs();
    let mut parts = Vec::new();
    for (unit, length) in [("d", 86_400), ("h", 3_600), ("min", 60), ("s", 1)] {
        let whole = rest / length;
        rest %= length;
        if whole > 0 {
            parts.push(format!("{whole}{unit}"));
        }
    }
    if parts.is_empty() {
        return "0s".to_owned();
    }
    format!("{sign}{}", parts.join(" "))
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;
    use std::path::Path;
    use std::process::ExitCode;

    use super::{asked, judged, lasts, spoken, verb};

    /// A day, in seconds.
    const DAY: i64 = 86_400;

    /// Boundary value analysis of the horizon at the expiry's boundary
    /// second (RFC 5280, section 4.1.2.5: valid up to and including
    /// `notAfter`): exactly the horizon left lasts, a second less does not,
    /// and a certificate already ended never does.
    #[test]
    fn a_certificate_lasts_its_horizon_to_the_second_and_not_a_second_less() {
        let ends = 1_000 * DAY;
        assert!(
            lasts(ends, ends - 30 * DAY, 30 * DAY),
            "exactly the horizon"
        );
        assert!(lasts(ends, ends - 30 * DAY - 1, 30 * DAY), "a second more");
        assert!(!lasts(ends, ends - 30 * DAY + 1, 30 * DAY), "a second less");
        assert!(!lasts(ends, ends + 1, 1), "ended");
        assert!(lasts(ends, ends - 1, 1), "the last second");
        assert!(
            !lasts(i64::MIN, i64::MAX, 1),
            "no overflow is a lasting one"
        );
    }

    /// Equivalence partition of the judgment, the oracle the definition
    /// above: one that lasts holds, to the boundary second; one that ends
    /// within its horizon fails, saying how long it has left and its
    /// horizon, and so does one that has ended.
    #[test]
    fn the_judgment_holds_where_the_certificate_lasts_and_says_what_is_left_where_not() {
        let ends = 2_000 * DAY;
        assert_eq!(judged(ends, ends - 90 * DAY, 30 * DAY), Ok(()));
        assert_eq!(judged(ends, ends - 30 * DAY, 30 * DAY), Ok(()));
        assert_eq!(
            judged(ends, ends - 29 * DAY - 3_599, 30 * DAY),
            Err("the certificate ends in 29d 59min 59s, within its horizon of 30d".to_owned())
        );
        assert_eq!(
            judged(ends, ends + 5, 60),
            Err("the certificate ends in -5s, within its horizon of 1min".to_owned())
        );
    }

    /// Specification example: the days, hours, minutes and seconds a
    /// horizon is said in, the largest first, nought left out.
    #[test]
    fn a_time_is_said_in_its_largest_units_first_and_nought_left_out() {
        assert_eq!(spoken(0), "0s");
        assert_eq!(spoken(DAY + 61), "1d 1min 1s");
        assert_eq!(spoken(-3_600), "-1h");
    }

    /// Verifies: M3.150. Technique: partition. Oracle: specification.
    ///
    /// Equivalence partition of the host: one with no IPv4 address, and
    /// one that is no name, are said as such before anything is asked of
    /// it, now or at an instant given. Oracle: specification (the verb
    /// asks an IPv4 address alone, as every client of the machine asks).
    #[test]
    fn the_verb_refuses_a_host_that_is_no_ipv4_address_or_name() {
        let sixty = NonZeroU64::new(60).expect("not nought");
        let roots = Path::new("/r");
        // An address of IPv6 alone: none a client of the machine's asks by.
        assert_eq!(
            asked(("::1", 443), ("a", roots), sixty, None),
            Err("::1 has no IPv4 address".to_owned())
        );
        assert_eq!(
            asked(("::1", 443), ("a", roots), sixty, Some(0)),
            Err("::1 has no IPv4 address".to_owned())
        );
        // A name no resolver can be asked, refused before any is: one
        // holding a NUL, which no C string carries.
        assert!(
            asked(("a\0b", 443), ("a", roots), sixty, None)
                .is_err_and(|why| why.starts_with("a\0b: ")),
        );
        assert_eq!(
            format!(
                "{:?}",
                verb(("::1", 443), ("a", roots), sixty, Some(i64::MAX))
            ),
            format!("{:?}", ExitCode::FAILURE)
        );
    }
}

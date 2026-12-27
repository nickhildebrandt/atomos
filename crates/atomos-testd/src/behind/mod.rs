// SPDX-License-Identifier: Apache-2.0

//! The devices a test stands behind a machine -- the scanners of
//! `serve-scanners` ([`crate::scanners`]) and the printers of
//! `serve-printers` ([`crate::printers`]) -- on one network of the test's:
//! a namespace at the far end of a virtual wire whose near end is the
//! machine's own card, made by the test with `ip`. The daemon runs in that
//! namespace and is told its end of the wire, the card; each device puts
//! its address on the card, and the card is set up ([`card`]), one way for
//! every kind of device.
//!
//! What it says is one JSON object a line on its standard output, each with
//! `at`, the microseconds of the machine's monotonic clock (`null` where it
//! could not be read) -- the clock systemd says its units' moments in, so
//! that every program of the test reads one clock. What decides -- the
//! command `ip` ran and what it complained of, a step's refusal, a line and
//! its moment -- is here, covered whole by its tests; what changes the
//! card is [`card`]'s, which a booted machine alone has.

use atomos_json::{Value, json};
use atomos_syscall::time::{ClockId, clock_gettime};

pub(crate) mod card;

/// What `ip`, run as `argv`, did to the card -- whether it `worked`, and
/// what it `said`: nothing to say where it worked, and else the command
/// with what it complained of.
///
/// # Errors
///
/// Where it did not work.
pub(crate) fn changed(argv: &[&str], worked: bool, said: &str) -> Result<(), String> {
    if worked {
        Ok(())
    } else {
        Err(format!("{}: {}", argv.join(" "), said.trim()))
    }
}

/// What a step of a program that stands devices behind the machine, `what`,
/// failed with, said with every cause under it (§5d rule 39): the refusal
/// it ends with. One place for every such refusal, so that the programs'
/// own steps say none of their own -- what runs only on a machine decides
/// nothing.
pub(crate) fn failed<E: std::error::Error>(
    what: impl std::fmt::Display,
) -> impl FnOnce(E) -> String {
    move |error| format!("{what}: {}", atomos_error::said(&error))
}

/// `error` said with every cause under it, where a line says it alone.
pub(crate) fn said_of<E: std::error::Error>(error: E) -> String {
    atomos_error::said(&error)
}

/// The microseconds of the machine's monotonic clock, where it can be read.
pub(crate) fn monotonic() -> Option<u64> {
    let now = clock_gettime(ClockId::Monotonic).ok()?;
    let seconds = u64::try_from(now.tv_sec).ok()?;
    let micros = u64::try_from(now.tv_nsec / 1_000).ok()?;
    Some(seconds * 1_000_000 + micros)
}

/// `fields`, `at` beside them.
pub(crate) fn stamped(fields: &Value, at: Option<u64>) -> Value {
    let mut stamped = fields.clone();
    if let Some(object) = stamped.as_object_mut() {
        object.insert("at".to_owned(), json!(at));
    }
    stamped
}

#[cfg(test)]
mod tests {
    use atomos_json::json;

    use super::stamped;

    // Requirement: `ip` that did not change the card ends the program that
    // stands the devices, saying the command and what it complained of; one
    // that did says nothing. Technique: partition -- it worked, it did not.
    // Oracle: specification, the module's "a card that could not be
    // changed" of `serve-scanners` and `serve-printers`.
    #[test]
    fn a_card_ip_could_not_change_is_said_with_the_command_and_its_complaint() {
        let argv = ["ip", "link", "set", "dev", "scan0", "up"];
        assert_eq!(super::changed(&argv, true, ""), Ok(()));
        assert_eq!(
            super::changed(&argv, false, "Cannot find device \"scan0\"\n"),
            Err("ip link set dev scan0 up: Cannot find device \"scan0\"".to_owned())
        );
    }

    // Requirement: every refusal of the programs that stand devices names
    // the step that failed and says the error with every cause under it
    // (§5d rule 39). Technique: partition -- an error with no cause, one
    // with a cause under it. Oracle: specification, atomos_error::said's
    // form.
    #[test]
    fn a_step_that_failed_is_said_with_every_cause_under_it() {
        let bare = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert_eq!(
            super::failed("the queries' socket")(bare),
            "the queries' socket: connection refused"
        );
        let under = std::io::Error::other(std::io::Error::from(std::io::ErrorKind::NotFound));
        let said = super::failed(format!("scanner {}", 3))(under);
        assert!(said.starts_with("scanner 3: "), "{said}");
        assert!(said.contains("entity not found"), "{said}");
        assert_eq!(
            super::said_of(std::io::Error::from(std::io::ErrorKind::TimedOut)),
            "timed out"
        );
    }

    // Requirement: every line says `at`, the monotonic clock's
    // microseconds, or `null` where it could not be read, so that every
    // program of the test reads one clock; what is no object has no field
    // to put it in, and is said as it is. Technique: partition -- a moment
    // and none, an object and a value that is none. Oracle: specification,
    // and clock_gettime(2) read.
    #[test]
    fn a_line_is_said_with_its_moment_beside_it() {
        assert_eq!(
            stamped(&json!({ "link": "down" }), Some(7)),
            json!({ "link": "down", "at": 7 })
        );
        assert_eq!(
            stamped(&json!({ "link": "up" }), None),
            json!({ "link": "up", "at": null })
        );
        assert_eq!(stamped(&json!("a line"), Some(7)), json!("a line"));
        assert!(super::monotonic().is_some(), "the monotonic clock reads");
    }
}

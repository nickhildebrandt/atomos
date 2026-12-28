// SPDX-License-Identifier: Apache-2.0

//! Why a DHCP client of the prober's holds no address (M3.226): the
//! machine's no -- nothing answered it, or a server turned it away -- told
//! apart from the client's own end, as busybox's client says it.

use std::net::Ipv4Addr;

use crate::answer::{Answer, Ran, Unran};

/// Why a DHCP client of the prober's holds no address, and what it said:
/// the machine's no -- nothing answered it, or a server turned it away --
/// or the client's own end, which says nothing of the machine but that it
/// did not end in time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Unleased {
    /// It gave up, no server having handed it an address within its tries:
    /// busybox's "no lease, failing", no answer.
    Unoffered(String),
    /// It gave up after a server refused the address it asked for -- a
    /// DHCPNAK (RFC 2131, 4.3.2), which busybox says as "received DHCP NAK"
    /// -- and none handed it one after: a refusal.
    Refused(String),
    /// It did not end within its patience, and was ended: no answer.
    Unended(String),
    /// It was not asked, or failed for a reason of its own: a card not
    /// made, a client that could not be started or said another thing.
    Unasked(String),
}

impl Unleased {
    /// The claim's answer where its client was handed nothing for this
    /// reason, said as `framed` words it: no answer where nothing answered
    /// it, a refusal where a server refused it, and not asked -- no outcome
    /// of the machine's -- where the prober's own client failed.
    pub(super) fn answered(self, framed: impl FnOnce(String) -> String) -> Answer {
        match self {
            Self::Unoffered(why) | Self::Unended(why) => Answer::Silent(framed(why)),
            Self::Refused(why) => Answer::Refused(framed(why)),
            Self::Unasked(why) => Answer::Unasked(framed(why)),
        }
    }
}

impl From<Unleased> for String {
    fn from(unleased: Unleased) -> Self {
        match unleased {
            Unleased::Unoffered(why)
            | Unleased::Refused(why)
            | Unleased::Unended(why)
            | Unleased::Unasked(why) => why,
        }
    }
}

/// Why busybox's DHCP client was handed no address, by what it `said`: it
/// gave up ("no lease, failing", as busybox says it at the end of its
/// tries), after a server's refusal where it said "received DHCP NAK"
/// before -- or, where it said neither, it failed for a reason of its own.
/// The one place the client's words are read.
pub(super) fn unleased_in(said: &str) -> fn(String) -> Unleased {
    let said_so = |words: &str| said.lines().any(|line| line.trim_end().ends_with(words));
    if !said_so("no lease, failing") {
        Unleased::Unasked
    } else if said_so("received DHCP NAK") {
        Unleased::Refused
    } else {
        Unleased::Unoffered
    }
}

/// What the DHCP client said when it was asked for an address: the address
/// it was handed -- none where it said none -- or why it holds none: the
/// machine's no, or a reason of the client's own ([`Unleased`]).
pub(super) fn heard(ran: Result<Ran, Unran>) -> Result<Option<Ipv4Addr>, Unleased> {
    let ran = ran.map_err(|unran| match unran {
        Unran::Unanswered(why) => Unleased::Unended(why),
        Unran::Unstarted(why) => Unleased::Unasked(why),
    })?;
    if ran.worked {
        return Ok(ran
            .printed
            .lines()
            .find_map(|line| line.strip_prefix("handed ")?.trim().parse().ok()));
    }
    let said: Vec<&str> = ran.said.lines().filter(|line| !line.is_empty()).collect();
    Err(unleased_in(&ran.said)(format!(
        "the DHCP client failed: {}",
        said.join("; ")
    )))
}

#[cfg(test)]
mod tests {
    use atomos_testkit::timeout::Timeout;

    use super::{Unleased, heard};
    use crate::answer::{Unran, output_within};

    #[test]
    fn the_client_s_address_is_heard_and_a_lease_not_had_is_a_no() {
        let ran = |script: &str| {
            heard(output_within(
                &["sh", "-c", script],
                Timeout::Start.duration(),
            ))
        };
        assert_eq!(
            ran("echo 'udhcpc: started'; echo 'handed 192.0.2.7'"),
            Ok(Some("192.0.2.7".parse().expect("an address")))
        );
        assert_eq!(ran("echo 'udhcpc: lease obtained'"), Ok(None));
        // Given up, as busybox says it: no server answered -- or one
        // refused what was asked for, and none handed another after.
        assert_eq!(
            ran("echo 'udhcpc: no lease, failing' >&2; exit 1"),
            Err(Unleased::Unoffered(
                "the DHCP client failed: udhcpc: no lease, failing".to_owned()
            ))
        );
        assert_eq!(
            ran(
                "printf 'udhcpc: sending select for 192.0.2.7\\nudhcpc: received DHCP \
                 NAK\\nudhcpc: no lease, failing\\n' >&2; exit 1"
            ),
            Err(Unleased::Refused(
                "the DHCP client failed: udhcpc: sending select for 192.0.2.7; udhcpc: received \
                 DHCP NAK; udhcpc: no lease, failing"
                    .to_owned()
            ))
        );
    }

    #[test]
    fn a_client_that_failed_or_never_ran_is_not_the_machine_s_answer() {
        let failed = heard(output_within(
            &[
                "sh",
                "-c",
                "echo 'exec of \"busybox\" failed: No such file or directory' >&2; exit 255",
            ],
            Timeout::Start.duration(),
        ));
        assert_eq!(
            failed,
            Err(Unleased::Unasked(
                "the DHCP client failed: exec of \"busybox\" failed: No such file or directory"
                    .to_owned()
            ))
        );
        let never = heard(output_within(
            &["/nonexistent/ip", "netns"],
            Timeout::Start.duration(),
        ));
        assert!(
            matches!(&never, Err(Unleased::Unasked(why))
                if why.starts_with("/nonexistent/ip could not be run")),
            "{never:?}"
        );
        // Ended at its patience: no answer.
        let ended = "udhcpc did not answer within 20 seconds";
        assert_eq!(
            heard(Err(Unran::Unanswered(ended.to_owned()))),
            Err(Unleased::Unended(ended.to_owned()))
        );
    }
}

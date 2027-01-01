// SPDX-License-Identifier: Apache-2.0

//! The claim that a network's DHCP server tells its clients of no proxy
//! (`proxy-untold`, roadmap M5.61): a client of busybox's asks for option
//! 252, WPAD's, as a Windows client asks for it, and is handed an address
//! and no such option.

use std::time::Duration;

use super::dhcp::{Exchange, exchanged, words};
use super::unleased::{Unleased, heard};
use super::{Prober, Stand};
use crate::answer::{Answer, Ran, Unran, output_within, value};

impl Prober {
    /// `proxy-untold`: whether a client on `network` that asks for option
    /// 252 by its parameter request list, as a Windows client asks for it,
    /// is handed an address and no such option -- asked as
    /// [`Prober::handed`] asks, by a client that takes nothing.
    pub(super) fn untold(&self, network: &str) -> Answer {
        let Some(side) = self.side(network) else {
            return Answer::Unasked(format!("not asked: no wire is on {network}"));
        };
        if let Some(why) = self.absent.get(network) {
            return Answer::Unasked(format!("not asked: {why}"));
        }
        if let Stand::Not(why) = &side.stand {
            return Answer::Unasked(format!("not asked: {network}: {why}"));
        }
        let mut argv = exchanged(&side.namespace, Exchange::Said, (3, 2), None);
        argv.extend(["-O".to_owned(), PROXY_OPTION.to_string()]);
        proxy_untold(
            network,
            output_within(&words(&argv), Duration::from_secs(20)),
        )
    }
}

/// DHCP's option of a proxy's configuration's address, WPAD's
/// (draft-ietf-wrec-wpad-01, 4.2.1), which busybox's client gives its
/// script as `wpad` -- as `opt252` where it knows no name for it.
const PROXY_OPTION: u8 = 252;

/// The answer to whether a client that asked for [`PROXY_OPTION`] on
/// `network` was handed an address and no such option, by what it `ran`
/// -- its `handed.sh` saying each -- read as [`heard`] reads it. Where it
/// held, the address is its raw answer. Nothing handed is no answer where
/// no server answered the client, a refusal where one refused it.
fn proxy_untold(network: &str, ran: Result<Ran, Unran>) -> Answer {
    let told = ran.as_ref().ok().and_then(|ran| {
        ran.printed
            .lines()
            .find_map(|line| line.strip_prefix("proxy "))
            .map(|told| told.trim().to_owned())
    });
    match (heard(ran), told) {
        (Ok(_), Some(told)) => Answer::compared(
            false,
            format!(
                "{network}'s DHCP server tells a client of a proxy's configuration at {told} \
                 (option {PROXY_OPTION})"
            ),
            format!("no option {PROXY_OPTION}"),
            told,
        ),
        (Ok(Some(address)), None) => Answer::Ok(value(address.to_string())),
        (Ok(None), None) => {
            Answer::Failed(format!("nothing hands a client an address on {network}"))
        }
        (Err(Unleased::Unoffered(_)), _) => {
            Answer::Silent(format!("nothing hands a client an address on {network}"))
        }
        (Err(Unleased::Refused(_)), _) => Answer::Refused(format!(
            "a server on {network} refuses a client the address it asks for (DHCPNAK), and \
             nothing hands it another"
        )),
        (Err(why @ (Unleased::Unended(_) | Unleased::Unasked(_))), _) => {
            why.answered(|why| format!("not asked: {why}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_testkit::timeout::Timeout;

    use super::super::dhcp::HANDED_TO;
    use super::proxy_untold;
    use crate::answer::{Answer, output_within, value};

    /// Verifies: REQ-NET-609. Technique: decision table, the client's
    /// script run as busybox's client runs it -- handed an address and no
    /// option 252, handed one with it by its name and by its number,
    /// handed none -- and a client that could not be run. Oracle:
    /// specification (no option 252 on a network that declares no proxy;
    /// busybox's client names option 252 `wpad`, or `opt252`).
    #[test]
    fn a_client_told_of_a_proxy_fails_the_claim_and_one_told_of_none_holds_it() {
        let bound = |environment: &[&str]| {
            let mut argv = vec!["env", "ip=192.0.2.7", "serverid=192.0.2.1"];
            argv.extend(environment);
            argv.extend(["sh", "-c", HANDED_TO, "handed.sh", "bound"]);
            proxy_untold("lan", output_within(&argv, Timeout::Start.duration()))
        };
        assert_eq!(bound(&[]), Answer::Ok(value("192.0.2.7")));
        for environment in ["wpad=http://wpad/wpad.dat", "opt252=687474703a2f2f77706164"] {
            let told = environment.split_once('=').map_or("", |(_, told)| told);
            assert_eq!(
                bound(&[environment]),
                Answer::compared(
                    false,
                    format!(
                        "lan's DHCP server tells a client of a proxy's configuration at {told} \
                         (option 252)"
                    ),
                    "no option 252".to_owned(),
                    told.to_owned(),
                ),
                "{environment}"
            );
        }
        let unleased = proxy_untold(
            "lan",
            output_within(
                &["sh", "-c", "echo 'udhcpc: no lease, failing' >&2; exit 1"],
                Timeout::Start.duration(),
            ),
        );
        assert_eq!(
            unleased,
            Answer::Silent("nothing hands a client an address on lan".to_owned())
        );
        let unrun = proxy_untold(
            "lan",
            output_within(&["/nonexistent/udhcpc"], Timeout::Start.duration()),
        );
        assert!(
            matches!(&unrun, Answer::Unasked(why)
                if why.starts_with("not asked: /nonexistent/udhcpc could not be run")),
            "{unrun:?}"
        );
    }

    /// Verifies: REQ-NET-609. Technique: partition, a prober standing on no
    /// wire, one whose wire on `lan` is absent, one that stands on it as
    /// nothing, and one standing as a client on `lan` in a namespace this
    /// test has not made. Oracle: specification (docs/boot/testd.md's
    /// `proxy-untold`: not asked, saying why, where the prober cannot ask).
    #[test]
    fn a_proxy_is_asked_of_the_network_the_claim_names_from_its_side() {
        use super::super::tests::{on_lan, standing_nowhere};
        assert_eq!(
            standing_nowhere().untold("lan"),
            Answer::Unasked("not asked: no wire is on lan".to_owned())
        );
        let mut absent = on_lan();
        absent
            .absent
            .insert("lan".to_owned(), "its cable is out".to_owned());
        assert_eq!(
            absent.untold("lan"),
            Answer::Unasked("not asked: its cable is out".to_owned())
        );
        let mut standing_as_nothing = on_lan();
        standing_as_nothing.sides[0].stand = super::super::Stand::Not("asleep");
        assert_eq!(
            standing_as_nothing.untold("lan"),
            Answer::Unasked("not asked: lan: asleep".to_owned())
        );
        let unmade = on_lan().untold("lan");
        assert!(
            matches!(&unmade, Answer::Unasked(why) if why.starts_with("not asked: ")),
            "{unmade:?}"
        );
    }
}

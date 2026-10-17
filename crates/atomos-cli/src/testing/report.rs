// SPDX-License-Identifier: Apache-2.0

//! What the two daemons said, made one answer per claim.
//!
//! The image's own daemon answers what can be asked from inside it and says
//! the rest is asked elsewhere; the prober asks that rest from the networks.
//! Each claim the image carries gets exactly one answer here: the prober's
//! where it asked, the image's where it answered, and otherwise that nobody
//! asked it -- which is never a pass.
//!
//! The lines are the test daemon's specification (`docs/boot/testd.md`),
//! found anywhere on a line of a serial log: a console interleaves what the
//! kernel and the journal say, and the journal says a line again when it
//! forwards it. A claim answered twice is answered by its last line.

use std::collections::BTreeMap;

/// How a claim came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    /// It holds.
    Held,
    /// It does not, and why.
    Failed(String),
    /// Nobody asked it, and why not.
    Unasked(String),
    /// It is asked from inside the machine, and an image built without
    /// `--test` has no daemon in it to ask: said once for all of them.
    Inside,
    /// It is about what is not built, and what.
    Unbuilt(String),
}

/// One claim the image carries, and its answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Claim {
    pub(crate) id: String,
    /// The declaration it came from: a field and a line, or `-` for none.
    pub(crate) origin: String,
    pub(crate) answer: Answer,
}

/// What one daemon said of one claim.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Said {
    Ok,
    Failed(String),
    Elsewhere(String),
    Unbuilt(String),
}

/// Every claim in `claims` -- the image's claims file -- with its answer from
/// what the image said and what the prober said; `image` is `None` for an
/// image with no daemon in it.
///
/// `handed` is the artefact the command was handed, as a configuration names
/// it in `output`: the claim that the build wrote that one is answered by the
/// file being there, which is the one claim about the build's files this
/// command can answer.
pub(crate) fn answers(claims: &str, image: Option<&str>, prober: &str, handed: &str) -> Vec<Claim> {
    let from_the_image = image.map(|said| heard(said, "TESTD ")).unwrap_or_default();
    let from_the_prober = heard(prober, "TESTD probed ");
    claims
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let id = fields.next()?.to_owned();
            let origin = fields.nth(1)?.to_owned();
            let artefact = match (fields.next(), fields.next()) {
                (Some("artefact"), Some(kind)) => Some(kind),
                _ => None,
            };
            // The prober's answer where it asked, and otherwise the image's.
            let said = match from_the_prober.get(&id) {
                Some(asked @ (Said::Ok | Said::Failed(_))) => Some(asked),
                _ => from_the_image.get(&id),
            };
            let answer = match (said, artefact) {
                (Some(Said::Elsewhere(_)) | None, Some(kind)) if kind == handed => Answer::Held,
                (Some(Said::Elsewhere(_)) | None, Some(kind)) => Answer::Unasked(format!(
                    "about the {kind} the build wrote, and this command was handed the \
                     {handed}: `atomos build --test` asks it"
                )),
                (Some(Said::Ok), _) => Answer::Held,
                (Some(Said::Failed(why)), _) => Answer::Failed(why.clone()),
                (Some(Said::Unbuilt(why)), _) => Answer::Unbuilt(why.clone()),
                (Some(Said::Elsewhere(why)), None) => {
                    Answer::Unasked(format!("{why}, and the prober did not ask it"))
                }
                (None, None) if image.is_none() => Answer::Inside,
                (None, None) => Answer::Unasked("neither daemon answered it".to_owned()),
            };
            Some(Claim { id, origin, answer })
        })
        .collect()
}

/// Whether a daemon has said its last line -- the image's summary, or the
/// prober's -- and ended it. A log is read while it is written, and a line
/// reaches it in more than one write: `TESTD summary 72` is a summary not yet
/// said.
pub(crate) fn summed_up(said: &str, prefix: &str) -> bool {
    let whole = &said[..said.rfind('\n').map_or(0, |end| end + 1)];
    whole.lines().any(|line| {
        line.find(prefix)
            .is_some_and(|at| line[at + prefix.len()..].starts_with("summary "))
    })
}

/// Why a daemon could ask nothing at all, where it said so: `TESTD nothing`
/// for a claims file it could not open, `TESTD probed nothing` for wires the
/// prober could not stand on. A last line as much as a summary is.
pub(crate) fn could_not(said: &str, prefix: &str) -> Option<String> {
    let whole = &said[..said.rfind('\n').map_or(0, |end| end + 1)];
    whole.lines().find_map(|line| {
        let at = line.find(prefix)?;
        // A space after the word for the daemon's own claims, a tab for the
        // prober's: what follows is the reason either way.
        line[at + prefix.len()..]
            .strip_prefix("nothing")
            .filter(|why| why.starts_with([' ', '\t']))
            .map(|why| why.trim().to_owned())
    })
}

/// What a daemon said of each claim, by its id: every line that begins with
/// `prefix` -- the image's `TESTD `, the prober's `TESTD probed ` -- and then
/// what it found and the claim, `<id> [<origin>]`, and after a tab why.
fn heard(said: &str, prefix: &str) -> BTreeMap<String, Said> {
    let mut heard = BTreeMap::new();
    for line in said.lines() {
        let Some(at) = line.find(prefix) else {
            continue;
        };
        let rest = &line[at + prefix.len()..];
        let Some((found, rest)) = rest.split_once(' ') else {
            continue;
        };
        let (claim, why) = rest.split_once('\t').unwrap_or((rest, ""));
        let Some((id, _origin)) = claim.split_once(" [") else {
            continue;
        };
        let why = why.trim_end().to_owned();
        let said = match found {
            "ok" => Said::Ok,
            "failed" => Said::Failed(why),
            "elsewhere" => Said::Elsewhere(why),
            "unbuilt" => Said::Unbuilt(why),
            _ => continue,
        };
        heard.insert(id.to_owned(), said);
    }
    heard
}

#[cfg(test)]
mod tests {
    use super::{Answer, answers, could_not, summed_up};

    const CLAIMS: &str = "system:hostname/live\t4\tsystem.hostname:4\tcommand-contains\tgw\thostname\n\
        dns:reaches/9.9.9.9\t4\tdns.upstream:12\tdns-resolves\ta.root-servers.net\n\
        ssh:reachable/private\t4\tssh.reachable_from:20\tport-open\tprivate\ttcp/22\tprivate\n\
        ssh:reachable/uplink\t4\tssh.reachable_from:20\tport-closed\tuplink\ttcp/22\tuplink\n\
        first_boot:runs_once\t4\tstorage.pools:-\tunbuilt\twhy\tunit-active\tx\n\
        services:ntp/dmz\t4\tnetworks.role:31\tport-open\tdmz\tudp/123\tdmz\n\
        output:built/qcow2\t1\toutput:-\tartefact\tqcow2\n\
        output:built/raw\t1\toutput:-\tartefact\traw\n";

    /// What the image said, as the document shows it, with what a console
    /// puts around it: the kernel's time, the journal's line again.
    const IMAGE: &str = "[    3.1] Welcome to gw!\n\
        TESTD ok system:hostname/live [system.hostname:4]\n\
        [   12.0] atomos-testd[431]: TESTD failed dns:reaches/9.9.9.9 [dns.upstream:12]\tnothing matched\n\
        TESTD elsewhere ssh:reachable/private [ssh.reachable_from:20]\ta port is answered from a network, not from here\n\
        TESTD elsewhere ssh:reachable/uplink [ssh.reachable_from:20]\ta port is answered from a network, not from here\n\
        TESTD elsewhere services:ntp/dmz [networks.role:31]\ta port is answered from a network, not from here\n\
        TESTD unbuilt first_boot:runs_once [storage.pools:-]\tthe machine ID on the ESP is not built\n\
        TESTD elsewhere output:built/qcow2 [output:-]\twhat the build produced is beside the build\n\
        TESTD elsewhere output:built/raw [output:-]\twhat the build produced is beside the build\n\
        TESTD summary 1 answered, 1 failed, 3 elsewhere, 1 unbuilt\n";

    /// The prober's report, with its own machine's claims before it, which
    /// are about the prober and not counted.
    const PROBER: &str = "TESTD ok system:hostname/live [system.hostname:2]\n\
        TESTD failed dns:reaches/9.9.9.9 [dns.upstream:1]\tthe prober's own\n\
        TESTD summary 1 answered, 1 failed\n\
        TESTD probing: on every wire, waiting for the machine\n\
        TESTD probed ok ssh:reachable/private [ssh.reachable_from:20]\n\
        TESTD probed failed services:ntp/dmz [networks.role:31]\tudp/123 at 172.16.20.1 does not answer from dmz\n\
        TESTD probed summary 2 answered, 1 failed\n";

    fn answer<'a>(claims: &'a [super::Claim], id: &str) -> &'a Answer {
        &claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} has an answer"))
            .answer
    }

    #[test]
    fn every_claim_has_one_answer_the_prober_s_where_it_asked() {
        let claims = answers(CLAIMS, Some(IMAGE), PROBER, "qcow2");
        assert_eq!(claims.len(), 8, "one per claim the image carries");
        assert_eq!(
            answer(&claims, "output:built/qcow2"),
            &Answer::Held,
            "the file the command was handed is there"
        );
        assert!(matches!(
            answer(&claims, "output:built/raw"),
            Answer::Unasked(why) if why.contains("`atomos build --test` asks it")
        ));
        assert_eq!(answer(&claims, "system:hostname/live"), &Answer::Held);
        assert_eq!(
            answer(&claims, "dns:reaches/9.9.9.9"),
            &Answer::Failed("nothing matched".to_owned()),
            "the image's own answer, not the prober's about itself"
        );
        assert_eq!(answer(&claims, "ssh:reachable/private"), &Answer::Held);
        assert_eq!(
            answer(&claims, "services:ntp/dmz"),
            &Answer::Failed("udp/123 at 172.16.20.1 does not answer from dmz".to_owned())
        );
        assert_eq!(
            answer(&claims, "first_boot:runs_once"),
            &Answer::Unbuilt("the machine ID on the ESP is not built".to_owned())
        );
        assert_eq!(
            answer(&claims, "ssh:reachable/uplink"),
            &Answer::Unasked(
                "a port is answered from a network, not from here, and the prober did not ask it"
                    .to_owned()
            ),
            "elsewhere, and nobody there: never a pass"
        );
        assert_eq!(
            claims
                .iter()
                .find(|claim| claim.id == "dns:reaches/9.9.9.9")
                .map(|claim| claim.origin.as_str()),
            Some("dns.upstream:12")
        );
    }

    #[test]
    fn an_image_without_a_daemon_is_answered_only_from_outside() {
        let claims = answers(CLAIMS, None, PROBER, "qcow2");
        assert_eq!(answer(&claims, "ssh:reachable/private"), &Answer::Held);
        assert_eq!(answer(&claims, "system:hostname/live"), &Answer::Inside);
    }

    #[test]
    fn a_claim_answered_twice_is_answered_by_its_last_line() {
        let said = "TESTD failed system:hostname/live [system.hostname:4]\tnot yet\n\
                    TESTD ok system:hostname/live [system.hostname:4]\n";
        assert_eq!(
            answer(
                &answers(CLAIMS, Some(said), "", "qcow2"),
                "system:hostname/live"
            ),
            &Answer::Held
        );
    }

    #[test]
    fn a_daemon_that_can_ask_nothing_says_why_and_that_is_its_last_line() {
        let said = "TESTD probing: on every wire\n\
                    TESTD probed nothing\tprivate: no card has the address 52:54:00:a1:00:01\n";
        assert_eq!(
            could_not(said, "TESTD probed "),
            Some("private: no card has the address 52:54:00:a1:00:01".to_owned())
        );
        assert_eq!(
            could_not(
                "TESTD nothing /usr/lib/atomos/expectations could not be read\n",
                "TESTD "
            ),
            Some("/usr/lib/atomos/expectations could not be read".to_owned())
        );
        assert_eq!(could_not(IMAGE, "TESTD "), None);
        assert_eq!(could_not(PROBER, "TESTD probed "), None);
        assert_eq!(
            could_not("TESTD probed nothing\tprivate", "TESTD probed "),
            None,
            "a line not yet ended"
        );
    }

    #[test]
    fn a_daemon_has_summed_up_once_its_summary_line_is_there() {
        assert!(summed_up(IMAGE, "TESTD "));
        assert!(!summed_up(IMAGE, "TESTD probed "));
        assert!(summed_up(PROBER, "TESTD probed "));
        assert!(summed_up(PROBER, "TESTD "), "the prober's own summary");
        assert!(!summed_up("TESTD ok a [b]\n", "TESTD "));
        assert!(
            !summed_up("TESTD ok a [b]\nTESTD summary 72", "TESTD "),
            "a line not yet ended"
        );
    }
}

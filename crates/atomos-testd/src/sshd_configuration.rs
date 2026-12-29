// SPDX-License-Identifier: Apache-2.0

//! What the daemon says of sshd's own reading of its configuration: the
//! lines of `sshd -T` (sshd(8)), each a keyword in lower case and its value,
//! of the keywords a claim names, compared whole with the values it gives --
//! read here, not by a claim's script through `awk`, which the image does
//! not carry (archreview-r26 R26-6).

use crate::answer::{Answer, PATIENCE, output_within};

/// The answer to an `sshd-reads` claim: each keyword of `read` read with
/// the values given with it. A claim of no keyword at all asks nothing,
/// and fails: one that held would say nothing of sshd.
pub(crate) fn about(read: &[(String, String)]) -> Answer {
    if read.is_empty() {
        return Answer::Failed("no keywords, each with a value, are asked".to_owned());
    }
    let ran = output_within(&["sshd", "-T"], PATIENCE);
    answered(read, ran.map(|ran| (ran.worked, ran.printed, ran.said)))
}

/// The answer from what `sshd -T` did: whether it worked, what it printed
/// and what it said; or why it could not be run.
fn answered(read: &[(String, String)], ran: Result<(bool, String, String), String>) -> Answer {
    match ran {
        Ok((true, printed, _)) => judged(read, &printed),
        Ok((false, _, said)) => {
            Answer::Failed(format!("sshd -T read no configuration: {}", said.trim()))
        }
        Err(why) => Answer::Failed(format!("sshd -T could not be run: {why}")),
    }
}

/// Whether `printed`, what `sshd -T` printed, has for each keyword of
/// `read` -- each with a value -- exactly its values, in order.
fn judged(read: &[(String, String)], printed: &str) -> Answer {
    let mut keywords: Vec<&str> = Vec::new();
    for (keyword, _) in read {
        if !keywords.contains(&keyword.as_str()) {
            keywords.push(keyword);
        }
    }
    let said = |values: &dyn Fn(&str) -> Vec<String>| {
        keywords
            .iter()
            .map(|keyword| match values(keyword).as_slice() {
                [] => format!("no {keyword}"),
                values => format!("{keyword} {}", values.join(", ")),
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    let expected = said(&|keyword| {
        read.iter()
            .filter(|(read, _)| read == keyword)
            .map(|(_, value)| value.clone())
            .collect()
    });
    let found = said(&|keyword| {
        printed
            .lines()
            .filter_map(|line| line.split_once(' '))
            .filter(|(read, _)| *read == keyword)
            .map(|(_, value)| value.to_owned())
            .collect()
    });
    Answer::compared(
        expected == found,
        format!("sshd reads {found}"),
        expected,
        found,
    )
}

#[cfg(test)]
mod tests {
    use super::{about, answered, judged};
    use crate::answer::Answer;

    /// Keywords, each with its value, as a claim reads them.
    fn pairs(read: &[(&str, &str)]) -> Vec<(String, String)> {
        read.iter()
            .map(|(keyword, value)| ((*keyword).to_owned(), (*value).to_owned()))
            .collect()
    }

    const KEY: &str = "/run/atomos-ssh-host-key-agent/ssh_host_ed25519_key";
    const AGENT: &str = "/run/atomos-ssh-host-key-agent/socket";

    #[test]
    fn each_keyword_is_read_exactly_with_its_values_or_the_claim_fails_saying_what_was() {
        // Technique: equivalence partitioning of what sshd read of a
        // keyword -- exactly the values, another, one more, none. Oracle:
        // sshd(8) `-T`, a keyword in lower case and its value a line.
        let fields = pairs(&[("hostkey", KEY), ("hostkeyagent", AGENT)]);
        let read = |printed: &str| judged(&fields, printed);
        assert_eq!(
            read(&format!("port 22\nhostkey {KEY}\nhostkeyagent {AGENT}\n")).word(),
            "ok"
        );
        for wrong in [
            format!("hostkey /etc/ssh/ssh_host_ed25519_key\nhostkeyagent {AGENT}"),
            format!("hostkey {KEY}"),
            format!("hostkey {KEY}\nhostkey /etc/ssh/ssh_host_rsa_key\nhostkeyagent {AGENT}"),
            "port 22".to_owned(),
        ] {
            assert_eq!(read(&wrong).word(), "failed", "{wrong}");
        }
        let Answer::Compared(said) = read(&format!("hostkey {KEY}\nhostkey /x\n")) else {
            panic!("compared");
        };
        assert_eq!(
            said.expected,
            format!("hostkey {KEY}; hostkeyagent {AGENT}")
        );
        assert_eq!(said.found, format!("hostkey {KEY}, /x; no hostkeyagent"));
        // A keyword given twice is read twice, in order.
        assert_eq!(
            judged(
                &pairs(&[("hostkey", "/a"), ("hostkey", "/b")]),
                "hostkey /a\nhostkey /b\n"
            )
            .word(),
            "ok"
        );
        assert_eq!(
            judged(
                &pairs(&[("hostkey", "/a"), ("hostkey", "/b")]),
                "hostkey /b\nhostkey /a\n"
            )
            .word(),
            "failed"
        );
    }

    #[test]
    fn what_sshd_could_not_read_or_was_not_run_to_read_fails_with_its_reason() {
        let fields = pairs(&[("hostkey", KEY)]);
        assert_eq!(
            answered(
                &fields,
                Ok((true, format!("hostkey {KEY}\n"), String::new()))
            )
            .word(),
            "ok"
        );
        let Answer::Failed(why) = answered(
            &fields,
            Ok((
                false,
                String::new(),
                "/etc/ssh/sshd_config: line 3: Bad\n".to_owned(),
            )),
        ) else {
            panic!("an unread configuration fails");
        };
        assert_eq!(
            why,
            "sshd -T read no configuration: /etc/ssh/sshd_config: line 3: Bad"
        );
        let Answer::Failed(why) = answered(&fields, Err("no sshd".to_owned())) else {
            panic!("no sshd fails");
        };
        assert_eq!(why, "sshd -T could not be run: no sshd");
        // Asked of this machine, whatever its sshd is or is not: a host key
        // no machine names is not what it reads.
        let asked = about(&pairs(&[("hostkey", "/atomos-nowhere")]));
        assert_eq!(asked.word(), "failed", "{asked:?}");
    }

    #[test]
    fn a_claim_of_no_pairs_is_not_asked_of_sshd() {
        let Answer::Failed(why) = about(&[]) else {
            panic!("no pairs fails");
        };
        assert_eq!(why, "no keywords, each with a value, are asked");
        // A keyword without its value, or no keyword at all, is no claim:
        // the reader refuses it at its field, and nothing is asked.
        assert_eq!(
            crate::tests::read("a:b", "sshd-reads", &["hostkey"]).map(|_| ()),
            Err(
                "claims, line 1, field 6: a `sshd-reads` claim has the keyword's value there, \
                 and its line ends before it"
                    .to_owned()
            )
        );
        assert_eq!(
            crate::tests::read("a:b", "sshd-reads", &[]).map(|_| ()),
            Err(
                "claims, line 1, field 5: a `sshd-reads` claim has a keyword there, and its \
                 line ends before it"
                    .to_owned()
            )
        );
    }
}

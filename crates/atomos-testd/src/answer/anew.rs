// SPDX-License-Identifier: Apache-2.0

//! The claim that the machine's resolver answers the world anew
//! (`answers-anew`, `dns:answers_for_the_world`): what it kept of the name
//! forgotten through atomos's own client of Unbound's control socket, and
//! the name asked of it (roadmap M5.248, measurement 0440).

use std::path::Path;

use atomos_error::said;

use super::running::output_of;
use super::{Answer, complaint, content, heard};

/// The claim about the machine's resolver as the world reaches it
/// (`dns:answers_for_the_world`): what it kept of the name forgotten, and
/// the name asked of it anew -- its answer holds the address the world
/// gives it. Kept, the answer would hold whatever became of the way out
/// since; forgotten, it is the resolver's to ask of its servers now, which
/// a way out cut and back that left it unable to is caught by
/// (measurement 0440). Held, it is said with what `dig` printed, the
/// answer it held by.
pub(super) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    let ("answers-anew", [name, answer]) = (kind, fields) else {
        return None;
    };
    Some(
        answered_anew(
            name,
            answer,
            (Path::new(atomos_unbound_control::SOCKET), "dig"),
        )
        .map_or_else(Answer::Failed, |printed| Answer::Ok(content(printed))),
    )
}

/// What the resolver behind `socket` kept of `name` forgotten, and `name`
/// asked of the machine's resolver by `asker` as `dig` is asked, three
/// seconds and one try, the answer printed with the reply's header and
/// its pseudo-section: what it printed, where the answer holds `answer`,
/// or [`why_not`] says why not.
fn answered_anew(
    name: &str,
    answer: &str,
    (socket, asker): (&Path, &str),
) -> Result<String, String> {
    forgotten(name, socket)?;
    let ran = output_of(&[
        asker,
        "+time=3",
        "+tries=1",
        "+noall",
        "+comments",
        "+answer",
        name,
    ])?;
    if ran
        .printed
        .lines()
        .any(|line| !line.starts_with(';') && line.split_whitespace().last() == Some(answer))
    {
        Ok(ran.printed)
    } else {
        Err(format!(
            "{name}, forgotten and asked anew, was not answered with {answer}: {}",
            why_not(&ran.said)
        ))
    }
}

/// Why a reply held no answer, from what `dig` printed and complained of:
/// the reply's header -- its status -- and the Extended DNS Error Unbound
/// gave with it (RFC 8914, `ede: yes`), which name the failure it kept or
/// met; where it printed neither -- no reply came -- all it said.
fn why_not(said: &str) -> String {
    let lines: Vec<&str> = said
        .lines()
        .filter_map(|line| {
            line.strip_prefix(";; ->>HEADER<<- ")
                .or_else(|| line.strip_prefix("; "))
                .filter(|kept| kept.starts_with("opcode:") || kept.starts_with("EDE:"))
        })
        .collect();
    let kept = if lines.is_empty() {
        said.to_owned()
    } else {
        lines.join("\n")
    };
    match complaint(&kept) {
        nothing if nothing.is_empty() => heard(&nothing),
        why => why,
    }
}

/// How long Unbound may take to forget a name: it answers its control
/// socket at once, within a millisecond.
const FORGOTTEN_WITHIN: std::time::Duration = std::time::Duration::from_secs(2);

/// What the resolver behind `socket` kept of `name` forgotten, through
/// atomos's own client of Unbound's control socket (`flush <name>`,
/// decision 0313): its addresses, its aliases and the failure it kept for
/// it.
fn forgotten(name: &str, socket: &Path) -> Result<(), String> {
    use atomos_unbound_control::command::{Command, line};
    use atomos_unbound_control::reply::Reply;
    let parsed = name
        .parse()
        .map_err(|error| format!("{name:?} is no name to ask: {}", said(&error)))?;
    let command = Command::Flush(parsed);
    let told = line(&command);
    // Judged already: `tell` reads the answer as the command's.
    match atomos_unbound_control::tell(socket, &command, FORGOTTEN_WITHIN) {
        Ok(Reply::Done) => Ok(()),
        Ok(Reply::Said(text) | Reply::Refused(text)) => {
            Err(format!("the resolver refused {told}: {}", text.trim_end()))
        }
        Err(error) => Err(format!(
            "the resolver could not be told {told}: {}",
            said(&error)
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Answer, about};

    /// An Unbound of the test's own on a socket in `at`: it takes one
    /// request, accepted through atomos-serving's one accept (decision
    /// 0381), and answers `reply`; joined, what it was told.
    fn unbound_answering(
        at: &Path,
        reply: &'static [u8],
    ) -> (std::path::PathBuf, std::thread::JoinHandle<Vec<u8>>) {
        use std::io::{Read as _, Write as _};

        use atomos_serving::accepting::{Accepted, Accepting, Polled};
        use atomos_syscall::event::{PollFd, PollFlags, poll};
        use atomos_syscall::time::Timespec;
        use atomos_testkit::timeout::Timeout;

        let socket = at.join("control");
        let listening = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
        listening
            .set_nonblocking(true)
            .expect("a socket that does not wait");
        let serving = std::thread::spawn(move || {
            let mut polled =
                Polled::new(Accepting::new(listening, "control")).expect("the socket watched");
            let within = Timespec::from(Timeout::Answer.duration());
            let mut stream = loop {
                {
                    let mut ready = [PollFd::new(&polled, PollFlags::IN)];
                    assert_eq!(
                        poll(&mut ready, Some(&within)),
                        Ok(1),
                        "the claim's connection within its timeout"
                    );
                }
                let taken = polled.taken().expect("what the socket brought");
                if let Some(Accepted::Connection(stream)) = taken.into_iter().next() {
                    break stream;
                }
            };
            let mut told = Vec::new();
            let mut chunk = [0; 256];
            while !told.ends_with(b"\n") {
                let read = stream.read(&mut chunk).expect("the request");
                assert_ne!(read, 0, "the request ended before its line did: {told:?}");
                told.extend_from_slice(&chunk[..read]);
            }
            stream.write_all(reply).expect("the reply");
            told
        });
        (socket, serving)
    }

    /// Verifies: REQ-UNBOUND-23. Technique: partition. Oracle: specification.
    #[test]
    fn a_name_asked_anew_is_forgotten_first_and_its_answer_holds_the_world_s_address() {
        // Asked of nobody -- neither the machine's resolver nor its control
        // socket -- where the name is none: the claim understood, and
        // failed, saying why.
        let answer = about("answers-anew", &["a..example", "192.0.2.7"]);
        assert!(
            matches!(
                &answer,
                Some(Answer::Failed(why)) if why.contains("\"a..example\" is no name to ask")
            ),
            "{answer:?}"
        );
        // No resolver to tell: said, and nothing asked.
        let why = super::answered_anew(
            "reached.example",
            "192.0.2.7",
            (Path::new("/nowhere"), "echo"),
        )
        .expect_err("nobody listens");
        assert!(
            why.starts_with("the resolver could not be told flush reached.example: "),
            "{why}"
        );

        let at = atomos_testkit::shallow::directory("answers-anew").expect("a directory");
        // Refused: said, with Unbound's own words, and nothing asked.
        let (socket, serving) = unbound_answering(at.path(), b"error unknown command\n");
        let why = super::answered_anew("reached.example", "192.0.2.7", (&socket, "echo"))
            .expect_err("refused");
        assert_eq!(
            why,
            "the resolver refused flush reached.example: error unknown command"
        );
        assert_eq!(
            serving.join().expect("served"),
            b"UBCT1 flush reached.example\n"
        );
        // Forgotten, the name is asked as dig is asked -- here by `echo`,
        // which prints what it is handed on a line: the claim holds where
        // the line's last word is the answer, with what was printed, and
        // fails saying what it printed where not.
        for (answer, held) in [
            (
                "reached.example",
                Ok("+time=3 +tries=1 +noall +comments +answer reached.example\n".to_owned()),
            ),
            (
                "192.0.2.7",
                Err(
                    "reached.example, forgotten and asked anew, was not answered with \
                     192.0.2.7: +time=3 +tries=1 +noall +comments +answer reached.example"
                        .to_owned(),
                ),
            ),
            (
                "example",
                Err(
                    "reached.example, forgotten and asked anew, was not answered with \
                     example: +time=3 +tries=1 +noall +comments +answer reached.example"
                        .to_owned(),
                ),
            ),
        ] {
            std::fs::remove_file(&socket).expect("the last socket taken away");
            let (socket, serving) = unbound_answering(at.path(), b"ok\n");
            assert_eq!(
                super::answered_anew("reached.example", answer, (&socket, "echo")),
                held
            );
            assert_eq!(
                serving.join().expect("served"),
                b"UBCT1 flush reached.example\n"
            );
        }
    }

    /// Verifies: REQ-UNBOUND-23. Technique: partition. Oracle: specification.
    #[test]
    fn a_name_not_answered_says_the_reply_s_status_and_the_resolver_s_reason() {
        // A reply: its status and Unbound's Extended DNS Error, nothing
        // else of what dig printed.
        let printed = "\
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 4711
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; EDE: 9 (DNSKEY Missing): (validation failure)
";
        assert_eq!(
            super::why_not(printed),
            "opcode: QUERY, status: SERVFAIL, id: 4711; EDE: 9 (DNSKEY Missing): (validation \
             failure)"
        );
        // No reply: all dig said instead.
        assert_eq!(
            super::why_not(";; communications error to 127.0.0.1#53: timed out\n"),
            ";; communications error to 127.0.0.1#53: timed out"
        );
        assert_eq!(super::why_not("\n"), "it printed nothing");
    }
}

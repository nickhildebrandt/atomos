// SPDX-License-Identifier: Apache-2.0

//! Asking a person for the vault's passphrase, through systemd's password
//! agents -- the console's, and the serial line's the image adds.
//!
//! Spoken here rather than run as `systemd-ask-password`, which §3 forbids
//! our code to call. The protocol is two things
//! (<https://systemd.io/PASSWORD_AGENTS/>): a file in the directory the agents
//! watch, saying what is asked and where to answer, and a datagram socket the
//! answer comes to -- `+` and the passphrases, each ended by a NUL, or `-` for
//! none. Both in that directory, as systemd's own askers put them: an agent
//! sees it and nothing else of `/run` (decision 0327).

use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};

use atomos_secret::SecretBox;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

/// Where systemd's password agents look for questions.
pub(crate) const QUESTIONS: &str = "/run/systemd/ask-password";

/// The answer socket's mode: its owner's, root's, alone.
const ROOT_ALONE: u32 = 0o600;

/// The longest passphrase an answer may carry: past any a person types, and
/// short of a buffer worth worrying about.
const LONGEST: usize = 4096;

/// What a person answered.
pub(crate) enum Answer {
    /// A passphrase.
    Given(SecretBox<str>),
    /// None: the keyring was told to give up asking.
    Withdrawn,
}

/// The files of one question, removed however the asking ends: a question
/// left behind is one an agent goes on asking after nobody listens.
struct Asking {
    question: PathBuf,
    socket: PathBuf,
}

impl Drop for Asking {
    fn drop(&mut self) {
        // Already gone is as good as removed.
        let _ = fs::remove_file(&self.question);
        let _ = fs::remove_file(&self.socket);
    }
}

/// Asks the password agents watching `questions` for a passphrase, with
/// `message` as what they show, and waits for the answer -- for as long as it
/// takes, as a person at a console may be a while.
///
/// The answer comes to a socket beside the question, which root alone may
/// write to, as the kernel takes a connection or a datagram from who may
/// write the socket's file (unix(7)) -- before the question names it: the
/// agents run as root, and nothing else can send this process a passphrase
/// to try.
pub(crate) fn ask(questions: &Path, message: &str) -> Result<Answer, io::Error> {
    let name = format!("atomos-vault.{}", std::process::id());
    let asking = Asking {
        question: questions.join(format!("ask.{name}")),
        socket: questions.join(format!("sck.{name}")),
    };
    // A socket of the same name is one an earlier run of this process left.
    let _ = fs::remove_file(&asking.socket);
    let socket = UnixDatagram::bind(&asking.socket)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the socket bound just above, root's alone"
    )]
    fs::set_permissions(&asking.socket, fs::Permissions::from_mode(ROOT_ALONE))?;

    // Written whole and then put in place, as the protocol asks: an agent that
    // read it half written would ask nothing, or the wrong thing. Replacing
    // rather than refusing a file there: an agent learns of a question by
    // its rename into place (inotify's `IN_MOVED_TO`), which a link alone
    // would not send, and the name is this process's own.
    let question = format!(
        "[Ask]\nPID={pid}\nSocket={socket}\nAcceptCached=0\nEcho=0\nNotAfter=0\n\
         Message={message}\nIcon=drive-harddisk\nId=atomos:vault\n",
        pid = std::process::id(),
        socket = asking.socket.display(),
        message = one_line(message),
    );
    let written = |mut file: &std::fs::File| file.write_all(question.as_bytes());
    let placed = replace(
        &asking.question,
        Attributes::mode(0o644),
        Existing::Replaced,
        written,
    );
    placed?;

    let mut kept = SecretBox::new(vec![0u8; LONGEST + 1].into_boxed_slice());
    let answer = kept.expose_secret_mut();
    loop {
        let read = socket.recv(answer)?;
        match answer.get(..read) {
            Some([b'+', passphrases @ ..]) if read <= LONGEST => {
                // One or more, each ended by a NUL, as systemd's agents send
                // them: the first is the one typed. Not text is not a
                // passphrase anybody typed, and is asked again.
                let first = passphrases
                    .split(|&byte| byte == 0)
                    .next()
                    .unwrap_or_default();
                if let Ok(passphrase) = std::str::from_utf8(first) {
                    return Ok(Answer::Given(SecretBox::from(Box::from(passphrase))));
                }
            }
            Some([b'-', ..]) => return Ok(Answer::Withdrawn),
            // Anything else is not an answer, and an agent may yet give one.
            _ => {}
        }
    }
}

/// `text` as one line of the question's file, which a line break would end.
fn one_line(text: &str) -> String {
    text.replace(['\n', '\r'], " ")
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;

    use atomos_testkit::timeout::Timeout;
    use atomos_testkit::watched::until;
    use atomos_vault::passphrase_question;

    use super::{Answer, ask, one_line};

    /// A directory of a test's own, removed after it; shallow (§5d rule
    /// 31), as the question's socket is reached by its path in it.
    struct Scratch(atomos_testkit::shallow::Directory);

    impl Scratch {
        fn new(name: &str) -> Self {
            Self(
                atomos_testkit::shallow::directory(&format!("keyring-{name}"))
                    .expect("a directory of the test's own"),
            )
        }

        fn path(&self) -> &std::path::Path {
            self.0.path()
        }
    }

    /// Plays a password agent: waits for the question -- told by inotify(7)
    /// when it is put in place, as systemd's agents are, within
    /// [`Timeout::Answer`] -- reads where to answer and what is asked, and
    /// sends each of `answers` in turn.
    #[expect(
        clippy::disallowed_methods,
        reason = "its test answers as a password agent on the socket systemd's question names (ci/datagram-senders.tsv)"
    )]
    pub(crate) fn agent(
        questions: PathBuf,
        answers: Vec<Vec<u8>>,
    ) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            // Looked in again each time a name is put in place or a file
            // written there, never after a pause.
            let mut question = None;
            let asked = until(&questions, Timeout::Answer.duration(), || {
                question = fs::read_dir(&questions)
                    .expect("the questions' directory")
                    .filter_map(Result::ok)
                    .find(|entry| entry.file_name().to_string_lossy().starts_with("ask."))
                    .map(|found| fs::read_to_string(found.path()).expect("the question"));
                question.is_some()
            });
            assert!(asked, "no question within {:?}", Timeout::Answer.duration());
            let question = question.expect("found");
            let socket = question
                .lines()
                .find_map(|line| line.strip_prefix("Socket="))
                .expect("where to answer")
                .to_owned();
            // Beside the question, root's alone before it was asked.
            assert_eq!(
                std::path::Path::new(&socket).parent(),
                Some(questions.as_path()),
                "{question}"
            );
            assert_eq!(
                fs::metadata(&socket)
                    .expect("the socket")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let sender = UnixDatagram::unbound().expect("a socket to answer from");
            for answer in answers {
                sender.send_to(&answer, &socket).expect("the answer sent");
            }
            question
        })
    }

    #[test]
    fn a_passphrase_given_is_the_answer() {
        let questions = Scratch::new("given-questions");
        // As systemd's agents send it: the passphrase ended by a NUL.
        let playing = agent(
            questions.path().to_path_buf(),
            vec![b"+correct horse\0".to_vec()],
        );
        let Answer::Given(passphrase) =
            ask(questions.path(), "Passphrase for the vault").expect("asked")
        else {
            panic!("withdrawn");
        };
        assert_eq!(passphrase.expose_secret(), "correct horse");
        let question = playing.join().expect("the keyring");
        assert!(question.starts_with("[Ask]\n"), "{question}");
        assert!(
            question.contains("\nMessage=Passphrase for the vault\n"),
            "{question}"
        );
        assert!(question.contains("\nEcho=0\n"), "{question}");
        // Asked and answered, nothing is left behind.
        assert_eq!(fs::read_dir(questions.path()).expect("listed").count(), 0);
    }

    #[test]
    fn what_is_not_an_answer_is_waited_past() {
        let questions = Scratch::new("past-questions");
        let playing = agent(
            questions.path().to_path_buf(),
            vec![b"?".to_vec(), b"+\xff\xfe".to_vec(), b"+".to_vec()],
        );
        // An empty passphrase is a passphrase: whether it opens the vault is
        // the vault's to say.
        let Answer::Given(passphrase) = ask(questions.path(), "x").expect("asked") else {
            panic!("withdrawn");
        };
        assert_eq!(passphrase.expose_secret(), "");
        playing.join().expect("the keyring");
    }

    #[test]
    fn of_several_passphrases_the_first_is_the_one_typed() {
        let questions = Scratch::new("several-questions");
        let playing = agent(
            questions.path().to_path_buf(),
            vec![b"+typed\0cached\0".to_vec()],
        );
        let Answer::Given(passphrase) = ask(questions.path(), "x").expect("asked") else {
            panic!("withdrawn");
        };
        assert_eq!(passphrase.expose_secret(), "typed");
        playing.join().expect("the keyring");
    }

    #[test]
    fn a_withdrawn_question_has_no_passphrase() {
        let questions = Scratch::new("withdrawn-questions");
        let playing = agent(questions.path().to_path_buf(), vec![b"-".to_vec()]);
        assert!(matches!(
            ask(questions.path(), "x").expect("asked"),
            Answer::Withdrawn
        ));
        playing.join().expect("the keyring");
    }

    /// Verifies: REQ-VAULT-360. Technique: boundary-value analysis, three
    /// values about the longest answer, 4,096 bytes (`+` and what follows).
    /// Oracle: the requirement -- an answer of 4,095 or 4,096 bytes is taken,
    /// one of 4,097 refused and the question asked on, so that the next
    /// answer is the one taken.
    #[test]
    fn an_answer_is_taken_up_to_4096_bytes_and_a_longer_one_asked_past() {
        let answer = |length: usize| {
            let mut bytes = vec![b'a'; length];
            bytes[0] = b'+';
            bytes
        };
        for (length, taken) in [(4_095, 4_094), (4_096, 4_095)] {
            let questions = Scratch::new(&format!("longest-{length}"));
            let playing = agent(questions.path().to_path_buf(), vec![answer(length)]);
            let Answer::Given(passphrase) = ask(questions.path(), "x").expect("asked") else {
                panic!("withdrawn");
            };
            assert_eq!(passphrase.expose_secret().len(), taken, "{length}");
            playing.join().expect("the keyring");
        }
        let questions = Scratch::new("longest-past");
        let playing = agent(
            questions.path().to_path_buf(),
            vec![answer(4_097), b"+short\0".to_vec()],
        );
        let Answer::Given(passphrase) = ask(questions.path(), "x").expect("asked") else {
            panic!("withdrawn");
        };
        assert_eq!(passphrase.expose_secret(), "short");
        playing.join().expect("the keyring");
    }

    #[test]
    fn a_message_stays_one_line() {
        assert_eq!(one_line("one\ntwo\r\nthree"), "one two  three");
    }

    /// Verifies: REQ-VAULT-353. Technique: partition. Oracle: specification.
    /// S9 of the clarity review's fifth round, with the coordinator's C27-b
    /// -- the question names the layout the passphrase
    /// is typed in by its code, and that a serial line types in its
    /// terminal's, before a request that ends as a prompt does: English,
    /// the layout its one local part. Technique: equivalence partitioning
    /// over a layout and a machine's name. Oracle: the brief's wording.
    #[test]
    fn the_question_names_the_layout_before_it_asks_for_the_vault_s_passphrase() {
        assert_eq!(
            passphrase_question("de", "intranet"),
            "Keyboard layout: de (on a serial line, the terminal's). Enter the passphrase of \
             the vault of intranet:"
        );
        let asked = passphrase_question("ch", "gw-zurich");
        assert!(asked.starts_with("Keyboard layout: ch "), "{asked}");
        assert!(asked.ends_with(" the vault of gw-zurich:"), "{asked}");
        assert_eq!(one_line(&asked), asked);
    }

    /// Verifies: REQ-VAULT-353. Technique: partition. Oracle: relation.
    /// The option is the one the unit builder writes: the tree's flag
    /// (`atomos_keyring::command_line::KEYBOARD`) and the builder's word, held
    /// together here.
    #[test]
    fn the_keyboard_is_told_under_the_option_the_units_write() {
        assert_eq!(
            atomos_keyring::command_line::KEYBOARD
                .long
                .map(|name| format!("--{name}")),
            Some(atomos_config::schema::vault::KEYBOARD_OPTION.to_owned())
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-VAULT-357. Technique: property over every word a
        /// unit could name its way by, `pin` among them. Oracle:
        /// D-20261230-0009 (the owner, 2026-12-30: no machine has a start
        /// PIN) and the schema's ways of `vault.unlock` -- `tpm` and
        /// `passphrase` (Q-405, decision 0063: no `hypervisor` any more).
        /// A way none of them opens nothing
        /// and asks nobody: the keyring's tree starts neither the keyring
        /// nor the early unit by it, before anything is read or asked.
        #[test]
        fn no_way_but_the_three_the_schema_names_opens_the_vault(way in "pin|\\PC{0,24}") {
            use atomos_keyring::command_line::{COMMAND_LINE, Role, role};
            proptest::prop_assume!(!["tpm", "passphrase"].contains(&way.as_str()));
            let played = |words: &[&str]| {
                atomos_testkit::command_line::started(&COMMAND_LINE, words)
                    .ok()
                    .and_then(|invocation| role(&invocation))
            };
            let keyring = played(&[way.as_str()]);
            let held = matches!(keyring, Some(Role::Hold { .. }));
            proptest::prop_assert!(!held, "the keyring opened by {way:?}: {keyring:?}");
            let early = played(&["early", way.as_str()]);
            let given = matches!(early, Some(Role::Early { .. }));
            proptest::prop_assert!(!given, "the early unit opened by {way:?}: {early:?}");
        }
    }

    /// Verifies: REQ-VAULT-357. Technique: boundary -- every proper prefix
    /// of each way's word, the empty word among them, and so the words the
    /// property above found by chance of its seed (`t` and `h`, open-reds
    /// row `:214`, archreview-r185 R185-5), fixed so that no seed can miss
    /// them. Oracle: the coordinator's ruling of 2027-01-01 13:55: a way is
    /// taken by its whole word alone, anything else refused, with the
    /// refusal naming the word. Escape: ESC-106.
    #[test]
    fn a_way_s_first_letters_open_nothing() {
        use atomos_keyring::command_line::{COMMAND_LINE, Way};
        let prefixes: Vec<&str> = Way::ALL
            .into_iter()
            .flat_map(|way| (0..way.word().len()).filter_map(move |end| way.word().get(..end)))
            .collect();
        assert!(
            prefixes.contains(&"t") && prefixes.contains(&"p"),
            "{prefixes:?}"
        );
        for way in prefixes {
            for words in [vec![way], vec!["early", way]] {
                let refused = atomos_testkit::command_line::started(&COMMAND_LINE, &words)
                    .map(|invocation| atomos_keyring::command_line::role(&invocation))
                    .err()
                    .map(|why| why.to_string());
                let named = format!("'{way}'");
                assert!(
                    refused.as_deref().is_some_and(|why| why.contains(&named)),
                    "{words:?}: {refused:?}"
                );
            }
        }
    }
}

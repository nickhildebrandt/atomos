// SPDX-License-Identifier: Apache-2.0

//! A version pushed by an administrator (decision 0098): what the writer
//! reads from the connection an administrator's `atomos publish` reaches it
//! over, what that command answers, and what the receiver between them
//! carries ([`relayed`]) -- the sides of one protocol, kept together so
//! that each is tested against the others.
//!
//! A machine fetches nothing: its writer is started for the connection the
//! push comes in on, as systemd accepts it on the free slot's socket, and
//! asks the administrator's command for each file it needs
//! ([`crate::source`]) -- a line naming the file, answered with the file in
//! pieces, each its length first, and a piece of none once it is whole
//! ([`Handing`], [`Handed`]). One connection carries every question, one
//! after the other, so that the writer asks for the manifest first, judges
//! it, and asks for a part only once everything held: nothing the command
//! hands over is believed before it is held to its signature and the
//! manifest.
//!
//! A server of a cluster, once it wrote a version, asks one more: the
//! administrator's word on the cluster's quorum ([`OnQuorum`], roadmap
//! M5.244) -- `kept`, the restart admitted only while the other voters keep
//! the quorum without it, as the machine itself asks them, or `risked`,
//! restarted without asking, the quorum and every server's k3s with it
//! risked as the administrator chose.
//!
//! Once it is done, the writer says how its pass ended, a line the
//! administrator's command reads in place of a further question
//! ([`Verdict`]): `written <version>`, after which the machine starts again
//! into it; `refused <why>`, nothing written and nothing wrong with the
//! machine; or `failed <why>`, nothing written for a fault of the machine's
//! or of the connection -- the version and the why each one quoted value
//! (`Foreign::quoted`), which reads back whole -- each followed, where the
//! version that runs is below its floor, by a tab and that said, quoted
//! the same way (`crate::held_back`), whatever the verdict: the one control
//! character a line holds, as a quoted value escapes every one. An `atomos
//! publish` older than the line with the floor reads no verdict from such
//! a line, which it says; before 1.0 no older reader is kept.

use std::io::{BufRead, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_terminal_text::{Foreign, unquoted};

use crate::manifest::Part;
use crate::source::{Handed, Handing, Request, Source};

/// The longest line either side reads before it gives up on it: a file's
/// name, or a verdict.
pub const LONGEST_LINE: u64 = 4096;

/// How long the writer may say nothing before the receiver, and the
/// administrator's command, give up on it: its unit starts once the clock's
/// unit asked the kernel, five minutes at most, and then asks at once; between
/// its questions it reads and writes a file, and a minute of that without a
/// question is a writer that stopped.
pub const WRITER_SILENT: Duration = Duration::from_mins(7);

/// The principal an administrator's certificate names to push a version
/// into `machine`.
#[must_use]
pub fn update_principal(machine: &str) -> String {
    format!("update:{machine}")
}

/// The principal an administrator's certificate names to read `machine`'s
/// report.
#[must_use]
pub fn report_principal(machine: &str) -> String {
    format!("report:{machine}")
}

/// How a writer's pass ended, as it tells the administrator's command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The version written into the free slot: the machine starts it next.
    Written {
        /// The version.
        version: String,
        /// What holds the machine back all the same, as the writer says it
        /// (`crate::held_back`): the version that runs below its floor,
        /// until the version written is marked good.
        held: Option<String>,
    },
    /// Nothing written, and nothing wrong with the machine: a manifest it
    /// does not take, a version on trial, nothing newer.
    Refused {
        /// Why, as the writer says it.
        said: String,
        /// What holds the machine back besides, as for [`Self::Written`].
        held: Option<String>,
    },
    /// Nothing written, for a fault of the machine's or of the way to it.
    Failed {
        /// Why, as the writer says it.
        said: String,
        /// What holds the machine back besides, as for [`Self::Written`].
        held: Option<String>,
    },
}

impl Verdict {
    /// Its line: its word, a space, and what it says as one quoted value
    /// (`Foreign::quoted`): every control escaped, so that the line is one
    /// and nothing on it acts on a terminal, and the writer's words read
    /// back whole; then, where something holds the machine back, a tab and
    /// that as a quoted value too.
    #[must_use]
    pub fn line(&self) -> String {
        let (word, said, held) = match self {
            Self::Written { version, held } => ("written", version, held),
            Self::Refused { said, held } => ("refused", said, held),
            Self::Failed { said, held } => ("failed", said, held),
        };
        let held = held.as_deref().map_or_else(String::new, |held| {
            format!("\t{}", Foreign::new(held.as_bytes()).quoted())
        });
        format!("{word} {}{held}\n", Foreign::new(said.as_bytes()).quoted())
    }

    /// What holds the machine back besides the verdict, as the writer says
    /// it, whatever the verdict.
    #[must_use]
    pub fn held(&self) -> Option<&str> {
        match self {
            Self::Written { held, .. } | Self::Refused { held, .. } | Self::Failed { held, .. } => {
                held.as_deref()
            }
        }
    }

    /// The verdict `line` says, where it says one: only as [`Verdict::line`]
    /// writes it -- one quoted value after the word, and where the machine
    /// is held back a tab and a second, neither holding a control character
    /// as it is written -- and what it says as the writer said it.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let (word, rest) = line.strip_suffix('\n')?.split_once(' ')?;
        let (said, held) = rest
            .split_once('\t')
            .map_or((rest, None), |(said, held)| (said, Some(held)));
        if said
            .chars()
            .chain(held.unwrap_or_default().chars())
            .any(char::is_control)
        {
            return None;
        }
        let said = String::from_utf8(unquoted(said)?).ok()?;
        let held = match held {
            Some(held) => Some(String::from_utf8(unquoted(held)?).ok()?),
            None => None,
        };
        match word {
            "written" => atomos_update_interface::is_version(&said).then_some(Self::Written {
                version: said,
                held,
            }),
            "refused" => Some(Self::Refused { said, held }),
            "failed" => Some(Self::Failed { said, held }),
            _ => None,
        }
    }
}

/// The administrator's word on the cluster's quorum, as a server of a
/// cluster asks it once it wrote a version (roadmap M5.244): handed over as
/// a file of one word and its line's end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnQuorum {
    /// The restart admitted by the machine alone, and only while the other
    /// voters keep the quorum without it: what `atomos publish` says unless
    /// told otherwise.
    Kept,
    /// Restarted without asking the quorum: `atomos publish
    /// --risk-quorum`, the quorum and every server's k3s with it
    /// risked.
    Risked,
}

impl OnQuorum {
    /// Its file's bytes.
    #[must_use]
    pub const fn file(self) -> &'static [u8] {
        match self {
            Self::Kept => b"kept\n",
            Self::Risked => b"risked\n",
        }
    }

    /// The word `file` holds, where it is one [`OnQuorum::file`] writes.
    #[must_use]
    pub fn read(file: &[u8]) -> Option<Self> {
        [Self::Kept, Self::Risked]
            .into_iter()
            .find(|word| word.file() == file)
    }
}

/// The writer's side: the connection the push came in on, which it asks
/// each file of and tells its verdict.
#[derive(Debug)]
pub struct Pushed {
    stream: UnixStream,
    idle: Duration,
}

impl Pushed {
    /// The connection `stream`, given up on after `idle` with nothing said:
    /// an administrator's command that went silent, or a connection lost.
    #[must_use]
    pub fn over(stream: UnixStream, idle: Duration) -> Self {
        Self { stream, idle }
    }

    /// `verdict` told, the last thing said on the connection.
    ///
    /// # Errors
    ///
    /// What the connection said.
    pub fn told(&self, verdict: &Verdict) -> Result<(), std::io::Error> {
        let mut stream = Uninterrupted::new(self.stream.try_clone()?, self.idle);
        stream.write_all(verdict.line().as_bytes())?;
        stream.flush()
    }
}

impl Source for Pushed {
    fn open(&self, request: &Request) -> Result<Box<dyn Read>, std::io::Error> {
        let mut stream = Uninterrupted::new(self.stream.try_clone()?, self.idle);
        writeln!(stream, "{}", request.line())?;
        stream.flush()?;
        Ok(Box::new(Handed::from(stream)))
    }
}

/// What the administrator's command hands over: the signed manifest of one
/// version, its three files, and an approval of the manifest where one is
/// held.
pub trait Files {
    /// The version.
    fn version(&self) -> &str;

    /// Its manifest, as signed.
    fn manifest(&self) -> &[u8];

    /// The file of `part` from its byte `from`, to be read to its end:
    /// what the writer asks where it holds the part's first `from` bytes
    /// already ([`crate::prefix`]).
    ///
    /// # Errors
    ///
    /// What reading it said, and [`std::io::ErrorKind::InvalidInput`] for
    /// a byte past the file's end.
    fn part(&self, part: Part, from: u64) -> Result<Box<dyn Read>, std::io::Error>;

    /// The approval of the velocity brake's naming the manifest whose
    /// SHA-256 is `statement`, where one is held (decision 0097): what the
    /// writer asks for where the brake blocks the version. None is handed
    /// over as nothing, which the writer reads as no approval.
    fn approval(&self, statement: &[u8; 32]) -> Option<Vec<u8>>;

    /// The administrator's word on the cluster's quorum: what a server of a
    /// cluster asks once it wrote the version.
    fn on_quorum(&self) -> OnQuorum;
}

/// Why the administrator's side could not answer the writer to its verdict.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// What the writer said could not be read.
    #[error("reading what the machine's writer asks")]
    Asked(#[source] std::io::Error),
    /// The connection ended before the writer told its verdict.
    #[error(
        "the connection to the machine's writer ended before it said whether it wrote the \
         version: the machine, or the way to it, stopped -- what it wrote in part it clears"
    )]
    Ended,
    /// The writer asked for something that is not this version's.
    #[error(
        "the machine's writer asked for {asked:?}, which is not a file of {version}: nothing \
         more is handed over"
    )]
    Unasked {
        /// What it asked for.
        asked: String,
        /// The version pushed.
        version: String,
    },
    /// A file could not be read, or handed over.
    #[error("handing {file} over to the machine's writer")]
    Handing {
        /// The file.
        file: String,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

/// A connection read through a buffer and written straight to: one
/// conversation, its questions and its answers in turn, over a stream that
/// cannot be split in two -- TLS's.
#[derive(Debug)]
pub struct Conversation<S> {
    stream: std::io::BufReader<S>,
}

impl<S: Read + Write> Conversation<S> {
    /// The conversation over `stream`.
    pub fn new(stream: S) -> Self {
        Self {
            stream: std::io::BufReader::new(stream),
        }
    }

    /// The stream, once the conversation is done.
    pub fn into_inner(self) -> S {
        self.stream.into_inner()
    }
}

impl<S: Read + Write> Write for Conversation<S> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.stream.get_mut().write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.get_mut().flush()
    }
}

/// The writer's questions read from `conversation` and answered on it with
/// `files`, until it tells its verdict: what it is.
///
/// # Errors
///
/// [`Error`]: a question that is no file of the version, a file that could
/// not be handed over, or a connection that ended first.
pub fn answered(
    conversation: &mut Conversation<impl Read + Write>,
    files: &dyn Files,
) -> Result<Verdict, Error> {
    loop {
        let mut line = String::new();
        (&mut conversation.stream)
            .take(LONGEST_LINE)
            .read_line(&mut line)
            .map_err(Error::Asked)?;
        if line.is_empty() {
            return Err(Error::Ended);
        }
        if let Some(verdict) = Verdict::read(&line) {
            return Ok(verdict);
        }
        let unasked = || Error::Unasked {
            asked: line.trim_end().to_owned(),
            version: files.version().to_owned(),
        };
        let request = Request::read(&line).map_err(|_| unasked())?;
        let file = request.file();
        let handed = |source| Error::Handing {
            file: file.clone(),
            source,
        };
        let mut handing = Handing::onto(&mut *conversation);
        match &request {
            Request::Manifest => handing.write_all(files.manifest()).map_err(handed)?,
            Request::Part {
                version,
                part,
                from,
            } if version == files.version() => {
                let mut reader = files.part(*part, *from).map_err(handed)?;
                std::io::copy(&mut reader, &mut handing).map_err(handed)?;
            }
            Request::Part { .. } => return Err(unasked()),
            Request::Approval { statement } => {
                if let Some(approval) = files.approval(statement) {
                    handing.write_all(&approval).map_err(handed)?;
                }
            }
            Request::Quorum => handing
                .write_all(files.on_quorum().file())
                .map_err(handed)?,
        }
        handing.finished().map_err(handed)?;
    }
}

/// Why the receiver stopped carrying a push before the writer's verdict.
#[derive(Debug, thiserror::Error)]
pub enum Unrelayed {
    /// The writer said nothing more, or what it said could not be read.
    #[error("the writer said nothing more")]
    Writer(#[source] std::io::Error),
    /// The writer said a line that is neither a question nor a verdict.
    #[error("the writer said {said:?}, which is neither a file asked for nor a verdict")]
    Unsaid {
        /// What it said, its first bytes.
        said: String,
    },
    /// The administrator's command went before it handed a file over
    /// whole, or could not be told what the writer said.
    #[error("the administrator's command went")]
    Administrator(#[source] std::io::Error),
}

/// What the receiver carries between `writer` -- the free slot's writer,
/// reached on its socket -- and `administrator`, the connection it
/// admitted, until the writer's verdict, which it carries too: each line the
/// writer says, a question or its verdict, read to [`LONGEST_LINE`] at most
/// and handed on; after each question, the file the administrator hands
/// over, piece by piece as [`Handing`] writes it, handed on as it comes and
/// never held whole -- its last piece of none handed on only once it came,
/// so that a file cut short reads as one to the writer. The verdict.
///
/// # Errors
///
/// [`Unrelayed`]: a writer that ended or said what is no question, or an
/// administrator who went.
pub fn relayed(
    writer: impl Read + Write,
    administrator: &mut (impl Read + Write),
) -> Result<Verdict, Unrelayed> {
    let mut writer = std::io::BufReader::new(writer);
    loop {
        let mut line = String::new();
        (&mut writer)
            .take(LONGEST_LINE)
            .read_line(&mut line)
            .map_err(Unrelayed::Writer)?;
        let verdict = Verdict::read(&line);
        if verdict.is_none() && Request::read(&line).is_err() {
            if line.is_empty() {
                return Err(Unrelayed::Writer(std::io::ErrorKind::UnexpectedEof.into()));
            }
            return Err(Unrelayed::Unsaid {
                said: line.chars().take(80).collect(),
            });
        }
        administrator
            .write_all(line.as_bytes())
            .and_then(|()| administrator.flush())
            .map_err(Unrelayed::Administrator)?;
        if let Some(verdict) = verdict {
            return Ok(verdict);
        }
        let mut handing = Handing::onto(writer.get_mut());
        std::io::copy(&mut Handed::from(&mut *administrator), &mut handing)
            .map_err(Unrelayed::Administrator)?;
        handing.finished().map_err(Unrelayed::Writer)?;
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::unix::net::UnixStream;

    use atomos_testkit::timeout::Timeout;

    use super::{
        Conversation, Error, Files, OnQuorum, Pushed, Unrelayed, Verdict, answered, relayed,
    };
    use crate::manifest::Part;
    use crate::source::{Request, Source, read_request};

    /// A conversation's two ends apart: what it says, read, and what it
    /// is told, written.
    struct Talk<R, W> {
        said: R,
        heard: W,
    }

    impl<R: std::io::Read, W> std::io::Read for Talk<R, W> {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            self.said.read(bytes)
        }
    }

    impl<R, W: std::io::Write> std::io::Write for Talk<R, W> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.heard.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.heard.flush()
        }
    }

    /// A version's files, each its part's word, and an approval of the
    /// manifest whose SHA-256 is all `0xab`.
    struct Version;

    impl Files for Version {
        fn version(&self) -> &'static str {
            "20261213t1200z"
        }

        fn manifest(&self) -> &[u8] {
            b"atomos-update\n"
        }

        fn part(&self, part: Part, from: u64) -> std::io::Result<Box<dyn std::io::Read>> {
            let word = part.word().as_bytes();
            match part {
                Part::Uki => Err(std::io::ErrorKind::NotFound.into()),
                _ => usize::try_from(from)
                    .ok()
                    .and_then(|from| word.get(from..))
                    .map(|rest| Box::new(std::io::Cursor::new(rest)) as Box<dyn std::io::Read>)
                    .ok_or_else(|| std::io::ErrorKind::InvalidInput.into()),
            }
        }

        fn approval(&self, statement: &[u8; 32]) -> Option<Vec<u8>> {
            (statement == &[0xab; 32]).then(|| b"atomos-brake-approval\n".to_vec())
        }

        fn on_quorum(&self) -> OnQuorum {
            OnQuorum::Risked
        }
    }

    #[test]
    fn the_administrator_s_word_on_the_quorum_is_one_word_and_reads_back() {
        // Oracle: roadmap M5.244 -- kept unless the administrator risks it,
        // each its one way of being written.
        for word in [OnQuorum::Kept, OnQuorum::Risked] {
            assert_eq!(OnQuorum::read(word.file()), Some(word));
        }
        assert_eq!(OnQuorum::Kept.file(), b"kept\n");
        assert_eq!(OnQuorum::Risked.file(), b"risked\n");
        for other in [&b"kept"[..], b"risked\n\n", b"", b"Kept\n"] {
            assert_eq!(OnQuorum::read(other), None);
        }
    }

    #[test]
    fn a_verdict_is_one_line_and_reads_back() {
        for verdict in [
            Verdict::Written {
                version: "20261213t1200z".to_owned(),
                held: None,
            },
            Verdict::Written {
                version: "20261213t1200z".to_owned(),
                held: Some("20261101t0800z runs, below its floor".to_owned()),
            },
            Verdict::Refused {
                said: "on trial".to_owned(),
                held: None,
            },
            Verdict::Refused {
                said: "on trial".to_owned(),
                held: Some("20261101t0800z runs, below its floor".to_owned()),
            },
            Verdict::Failed {
                said: "the disk".to_owned(),
                held: None,
            },
            Verdict::Failed {
                said: "the disk".to_owned(),
                held: Some("20261101t0800z runs, below its floor".to_owned()),
            },
            // A tab and a line break in either part: escaped in its quoted
            // value, so that the one tab of the line still sets them apart.
            Verdict::Refused {
                said: "on\ttrial\n".to_owned(),
                held: Some("below\tits\nfloor".to_owned()),
            },
        ] {
            assert_eq!(Verdict::read(&verdict.line()), Some(verdict));
        }
        let broken = Verdict::Refused {
            said: "one\ntwo\u{7}".to_owned(),
            held: None,
        };
        assert_eq!(broken.line(), "refused \"one\\ntwo\\x07\"\n");
        // A question, a written verdict without a version, and no line.
        assert_eq!(Verdict::read("manifest\n"), None);
        assert_eq!(Verdict::read("written yesterday\n"), None);
        assert_eq!(Verdict::read("refused cut"), None);
        assert_eq!(Verdict::read("noted it\n"), None);
        assert_eq!(Verdict::read("refused on trial\n"), None);
        assert_eq!(Verdict::read("refused \"\\xff\"\n"), None);
        // What `line` never writes: a control character in what it says,
        // C0, DEL or C1, a second line among them -- each a campaign of the
        // fuzz target `read_machine_report` found read and written otherwise.
        for written_otherwise in [
            "refused \u{1b}\n",
            "refused qj\tyr\tial\n",
            "failed on\ntrial\n",
            "refused \u{7f}\n",
            "refused \u{9b}31m\n",
        ] {
            assert_eq!(
                Verdict::read(written_otherwise),
                None,
                "{written_otherwise:?}"
            );
        }
        assert_eq!(Verdict::read(&broken.line()), Some(broken));
    }

    /// Regression (the router's campaigns of `read_machine_report`, 2026-12;
    /// kept here, their bytes escaped, as CONTRIBUTING §1 keeps a text in
    /// UTF-8 with letters beyond ASCII out of the corpus): a refusal whose
    /// words hold characters beyond ASCII -- Cyrillic and Hiragana letters,
    /// a bracket, code points of planes no script has yet -- and a control
    /// character among them, a tab, a group separator, or a second and
    /// third line, is no verdict: no line `Verdict::line` writes holds one,
    /// whatever else it holds.
    #[test]
    fn a_refusal_in_other_scripts_with_a_control_character_is_no_verdict() {
        for (what, bytes) in [
            (
                "a tab among Cyrillic, past the one that sets the held text apart",
                &b"refused on5ovlcbnqfa\ton\tifeeeeeeeeleee\xd4\x87al\n"[..],
            ),
            (
                "a group separator before a code point of an unassigned plane",
                b"refused \x1dmannbnneeUe~eee\xf3\x81\x85\x85\n",
            ),
            (
                "three lines, a bracket ending two",
                b"refused on6Wrre\xd4\x87ifedeeeeeeeclllllllllllllllllllllllllllllllleee\xe2\x81\x85\n1fecleee\xe2\x81\x85\n1eleee\xd4\x87aq\n",
            ),
            (
                "a report's lines after a refusal in four scripts",
                b"refused on6\xd4\x87if\xe3\x81\x85{rre\xd4\x87ifeeee\xe3\x81\x85{e\xd4\x87ed\xd4\x87re6\xd4\x87ifedee\xe3\x81\x85222222222222222222222222222222222222222222222222)22222222222222222222222222222222222222222used on6ee\xf3\x81\x85\x85\xe3\x81\x85{rre\xd4\x876ee\xf3\x81\x85\x85\xe3\x81\x85{re\xf3\x81\xa7\x85rre\xd4\x87\xf3\x81\xa7\x85\xe3\x81\x85e\xd4\x87ifee\xe3\x81\x85{ifeeer3T0300Z\nproven yes\nroot-hash 8c7e8e3e3b8b7e\xd4\x87if22\xd4\x87ed\xd4\x87re6\xd4\x87ifedee\xe3\x81\x8522222222222222222222222\n",
            ),
        ] {
            let text = std::str::from_utf8(bytes).expect("a text in UTF-8");
            assert!(!text.is_ascii(), "{what}: letters beyond ASCII");
            assert_eq!(Verdict::read(text), None, "{what}");
        }
    }

    /// Regression (the router's campaigns of `relay_push`, 2026-12; kept
    /// here, their bytes escaped, as CONTRIBUTING §1 keeps a text in UTF-8
    /// with letters beyond ASCII out of the corpus): a writer whose first
    /// line is a refusal with a control character among characters beyond
    /// ASCII -- a run of 494 enquiries, a shift-in -- says no verdict, and
    /// the administrator is told nothing of it.
    #[test]
    fn a_writer_s_refusal_with_a_control_character_in_other_scripts_is_relayed_to_no_one() {
        let enquiries = [
            &b"refused ~AdAAAAA\xf1\x91\x91\x91ndfeon"[..],
            &[0x05; 494],
            b" tri\xe2\x80\x80\n",
        ]
        .concat();
        for (what, said) in [
            ("a run of enquiries", &enquiries[..]),
            (
                "a shift-in",
                b"refused s\x0fL\xf1\x91\x91\x91nsed otsed osed on tri\xe2\x80\x80n tr\xe2\x80\x80n tri\xe2\x80\x80ri\xe2\x80\x80\n",
            ),
        ] {
            let mut administrator = Talk {
                said: &b""[..],
                heard: Vec::new(),
            };
            let refused = relayed(
                Talk {
                    said,
                    heard: Vec::new(),
                },
                &mut administrator,
            )
            .expect_err("refused");
            let why = atomos_error::said(&refused);
            assert!(
                why.contains("neither a file asked for nor a verdict"),
                "{what}: {why}"
            );
            assert_eq!(administrator.heard, b"", "{what}");
        }
    }

    #[test]
    fn the_writer_asks_on_one_connection_and_is_answered_to_its_verdict() {
        let (writer, administrator) = UnixStream::pair().expect("a pair");
        let pushing = std::thread::spawn(move || {
            let mut conversation = Conversation::new(administrator);
            let verdict = answered(&mut conversation, &Version);
            drop(conversation.into_inner());
            verdict
        });
        let pushed = Pushed::over(writer, Timeout::Answer.duration());
        assert_eq!(
            read_request(&pushed, &Request::Manifest, 64).expect("the manifest"),
            b"atomos-update\n"
        );
        for part in [Part::System, Part::Verity] {
            for from in [0, 2] {
                let mut read = Vec::new();
                pushed
                    .open(&Request::Part {
                        version: "20261213t1200z".to_owned(),
                        part,
                        from,
                    })
                    .and_then(|mut reader| reader.read_to_end(&mut read))
                    .expect("the part");
                let from = usize::try_from(from).expect("small");
                assert_eq!(read, part.word().as_bytes()[from..]);
            }
        }
        // An approval held is handed over; one that is not, as nothing --
        // and the conversation goes on.
        assert_eq!(
            read_request(
                &pushed,
                &Request::Approval {
                    statement: [0xab; 32]
                },
                64
            )
            .expect("the approval"),
            b"atomos-brake-approval\n"
        );
        // The administrator's word on the cluster's quorum, asked by a
        // server of a cluster once it wrote: handed over as its file.
        assert_eq!(
            read_request(&pushed, &Request::Quorum, 64).expect("the word"),
            b"risked\n"
        );
        assert_eq!(
            read_request(
                &pushed,
                &Request::Approval {
                    statement: [0xcd; 32]
                },
                64
            )
            .expect("nothing"),
            b""
        );
        let written = Verdict::Written {
            version: "20261213t1200z".to_owned(),
            held: None,
        };
        pushed.told(&written).expect("told");
        assert_eq!(
            pushing.join().expect("answered").expect("a verdict"),
            written
        );
    }

    /// What [`answered`] says once the writer asked `asked`.
    fn answering(asked: &[u8]) -> Error {
        let mut talk = Conversation::new(Talk {
            said: asked,
            heard: Vec::new(),
        });
        answered(&mut talk, &Version).expect_err("refused")
    }

    #[test]
    fn what_is_no_question_of_this_version_s_files_ends_the_answers() {
        let other = answering(b"20261214t1200z.efi\n");
        assert!(matches!(other, Error::Unasked { .. }), "{other:?}");
        assert_eq!(
            other.to_string(),
            "the machine's writer asked for \"20261214t1200z.efi\", which is not a file of \
             20261213t1200z: nothing more is handed over"
        );
        assert!(matches!(answering(b"../keys\n"), Error::Unasked { .. }));
        // A file that cannot be read, a connection that ended, one that
        // fails.
        let unread = answering(b"20261213t1200z.efi\n");
        assert_eq!(
            unread.to_string(),
            "handing 20261213t1200z.efi over to the machine's writer"
        );
        // A part asked from past its end: refused by what holds it, and
        // said as the file that could not be handed over.
        let past = answering(b"20261213t1200z.root.raw 999\n");
        assert!(
            matches!(&past, Error::Handing { file, source }
                if file == "20261213t1200z.root.raw"
                    && source.kind() == std::io::ErrorKind::InvalidInput),
            "{past:?}"
        );
        assert!(matches!(answering(b"manifest\n"), Error::Ended));
        assert!(answering(b"").to_string().contains("ended before"));
        let failing = answered(
            &mut Conversation::new(Talk {
                said: Failing,
                heard: Vec::new(),
            }),
            &Version,
        )
        .expect_err("failed");
        assert!(matches!(failing, Error::Asked(_)), "{failing:?}");
        // A writer that takes nothing more.
        for asked in [&b"manifest\n"[..], b"20261213t1200z.root.raw\n"] {
            let gone = answered(
                &mut Conversation::new(Talk {
                    said: asked,
                    heard: Gone,
                }),
                &Version,
            )
            .expect_err("gone");
            assert!(matches!(gone, Error::Handing { .. }), "{gone:?}");
        }
    }

    #[test]
    fn a_writer_given_up_on_by_its_connection_says_so() {
        let (writer, administrator) = UnixStream::pair().expect("a pair");
        drop(administrator);
        let pushed = Pushed::over(writer, Timeout::Answer.duration());
        assert!(pushed.open(&Request::Manifest).is_err());
        assert!(
            pushed
                .told(&Verdict::Refused {
                    said: "nothing".to_owned(),
                    held: None,
                })
                .is_err()
        );
    }

    /// Requirement: decision 0098 -- the writer gives up on an
    /// administrator's command that says nothing for its idle bound, and
    /// no sooner, a stopped and continued writer reading on (CONTRIBUTING
    /// §5d rule 38). Technique: boundary of the idle bound. Oracle: the
    /// error kind and words of `atomos_cryptography::tls::Uninterrupted`,
    /// and the clock.
    #[test]
    fn an_administrator_s_command_that_says_nothing_for_its_idle_bound_is_given_up_on() {
        let (writer, administrator) = UnixStream::pair().expect("a pair");
        let (given_up, told) = std::sync::mpsc::channel::<()>();
        let silent = std::thread::spawn(move || {
            let mut asked = String::new();
            std::io::BufRead::read_line(&mut std::io::BufReader::new(&administrator), &mut asked)
                .expect("asked");
            // Said nothing, the connection held open until the writer gave
            // up: its bound, not a closed stream, ends the read.
            told.recv_timeout(Timeout::Answer.duration())
                .expect("given up on");
            asked
        });
        let idle = std::time::Duration::from_millis(50);
        let started = std::time::Instant::now();
        let silence = read_request(&Pushed::over(writer, idle), &Request::Manifest, 64)
            .expect_err("nothing said");
        given_up.send(()).expect("the command waits");
        assert_eq!(
            silence.kind(),
            std::io::ErrorKind::TimedOut,
            "{}",
            atomos_error::said(&silence)
        );
        assert!(started.elapsed() >= idle, "{:?}", started.elapsed());
        assert_eq!(
            silence.to_string(),
            format!("nothing arrived within {idle:?}")
        );
        assert_eq!(silent.join().expect("the command"), "manifest\n");
    }

    #[test]
    fn the_receiver_carries_each_question_and_file_between_the_writer_and_the_administrator() {
        // The writer of decision 0067 on one side, asking; the
        // administrator's command on the other, answering;
        // the receiver between, carrying both ways to the verdict.
        let (writer, writer_s_end) = UnixStream::pair().expect("a pair");
        let (administrator, administrator_s_end) = UnixStream::pair().expect("a pair");
        let pushing =
            std::thread::spawn(move || answered(&mut Conversation::new(administrator), &Version));
        let writing = std::thread::spawn(move || {
            let pushed = Pushed::over(writer, Timeout::Answer.duration());
            let manifest = read_request(&pushed, &Request::Manifest, 64).expect("the manifest");
            let mut system = Vec::new();
            pushed
                .open(&Request::Part {
                    version: "20261213t1200z".to_owned(),
                    part: Part::System,
                    from: 3,
                })
                .and_then(|mut reader| reader.read_to_end(&mut system))
                .expect("the part");
            pushed
                .told(&Verdict::Refused {
                    said: "on trial".to_owned(),
                    held: None,
                })
                .expect("told");
            (manifest, system)
        });
        let mut administrator = administrator_s_end;
        let verdict = relayed(writer_s_end, &mut administrator).expect("relayed");
        let refused = Verdict::Refused {
            said: "on trial".to_owned(),
            held: None,
        };
        assert_eq!(verdict, refused);
        drop(administrator);
        assert_eq!(
            pushing.join().expect("answered").expect("a verdict"),
            refused
        );
        let (manifest, system) = writing.join().expect("written");
        assert_eq!(manifest, b"atomos-update\n");
        // Asked past its start, and carried on so: the rest alone.
        assert_eq!(system, Part::System.word().as_bytes()[3..]);
    }

    #[test]
    fn the_receiver_hands_a_file_cut_short_on_as_cut_short_and_stops_at_what_is_no_question() {
        // The administrator goes in the middle of a file: the writer is
        // handed what came, and no last piece -- a file cut short to it.
        let (writer, writer_s_end) = UnixStream::pair().expect("a pair");
        let writing = std::thread::spawn(move || {
            let pushed = Pushed::over(writer, Timeout::Answer.duration());
            let mut read = Vec::new();
            pushed
                .open(&Request::Manifest)
                .and_then(|mut reader| reader.read_to_end(&mut read))
        });
        let mut cut = Talk {
            said: &b"\0\0\0\x05atomos"[..],
            heard: Vec::new(),
        };
        let why = relayed(writer_s_end, &mut cut).expect_err("cut short");
        assert!(matches!(why, Unrelayed::Administrator(_)), "{why:?}");
        assert_eq!(cut.heard, b"manifest\n");
        let read = writing.join().expect("the writer").expect_err("cut short");
        assert_eq!(read.kind(), std::io::ErrorKind::UnexpectedEof);
        // A writer that says what is neither a question nor a verdict, or
        // ends, or a line no longer than a line is read to.
        for (said, why) in [
            (
                &b"../etc/shadow\n"[..],
                "neither a file asked for nor a verdict",
            ),
            // A verdict as `Verdict::line` never writes one, with a control
            // character in it -- a tab past the one that sets the held text
            // apart: the administrator is not told it at all (found by the
            // fuzz target `relay_push`).
            (
                b"refused no\tr\tial\n",
                "neither a file asked for nor a verdict",
            ),
            (b"", "the writer said nothing more"),
        ] {
            let mut administrator = Talk {
                said: &b""[..],
                heard: Vec::new(),
            };
            let refused = relayed(
                Talk {
                    said,
                    heard: Vec::new(),
                },
                &mut administrator,
            )
            .expect_err("refused");
            let said = atomos_error::said(&refused);
            assert!(said.contains(why), "{said}");
            assert_eq!(administrator.heard, b"");
        }
        // An administrator who cannot be told the question.
        let gone = relayed(
            Talk {
                said: &b"manifest\n"[..],
                heard: Vec::new(),
            },
            &mut Talk {
                said: &b""[..],
                heard: Gone,
            },
        )
        .expect_err("gone");
        assert!(matches!(gone, Unrelayed::Administrator(_)), "{gone:?}");
        // A writer that takes no file.
        let full = relayed(
            Talk {
                said: &b"manifest\n"[..],
                heard: Gone,
            },
            &mut Talk {
                said: &b"\0\0\0\0"[..],
                heard: Vec::new(),
            },
        )
        .expect_err("gone");
        assert!(matches!(full, Unrelayed::Writer(_)), "{full:?}");
    }

    /// A connection that fails.
    struct Failing;

    impl std::io::Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::ConnectionReset.into())
        }
    }

    /// A writer that went away.
    struct Gone;

    impl std::io::Write for Gone {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}

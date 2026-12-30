// SPDX-License-Identifier: Apache-2.0

//! `atomos machine forfeit`: a machine's lost device vault given up by
//! an administrator's named act, which says what is lost and makes a new
//! one (D-20261225-0413-3, decision 0033 as amended 2026-12-28 and the
//! coordinator's word of 2026-12-29).
//!
//! A device vault the machine made once and lost since -- or could not make
//! at this start -- is refused, and what takes from it is held; nothing
//! makes it anew by itself. This act is the one way out of that but a
//! backup put back:
//!
//! 1. the machine is reached through its receiver, as `atomos publish`
//!    reaches it (decision 0098): taken by the key its project made for it
//!    alone, the administrator shown by a certificate their key issues --
//!    a key `full` admits ([`crate::publish::owner`]) and the image lists;
//! 2. it is asked what giving the device vault up loses, which changes
//!    nothing: where the device vault is not lost the machine says why, and
//!    nothing is given up; it answers with the id its keyring gave the
//!    refused device vault at this start;
//! 3. that is said -- the SSH host key, which clients will see a new one
//!    of, the router pair's certificates, issued anew, and every entry by
//!    name -- and the machine's name is asked for, typed on a terminal or
//!    given as `--yes=<MACHINE>`;
//! 4. a request naming the machine and that id is signed with the
//!    administrator's key and sent: the machine's keyring records the act
//!    -- who, by which key, which device vault, when -- keeps the request,
//!    gives the device vault up, makes it anew, empty, at once, and what it
//!    held back starts. The request gives a device vault up once: its id is
//!    used up by it.
//!
//! Rehearsed (`-n`), it says what would be lost and stops before the name.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_output::{Output, Summary};
use atomos_vault::administrator::PrivateKey;
use atomos_vault::given_up::{self, Anew, Asked, Forfeit, Kind, Statement};

use crate::publish::receiver::Receiver;
use crate::{publish, reading, vault};

/// What the act is told: the project's file or directory, the machine,
/// whether it is rehearsed, where its receiver is reached, and how it is
/// confirmed.
pub(crate) struct GivingUp<'a> {
    /// The project's file or directory, or none: the one in the working
    /// directory.
    pub(crate) project: Option<&'a Path>,
    /// The machine, by its name in the project.
    pub(crate) machine: &'a str,
    /// Whether it is rehearsed: said, and nothing changed.
    pub(crate) rehearsed: bool,
    /// Where its receiver is reached: a name or an address, and the port.
    pub(crate) at: (&'a str, u16),
    /// `--yes`, and the name it was given.
    pub(crate) confirming: (bool, Option<&'a str>),
}

/// Who answers the act's questions of a machine's device vault: its
/// receiver ([`Receiver::device_vault`]), or a test's.
pub(crate) trait Asks {
    /// What the machine answers `asked`, whole.
    ///
    /// # Errors
    ///
    /// The machine not reached, or not answering.
    fn device_vault(&self, asked: &Asked) -> Result<String, Error>;
}

impl Asks for Receiver<'_> {
    fn device_vault(&self, asked: &Asked) -> Result<String, Error> {
        Receiver::device_vault(self, asked)
    }
}

/// `atomos machine forfeit`, as the command line asks it.
///
/// # Errors
///
/// The project or the machine not read, the administrator's key not `full`,
/// the machine not reached or refusing -- its device vault there, not yet
/// told apart, not open or not known, or no device vault on a pool at all
/// --, the confirmation not given, or the keyring's refusal to give it up.
pub(crate) fn command(giving_up: &GivingUp<'_>, output: &Output) -> Result<(), Error> {
    let project = reading::found(giving_up.project)?;
    let resolution = reading::resolution(&project)?;
    let machine = giving_up.machine;
    let host_key = resolution
        .machine(machine)?
        .machine
        .config
        .needs_a_vault_for_its_host_key();
    let asking = vault::Asking::new(giving_up.confirming.0);
    let key = vault::administrator_key(&asking)?;
    let administrator = publish::owner(&resolution, &key, || not_an_owner(&resolution.display()))?;
    let pin = publish::pinned(&resolution, machine, output)?;
    let receiver = Receiver {
        at: giving_up.at,
        machine,
        administrator: &administrator,
        key: &key,
        pin: &pin,
    };
    forfeited(
        &Forfeiting {
            machine,
            administrator: &administrator,
            host_key,
            rehearsed: giving_up.rehearsed,
            confirming: giving_up.confirming,
        },
        (&receiver, &key),
        output,
    )
}

/// Why a key the project at `project` admits short of `full`, or not at
/// all, gives up no device vault.
fn not_an_owner(project: &dyn std::fmt::Display) -> String {
    format!(
        "a machine's device vault is given up only by one of the owners of {project}: like \
         publishing a version, it is `full`'s (decision 0096), which `atomos admin add --right \
         full` grants, and the machine's receiver admits that owner alone"
    )
}

/// The act as it is asked of one machine, its administrator known.
struct Forfeiting<'a> {
    /// The machine, by its name in the project.
    machine: &'a str,
    /// The administrator who gives it up, as the project names them.
    administrator: &'a str,
    /// Whether the device vault keeps the machine's SSH host key.
    host_key: bool,
    /// Whether it is rehearsed: said, and nothing changed.
    rehearsed: bool,
    /// `--yes`, and the name it was given.
    confirming: (bool, Option<&'a str>),
}

/// The act, in its order, asked of the machine through `asks`, its request
/// signed by `key`: what giving it up loses asked and said; rehearsed, no
/// more; confirmed by the machine's name; and only then the give-up, its
/// request naming the machine and the id the machine said.
///
/// # Errors
///
/// The machine's refusal or silence, a statement that does not read, the
/// confirmation not given -- nothing given up then --, the request not
/// signed, or an answer to the give-up that is none.
fn forfeited(
    forfeiting: &Forfeiting<'_>,
    (asks, key): (&dyn Asks, &PrivateKey),
    output: &Output,
) -> Result<(), Error> {
    let machine = forfeiting.machine;
    let answered = asks.device_vault(&Asked::Statement)?;
    let statement = Statement::read(refused_or(machine, &answered)?)
        .with_context(|| format!("{machine} said what giving its device vault up loses"))?;
    let said = told(machine, &statement, forfeiting.host_key);
    output.note(&said);
    if forfeiting.rehearsed {
        output.note("rehearsed: nothing was given up");
        return Ok(());
    }
    crate::register::by_name(
        machine,
        (
            &format!("giving up {machine}'s device vault"),
            "Nothing was given up",
        ),
        &said,
        forfeiting.confirming,
        output,
    )?;
    let signed = Forfeit {
        machine: machine.to_owned(),
        vault: statement.vault,
    }
    .signed(key)
    .context("signing the request to give the device vault up")?;
    let answered = asks.device_vault(&Asked::GiveUp(signed))?;
    let word = refused_or(machine, &answered)?;
    anyhow::ensure!(
        word.trim_end_matches('\n') == given_up::GIVEN_UP,
        "{machine} answered {word:?}, which is no answer to a give-up: whether its device vault \
         was given up, its journal says (keyring-device-vault-given-up)"
    );
    let mut summary = Summary::new("Device vault given up and made anew, empty");
    summary.row(["Machine", machine]);
    summary.row(["Device vault", &statement.place.display().to_string()]);
    summary.row(["Its id", &statement.vault.to_string()]);
    summary.row(["Was", statement.kind.word()]);
    summary.row(["Given up by", forfeiting.administrator]);
    summary.row(["Entries lost", &statement.given.len().to_string()]);
    output.summary(&summary);
    Ok(())
}

/// What `machine` answered, `answered` -- or its refusal, said.
///
/// # Errors
///
/// The refusal, where it answered `refused: ` and why: nothing was given up.
fn refused_or<'a>(machine: &str, answered: &'a str) -> Result<&'a str, Error> {
    if let Some(why) = answered.strip_prefix("refused: ") {
        anyhow::bail!(
            "{machine} refused, or did not finish, giving up its device vault: {}",
            why.trim_end_matches('\n')
        );
    }
    Ok(answered)
}

/// What the administrator is told before they confirm: what `statement`,
/// `machine`'s answer, says giving its device vault up loses -- its SSH
/// host key among it where `host_key` says the device vault keeps it, with
/// the key's way back, its copy in the project's vault where one is
/// recorded, and who certifies a new one (decision 0291,
/// D-20261230-0055-8).
fn told(machine: &str, statement: &Statement, host_key: bool) -> String {
    let place = statement.place.display();
    let mut said = match statement.kind {
        Kind::Lost => format!(
            "{machine}'s device vault at {place} is lost: its file is not there, and its pool's \
             record says it was made. Giving it up loses for good what it kept, and makes it \
             anew, empty, at once."
        ),
        Kind::NotMade => format!(
            "{machine}'s device vault at {place} could not be made at this start, and nothing \
             was ever kept in it. Giving it up makes it anew, empty, at once."
        ),
    };
    // Writing to a `String` cannot fail.
    if host_key {
        let _ = write!(
            said,
            " Its SSH host key is made anew: every SSH client that knew {machine} sees a new \
             host key, certified by the project's authority. The old host key's way back is \
             its copy in the project's vault, where one is recorded."
        );
    }
    if statement.given.is_empty() {
        said.push_str(" Its configuration has it keep no entry.");
    } else {
        said.push_str(" What it keeps, by name, each had again:");
        for given in &statement.given {
            let _ = match &given.anew {
                Anew::MadeBy(unit) => write!(said, "\n  {}: made anew by {unit}", given.name),
                Anew::Issued => write!(
                    said,
                    "\n  {}: a router pair member's certificate, issued anew",
                    given.name
                ),
            };
        }
    }
    said
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use anyhow::Error;
    use atomos_output::Output;
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::given_up::{Anew, Asked, Given, Id, Kind, Statement};

    use super::{Asks, Forfeiting, forfeited, not_an_owner, refused_or, told};

    /// A machine that answers each question as it is told to, and keeps
    /// what it was asked, in order.
    struct Machine {
        /// What it answers a statement.
        statement: String,
        /// What it answers a give-up.
        given_up: String,
        /// What it was asked.
        asked: RefCell<Vec<Asked>>,
    }

    impl Asks for Machine {
        fn device_vault(&self, asked: &Asked) -> Result<String, Error> {
            self.asked.borrow_mut().push(asked.clone());
            Ok(match asked {
                Asked::Statement => self.statement.clone(),
                Asked::GiveUp(_) => self.given_up.clone(),
            })
        }
    }

    /// Verifies: decision 0033 as amended 2026-12-28 and the coordinator's word of
    /// 2026-12-29, REQ-VAULT-348, REQ-VAULT-358. Technique: state transition
    /// over the act's order, against a machine that keeps what it is asked:
    /// confirmed by the machine's name, confirmed by another, rehearsed, a
    /// machine that refuses, and one whose statement does not read. Oracle:
    /// the brief's order -- said, then
    /// confirmed, then given up -- and the coordinator's word: the give-up
    /// is a request signed by the administrator's key naming the machine
    /// and the id it said; nothing but the statement is asked where the
    /// confirmation is not given or the act is rehearsed.
    #[test]
    fn the_act_says_then_asks_the_name_then_gives_up_by_a_signed_request() {
        let key = PrivateKey::generate().expect("a key");
        let id = "00112233445566778899aabbccddeeff";
        let machine = || Machine {
            statement: format!("lost /var/lib/atomos-keyring/vault/vault\nvault {id}\n"),
            given_up: "given-up\n".to_owned(),
            asked: RefCell::new(Vec::new()),
        };
        let forfeiting = |rehearsed, named| Forfeiting {
            machine: "gw",
            administrator: "ada",
            host_key: true,
            rehearsed,
            confirming: (true, named),
        };
        let (output, _) = Output::kept(false);

        let given = machine();
        forfeited(&forfeiting(false, Some("gw")), (&given, &key), &output).expect("given up");
        let asked = given.asked.into_inner();
        let [Asked::Statement, Asked::GiveUp(signed)] = asked.as_slice() else {
            panic!("a statement, then a give-up: {asked:?}");
        };
        assert_eq!(signed.forfeit.machine, "gw");
        assert_eq!(signed.forfeit.vault, Id::read(id).expect("an id"));
        assert_eq!(signed.signer(), &key.public().expect("public"));

        for (rehearsed, named) in [(false, Some("another")), (false, None), (true, Some("gw"))] {
            let unconfirmed = machine();
            let done = forfeited(&forfeiting(rehearsed, named), (&unconfirmed, &key), &output);
            assert_eq!(done.is_ok(), rehearsed, "{named:?}");
            assert_eq!(
                unconfirmed.asked.into_inner(),
                [Asked::Statement],
                "{named:?}: nothing but the statement asked"
            );
        }

        let refusing = Machine {
            statement: "refused: the device vault is open\n".to_owned(),
            ..machine()
        };
        let refused = forfeited(&forfeiting(false, Some("gw")), (&refusing, &key), &output)
            .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "gw refused, or did not finish, giving up its device vault: the device vault is open"
        );
        assert_eq!(refusing.asked.into_inner(), [Asked::Statement]);

        let garbled = Machine {
            statement: "lost\n".to_owned(),
            ..machine()
        };
        let unread = forfeited(&forfeiting(false, Some("gw")), (&garbled, &key), &output)
            .expect_err("no statement");
        assert_eq!(
            unread.to_string(),
            "gw said what giving its device vault up loses"
        );
        assert_eq!(garbled.asked.into_inner(), [Asked::Statement]);

        let silent = Machine {
            given_up: "kept\n".to_owned(),
            ..machine()
        };
        let unanswered = forfeited(&forfeiting(false, Some("gw")), (&silent, &key), &output)
            .expect_err("no answer to a give-up");
        assert!(
            unanswered
                .to_string()
                .starts_with("gw answered \"kept\\n\", which is no answer to a give-up"),
            "{}",
            atomos_error::said(unanswered.as_ref())
        );
    }

    /// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-348, D-20261225-0413-3.
    /// Technique: equivalence partitioning over what is said before the
    /// confirmation -- lost or not made, the host key kept or not, entries
    /// or none. Oracle: the brief's statement: the SSH host key, which
    /// clients see a new one of, the router pair's certificates, issued
    /// anew, and every entry by name, never by value.
    #[test]
    fn what_is_lost_is_said_by_name_before_it_is_given_up() {
        let statement = Statement {
            kind: Kind::Lost,
            place: "/var/lib/atomos-keyring/vault/vault".into(),
            vault: Id::read("00112233445566778899aabbccddeeff").expect("an id"),
            given: vec![
                Given {
                    name: "ssh_host_ed25519_key".to_owned(),
                    anew: Anew::MadeBy("sshd-keygen.service".to_owned()),
                },
                Given {
                    name: "peer_x".to_owned(),
                    anew: Anew::Issued,
                },
            ],
        };
        let said = told("gw", &statement, true);
        assert!(
            said.starts_with(
                "gw's device vault at /var/lib/atomos-keyring/vault/vault is lost: its file is \
                 not there"
            ),
            "{said}"
        );
        for part in [
            "every SSH client that knew gw sees a new host key, certified by the project's \
             authority",
            "The old host key's way back is its copy in the project's vault, where one is \
             recorded.",
        ] {
            assert!(said.contains(part), "{said}");
        }
        assert!(
            said.ends_with(
                "What it keeps, by name, each had again:\n  ssh_host_ed25519_key: made anew by \
                 sshd-keygen.service\n  peer_x: a router pair member's certificate, issued anew"
            ),
            "{said}"
        );
        let not_made = told(
            "gw",
            &Statement {
                kind: Kind::NotMade,
                given: Vec::new(),
                ..statement
            },
            false,
        );
        assert_eq!(
            not_made,
            "gw's device vault at /var/lib/atomos-keyring/vault/vault could not be made at this \
             start, and nothing was ever kept in it. Giving it up makes it anew, empty, at once. \
             Its configuration has it keep no entry."
        );
    }

    /// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-349. Technique: equivalence
    /// partitioning over a machine's answers: a refusal, a word. Oracle: the
    /// keyring's answers, `refused: ` and why, said as the machine's refusal.
    #[test]
    fn a_refusal_is_said_as_the_machine_s() {
        let refused = refused_or("gw", "refused: the device vault is open\n").expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "gw refused, or did not finish, giving up its device vault: the device vault is open"
        );
        assert_eq!(
            refused_or("gw", "given-up\n").expect("a word"),
            "given-up\n"
        );
    }

    /// Verifies: decision 0033 as amended 2026-12-28, decision 0096.
    /// Technique: equivalence partitioning, a key the project admits short
    /// of `full`. Oracle: specification: the refusal names the project, the
    /// right the act asks, and how it is granted.
    #[test]
    fn a_key_not_an_owner_s_is_told_the_act_is_full_s() {
        assert_eq!(
            not_an_owner(&"office/atomos.project.yaml"),
            "a machine's device vault is given up only by one of the owners of \
             office/atomos.project.yaml: like publishing a version, it is `full`'s (decision \
             0096), which `atomos admin add --right full` grants, and the machine's receiver \
             admits that owner alone"
        );
    }
}

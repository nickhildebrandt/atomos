// SPDX-License-Identifier: Apache-2.0

//! An approval: what administrators sign to let named statements pass the
//! brake (decision 0097). One form serves the three ways an approval is
//! made:
//!
//! - **a plan**, signed before an executor sees the statements -- known bulk
//!   work, a new office's administrators, a fleet's replacement -- so that
//!   the brake does not trip, nor alert, on what was decided;
//! - **a release**, signed after an executor blocked them;
//! - **an acknowledgement**, signed after an administrator of full rights,
//!   whom no count blocks, acted past a limit: the alert it raised closes
//!   once a second administrator signs what was done (the owner,
//!   2026-12-24 14:52).
//!
//! An approval names exactly what it covers: each statement by the SHA-256
//! of the statement as it was handed over -- an update's manifest, signed --
//! the administrator who signed it, and **every act it makes**, each by its
//! class, its weight and its objects: the administrators it adds or removes,
//! the version it publishes, the limits it raises. What a co-signer signs is
//! what they were shown. An executor lets a statement pass only where every
//! act it finds is among those named -- one that missed an earlier version
//! and finds more is not covered -- and records each as planned or
//! released, counted as any act done is. It says why, in a sentence, as an
//! acknowledgement of a warning does.
//!
//! **Four eyes where there are several administrators**: two of the
//! administrators the executor trusts, each on a day their key signs on --
//! the actor and a co-signer, or two others -- of whom one at least is a
//! co-signer: not the actor, and no administrator the actor added in the
//! last day, so that a door a key made for itself never opens a second
//! pair of eyes. **The recovery key** (Q-384) gives every consent alone,
//! the one bypass, always recorded; going from one administrator to two
//! needs it, as four eyes begin there. **A project with one administrator**
//! approves alone: no mechanism tells the one person's decision from their
//! stolen key, and the risk analysis says so where the project's scale
//! makes that severe (`sole-owner-at-organisation-scale`).
//!
//! ```text
//! atomos-brake-approval
//! project office
//! because the second site's administrators, added in one go
//! statement 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 by nick
//! act publications 1 20261216T0100Z
//! act administrator_grants 2 anna,ben
//! signature ed25519
//! -----BEGIN SSH SIGNATURE-----
//! ...
//! -----END SSH SIGNATURE-----
//! signature ed25519
//! ...
//! ```
//!
//! A signature that does not hold -- not over these lines, by a key the
//! executor trusts no administrator or the recovery key with, or one whose
//! days are past -- is passed over and said, never taken as a refusal of
//! the others: whoever stands between the approval's signers and the
//! machine cannot stop a release by adding one.

use std::fmt::Write as _;

use atomos_dns::name::{LONGEST_LABEL, is_name};
use atomos_vault::administrator::{
    self, Administrator, Day, Malformed, PrivateKey, PublicKey, Schemed,
};

use crate::class::Class;
use crate::decision::{Act, Consent};
use crate::ledger::RECOVERY;

/// The namespace an approval is signed for: no signature made for an
/// update, a commit or anything else is one.
pub const NAMESPACE: &str = "atomos-brake-approval";

/// Its first line: what it is, by its name alone -- the namespace its
/// signatures are made for, and no number of a form, as none is written
/// before 1.0 (Q-535).
pub const FIRST_LINE: &str = NAMESPACE;

/// The most of an approval an executor reads: a sentence, a few thousand
/// statements' and acts' lines, and a signature or two.
pub const LARGEST: u64 = 1 << 20;

/// The longest reason, in bytes.
pub const LONGEST_REASON: usize = 500;

/// Whether `because` is a reason an approval can say: a sentence of at
/// most [`LONGEST_REASON`] bytes, with no white space around it and no
/// control character -- what [`read`] takes at an approval's third line,
/// and so what may be signed, so that what is signed reads back as it was
/// and no reason reads as a line of its own.
#[must_use]
pub fn is_reason(because: &str) -> bool {
    !because.is_empty()
        && because.trim() == because
        && because.len() <= LONGEST_REASON
        && !because.chars().any(char::is_control)
}

/// What an approval says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// The project it is of.
    pub project: String,
    /// Why, in a sentence.
    pub because: String,
    /// The statements it lets pass, in the order written: one at least,
    /// none twice.
    pub statements: Vec<Statement>,
}

/// One statement an approval names, and what it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// Its SHA-256, as it was handed over.
    pub digest: [u8; 32],
    /// The administrator who signed it.
    pub actor: String,
    /// Every act it makes, one at least, no class twice.
    pub acts: Vec<Named>,
}

/// An act an approval names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// Its class.
    pub class: Class,
    /// How many objects it affects.
    pub weight: u64,
    /// The objects, by name; none where the executor names none.
    pub objects: Vec<String>,
}

impl Named {
    /// The act `act` is, named as an approval names it.
    #[must_use]
    pub fn of(act: &Act) -> Self {
        Self {
            class: act.class,
            weight: act.weight,
            objects: act.objects.clone(),
        }
    }
}

impl Statement {
    /// Whether `acts` -- what an executor found the statement to make --
    /// are among those it names: each of a class named, of a weight no
    /// greater, its objects among the named ones. A response needs no
    /// naming.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unnamed`], naming the first act it does not cover.
    pub fn covers(&self, acts: &[Act]) -> Result<(), Refusal> {
        for act in acts {
            if act.consent == Consent::Response {
                continue;
            }
            let named = self.acts.iter().any(|named| {
                named.class == act.class
                    && act.weight <= named.weight
                    && act
                        .objects
                        .iter()
                        .all(|object| named.objects.contains(object))
            });
            if !named {
                return Err(Refusal::Unnamed {
                    act: format!(
                        "{} {}{}",
                        act.weight,
                        act.class,
                        if act.objects.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", act.objects.join(", "))
                        }
                    ),
                });
            }
        }
        Ok(())
    }
}

impl Approval {
    /// Its lines, as they are signed.
    #[must_use]
    pub fn statement(&self) -> String {
        let mut text = format!(
            "{FIRST_LINE}\nproject {}\nbecause {}\n",
            self.project, self.because
        );
        for statement in &self.statements {
            let _ = writeln!(
                text,
                "statement {} by {}",
                hex::encode(statement.digest),
                statement.actor
            );
            for act in &statement.acts {
                let objects = if act.objects.is_empty() {
                    "-".to_owned()
                } else {
                    act.objects.join(",")
                };
                let _ = writeln!(text, "act {} {} {objects}", act.class.word(), act.weight);
            }
        }
        text
    }

    /// It, signed with `key`: the first signature of an approval.
    ///
    /// # Errors
    ///
    /// What the key could not do.
    pub fn signed(self, key: &PrivateKey) -> Result<Signed, administrator::Error> {
        let mut signed = Signed {
            approval: self,
            signatures: Vec::new(),
        };
        signed.cosign(key)?;
        Ok(signed)
    }
}

/// An approval and its signatures, as read: checked by
/// [`Signed::approvers`].
#[derive(Debug, Clone)]
pub struct Signed {
    /// What it says.
    pub approval: Approval,
    /// The signatures over [`Approval::statement`], in the order made.
    pub signatures: Vec<Schemed>,
}

/// Who approved: the administrators, and whether the recovery key did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Approvers {
    /// The administrators, by name, in the order they signed, none twice.
    pub names: Vec<String>,
    /// Whether the recovery key signed it.
    pub recovery: bool,
    /// Why each signature passed over did not hold.
    pub passed_over: Vec<String>,
}

impl Approvers {
    /// Who signed, as the ledger records them: the administrators, then
    /// [`RECOVERY`] where the recovery key signed.
    #[must_use]
    pub fn recorded(&self) -> Vec<String> {
        let mut recorded = self.names.clone();
        if self.recovery {
            recorded.push(RECOVERY.to_owned());
        }
        recorded
    }

    /// Whether they give `wants` to acts of `actor`, where the executor
    /// trusts `administrators` administrators and `granted` are those the
    /// actor added in the last day ([`crate::ledger::Ledger::granted`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::Unsigned`] where no administrator and not the recovery
    /// key signed it, whatever is wanted -- an approval is a signature, and
    /// one of nobody releases nothing (the security review, finding 2);
    /// [`Refusal::Recovery`] where the recovery key is wanted and did not
    /// sign; [`Refusal::Short`] for fewer administrators than
    /// [`required`]; [`Refusal::Uninvolved`] for four eyes with no
    /// co-signer among them.
    pub fn consent(
        &self,
        wants: Consent,
        actor: &str,
        administrators: usize,
        granted: &[String],
    ) -> Result<(), Refusal> {
        if self.names.is_empty() && !self.recovery {
            return Err(Refusal::Unsigned);
        }
        if self.recovery || matches!(wants, Consent::Response | Consent::Counted) {
            return Ok(());
        }
        if wants == Consent::Recovery {
            return Err(Refusal::Recovery {
                signed: self.names.clone(),
            });
        }
        let needed = required(administrators);
        if self.names.len() < needed {
            return Err(Refusal::Short {
                signed: self.names.clone(),
                required: needed,
            });
        }
        let cosigned = needed < 2
            || self
                .names
                .iter()
                .any(|name| name != actor && !granted.contains(name));
        if !cosigned {
            return Err(Refusal::Uninvolved {
                signed: self.names.clone(),
                actor: actor.to_owned(),
            });
        }
        Ok(())
    }
}

impl Approvers {
    /// Whether they acknowledge an act `actor` executed past a limit: a
    /// second person's signature -- an administrator who is not `actor` and
    /// not one of `granted`, those the actor added in the last day, or the
    /// recovery key -- however many administrators are trusted. One alone
    /// is enough, as the alert asks a second person to have seen the act,
    /// and the actor's own signature closes nothing: where one administrator
    /// is trusted, the recovery key alone acknowledges (the owner,
    /// 2026-12-24 14:52: "open until a second person has acknowledged it";
    /// the security review, finding 3).
    ///
    /// # Errors
    ///
    /// [`Refusal::Unsigned`] where nobody signed it, and
    /// [`Refusal::Unacknowledged`] where only the actor and those they added
    /// did.
    pub fn acknowledge(&self, actor: &str, granted: &[String]) -> Result<(), Refusal> {
        if self.names.is_empty() && !self.recovery {
            return Err(Refusal::Unsigned);
        }
        let second = self.recovery
            || self
                .names
                .iter()
                .any(|name| name != actor && !granted.contains(name));
        if second {
            Ok(())
        } else {
            Err(Refusal::Unacknowledged {
                signed: self.names.clone(),
                actor: actor.to_owned(),
            })
        }
    }
}

impl Signed {
    /// One signature more over it, with `key`: an administrator's second
    /// pair of eyes, or the recovery key.
    ///
    /// # Errors
    ///
    /// What the key could not do.
    pub fn cosign(&mut self, key: &PrivateKey) -> Result<(), administrator::Error> {
        let signature =
            administrator::Signature::made(key, NAMESPACE, self.approval.statement().as_bytes())?;
        self.signatures.push(Schemed::Ed25519(signature));
        Ok(())
    }

    /// It written out: its lines and every signature, as [`read`] reads it.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = self.approval.statement();
        for signature in &self.signatures {
            let _ = write!(text, "{signature}");
        }
        text
    }

    /// Whether one of its signatures is by `key`: a pair of eyes that
    /// signed already.
    #[must_use]
    pub fn signed_by(&self, key: &PublicKey) -> bool {
        self.signatures
            .iter()
            .any(|Schemed::Ed25519(signature)| signature.signer() == key)
    }

    /// What it names of the statement whose SHA-256 is `digest`: none where
    /// it names it not.
    #[must_use]
    pub fn covering(&self, digest: &[u8; 32]) -> Option<&Statement> {
        self.approval
            .statements
            .iter()
            .find(|statement| statement.digest == *digest)
    }

    /// Who approved it, held to `project`, to `administrators` -- those the
    /// executor trusts -- and to the `recovery` key it trusts, on `today`:
    /// every signature over its lines, for an approval, by a key one of
    /// them holds and that signs today, or by the recovery key; an
    /// administrator who signed twice counted once, and a signature that
    /// does not hold passed over and said.
    ///
    /// # Errors
    ///
    /// [`Refusal::Project`] for an approval of another project.
    pub fn approvers(
        &self,
        project: &str,
        administrators: &[Administrator],
        recovery: Option<&PublicKey>,
        today: Day,
    ) -> Result<Approvers, Refusal> {
        if self.approval.project != project {
            return Err(Refusal::Project {
                named: self.approval.project.clone(),
                project: project.to_owned(),
            });
        }
        let statement = self.approval.statement();
        let mut approvers = Approvers::default();
        for (place, Schemed::Ed25519(signature)) in self.signatures.iter().enumerate() {
            let number = place + 1;
            if let Err(error) = signature.verify(NAMESPACE, statement.as_bytes()) {
                approvers.passed_over.push(format!(
                    "signature {number} is not over what the approval says: {}",
                    atomos_error::said(&error)
                ));
                continue;
            }
            if recovery == Some(signature.signer()) {
                approvers.recovery = true;
                continue;
            }
            let Some(administrator) = administrators
                .iter()
                .find(|administrator| &administrator.key == signature.signer())
            else {
                approvers.passed_over.push(format!(
                    "signature {number} is by {}, no administrator's and not the recovery key",
                    signature.signer().fingerprint()
                ));
                continue;
            };
            if let Err(error) = administrator.signs_on(today) {
                approvers.passed_over.push(format!(
                    "signature {number} is {}'s, whose key does not sign today: {}",
                    administrator.name,
                    atomos_error::said(&error)
                ));
                continue;
            }
            if !approvers.names.contains(&administrator.name) {
                approvers.names.push(administrator.name.clone());
            }
        }
        Ok(approvers)
    }
}

/// How many administrators an approval needs where the executor trusts
/// `administrators`: two -- four eyes -- where there are several, the one
/// where there is one, and never none.
#[must_use]
pub fn required(administrators: usize) -> usize {
    administrators.clamp(1, 2)
}

/// Why an approval does not let a statement pass.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Of another project.
    #[error("the approval is of the project {named:?}, and this is {project:?}")]
    Project {
        /// The project it names.
        named: String,
        /// This one.
        project: String,
    },
    /// The statement is not among those it names.
    #[error("the approval names other statements")]
    Elsewhere,
    /// The statement's signer is not the actor it names.
    #[error("the approval names {named} as the statement's signer, and {signer} signed it")]
    Actor {
        /// Whom it names.
        named: String,
        /// Who signed.
        signer: String,
    },
    /// An act it does not name.
    #[error(
        "the statement makes {act} here, which the approval does not name: approve what this \
         machine counts"
    )]
    Unnamed {
        /// The act, said.
        act: String,
    },
    /// No administrator and not the recovery key signed it.
    #[error(
        "the approval carries no signature of an administrator's this machine trusts or of the \
         recovery key: it releases nothing"
    )]
    Unsigned,
    /// The recovery key is wanted, and did not sign.
    #[error(
        "the approval is signed by {} and needs the recovery key: going from one administrator \
         to two, four eyes begin with it",
        signed_by(signed)
    )]
    Recovery {
        /// Who signed it.
        signed: Vec<String>,
    },
    /// Fewer administrators than the project's number asks.
    #[error(
        "the approval is signed by {} and needs {required} administrators: with several in \
         the project, a second signs it, or the recovery key",
        signed_by(signed)
    )]
    Short {
        /// Who signed it.
        signed: Vec<String>,
        /// How many it needs.
        required: usize,
    },
    /// Four eyes with no co-signer: only the actor and those they added.
    #[error(
        "the approval is signed by {} and no co-signer: four eyes need one administrator who \
         is not {actor} and whom {actor} did not add in the last day, or the recovery key",
        signed_by(signed)
    )]
    Uninvolved {
        /// Who signed it.
        signed: Vec<String>,
        /// The actor.
        actor: String,
    },
    /// An acknowledgement signed by none but the actor and those they added.
    #[error(
        "the approval is signed by {} and acknowledges nothing: an act past a limit is \
         acknowledged by a second person -- an administrator who is not {actor} and whom \
         {actor} did not add in the last day, or the recovery key",
        signed_by(signed)
    )]
    Unacknowledged {
        /// Who signed it.
        signed: Vec<String>,
        /// The actor.
        actor: String,
    },
}

/// Who signed, as a refusal says it.
fn signed_by(signed: &[String]) -> String {
    if signed.is_empty() {
        "nobody".to_owned()
    } else {
        signed.join(" and ")
    }
}

/// Why an approval does not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not text.
    #[error("the approval is not text")]
    Text,
    /// A first line that is not the format's name.
    #[error("line 1 of the approval is not {FIRST_LINE:?}")]
    Name,
    /// A line that is not the one expected there.
    #[error("line {line} of the approval is not {expected}")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What was expected there.
        expected: &'static str,
    },
    /// Its signatures do not read.
    #[error("the approval's signatures do not read")]
    Signatures(#[source] Malformed),
    /// No signature: nobody approves.
    #[error("the approval carries no signature")]
    Unsigned,
}

/// What `line` says after `statement `, as [`Approval::statement`] writes
/// it: none where it is not a digest, `by` and a name.
fn statement_line(line: &str) -> Option<([u8; 32], String)> {
    let (digest, actor) = line.split_once(" by ")?;
    let digest = crate::names::digest(digest)?;
    is_name(actor, LONGEST_LABEL).then(|| (digest, actor.to_owned()))
}

/// What `line` says after `act `: none where it is not a class, a weight
/// and objects, or a dash for none.
fn act_line(line: &str) -> Option<Named> {
    let mut words = line.split(' ');
    let (Some(class), Some(weight), Some(objects), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return None;
    };
    let weight = weight
        .parse::<u64>()
        .ok()
        .filter(|count| *count >= 1 && count.to_string() == weight)?;
    let objects = match objects {
        "-" => Vec::new(),
        written => written
            .split(',')
            .map(|object| crate::names::is_object(object).then(|| object.to_owned()))
            .collect::<Option<Vec<String>>>()?,
    };
    Some(Named {
        class: class.parse().ok()?,
        weight,
        objects,
    })
}

/// The approval `bytes` hold, and its signatures.
///
/// # Errors
///
/// [`Error`] for anything that is not every line in its one way of being
/// written -- a project's name, a reason of one line, one statement at
/// least, none twice, each with its signer and one act at least, no class
/// twice -- followed by one signature or more, each of a scheme atomos
/// knows.
pub fn read(bytes: &[u8]) -> Result<Signed, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Text)?;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let line = |number: usize, key: &str, expected: &'static str| {
        lines
            .get(number - 1)
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(|line| line.strip_prefix(key))
            .and_then(|rest| rest.strip_prefix(' '))
            .ok_or(Error::Line {
                line: number,
                expected,
            })
    };
    if lines.first() != Some(&format!("{FIRST_LINE}\n").as_str()) {
        return Err(Error::Name);
    }
    let project = line(2, "project", "the project's name, `project <name>`")?;
    if !is_name(project, LONGEST_LABEL) {
        return Err(Error::Line {
            line: 2,
            expected: "the project's name, `project <name>`",
        });
    }
    let because = line(3, "because", "why, `because <a sentence>`")?;
    if !is_reason(because) {
        return Err(Error::Line {
            line: 3,
            expected: "why, `because <a sentence>`",
        });
    }
    let mut statements: Vec<Statement> = Vec::new();
    let expected = "a statement, `statement <64 hexadecimal digits> by <its signer>`, none twice";
    let acted = "an act, `act <class> <weight> <objects, or ->`, one at least, no class twice";
    let mut number = 4;
    while let Ok(written) = line(number, "statement", expected) {
        let (digest, actor) = statement_line(written)
            .filter(|(digest, _)| statements.iter().all(|before| before.digest != *digest))
            .ok_or(Error::Line {
                line: number,
                expected,
            })?;
        number += 1;
        let mut acts: Vec<Named> = Vec::new();
        while let Ok(written) = line(number, "act", acted) {
            let named = act_line(written)
                .filter(|named| acts.iter().all(|before| before.class != named.class))
                .ok_or(Error::Line {
                    line: number,
                    expected: acted,
                })?;
            acts.push(named);
            number += 1;
        }
        if acts.is_empty() {
            return Err(Error::Line {
                line: number,
                expected: acted,
            });
        }
        statements.push(Statement {
            digest,
            actor,
            acts,
        });
    }
    if statements.is_empty() {
        return Err(Error::Line { line: 4, expected });
    }
    let signed: usize = lines[..number - 1].iter().map(|line| line.len()).sum();
    let signatures = Schemed::read(&text[signed..], number).map_err(Error::Signatures)?;
    if signatures.is_empty() {
        return Err(Error::Unsigned);
    }
    Ok(Signed {
        approval: Approval {
            project: project.to_owned(),
            because: because.to_owned(),
            statements,
        },
        signatures,
    })
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{Administrator, Day, PrivateKey};

    use super::{
        Approval, Approvers, Error, FIRST_LINE, Named, Refusal, Statement, read, required,
    };
    use crate::class::Class;
    use crate::decision::{Act, Consent};

    fn today() -> Day {
        "2026-12-16".parse().expect("a day")
    }

    fn administrator(name: &str, key: &PrivateKey) -> Administrator {
        Administrator {
            name: name.to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        }
    }

    fn named(class: Class, objects: &[&str]) -> Named {
        Named {
            class,
            weight: objects.len() as u64,
            objects: objects.iter().map(|object| (*object).to_owned()).collect(),
        }
    }

    fn approval() -> Approval {
        Approval {
            project: "office".to_owned(),
            because: "the second site's administrators, added in one go".to_owned(),
            statements: vec![
                Statement {
                    digest: [1; 32],
                    actor: "nick".to_owned(),
                    acts: vec![
                        named(Class::Publications, &["20261216T0100Z"]),
                        named(Class::AdministratorGrants, &["anna", "ben"]),
                    ],
                },
                Statement {
                    digest: [2; 32],
                    actor: "nick".to_owned(),
                    acts: vec![Named {
                        class: Class::Deletions,
                        weight: 4,
                        objects: Vec::new(),
                    }],
                },
            ],
        }
    }

    fn act(class: Class, objects: &[&str], consent: Consent) -> Act {
        Act {
            class,
            actor: "nick".to_owned(),
            authority: crate::decision::Authority::Full,
            weight: objects.len().max(1) as u64,
            objects: objects.iter().map(|object| (*object).to_owned()).collect(),
            consent,
        }
    }

    /// Verifies: REQ-UPDATE-99. Technique: syntax. Oracle: specification (the approval's
    /// written form, and what it reads back as).
    #[test]
    fn an_approval_reads_back_as_it_was_signed_and_names_every_act() {
        let key = PrivateKey::generate().expect("a key");
        let signed = approval().signed(&key).expect("signed");
        let text = signed.text();
        assert!(
            text.starts_with(&format!(
                "atomos-brake-approval\nproject office\nbecause the second site's \
                 administrators, added in one go\nstatement {} by nick\nact publications 1 \
                 20261216T0100Z\nact administrator_grants 2 anna,ben\nstatement {} by nick\nact \
                 deletions 4 -\nsignature ed25519\n",
                "01".repeat(32),
                "02".repeat(32)
            )),
            "{text}"
        );
        let read = read(text.as_bytes()).expect("it reads");
        assert_eq!(read.approval, approval());
        assert_eq!(read.text(), text);
        assert_eq!(
            read.covering(&[2; 32]).map(|statement| statement.digest),
            Some([2; 32])
        );
        assert!(read.covering(&[3; 32]).is_none());
    }

    /// Verifies: REQ-UPDATE-99. Technique: partition. Oracle: specification.
    #[test]
    fn a_statement_covers_only_the_acts_it_names() {
        let statement = &approval().statements[0];
        // What it names, or less of it.
        let made = [
            act(Class::Publications, &["20261216T0100Z"], Consent::Counted),
            act(Class::AdministratorGrants, &["ben"], Consent::FourEyes),
            // A response needs no naming.
            act(Class::AdministratorRemovals, &["nick"], Consent::Response),
        ];
        assert_eq!(statement.covers(&made), Ok(()));
        // Another object: a machine that missed an earlier version and
        // finds more grants than anyone reviewed.
        let more = [act(
            Class::AdministratorGrants,
            &["anna", "cleo"],
            Consent::FourEyes,
        )];
        let refused = statement.covers(&more).expect_err("more");
        assert_eq!(
            refused.to_string(),
            "the statement makes 2 administrator grants (anna, cleo) here, which the approval \
             does not name: approve what this machine counts"
        );
        // A class it does not name, or more weight than named.
        assert!(
            statement
                .covers(&[act(Class::AdministratorRemovals, &["x"], Consent::FourEyes)])
                .is_err()
        );
        let heavy = Act {
            weight: 5,
            ..act(Class::Deletions, &[], Consent::Counted)
        };
        assert!(approval().statements[1].covers(&[heavy]).is_err());
        assert!(
            approval().statements[1]
                .covers(&[act(Class::Deletions, &[], Consent::Counted)])
                .is_ok()
        );
        assert_eq!(
            Named::of(&made[1]),
            named(Class::AdministratorGrants, &["ben"])
        );
    }

    /// Verifies: REQ-UPDATE-97, REQ-UPDATE-98. Technique: decision-table. Oracle: specification.
    #[test]
    fn four_eyes_where_there_are_several_administrators_one_where_there_is_one() {
        let (nick, anna, ben) = (
            PrivateKey::generate().expect("a key"),
            PrivateKey::generate().expect("a key"),
            PrivateKey::generate().expect("a key"),
        );
        let alone = [administrator("nick", &nick)];
        let several = [
            administrator("nick", &nick),
            administrator("anna", &anna),
            administrator("ben", &ben),
        ];
        let mut signed = approval().signed(&nick).expect("signed");
        let approvers = |signed: &super::Signed, administrators: &[Administrator]| {
            signed
                .approvers("office", administrators, None, today())
                .expect("of the project")
        };
        // The one administrator alone.
        let lone = approvers(&signed, &alone);
        assert_eq!(lone.names, ["nick"]);
        assert_eq!(lone.consent(Consent::FourEyes, "nick", 1, &[]), Ok(()));
        // Several: one signature is short.
        let short = approvers(&signed, &several)
            .consent(Consent::FourEyes, "nick", 3, &[])
            .expect_err("short");
        assert_eq!(
            short,
            Refusal::Short {
                signed: vec!["nick".to_owned()],
                required: 2
            }
        );
        assert_eq!(
            short.to_string(),
            "the approval is signed by nick and needs 2 administrators: with several in the \
             project, a second signs it, or the recovery key"
        );
        // A co-signer: four eyes.
        let public = |key: &PrivateKey| key.public().expect("public");
        assert!(signed.signed_by(&public(&nick)) && !signed.signed_by(&public(&anna)));
        signed.cosign(&anna).expect("co-signed");
        assert!(signed.signed_by(&public(&anna)));
        let read = read(signed.text().as_bytes()).expect("it reads");
        let both = approvers(&read, &several);
        assert_eq!(both.names, ["nick", "anna"]);
        assert_eq!(both.recorded(), ["nick", "anna"]);
        assert_eq!(both.consent(Consent::FourEyes, "nick", 3, &[]), Ok(()));
        // A co-signer the actor added in the last day is no second pair of
        // eyes: a door a key made for itself.
        let puppet = both
            .consent(Consent::FourEyes, "nick", 3, &["anna".to_owned()])
            .expect_err("no co-signer");
        assert_eq!(
            puppet.to_string(),
            "the approval is signed by nick and anna and no co-signer: four eyes need one \
             administrator who is not nick and whom nick did not add in the last day, or the \
             recovery key"
        );
        // Two others are four eyes, one of them added by the actor or not.
        assert_eq!(
            both.consent(Consent::FourEyes, "ben", 3, &["nick".to_owned()]),
            Ok(())
        );
        // The same administrator twice is one pair of eyes.
        let mut twice = approval().signed(&nick).expect("signed");
        twice.cosign(&nick).expect("signed again");
        assert_eq!(approvers(&twice, &several).names, ["nick"]);
        // The recovery key is wanted where it is wanted; four eyes are not.
        assert_eq!(
            both.consent(Consent::Recovery, "nick", 3, &[]),
            Err(Refusal::Recovery {
                signed: vec!["nick".to_owned(), "anna".to_owned()]
            })
        );
        assert!(
            Refusal::Recovery { signed: Vec::new() }
                .to_string()
                .starts_with("the approval is signed by nobody and needs the recovery key")
        );
        // Signed by nobody it trusts: refused, whatever is wanted, even
        // where a count alone would ask nothing (the security review,
        // finding 2) -- and what needs no consent is given by anybody.
        let nobody = Approvers {
            passed_over: vec!["signature 1 is by a stranger".to_owned()],
            ..Approvers::default()
        };
        for wants in [
            Consent::Response,
            Consent::Counted,
            Consent::FourEyes,
            Consent::Recovery,
        ] {
            assert_eq!(
                nobody.consent(wants, "nick", 1, &[]),
                Err(Refusal::Unsigned),
                "{wants:?}"
            );
            assert_eq!(
                nobody.consent(wants, "nick", 3, &[]),
                Err(Refusal::Unsigned)
            );
        }
        assert!(Refusal::Unsigned.to_string().contains("releases nothing"));
        for wants in [Consent::Response, Consent::Counted] {
            assert_eq!(both.consent(wants, "nick", 3, &[]), Ok(()));
        }
        assert_eq!([0, 1, 2, 7].map(required), [1, 1, 2, 2]);
    }

    /// Verifies: REQ-UPDATE-97, REQ-UPDATE-98. Technique: partition. Oracle: specification.
    #[test]
    fn the_recovery_key_gives_every_consent_alone() {
        let (nick, recovery) = (
            PrivateKey::generate().expect("a key"),
            PrivateKey::generate().expect("a key"),
        );
        let administrators = [administrator("nick", &nick)];
        let signed = approval().signed(&recovery).expect("signed");
        let key = recovery.public().expect("public");
        let approvers = signed
            .approvers("office", &administrators, Some(&key), today())
            .expect("of the project");
        assert!(approvers.recovery && approvers.names.is_empty());
        assert_eq!(approvers.recorded(), ["+recovery"]);
        for wants in [Consent::FourEyes, Consent::Recovery] {
            assert_eq!(approvers.consent(wants, "nick", 5, &[]), Ok(()));
        }
        // Not trusted as the recovery key: a stranger's signature.
        let stranger = signed
            .approvers("office", &administrators, None, today())
            .expect("of the project");
        assert!(!stranger.recovery);
        assert_eq!(stranger.passed_over.len(), 1);
        assert!(stranger.passed_over[0].contains("no administrator's and not the recovery key"));
    }

    /// Requirement: REQ-UPDATE-192 -- an act past a limit is acknowledged
    /// by a second person alone: an administrator neither the actor nor one
    /// the actor added in the last day, or the recovery key; never by the
    /// actor's own signature, however many are trusted. Technique: decision
    /// table over who signed. Oracle: the owner's words, 2026-12-24 14:52.
    #[test]
    fn an_act_past_a_limit_is_acknowledged_by_a_second_person_alone() {
        let approvers = |names: &[&str], recovery: bool| Approvers {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            recovery,
            passed_over: Vec::new(),
        };
        let granted = ["carl".to_owned()];
        for (names, recovery) in [
            (&["anna"][..], false),
            (&["nick", "anna"][..], false),
            (&[][..], true),
            (&["nick"][..], true),
        ] {
            assert_eq!(
                approvers(names, recovery).acknowledge("nick", &granted),
                Ok(())
            );
        }
        for names in [&["nick"][..], &["carl"][..], &["nick", "carl"][..]] {
            let refusal = approvers(names, false)
                .acknowledge("nick", &granted)
                .expect_err("the actor's own and those they added acknowledge nothing");
            assert_eq!(
                refusal,
                Refusal::Unacknowledged {
                    signed: names.iter().map(|name| (*name).to_owned()).collect(),
                    actor: "nick".to_owned(),
                }
            );
            assert!(refusal.to_string().contains("a second person"));
        }
        assert_eq!(
            approvers(&[], false).acknowledge("nick", &granted),
            Err(Refusal::Unsigned)
        );
    }

    /// Verifies: REQ-UPDATE-99, REQ-UPDATE-98. Technique: partition. Oracle: specification.
    #[test]
    fn a_signature_that_does_not_hold_is_passed_over_and_said() {
        let (nick, anna) = (
            PrivateKey::generate().expect("a key"),
            PrivateKey::generate().expect("a key"),
        );
        let administrators = [administrator("nick", &nick), administrator("anna", &anna)];
        // Of another project.
        let mut signed = approval().signed(&nick).expect("signed");
        assert_eq!(
            signed
                .approvers("home", &administrators, None, today())
                .expect_err("another project"),
            Refusal::Project {
                named: "office".to_owned(),
                project: "home".to_owned()
            }
        );
        // A key that does not sign that day.
        let late = signed
            .approvers(
                "office",
                &administrators,
                None,
                "2028-01-01".parse().expect("a day"),
            )
            .expect("of the project");
        assert_eq!(late.names, Vec::<String>::new());
        assert!(late.passed_over[0].contains("nick's, whose key does not sign today"));
        // A signature made for an update, appended by whoever writes the
        // address, does not void anna's.
        let statement = signed.approval.statement();
        signed
            .signatures
            .push(atomos_vault::administrator::Schemed::Ed25519(
                atomos_vault::administrator::Signature::made(
                    &anna,
                    "atomos-update",
                    statement.as_bytes(),
                )
                .expect("signed"),
            ));
        signed.cosign(&anna).expect("co-signed");
        let approvers = signed
            .approvers("office", &administrators, None, today())
            .expect("of the project");
        assert_eq!(approvers.names, ["nick", "anna"]);
        assert_eq!(approvers.passed_over.len(), 1);
        assert!(
            approvers.passed_over[0].starts_with("signature 2 is not over what the approval says")
        );
        // Lines changed after it was signed: every signature passed over.
        let mut changed = signed.clone();
        changed.approval.because = "something else".to_owned();
        let none = changed
            .approvers("office", &administrators, None, today())
            .expect("of the project");
        assert_eq!(none.names, Vec::<String>::new());
        assert_eq!(none.passed_over.len(), 3);
        for refusal in [
            Refusal::Elsewhere,
            Refusal::Actor {
                named: "anna".to_owned(),
                signer: "nick".to_owned(),
            },
        ] {
            assert_ne!(refusal.to_string(), "");
        }
    }

    /// Verifies: REQ-UPDATE-99. Technique: syntax. Oracle: specification.
    #[test]
    fn every_line_is_read_only_in_its_one_way_of_being_written() {
        let key = PrivateKey::generate().expect("a key");
        let text = approval().signed(&key).expect("signed").text();
        let refused = |from: &str, to: &str| {
            let changed = text.replacen(from, to, 1);
            assert_ne!(changed, text, "{from:?}");
            match read(changed.as_bytes()) {
                Err(Error::Line { line, .. }) => line,
                Err(Error::Name) => 1,
                other => panic!("{to:?}: {other:?}"),
            }
        };
        let digest = "01".repeat(32);
        for (from, to, line) in [
            ("approval\n", "approvals\n", 1),
            ("project office", "project Office", 2),
            ("project office", "projects office", 2),
            (
                "because the second site's administrators, added in one go",
                "because",
                3,
            ),
            ("because the second", "because  ", 3),
            ("because the second", "because the\tsecond", 3),
            (
                &format!("{digest} by"),
                &format!("{} by", "01".repeat(31)),
                4,
            ),
            (&format!("{digest} by nick"), &format!("{digest} nick"), 4),
            (
                &format!("{digest} by nick"),
                &format!("{digest} by Nick"),
                4,
            ),
            (&"02".repeat(32), &digest, 7),
            (&"02".repeat(32), &"0A".repeat(32), 7),
            ("act publications 1 ", "act publication 1 ", 5),
            ("act publications 1 ", "act publications 0 ", 5),
            ("act publications 1 ", "act publications 01 ", 5),
            ("1 20261216T0100Z", "1 a,,b", 5),
            ("1 20261216T0100Z", "1 a b", 5),
            ("act administrator_grants", "act publications", 6),
            ("act deletions 4 -\n", "", 8),
        ] {
            assert_eq!(refused(from, to), line, "{to:?}");
        }
        let long = text.replacen("because the", &format!("because {}", "x".repeat(500)), 1);
        assert!(matches!(
            read(long.as_bytes()),
            Err(Error::Line { line: 3, .. })
        ));
        let none = Approval {
            statements: Vec::new(),
            ..approval()
        }
        .signed(&key)
        .expect("signed")
        .text();
        let error = read(none.as_bytes()).expect_err("none named");
        assert!(
            matches!(error, Error::Line { line: 4, .. }),
            "{}",
            atomos_error::said(&error)
        );
        let said = atomos_error::said(&error);
        assert!(said.contains("none twice"), "{said}");
        let unsigned = approval().statement();
        assert!(matches!(read(unsigned.as_bytes()), Err(Error::Unsigned)));
        assert_eq!(
            Error::Unsigned.to_string(),
            "the approval carries no signature"
        );
        let unknown = text.replacen("signature ed25519", "signature rsa", 1);
        let error = read(unknown.as_bytes()).expect_err("unknown scheme");
        assert!(
            atomos_error::said(&error).contains("line 9 names a scheme"),
            "{}",
            atomos_error::said(&error)
        );
        assert!(matches!(read(&[0xff]), Err(Error::Text)));
        assert_eq!(Error::Text.to_string(), "the approval is not text");
    }

    /// Verifies: REQ-UPDATE-99. Technique: syntax. Oracle: specification.
    #[test]
    fn an_approval_without_its_name_first_is_refused_at_line_one_naming_the_format() {
        let error = read(b"approval\nproject office\n").expect_err("no approval");
        assert!(
            matches!(error, Error::Name),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "line 1 of the approval is not \"atomos-brake-approval\""
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_read_as_an_approval_or_are_refused(bytes: Vec<u8>) {
            // §7: a reader of what the network hands it panics on nothing.
            let _ = read(&bytes);
        }

        /// Verifies: REQ-UPDATE-99. Technique: syntax, property. Oracle: specification (the
        /// first line is the namespace's name alone).
        #[test]
        fn an_approval_begins_with_its_name_alone_and_nothing_else_reads_as_one(
            first in proptest::prop_oneof![proptest::strategy::Just("atomos-brake-approval".to_owned()), "[ -~]{0,30}"],
        ) {
            // Q-535: the first line is the format's name, with no number
            // of a form; the reader takes exactly that line.
            let signed = approval().signed(&PrivateKey::generate().expect("a key")).expect("signed");
            let text = signed.text();
            proptest::prop_assert_eq!(text.lines().next(), Some("atomos-brake-approval"));
            let rest = text.split_once('\n').map_or("", |(_, rest)| rest);
            let other = format!("{first}\n{rest}");
            match read(other.as_bytes()) {
                Ok(read) => {
                    proptest::prop_assert_eq!(first.as_str(), FIRST_LINE);
                    proptest::prop_assert_eq!(read.approval, approval());
                }
                Err(error) => {
                    proptest::prop_assert_ne!(first.as_str(), FIRST_LINE);
                    proptest::prop_assert!(
                        matches!(error, Error::Name),
                        "{}",
                        atomos_error::said(&error)
                    );
                }
            }
        }
    }
}

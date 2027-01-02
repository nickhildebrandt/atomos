// SPDX-License-Identifier: Apache-2.0

//! The login daemon's decisions driven by any sequence of calls from any
//! caller (codequality-r16-4): its core without a socket,
//! `atomos_login::server::Conversation`, one conversation for each of five
//! callers -- the greeter, the lock screens of alice and bob, root's
//! `verify` and a stranger the daemon would never answer -- sharing one
//! throttle, one directory of store keys and one count of transactions, as
//! the daemon's connections share them. PAM, the TPM, the persons' stores
//! and systemd stand in, each answering as the input says: PAM's next step
//! a prompt, a verdict or a silence; the TPM a wrong password, a record of
//! another TPM's or a failure; a store or systemd refusing.
//!
//! The input is a run of records. A record is two bytes and, for an
//! answer, a byte of its length -- at most 32 -- and the answer's bytes:
//! the first byte's low three bits the caller (taken modulo 5), its high
//! five the act (taken modulo 13): `ListPeople`, `Begin` for the caller's
//! own person, for alice, for bob or for carol (no person), `Answer`,
//! `Cancel`, `StartSession`, `org.varlink.service.GetInfo`, the caller's
//! connection ended (a new one for its next call), the clock moved on by
//! the second byte's minutes, the TPM healing one failure -- where the
//! second byte's high bit is set, its lockout first set to 2 plus its low
//! seven bits modulo 31 and its lockout authorization set only where bit 6
//! is clear, another system's figures --, or every PAM module that
//! blocked past its step's time returning at last. The second
//! byte is what the stand-ins do during the call: its low three bits PAM's
//! next step -- a secret prompt, a visible one, authenticated, a wrong
//! guess, refused, unavailable, no step in time (its module blocking on,
//! holding its transaction's place until it returns), the transaction
//! gone --,
//! bit 3 PAM no longer taking an answer, bit 4 the TPM answering that a
//! file is another TPM's, bit 5 the TPM failing, bit 6 the store not
//! taking the key and bit 7 systemd not starting the session.
//!
//! After every call it asserts what the daemon must hold whatever it is
//! sent: no transaction begun for an account its caller may not ask for
//! (REQ-LOGIN-38, REQ-LOGIN-39); the persons listed to the greeter alone;
//! a session started only by the greeter, only for the account PAM
//! authenticated in that conversation since its last `Begin`, and once
//! (REQ-LOGIN-40); an account's failures in a row never fewer after a call
//! unless PAM accepted that account's password in that very call -- a
//! password before, opened or not, never touches them --, never more than
//! one more, no other account's changed, and none moved by anything but a
//! call (REQ-LOGIN-12, REQ-LOGIN-14); each person's line of tries at the
//! TPM (`atomos_login::offline`) never shorter after a call -- a try given
//! back is given back whole --, never more than one longer, no other
//! person's changed, and none moved by anything but a call; a store key set
//! aside only where the TPM said a file is another's or the person left
//! the password before empty a second time, when asked to confirm it
//! (REQ-SECRETS-80, REQ-SECRETS-82); no try at the TPM -- the password the
//! sign-in took, or one before -- while its count of failures stands at
//! the machine's gate (`atomos_login::offline::gate`), nor while the
//! person's own line waits, nor the person first asked for the password
//! before then, and no try leaving the TPM locked out (REQ-VAULT-356,
//! D-20261230-0240-6); a key handed only to the store of the caller's own
//! person, for the greeter or a lock screen; no more transactions running
//! than the daemon's most (REQ-LOGIN-47); a prompt only while asking;
//! every reply written as a Varlink reply that reads back; and no answer
//! typed ever in what the daemon says (REQ-LOGIN-51).
//!
//! Checksums: none.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_cryptography::tpm::Lockout;
use atomos_journal::entry::Entry;
use atomos_journal::{Journal, Recorded};
use atomos_login::authentication::{self, Event, Outcome, Silent, Transaction, Transactions};
use atomos_login::caller::{Caller, GREETER_ACCOUNT};
use atomos_login::offline::{self, OFFLINE, Offline};
use atomos_login::people::Account;
use atomos_login::places::{Held, Places};
use atomos_login::protocol::{self, Error, Method, Person, Prompt, PromptStyle, Reply};
use atomos_login::server::{Conversation, NOT_KNOWN, PREVIOUS, Parts, Phase};
use atomos_login::session::Sessions;
use atomos_login::store_key::{Hand, Keys, Sealer, Unhanded};
use atomos_pam::Status;
use atomos_password_policy::blocklist::Blocklist;
use atomos_password_policy::normalisation;
use atomos_password_policy::throttle::{self, QUIET, Run, Throttle};
use atomos_secret::{KEY, Key, SecretBox, SecretString};

/// The second the clock starts at, in seconds since the epoch.
const NOW: u64 = 1_767_000_000;

/// The longest answer a record gives.
const LONGEST_ANSWER: usize = 32;

/// The machine's TPM's lockout: the failures it takes before it refuses
/// every authorization, as a TPM's protection is set.
const MAX_TRIES: u32 = 32;

/// The callers, by a record's low bits.
const CALLERS: usize = 5;

/// The persons, by account and user id; carol is none.
const PERSONS: [(&str, u32); 2] = [("alice", 1000), ("bob", 1001)];

/// The caller of the conversation `slot`.
fn caller(slot: usize) -> Caller {
    match slot {
        0 => Caller::Greeter,
        1 => Caller::Session {
            account: "alice".to_owned(),
        },
        2 => Caller::Session {
            account: "bob".to_owned(),
        },
        3 => Caller::Root,
        _ => Caller::Other,
    }
}

/// The persons of the machine.
fn persons() -> Vec<Account> {
    PERSONS
        .into_iter()
        .map(|(account, uid)| Account {
            person: Person {
                account: account.to_owned(),
                name: account.to_owned(),
            },
            uid,
        })
        .collect()
}

/// What the stand-ins do, and what they saw, shared by all of them.
#[derive(Debug, Default)]
struct World {
    /// The second byte of the record being answered.
    plan: u8,
    /// Each transaction begun: the account, and who asked.
    begun: Vec<(String, String)>,
    /// Each verdict PAM's stand-in gave: the account, and the outcome.
    ended: Vec<(String, Outcome)>,
    /// The TPM's count of failures, as its dictionary-attack protection
    /// keeps it.
    failures: u32,
    /// The failures the TPM's protection takes before it refuses every
    /// authorization: the machine's 32, until a record says another
    /// system's.
    max_tries: u32,
    /// Whether the TPM's lockout authorization is set: as the machine's
    /// setup sets it, until a record says another system's.
    authorization_set: bool,
    /// Every opening of a record asked of the TPM.
    opened: u32,
    /// The places of transactions whose module still blocks after their
    /// conversation gave them up, as PAM's thread runs on until its module
    /// returns: held until a record lets them go.
    lingering: Vec<Held<Arc<Places>>>,
    /// The user ids handed a key.
    handed: Vec<u32>,
    /// The accounts whose sessions were started.
    started: Vec<String>,
}

impl World {
    /// PAM no longer takes an answer.
    const UNTAKEN: u8 = 8;
    /// The TPM says a file is another's.
    const FOREIGN: u8 = 16;
    /// The TPM fails.
    const FAILING: u8 = 32;
    /// The store does not take the key.
    const UNHANDED: u8 = 64;
    /// systemd does not start the session.
    const UNSTARTED: u8 = 128;

    /// Whether the record being answered sets `flag`.
    const fn says(&self, flag: u8) -> bool {
        self.plan & flag != 0
    }

    /// The TPM's dictionary-attack figures as they stand, its last start
    /// orderly.
    const fn figures(&self) -> Lockout {
        Lockout {
            counter: self.failures,
            max_tries: self.max_tries,
            interval: Duration::from_mins(15),
            authorization_set: self.authorization_set,
            orderly: true,
        }
    }

    /// The count of failures at which the TPM takes no more try of the
    /// daemon's, as the daemon's rule sets it for its figures.
    fn gate(&self) -> u32 {
        offline::gate(&self.figures())
    }
}

/// The world, shared.
type Shared = Arc<Mutex<World>>;

/// The world, held.
fn held(world: &Shared) -> std::sync::MutexGuard<'_, World> {
    world.lock().unwrap_or_else(PoisonError::into_inner)
}

/// PAM's transactions, standing in.
#[derive(Debug)]
struct Pam(Shared);

/// One of them, for an account.
struct Played {
    /// The world.
    world: Shared,
    /// The account.
    account: String,
    /// Whether it ended.
    over: Cell<bool>,
    /// Its place among those running, given back as it goes -- or, once
    /// its module blocked past the step's time, held on in the world.
    place: RefCell<Option<Held<Arc<Places>>>>,
}

impl Transactions for Pam {
    fn begin(&self, account: &str, asker: &str, place: Held<Arc<Places>>) -> Box<dyn Transaction> {
        held(&self.0)
            .begun
            .push((account.to_owned(), asker.to_owned()));
        Box::new(Played {
            world: Arc::clone(&self.0),
            account: account.to_owned(),
            over: Cell::new(false),
            place: RefCell::new(Some(place)),
        })
    }
}

impl Transaction for Played {
    fn next(&self, _within: Duration) -> Result<Event, Silent> {
        if self.over.get() {
            return Err(Silent::Gone);
        }
        let mut world = held(&self.world);
        let asked = |style| {
            Ok(Event::Asked {
                notes: Vec::new(),
                prompt: Prompt {
                    style,
                    text: "Password: ".to_owned(),
                },
            })
        };
        let outcome = match world.plan & 7 {
            0 => return asked(PromptStyle::Secret),
            1 => return asked(PromptStyle::Visible),
            2 => Outcome::Authenticated,
            3 => Outcome::Guessed(Status::AUTH_ERR),
            4 => Outcome::Refused(Status::ACCT_EXPIRED),
            // PAM_SYSTEM_ERR (4), as Linux-PAM answers.
            5 => Outcome::Unavailable(Status::from_raw(4)),
            6 => {
                // The module blocks on: its thread holds its place after
                // the conversation gives the transaction up.
                world.lingering.extend(self.place.borrow_mut().take());
                return Err(Silent::Late);
            }
            _ => {
                self.over.set(true);
                return Err(Silent::Gone);
            }
        };
        self.over.set(true);
        world.ended.push((self.account.clone(), outcome));
        Ok(Event::Ended {
            notes: Vec::new(),
            outcome,
        })
    }

    fn answer(&self, _answer: SecretString) -> bool {
        !self.over.get() && !held(&self.world).says(World::UNTAKEN)
    }
}

/// `bytes` written as their numbers, a dot between two.
fn numbers(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// The key `text` writes as its bytes' numbers.
fn key_of(text: &str) -> Result<Key, atomos_tpm::Error> {
    let bytes: Option<Vec<u8>> = text.split('.').map(|number| number.parse().ok()).collect();
    let key: [u8; KEY] = bytes
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| atomos_tpm::Error::NotAPersonsKey("no stand-in's key".to_owned()))?;
    Ok(SecretBox::new(Box::new(key)))
}

/// The TPM, standing in: a record is the password it was sealed under and
/// its key, each as its bytes' numbers, a line each; the naming key the
/// same. A wrong password is a failure it counts, as a TPM's
/// dictionary-attack protection does.
struct Tpm(Shared);

impl Tpm {
    /// The world, held, or the TPM's failure where the record says it
    /// fails.
    fn asked(&self) -> Result<std::sync::MutexGuard<'_, World>, atomos_tpm::Error> {
        let world = held(&self.0);
        if world.says(World::FAILING) {
            return Err(atomos_tpm::Error::NotAPersonsKey(
                "the stand-in TPM fails".to_owned(),
            ));
        }
        Ok(world)
    }
}

impl Sealer for Tpm {
    fn seal(&self, secret: &Key, password: &SecretString) -> Result<String, atomos_tpm::Error> {
        drop(self.asked()?);
        Ok(format!(
            "{}\n{}\n",
            numbers(password.expose_secret().as_bytes()),
            numbers(secret.expose_secret())
        ))
    }

    fn open(&self, kept: &str, password: &SecretString) -> Result<Key, atomos_tpm::Error> {
        let mut world = self.asked()?;
        world.opened += 1;
        if world.says(World::FOREIGN) {
            return Err(atomos_cryptography::tpm::Error::Foreign("TPM2_Load").into());
        }
        if world.failures >= world.max_tries {
            return Err(atomos_cryptography::tpm::Error::LockedOut("TPM2_Unseal").into());
        }
        match kept.split_once('\n') {
            Some((right, key)) if right == numbers(password.expose_secret().as_bytes()) => {
                key_of(key.trim_end())
            }
            _ => {
                world.failures = world.failures.saturating_add(1);
                Err(atomos_cryptography::tpm::Error::Unauthorised("TPM2_Unseal").into())
            }
        }
    }

    fn names(&self, naming: &Key) -> Result<String, atomos_tpm::Error> {
        drop(self.asked()?);
        Ok(numbers(naming.expose_secret()))
    }

    fn naming(&self, names: &str) -> Result<Key, atomos_tpm::Error> {
        if self.asked()?.says(World::FOREIGN) {
            return Err(atomos_cryptography::tpm::Error::Foreign("TPM2_Load").into());
        }
        key_of(names)
    }

    fn lockout(&self) -> Result<Lockout, atomos_tpm::Error> {
        Ok(self.asked()?.figures())
    }
}

/// The persons' stores, standing in.
struct Stores(Shared);

impl Hand for Stores {
    fn hand(&self, uid: u32, _key: &Key) -> Result<(), Unhanded> {
        let mut world = held(&self.0);
        if world.says(World::UNHANDED) {
            return Err(Unhanded::Untaken);
        }
        world.handed.push(uid);
        Ok(())
    }
}

/// systemd, standing in.
struct Systemd(Shared);

impl Sessions for Systemd {
    fn start(&self, account: &str) -> Result<(), atomos_systemd_client::Error> {
        let mut world = held(&self.0);
        if world.says(World::UNSTARTED) {
            return Err(atomos_systemd_client::Error::Unexpected {
                method: "StartUnit",
            });
        }
        world.started.push(account.to_owned());
        Ok(())
    }
}

/// The journal, kept whole for the run.
#[derive(Debug, Clone, Default)]
struct Said(Arc<Mutex<Vec<Recorded>>>);

impl Journal for Said {
    fn record(&mut self, entry: &Entry<'_>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Recorded::from(entry));
    }
}

/// What a record asks.
enum Act {
    /// A call of the interface.
    Call(Method),
    /// The caller's connection ends: a new one for its next call.
    Ended,
    /// The clock moves on by the record's second byte's minutes.
    Later,
    /// The TPM heals one failure; where the record's second byte has its
    /// high bit set, its protection takes another system's figures first.
    Healed,
    /// Every module that blocked returns: the places its transactions
    /// held are given back.
    Returned,
}

/// The first record of `data`: the caller's conversation, what it asks,
/// the record's second byte, and the records after it; `None` at the end
/// of the input.
fn record(data: &[u8]) -> Option<(usize, Act, u8, &[u8])> {
    let (&[first, plan], mut rest) = data.split_first_chunk::<2>()?;
    let begin = |account: Option<&str>| {
        Act::Call(Method::Begin {
            account: account.map(str::to_owned),
        })
    };
    let act = match (first >> 3) % 13 {
        0 => Act::Call(Method::ListPeople),
        1 => begin(None),
        2 => begin(Some("alice")),
        3 => begin(Some("bob")),
        4 => begin(Some("carol")),
        5 => {
            let (&length, after) = rest.split_first()?;
            let length = usize::from(length).min(LONGEST_ANSWER).min(after.len());
            let (bytes, after) = after.split_at(length);
            rest = after;
            Act::Call(Method::Answer {
                answer: SecretString::from(String::from_utf8_lossy(bytes).into_owned()),
            })
        }
        6 => Act::Call(Method::Cancel),
        7 => Act::Call(Method::StartSession),
        8 => Act::Call(service()),
        9 => Act::Ended,
        10 => Act::Later,
        11 => Act::Healed,
        _ => Act::Returned,
    };
    Some((usize::from(first & 7) % CALLERS, act, plan, rest))
}

/// The daemon's parts for one run, each a stand-in but the throttle, the
/// list and the store keys -- each person's line of tries at the TPM among
/// them --, which keep their files in a directory of the run's own.
struct Daemon<'list> {
    /// Where the persons' records are.
    persons: PathBuf,
    /// The file of each person's line of tries at the TPM.
    offline: PathBuf,
    /// What the stand-ins do and saw.
    world: Shared,
    /// What the daemon said.
    said: Said,
    /// PAM's transactions.
    transactions: Pam,
    /// Every account's failed attempts.
    throttle: Mutex<Throttle>,
    /// The list of compromised passwords.
    list: &'list Blocklist<'static>,
    /// What starts a session.
    sessions: Systemd,
    /// Every person's store key.
    keys: Keys,
    /// The persons' stores.
    stores: Stores,
    /// The transactions running.
    running: Arc<Places>,
    /// Where the daemon says what it decided.
    journal: Mutex<Box<dyn Journal + Send>>,
}

impl<'list> Daemon<'list> {
    /// Parts of their own, with the common list `list`, their files in
    /// `directory`.
    fn new(list: &'list Blocklist<'static>, directory: &Path) -> Self {
        let persons = directory.join(PERSONS_DIRECTORY);
        let offline = directory.join(OFFLINE);
        let world = Arc::new(Mutex::new(World {
            max_tries: MAX_TRIES,
            authorization_set: true,
            ..World::default()
        }));
        let said = Said::default();
        Self {
            transactions: Pam(Arc::clone(&world)),
            throttle: Mutex::new(Throttle::open(&directory.join("attempts"), NOW).0),
            list,
            sessions: Systemd(Arc::clone(&world)),
            keys: Keys::new(
                persons.clone(),
                Offline::open(&offline, NOW).0,
                Box::new(Tpm(Arc::clone(&world))),
            ),
            stores: Stores(Arc::clone(&world)),
            running: Arc::new(Places::new()),
            journal: Mutex::new(Box::new(said.clone())),
            persons,
            offline,
            world,
            said,
        }
    }

    /// The parts a conversation decides with.
    fn parts(&self) -> Parts<'_> {
        Parts {
            transactions: &self.transactions,
            throttle: &self.throttle,
            list: self.list,
            sessions: &self.sessions,
            store_keys: &self.keys,
            stores: &self.stores,
            step_within: Duration::ZERO,
            running: &self.running,
            journal: &self.journal,
        }
    }

    /// The records set aside.
    fn set_aside(&self) -> usize {
        std::fs::read_dir(&self.persons).map_or(0, |entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().contains(".locked-"))
                .count()
        })
    }

    /// Each person's failures in a row, as the throttle keeps them.
    fn failures(&self) -> BTreeMap<&'static str, u32> {
        let throttle = self.throttle.lock().unwrap_or_else(PoisonError::into_inner);
        PERSONS
            .into_iter()
            .map(|(account, _)| (account, throttle.failures(account)))
            .collect()
    }

    /// Each person's line of tries at the TPM, as its file holds it: their
    /// run, where they have one.
    fn lines(&self) -> BTreeMap<&'static str, Option<Run>> {
        let kept = std::fs::read_to_string(&self.offline)
            .ok()
            .and_then(|text| throttle::read(&text))
            .unwrap_or_default();
        PERSONS
            .into_iter()
            .map(|(account, _)| {
                let found = kept.runs.iter().find(|(name, _)| name == account);
                (account, found.map(|&(_, run)| run))
            })
            .collect()
    }
}

/// The directory of the persons' records, in the run's.
const PERSONS_DIRECTORY: &str = "persons";

/// What the daemon and its stand-ins stood at as a call was made.
struct Before {
    /// Transactions begun so far.
    begun: usize,
    /// PAM's verdicts so far.
    ended: usize,
    /// The TPM's count of failures.
    failures: u32,
    /// The openings asked of the TPM.
    opened: u32,
    /// The count of failures at which the TPM takes no more try.
    gate: u32,
    /// The keys handed so far.
    handed: usize,
    /// The sessions started so far.
    started: usize,
    /// Each person's failures in a row.
    counted: BTreeMap<&'static str, u32>,
    /// Each person's line of tries at the TPM.
    lines: BTreeMap<&'static str, Option<Run>>,
    /// The records set aside.
    aside: usize,
    /// The account PAM authenticated in the conversation since its last
    /// transaction began, where it did.
    authorised: Option<String>,
    /// Whether the call answers the question for the password before, and
    /// whether its answer is empty.
    previous: Option<bool>,
    /// Whether it answers empty when asked to confirm that the password
    /// before is not known.
    confirming: bool,
}

/// `method`, of the conversation `slot`'s caller, answered at `now` with
/// the stand-ins doing as `plan` says, and every property held after it.
fn called(
    daemon: &Daemon<'_>,
    conversation: &mut Conversation<'_>,
    (slot, seen): (usize, &mut Seen),
    (method, plan, now): (Method, u8, u64),
) {
    let who = caller(slot);
    let starting = matches!(method, Method::StartSession);
    let listing = matches!(method, Method::ListPeople);
    let previous = match &method {
        Method::Answer { answer } if conversation.phase() == Phase::Previous => Some(
            normalisation::normalised(answer.expose_secret())
                .expose_secret()
                .is_empty(),
        ),
        _ => None,
    };
    if matches!(method, Method::Cancel) {
        seen.authenticated = None;
    }
    let before = {
        let mut world = held(&daemon.world);
        world.plan = plan;
        Before {
            begun: world.begun.len(),
            ended: world.ended.len(),
            failures: world.failures,
            opened: world.opened,
            gate: world.gate(),
            handed: world.handed.len(),
            started: world.started.len(),
            counted: daemon.failures(),
            lines: daemon.lines(),
            aside: daemon.set_aside(),
            authorised: seen.authenticated.clone(),
            previous,
            confirming: previous == Some(true) && seen.prompt.as_deref() == Some(NOT_KNOWN),
        }
    };
    let reply = conversation.answer(method, now);
    let world = held(&daemon.world);
    begun_as_allowed(&world, &before, &who, seen);
    // The persons listed to the greeter alone.
    if let Reply::People(_) = &reply {
        assert!(listing && who == Caller::Greeter);
    }
    // A session started by the greeter alone, for the account PAM
    // authenticated in its conversation, once.
    let starts = &world.started[before.started..];
    assert!(starts.len() <= 1);
    for account in starts {
        assert!(
            starting && who == Caller::Greeter,
            "{who:?} started {account}"
        );
        assert_eq!(before.authorised.as_deref(), Some(account.as_str()));
    }
    counted_as_the_rule_says(daemon, &world, &before, seen);
    // A store key set aside only where the TPM said a file is another's,
    // or the person confirmed they do not know the password before.
    if daemon.set_aside() > before.aside {
        assert!(
            (plan & World::FOREIGN) != 0 || before.confirming,
            "set aside without a confirmation"
        );
    }
    let prompt = match &reply {
        Reply::Step(step) => step.prompt.as_ref().map(|prompt| prompt.text.clone()),
        _ => None,
    };
    tried_as_the_rule_says(daemon, &before, seen);
    offline_as_the_rule_says(daemon, &world, &before, seen, (now, prompt.as_deref()));
    // A key handed only to the caller's own person's store, for the
    // greeter or a lock screen.
    let own = PERSONS
        .iter()
        .find(|(person, _)| seen.account.as_deref() == Some(*person))
        .map(|(_, uid)| *uid);
    for uid in &world.handed[before.handed..] {
        assert_eq!(own, Some(*uid));
        assert!(matches!(who, Caller::Greeter | Caller::Session { .. }));
    }
    drop(world);
    // No more transactions than the daemon's most.
    assert!(daemon.running.taken() <= authentication::MOST_RUNNING);
    // A prompt only while asking; the greeter's alone authenticated.
    let phase = conversation.phase();
    if prompt.is_some() {
        assert!(
            matches!(phase, Phase::Asking | Phase::Previous),
            "{phase:?}"
        );
    }
    if phase == Phase::Authenticated {
        assert_eq!(who, Caller::Greeter);
    }
    // A session asked for and taken, or refused by systemd, ends the
    // authentication it was asked on.
    if starting && matches!(reply, Reply::Done | Reply::Error(Error::SessionFailed)) {
        seen.authenticated = None;
    }
    // The prompt the caller last answers to: kept over replies that are
    // no step while the daemon still waits on it.
    if matches!(reply, Reply::Step(_)) {
        seen.prompt = prompt;
    } else if phase != Phase::Previous {
        seen.prompt = None;
    }
    written(reply);
}

/// A transaction begun only for an account `who` may ask for, asked in
/// its own name; and what `seen` holds of the conversation brought up to
/// what PAM's stand-in did since `before`.
fn begun_as_allowed(world: &World, before: &Before, who: &Caller, seen: &mut Seen) {
    for (account, asker) in &world.begun[before.begun..] {
        let person = PERSONS.iter().any(|(person, _)| person == account);
        let allowed = match who {
            Caller::Greeter => person && asker == GREETER_ACCOUNT,
            Caller::Root => person && asker == "root",
            Caller::Session { account: own } => own == account && asker == own,
            Caller::Other => false,
        };
        assert!(allowed, "{account} begun for {who:?} asking as {asker}");
        seen.account = Some(account.clone());
        seen.authenticated = None;
    }
    for (account, outcome) in &world.ended[before.ended..] {
        if *outcome == Outcome::Authenticated {
            seen.authenticated = Some(account.clone());
        }
    }
}

/// No account's failures in a row fewer than `before` unless this very
/// call had PAM accept its password -- a password before, whatever the TPM
/// made of it, is charged to the person's line of tries at the TPM alone
/// --; none more than one more; and no other account's than the
/// conversation's touched.
fn counted_as_the_rule_says(daemon: &Daemon<'_>, world: &World, before: &Before, seen: &Seen) {
    let after = daemon.failures();
    for (account, was) in &before.counted {
        let is = after.get(account).copied().unwrap_or_default();
        if seen.account.as_deref() == Some(*account) {
            assert!(is <= was.saturating_add(1), "{account}: {was} to {is}");
            let accepted = world.ended[before.ended..]
                .iter()
                .any(|(ended, outcome)| ended == account && *outcome == Outcome::Authenticated);
            assert!(is >= *was || accepted, "{account}: {was} to {is}");
        } else {
            assert_eq!(is, *was, "{account} touched by another's call");
        }
    }
}

/// Each person's line of tries at the TPM never shorter after a call than
/// `before` -- a try the TPM counted nothing of is given back whole, a
/// sign-in PAM accepted ends none of it --, never more than one longer,
/// and no other person's than the conversation's touched.
fn tried_as_the_rule_says(daemon: &Daemon<'_>, before: &Before, seen: &Seen) {
    let tries = |run: Option<Run>| run.map_or(0, |run| run.failures);
    let after = daemon.lines();
    for (account, was) in &before.lines {
        let is = after.get(account).copied().flatten();
        if seen.account.as_deref() == Some(*account) {
            let (was, is) = (tries(*was), tries(is));
            assert!(
                was <= is && is <= was.saturating_add(1),
                "{account}'s tries: {was} to {is}"
            );
        } else {
            assert_eq!(is, *was, "{account}'s tries touched by another's call");
        }
    }
}

/// A try at the TPM -- the password the sign-in took, or one before --
/// made only while its count of failures stands below the machine's gate
/// and the person's own line of tries does not wait at `now`, and no try
/// leaving the TPM locked out; and the person first asked for the password
/// before only where the gate and their line would let a try with it go.
fn offline_as_the_rule_says(
    daemon: &Daemon<'_>,
    world: &World,
    before: &Before,
    seen: &Seen,
    (now, prompt): (u64, Option<&str>),
) {
    let waits = |lines: &BTreeMap<&'static str, Option<Run>>| {
        seen.account
            .as_deref()
            .and_then(|account| lines.get(account).copied().flatten())
            .is_some_and(|run| run.last.saturating_add(throttle::wait(run.failures)) > now)
    };
    if world.opened > before.opened {
        assert!(before.failures < before.gate, "a try past the gate");
        assert!(!waits(&before.lines), "a try while the person waits");
    }
    if world.failures > before.failures {
        assert!(world.failures < world.max_tries, "a try locked the TPM");
    }
    if prompt == Some(PREVIOUS) && before.previous.is_none() {
        assert!(world.failures < world.gate(), "asked past the gate");
        assert!(!waits(&daemon.lines()), "asked while the person waits");
    }
}

/// What one conversation's caller was told, as the driver sees it: the
/// account of its transaction, whether PAM authenticated that account
/// since the transaction began, and the prompt of its last reply.
#[derive(Default)]
struct Seen {
    /// The account of the conversation's last transaction.
    account: Option<String>,
    /// The account PAM authenticated since, until a session was asked for
    /// and taken or the conversation cancelled.
    authenticated: Option<String>,
    /// The text of the last reply's prompt.
    prompt: Option<String>,
}

/// The GetInfo call of `org.varlink.service`, as the daemon reads it.
fn service() -> Method {
    protocol::read(br#"{"method":"org.varlink.service.GetInfo"}"#)
        .map(|call| call.method)
        .expect("GetInfo reads")
}

/// `reply` written, and read back as a Varlink reply.
fn written(reply: Reply) {
    let frame = protocol::write(reply);
    let (last, message) = frame
        .expose_secret()
        .split_last()
        .expect("a reply is written");
    assert_eq!(*last, 0, "a frame ends with its NUL");
    assert!(
        matches!(
            atomos_varlink::message::read(message),
            Ok(atomos_varlink::message::Message::Reply(_))
        ),
        "a reply reads back as one"
    );
}

/// No answer typed in what the daemon said: each long enough to be told
/// from the daemon's own words, and of a letter none of them has.
fn nothing_typed_said(said: &[Recorded], answers: &[String]) {
    for answer in answers {
        let normal = normalisation::normalised(answer);
        for typed in [answer.as_str(), normal.expose_secret()] {
            if typed.chars().count() < 6 || typed.is_ascii() {
                continue;
            }
            for entry in said {
                assert!(!entry.text.contains(typed), "an answer said");
                assert!(
                    entry.fields.iter().all(|(_, value)| !value.contains(typed)),
                    "an answer in a field"
                );
            }
        }
    }
}

/// One run: the records, one after another, against one daemon's parts.
fn exercise(list: &Blocklist<'static>, data: &[u8]) {
    // Removed as the run ends, whatever it left there.
    let directory = atomos_testkit::shallow::directory("drive-login").expect("a directory");
    let daemon = Daemon::new(list, directory.path());
    let parts = daemon.parts();
    let mut conversations: Vec<Conversation<'_>> = (0..CALLERS)
        .map(|slot| Conversation::new(parts, caller(slot), persons()))
        .collect();
    let mut seen: Vec<Seen> = (0..CALLERS).map(|_| Seen::default()).collect();
    let mut now = NOW;
    let mut answers = Vec::new();
    let mut rest = data;
    while let Some((slot, act, plan, after)) = record(rest) {
        rest = after;
        let between = !matches!(act, Act::Call(_));
        let counted = between.then(|| (daemon.failures(), daemon.lines()));
        match act {
            Act::Call(method) => {
                if let Method::Answer { answer } = &method {
                    answers.push(answer.expose_secret().to_owned());
                }
                called(
                    &daemon,
                    &mut conversations[slot],
                    (slot, &mut seen[slot]),
                    (method, plan, now),
                );
            }
            Act::Ended => {
                conversations[slot] = Conversation::new(parts, caller(slot), persons());
                seen[slot] = Seen::default();
            }
            // Never a day past the start: no run -- of the sign-ins', or of
            // the tries at the TPM -- is forgotten by the throttle's quiet,
            // so that every failure stays to count.
            Act::Later => now = (now + u64::from(plan) * 60).min(NOW + QUIET - 1),
            Act::Healed => {
                let mut world = held(&daemon.world);
                if plan & 0x80 != 0 {
                    world.max_tries = 2 + u32::from(plan & 0x7F) % (MAX_TRIES - 1);
                    world.authorization_set = plan & 0x40 == 0;
                }
                world.failures = world.failures.saturating_sub(1);
            }
            Act::Returned => held(&daemon.world).lingering.clear(),
        }
        // Nothing but a call moves the throttle or a line of tries at the
        // TPM: not a connection ending, not time, not the TPM or PAM.
        if let Some((counted, lines)) = counted {
            assert_eq!(
                daemon.failures(),
                counted,
                "the throttle moved between calls"
            );
            assert_eq!(daemon.lines(), lines, "a line moved between calls");
        }
    }
    drop(conversations);
    let said = daemon.said.0.lock().unwrap_or_else(PoisonError::into_inner);
    nothing_typed_said(&said, &answers);
}

/// The common list, read once in the process that runs the inputs.
fn prepare() -> Blocklist<'static> {
    Blocklist::common().expect("the common list reads")
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run_with(prepare, exercise);
}

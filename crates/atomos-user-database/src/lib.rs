// SPDX-License-Identifier: Apache-2.0

//! systemd's user database, asked over Varlink through its multiplexer --
//! the one way atomos's programs find an account (decision 0317).
//!
//! An account is not a line of `/etc/passwd`: that file is the C library's
//! store, one of several the user database joins -- the service manager's
//! `DynamicUser=` accounts, systemd's own records and whatever service
//! binds a socket under `/run/systemd/userdb/` are in none of it. systemd's
//! `io.systemd.UserDatabase` interface answers for all of them
//! (`docs/USER_GROUP_API.md`), and `systemd-userdbd` asks every one of them
//! on a caller's behalf at one socket, `io.systemd.Multiplexer`
//! ([`MULTIPLEXER`]), which every atomos image runs (the `nss` module).
//!
//! - [`Database`] asks it: a user by number or name, every user, a group by
//!   number or name -- each lookup over one connection, bounded by its
//!   deadline, every reply by [`REPLY`] bytes and an enumeration by
//!   [`MOST_RECORDS`].
//! - [`user`] and [`group`] read a record, held to the rules systemd reads
//!   one by ([`record`]).
//! - `multiplexer`, with the feature of its name, is the multiplexer a
//!   test stands up: the tests' one helper, which no program is built
//!   with.
//!
//! The multiplexer is not there in the earliest boot and the last moments
//! of a shutdown (`docs/USER_GROUP_API.md`): a unit that asks it is
//! ordered after `systemd-userdbd.socket`, as every unit of
//! `sockets.target`'s default dependencies is. Nothing is cached: systemd
//! defines no caching for its clients, and a record asked is the record of
//! that moment.
//!
//! A program asks the machine's database, [`Database::machine`], and goes
//! on with what it can where it does not answer; a record reads as systemd
//! holds it:
//!
//! ```
//! use std::path::PathBuf;
//!
//! use atomos_user_database::record::Disposition;
//! use atomos_user_database::{Database, Error, WITHIN, user};
//!
//! // Nothing answers at this socket: the lookup says so, and guesses no
//! // account.
//! let silent = Database::at(PathBuf::from("/nonexistent/io.systemd.Multiplexer"), WITHIN);
//! assert!(matches!(silent.user_by_uid(1000), Err(Error::Unreachable { .. })));
//!
//! // A record as the multiplexer answers one: its group the user's where it
//! // states none, its disposition derived from its number.
//! let ada = user::read(br#"{"userName": "ada", "uid": 1000, "realName": "Ada"}"#)?;
//! assert_eq!((ada.name.as_str(), ada.uid, ada.gid), ("ada", 1000, 1000));
//! assert_eq!(ada.disposition, Disposition::Regular);
//! # Ok::<(), atomos_user_database::record::Error>(())
//! ```

#![forbid(unsafe_code)]

pub mod accounts;
pub mod group;
#[cfg(feature = "multiplexer")]
pub mod multiplexer;
pub mod record;
pub mod user;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_json::{Map, Value};
use atomos_varlink::client::Client;
use atomos_varlink::connection;
use atomos_varlink::message::Call;

/// The multiplexer's socket on a machine.
pub const MULTIPLEXER: &str = "/run/systemd/userdb/io.systemd.Multiplexer";

/// The service every call names: the socket's own name
/// (`docs/USER_GROUP_API.md`, "the `service` parameter is mandatory").
const SERVICE: &str = "io.systemd.Multiplexer";

/// The error that says no record is there.
const NO_RECORD: &str = "io.systemd.UserDatabase.NoRecordFound";

/// The most bytes a reply may take: a hundred times a record of the C
/// library's accounts (300 to 500 bytes), and room for one of
/// `systemd-homed`'s with its keys and signature.
pub const REPLY: usize = 64 * 1024;

/// The most records an enumeration reads: past it the lookup fails rather
/// than holding without bound what a service sends.
pub const MOST_RECORDS: usize = 65_536;

/// How long a lookup may take by default: the multiplexer asks its
/// services at once and answers within milliseconds; a service that hangs
/// fails the lookup rather than the program.
pub const WITHIN: Duration = Duration::from_secs(5);

/// Why the user database gave no answer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Its socket could not be connected to.
    #[error("the user database at {socket} cannot be reached")]
    Unreachable {
        /// The socket.
        socket: PathBuf,
        /// Why.
        #[source]
        source: connection::Error,
    },
    /// The connection failed while it was asked: a reply too long or late,
    /// or none at all.
    #[error("the user database at {socket} did not answer")]
    Unanswered {
        /// The socket.
        socket: PathBuf,
        /// Why.
        #[source]
        source: connection::Error,
    },
    /// It answered an error other than that there is no such record.
    #[error("the user database at {socket} answered {error}")]
    Refused {
        /// The socket.
        socket: PathBuf,
        /// The error's name: `io.systemd.UserDatabase.ServiceNotAvailable`.
        error: String,
    },
    /// Its reply held no record, or one other than was asked for.
    #[error("the user database at {socket} answered {what}")]
    Unexpected {
        /// The socket.
        socket: PathBuf,
        /// What it answered.
        what: String,
    },
    /// It answered a record that does not read.
    #[error("the user database at {socket} answered a record that does not read")]
    Record {
        /// The socket.
        socket: PathBuf,
        /// Why.
        #[source]
        source: record::Error,
    },
    /// It answered more records than [`MOST_RECORDS`].
    #[error("the user database at {socket} answered more than {MOST_RECORDS} records")]
    TooMany {
        /// The socket.
        socket: PathBuf,
    },
}

/// Every user the database listed: each record that reads, and why each
/// that does not was refused -- one account's odd record never hides every
/// other, and never goes unsaid.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    /// The users read, in the order the database answered them.
    pub users: Vec<user::Record>,
    /// Why each record that does not read was refused.
    pub refused: Vec<record::Error>,
}

impl Listing {
    /// What its refusals say, as a line a program says them by: how many
    /// accounts were left out, and why the first was. None where every
    /// record read.
    #[must_use]
    pub fn left_out(&self) -> Option<String> {
        let first = self.refused.first()?;
        Some(format!(
            "{} account(s) of the user database left out, their records refused by systemd's \
             rules; the first: {first}",
            self.refused.len()
        ))
    }
}

/// The user database, at its multiplexer's socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Database {
    socket: PathBuf,
    within: Duration,
}

/// What a lookup asks for, and how a record is read and matched to it.
struct Question<'a, T> {
    /// The method: `io.systemd.UserDatabase.GetUserRecord`.
    method: &'static str,
    /// Its parameters, the service's name left out.
    parameters: Map<String, Value>,
    /// Whether every record is asked for.
    every: bool,
    /// How a record is read.
    read: fn(&Map<String, Value>) -> Result<T, record::Error>,
    /// Whether a record read is the one asked for.
    matches: &'a dyn Fn(&T) -> bool,
}

/// One connection to the multiplexer, every wait on it bounded by one
/// deadline.
struct Asking<'a> {
    database: &'a Database,
    client: Client,
    deadline: Instant,
}

impl Asking<'_> {
    /// What is left of the deadline.
    fn left(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// What a failed send or receive on the connection is.
    fn unanswered(&self) -> impl FnOnce(connection::Error) -> Error {
        let socket = self.database.socket.clone();
        move |source| Error::Unanswered { socket, source }
    }

    /// What the database answered, where it was not what was asked.
    fn unexpected(&self, what: &str) -> Error {
        Error::Unexpected {
            socket: self.database.socket.clone(),
            what: what.to_owned(),
        }
    }

    /// The records `question` is answered with -- none where there is no
    /// such record -- and, where it asks for every record, why each that
    /// does not read was refused; where it asks for one, a record that
    /// does not read is the answer's failure.
    fn ask<T>(
        &mut self,
        question: &Question<'_, T>,
    ) -> Result<(Vec<T>, Vec<record::Error>), Error> {
        let mut parameters = question.parameters.clone();
        parameters.insert("service".to_owned(), Value::from(SERVICE));
        let mut call = Call::new(question.method, parameters);
        call.more = question.every;
        let left = self.left();
        self.client
            .send(&call, Vec::new(), left)
            .map_err(self.unanswered())?;
        let mut records = Vec::new();
        let mut refused = Vec::new();
        loop {
            let left = self.left();
            let reply = self.client.receive(left).map_err(self.unanswered())?.reply;
            match reply.error {
                Some(error) if error == NO_RECORD && records.is_empty() && refused.is_empty() => {
                    return Ok((records, refused));
                }
                Some(error) => {
                    return Err(Error::Refused {
                        socket: self.database.socket.clone(),
                        error,
                    });
                }
                None => {}
            }
            if reply.continues && !question.every {
                return Err(self.unexpected("more than one record where one was asked for"));
            }
            if records.len() + refused.len() == MOST_RECORDS {
                return Err(Error::TooMany {
                    socket: self.database.socket.clone(),
                });
            }
            let Some(Value::Object(fields)) = reply.parameters.get("record") else {
                return Err(self.unexpected("a reply without a record"));
            };
            match (question.read)(fields) {
                Ok(record) if (question.matches)(&record) => records.push(record),
                Ok(_) => return Err(self.unexpected("a record other than the one asked for")),
                Err(source) if question.every => refused.push(source),
                Err(source) => {
                    return Err(Error::Record {
                        socket: self.database.socket.clone(),
                        source,
                    });
                }
            }
            if !reply.continues {
                return Ok((records, refused));
            }
        }
    }

    /// The one record `question` is answered with, where there is one.
    fn one<T>(&mut self, question: &Question<'_, T>) -> Result<Option<T>, Error> {
        Ok(self.ask(question)?.0.pop())
    }
}

/// The parameters `field` set to `value`.
fn by(field: &str, value: impl Into<Value>) -> Map<String, Value> {
    Map::from_iter([(field.to_owned(), value.into())])
}

/// `GetUserRecord`.
const USER: &str = "io.systemd.UserDatabase.GetUserRecord";

/// `GetGroupRecord`.
const GROUP: &str = "io.systemd.UserDatabase.GetGroupRecord";

impl Database {
    /// The machine's: the multiplexer at [`MULTIPLEXER`], asked within
    /// [`WITHIN`].
    #[must_use]
    pub fn machine() -> Self {
        Self::at(PathBuf::from(MULTIPLEXER), WITHIN)
    }

    /// The multiplexer at `socket`, each lookup asked `within` at most: a
    /// test's, or the machine's under another root.
    #[must_use]
    pub fn at(socket: PathBuf, within: Duration) -> Self {
        Self { socket, within }
    }

    /// Its socket.
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// A connection to it, which lookups are made over until the
    /// deadline of `within` from now.
    fn connected(&self) -> Result<Asking<'_>, Error> {
        let deadline = Instant::now() + self.within;
        let client = Client::connect(&self.socket, REPLY, self.within).map_err(|source| {
            Error::Unreachable {
                socket: self.socket.clone(),
                source,
            }
        })?;
        Ok(Asking {
            database: self,
            client,
            deadline,
        })
    }

    /// The user whose ID is `uid`, where there is one.
    ///
    /// # Errors
    ///
    /// [`Error`] where the database gives no answer.
    pub fn user_by_uid(&self, uid: u32) -> Result<Option<user::Record>, Error> {
        self.connected()?.one(&Question {
            method: USER,
            parameters: by("uid", uid),
            every: false,
            read: user::of,
            matches: &|record: &user::Record| record.uid == uid,
        })
    }

    /// The user named `name`, where there is one.
    ///
    /// # Errors
    ///
    /// [`Error`] where the database gives no answer.
    pub fn user_by_name(&self, name: &str) -> Result<Option<user::Record>, Error> {
        self.connected()?.one(&Question {
            method: USER,
            parameters: by("userName", name),
            every: false,
            read: user::of,
            matches: &|record: &user::Record| record.name == name,
        })
    }

    /// The users whose IDs are `uids`, each that has a record, asked over
    /// one connection within one deadline: a record that does not read is
    /// left out and its refusal kept in the listing, for the caller to
    /// say, as [`Database::users`] keeps it.
    ///
    /// # Errors
    ///
    /// [`Error`] where the database gives no answer.
    pub fn users_by_uid(&self, uids: impl IntoIterator<Item = u32>) -> Result<Listing, Error> {
        self.each(uids, "uid", |record, uid| record.uid == uid)
    }

    /// The users named `names`, each that has a record, asked over one
    /// connection within one deadline: a record that does not read is left
    /// out and its refusal kept in the listing, for the caller to say.
    ///
    /// # Errors
    ///
    /// [`Error`] where the database gives no answer.
    pub fn users_by_name<'name>(
        &self,
        names: impl IntoIterator<Item = &'name str>,
    ) -> Result<Listing, Error> {
        self.each(names, "userName", |record, name| record.name == name)
    }

    /// The users asked for by `field` set to each of `keys`, over one
    /// connection, each record held to `matches` its key.
    fn each<K: Copy + Into<Value>>(
        &self,
        keys: impl IntoIterator<Item = K>,
        field: &str,
        matches: impl Fn(&user::Record, K) -> bool,
    ) -> Result<Listing, Error> {
        let mut asking = self.connected()?;
        let mut listing = Listing::default();
        for key in keys {
            match asking.one(&Question {
                method: USER,
                parameters: by(field, key),
                every: false,
                read: user::of,
                matches: &|record: &user::Record| matches(record, key),
            }) {
                Ok(user) => listing.users.extend(user),
                Err(Error::Record { source, .. }) => listing.refused.push(source),
                Err(error) => return Err(error),
            }
        }
        Ok(listing)
    }

    /// Every user, in the order the database answers them; a record that
    /// does not read is passed over and its refusal kept in the listing,
    /// for the caller to say.
    ///
    /// # Errors
    ///
    /// [`Error`] where the database gives no answer, or more than
    /// [`MOST_RECORDS`] records.
    pub fn users(&self) -> Result<Listing, Error> {
        let (users, refused) = self.connected()?.ask(&Question {
            method: USER,
            parameters: Map::new(),
            every: true,
            read: user::of,
            matches: &|_: &user::Record| true,
        })?;
        Ok(Listing { users, refused })
    }

    /// The group whose ID is `gid`, where there is one.
    ///
    /// # Errors
    ///
    /// [`Error`] where the database gives no answer.
    pub fn group_by_gid(&self, gid: u32) -> Result<Option<group::Record>, Error> {
        self.connected()?.one(&Question {
            method: GROUP,
            parameters: by("gid", gid),
            every: false,
            read: group::of,
            matches: &|record: &group::Record| record.gid == gid,
        })
    }

    /// The group named `name`, where there is one.
    ///
    /// # Errors
    ///
    /// [`Error`] where the database gives no answer.
    pub fn group_by_name(&self, name: &str) -> Result<Option<group::Record>, Error> {
        self.connected()?.one(&Question {
            method: GROUP,
            parameters: by("groupName", name),
            every: false,
            read: group::of,
            matches: &|record: &group::Record| record.name == name,
        })
    }
}

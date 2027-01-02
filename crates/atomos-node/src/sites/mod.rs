// SPDX-License-Identifier: Apache-2.0

//! The sites' agreement member on its machine (decision 0081 as amended
//! 2026-12-31; D-20261229-2152-7): one etcd group per project with a
//! management plane, one voting member per site, never part of a k3s. What
//! `atomos-node sites-member` does around etcd, each a step of its own:
//!
//! - **The anchor** ([`anchor`], `atomos-node sites-member anchor`, a unit
//!   of its own that reaches the TPM and no network): the member's state
//!   held to its NV counter at every start, refused where it is behind
//!   it -- a member that lost what it voted on never votes again until it
//!   is readmitted -- and a start's step kept before it is counted.
//! - **How etcd starts** ([`start`], `atomos-node sites-member start`, in
//!   etcd's own unit, which reaches the network and no TPM): from its
//!   data; founded, where the founding call ([`start::found`],
//!   `atomos-node sites-member found`) left its record; or joined, as a
//!   learner the group adds by rule 4's one proposer
//!   (`atomos_etcd::voters::proposed`); and its heartbeat and election
//!   timeout from the round trip measured to the other members
//!   ([`start::Timing`]).
//! - **A member's seat taken** ([`loss`], `atomos-node sites-member
//!   promote` and `replace`): a learner of a member's seat promoted once
//!   it caught up, and a site's learner made its member where the member
//!   is gone, by the two changes in the order the loss allows -- or, where
//!   no quorum is left, handed to the founding anew.
//!
//! What every member is told of the group is the image's: its own seat and
//! every seat with its addresses ([`Settings`]), written by the build from
//! the project (`atomos_config::project::sitesgroup`) -- static addresses
//! from the signed version, never names the group's own sites serve (the
//! cold start's item 4).

pub mod anchor;
pub mod loss;
pub mod start;

use std::path::Path;

use atomos_cryptography::tls::revocation::Checked;
use atomos_etcd::client::{Client, Files, Place, SITES};
use atomos_setting_lines::Unwritable;

/// The member's data: a dataset of the machine's own pool -- etcd's data
/// below it, its anchor's record beside them, so that a copy of the one is
/// a copy of the other (`atomos_config::project::sitesgroup::MEMBER_DATA`).
pub const DATA: &str = "/var/lib/atomos-sites-member";

/// The member's settings, as the build writes them into the image: the
/// file whose presence tells a test image's stand-in for Setup the image
/// holds a seat (`atomos_tpm::nv::seat`).
pub const SETTINGS: &str = atomos_tpm::nv::SEAT_SETTINGS;

/// The member's directory in memory: the certificates it is laid
/// (`atomos_etcd::client::SITES_TLS`).
pub const RUNTIME: &str = "/run/atomos-sites-member";

/// The member's client port, as its unit and the firewall name it: its
/// etcd client's (`atomos_etcd::client::SITES_CLIENT_PORT`).
pub const CLIENT_PORT: u16 = atomos_etcd::client::SITES_CLIENT_PORT;

/// The member's peer port, as its unit and the firewall name it.
pub const PEER_PORT: u16 = atomos_etcd::client::SITES_PEER_PORT;

/// The client address the member answers its own machine at, on the
/// loopback, as its unit names it among those it listens on.
pub const LOCAL_CLIENT: &str = atomos_etcd::client::SITES.client;

/// Where the member's certificates are laid, as its unit names them.
pub const TLS: &str = atomos_etcd::client::SITES_TLS;

/// What the start decided, laid for etcd's unit in [`RUNTIME`], which the
/// start's unit owns and etcd's reads alone (`EnvironmentFile=`,
/// [`start::laid`]).
pub const START: &str = "/run/atomos-sites-member/start.env";

/// The status a step ends with to be started again later -- the group
/// held its change, or etcd refused it for now (`EX_TEMPFAIL`): its unit
/// backs off and starts it again.
pub const AGAIN: u8 = 75;

/// How the member stands at its start, laid beside [`START`] for
/// `atomos status` ([`start::Standing`]).
pub const STANDING: &str = "/run/atomos-sites-member/standing";

/// A seat, as the settings say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Seat {
    /// Its site's one voter.
    Member,
    /// A member that never votes.
    Learner,
}

impl Seat {
    /// Its word in the settings.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Learner => "learner",
        }
    }

    /// The seat `word` says.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        [Self::Member, Self::Learner]
            .into_iter()
            .find(|seat| seat.word() == word)
    }
}

/// One seat of the group, as the settings say it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Its machine's name: its name in etcd.
    pub name: String,
    /// Its site.
    pub site: String,
    /// Its seat.
    pub seat: Seat,
    /// The addresses the other members reach it at.
    pub addresses: Vec<std::net::IpAddr>,
}

impl Peer {
    /// Its peer addresses, one for each of its addresses.
    #[must_use]
    pub fn peer_urls(&self) -> Vec<String> {
        self.addresses
            .iter()
            .map(|address| url(*address, atomos_etcd::client::SITES_PEER_PORT))
            .collect()
    }

    /// Its client addresses, one for each of its addresses.
    #[must_use]
    pub fn client_urls(&self) -> Vec<String> {
        self.addresses
            .iter()
            .map(|address| url(*address, atomos_etcd::client::SITES_CLIENT_PORT))
            .collect()
    }
}

/// `https://` at `address` and `port`, an IPv6 address in brackets.
#[must_use]
pub fn url(address: std::net::IpAddr, port: u16) -> String {
    format!("https://{}", std::net::SocketAddr::new(address, port))
}

/// What the member is told of the group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Its own machine's name.
    pub name: String,
    /// Every seat of the group, its own among them.
    pub peers: Vec<Peer>,
}

atomos_error::error! {
    /// Why settings were refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// A line of the form refused.
        #[error(transparent)]
        Lines(#[from] atomos_setting_lines::Error),
        /// A seat that is no seat: its line.
        #[error("line {line}: a seat is `<name> <site> member|learner <address>...`")]
        Seat {
            /// Its line.
            line: usize,
        },
        /// Its own name holds no seat.
        #[error("{name} holds no seat of the group")]
        Unseated {
            /// Its name.
            name: String,
        },
        /// A name seated twice, or a site with two members.
        #[error("{what} is seated twice")]
        Twice {
            /// The name, or the site.
            what: String,
        },
    }
}

impl Settings {
    /// Its own seat.
    #[must_use]
    pub fn own(&self) -> Option<&Peer> {
        self.peers.iter().find(|peer| peer.name == self.name)
    }

    /// The voters: each site's member.
    pub fn voters(&self) -> impl Iterator<Item = &Peer> {
        self.peers.iter().filter(|peer| peer.seat == Seat::Member)
    }

    /// The settings `input` says.
    ///
    /// # Errors
    ///
    /// [`Malformed`], at the first line that is not one, or naming the seat
    /// that is not as it must be: one seat a machine, one member a site,
    /// and its own name among them.
    pub fn read(input: &[u8]) -> Result<Self, Malformed> {
        let mut lines = atomos_setting_lines::read(input)?;
        let name = lines.one("name")?.value.to_owned();
        let mut peers: Vec<Peer> = Vec::new();
        for setting in lines.each("seat") {
            let mut words = setting.value.split(' ');
            let malformed = || Malformed::Seat { line: setting.line };
            let (Some(peer), Some(site), Some(seat)) = (words.next(), words.next(), words.next())
            else {
                return Err(malformed());
            };
            let seat = Seat::read(seat).ok_or_else(malformed)?;
            let addresses = words
                .map(str::parse)
                .collect::<Result<Vec<std::net::IpAddr>, _>>()
                .map_err(|_| malformed())?;
            if addresses.is_empty() {
                return Err(malformed());
            }
            if peers.iter().any(|known| known.name == peer) {
                return Err(Malformed::Twice {
                    what: peer.to_owned(),
                });
            }
            if seat == Seat::Member
                && peers
                    .iter()
                    .any(|known| known.site == site && known.seat == Seat::Member)
            {
                return Err(Malformed::Twice {
                    what: format!("the member of {site}"),
                });
            }
            peers.push(Peer {
                name: peer.to_owned(),
                site: site.to_owned(),
                seat,
                addresses,
            });
        }
        lines.end()?;
        let settings = Self { name, peers };
        if settings.own().is_none() {
            return Err(Malformed::Unseated {
                name: settings.name,
            });
        }
        Ok(settings)
    }

    /// The settings as their file holds them.
    ///
    /// # Errors
    ///
    /// [`Unwritable`] where a value holds no line.
    pub fn written(&self) -> Result<String, Unwritable> {
        let mut writer = atomos_setting_lines::Writer::default();
        writer
            .comment(
                "Written by atomos: the sites' agreement group, its seats (decision 0081 as \
                 amended 2026-12-31).",
            )?
            .setting("name", &self.name)?;
        for peer in &self.peers {
            let mut value = format!("{} {} {}", peer.name, peer.site, peer.seat.word());
            for address in &peer.addresses {
                value.push(' ');
                value.push_str(&address.to_string());
            }
            writer.setting("seat", &value)?;
        }
        Ok(writer.finish())
    }
}

/// The settings at `path`; none, said to `journal`, where they are not
/// read.
pub fn settings(path: &Path, journal: &mut dyn atomos_journal::Journal) -> Option<Settings> {
    let read = std::fs::read(path)
        .map_err(|error| atomos_error::said(&error))
        .and_then(|bytes| Settings::read(&bytes).map_err(|error| atomos_error::said(&error)));
    match read {
        Ok(settings) => Some(settings),
        Err(why) => {
            crate::program::say(
                journal,
                atomos_journal::Priority::Error,
                format!("{}: {why}", path.display()),
            );
            None
        }
    }
}

/// Where a seat's steps read and lay what they do, and where they ask its
/// own member and with which client's files every other seat: a seat's own
/// ([`Places::SEAT`]), or a test's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Places<'a> {
    /// The member's settings ([`SETTINGS`]).
    pub settings: &'a str,
    /// The member's state ([`DATA`]).
    pub data: &'a str,
    /// What the start lays for etcd's unit ([`START`]).
    pub start: &'a str,
    /// The start's standing ([`STANDING`]).
    pub standing: &'a str,
    /// The machine's own member, asked on the loopback, and the client's
    /// files every other seat is asked with ([`SITES`]).
    pub sites: Place<'a>,
}

impl Places<'static> {
    /// A seat's own places.
    pub const SEAT: Self = Self {
        settings: SETTINGS,
        data: DATA,
        start: START,
        standing: STANDING,
        sites: SITES,
    };
}

/// `atomos-node sites-member <words>` but its anchor, which the TPM holds:
/// the founding call, the start, the promotion and a seat's takeover, each
/// on the seat's settings and state at `places`, its own member and the
/// other seats asked as `places` says, each client judged as `checked`
/// says, what fails said to `journal` -- the status it ends with; none
/// where `words` are no such step.
pub fn step(
    words: &[String],
    places: Places<'_>,
    checked: &Checked,
    journal: &mut dyn atomos_journal::Journal,
) -> Option<u8> {
    let read =
        |journal: &mut dyn atomos_journal::Journal| settings(Path::new(places.settings), journal);
    let ended = |done: bool| u8::from(!done);
    let (data, files) = (Path::new(places.data), places.sites.files);
    match words {
        [step, on, voters @ ..] if step == "found" => {
            let founding = start::Founding {
                on: on.clone(),
                voters: voters.to_vec(),
            };
            Some(ended(read(journal).is_some_and(|settings| {
                said(
                    start::found(&settings, data, &founding, seats(&settings, files, checked)),
                    journal,
                )
            })))
        }
        [step] if step == "start" => {
            // The last start's decision and standing taken away first: one
            // that fails leaves none, and etcd's unit fails without it.
            let (laid, standing) = (Path::new(places.start), Path::new(places.standing));
            Some(ended(
                said(start::cleared(laid), journal)
                    && said(start::cleared(standing), journal)
                    && read(journal)
                        .and_then(|settings| {
                            start::started_as(
                                &settings,
                                data,
                                others(&settings, files, checked),
                                measured,
                                journal,
                            )
                        })
                        .is_some_and(|(variables, stands)| {
                            said(start::laid(laid, &variables), journal)
                                && said(start::stood(standing, &stands), journal)
                        }),
            ))
        }
        [step] if step == "promote" => Some(read(journal).map_or(1, |settings| {
            loss::promote(
                Client::at(places.sites, checked.clone()),
                others(&settings, files, checked),
                &settings,
                journal,
            )
        })),
        [step, member, learner, how] if step == "replace" => {
            let loss = loss::Loss::read(how)?;
            Some(ended(read(journal).is_some_and(|settings| {
                said(
                    loss::replace(
                        others(&settings, files, checked),
                        &settings,
                        (member, learner),
                        loss,
                    ),
                    journal,
                )
            })))
        }
        _ => None,
    }
}

/// Each other voter of `settings` asked at its client addresses with the
/// client's `files`, judged as `checked` says, a client for each, in the
/// order of the settings.
pub fn others<'a>(
    settings: &'a Settings,
    files: Files<'a>,
    checked: &'a Checked,
) -> impl Iterator<Item = (String, Result<Client, atomos_etcd::Error>)> + 'a {
    asked(settings, files, checked, |peer| peer.seat == Seat::Member)
}

/// Each other seat of `settings`, a member's or a learner's, asked at its
/// client addresses with the client's `files`, judged as `checked` says,
/// a client for each, in the order of the settings: the founding is
/// refused where any answers.
pub fn seats<'a>(
    settings: &'a Settings,
    files: Files<'a>,
    checked: &'a Checked,
) -> impl Iterator<Item = (String, Result<Client, atomos_etcd::Error>)> + 'a {
    asked(settings, files, checked, |_| true)
}

/// Each other seat of `settings` that is `chosen`, asked at its client
/// addresses with the client's `files`, judged as `checked` says, a client
/// for each, in the order of the settings.
fn asked<'a>(
    settings: &'a Settings,
    files: Files<'a>,
    checked: &'a Checked,
    chosen: impl Fn(&Peer) -> bool + 'a,
) -> impl Iterator<Item = (String, Result<Client, atomos_etcd::Error>)> + 'a {
    settings
        .peers
        .iter()
        .filter(move |peer| peer.name != settings.name && chosen(peer))
        .flat_map(move |peer| {
            peer.client_urls().into_iter().map(move |url| {
                let client = Client::at(
                    Place {
                        client: &url,
                        port: &url,
                        files,
                    },
                    checked.clone(),
                );
                (peer.name.clone(), client)
            })
        })
}

/// One round trip to `at`: a TCP handshake to it, within a second; none
/// where it was not taken.
#[must_use]
pub fn measured(at: std::net::SocketAddr) -> Option<std::time::Duration> {
    use atomos_monotonic::{Monotonic, Now as _};
    let began = Monotonic.now();
    std::net::TcpStream::connect_timeout(&at, std::time::Duration::from_secs(1))
        .ok()
        .map(|_| Monotonic.now().saturating_duration_since(began))
}

/// `done` said to `journal` where it is a refusal. Whether it was done.
pub fn said<T, E: std::error::Error>(
    done: Result<T, E>,
    journal: &mut dyn atomos_journal::Journal,
) -> bool {
    match done {
        Ok(_) => true,
        Err(why) => {
            crate::program::say(
                journal,
                atomos_journal::Priority::Error,
                atomos_error::said(&why),
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_etcd::client::{Files, Place};

    use super::{
        Malformed, Peer, Places, Seat, Settings, measured, others, said, settings, step, url,
    };

    /// What a test's client asks of a revocation source: none, its
    /// authority the test's own.
    const UNCHECKED: Checked = Checked::Not(Unchecked::TestAuthority);

    /// A client's files at the test's own `authority`, which is not there.
    fn files(authority: &str) -> Files<'_> {
        Files {
            authority,
            certificate: authority,
            key: authority,
        }
    }

    /// Whether `client` was refused for want of the test's own
    /// `authority`: asked with the test's files, never the machine's.
    fn unread_at(
        client: &Result<atomos_etcd::client::Client, atomos_etcd::Error>,
        authority: &str,
    ) -> bool {
        matches!(client, Err(atomos_etcd::Error::Unread { file, .. }) if file == authority)
    }

    fn peer(name: &str, site: &str, seat: Seat, address: &str) -> Peer {
        Peer {
            name: name.to_owned(),
            site: site.to_owned(),
            seat,
            addresses: vec![address.parse().expect("an address")],
        }
    }

    /// Verifies: REQ-CLUSTER-322. Technique: round trip and error guessing.
    /// Oracle: the settings written read back the same; one seat a machine
    /// and one member a site.
    #[test]
    fn the_seats_written_by_the_build_are_read_back_and_a_second_member_refused() {
        let settings = Settings {
            name: "gw-berlin".to_owned(),
            peers: vec![
                peer("gw-berlin", "berlin", Seat::Member, "10.0.1.1"),
                peer("srv1", "berlin", Seat::Learner, "10.0.1.10"),
                Peer {
                    addresses: vec![
                        "10.0.2.1".parse().expect("an address"),
                        "2001:db8::2".parse().expect("an address"),
                    ],
                    ..peer("gw-hamburg", "hamburg", Seat::Member, "10.0.2.1")
                },
            ],
        };
        let text = settings.written().expect("written");
        assert!(text.contains("\nseat gw-hamburg hamburg member 10.0.2.1 2001:db8::2\n"));
        let read = Settings::read(text.as_bytes()).expect("read");
        assert_eq!(read, settings);
        assert_eq!(read.own().map(|own| own.seat), Some(Seat::Member));
        let voters: Vec<&str> = read.voters().map(|peer| peer.name.as_str()).collect();
        assert_eq!(voters, ["gw-berlin", "gw-hamburg"]);
        assert_eq!(
            read.peers[2].peer_urls(),
            ["https://10.0.2.1:2386", "https://[2001:db8::2]:2386"]
        );
        assert_eq!(
            read.peers[2].client_urls(),
            ["https://10.0.2.1:2385", "https://[2001:db8::2]:2385"]
        );
        assert_eq!(
            url("10.0.0.1".parse().expect("an address"), 1),
            "https://10.0.0.1:1"
        );
        for (text, why) in [
            (
                "name a\nseat a berlin member 10.0.0.1\nseat b berlin member 10.0.0.2\n",
                "the member of berlin is seated twice",
            ),
            (
                "name a\nseat a berlin member 10.0.0.1\nseat a hamburg learner 10.0.0.2\n",
                "a is seated twice",
            ),
            (
                "name c\nseat a berlin member 10.0.0.1\n",
                "c holds no seat of the group",
            ),
            (
                "name a\nseat a berlin voter 10.0.0.1\n",
                "line 2: a seat is `<name> <site> member|learner <address>...`",
            ),
            (
                "name a\nseat a berlin member\n",
                "line 2: a seat is `<name> <site> member|learner <address>...`",
            ),
            (
                "name a\nseat a berlin member gw.example\n",
                "line 2: a seat is `<name> <site> member|learner <address>...`",
            ),
            (
                "name a\nseat a berlin\n",
                "line 2: a seat is `<name> <site> member|learner <address>...`",
            ),
        ] {
            assert_eq!(
                Settings::read(text.as_bytes()).expect_err(text).to_string(),
                why,
                "{text}"
            );
        }
        assert!(matches!(
            Settings::read(b"seat a berlin member 10.0.0.1\n"),
            Err(Malformed::Lines(_))
        ));
        assert_eq!(Seat::read("voter"), None);
    }

    /// Verifies: REQ-CLUSTER-322. Technique: scenario -- the settings read
    /// or said, each other voter given a client at each of its client
    /// addresses, a round trip taken or not, a refusal said. Oracle: the
    /// journal's lines and the clients' addresses.
    #[test]
    fn the_glue_of_the_steps_reads_settings_asks_each_other_voter_and_says_refusals() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-node-sites-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = directory.path().join("settings");
        let mut journal = atomos_journal::Recording::default();
        assert_eq!(settings(&path, &mut journal), None);
        std::fs::write(
            &path,
            "name a\nseat a berlin member 10.0.0.1\nseat b hamburg member 10.0.0.2 \
             10.0.9.2\nseat c hamburg learner 10.0.0.3\n",
        )
        .expect("written");
        let read = settings(&path, &mut journal).expect("read");
        let authority = directory
            .path()
            .join("authorities.pem")
            .display()
            .to_string();
        let asked: Vec<String> = others(&read, files(&authority), &UNCHECKED)
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            asked,
            ["b", "b"],
            "the other voter, at each of its addresses"
        );
        assert!(
            others(&read, files(&authority), &UNCHECKED)
                .all(|(_, client)| unread_at(&client, &authority)),
            "asked with the files given, which are not there"
        );
        // The founding asks every other seat, a learner's too.
        let asked: Vec<String> = super::seats(&read, files(&authority), &UNCHECKED)
            .filter(|(_, client)| unread_at(client, &authority))
            .map(|(name, _)| name)
            .collect();
        assert_eq!(asked, ["b", "b", "c"]);
        assert!(said(Ok::<(), std::fmt::Error>(()), &mut journal));
        assert!(!said(
            Err::<(), std::fmt::Error>(std::fmt::Error),
            &mut journal
        ));
        let lines: Vec<&str> = journal
            .entries
            .iter()
            .map(|entry| entry.text.as_str())
            .collect();
        assert_eq!(lines.len(), 2);
        assert!(
            lines[0].ends_with("No such file or directory (os error 2)"),
            "{}",
            lines[0]
        );
        assert_eq!(
            lines[1],
            "atomos-node: an error occurred when formatting an argument"
        );
        // A port nothing listens on refuses at once; one that listens takes
        // the handshake.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bound");
        let at = listener.local_addr().expect("an address");
        assert!(measured(at).is_some());
        let (_held, refusing) = atomos_testkit::listening::refusing();
        assert_eq!(measured(std::net::SocketAddr::V4(refusing)), None);
    }

    /// Verifies: REQ-CLUSTER-322. Technique: scenario -- a group of one
    /// founded, started, its promotion asked and a takeover refused, on a
    /// seat's settings and state of the test's own; words that are no
    /// step. Oracle: each step's status, and what the start lays for etcd's
    /// unit and for `atomos status`.
    #[test]
    fn a_seat_s_steps_end_as_their_outcome_says() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-node-sites-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = |name: &str| directory.path().join(name).display().to_string();
        let (settings, data, start, standing) =
            (at("settings"), at("data"), at("start.env"), at("standing"));
        std::fs::create_dir(&data).expect("the state's directory");
        std::fs::write(&settings, "name a\nseat a berlin member 127.0.0.1\n").expect("written");
        // The own member asked at the test's own place, where nothing
        // listens and whose files are not there: never the machine's.
        let authority = at("authorities.pem");
        let places = Places {
            settings: &settings,
            data: &data,
            start: &start,
            standing: &standing,
            sites: Place {
                client: "https://127.0.0.1:1",
                port: "https://127.0.0.1:1",
                files: files(&authority),
            },
        };
        let mut journal = atomos_journal::Recording::default();
        let words = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        // Founded on its one machine, and started as a group of one.
        assert_eq!(
            step(
                &words(&["found", "a", "a"]),
                places,
                &UNCHECKED,
                &mut journal
            ),
            Some(0)
        );
        assert_eq!(
            step(&words(&["start"]), places, &UNCHECKED, &mut journal),
            Some(0)
        );
        assert!(
            std::fs::read_to_string(&start)
                .expect("laid")
                .contains("ETCD_INITIAL_CLUSTER_STATE=new\n")
        );
        assert_eq!(
            std::fs::read_to_string(&standing).expect("stood"),
            "how founding\nvoters 1\nanswered 1\n"
        );
        // Founded once: a second call refused.
        assert_eq!(
            step(
                &words(&["found", "a", "a"]),
                places,
                &UNCHECKED,
                &mut journal
            ),
            Some(1)
        );
        // Its own etcd not up and the other voter not answering: asked
        // again later, both asked at the test's place and files alone.
        std::fs::write(
            &settings,
            "name a\nseat a berlin member 127.0.0.1\nseat b hamburg member 127.0.0.2\n",
        )
        .expect("written");
        assert_eq!(
            step(&words(&["promote"]), places, &UNCHECKED, &mut journal),
            Some(super::AGAIN)
        );
        let last = |journal: &atomos_journal::Recording| {
            journal.entries.last().map(|entry| entry.text.clone())
        };
        assert!(
            last(&journal).is_some_and(|said| {
                said.contains(&format!("b: {authority} could not be read"))
                    && said.contains(&format!("its own member: {authority} could not be read"))
            }),
            "{:?}",
            last(&journal)
        );
        // No other voter answering to take a seat through: failed.
        assert_eq!(
            step(
                &words(&["replace", "a", "b", "planned"]),
                places,
                &UNCHECKED,
                &mut journal
            ),
            Some(1)
        );
        // No step: none.
        for odd in [&["replace", "a", "b", "sideways"][..], &["lost"], &[]] {
            assert_eq!(
                step(&words(odd), places, &UNCHECKED, &mut journal),
                None,
                "{odd:?}"
            );
        }
        // A start whose settings are gone lays nothing, its last decision
        // taken away.
        std::fs::remove_file(&settings).expect("removed");
        assert_eq!(
            step(&words(&["start"]), places, &UNCHECKED, &mut journal),
            Some(1)
        );
        assert!(std::fs::metadata(&start).is_err());
        assert_eq!(Places::SEAT.settings, super::SETTINGS);
        assert_eq!(Places::SEAT.sites, atomos_etcd::client::SITES);
    }
}

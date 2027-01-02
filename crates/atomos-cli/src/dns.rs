// SPDX-License-Identifier: Apache-2.0

//! `atomos dns why`: why a machine's resolver refuses a name, or would
//! (decision 0089) -- a name it never refuses, an allowance of the
//! operator's, or what the machine answers now beside what a resolver it
//! asks upstream answers -- and the lines of its configuration that let the
//! name through.
//!
//! It runs where the configuration is, not on the machine, which has no
//! `atomos`. The machine is asked as a client asks it, over DNS, at its
//! address on a network it serves: the name, and the version of each feed
//! it keeps, a TXT record of `<feed>.versions.threats.atomos.ts13.de`. A
//! resolver it asks upstream is asked the name too -- the answer without the
//! feeds -- and is sent the name to do so. The two answers tell the
//! refusals apart: a name a feed lists by name (URLhaus, ThreatFox) is
//! answered NXDOMAIN with authority and recursion said unavailable
//! (`rpz-signal-nxdomain-ra`); an answer refused for an address in it
//! (Feodo Tracker) is answered NXDOMAIN with recursion said available, as a
//! name that does not exist is, and only the upstream answer tells the two
//! apart. Feodo Tracker's list, which needs no key, is fetched now and held
//! to the addresses the upstream answer names; the machine's journal says
//! each refusal, under the feed's word. The project's own TAXII 2.1
//! collection (roadmap M5.175) is named by its id and its API root, as the
//! configuration declares it: it is fetched with its credentials, which
//! are in the vault, and is not fetched here.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Error};
use atomos_config::error::Location;
use atomos_config::schema::Config;
use atomos_config::schema::networks::Served;
use atomos_config::threats::{Allowed, Passed, Protection, Rule};
use atomos_cryptography::tls::revocation::Checked;
use atomos_feeds::asked::{self, Answer, Code, Kind};
use atomos_feeds::feed::{Feed, Format};
use atomos_feeds::name::{self, Name};
use atomos_feeds::program::Locating;
use atomos_feeds::{addresses, fetch};
use atomos_output::{Output, Route, Summary};

use crate::reading::{self, Place, Reading};

/// `atomos dns why <name> [config]`: for each machine `config` names, a
/// summary of why it refuses `name` or would, and the lines that let it
/// through where it refuses it or might.
///
/// # Errors
///
/// A name that is no name a feed could list, and a configuration that does
/// not read as `atomos validate` reads it.
pub(crate) fn why(name: &str, config: Option<&Path>, output: &Output) -> Result<(), Error> {
    let asking = Asking::of_this_computer(crate::revocation::checked()?);
    why_asking(name, config, output, &asking)
}

/// [`why`], the machine, its resolvers and Feodo Tracker asked as `asking`
/// asks them.
fn why_asking(
    name: &str,
    config: Option<&Path>,
    output: &Output,
    asking: &Asking,
) -> Result<(), Error> {
    let name = name::read(name).context("the name to ask about")?;
    let reading::Located {
        places, reminders, ..
    } = reading::located(config)?;
    for place in &places {
        let (summary, lines) = explained(place, &name, asking, output)?;
        output.summary(&summary);
        if let Some(lines) = lines {
            atomos_output::answer(&lines);
        }
    }
    reading::remind(output, &reminders);
    Ok(())
}

/// Where a question is asked to tell whether the machine's firewall turns
/// this computer's questions to its own resolver (roadmap M5.61): an
/// address of the block reserved for future use (RFC 1112 section 4), which
/// nobody answers at and no router forwards (RFC 6890).
const NOWHERE: Ipv4Addr = Ipv4Addr::new(240, 0, 0, 53);

/// A question of a kind about a name, put to a resolver.
type Resolver = fn(SocketAddrV4, &Name, Kind) -> Result<Answer, asked::Error>;

/// How the machine, its resolvers and a feed are asked: each resolver over
/// atomos-feeds' own client of DNS, and Feodo Tracker fetched over the
/// fetcher's own client of HTTPS.
pub(crate) struct Asking {
    /// What Feodo Tracker is fetched with: a client of the fetcher's policy
    /// ([`atomos_http_agent::policy::FEEDS`]).
    client: atomos_https::Client,
    /// A feed's address, as the machine's fetcher locates it.
    url: Locating,
    /// What a resolver answers.
    resolver: Resolver,
}

impl Asking {
    /// As the command asks: the fetcher's own client and addresses -- each
    /// chain judged as `checked` says, the program's revocation source --,
    /// and each resolver asked over UDP within [`asked::PATIENCE`].
    fn of_this_computer(checked: Checked) -> Self {
        Self {
            client: atomos_https::Client::new(atomos_http_agent::policy::FEEDS, checked),
            url: Box::new(Feed::urls),
            resolver: |server, name, kind| asked::asked(server, name, kind, asked::PATIENCE),
        }
    }

    /// Feodo Tracker's list now: it needs no key, and so is asked with
    /// none, and nothing kept.
    fn feodo(&self) -> Result<fetch::Answer, fetch::Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        fetch::fetched(
            &self.client,
            Feed::Feodo,
            // Feodo Tracker has one address, and no month in it.
            &(self.url)(Feed::Feodo, "", now).concat(),
            "",
            None,
            now,
        )
    }

    /// `kind` of `name`, asked of each of `servers` in turn until one
    /// answers: who did, and what; or what each said instead.
    fn first(&self, servers: &[Ipv4Addr], name: &Name, kind: Kind) -> Result<Reply, String> {
        let mut failed = Vec::new();
        for &server in servers {
            match (self.resolver)(SocketAddrV4::new(server, atomos_dns::PORT), name, kind) {
                Ok(answer) => {
                    return Ok(Reply {
                        from: server,
                        answer,
                    });
                }
                Err(error) => failed.push(error.to_string()),
            }
        }
        Err(failed.join("; "))
    }
}

/// What the machine's configuration says of a name before it is asked.
#[derive(Debug, PartialEq, Eq)]
enum Standing {
    /// Its configuration alone settles it: nobody is asked.
    Settled(Settled),
    /// The machine's answer decides, but for the clients of the allowances
    /// it is within, each for some of them.
    Asked {
        /// The feeds the machine fetches.
        feeds: Vec<Feed>,
        /// The allowances for some clients that hold it.
        allowed: Vec<Allowed>,
    },
}

/// A name the machine never refuses, by its configuration alone.
#[derive(Debug, PartialEq, Eq)]
enum Settled {
    /// The machine asks no resolver upstream, and refuses nothing as a
    /// threat.
    Unprotected,
    /// The project's `threats`, on this line of its file, takes no feed of
    /// names.
    TurnedOff(Location),
    /// It is, or is below, a name the machine never refuses.
    Passed(Passed),
    /// It is, or is below, a name the project's `allowances` let through for every
    /// client.
    Allowed(Allowed),
}

/// Where `name` stands with a machine's `protection`, whose project's
/// `threats` is on the line `off` -- which takes no feed of names where the
/// protection has none. It reads the protection's rules in the resolver's
/// own order ([`Protection::deciding`]): settled where the rule that decides
/// the name for a client of no allowance's network -- every feed taken to
/// list it -- is a pass, as it is then for every client; asked otherwise,
/// beside each allowance that holds it for some clients.
fn standing(name: &Name, protection: Option<Protection>, off: Option<Location>) -> Standing {
    let Some(protection) = protection.filter(|protection| !protection.feeds.is_empty()) else {
        return Standing::Settled(off.map_or(Settled::Unprotected, Settled::TurnedOff));
    };
    let listing = |_: Feed| true;
    match protection.deciding(name, None, listing) {
        Some(Rule::Passed(passed)) => Standing::Settled(Settled::Passed(passed.clone())),
        Some(Rule::Allowed(allowed)) => Standing::Settled(Settled::Allowed(allowed.clone())),
        // An allowance for every client that held it would have decided.
        Some(Rule::Fed(_)) | None => Standing::Asked {
            allowed: protection
                .rules()
                .filter_map(|rule| match rule {
                    Rule::Allowed(allowed) if rule.holds(name, listing) => Some(allowed.clone()),
                    Rule::Passed(_) | Rule::Allowed(_) | Rule::Fed(_) => None,
                })
                .collect(),
            feeds: protection.feeds.clone(),
        },
    }
}

/// Who answered a question, and what.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reply {
    /// The resolver's address.
    from: Ipv4Addr,
    /// Its answer.
    answer: Answer,
}

/// The version of a feed the machine says it keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Version {
    /// Kept since this moment, in seconds since 1970, with this many
    /// entries: none where it was withdrawn.
    Kept {
        /// Since when it lists what it lists.
        since: u64,
        /// How many entries it holds.
        entries: usize,
    },
    /// The machine said none, or something else, for this reason.
    Unanswered(String),
    /// The machine could not be asked.
    Unasked,
}

/// What the machine said, `answered`, of a feed's version: the text the
/// versions' zone holds, `since=<seconds> entries=<count>`.
fn version(answered: Result<Answer, asked::Error>) -> Version {
    let answer = match answered {
        Ok(answer) => answer,
        Err(error) => return Version::Unanswered(error.to_string()),
    };
    let kept = answer.texts.iter().find_map(|text| {
        let (since, entries) = text.split_once(' ')?;
        Some(Version::Kept {
            since: since.strip_prefix("since=")?.parse().ok()?,
            entries: entries.strip_prefix("entries=")?.parse().ok()?,
        })
    });
    kept.unwrap_or_else(|| {
        Version::Unanswered(match answer.texts.first() {
            Some(text) => format!("it says {text:?}, which is no version atomos keeps"),
            None => format!("{}, and no version: it keeps none yet", answer.code),
        })
    })
}

/// Everything asked of a name the machine's answer decides.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Heard {
    /// The machine's answer, or why it could not be asked.
    machine: Result<Reply, String>,
    /// The version of each feed the machine fetches, as it says it.
    versions: Vec<(Feed, Version)>,
    /// A resolver's answer it asks upstream, or why none could be asked.
    upstream: Result<Reply, String>,
    /// Whether a question to [`NOWHERE`] was answered too, where a
    /// resolver answered upstream: which only a firewall turning every
    /// question to port 53 to a resolver of its own does -- the machine's,
    /// whose answer the upstream one then was (roadmap M5.61).
    redirected: bool,
    /// The addresses of the upstream answer Feodo Tracker lists now, or
    /// why it could not be asked.
    listed: Result<Vec<Ipv4Addr>, String>,
}

impl Heard {
    /// The addresses the upstream answer names: none where there is none.
    fn upstream_addresses(&self) -> &[Ipv4Addr] {
        self.upstream
            .as_ref()
            .map_or(&[], |reply| reply.answer.addresses.as_slice())
    }
}

/// What the machine does with a name, from its answer and the upstream
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    /// It answers it, with these addresses.
    Answered(Vec<Ipv4Addr>),
    /// It refuses it by name: NXDOMAIN, with authority, recursion said
    /// unavailable.
    ByName,
    /// It refuses an answer for an address in it: NXDOMAIN, recursion said
    /// available, while upstream the name is answered.
    ByAddress,
    /// The name does not exist: NXDOMAIN here and upstream.
    Nonexistent,
    /// NXDOMAIN, recursion said available, and no resolver upstream could
    /// say whether the name exists.
    Unsure,
    /// NXDOMAIN, recursion said available, and what answered upstream was
    /// the machine itself, which the firewall turned the question to: no
    /// resolver beyond it could say whether the name exists.
    Redirected,
    /// It answered another code, which no feed answers with.
    Failed(Code),
    /// It could not be asked, for this reason.
    Unasked(String),
}

/// What `heard` says the machine does with the name.
fn verdict(heard: &Heard) -> Verdict {
    let answer = match &heard.machine {
        Ok(reply) => &reply.answer,
        Err(why) => return Verdict::Unasked(why.clone()),
    };
    match answer.code {
        Code::Answered => Verdict::Answered(answer.addresses.clone()),
        Code::Nonexistent if answer.authoritative && !answer.recursion => Verdict::ByName,
        Code::Nonexistent if heard.redirected => Verdict::Redirected,
        Code::Nonexistent => match heard.upstream.as_ref().map(|reply| reply.answer.code) {
            Ok(Code::Answered) => Verdict::ByAddress,
            Ok(Code::Nonexistent) => Verdict::Nonexistent,
            _ => Verdict::Unsure,
        },
        Code::Refused => Verdict::Unasked(format!(
            "{} answered REFUSED: it answers the clients of the networks it serves alone, and \
             this computer is none of them",
            answer_from(&heard.machine)
        )),
        code => Verdict::Failed(code),
    }
}

/// The address a reply came from, where one came.
fn answer_from(reply: &Result<Reply, String>) -> String {
    reply
        .as_ref()
        .map_or_else(|_| "nobody".to_owned(), |reply| reply.from.to_string())
}

/// The summary of what `place` says of `name`, and the lines that let it
/// through where the machine refuses it or might -- the machine, a resolver
/// it asks upstream and Feodo Tracker asked now, as steps on the route.
fn explained(
    place: &Place,
    name: &Name,
    asking: &Asking,
    output: &Output,
) -> Result<(Summary, Option<String>), Error> {
    let route = output.route(format!(
        "Ask why {name} is refused, on {}",
        place.file().display()
    ));
    let reading = Reading::on(&route);
    let (display, read) = reading::checked(place, &route, &reading)?;
    let config = &read.config;
    let machine = &config.name.value;
    let project = place.home().display().to_string();
    let mut summary = Summary::new(format!("{name} on {machine}"));
    summary.row(["File", display.as_str()]);
    let off = config
        .threats
        .as_ref()
        .filter(|_| atomos_config::threats::protected(config))
        .map(atomos_config::schema::at);
    let (feeds, allowed) = match standing(name, atomos_config::threats::of(config), off) {
        Standing::Asked { feeds, allowed } => (feeds, allowed),
        Standing::Settled(settled) => {
            route.plan();
            settled_rows(&mut summary, &settled, &project);
            return Ok((summary, None));
        }
    };
    let heard = heard(name, config, &feeds, asking, &route);
    let verdict = verdict(&heard);
    let collection = atomos_config::threats::collection(config);
    let (refused, wanted) = refused(
        name,
        machine,
        (&feeds, collection.as_ref()),
        &heard,
        &verdict,
    );
    summary.row(["Refused".to_owned(), refused]);
    summary.row(["Machine".to_owned(), said(&heard.machine)]);
    summary.row(["Upstream".to_owned(), upstream_said(machine, &heard)]);
    if wanted {
        summary.row([
            "Let it through".to_owned(),
            format!(
                "with the lines below, in the project's file {project}, its reason in your own \
                 words: they let it through on this machine alone, until their `machines` line goes"
            ),
        ]);
    }
    summary.row([
        "Its journal".to_owned(),
        format!(
            "on {machine}, `journalctl --unit=unbound.service --grep '{name}'` shows each \
             refusal of it, under the feed's word: `rpz: applied [<feed>] ...`"
        ),
    ]);
    if !allowed.is_empty() {
        summary.section("Let through for some clients all the same");
        for allowance in &allowed {
            summary.row([allowance.name.clone(), scoped(allowance, &project)]);
        }
    }
    summary.section(format!("Each feed, as {machine} keeps it"));
    for (feed, version) in &heard.versions {
        summary.row([
            feed_named(*feed, collection.as_ref()),
            feed_said(*feed, version, &heard),
        ]);
    }
    // The name the project file knows the machine by, which an allowance's
    // `machines` names.
    let known_as = config.known_as();
    Ok((
        summary,
        wanted.then(|| lines(name, &served(config), known_as)),
    ))
}

/// The rows of a name the configuration settles without asking anybody.
fn settled_rows(summary: &mut Summary, settled: &Settled, project: &str) {
    match settled {
        Settled::Unprotected => {
            summary.row([
                "Refused",
                "never as a threat: the machine asks no resolver upstream, so it fetches no \
                 feed and refuses nothing a feed lists",
            ]);
        }
        Settled::TurnedOff(at) => {
            summary.row([
                "Refused",
                "never as a threat: the project's `threats` takes no feed of names, a risk \
                 it acknowledges",
            ]);
            summary.row(["Written".to_owned(), format!("{project}:{}", at.line)]);
        }
        Settled::Passed(passed) => {
            summary.row([
                "Refused".to_owned(),
                format!(
                    "never: {} is {}, and the machine never refuses it, nor a name below it, \
                     whatever a feed lists",
                    passed.name, passed.why
                ),
            ]);
        }
        Settled::Allowed(allowed) => {
            summary.row([
                "Refused".to_owned(),
                format!(
                    "never: the project's allowances let {} through, with every name below \
                     it, for every client",
                    allowed.name
                ),
            ]);
            summary.row(["Because".to_owned(), allowed.reason()]);
            summary.row([
                "Written".to_owned(),
                format!("{project}:{}", allowed.at.line),
            ]);
        }
    }
}

/// The machine, a resolver it asks upstream and Feodo Tracker, each asked
/// of `name` as a step on `route`: the machine at its address on each
/// network it serves until one answers, and then for the version of each
/// of `feeds`; the upstream resolvers in the order the configuration names
/// them, until one answers.
fn heard(name: &Name, config: &Config, feeds: &[Feed], asking: &Asking, route: &Route) -> Heard {
    let machine = &config.name.value;
    let at = served_addresses(config);
    let upstream: Vec<Ipv4Addr> = config
        .dns
        .iter()
        .flat_map(|dns| &dns.value.upstream)
        .filter_map(|resolver| resolver.value.parse().ok())
        .collect();
    let asking_machine = route.add(format!("Ask {machine}'s resolver, at {}", listed(&at)));
    let asking_upstream = route.add(format!(
        "Ask a resolver {machine} asks upstream: {}",
        listed(&upstream)
    ));
    let fetching = route.add(format!("Fetch {} now", Feed::Feodo.provider()));
    route.plan();
    let (machine, versions) = match route.ask(asking_machine, || asking.first(&at, name, Kind::A)) {
        Ok(reply) => {
            let versions = feeds
                .iter()
                .map(|&feed| {
                    let server = SocketAddrV4::new(reply.from, atomos_dns::PORT);
                    (
                        feed,
                        version((asking.resolver)(server, &feed.version(), Kind::Txt)),
                    )
                })
                .collect();
            (Ok(reply), versions)
        }
        Err(why) => (
            Err(why),
            feeds.iter().map(|&feed| (feed, Version::Unasked)).collect(),
        ),
    };
    let upstream = route.ask(asking_upstream, || asking.first(&upstream, name, Kind::A));
    // Nothing answers at NOWHERE and no router forwards to it; the
    // machine's firewall turns a question to it, as to any address but its
    // own, to its resolver before its forward chain drops it. So an answer
    // from there proves the question was turned, whoever the upstream is --
    // another atomos machine of the project, which relays this machine's own
    // names and addresses, among them.
    let beyond = SocketAddrV4::new(NOWHERE, atomos_dns::PORT);
    let redirected = upstream.is_ok() && (asking.resolver)(beyond, name, Kind::A).is_ok();
    let addresses = upstream
        .as_ref()
        .map_or_else(|_| Vec::new(), |reply| reply.answer.addresses.clone());
    let listed = feodo_listed(route.ask(fetching, || asking.feodo()), &addresses);
    Heard {
        machine,
        versions,
        upstream,
        redirected,
        listed,
    }
}

/// The addresses of `fetched`, Feodo Tracker's list, among `addresses`.
fn feodo_listed(
    fetched: Result<fetch::Answer, fetch::Error>,
    addresses: &[Ipv4Addr],
) -> Result<Vec<Ipv4Addr>, String> {
    match fetched {
        Ok(fetch::Answer::Version { text, .. }) => addresses::read(&text)
            .map(|listed| {
                addresses
                    .iter()
                    .filter(|address| listed.contains(&IpAddr::V4(**address)))
                    .copied()
                    .collect()
            })
            .map_err(|error| format!("what was fetched is no list of addresses: {}", chain(error))),
        Ok(fetch::Answer::Unchanged(_) | fetch::Answer::Waiting(_)) => {
            Err("its publisher sent no list now, and asks to be left alone a while".to_owned())
        }
        Ok(fetch::Answer::Absent) => Err("its publisher has no list there now (404)".to_owned()),
        Err(error) => Err(chain(error)),
    }
}

/// An error, with every cause it has, as the command line says one.
fn chain(error: impl std::error::Error + Send + Sync + 'static) -> String {
    format!("{:#}", anyhow::Error::new(error))
}

/// Addresses, as a list says them.
fn listed(addresses: &[Ipv4Addr]) -> String {
    addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// What a resolver said, `reply`, in a phrase: who, the code, how it was
/// said, and the addresses.
fn said(reply: &Result<Reply, String>) -> String {
    let reply = match reply {
        Ok(reply) => reply,
        Err(why) => return format!("no answer: {why}"),
    };
    let answer = &reply.answer;
    let mut said = format!(
        "{} answered {}, {} authority, recursion said {}",
        reply.from,
        answer.code,
        if answer.authoritative {
            "with"
        } else {
            "without"
        },
        if answer.recursion {
            "available"
        } else {
            "unavailable"
        }
    );
    if !answer.addresses.is_empty() {
        let _ = write!(said, ": {}", listed(&answer.addresses));
    }
    said
}

/// What the resolver asked upstream said, and whether it was `machine`
/// answering in its place: the firewall of a machine that serves a
/// network's DNS turns every question its clients send to port 53 to its
/// own resolver (roadmap M5.61), and this computer may be one of them.
fn upstream_said(machine: impl std::fmt::Display, heard: &Heard) -> String {
    let said = said(&heard.upstream);
    if heard.redirected {
        format!(
            "{said} -- redirected: a question to {NOWHERE}, where nothing answers and to which no \
             router forwards, was answered too, so this was {machine}'s own answer, its firewall \
             turning the question of this computer, a client of a network it serves, to its own \
             resolver"
        )
    } else {
        said
    }
}

/// What a line calls `feed`: its provider's name, or the project's
/// collection's id and API root, which `collection` holds.
fn feed_named(feed: Feed, collection: Option<&atomos_feeds::collection::Collection>) -> String {
    match (feed, collection) {
        (Feed::Collection, Some(collection)) => collection.to_string(),
        _ => feed.provider().to_owned(),
    }
}

/// The row that says whether the machine refuses `name`, and whether the
/// lines that let it through are wanted: `feeds` those it fetches, the
/// project's collection among them where it declares one.
fn refused(
    name: &Name,
    machine: impl std::fmt::Display,
    (feeds, collection): (&[Feed], Option<&atomos_feeds::collection::Collection>),
    heard: &Heard,
    verdict: &Verdict,
) -> (String, bool) {
    let upstream = answer_from(&heard.upstream);
    match verdict {
        Verdict::Answered(addresses) if addresses.is_empty() => (
            format!("no: {machine} answers it, with no IPv4 address"),
            false,
        ),
        Verdict::Answered(addresses) => (
            format!("no: {machine} answers it, {}", listed(addresses)),
            false,
        ),
        Verdict::ByName => {
            let named: Vec<String> = feeds
                .iter()
                .filter(|feed| matches!(feed.format(), Format::Zone | Format::Indicators))
                .map(|feed| feed_named(*feed, collection))
                .collect();
            let by = if named.is_empty() {
                format!("though {machine} fetches no feed of names: its journal says by which zone")
            } else {
                format!("{} lists it", named.join(" or "))
            };
            (
                format!(
                    "yes, by name: NXDOMAIN with authority and recursion said unavailable, as a \
                     name a feed lists is answered; {by}"
                ),
                true,
            )
        }
        Verdict::ByAddress => (
            format!(
                "yes, by an address in its answer: NXDOMAIN with recursion said available, while \
                 {upstream} answers {name} -- {}",
                match &heard.listed {
                    Ok(listed) if !listed.is_empty() => format!(
                        "{} lists {} now",
                        Feed::Feodo.provider(),
                        self::listed(listed)
                    ),
                    Ok(_) if feeds.contains(&Feed::Collection) => format!(
                        "{} lists none of its addresses now: {} may list one, which is fetched \
                         with its credentials and not here, or the name changed between the two \
                         questions, or {machine} keeps an older version",
                        Feed::Feodo.provider(),
                        feed_named(Feed::Collection, collection)
                    ),
                    Ok(_) => format!(
                        "{} lists none of its addresses now: the name changed between the two \
                         questions, or {machine} keeps an older version",
                        Feed::Feodo.provider()
                    ),
                    Err(_) => format!("{} could not be fetched now", Feed::Feodo.provider()),
                }
            ),
            true,
        ),
        Verdict::Nonexistent => (
            format!("no: {name} does not exist -- {upstream} answers NXDOMAIN too"),
            false,
        ),
        Verdict::Unsure => (
            format!(
                "NXDOMAIN: refused for an address in its answer, or no such name -- no resolver \
                 {machine} asks upstream could be asked to tell"
            ),
            true,
        ),
        Verdict::Redirected => (
            format!(
                "NXDOMAIN: refused for an address in its answer, or no such name -- {upstream} \
                 answered as {machine} itself, so no resolver beyond it could be asked to tell"
            ),
            true,
        ),
        Verdict::Failed(code) => (
            format!("not by a feed, which answers NXDOMAIN: {machine} answered {code}"),
            false,
        ),
        Verdict::Unasked(why) => match &heard.listed {
            Ok(listed) if !listed.is_empty() => (
                format!(
                    "likely: {} lists {} now, which {upstream} answers {name}; {machine} itself \
                     could not be asked ({why})",
                    Feed::Feodo.provider(),
                    self::listed(listed)
                ),
                true,
            ),
            _ => (
                format!("not known: {machine} could not be asked ({why})"),
                feeds.iter().any(|feed| feed.credential().is_some()),
            ),
        },
    }
}

/// What the machine says of `feed`'s `version`, and for Feodo Tracker
/// what it lists now of the upstream answer.
fn feed_said(feed: Feed, version: &Version, heard: &Heard) -> String {
    let mut said = match version {
        Version::Kept { since, entries: 0 } => {
            format!("withdrawn since {}: it refuses nothing", moment(*since))
        }
        Version::Kept { since, entries } => format!(
            "kept since {}, {entries} {}",
            moment(*since),
            if *entries == 1 { "entry" } else { "entries" }
        ),
        Version::Unanswered(why) => format!("not answered: {why}"),
        Version::Unasked => "not asked: the machine could not be asked".to_owned(),
    };
    if feed == Feed::Collection {
        said.push_str("; fetched with its credentials, which are in the vault, and not here");
    } else if feed.keyed() {
        said.push_str("; fetched with abuse.ch's key, which is in the vault, and not here");
    } else {
        let upstream = heard.upstream_addresses();
        let _ = match &heard.listed {
            Ok(_) if upstream.is_empty() => {
                write!(said, "; now, no upstream address to look for")
            }
            Ok(found) if found.is_empty() => {
                write!(said, "; now it lists none of {}", listed(upstream))
            }
            Ok(found) => write!(said, "; now it lists {}", listed(found)),
            Err(why) => write!(said, "; could not be fetched now: {why}"),
        };
    }
    said
}

/// A moment in seconds since 1970, as a record writes it.
fn moment(seconds: u64) -> String {
    atomos_engine::moment::recorded(UNIX_EPOCH + Duration::from_secs(seconds))
}

/// What an allowance for some clients says: the networks whose clients it
/// is for, why, and where it is written, in the file `written`.
fn scoped(allowed: &Allowed, written: &str) -> String {
    format!(
        "for the clients of {}, because {}; {written}:{}",
        allowed.networks.join(", "),
        allowed.reason(),
        allowed.at.line
    )
}

/// The networks `config` serves the DNS of, whose clients an allowance can
/// be scoped to (roadmap M3.172).
fn served(config: &Config) -> Vec<String> {
    config
        .networks
        .iter()
        .filter(|network| network.serves(Served::Dns))
        .map(|network| network.name.value.clone())
        .collect()
}

/// The machine's address on each network it serves the DNS of, where its
/// resolver answers.
fn served_addresses(config: &Config) -> Vec<Ipv4Addr> {
    config
        .networks
        .iter()
        .filter(|network| network.serves(Served::Dns))
        .filter_map(|network| network.address.value.fixed())
        .map(atomos_config::schema::networks::Fixed::host)
        .collect()
}

/// The lines of the project's file that let `name` through on every machine
/// of the project, for every client, and the networks the machine serves as
/// a comment, to scope it to their clients alone.
fn lines(name: &Name, networks: &[String], machine: &str) -> String {
    let mut lines = format!(
        "allowances:\n  - name: {name}\n    because: {}\n",
        atomos_config::schema::dns::ALLOWANCE_REASON_PROPOSED
    );
    if !networks.is_empty() {
        let _ = writeln!(
            lines,
            "    # networks: [{}]   -- for their clients alone",
            networks.join(", ")
        );
    }
    // On the machine asked about, as a line: what is pasted lets the name
    // through where it was asked, and no further until the person widens it.
    let _ = writeln!(
        lines,
        "    machines: [{machine}]   # delete the line to let it through on every machine"
    );
    lines
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::path::{Path, PathBuf};

    use atomos_config::error::Location;
    use atomos_config::threats::{Allowed, Passed, Protection};
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_feeds::asked::{self, Answer, Code, Kind};
    use atomos_feeds::feed::Feed;
    use atomos_feeds::fetch;
    use atomos_feeds::name::{self, Name};
    use atomos_output::{Output, Summary};
    use atomos_testkit::published::{Document, Published};

    use super::{
        Asking, Heard, NOWHERE, Reply, Settled, Standing, Verdict, Version, explained, feed_said,
        feodo_listed, lines, refused, said, scoped, served, served_addresses, settled_rows,
        standing, verdict, version,
    };
    use crate::reading::Place;

    /// The office's example project, which the tests read and never write.
    const OFFICE: &str = "../../examples/office";

    /// The office's router's address on the network it serves.
    const ROUTER: &str = "192.168.10.1";

    /// A moment a version is kept since: 2026-12-15T00:00:00Z.
    const SINCE: u64 = 1_797_292_800;

    fn named(text: &str) -> Name {
        name::read(text).expect("a name")
    }

    fn address(text: &str) -> Ipv4Addr {
        text.parse().expect("an address")
    }

    fn allowed(name: &str, networks: &[&str]) -> Allowed {
        Allowed {
            name: name.to_owned(),
            because: "the vendor's  update server".to_owned(),
            networks: networks
                .iter()
                .map(|network| (*network).to_owned())
                .collect(),
            machines: Vec::new(),
            at: Location {
                line: 51,
                column: 7,
            },
            because_at: Location {
                line: 52,
                column: 16,
            },
            networks_at: (!networks.is_empty()).then_some(Location {
                line: 53,
                column: 18,
            }),
            machines_at: None,
        }
    }

    /// An answer of `code`, said with authority and recursion as given,
    /// naming `addresses` and saying `texts`.
    fn answer(
        code: Code,
        authoritative: bool,
        recursion: bool,
        addresses: &[&str],
        texts: &[&str],
    ) -> Answer {
        Answer {
            code,
            authoritative,
            recursion,
            addresses: addresses.iter().map(|text| address(text)).collect(),
            texts: texts.iter().map(|text| (*text).to_owned()).collect(),
        }
    }

    /// A reply from `from`, as [`Heard`] holds one.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "a reply as Heard holds one, which may be why none came"
    )]
    fn reply(from: &str, answer: Answer) -> Result<Reply, String> {
        Ok(Reply {
            from: address(from),
            answer,
        })
    }

    /// What a resolver that is not there says.
    fn unanswered(server: SocketAddrV4) -> asked::Error {
        asked::Error::Unanswered {
            server,
            why: "nothing arrived within 2s".to_owned(),
        }
    }

    /// The office's router, read from the project in `directory`.
    fn router(directory: &Path) -> Place {
        crate::reading::machine_of(&directory.join("atomos.project.yaml"), "gw01")
    }

    /// An asker that fetches Feodo Tracker from `url` on `published`, and
    /// asks each resolver through `resolver`.
    fn asking(published: &Published, url: &str, resolver: super::Resolver) -> Asking {
        let url = published.url(url);
        Asking {
            client: atomos_https::Client::trusting_only(
                atomos_http_agent::policy::FEEDS,
                published.pem(),
                atomos_cryptography::tls::revocation::Authority::Project,
                Checked::Not(Unchecked::TestAuthority),
            )
            .expect("a client"),
            url: Box::new(move |_, _, _| vec![url.clone()]),
            resolver,
        }
    }

    /// A publisher of Feodo Tracker's list as it might be today.
    fn feodo() -> Published {
        let published = Published::start();
        published.publish(
            "/ipblocklist_recommended.txt",
            Document {
                body: b"# Feodo Tracker\n45.33.32.156\n".to_vec(),
                ..Document::default()
            },
        );
        published
    }

    /// The router, which refuses an answer naming an address Feodo
    /// Tracker lists and keeps a version of it, and the resolvers it asks
    /// upstream: the first not there, the second answering that address.
    fn refusing_an_address(
        server: SocketAddrV4,
        asked: &Name,
        kind: Kind,
    ) -> Result<Answer, asked::Error> {
        match (server.ip().to_string().as_str(), kind) {
            (ROUTER, Kind::Txt) if *asked == Feed::Feodo.version() => Ok(answer(
                Code::Answered,
                true,
                true,
                &[],
                &[&format!("since={SINCE} entries=312")],
            )),
            (ROUTER, _) => Ok(answer(Code::Nonexistent, false, true, &[], &[])),
            ("149.112.112.112", _) => Ok(answer(
                Code::Answered,
                false,
                true,
                &["45.33.32.156", "1.1.1.1"],
                &[],
            )),
            _ => Err(unanswered(server)),
        }
    }

    /// The router, which refuses a name by name and says its version is
    /// withdrawn; upstream, the name answered; nothing at [`NOWHERE`].
    fn refusing_a_name(server: SocketAddrV4, _: &Name, kind: Kind) -> Result<Answer, asked::Error> {
        match (server.ip().to_string().as_str(), kind) {
            _ if *server.ip() == NOWHERE => Err(unanswered(server)),
            (ROUTER, Kind::Txt) => Ok(answer(
                Code::Answered,
                true,
                true,
                &[],
                &[&format!("since={SINCE} entries=0")],
            )),
            (ROUTER, _) => Ok(answer(Code::Nonexistent, true, false, &[], &[])),
            _ => Ok(answer(Code::Answered, false, true, &["1.1.1.1"], &[])),
        }
    }

    /// Nobody there: the router, and every resolver it asks, gone -- but
    /// the second upstream, which answers an address Feodo Tracker lists.
    fn router_gone(server: SocketAddrV4, _: &Name, _: Kind) -> Result<Answer, asked::Error> {
        match server.ip().to_string().as_str() {
            "149.112.112.112" => Ok(answer(Code::Answered, false, true, &["45.33.32.156"], &[])),
            _ => Err(unanswered(server)),
        }
    }

    /// Every resolver answered by the router, which the router's firewall
    /// turns every question to, [`NOWHERE`] among them: NXDOMAIN, recursion
    /// said available, the version of Feodo Tracker it keeps, and its own
    /// name with its address on the network it serves.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "a resolver, as Asking holds one, which may fail"
    )]
    fn redirecting(_: SocketAddrV4, asked: &Name, kind: Kind) -> Result<Answer, asked::Error> {
        Ok(as_the_router(asked, kind))
    }

    /// The router answers as itself; upstream, a head office's atomos
    /// gateway of the same project answers, which keeps Feodo Tracker too
    /// and forwards the project's domain to the router, relaying its own
    /// name with its own address; nothing at [`NOWHERE`], no firewall
    /// turning the question there.
    fn beside_a_forwarding_head_office(
        server: SocketAddrV4,
        asked: &Name,
        kind: Kind,
    ) -> Result<Answer, asked::Error> {
        if *server.ip() == NOWHERE {
            return Err(unanswered(server));
        }
        Ok(as_the_router(asked, kind))
    }

    /// What the router's view answers: the version of Feodo Tracker it
    /// keeps, its own name with its address on the network it serves, and
    /// NXDOMAIN, recursion said available, to every other question.
    fn as_the_router(asked: &Name, kind: Kind) -> Answer {
        keeping_feodo(asked, kind).unwrap_or_else(|| {
            if kind == Kind::A && *asked == named("gw01.lan.office.example.com") {
                answer(Code::Answered, true, true, &[ROUTER], &[])
            } else {
                answer(Code::Nonexistent, false, true, &[], &[])
            }
        })
    }

    /// The answer of a resolver that keeps a version of Feodo Tracker, to
    /// the question of it -- none to any other.
    fn keeping_feodo(asked: &Name, kind: Kind) -> Option<Answer> {
        (kind == Kind::Txt && *asked == Feed::Feodo.version()).then(|| {
            answer(
                Code::Answered,
                true,
                true,
                &[],
                &[&format!("since={SINCE} entries=312")],
            )
        })
    }

    /// Everybody answers the name with an address nobody lists; nothing
    /// answers at [`NOWHERE`].
    fn answering(server: SocketAddrV4, _: &Name, _: Kind) -> Result<Answer, asked::Error> {
        if *server.ip() == NOWHERE {
            return Err(unanswered(server));
        }
        Ok(answer(Code::Answered, false, true, &["1.1.1.1"], &[]))
    }

    #[test]
    fn a_name_below_one_never_refused_or_allowed_for_everyone_asks_nobody() {
        let protection = Protection {
            feeds: vec![Feed::Feodo, Feed::Urlhaus],
            passed: vec![Passed {
                name: "example.org".to_owned(),
                why: "the instance's domain".to_owned(),
            }],
            allowed: vec![
                allowed("localhost", &[]),
                allowed("vendor.example.net", &[]),
                allowed("printers.example.com", &["private"]),
            ],
        };
        let of = |text: &str| standing(&named(text), Some(protection.clone()), None);
        assert_eq!(
            standing(&named("c2.example.net"), None, None),
            Standing::Settled(Settled::Unprotected)
        );
        let off = Location {
            line: 12,
            column: 3,
        };
        // The project's `threats` takes no feed of names: nothing refused.
        let unfed = Protection {
            feeds: Vec::new(),
            ..protection.clone()
        };
        assert_eq!(
            standing(&named("c2.example.net"), Some(unfed), Some(off)),
            Standing::Settled(Settled::TurnedOff(off))
        );
        assert_eq!(
            of("www.example.org"),
            Standing::Settled(Settled::Passed(protection.passed[0].clone()))
        );
        assert_eq!(
            of("files.vendor.example.net"),
            Standing::Settled(Settled::Allowed(protection.allowed[1].clone()))
        );
        // An allowance for some clients is said, and the machine still
        // asked: every other client is refused what the feeds list.
        assert_eq!(
            of("fw.printers.example.com"),
            Standing::Asked {
                feeds: vec![Feed::Feodo, Feed::Urlhaus],
                allowed: vec![protection.allowed[2].clone()],
            }
        );
        assert_eq!(
            of("c2.example.net"),
            Standing::Asked {
                feeds: vec![Feed::Feodo, Feed::Urlhaus],
                allowed: Vec::new(),
            }
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: decision 0089. Technique: property. Oracle: specification.
        /// `atomos dns why` settles a name exactly where decision 0089's
        /// precedence lets it through for every client by the configuration
        /// alone, and otherwise says each allowance that lets it through
        /// for some. Technique: property, over every combination of names
        /// never refused, allowances for every client or for some networks,
        /// and feeds, each name asked. Oracle: the precedence written out
        /// here by hand, apart from the rules `standing` reads -- a name
        /// never refused, the first that holds it, settles it; else the
        /// first allowance for every client that holds it; else it is asked,
        /// with every feed and each allowance for some networks that holds
        /// it, in their order -- a name holding itself and every name below
        /// it, compared as text.
        #[test]
        fn dns_why_settles_a_name_where_the_rules_pass_it_for_every_client(
            passed in proptest::collection::vec(0..4_usize, 0..3),
            allowances in proptest::collection::vec(
                (0..4_usize, proptest::collection::vec(0..2_usize, 0..3)),
                0..4,
            ),
            fed in 1..8_u8,
            asked in 0..5_usize,
        ) {
            const NAMES: [&str; 5] = [
                "example.org",
                "shop.example.org",
                "cdn.shop.example.org",
                "example.net",
                "www.cdn.shop.example.org",
            ];
            const NETWORKS: [&str; 2] = ["lan", "guests"];
            let protection = Protection {
                passed: passed
                    .iter()
                    .map(|index| Passed {
                        name: NAMES[*index].to_owned(),
                        why: "a name the machine needs".to_owned(),
                    })
                    .collect(),
                allowed: allowances
                    .iter()
                    .map(|(index, networks)| {
                        let networks: Vec<&str> =
                            networks.iter().map(|network| NETWORKS[*network]).collect();
                        allowed(NAMES[*index], &networks)
                    })
                    .collect(),
                feeds: [Feed::Feodo, Feed::Urlhaus, Feed::Threatfox]
                    .into_iter()
                    .enumerate()
                    .filter_map(|(index, feed)| (fed & (1 << index) != 0).then_some(feed))
                    .collect(),
            };
            let name = named(NAMES[asked]);
            let holds = |written: &str| {
                NAMES[asked] == written || NAMES[asked].ends_with(&format!(".{written}"))
            };
            let expected = match protection.passed.iter().find(|each| holds(&each.name)) {
                Some(passed) => Standing::Settled(Settled::Passed(passed.clone())),
                None => match protection
                    .allowed
                    .iter()
                    .find(|each| each.networks.is_empty() && holds(&each.name))
                {
                    Some(allowed) => Standing::Settled(Settled::Allowed(allowed.clone())),
                    None => Standing::Asked {
                        feeds: protection.feeds.clone(),
                        allowed: protection
                            .allowed
                            .iter()
                            .filter(|each| !each.networks.is_empty() && holds(&each.name))
                            .cloned()
                            .collect(),
                    },
                },
            };
            proptest::prop_assert_eq!(standing(&name, Some(protection.clone()), None), expected);
        }
    }

    #[test]
    fn a_settled_name_is_said_with_why_and_where_it_is_written() {
        let rows = |settled: &Settled| {
            let mut summary = Summary::new("t");
            settled_rows(&mut summary, settled, "atomos.project.yaml");
            summary
        };
        let mut expected = Summary::new("t");
        expected.row([
            "Refused",
            "never as a threat: the machine asks no resolver upstream, so it fetches no feed \
             and refuses nothing a feed lists",
        ]);
        assert_eq!(rows(&Settled::Unprotected), expected);

        let mut expected = Summary::new("t");
        expected.row([
            "Refused",
            "never as a threat: the project's `threats` takes no feed of names, a risk it \
             acknowledges",
        ]);
        expected.row(["Written", "atomos.project.yaml:12"]);
        assert_eq!(
            rows(&Settled::TurnedOff(Location {
                line: 12,
                column: 3
            })),
            expected
        );

        let mut expected = Summary::new("t");
        expected.row([
            "Refused",
            "never: the project's allowances let vendor.example.net through, with every \
             name below it, for every client",
        ]);
        expected.row(["Because", "the vendor's update server"]);
        expected.row(["Written", "atomos.project.yaml:51"]);
        assert_eq!(
            rows(&Settled::Allowed(allowed("vendor.example.net", &[]))),
            expected
        );
    }

    #[test]
    fn a_feed_s_version_is_read_from_the_text_the_machine_answers() {
        let text = |texts: &[&str]| version(Ok(answer(Code::Answered, true, true, &[], texts)));
        assert_eq!(
            text(&["other", "since=1797292800 entries=312"]),
            Version::Kept {
                since: SINCE,
                entries: 312
            }
        );
        assert_eq!(
            text(&["since=soon entries=312"]),
            Version::Unanswered(
                "it says \"since=soon entries=312\", which is no version atomos keeps".to_owned()
            )
        );
        assert_eq!(
            text(&["since=1 count=2"]),
            Version::Unanswered(
                "it says \"since=1 count=2\", which is no version atomos keeps".to_owned()
            )
        );
        assert_eq!(
            version(Ok(answer(Code::Nonexistent, true, true, &[], &[]))),
            Version::Unanswered("NXDOMAIN, and no version: it keeps none yet".to_owned())
        );
        let server = SocketAddrV4::new(address(ROUTER), 53);
        assert_eq!(
            version(Err(unanswered(server))),
            Version::Unanswered(
                "192.168.10.1:53 did not answer: nothing arrived within 2s".to_owned()
            )
        );
    }

    #[test]
    fn the_two_answers_tell_a_refusal_by_name_from_one_by_address_and_from_no_name() {
        let heard = |machine: Result<Reply, String>, upstream: Result<Reply, String>| Heard {
            machine,
            versions: Vec::new(),
            upstream,
            redirected: false,
            listed: Ok(Vec::new()),
        };
        let upstream_answers = reply(
            "9.9.9.9",
            answer(Code::Answered, false, true, &["1.1.1.1"], &[]),
        );
        let upstream_has_none = reply("9.9.9.9", answer(Code::Nonexistent, false, true, &[], &[]));
        let refused_here = reply(ROUTER, answer(Code::Nonexistent, false, true, &[], &[]));
        assert_eq!(
            verdict(&heard(
                reply(
                    ROUTER,
                    answer(Code::Answered, false, true, &["1.1.1.1"], &[])
                ),
                upstream_answers.clone()
            )),
            Verdict::Answered(vec![address("1.1.1.1")])
        );
        // By name: NXDOMAIN with authority, recursion said unavailable,
        // whatever upstream says.
        assert_eq!(
            verdict(&heard(
                reply(ROUTER, answer(Code::Nonexistent, true, false, &[], &[])),
                upstream_has_none.clone()
            )),
            Verdict::ByName
        );
        // Recursion said available: an address refused, or no such name,
        // which the upstream answer tells apart.
        assert_eq!(
            verdict(&heard(refused_here.clone(), upstream_answers)),
            Verdict::ByAddress
        );
        assert_eq!(
            verdict(&heard(refused_here.clone(), upstream_has_none)),
            Verdict::Nonexistent
        );
        assert_eq!(
            verdict(&heard(refused_here.clone(), Err("gone".to_owned()))),
            Verdict::Unsure
        );
        // What answered upstream was the machine, which the firewall
        // turned the question to: it cannot tell the two apart.
        assert_eq!(
            verdict(&Heard {
                redirected: true,
                ..heard(refused_here.clone(), refused_here)
            }),
            Verdict::Redirected
        );
        assert_eq!(
            verdict(&heard(
                reply(ROUTER, answer(Code::Failed, false, true, &[], &[])),
                Err("gone".to_owned())
            )),
            Verdict::Failed(Code::Failed)
        );
        assert_eq!(
            verdict(&heard(
                reply(ROUTER, answer(Code::Refused, false, true, &[], &[])),
                Err("gone".to_owned())
            )),
            Verdict::Unasked(
                "192.168.10.1 answered REFUSED: it answers the clients of the networks it serves \
                 alone, and this computer is none of them"
                    .to_owned()
            )
        );
        assert_eq!(
            verdict(&heard(Err("gone".to_owned()), Err("gone too".to_owned()))),
            Verdict::Unasked("gone".to_owned())
        );
    }

    #[test]
    fn feodo_tracker_s_list_is_held_to_the_addresses_answered_upstream() {
        let answered = [address("1.1.1.1"), address("45.33.32.156")];
        let version = |text: &str| fetch::Answer::Version {
            text: text.to_owned(),
            tag: None,
            modified: None,
        };
        assert_eq!(
            feodo_listed(Ok(version("45.33.32.156\n")), &answered),
            Ok(vec![address("45.33.32.156")])
        );
        let Err(why) = feodo_listed(Ok(version("c2.example.net\n")), &answered) else {
            panic!("read");
        };
        assert!(
            why.starts_with("what was fetched is no list of addresses: line 1"),
            "{why}"
        );
        assert_eq!(
            feodo_listed(Ok(fetch::Answer::Waiting(SINCE)), &answered),
            Err("its publisher sent no list now, and asks to be left alone a while".to_owned())
        );
        assert_eq!(
            feodo_listed(Ok(fetch::Answer::Absent), &answered),
            Err("its publisher has no list there now (404)".to_owned())
        );
        let failed = fetch::Error {
            address: Feed::Feodo.address(),
            why: "the server is gone".to_owned(),
            reached: false,
        };
        assert_eq!(
            feodo_listed(Err(failed), &answered),
            Err(format!(
                "fetching {}: the server is gone",
                Feed::Feodo.address()
            ))
        );
    }

    #[test]
    fn a_reply_is_said_with_its_code_how_it_was_said_and_its_addresses() {
        assert_eq!(
            said(&reply(
                ROUTER,
                answer(Code::Nonexistent, true, false, &[], &[])
            )),
            "192.168.10.1 answered NXDOMAIN, with authority, recursion said unavailable"
        );
        assert_eq!(
            said(&reply(
                "9.9.9.9",
                answer(
                    Code::Answered,
                    false,
                    true,
                    &["45.33.32.156", "1.1.1.1"],
                    &[]
                )
            )),
            "9.9.9.9 answered NOERROR, without authority, recursion said available: \
             45.33.32.156, 1.1.1.1"
        );
        assert_eq!(said(&Err("gone".to_owned())), "no answer: gone");
    }

    #[test]
    fn a_refusal_is_said_with_by_what_and_wants_the_lines_to_let_the_name_through() {
        let name = named("c2.example.net");
        let heard = |listed: Result<Vec<Ipv4Addr>, String>| Heard {
            machine: Err("gone".to_owned()),
            versions: Vec::new(),
            upstream: reply(
                "9.9.9.9",
                answer(Code::Answered, false, true, &["45.33.32.156"], &[]),
            ),
            redirected: false,
            listed,
        };
        let listing = heard(Ok(vec![address("45.33.32.156")]));
        let none = heard(Ok(Vec::new()));
        let unfetched = heard(Err("gone".to_owned()));
        let all = [Feed::Feodo, Feed::Urlhaus, Feed::Threatfox];
        let said = |feeds: &[Feed], heard: &Heard, verdict: Verdict| {
            refused(&name, "gw01", (feeds, None), heard, &verdict)
        };
        assert_eq!(
            said(&all, &none, Verdict::Answered(Vec::new())),
            (
                "no: gw01 answers it, with no IPv4 address".to_owned(),
                false
            )
        );
        assert_eq!(
            said(&all, &none, Verdict::Answered(vec![address("1.1.1.1")])),
            ("no: gw01 answers it, 1.1.1.1".to_owned(), false)
        );
        assert_eq!(
            said(&all, &none, Verdict::ByName),
            (
                "yes, by name: NXDOMAIN with authority and recursion said unavailable, as a name \
                 a feed lists is answered; abuse.ch URLhaus or abuse.ch ThreatFox lists it"
                    .to_owned(),
                true
            )
        );
        assert_eq!(
            said(&[Feed::Feodo], &none, Verdict::ByName),
            (
                "yes, by name: NXDOMAIN with authority and recursion said unavailable, as a name \
                 a feed lists is answered; though gw01 fetches no feed of names: its journal \
                 says by which zone"
                    .to_owned(),
                true
            )
        );
        let by_address = "yes, by an address in its answer: NXDOMAIN with recursion said \
                          available, while 9.9.9.9 answers c2.example.net -- ";
        assert_eq!(
            said(&all, &listing, Verdict::ByAddress),
            (
                format!("{by_address}abuse.ch Feodo Tracker lists 45.33.32.156 now"),
                true
            )
        );
        assert_eq!(
            said(&all, &none, Verdict::ByAddress),
            (
                format!(
                    "{by_address}abuse.ch Feodo Tracker lists none of its addresses now: the \
                     name changed between the two questions, or gw01 keeps an older version"
                ),
                true
            )
        );
        assert_eq!(
            said(&all, &unfetched, Verdict::ByAddress),
            (
                format!("{by_address}abuse.ch Feodo Tracker could not be fetched now"),
                true
            )
        );
    }

    #[test]
    fn a_refusal_by_the_collection_names_it_by_its_id_and_its_api_root() {
        // Roadmap M5.175: the collection lists names and addresses, which
        // `dns why` cannot fetch without its credentials.
        let name = named("c2.example.net");
        let heard = |listed: Result<Vec<Ipv4Addr>, String>| Heard {
            machine: Err("gone".to_owned()),
            versions: Vec::new(),
            upstream: reply(
                "9.9.9.9",
                answer(Code::Answered, false, true, &["45.33.32.156"], &[]),
            ),
            redirected: false,
            listed,
        };
        let none = heard(Ok(Vec::new()));
        let unfetched = heard(Err("gone".to_owned()));
        let by_address = "yes, by an address in its answer: NXDOMAIN with recursion said \
                          available, while 9.9.9.9 answers c2.example.net -- ";
        // The project's collection, named by its id and its API root.
        let collection = atomos_feeds::collection::read(
            "https://cti.example/taxii2/api1/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/",
        )
        .expect("a collection");
        let collecting = [Feed::Feodo, Feed::Collection];
        let named = "the TAXII 2.1 collection 91a7b528-80eb-42ed-a74d-c6fbd5a26116 at \
                     https://cti.example/taxii2/api1/";
        assert_eq!(
            refused(
                &name,
                "gw01",
                (&collecting, Some(&collection)),
                &none,
                &Verdict::ByName
            ),
            (
                format!(
                    "yes, by name: NXDOMAIN with authority and recursion said unavailable, as a \
                     name a feed lists is answered; {named} lists it"
                ),
                true
            )
        );
        assert_eq!(
            refused(
                &name,
                "gw01",
                (&collecting, Some(&collection)),
                &none,
                &Verdict::ByAddress
            ),
            (
                format!(
                    "{by_address}abuse.ch Feodo Tracker lists none of its addresses now: {named} \
                     may list one, which is fetched with its credentials and not here, or the \
                     name changed between the two questions, or gw01 keeps an older version"
                ),
                true
            )
        );
        assert_eq!(
            super::feed_named(Feed::Collection, Some(&collection)),
            named
        );
        assert_eq!(
            super::feed_named(Feed::Collection, None),
            "the project's TAXII 2.1 collection"
        );
        assert_eq!(
            super::feed_named(Feed::Drop, Some(&collection)),
            "Spamhaus DROP"
        );
        // A machine not asked, whose collection is fetched with credentials:
        // the lines are wanted, as they are for a keyed feed.
        assert!(
            refused(
                &name,
                "gw01",
                (&[Feed::Collection], Some(&collection)),
                &unfetched,
                &Verdict::Unasked("gone".to_owned())
            )
            .1
        );
    }

    #[test]
    fn a_verdict_that_is_no_refusal_or_not_known_is_said_and_wants_the_lines_where_one_may_be() {
        let name = named("c2.example.net");
        let heard = |listed: Result<Vec<Ipv4Addr>, String>| Heard {
            machine: Err("gone".to_owned()),
            versions: Vec::new(),
            upstream: reply(
                "9.9.9.9",
                answer(Code::Answered, false, true, &["45.33.32.156"], &[]),
            ),
            redirected: false,
            listed,
        };
        let listing = heard(Ok(vec![address("45.33.32.156")]));
        let none = heard(Ok(Vec::new()));
        let unfetched = heard(Err("gone".to_owned()));
        let all = [Feed::Feodo, Feed::Urlhaus, Feed::Threatfox];
        let said = |feeds: &[Feed], heard: &Heard, verdict: Verdict| {
            refused(&name, "gw01", (feeds, None), heard, &verdict)
        };
        assert_eq!(
            said(&all, &none, Verdict::Nonexistent),
            (
                "no: c2.example.net does not exist -- 9.9.9.9 answers NXDOMAIN too".to_owned(),
                false
            )
        );
        assert_eq!(
            said(&all, &none, Verdict::Unsure),
            (
                "NXDOMAIN: refused for an address in its answer, or no such name -- no resolver \
                 gw01 asks upstream could be asked to tell"
                    .to_owned(),
                true
            )
        );
        assert_eq!(
            said(&all, &none, Verdict::Failed(Code::Failed)),
            (
                "not by a feed, which answers NXDOMAIN: gw01 answered SERVFAIL".to_owned(),
                false
            )
        );
        assert_eq!(
            said(&all, &listing, Verdict::Unasked("gone".to_owned())),
            (
                "likely: abuse.ch Feodo Tracker lists 45.33.32.156 now, which 9.9.9.9 answers \
                 c2.example.net; gw01 itself could not be asked (gone)"
                    .to_owned(),
                true
            )
        );
        // Not known: the lines are wanted where a feed not asked here could
        // list it.
        assert_eq!(
            said(&all, &none, Verdict::Unasked("gone".to_owned())),
            ("not known: gw01 could not be asked (gone)".to_owned(), true)
        );
        assert_eq!(
            said(
                &[Feed::Feodo],
                &unfetched,
                Verdict::Unasked("gone".to_owned())
            ),
            (
                "not known: gw01 could not be asked (gone)".to_owned(),
                false
            )
        );
    }

    #[test]
    fn each_feed_is_said_with_the_version_the_machine_keeps_and_what_feodo_lists_now() {
        let heard = |upstream: &[&str], listed: Result<Vec<Ipv4Addr>, String>| Heard {
            machine: Err("gone".to_owned()),
            versions: Vec::new(),
            upstream: reply(
                "9.9.9.9",
                answer(Code::Answered, false, true, upstream, &[]),
            ),
            redirected: false,
            listed,
        };
        let kept = |entries| Version::Kept {
            since: SINCE,
            entries,
        };
        let listing = heard(&["45.33.32.156"], Ok(vec![address("45.33.32.156")]));
        assert_eq!(
            feed_said(Feed::Feodo, &kept(312), &listing),
            "kept since 2026-12-15T00:00:00Z, 312 entries; now it lists 45.33.32.156"
        );
        assert_eq!(
            feed_said(
                Feed::Feodo,
                &kept(1),
                &heard(&["1.1.1.1", "8.8.8.8"], Ok(Vec::new()))
            ),
            "kept since 2026-12-15T00:00:00Z, 1 entry; now it lists none of 1.1.1.1, 8.8.8.8"
        );
        assert_eq!(
            feed_said(Feed::Feodo, &kept(0), &heard(&[], Ok(Vec::new()))),
            "withdrawn since 2026-12-15T00:00:00Z: it refuses nothing; now, no upstream \
             address to look for"
        );
        assert_eq!(
            feed_said(
                Feed::Feodo,
                &Version::Unasked,
                &heard(&[], Err("gone".to_owned()))
            ),
            "not asked: the machine could not be asked; could not be fetched now: gone"
        );
        assert_eq!(
            feed_said(
                Feed::Urlhaus,
                &Version::Unanswered("silent".to_owned()),
                &listing
            ),
            "not answered: silent; fetched with abuse.ch's key, which is in the vault, and not \
             here"
        );
        assert_eq!(
            feed_said(Feed::Collection, &kept(2), &listing),
            "kept since 2026-12-15T00:00:00Z, 2 entries; fetched with its credentials, which are \
             in the vault, and not here"
        );
    }

    #[test]
    fn an_allowance_for_some_clients_says_for_whom_why_and_where() {
        assert_eq!(
            scoped(&allowed("example.net", &["private", "guests"]), "gw.yaml"),
            "for the clients of private, guests, because the vendor's update server; \
             gw.yaml:51"
        );
    }

    #[test]
    fn the_lines_that_let_a_name_through_offer_the_networks_the_machine_serves() {
        #[derive(serde::Deserialize)]
        struct Pasted {
            allowances: Vec<atomos_config::schema::dns::Allowance>,
        }
        let name = named("C2.Example.NET.");
        assert_eq!(
            lines(&name, &[], "gw01"),
            "allowances:\n  - name: c2.example.net\n    because: <why it is safe>\n    \
             machines: [gw01]   # delete the line to let it through on every machine\n"
        );
        assert_eq!(
            lines(&name, &["private".to_owned(), "guests".to_owned()], "gw01"),
            "allowances:\n  - name: c2.example.net\n    because: <why it is safe>\n    # \
             networks: [private, guests]   -- for their clients alone\n    machines: [gw01]   \
             # delete the line to let it through on every machine\n"
        );
        // Pasted as they are, they let the name through on the machine asked
        // about alone: its `machines` a line the project's reader reads.
        let pasted: Pasted = atomos_yaml::read(&lines(&name, &[], "gw01")).expect("it reads");
        let scope: Vec<&str> = pasted
            .allowances
            .iter()
            .flat_map(|allowance| &allowance.machines)
            .map(|machine| machine.value.as_str())
            .collect();
        assert_eq!(scope, ["gw01"]);
        let project = Path::new(OFFICE).join("atomos.project.yaml");
        let project = crate::reading::resolution(&project).expect("the project reads");
        let router = &project.machine("gw01").expect("the router").machine.config;
        // Every network it serves, its administrators' among them: the
        // comment offers each, and the person keeps those the name is for.
        assert_eq!(served(router), ["private", "admin"]);
        assert_eq!(
            served_addresses(router),
            [address(ROUTER), address("192.168.11.1")]
        );
        let server = &project.machine("files").expect("the server").machine.config;
        assert_eq!(served(server), Vec::<String>::new());
        assert_eq!(served_addresses(server), Vec::<Ipv4Addr>::new());
    }

    #[test]
    fn this_computer_asks_feodo_at_its_own_address_and_each_resolver_over_udp() {
        let asking = Asking::of_this_computer(Checked::Not(Unchecked::TestAuthority));
        assert_eq!((asking.url)(Feed::Feodo, "", 0), Feed::Feodo.urls("", 0));
        // A port of the loopback held, that nobody answers on: the kernel
        // says so at once, and nothing leaves the machine.
        let (_held, gone) = atomos_testkit::listening::refusing_datagrams();
        let Err(asked::Error::Unanswered { server, .. }) =
            (asking.resolver)(gone, &named("c2.example.net"), Kind::A)
        else {
            panic!("answered");
        };
        assert_eq!(server, gone);
        // Each in turn, and what each said where none answered.
        let asking = Asking {
            resolver: router_gone,
            ..asking
        };
        assert_eq!(
            asking.first(
                &[address("9.9.9.9"), address("149.112.112.112")],
                &named("c2.example.net"),
                Kind::A
            ),
            reply(
                "149.112.112.112",
                answer(Code::Answered, false, true, &["45.33.32.156"], &[])
            )
        );
        assert_eq!(
            asking.first(
                &[address("9.9.9.9"), address(ROUTER)],
                &named("c2.example.net"),
                Kind::A
            ),
            Err(
                "9.9.9.9:53 did not answer: nothing arrived within 2s; 192.168.10.1:53 did not \
                 answer: nothing arrived within 2s"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-NET-610. Technique: scenario, a router whose resolver
    /// upstream is a head office's atomos gateway of the same project, which
    /// keeps the same feed and forwards the project's domain to the router,
    /// relaying the router's own name with its own address. Oracle:
    /// specification (redirected only where the machine answered in the
    /// upstream's place, which a question to where nothing answers and no
    /// router forwards tells: the review of 2027-01-01, decision 2 (a)).
    #[test]
    fn a_head_office_upstream_that_relays_the_machine_s_own_address_is_not_said_redirected() {
        // What fooled the check by the machine's own name: the head office
        // answers it with the router's own address on the network it serves.
        let relayed = beside_a_forwarding_head_office(
            SocketAddrV4::new(address("9.9.9.9"), 53),
            &named("gw01.lan.office.example.com"),
            Kind::A,
        )
        .expect("answered");
        assert_eq!(relayed.addresses, [address(ROUTER)]);
        let published = feodo();
        let asking = asking(
            &published,
            "/ipblocklist_recommended.txt",
            beside_a_forwarding_head_office,
        );
        let (summary, _) = explained(
            &router(Path::new(OFFICE)),
            &named("c2.example.net"),
            &asking,
            &Output::new(false),
        )
        .expect("explained");
        let said = format!("{summary:?}");
        assert!(
            said.contains("no: c2.example.net does not exist -- 9.9.9.9 answers NXDOMAIN too"),
            "{said}"
        );
        assert!(
            said.contains(
                "9.9.9.9 answered NXDOMAIN, without authority, recursion said available\""
            ),
            "{said}"
        );
    }

    /// Verifies: REQ-NET-610. Technique: scenario. Oracle: specification.
    #[test]
    fn an_answer_the_firewall_turned_to_the_machine_is_said_redirected() {
        let published = feodo();
        let asking = asking(&published, "/ipblocklist_recommended.txt", redirecting);
        let (summary, lines) = explained(
            &router(Path::new(OFFICE)),
            &named("c2.example.net"),
            &asking,
            &Output::new(false),
        )
        .expect("explained");
        let display = format!("{OFFICE}/gw01.atomos.yaml");
        let project = format!("{OFFICE}/atomos.project.yaml");
        let mut expected = Summary::new("c2.example.net on gw01");
        expected.row(["File", display.as_str()]);
        expected.row([
            "Refused",
            "NXDOMAIN: refused for an address in its answer, or no such name -- 9.9.9.9 answered \
             as gw01 itself, so no resolver beyond it could be asked to tell",
        ]);
        expected.row([
            "Machine",
            "192.168.10.1 answered NXDOMAIN, without authority, recursion said available",
        ]);
        expected.row([
            "Upstream",
            "9.9.9.9 answered NXDOMAIN, without authority, recursion said available -- \
             redirected: a question to 240.0.0.53, where nothing answers and to which no router \
             forwards, was answered too, so this was gw01's own answer, its firewall turning \
             the question of this computer, a client of a network it serves, to its own resolver",
        ]);
        expected.row([
            "Let it through".to_owned(),
            format!(
                "with the lines below, in the project's file {project}, its reason in your own \
                 words: they let it through on this machine alone, until their `machines` line goes"
            ),
        ]);
        expected.row([
            "Its journal",
            "on gw01, `journalctl --unit=unbound.service --grep 'c2.example.net'` shows each \
             refusal of it, under the feed's word: `rpz: applied [<feed>] ...`",
        ]);
        expected.section("Each feed, as gw01 keeps it");
        expected.row([
            "abuse.ch Feodo Tracker",
            "kept since 2026-12-15T00:00:00Z, 312 entries; now, no upstream address to look for",
        ]);
        assert_eq!(summary, expected);
        assert!(lines.is_some(), "the lines that let it through");
    }

    #[test]
    fn an_answer_refused_for_an_address_is_said_with_the_lines_to_let_it_through() {
        let published = feodo();
        let asking = asking(
            &published,
            "/ipblocklist_recommended.txt",
            refusing_an_address,
        );
        let (summary, lines) = explained(
            &router(Path::new(OFFICE)),
            &named("c2.example.net"),
            &asking,
            &Output::new(false),
        )
        .expect("explained");
        let display = format!("{OFFICE}/gw01.atomos.yaml");
        let project = format!("{OFFICE}/atomos.project.yaml");
        let mut expected = Summary::new("c2.example.net on gw01");
        expected.row(["File", display.as_str()]);
        expected.row([
            "Refused",
            "yes, by an address in its answer: NXDOMAIN with recursion said available, while \
             149.112.112.112 answers c2.example.net -- abuse.ch Feodo Tracker lists \
             45.33.32.156 now",
        ]);
        expected.row([
            "Machine",
            "192.168.10.1 answered NXDOMAIN, without authority, recursion said available",
        ]);
        expected.row([
            "Upstream",
            "149.112.112.112 answered NOERROR, without authority, recursion said available: \
             45.33.32.156, 1.1.1.1",
        ]);
        expected.row([
            "Let it through".to_owned(),
            format!(
                "with the lines below, in the project's file {project}, its reason in your own \
                 words: they let it through on this machine alone, until their `machines` line goes"
            ),
        ]);
        expected.row([
            "Its journal",
            "on gw01, `journalctl --unit=unbound.service --grep 'c2.example.net'` shows each \
             refusal of it, under the feed's word: `rpz: applied [<feed>] ...`",
        ]);
        expected.section("Each feed, as gw01 keeps it");
        expected.row([
            "abuse.ch Feodo Tracker",
            "kept since 2026-12-15T00:00:00Z, 312 entries; now it lists 45.33.32.156",
        ]);
        assert_eq!(summary, expected);
        assert_eq!(
            lines.as_deref(),
            Some(
                "allowances:\n  - name: c2.example.net\n    because: <why it is safe>\n    # \
                 networks: [private, admin]   -- for their clients alone\n    machines: \
                 [gw01]   # delete the line to let it through on every machine\n"
            )
        );
    }

    #[test]
    fn a_name_refused_is_answered_with_its_summary_and_one_that_is_no_name_is_refused() {
        let published = feodo();
        let asking = asking(&published, "/ipblocklist_recommended.txt", refusing_a_name);
        let gateway = Path::new(OFFICE).join("gw01.atomos.yaml");
        super::why_asking(
            "c2.example.net",
            Some(&gateway),
            &Output::new(false),
            &asking,
        )
        .expect("answered");
        let unnamed = super::why_asking("localhost", Some(&gateway), &Output::new(false), &asking)
            .expect_err("no name a feed lists");
        assert!(
            atomos_error::said(unnamed.as_ref()).starts_with("the name to ask about: "),
            "{}",
            atomos_error::said(unnamed.as_ref())
        );
        let (summary, lines) = explained(
            &router(Path::new(OFFICE)),
            &named("c2.example.net"),
            &asking,
            &Output::new(false),
        )
        .expect("explained");
        assert!(lines.is_some());
        let said = format!("{summary:?}");
        for wanted in [
            "yes, by name: NXDOMAIN with authority and recursion said unavailable",
            "though gw01 fetches no feed of names",
            "withdrawn since 2026-12-15T00:00:00Z: it refuses nothing; now it lists none of \
             1.1.1.1",
        ] {
            assert!(said.contains(wanted), "{wanted}: {said}");
        }
    }

    #[test]
    fn a_name_the_machine_answers_is_said_so_without_lines_and_a_settled_one_asks_nobody() {
        let published = feodo();
        let asking = asking(&published, "/ipblocklist_recommended.txt", answering);
        let (summary, lines) = explained(
            &router(Path::new(OFFICE)),
            &named("one.example.net"),
            &asking,
            &Output::new(false),
        )
        .expect("explained");
        assert_eq!(lines, None);
        let said = format!("{summary:?}");
        assert!(said.contains("no: gw01 answers it, 1.1.1.1"), "{said}");
        assert!(!said.contains("Let it through"), "{said}");

        // Settled by the configuration: nobody is asked.
        let asking = self::asking(&published, "/nothing", |_, _, _| panic!("never asked"));
        let (summary, lines) = explained(
            &router(Path::new(OFFICE)),
            &named("www.office.example.com"),
            &asking,
            &Output::new(false),
        )
        .expect("explained");
        assert_eq!(lines, None);
        let mut expected = Summary::new("www.office.example.com on gw01");
        expected.row(["File", &format!("{OFFICE}/gw01.atomos.yaml")]);
        expected.row([
            "Refused",
            "never: office.example.com is the instance's domain, and the machine never refuses \
             it, nor a name below it, whatever a feed lists",
        ]);
        assert_eq!(summary, expected);
    }

    #[test]
    fn a_machine_that_cannot_be_asked_leaves_what_feodo_says_and_each_allowance_for_some() {
        let directory = tempfile::tempdir().expect("a directory");
        for file in ["files.atomos.yaml", "gw01.atomos.yaml", "motd"] {
            std::fs::copy(Path::new(OFFICE).join(file), directory.path().join(file))
                .expect("copied");
        }
        let project = std::fs::read_to_string(Path::new(OFFICE).join("atomos.project.yaml"))
            .expect("the project")
            + "\nallowances:\n  - name: example.net\n    because: the office's supplier\n    \
               networks: [private]\n  - name: c2.example.net\n    because: the vendor's update \
               server\n    networks: [private]\n";
        let written: PathBuf = directory.path().join("atomos.project.yaml");
        std::fs::write(&written, &project).expect("written");
        let line_of = |name: &str| {
            project
                .lines()
                .position(|line| line == format!("  - name: {name}"))
                .expect("the project's allowance")
                + 1
        };
        let (supplier, vendor) = (line_of("example.net"), line_of("c2.example.net"));

        let published = feodo();
        let asking = asking(&published, "/ipblocklist_recommended.txt", router_gone);
        let (summary, lines) = explained(
            &router(directory.path()),
            &named("c2.example.net"),
            &asking,
            &Output::new(false),
        )
        .expect("explained");
        assert!(lines.is_some());
        let said = format!("{summary:?}");
        for wanted in [
            "likely: abuse.ch Feodo Tracker lists 45.33.32.156 now, which 149.112.112.112 \
             answers c2.example.net; gw01 itself could not be asked (192.168.10.1:53 did not \
             answer",
            "no answer: 192.168.10.1:53 did not answer: nothing arrived within 2s",
            "Let through for some clients all the same",
            &format!(
                "for the clients of private, because the vendor's update server; {}:{vendor}",
                written.display()
            ),
            &format!(
                "for the clients of private, because the office's supplier; {}:{supplier}",
                written.display()
            ),
            "not asked: the machine could not be asked; now it lists 45.33.32.156",
        ] {
            assert!(said.contains(wanted), "{wanted}: {said}");
        }

        // Feodo Tracker gone too: nothing to go on, and no feed fetched
        // with a key that could list it.
        let published = Published::start();
        published.publish(
            "/gone.txt",
            Document {
                status: Some(404),
                ..Document::default()
            },
        );
        let asking = self::asking(&published, "/gone.txt", router_gone);
        let (summary, lines) = explained(
            &router(directory.path()),
            &named("c2.example.net"),
            &asking,
            &Output::new(false),
        )
        .expect("explained");
        assert_eq!(lines, None);
        let said = format!("{summary:?}");
        for wanted in [
            "not known: gw01 could not be asked",
            "could not be fetched now: its publisher has no list there now (404)",
        ] {
            assert!(said.contains(wanted), "{wanted}: {said}");
        }
    }

    /// Requirement: where the machine's resolver gives no answer, its step
    /// ends `no answer` -- the vocabulary's ending for a step that asked
    /// and got nothing it could use while the command goes on -- never
    /// `failed`, and the command answers all the same, its status 0; the
    /// resolver asked upstream that does answer ends done (clarity round
    /// 6, O12; the line's own words and colours, drawn and in a pipe, are
    /// atomos-output's tests). Technique:
    /// example, the machine gone and upstream answering. Oracle: the
    /// vocabulary's definitions (`atomos_output::StepOutcome`).
    #[test]
    fn a_resolver_that_gives_no_answer_ends_its_step_unanswered_and_the_command_goes_on() {
        let directory = tempfile::tempdir().expect("a directory");
        for file in [
            "atomos.project.yaml",
            "files.atomos.yaml",
            "gw01.atomos.yaml",
            "motd",
        ] {
            std::fs::copy(Path::new(OFFICE).join(file), directory.path().join(file))
                .expect("copied");
        }
        let published = feodo();
        let asking = asking(&published, "/ipblocklist_recommended.txt", router_gone);
        let place = router(directory.path());
        let output = Output::new(false);
        let route = output.route("Ask why c2.example.net is refused");
        let reading = super::Reading::on(&route);
        let (_, read) = crate::reading::checked(&place, &route, &reading).expect("checked");
        let name = named("c2.example.net");
        let Standing::Asked { feeds, .. } =
            standing(&name, atomos_config::threats::of(&read.config), None)
        else {
            panic!("the office's gateway asks its feeds of c2.example.net");
        };
        let heard = super::heard(&name, &read.config, &feeds, &asking, &route);
        assert!(heard.machine.is_err() && heard.upstream.is_ok());
        let ended: Vec<(String, &str)> = route
            .timings()
            .into_iter()
            .filter(|timing| timing.name.starts_with("Ask "))
            .map(|timing| {
                let outcome = timing.outcome();
                (timing.name, outcome)
            })
            .collect();
        assert_eq!(
            ended,
            [
                (
                    "Ask gw01's resolver, at 192.168.10.1, 192.168.11.1".to_owned(),
                    "unanswered"
                ),
                (
                    "Ask a resolver gw01 asks upstream: 9.9.9.9, 149.112.112.112".to_owned(),
                    "ran"
                ),
            ]
        );
        assert_eq!(
            atomos_output::StepOutcome::from(atomos_output::Ended::Unanswered).to_string(),
            "no answer"
        );
        // The command answers all the same: it ends well, its status 0.
        super::why_asking(
            "c2.example.net",
            Some(&directory.path().join("gw01.atomos.yaml")),
            &Output::new(false),
            &asking,
        )
        .expect("answered without the machine's resolver");
    }
}

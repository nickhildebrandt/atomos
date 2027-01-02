// SPDX-License-Identifier: Apache-2.0

//! Audits of what the machine serves: the SSH auditor of its SSH server
//! (roadmap M4.182), from an address of its own beside the prober's, and
//! the TLS checker of a server by its name (Q-249) -- each this daemon run
//! again inside the namespace it asks from, `audit-ssh` and `audit-tls`,
//! and each finding something weak, nothing, or no audit at all.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use atomos_test_world::claim::Speaks;
use atomos_uri::{Authority, Host};

use super::dhcp::{self, Runner, Waiter};
use super::hardware::Card;
use super::layout;
use super::{Address, PATIENCE, Prober, Side, Stand, again, as_argument, itself};
use crate::answer::{Answer, Failing, Ran, Said, Unran, content, output_within, value};

/// A TLS server an audit names, as `tls` writes one, read by atomos-uri's
/// one reader of an authority: its name -- or an IPv4 address; never an
/// IPv6 one -- its port, 443 where none is written and never 0, and how it
/// is met, by the server of the machine's that port is: as a page on 443,
/// with its headers asked; as the clock's key exchange on 4460, `ntske/1`
/// offered by ALPN as its clients offer it (RFC 8915 section 4); as the
/// resolver on 853, `dot` offered by ALPN (RFC 7858); bare on any other.
fn tls_target(target: &str) -> Option<(String, u16, &'static str)> {
    let authority = Authority::read(target)
        .ok()
        .filter(|authority| authority.userinfo().is_none())?;
    let name = match authority.host()? {
        Host::Name(name) => name.to_string(),
        Host::V4(address) => address.to_string(),
        Host::V6(_) => return None,
    };
    let port = authority.port().unwrap_or(443);
    let how = match port {
        0 => return None,
        443 => "page",
        4460 => "nts",
        853 => "dot",
        _ => "bare",
    };
    Some((name, port, how))
}

/// What an audit that finished came to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Audit {
    /// Nothing weak: all the auditor said of the server, by its digest.
    Clean(Said),
    /// Something weak: what it found, a finding a line, `; ` between them.
    Weak(String),
}

/// What an audit answers, from whether it `should` find nothing and what it
/// came to -- nothing, what it counts weak, or why it could not audit, which
/// fails either way -- of what was `asked`. Where it held, its raw answer is
/// what the auditor said: all of it where it found nothing, its findings
/// where it found something; both by their digest, as content.
fn audit_answer(should: bool, found: Result<Audit, Answer>, asked: &str) -> Answer {
    match (should, found) {
        (true, found) => clean_held(found),
        (false, Ok(Audit::Weak(found))) => Answer::Ok(content(found)),
        (false, Ok(Audit::Clean(_))) => {
            Answer::Failed(format!("the audit of {asked} found nothing"))
        }
        (false, Err(unaudited)) => unaudited,
    }
}

/// What an audit that should find nothing answers, from what it `found`:
/// held where it found nothing, its raw answer all the auditor said; failed
/// with what it counts weak, or as the audit that could not be made failed
/// ([`checked_run`]).
fn clean_held(found: Result<Audit, Answer>) -> Answer {
    match found {
        Ok(Audit::Clean(said)) => Answer::Ok(said),
        Ok(Audit::Weak(found)) => Answer::Failed(found),
        Err(unaudited) => unaudited,
    }
}

impl Prober {
    /// Whether an auditor run from `network` against the machine's address
    /// on `on` -- the SSH auditor for `ssh`, the TLS checker for a site by
    /// its name, on 443, trusting the roots the prober has (Q-249) -- finds
    /// nothing weak, or, where not `should`, finds something. One that could
    /// not audit is neither.
    pub(super) fn audited_by(
        &self,
        (network, on): (&str, &str),
        (target, should): (&str, bool),
        doing: (Runner<'_>, Asker<'_>, Waiter<'_>),
    ) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Unasked(format!("not asked: {why}")),
        };
        let found = match (target, tls_target(target)) {
            ("ssh", _) => ssh_found(from, address, doing),
            // A site of the machine's reads no declared exception.
            (_, Some((name, port, how))) => tls_found(
                &from.namespace,
                (address, port),
                &name,
                self.roots().ok().as_deref().map(Path::new),
                (how, "strict"),
            ),
            (_, None) => Err(Answer::Unasked(format!(
                "not asked: {target:?} is no TLS server's name"
            ))),
        };
        audit_answer(
            should,
            found,
            &format!("{target} at {address} from {network}"),
        )
    }

    /// The TLS server for `name` on `port` at the machine's address on `on`,
    /// audited from `network` by the instance's root, met as what it
    /// `speaks` asks, with or without the exception the project `excepted`
    /// for the name.
    /// Without the root it is audited all the same, but for its chain.
    pub(super) fn as_an_auditor(
        &self,
        (network, on): (&str, &str),
        name: &str,
        port: u16,
        (speaks, excepted): (Speaks, bool),
    ) -> Answer {
        match self.approach(network, on) {
            Ok((from, address)) => tls_audited(
                &from.namespace,
                (address, port),
                name,
                self.instance_root().ok(),
                (
                    speaks.written(),
                    if excepted { "excepted" } else { "strict" },
                ),
            ),
            Err(why) => Answer::Unasked(format!("not asked: {why}")),
        }
    }
}

/// Where the SSH auditor asks the machine's SSH server from, on the network
/// the prober stands on: an address of its own beside the prober's, on a
/// card of its own ([`Card::Auditor`]). The firewall limits how many
/// connections one client starts (atomos-config's `openings::SSH`, keyed on
/// the sender's address), and counted with what the prober's own address
/// asks of port 22 -- its port claims, its scans, an operator's logins -- an
/// audit and the claim after it were six within two seconds from one
/// address, and the sixth was dropped, read as a port that does not answer
/// (QA, 2026-12-09). From an address of its own, an audit's connection is
/// counted apart from theirs, and the prober waits for no share of the limit
/// to be given back after it -- the firewall says nothing of that. From the
/// prober's own address ([`Seat::Own`]) it still waits, [`AUDIT_REFILL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seat {
    /// Leased by DHCP, as the prober's own address is there: from the
    /// machine, or from the machine of the project that runs the network.
    Leased,
    /// Set by the prober, on the network it runs for the machine or beside
    /// the machine's fixed address: `at`, of a network of `prefix` -- the
    /// highest address there that is free ([`layout::free`]) -- and the
    /// machine's address there the way `via` to any other.
    Set {
        at: Ipv4Addr,
        prefix: u8,
        via: Ipv4Addr,
    },
    /// The prober's own address: on a link the machine dials, or through a
    /// tunnel, no card stands beside the prober's, and on a network with no
    /// address free there is none to set -- nor where the prober stands
    /// beside a machine whose address is not fixed. An audit from there
    /// draws on the prober's own share of the limit, and the prober waits
    /// [`AUDIT_REFILL`] after it.
    Own,
}

/// Where the SSH auditor asks from on `side` ([`Seat`]).
fn seat(side: &Side) -> Seat {
    let set = |within, taken: &[Ipv4Addr], range, via| {
        layout::free(within, taken, range).map_or(Seat::Own, |at| Seat::Set {
            at,
            prefix: within.1,
            via,
        })
    };
    match (side.stand, side.network.address) {
        (Stand::Client | Stand::Leased, _) => Seat::Leased,
        (
            Stand::Server {
                own,
                target,
                prefix,
            },
            _,
        ) => set((own, prefix), &[own, target], None, target),
        (Stand::Beside { own }, Address::Static { address, prefix }) => set(
            (address, prefix),
            &[address, own],
            side.network.range,
            address,
        ),
        _ => Seat::Own,
    }
}

/// The name the SSH auditor's client asks for where it leases its address.
const AUDITOR: &str = "atomos-auditor";

/// How many new SSH connections the machine's firewall lets one client start
/// a minute, and how many at once: the rate and burst of atomos-config's
/// `openings::SSH`, which the firewall's rule says as `30/minute burst 5
/// packets`. The prober may not depend on the build's crates (CONTRIBUTING
/// §5), so the two are data of its own, `data/ssh-per-minute` and
/// `data/ssh-burst`, compiled in; atomos-cli's `ssh_limit` test holds them
/// to that limit's (§5d rule 7).
const SSH_PER_MINUTE: u32 =
    match u32::from_str_radix(include_str!("../../data/ssh-per-minute").trim_ascii(), 10) {
        Ok(number) => number,
        Err(_) => panic!("data/ssh-per-minute holds no number"),
    };
/// See [`SSH_PER_MINUTE`].
const SSH_BURST: u32 =
    match u32::from_str_radix(include_str!("../../data/ssh-burst").trim_ascii(), 10) {
        Ok(number) => number,
        Err(_) => panic!("data/ssh-burst holds no number"),
    };

/// How long the prober waits after an audit asked from its own address
/// ([`Seat::Own`]) before it asks port 22 again: until its bucket is full
/// again, and two seconds more. Its own claims are asked one after another,
/// but they all draw on its one bucket ([`Seat`]); the auditor opens one
/// connection, and the claims before it may have taken the rest.
const AUDIT_REFILL: Duration =
    Duration::from_secs((SSH_BURST * 60).div_ceil(SSH_PER_MINUTE) as u64 + 2);

/// What runs a command of the prober's within a bound: [`output_within`],
/// or a test's stand-in, which records what it was asked.
pub(super) type Asker<'a> = &'a dyn Fn(&[&str], Duration) -> Result<Ran, Unran>;

impl Prober {
    /// What the machine's SSH server says to a client from `network` at its
    /// address on `on`, by `kind`: `ssh-audited`, held where the SSH
    /// auditor finds nothing ([`ssh_found`]), its raw answer all the
    /// auditor said, by its digest; `ssh-identified`, held where its
    /// identification names the software alone ([`identification_held`]).
    /// Each is this daemon run again from the auditor's own address there
    /// ([`ssh_ran`]), by `doing`'s runner and asker.
    pub(super) fn ssh_asked(
        &self,
        kind: &str,
        (network, on): (&str, &str),
        doing: (Runner<'_>, Asker<'_>, Waiter<'_>),
    ) -> Answer {
        match self.approach(network, on) {
            Ok((from, address)) if kind == "ssh-identified" => {
                let ran = ssh_ran(from, address, "identify-ssh", doing);
                let ran = ran
                    .as_ref()
                    .map(|ran| (ran.worked, ran.printed.as_str(), ran.complained()))
                    .map_err(Clone::clone);
                identification_held(ran)
            }
            Ok((from, address)) => clean_held(ssh_found(from, address, doing)),
            Err(why) => Answer::Unasked(format!("not asked: {why}")),
        }
    }
}

/// The answer to whether the server's identification names the software
/// alone, by what `identify-ssh` did: whether it `worked`, what it
/// `printed` -- the identification where it holds, which is the raw answer,
/// and what it names beyond the software where it does not -- and what it
/// `complained` of; or the answer of a run that said nothing: not started,
/// or not ended in time.
fn identification_held(ran: Result<(bool, &str, &str), Answer>) -> Answer {
    match ran {
        Ok((true, printed, _)) => Answer::Ok(value(printed.trim())),
        Ok((false, printed, complained)) => Answer::Failed(
            [printed.trim(), complained.trim()]
                .into_iter()
                .filter(|said| !said.is_empty())
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        Err(unran) => unran,
    }
}

/// What the SSH auditor finds of the SSH server at `address`, run from
/// `side` as this daemon again (`audit-ssh`, [`ssh_ran`]): its findings, or
/// all it said where it found none -- or the answer of an audit that could
/// not be made.
fn ssh_found(
    side: &Side,
    address: Ipv4Addr,
    doing: (Runner<'_>, Asker<'_>, Waiter<'_>),
) -> Result<Audit, Answer> {
    checked_run(&ssh_ran(side, address, "audit-ssh", doing)?, SSH_AUDITOR)
}

/// This daemon run again as `verb` against port 22 at `address`, from the
/// auditor's own address on `side` ([`Seat`]), by `doing`'s asker within
/// [`PATIENCE`]: how it ended and what it said, or the answer where it said
/// nothing ([`Unran`]) or was not asked. The auditor's client is made by
/// `doing`'s runner first, as the name claims' clients are
/// ([`dhcp::client`]), its address taken, and the client taken away after
/// -- its lease given back -- whatever came of it. Asked from the prober's
/// own address instead, `doing`'s waiter then waits out [`AUDIT_REFILL`],
/// whatever came of it.
fn ssh_ran(
    side: &Side,
    address: Ipv4Addr,
    verb: &str,
    (run, ask, wait): (Runner<'_>, Asker<'_>, Waiter<'_>),
) -> Result<Ran, Answer> {
    let program = itself()
        .and_then(|path| as_argument(&path))
        .map_err(|why| Answer::from(Unran::Unstarted(why)))?;
    let address = address.to_string();
    let asked = |namespace: &str| {
        let argv = again(namespace, &program, (verb, &[&address, "22"]));
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        ask(&argv, PATIENCE).map_err(Answer::from)
    };
    let seat = seat(side);
    if seat == Seat::Own {
        let ran = asked(&side.namespace);
        wait(AUDIT_REFILL);
        return ran;
    }
    let (client, made) = dhcp::client(&side.namespace, &Card::Auditor.written(), run);
    let ran = made
        .and_then(|()| seated(&client, seat, run))
        .map_err(|why| Answer::Unasked(format!("not asked: the SSH auditor's own address: {why}")))
        .and_then(|()| asked(client.namespace()));
    if seat == Seat::Leased {
        dhcp::given_back(&side.namespace, &client, AUDITOR, run);
    } else {
        dhcp::left_nothing(&side.namespace, &client, run);
    }
    ran
}

/// `client` given its address as `seat` says: leased, asking for
/// [`AUDITOR`]; or set, with its way to any other network through the
/// machine.
fn seated(client: &dhcp::Client, seat: Seat, run: Runner<'_>) -> Result<(), String> {
    match seat {
        Seat::Leased => dhcp::leased(client, AUDITOR, run).map(drop),
        Seat::Set { at, prefix, via } => {
            let (at, via) = (format!("{at}/{prefix}"), via.to_string());
            let namespace = client.namespace();
            run(&["ip", "-n", namespace, "address", "add", &at, "dev", "wire"])
                .and_then(|_| {
                    run(&[
                        "ip", "-n", namespace, "route", "replace", "default", "via", &via, "dev",
                        "wire",
                    ])
                })
                .map(drop)
        }
        Seat::Own => Ok(()),
    }
}

/// How long the TLS checker is given for one server: a handful of
/// handshakes, each given ten seconds a step where the server keeps it
/// waiting -- well under a second where it answers.
const AUDITING: Duration = Duration::from_mins(3);

/// What the TLS checker finds of the server for `name` at `at`, asked from
/// inside `namespace` as a client meets it -- trusting `root`, the
/// instance's, where the prober holds it; met as `how` says, `page`,
/// `bare` or `nts`, and `excepted` or `strict` as the project's declared
/// exception for the name says (Q-249, D-20261227-2253-12): held where it
/// found nothing.
fn tls_audited(
    namespace: &str,
    at: (Ipv4Addr, u16),
    name: &str,
    root: Option<&Path>,
    how: (&str, &str),
) -> Answer {
    clean_held(tls_found(namespace, at, name, root, how))
}

/// What the TLS checker finds of the server for `name` at `at`, run inside
/// `namespace` as this daemon again (`audit-tls`): its findings, or all it
/// said where it found none -- or the answer of an audit that did not
/// finish.
fn tls_found(
    namespace: &str,
    (address, port): (Ipv4Addr, u16),
    name: &str,
    root: Option<&Path>,
    how: (&str, &str),
) -> Result<Audit, Answer> {
    let told = audit_tls((address, port), name, root, how);
    let [command, words @ ..] = told.each_ref().map(String::as_str);
    let program = itself()
        .and_then(|path| as_argument(&path))
        .map_err(Answer::Failed)?;
    let argv = again(namespace, &program, (command, &words));
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let ran = output_within(&argv, AUDITING)?;
    checked_run(&ran, TLS_CHECKER)
}

/// `audit-tls` and its arguments, as this daemon reads them
/// (`crate::tls::audit`): the address, the port, the name, the root to
/// trust -- `-` where none is held -- how the server is met, and whether
/// the project's declared exception for the name holds, `excepted`, or
/// not, `strict`.
fn audit_tls(
    (address, port): (Ipv4Addr, u16),
    name: &str,
    root: Option<&Path>,
    (how, excepted): (&str, &str),
) -> [String; 7] {
    [
        "audit-tls".to_owned(),
        address.to_string(),
        port.to_string(),
        name.to_owned(),
        root.map_or_else(|| "-".to_owned(), |root| root.display().to_string()),
        how.to_owned(),
        excepted.to_owned(),
    ]
}

/// What the TLS checker is called where it says nothing it should.
const TLS_CHECKER: &str = "the TLS checker";

/// What the SSH auditor is called where it says nothing it should.
const SSH_AUDITOR: &str = "the SSH auditor";

/// What the auditor `called` said in its run `ran`, as what its audit came
/// to ([`checked`]): what it printed, and what it complained of as the run
/// says it ([`Ran::complained`]) -- or, where it did not audit because its
/// connection was not made, how, as its line says it ([`Failing`]):
/// turned away, unanswered, or failed otherwise (M3.226).
fn checked_run(ran: &Ran, called: &str) -> Result<Audit, Answer> {
    if !ran.worked
        && let Some(failing) = Failing::read(ran.printed.trim())
    {
        return Err(failing.after(called).answer());
    }
    checked(&ran.printed, ran.complained(), ran.worked, called).map_err(Answer::Failed)
}

/// What the auditor `called` so said, as what its audit came to: nothing
/// weak where it `worked`, all it `printed`, by its digest, the raw answer.
/// Where it did not, each line it printed -- its findings, on its standard
/// output, `; ` between them -- unless it `complained` of anything beside
/// them, on its standard error: why it did not audit, or that it could not
/// even be run, which fails a claim either way. Where it said nothing at
/// all, that.
fn checked(printed: &str, complained: &str, worked: bool, called: &str) -> Result<Audit, String> {
    let lines = |text: &str| -> Vec<String> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    };
    if worked {
        return Ok(Audit::Clean(content(printed)));
    }
    if let Some(why) = lines(complained).into_iter().next() {
        return Err(why);
    }
    let found = lines(printed);
    if found.is_empty() {
        Err(format!("{called} found something and said nothing"))
    } else {
        Ok(Audit::Weak(found.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::Ipv4Addr;
    use std::path::Path;
    use std::time::Duration;

    use atomos_test_world::claim::Speaks;

    use super::super::dhcp::{Runner, Waiter};
    use super::super::tests::{Done, ON_LAB, beside_on_lab, on_lan, ran, standing_nowhere};
    use super::super::{Address, Prober, Stand, itself};
    use super::{
        AUDIT_REFILL, AUDITOR, Asker, Audit, PATIENCE, SSH_AUDITOR, Seat, TLS_CHECKER,
        audit_answer, audit_tls, checked, checked_run, clean_held, identification_held, seat,
        tls_target,
    };
    use crate::answer::{Answer, Ran, Unran, content, output_within, value};

    /// What a prober answers `asking` it, by a runner that records what it
    /// ran and answers as the network leases an address, and an asker that
    /// records what it was asked and within what bound, and answers
    /// `answered` -- worked or not, with what it printed and complained of,
    /// or not run: the answer, and what was done in the order it was.
    fn asked_of(
        prober: &Prober,
        answered: Result<(bool, &str, &str), &str>,
        asking: impl FnOnce(&Prober, (Runner<'_>, Asker<'_>, Waiter<'_>)) -> Answer,
    ) -> (Answer, Vec<Done>) {
        let done = RefCell::new(Vec::new());
        let run = |argv: &[&str]| {
            done.borrow_mut().push(Done::Ran(
                argv.iter().map(|word| (*word).to_owned()).collect(),
            ));
            match argv {
                [.., "link", "del", _] | ["ip", "netns", "del", _] => {
                    Err("Cannot find device".to_owned())
                }
                _ if argv.contains(&"udhcpc") => Ok("server 192.0.2.1\n".to_owned()),
                [.., "address", "show", "dev", "wire"] => Ok(
                    "5: wire    inet 192.0.2.160/24 brd 192.0.2.255 scope global wire\n".to_owned(),
                ),
                _ => Ok(String::new()),
            }
        };
        let ask = |argv: &[&str], within: Duration| {
            done.borrow_mut().push(Done::Asked(
                argv.iter().map(|word| (*word).to_owned()).collect(),
                within,
            ));
            answered.map_or_else(
                |why| Err(Unran::Unstarted(why.to_owned())),
                |(worked, printed, complained)| ran(worked, printed, complained),
            )
        };
        let wait = |pause: Duration| done.borrow_mut().push(Done::Waited(pause));
        let answer = asking(prober, (&run, &ask, &wait));
        (answer, done.into_inner())
    }

    /// [`asked_of`] a prober on `lan` ([`on_lan`]), which leases its address
    /// there.
    fn asked_with(
        answered: Result<(bool, &str, &str), &str>,
        asking: impl FnOnce(&Prober, (Runner<'_>, Asker<'_>, Waiter<'_>)) -> Answer,
    ) -> (Answer, Vec<Done>) {
        asked_of(&on_lan(), answered, asking)
    }

    /// The auditor's client beside `probe0`'s wire, by its card.
    const CARD: &str = "ask020000001601";

    /// The auditor's namespace.
    const SEATED: &str = "probe0-ask020000001601";

    /// Each `ip` command of `lines`, as run.
    fn ran_lines(lines: &[String]) -> Vec<Done> {
        lines
            .iter()
            .map(|line| Done::Ran(line.split(' ').map(str::to_owned).collect()))
            .collect()
    }

    /// What the prober runs to make the auditor's client beside `probe0`'s
    /// wire, after whatever a run before left of it is taken away.
    fn made() -> Vec<Done> {
        ran_lines(&[
            format!("ip -n {SEATED} link del wire"),
            format!("ip netns del {SEATED}"),
            format!("ip -n probe0 link del {CARD}"),
            format!("ip netns add {SEATED}"),
            format!(
                "ip -n probe0 link add link wire name {CARD} address 02:00:00:00:16:01 type \
                 macvlan mode bridge"
            ),
            format!("ip -n probe0 link set {CARD} netns {SEATED}"),
            format!("ip -n {SEATED} link set {CARD} name wire"),
            format!("ip -n {SEATED} link set wire up"),
        ])
    }

    /// What the auditor's client is taken away by, its card and its
    /// namespace.
    fn taken_away() -> Vec<Done> {
        ran_lines(&[
            format!("ip -n {SEATED} link del wire"),
            format!("ip netns del {SEATED}"),
            format!("ip -n probe0 link del {CARD}"),
        ])
    }

    /// The DHCP client's exchange of the auditor's, given back where
    /// `given_back`.
    fn exchanged(given_back: bool) -> Done {
        let back = if given_back { " -R" } else { "" };
        let mut words: Vec<String> = format!(
            "ip netns exec {SEATED} busybox udhcpc -i wire -n -q -f -a450 -A 10{back} -t 3 -T 2 \
             -x hostname:{AUDITOR} -s {}/bound",
            super::super::RUN
        )
        .split(' ')
        .map(str::to_owned)
        .collect();
        words.retain(|word| !word.is_empty());
        Done::Ran(words)
    }

    /// This daemon run again as `verb` from `namespace` against port 22 at
    /// the machine's address on `lan`, within [`PATIENCE`].
    fn audited_from(namespace: &str, verb: &str) -> Done {
        let program = itself()
            .expect("where this test runs from")
            .display()
            .to_string();
        Done::Asked(
            [
                "ip",
                "netns",
                "exec",
                namespace,
                &program,
                verb,
                "192.0.2.1",
                "22",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            PATIENCE,
        )
    }

    /// What a prober on `lan` is to do for an SSH claim asked by `verb`: make
    /// the auditor's client beside its wire, lease it an address, run this
    /// daemon again as `verb` from the client's namespace against port 22
    /// at the machine's address, within [`PATIENCE`], and give the lease
    /// back and take the client away after -- and wait for nothing.
    fn ssh_done(verb: &str) -> Vec<Done> {
        let mut done = made();
        done.push(exchanged(false));
        done.extend(ran_lines(&[format!(
            "ip -n {SEATED} -4 -o address show dev wire"
        )]));
        done.push(audited_from(SEATED, verb));
        done.push(exchanged(true));
        done.extend(taken_away());
        done
    }

    /// Verifies: REQ-IMAGE-363, roadmap M4.182, REQ-TEST-849. Requirement:
    /// the SSH server is identified and audited by this daemon run again
    /// from the auditor's own client against port 22 at the machine's
    /// address, within one probe's time, the client's lease given back and
    /// the client taken away after whatever came of it, and nothing waited
    /// for. Technique: equivalence partitions of what the run did --
    /// worked, found or complained, could not be run -- each by a runner and
    /// an asker that record what they were asked. Oracle: every command
    /// whole, [`PATIENCE`], and the answer [`identification_held`] and
    /// [`clean_held`] make of it.
    #[test]
    fn the_ssh_server_is_asked_by_this_daemon_again_from_an_address_of_its_own_in_every_outcome() {
        let unheard = "192.0.2.1:22: the connection ended before its first packet";
        let identified = [
            (
                Ok((true, "SSH-2.0-OpenSSH_10.0p2\n", "")),
                Answer::Ok(value("SSH-2.0-OpenSSH_10.0p2")),
            ),
            (
                Ok((
                    false,
                    "SSH-2.0-OpenSSH_10.0p2 Debian-7: it names Debian\n",
                    "",
                )),
                Answer::Failed("SSH-2.0-OpenSSH_10.0p2 Debian-7: it names Debian".to_owned()),
            ),
            (
                Ok((
                    false,
                    "",
                    "identify-ssh: 192.0.2.1:22: the connection ended before its first packet\n",
                )),
                Answer::Failed(format!("identify-ssh: {unheard}")),
            ),
            (
                Err("ip could not be started"),
                Answer::Failed("ip could not be started".to_owned()),
            ),
        ];
        for (answered, said) in identified {
            let (answer, done) = asked_with(answered, |prober, doing| {
                prober.ssh_asked("ssh-identified", ("lan", "lan"), doing)
            });
            assert_eq!((answer, done), (said, ssh_done("identify-ssh")));
        }
        let audited = [
            (
                Ok((true, "nothing weak\n", "")),
                Answer::Ok(content("nothing weak\n")),
            ),
            (
                Ok((false, "(kex) curve25519-sha256: outside the cut\n", "")),
                Answer::Failed("(kex) curve25519-sha256: outside the cut".to_owned()),
            ),
            (
                Ok((
                    false,
                    "",
                    "audit-ssh: 192.0.2.1:22: the connection ended before its first packet\n",
                )),
                Answer::Failed(format!("audit-ssh: {unheard}")),
            ),
            (
                Err("ip could not be started"),
                Answer::Failed("ip could not be started".to_owned()),
            ),
        ];
        for (answered, said) in audited {
            let (answer, done) = asked_with(answered, |prober, doing| {
                prober.ssh_asked("ssh-audited", ("lan", "lan"), doing)
            });
            assert_eq!((answer, done), (said.clone(), ssh_done("audit-ssh")));
            // The same audit, as an `audited` claim that it holds.
            let (answer, done) = asked_with(answered, |prober, doing| {
                prober.audited_by(("lan", "lan"), ("ssh", true), doing)
            });
            assert_eq!((answer, done), (said, ssh_done("audit-ssh")));
        }
    }

    /// Verifies: REQ-TEST-849. Requirement: an `audited` claim of the SSH
    /// server that it finds something holds by what it found and fails
    /// where it found nothing. Technique: equivalence partitions of the
    /// audit's findings, by a recording asker. Oracle: [`audit_answer`].
    #[test]
    fn an_ssh_audit_that_should_find_something_holds_by_its_findings() {
        let (answer, done) = asked_with(
            Ok((false, "(kex) curve25519-sha256: outside the cut\n", "")),
            |prober, doing| prober.audited_by(("lan", "lan"), ("ssh", false), doing),
        );
        assert_eq!(
            (answer, done),
            (
                Answer::Ok(content("(kex) curve25519-sha256: outside the cut")),
                ssh_done("audit-ssh")
            )
        );
        let (answer, done) = asked_with(Ok((true, "nothing weak\n", "")), |prober, doing| {
            prober.audited_by(("lan", "lan"), ("ssh", false), doing)
        });
        assert_eq!(
            (answer, done),
            (
                Answer::Failed("the audit of ssh at 192.0.2.1 from lan found nothing".to_owned()),
                ssh_done("audit-ssh")
            )
        );
    }

    /// Requirement: an SSH claim the prober cannot approach is not asked:
    /// nothing run, no pause. Technique: error guessing, a network the
    /// prober has no wire on. Oracle: not asked, saying why, and nothing
    /// done.
    #[test]
    fn an_ssh_claim_on_a_network_without_a_wire_runs_nothing_and_waits_for_nothing() {
        for kind in ["ssh-identified", "ssh-audited"] {
            let (answer, done) = asked_with(Err("never asked"), |prober, doing| {
                prober.ssh_asked(kind, ("wan", "wan"), doing)
            });
            assert_eq!(
                (answer, done),
                (
                    Answer::Unasked("not asked: no wire is on wan".to_owned()),
                    Vec::new()
                ),
                "{kind}"
            );
        }
    }

    /// Verifies: REQ-IMAGE-363, M0.268 (a passing claim keeps its
    /// evidence). Technique: equivalence partitions of what `identify-ssh`
    /// did -- held, found something, could not hear the server, could not
    /// be run. Oracle: docs/boot/testd.md (`ssh-identified`) -- a held
    /// answer carries the identification; a failed one what was found or
    /// why nothing was.
    #[test]
    fn an_identification_of_the_software_alone_holds_with_it_and_anything_else_fails_saying_it() {
        assert_eq!(
            identification_held(Ok((true, "SSH-2.0-OpenSSH_10.0p2\n", ""))),
            Answer::Ok(value("SSH-2.0-OpenSSH_10.0p2"))
        );
        assert_eq!(
            identification_held(Ok((
                false,
                "SSH-2.0-OpenSSH_10.0p2 Debian-7: it names Debian\n\
                 SSH-2.0-OpenSSH_10.0p2 Debian-7: it names a package's revision\n",
                ""
            ))),
            Answer::Failed(
                "SSH-2.0-OpenSSH_10.0p2 Debian-7: it names Debian\n\
                 SSH-2.0-OpenSSH_10.0p2 Debian-7: it names a package's revision"
                    .to_owned()
            )
        );
        assert_eq!(
            identification_held(Ok((
                false,
                "",
                "identify-ssh: 10.0.0.1:22: the connection ended before its first packet\n"
            ))),
            Answer::Failed(
                "identify-ssh: 10.0.0.1:22: the connection ended before its first packet"
                    .to_owned()
            )
        );
        assert_eq!(
            identification_held(Err(Answer::Failed(
                "ip could not be run: No such file".to_owned()
            ))),
            Answer::Failed("ip could not be run: No such file".to_owned())
        );
    }

    /// Verifies: M0.268 (a passing claim keeps its evidence), `tls-audited`
    /// (Q-249). Technique: equivalence partitions of what the TLS checker
    /// came to -- nothing weak, something, no audit. Oracle:
    /// docs/boot/testd.md ("What it says") -- a held audit carries all the
    /// checker said, by its digest; a failed one its findings or why it did
    /// not finish.
    #[test]
    fn a_tls_audit_that_finds_nothing_holds_with_all_the_checker_said() {
        let said = content("gw.example.org:443 met as a page: nothing weak\n");
        assert_eq!(clean_held(Ok(Audit::Clean(said.clone()))), Answer::Ok(said));
        assert_eq!(
            clean_held(Ok(Audit::Weak("TLS 1.2 is agreed".to_owned()))),
            Answer::Failed("TLS 1.2 is agreed".to_owned())
        );
        assert_eq!(
            clean_held(Err(Answer::Failed(
                "audit-tls: 10.0.0.1:x is no address and port".to_owned()
            ))),
            Answer::Failed("audit-tls: 10.0.0.1:x is no address and port".to_owned())
        );
    }

    /// Requirement: M3.226 -- an audit the prober cannot make is not
    /// asked, and says why: no outcome of the machine's. Technique: a
    /// prober on no wire. Oracle: the prober's "not asked"
    /// (docs/boot/testd.md, `outcome=`).
    #[test]
    fn an_audit_the_prober_cannot_make_is_not_asked() {
        let prober = crate::probe::tests::standing_nowhere();
        let never = |_: &[&str], _: Duration| -> Result<Ran, Unran> {
            panic!("an audit not asked runs nothing")
        };
        let unwaited = |_: Duration| panic!("an audit not asked waits for nothing");
        let unrun =
            |_: &[&str]| -> Result<String, String> { panic!("an audit not asked makes nothing") };
        for answer in [
            prober.audited_by(("lan", "lan"), ("ssh", true), (&unrun, &never, &unwaited)),
            prober.as_an_auditor(("lan", "lan"), "shop.example", 443, (Speaks::Dot, false)),
        ] {
            assert!(
                matches!(&answer, Answer::Unasked(why) if why.starts_with("not asked: ")),
                "{answer:?}"
            );
        }
    }

    /// A side of the prober's on `lan`, standing as `stand` on a network of
    /// `address`, handing out of `range`.
    fn side(
        stand: Stand,
        address: Address,
        range: Option<(Ipv4Addr, Ipv4Addr)>,
    ) -> super::super::Side {
        let mut side = on_lan().sides.remove(0);
        side.stand = stand;
        side.network.address = address;
        side.network.range = range;
        side
    }

    /// Verifies: REQ-TEST-849. Requirement: the SSH auditor asks from an
    /// address of its own wherever a card of its own can stand beside the
    /// prober's -- leased where the prober leases its own, set where the
    /// prober runs the network or stands beside the machine's fixed
    /// address -- and from the prober's own where none can. Technique:
    /// equivalence partitions of the prober's stands, and boundary: a
    /// network with one address free, and none. Oracle: [`Seat`]'s
    /// description and [`super::super::layout::free`]'s.
    #[test]
    fn the_ssh_auditor_stands_on_an_address_of_its_own_wherever_one_is_free() {
        let at = |text: &str| text.parse::<Ipv4Addr>().expect("an address");
        assert_eq!(
            seat(&side(Stand::Client, Address::Dhcp, None)),
            Seat::Leased
        );
        assert_eq!(
            seat(&side(Stand::Leased, Address::Dhcp, None)),
            Seat::Leased
        );
        // The network the prober runs: the highest address free, neither
        // the prober's nor the machine's, the machine the way on.
        let served = |own, target, prefix| Stand::Server {
            own: at(own),
            target: at(target),
            prefix,
        };
        assert_eq!(
            seat(&side(
                served("10.100.0.1", "10.100.0.10", 24),
                Address::Dhcp,
                None
            )),
            Seat::Set {
                at: at("10.100.0.254"),
                prefix: 24,
                via: at("10.100.0.10"),
            }
        );
        assert_eq!(
            seat(&side(
                served("10.100.0.254", "10.100.0.253", 24),
                Address::Dhcp,
                None
            )),
            Seat::Set {
                at: at("10.100.0.252"),
                prefix: 24,
                via: at("10.100.0.253"),
            }
        );
        // Two hosts, both taken; and a /31, none.
        assert_eq!(
            seat(&side(
                served("10.100.0.1", "10.100.0.2", 30),
                Address::Dhcp,
                None
            )),
            Seat::Own
        );
        assert_eq!(
            seat(&side(
                served("10.100.0.0", "10.100.0.1", 31),
                Address::Dhcp,
                None
            )),
            Seat::Own
        );
        // Beside the machine's fixed address: neither it, the prober's,
        // nor one the network hands out.
        let fixed = Address::Static {
            address: at("192.0.2.1"),
            prefix: 24,
        };
        assert_eq!(
            seat(&side(
                Stand::Beside {
                    own: at("192.0.2.254")
                },
                fixed,
                Some((at("192.0.2.200"), at("192.0.2.253")))
            )),
            Seat::Set {
                at: at("192.0.2.199"),
                prefix: 24,
                via: at("192.0.2.1"),
            }
        );
        // A dialled link, a tunnel: the prober's own.
        let beyond = Stand::Beyond {
            own: at("198.51.100.1"),
            target: at("198.51.100.2"),
        };
        for stand in [beyond, Stand::Peer] {
            assert_eq!(
                seat(&side(stand, Address::Dhcp, None)),
                Seat::Own,
                "{stand:?}"
            );
        }
    }

    /// Verifies: REQ-TEST-849. Requirement: where the prober runs the
    /// network, the auditor's client is given the address its seat names,
    /// and the machine as its way on, and taken away after; where no card
    /// stands beside the prober's, the auditor asks from the prober's own
    /// namespace, makes nothing, and waits out [`AUDIT_REFILL`] after -- the
    /// one seat that waits; where its client cannot be made, the
    /// claim is not asked, says why, and the client is taken away all the
    /// same. Technique: equivalence partitions of the seat, and fault
    /// injection: a card refused. Oracle: every command whole, and the
    /// answer.
    #[test]
    fn the_auditor_s_address_is_set_where_the_prober_runs_the_network_and_its_own_elsewhere() {
        let prober = |stand| {
            let mut prober = on_lan();
            prober.sides[0].stand = stand;
            prober
        };
        let served = prober(Stand::Server {
            own: "10.100.0.1".parse().expect("an address"),
            target: "10.100.0.10".parse().expect("an address"),
            prefix: 24,
        });
        let (answer, done) = asked_of(
            &served,
            Ok((true, "SSH-2.0-OpenSSH_10.0p2\n", "")),
            |prober, doing| prober.ssh_asked("ssh-identified", ("lan", "lan"), doing),
        );
        assert_eq!(answer, Answer::Ok(value("SSH-2.0-OpenSSH_10.0p2")));
        let mut set = made();
        set.extend(ran_lines(&[
            format!("ip -n {SEATED} address add 10.100.0.254/24 dev wire"),
            format!("ip -n {SEATED} route replace default via 10.100.0.10 dev wire"),
        ]));
        set.push(audited_from(SEATED, "identify-ssh"));
        set.extend(taken_away());
        assert_eq!(done, set);
        // Through a tunnel: from the prober's own namespace, nothing made.
        let (answer, done) = asked_of(
            &prober(Stand::Peer),
            Ok((true, "nothing weak\n", "")),
            |prober, doing| prober.ssh_asked("ssh-audited", ("lan", "lan"), doing),
        );
        assert_eq!(answer, Answer::Ok(content("nothing weak\n")));
        assert_eq!(
            done,
            [
                audited_from("probe0", "audit-ssh"),
                Done::Waited(AUDIT_REFILL)
            ]
        );
        // A card the kernel refuses: not asked, and taken away.
        let refusing = RefCell::new(Vec::new());
        let run = |argv: &[&str]| {
            refusing.borrow_mut().push(Done::Ran(
                argv.iter().map(|word| (*word).to_owned()).collect(),
            ));
            if argv.contains(&"macvlan") {
                Err("RTNETLINK answers: File exists".to_owned())
            } else {
                Ok(String::new())
            }
        };
        let ask = |_: &[&str], _: Duration| -> Result<Ran, Unran> {
            panic!("nothing is asked without the auditor's address")
        };
        assert_eq!(
            on_lan().ssh_asked(
                "ssh-audited",
                ("lan", "lan"),
                (&run, &ask, &|_| panic!("nothing is waited for"))
            ),
            Answer::Unasked(
                "not asked: the SSH auditor's own address: RTNETLINK answers: File exists"
                    .to_owned()
            )
        );
        let refused = refusing.into_inner();
        assert_eq!(
            refused[refused.len() - 4..refused.len() - 3],
            [exchanged(true)]
        );
        assert_eq!(refused[refused.len() - 3..], taken_away());
    }

    /// Verifies: REQ-TEST-849. Technique: boundary. Oracle: specification.
    #[test]
    fn an_audit_from_the_prober_s_own_address_waits_until_the_connections_it_took_are_given_back() {
        // One audit opens one connection, counted against a server; the
        // firewall gives one back every 60 / SSH_PER_MINUTE seconds. The
        // wait must outlast giving back the burst whole, whatever the
        // client's claims before the audit took of it.
        const AUDIT_CONNECTIONS: u32 = 1;
        const BACK_EVERY: u32 = 60 / super::SSH_PER_MINUTE;
        const {
            assert!(
                AUDIT_CONNECTIONS < super::SSH_BURST,
                "an audit fits the burst"
            );
        };
        const {
            assert!(
                super::AUDIT_REFILL.as_secs() > (super::SSH_BURST * BACK_EVERY) as u64,
                "the wait outlasts giving back the burst"
            );
        };
    }

    #[test]
    fn an_audited_tls_server_is_met_as_its_port_says() {
        for (target, name, port, how) in [
            ("gw.example.org", "gw.example.org", 443, "page"),
            ("GW.example.org.:", "gw.example.org", 443, "page"),
            ("gw.example.org:4460", "gw.example.org", 4460, "nts"),
            ("gw.example.org:853", "gw.example.org", 853, "dot"),
            ("db.example.org:5432", "db.example.org", 5432, "bare"),
            ("gw.example.org:8443", "gw.example.org", 8443, "bare"),
            ("192.0.2.7:8443", "192.0.2.7", 8443, "bare"),
        ] {
            assert_eq!(
                tls_target(target),
                Some((name.to_owned(), port, how)),
                "{target}"
            );
        }
        for none in [
            "gw.example.org:0",
            "gw.example.org:ntske",
            "gw.example.org:70000",
            "",
            "user@gw.example.org",
            // An IPv6 literal, read as one whatever its port: no name.
            "[2001:db8::1]:8443",
            "2001:db8::1",
        ] {
            assert_eq!(tls_target(none), None, "{none}");
        }
    }

    #[test]
    fn an_audit_holds_where_it_finds_what_it_should_and_fails_where_it_cannot_audit() {
        let asked = "gw:4460 at 10.0.0.1 from office";
        let weak = || Ok(Audit::Weak("TLS 1.2 is agreed".to_owned()));
        // What the auditor said where it found nothing is the raw answer
        // as it came.
        let printed = content("gw.example.org:443 met as a page: nothing weak\n");
        let clean = || Ok(Audit::Clean(printed.clone()));
        assert_eq!(
            audit_answer(true, clean(), asked),
            Answer::Ok(printed.clone())
        );
        assert_eq!(
            audit_answer(false, weak(), asked),
            Answer::Ok(content("TLS 1.2 is agreed"))
        );
        assert_eq!(
            audit_answer(true, weak(), asked),
            Answer::Failed("TLS 1.2 is agreed".to_owned())
        );
        assert_eq!(
            audit_answer(false, clean(), asked),
            Answer::Failed(format!("the audit of {asked} found nothing"))
        );
        for should in [true, false] {
            assert_eq!(
                audit_answer(
                    should,
                    Err(Answer::Unasked("not asked: no route".to_owned())),
                    asked
                ),
                Answer::Unasked("not asked: no route".to_owned())
            );
            // An audit the server turned away, or never answered, is the
            // claim's answer as it came.
            assert_eq!(
                audit_answer(should, Err(Answer::Refused("reset".to_owned())), asked),
                Answer::Refused("reset".to_owned())
            );
            assert_eq!(
                audit_answer(should, Err(Answer::Silent("timed out".to_owned())), asked),
                Answer::Silent("timed out".to_owned())
            );
        }
    }

    #[test]
    fn an_audit_that_met_no_server_is_refused_or_unanswered_as_its_line_says() {
        // Technique: partition -- each outcome an auditor's line says where
        // its connection was not made, and a run that failed with no such
        // line. Oracle: the outcome rules (M3.226) and the line
        // (`Failing::written`): turned away is a refusal, nothing within
        // its time no answer.
        let ran = |line: &str| {
            output_within(&["sh", "-c", &format!("echo '{line}'; exit 1")], PATIENCE)
                .expect("it ran")
        };
        let why = "10.0.0.1:443: Connection refused (os error 111)";
        assert_eq!(
            checked_run(&ran(&format!("refused: {why}")), TLS_CHECKER),
            Err(Answer::Refused(format!("{TLS_CHECKER}: {why}")))
        );
        assert_eq!(
            checked_run(&ran("silent: 10.0.0.1:22: timed out"), SSH_AUDITOR),
            Err(Answer::Silent(format!(
                "{SSH_AUDITOR}: 10.0.0.1:22: timed out"
            )))
        );
        // A line that is no outcome's is a finding, as before.
        assert_eq!(
            checked_run(&ran("TLS 1.2 is agreed"), TLS_CHECKER),
            Ok(Audit::Weak("TLS 1.2 is agreed".to_owned()))
        );
    }

    /// Verifies: REQ-TEST-849. Technique: decision-table, fault-injection. Oracle: specification.
    #[test]
    fn what_an_auditor_prints_is_a_finding_a_line_unless_it_complained() {
        // Where it passed, all it printed is the raw answer, by its digest.
        for called in [TLS_CHECKER, SSH_AUDITOR] {
            assert_eq!(checked("", "", true, called), Ok(Audit::Clean(content(""))));
        }
        assert_eq!(
            checked(
                "gw.example.org:443 met as a page: nothing weak\n",
                "",
                true,
                TLS_CHECKER
            ),
            Ok(Audit::Clean(content(
                "gw.example.org:443 met as a page: nothing weak\n"
            )))
        );
        let printed = "TLS 1.2 is agreed\n\nthe group ffdhe2048 is agreed\n";
        assert_eq!(
            checked(printed, "", false, TLS_CHECKER),
            Ok(Audit::Weak(
                "TLS 1.2 is agreed; the group ffdhe2048 is agreed".to_owned()
            ))
        );
        let printed = "(kex) curve25519-sha256: outside the cut, mlkem768x25519-sha256\n";
        assert_eq!(
            checked(printed, "", false, SSH_AUDITOR),
            Ok(Audit::Weak(
                "(kex) curve25519-sha256: outside the cut, mlkem768x25519-sha256".to_owned()
            ))
        );
        assert_eq!(
            checked("", "", false, TLS_CHECKER),
            Err("the TLS checker found something and said nothing".to_owned())
        );
        assert_eq!(
            checked("", "\n", false, SSH_AUDITOR),
            Err("the SSH auditor found something and said nothing".to_owned())
        );
        // Why it did not audit, on its standard error.
        assert_eq!(
            checked(
                "",
                "audit-ssh: 10.0.0.1:22: the connection ended before its first packet\n",
                false,
                SSH_AUDITOR
            ),
            Err("audit-ssh: 10.0.0.1:22: the connection ended before its first packet".to_owned())
        );
        // A program that could not be run, or that broke off after a
        // finding, did not audit: no claim holds by it.
        assert_eq!(
            checked(
                "",
                "exec of \"/usr/bin/atomos-testd\" failed: No such file or directory\n",
                false,
                SSH_AUDITOR
            ),
            Err("exec of \"/usr/bin/atomos-testd\" failed: No such file or directory".to_owned())
        );
        let printed = "TLS 1.2 is agreed\n";
        assert_eq!(
            checked(
                printed,
                "thread 'main' panicked at src/tls.rs:1:1\n",
                false,
                TLS_CHECKER
            ),
            Err("thread 'main' panicked at src/tls.rs:1:1".to_owned())
        );
    }

    /// Verifies: REQ-TEST-849. Technique: partition. Oracle: observation.
    #[test]
    fn a_run_is_judged_by_what_it_printed_apart_from_what_it_complained_of() {
        let ran = |argv: &[&str]| output_within(argv, crate::answer::PATIENCE).expect("it ran");
        // It passed: nothing is found, whatever it printed, which is its
        // raw answer.
        assert_eq!(
            checked_run(&ran(&["ls", "-d", "/"]), SSH_AUDITOR),
            Ok(Audit::Clean(content("/\n")))
        );
        // It failed and printed alone: what it printed is the finding.
        assert_eq!(
            checked_run(&ran(&["grep", "-c", "x", "/dev/null"]), SSH_AUDITOR),
            Ok(Audit::Weak("0".to_owned()))
        );
        // It printed and complained: the complaint, never a finding --
        // failed, as it exited neither turned away nor unanswered.
        let Err(Answer::Failed(why)) =
            checked_run(&ran(&["ls", "-d", "/", "/atomos-nowhere"]), TLS_CHECKER)
        else {
            panic!("it complained");
        };
        assert!(
            why.starts_with("ls: ") && why.contains("/atomos-nowhere"),
            "{why}"
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition (each auditor, a root
    /// trusted and none, the classical key agreement excepted and not).
    /// Oracle: specification (the daemon's tree reads
    /// each as the auditor meant).
    #[test]
    fn each_auditor_is_started_as_the_daemon_s_tree_reads_it() {
        for (command, words) in [
            ("audit-ssh", &["10.0.0.1", "22"][..]),
            ("identify-ssh", &["10.0.0.1", "22"][..]),
            (
                "audit-tls",
                &["10.0.0.1", "443", "site.test", "-", "page", "strict"],
            ),
            (
                "audit-tls",
                &["10.0.0.1", "4460", "time.test", "/r.pem", "nts", "excepted"],
            ),
        ] {
            let argv = crate::probe::again("probe0", "/testd", (command, words));
            assert_eq!(crate::program::tests::reached(&argv, "/testd"), [command]);
        }
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Q-249, an audit is asked from a network the prober stands on, of an SSH server or a TLS
    /// server by its name.
    ///
    /// The cases: no wire on the network, a target that is neither.
    ///
    /// Decided by: the claim is not asked, and says why.
    #[test]
    fn an_audit_that_cannot_be_asked_says_why_whatever_it_should_find() {
        // Nothing run and nothing waited for: an audit not asked.
        let ask = |argv: &[&str], _: Duration| -> Result<Ran, Unran> {
            panic!("{argv:?} is run for an audit not asked")
        };
        let wait = |_: Duration| panic!("an audit not asked is waited for");
        let run = |argv: &[&str]| -> Result<String, String> {
            panic!("{argv:?} is made for an audit not asked")
        };
        for should in [true, false] {
            assert_eq!(
                standing_nowhere().audited_by(("lab", "lab"), ("ssh", should), (&run, &ask, &wait)),
                Answer::Unasked("not asked: no wire is on lab".to_owned())
            );
            assert_eq!(
                beside_on_lab().audited_by(
                    ("lab", "lab"),
                    ("gw.example.org:0", should),
                    (&run, &ask, &wait)
                ),
                Answer::Unasked(
                    "not asked: \"gw.example.org:0\" is no TLS server's name".to_owned()
                )
            );
        }
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Q-249, the TLS checker trusts the instance's root where the prober holds it, and audits
    /// without one otherwise.
    ///
    /// The cases: a root, none.
    ///
    /// Decided by: what `audit-tls` reads (src/tls.rs, `audit`): address, port, name, root or
    /// `-`, how the server is met, and whether the name's declared exception holds.
    #[test]
    fn the_tls_checker_is_told_the_root_it_trusts_or_none() {
        let at = (ON_LAB, 4460);
        assert_eq!(
            audit_tls(at, "gw.example.org", None, ("nts", "strict")),
            [
                "audit-tls",
                "10.9.0.20",
                "4460",
                "gw.example.org",
                "-",
                "nts",
                "strict"
            ]
            .map(str::to_owned)
        );
        assert_eq!(
            audit_tls(
                at,
                "gw.example.org",
                Some(Path::new("/run/atomos-probe/root.pem")),
                ("page", "excepted")
            ),
            [
                "audit-tls",
                "10.9.0.20",
                "4460",
                "gw.example.org",
                "/run/atomos-probe/root.pem",
                "page",
                "excepted"
            ]
            .map(str::to_owned)
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The operator's own tests (Q-186): each a claim, `tests:<name>`, which the
//! image carries beside the ones its configuration implies and its daemon
//! asks once, never again until it holds -- a test that holds only on its
//! third try is a test that failed twice.
//!
//! Each kind is a check the daemon or the prober asks already; `not` turns
//! it round. A command runs as the test writes it, with no shell between:
//! where it is turned round or limited in time, `sh` and `timeout` run it,
//! its words handed to them as arguments and never read as a line. A kind
//! asked from outside is the prober's, from the network its `from` names --
//! asked, like every other test, once: on the prober's line, after the
//! machine's own daemon has answered, which is when the machine has come up
//! (docs/boot/testd.md).

use super::{
    BROKEN_DNSMASQ, Breaker, CertFrom, Check, Expectation, Level, NameFrom, Origin, PageFrom,
    PathKind, Why,
};
use crate::schema::tests::{Kind, Test};
use crate::schema::{Config, Spanned, firewall::parse_port};

/// Why a command's test has no breaker: the operator's, which says what is
/// asked of the machine and not how to make it untrue.
const AN_OPERATORS_COMMAND: &str = "an operator's test of a command: it says what is asked, and \
                                    nothing says how to make that untrue";

/// Every test of the block, a claim each.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    config
        .tests
        .iter()
        .filter_map(|test| claimed(config, test))
        .collect()
}

/// A claim as a kind makes it: the field it is written under and its line,
/// how much it proves, what is asked, and how it is broken.
type Made = (&'static str, u64, Level, Check, Breaker);

/// One test's claim, for a test with its one kind -- which the check holds
/// every test to.
fn claimed(config: &Config, test: &Test) -> Option<Expectation> {
    let not = test.negated();
    let kind = test.kind()?;
    let (field, line, level, check, breaker) = if kind.from_outside().is_some() {
        from_outside(config, test, kind, not)?
    } else {
        of_itself(test, kind, not)?
    };
    Some(Expectation {
        breaker,
        id: format!("tests:{}", test.name.value),
        level,
        origin: Origin::declared(field, line),
        check,
    })
}

/// The claim of a kind the machine answers of itself.
#[allow(clippy::too_many_lines)] // one arm per kind, exhaustive: a kind added and not claimed here is a compile error
fn of_itself(test: &Test, kind: Kind<'_>, not: bool) -> Option<Made> {
    Some(match kind {
        Kind::Command(argv) => (
            "tests.command",
            argv.defined.line(),
            Level::Three,
            command(&argv.value, test.timeout_seconds(), not),
            Breaker::Unbreakable(Why::Operators, AN_OPERATORS_COMMAND),
        ),
        Kind::File(file, contains) => {
            let contains = contains.map(|needle| needle.value.as_str());
            (
                "tests.file",
                file.defined.line(),
                Level::One,
                a_file(&file.value, contains, not),
                file_breaker(&test.name.value, &file.value, contains, not),
            )
        }
        Kind::Directory(directory) => (
            "tests.directory",
            directory.defined.line(),
            Level::One,
            a_directory(&directory.value, not),
            if not {
                Breaker::Commands {
                    breaks: format!("mkdir {}", super::quoted(&directory.value)),
                    mends: format!("rmdir {}", super::quoted(&directory.value)),
                }
            } else {
                Breaker::OfItsKind
            },
        ),
        Kind::Mount(mount) => (
            "tests.mount",
            mount.defined.line(),
            Level::Three,
            turned(&["findmnt", "--mountpoint", &mount.value], not),
            mounted(&mount.value, not),
        ),
        Kind::Unit(unit) => (
            "tests.unit",
            unit.defined.line(),
            Level::Three,
            active(&unit.value, not),
            started_otherwise(&unit.value, not),
        ),
        Kind::Process(process) => (
            "tests.process",
            process.defined.line(),
            Level::Three,
            running(&process.value, not),
            Breaker::Unbreakable(
                Why::Operators,
                "a process of the operator's, which nothing here knows how to stop and start",
            ),
        ),
        Kind::Sysctl(key, value) => (
            "tests.sysctl",
            key.defined.line(),
            Level::Three,
            set_to(&key.value, value.map(|value| value.value.as_str()), not),
            Breaker::Unbreakable(
                Why::Operators,
                "a kernel setting of the operator's, whose other values nothing here can say \
                 are harmless",
            ),
        ),
        Kind::Kernel(module) => (
            "tests.kernel",
            module.defined.line(),
            Level::Three,
            loaded(&module.value, not),
            Breaker::Unbreakable(
                Why::Operators,
                "a module of the operator's, which may be built into the kernel and so not \
                 taken out",
            ),
        ),
        Kind::User(account) => (
            "tests.user",
            account.defined.line(),
            Level::Two,
            turned(&["getent", "passwd", &account.value], not),
            Breaker::Unbreakable(
                Why::Operators,
                "an account of the operator's, which a service may be running as",
            ),
        ),
        Kind::Group(group) => (
            "tests.group",
            group.defined.line(),
            Level::Two,
            turned(&["getent", "group", &group.value], not),
            Breaker::Unbreakable(
                Why::Operators,
                "a group of the operator's, which an account may be in",
            ),
        ),
        Kind::Package(package, version) => (
            "tests.package",
            package.defined.line(),
            Level::Two,
            scripted(
                "v=$(dpkg-query -W -f='${db:Status-Status} ${Version}' \"$0\" 2>/dev/null) && \
                 case \"$v\" in \"installed $1\"*) exit 0 ;; esac; exit 1",
                &[
                    &package.value,
                    version.map_or("", |version| version.value.as_str()),
                ],
                not,
            ),
            Breaker::Unbreakable(
                Why::Operators,
                "a package of Debian's, which taken out takes what depends on it with it",
            ),
        ),
        Kind::Link(link, target) => (
            "tests.link",
            link.defined.line(),
            Level::One,
            scripted(
                "test \"$(readlink -- \"$0\")\" = \"$1\"",
                &[&link.value, &target?.value],
                not,
            ),
            if not {
                Breaker::Unbreakable(
                    Why::TurnedRound,
                    "a link that is not to be there, which nothing here knows where to point",
                )
            } else {
                let (link, aside) = (
                    super::quoted(&link.value),
                    super::quoted(&format!("{}.atomos-broken", link.value)),
                );
                Breaker::Commands {
                    breaks: format!("mv -T -- {link} {aside}"),
                    mends: format!("mv -T -- {aside} {link}"),
                }
            },
        ),
        Kind::Listening(port) => (
            "tests.listening",
            port.defined.line(),
            Level::Three,
            listening(&port.value, not)?,
            Breaker::Unbreakable(
                Why::Operators,
                "a port of the operator's, which nothing here knows what stops listening on",
            ),
        ),
        Kind::Memory(size) => (
            "tests.memory",
            size.defined.line(),
            Level::Three,
            scripted(
                "awk -v want=\"$0\" '/^MemAvailable:/ { exit !($2 >= want) }' /proc/meminfo",
                &[&(size.value.bytes() / 1024).to_string()],
                not,
            ),
            Breaker::Unbreakable(
                Why::Operators,
                "the machine's memory, which nothing here takes away without taking what runs",
            ),
        ),
        Kind::Disk(path, free) => (
            "tests.disk",
            path.defined.line(),
            Level::Three,
            scripted(
                "test \"$(df --output=avail -B1 -- \"$0\" | tail -n 1)\" -ge \"$1\"",
                &[&path.value, &free?.value.bytes().to_string()],
                not,
            ),
            Breaker::Unbreakable(
                Why::Operators,
                "a filesystem filled is a disturbance of its own (Q-265), not a test's breaker",
            ),
        ),
        Kind::Postgres(query, contains) => (
            "tests.postgres",
            query.defined.line(),
            Level::Three,
            queried(
                &test.database.as_ref()?.value,
                &query.value,
                contains.map(|text| text.value.as_str()),
                test.timeout_seconds(),
                not,
            ),
            Breaker::Unbreakable(
                Why::Operators,
                "a query of the operator's: it says what is asked, and nothing says how to make \
                 that untrue",
            ),
        ),
        Kind::Port(_)
        | Kind::Route(..)
        | Kind::Ping(_)
        | Kind::Resolves(_)
        | Kind::Http(..)
        | Kind::Tls(_)
        | Kind::Ntp(_)
        | Kind::Dhcp(_)
        | Kind::Exposed(_)
        | Kind::Encrypted(_)
        | Kind::Audit(_)
        | Kind::Latency(..) => return None,
    })
}

/// The claim of a kind the prober asks from outside, from the network the
/// test's `from` names.
fn from_outside(config: &Config, test: &Test, kind: Kind<'_>, not: bool) -> Option<Made> {
    Some(match kind {
        Kind::Latency(port, within) => return waited(test, port, within?, not),
        Kind::Port(written) => {
            let (network, on) = (from(test)?, test.asked_at()?.value.clone());
            let port = parse_port(&written.value)?;
            (
                "tests.port",
                written.defined.line(),
                Level::Three,
                if not {
                    Check::PortNotReachableFrom { network, on, port }
                } else {
                    Check::PortReachableFrom { network, on, port }
                },
                Breaker::OfItsKind,
            )
        }
        Kind::Route(to, port) => (
            "tests.route",
            to.defined.line(),
            Level::Three,
            routed(from(test)?, to.value.clone(), port, not)?,
            Breaker::OfItsKind,
        ),
        Kind::Ping(to) => (
            "tests.ping",
            to.defined.line(),
            Level::Three,
            Check::Echoed {
                from: from(test)?,
                to: to.value.clone(),
                answered: !not,
            },
            Breaker::OfItsKind,
        ),
        Kind::Resolves(name) => {
            let address = test.address.as_ref().map(|address| address.value.clone());
            (
                "tests.resolves",
                name.defined.line(),
                Level::Four,
                Check::Resolves(NameFrom {
                    network: from(test)?,
                    on: test.asked_at()?.value.clone(),
                    name: name.value.clone(),
                    address: address.clone(),
                    dnssec: test.authenticated(),
                    answered: !not,
                }),
                answered_otherwise(&name.value, address.as_deref(), not),
            )
        }
        Kind::Http(url, contains) => (
            "tests.http",
            url.defined.line(),
            Level::Four,
            Check::Page(PageFrom {
                network: from(test)?,
                on: test.asked_at()?.value.clone(),
                url: url.value.clone(),
                status: test.status_or_default(),
                contains: contains.map(|text| text.value.clone()),
                seconds: test.timeout_seconds(),
                answered: !not,
            }),
            unless_turned(
                not,
                "a page that is to be answered otherwise, which nothing here can make the \
                 machine answer so without serving it itself",
            ),
        ),
        Kind::Tls(_) | Kind::Ntp(_) | Kind::Dhcp(_) => return served(test, kind, not),
        Kind::Exposed(_) | Kind::Encrypted(_) | Kind::Audit(_) => {
            return secured(config, test, kind, not);
        }
        Kind::Command(_)
        | Kind::File(..)
        | Kind::Directory(_)
        | Kind::Mount(_)
        | Kind::Unit(_)
        | Kind::Process(_)
        | Kind::Sysctl(..)
        | Kind::Kernel(_)
        | Kind::User(_)
        | Kind::Group(_)
        | Kind::Package(..)
        | Kind::Link(..)
        | Kind::Listening(_)
        | Kind::Memory(_)
        | Kind::Disk(..)
        | Kind::Postgres(..) => return None,
    })
}

/// The claim of a kind the prober asks of what the machine serves a client
/// on a network: a certificate, the time, an address.
fn served(test: &Test, kind: Kind<'_>, not: bool) -> Option<Made> {
    Some(match kind {
        Kind::Tls(site) => {
            let (name, port) = site.value.rsplit_once(':').unwrap_or((&site.value, "443"));
            (
                "tests.tls",
                site.defined.line(),
                Level::Four,
                Check::Certified(CertFrom {
                    network: from(test)?,
                    on: test.asked_at()?.value.clone(),
                    name: name.to_owned(),
                    port: port.parse().ok()?,
                    answered: !not,
                }),
                unless_turned(
                    not,
                    "a certificate that is to be trusted by no root, which nothing here can \
                     make the machine serve without serving it itself",
                ),
            )
        }
        Kind::Ntp(network) => (
            "tests.ntp",
            network.defined.line(),
            Level::Three,
            Check::Clocked {
                network: from(test)?,
                on: network.value.clone(),
                answered: !not,
            },
            unless_turned(
                not,
                "a clock that is not to answer, which nothing here can make answer without \
                 serving the time itself",
            ),
        ),
        Kind::Dhcp(within) => (
            "tests.dhcp",
            within.defined.line(),
            Level::Three,
            Check::Leased {
                network: from(test)?,
                within: within.value.clone(),
                answered: !not,
            },
            unless_turned(
                not,
                "a network that is to be handed no address there, which nothing here can make \
                 the machine hand one out on without serving it itself",
            ),
        ),
        Kind::Command(_)
        | Kind::File(..)
        | Kind::Directory(_)
        | Kind::Mount(_)
        | Kind::Unit(_)
        | Kind::Process(_)
        | Kind::Sysctl(..)
        | Kind::Kernel(_)
        | Kind::User(_)
        | Kind::Group(_)
        | Kind::Package(..)
        | Kind::Link(..)
        | Kind::Listening(_)
        | Kind::Memory(_)
        | Kind::Disk(..)
        | Kind::Postgres(..)
        | Kind::Port(_)
        | Kind::Route(..)
        | Kind::Ping(_)
        | Kind::Resolves(_)
        | Kind::Http(..)
        | Kind::Exposed(_)
        | Kind::Encrypted(_)
        | Kind::Audit(_)
        | Kind::Latency(..) => return None,
    })
}

/// The claim of how long a connection takes (Q-256): from the network the
/// test's `from` names, at most `within`, or -- turned round -- longer.
fn waited(
    test: &Test,
    port: &Spanned<String>,
    within: &Spanned<crate::schema::units::Duration>,
    not: bool,
) -> Option<Made> {
    Some((
        "tests.latency",
        port.defined.line(),
        Level::Three,
        Check::Latency {
            network: from(test)?,
            on: test.asked_at()?.value.clone(),
            port: parse_port(&port.value)?,
            within: within.value.milliseconds(),
            answered: !not,
        },
        unless_turned(
            not,
            "a port that is to answer slowly, which nothing here can make so without slowing \
             what answers on it",
        ),
    ))
}

/// The claim of a kind the prober asks of the machine's security: what
/// answers at all, what speaks TLS, and what an auditor finds.
fn secured(config: &Config, test: &Test, kind: Kind<'_>, not: bool) -> Option<Made> {
    let (network, on) = (from(test)?, test.asked_at()?.value.clone());
    Some(match kind {
        Kind::Exposed(ports) => (
            "tests.exposed",
            ports.defined.line(),
            Level::Four,
            Check::Exposed {
                network,
                on,
                ports: ports
                    .value
                    .iter()
                    .map(|port| parse_port(&port.value))
                    .collect::<Option<_>>()?,
                answered: !not,
            },
            Breaker::OfItsKind,
        ),
        Kind::Encrypted(port) => (
            "tests.encrypted",
            port.defined.line(),
            Level::Four,
            Check::Encrypted {
                network,
                on,
                port: parse_port(&port.value)?,
                answered: !not,
            },
            unless_turned(
                not,
                "a port that is to answer in the clear, which nothing here can make so without \
                 serving it itself",
            ),
        ),
        Kind::Audit(target) => (
            "tests.audit",
            target.defined.line(),
            Level::Four,
            Check::Audited {
                network,
                on,
                target: target.value.clone(),
                answered: !not,
            },
            match (not, target.value.as_str()) {
                (false, "ssh") => super::ssh::audit_broken(),
                (false, name) => {
                    super::sites::audit_broken(config, name).unwrap_or(Breaker::Unbreakable(
                        Why::Operators,
                        "a site this configuration does not serve, which nothing here knows how \
                         to make weaker",
                    ))
                }
                (true, _) => Breaker::Unbreakable(
                    Why::Operators,
                    "an audit that is to find something, which nothing here can make the \
                     machine weaker for",
                ),
            },
        ),
        Kind::Command(_)
        | Kind::File(..)
        | Kind::Directory(_)
        | Kind::Mount(_)
        | Kind::Unit(_)
        | Kind::Process(_)
        | Kind::Sysctl(..)
        | Kind::Kernel(_)
        | Kind::User(_)
        | Kind::Group(_)
        | Kind::Package(..)
        | Kind::Link(..)
        | Kind::Listening(_)
        | Kind::Memory(_)
        | Kind::Disk(..)
        | Kind::Postgres(..)
        | Kind::Port(_)
        | Kind::Route(..)
        | Kind::Ping(_)
        | Kind::Resolves(_)
        | Kind::Http(..)
        | Kind::Tls(_)
        | Kind::Ntp(_)
        | Kind::Dhcp(_)
        | Kind::Latency(..) => return None,
    })
}

/// How a kind asked from outside is broken: as its kind is -- closed, at
/// its port, from its network -- and, turned round, not at all, as `why`
/// says.
fn unless_turned(not: bool, why: &'static str) -> Breaker {
    if not {
        Breaker::Unbreakable(Why::TurnedRound, why)
    } else {
        Breaker::OfItsKind
    }
}

/// The network a kind asked from outside is asked from.
fn from(test: &Test) -> Option<String> {
    test.from.as_ref().map(|from| from.value.clone())
}

/// What crosses from one network to the other, on a port where the test
/// names one -- or, `not`, what does not.
fn routed(from: String, to: String, port: Option<&Spanned<String>>, not: bool) -> Option<Check> {
    let port = match port {
        Some(written) => Some(parse_port(&written.value)?),
        None => None,
    };
    Some(match (port, not) {
        (None, false) => Check::RoutesFrom {
            from,
            to,
            member: None,
        },
        (Some(port), false) => Check::ForwardsPort {
            from,
            to,
            port,
            member: None,
        },
        (port, true) => Check::DoesNotRouteFrom { from, to, port },
    })
}

/// How a name's test is broken: the machine's resolver told, for a moment,
/// that the name is nowhere -- or, where it is not to resolve, or not to
/// `address`, that it is there, at that address or at one of TEST-NET-1's.
pub(super) fn answered_otherwise(name: &str, address: Option<&str>, not: bool) -> Breaker {
    let told = if not {
        format!("address=/{name}/{}", address.unwrap_or("192.0.2.53"))
    } else {
        format!("address=/{name}/")
    };
    let restarted = "systemctl reset-failed dnsmasq.service && systemctl restart dnsmasq.service";
    Breaker::Commands {
        breaks: format!(
            "printf '%s\\n' {} > {BROKEN_DNSMASQ} && {restarted}",
            super::quoted(&told)
        ),
        mends: format!("rm {BROKEN_DNSMASQ} && {restarted}"),
    }
}

/// A file there -- holding `contains`, where it says -- or not.
fn a_file(path: &str, contains: Option<&str>, not: bool) -> Check {
    match (contains, not) {
        (Some(needle), false) => Check::FileContains {
            path: path.to_owned(),
            needle: needle.to_owned(),
        },
        (Some(needle), true) => Check::CommandOutputExcludes {
            argv: words(&["cat", path]),
            needle: needle.to_owned(),
        },
        (None, false) => Check::PathIs {
            path: path.to_owned(),
            kind: PathKind::File,
        },
        (None, true) => succeeds(&["test", "!", "-e", path]),
    }
}

/// A directory there, or not.
fn a_directory(path: &str, not: bool) -> Check {
    if not {
        succeeds(&["test", "!", "-d", path])
    } else {
        Check::PathIs {
            path: path.to_owned(),
            kind: PathKind::Directory,
        }
    }
}

/// A kernel module loaded, or not.
fn loaded(module: &str, not: bool) -> Check {
    let loaded = format!("/sys/module/{module}");
    if not {
        succeeds(&["test", "!", "-d", &loaded])
    } else {
        succeeds(&["test", "-d", &loaded])
    }
}

/// A mount broken by its unit, as systemd mounts it -- the path escaped as
/// systemd names the unit; and where nothing is to be mounted there, by a
/// memory file system mounted there for a moment.
fn mounted(path: &str, not: bool) -> Breaker {
    if not {
        return Breaker::Commands {
            breaks: format!("mount -t tmpfs atomos-broken {}", super::quoted(path)),
            mends: format!("umount {}", super::quoted(path)),
        };
    }
    let unit = format!(
        "\"$(systemd-escape --path --suffix=mount {})\"",
        super::quoted(path)
    );
    Breaker::Commands {
        breaks: format!("systemctl stop {unit}"),
        mends: format!("systemctl start {unit}"),
    }
}

/// How a file's test is broken: as its kind is, where the daemon breaks a
/// file by its kind -- moved aside, its content replaced -- and where it is
/// to be absent, or not to hold a line, by making it there, or holding it,
/// and putting it back as it was.
fn file_breaker(name: &str, path: &str, contains: Option<&str>, not: bool) -> Breaker {
    let file = super::quoted(path);
    match (contains, not) {
        (_, false) => Breaker::OfItsKind,
        (None, true) => Breaker::Commands {
            breaks: format!("touch {file}"),
            mends: format!("rm {file}"),
        },
        (Some(needle), true) => {
            let aside = format!("/run/atomos-test-{name}");
            Breaker::Commands {
                breaks: format!(
                    "cp -a {file} {aside} && printf '%s\\n' {} >> {file}",
                    super::quoted(needle)
                ),
                mends: format!("cat {aside} > {file} && rm {aside}"),
            }
        }
    }
}

/// How a unit's test is broken: the unit stopped -- or, where it is not to
/// be active, started -- and put back.
fn started_otherwise(unit: &str, not: bool) -> Breaker {
    let (stop, start) = (
        format!("systemctl stop {}", super::quoted(unit)),
        format!("systemctl start {}", super::quoted(unit)),
    );
    let (breaks, mends) = if not { (start, stop) } else { (stop, start) };
    Breaker::Commands { breaks, mends }
}

/// A query of the machine's PostgreSQL, as its superuser, in `database`,
/// limited to `seconds`: answering true -- `t`, the whole answer -- or, with
/// `contains`, holding that; turned round, answering false, or not holding
/// it. A query that fails answers neither.
fn queried(database: &str, query: &str, contains: Option<&str>, seconds: u32, not: bool) -> Check {
    let limit = seconds.to_string();
    let dbname = format!("--dbname={database}");
    let asked = [
        "timeout",
        &limit,
        "runuser",
        "-u",
        "postgres",
        "--",
        super::postgres::PSQL,
        "--no-psqlrc",
        "--no-align",
        "--tuples-only",
        "--set=ON_ERROR_STOP=1",
        &dbname,
        "--command",
        query,
    ];
    match (contains, not) {
        (Some(needle), false) => Check::CommandOutputContains {
            argv: words(&asked),
            needle: needle.to_owned(),
        },
        (Some(needle), true) => Check::CommandOutputExcludes {
            argv: words(&asked),
            needle: needle.to_owned(),
        },
        (None, _) => {
            let mut argv = words(&[
                "sh",
                "-c",
                if not {
                    "test \"$(\"$@\")\" = f"
                } else {
                    "test \"$(\"$@\")\" = t"
                },
                "sh",
            ]);
            argv.extend(words(&asked));
            Check::CommandSucceeds { argv }
        }
    }
}

/// A unit active, or not.
fn active(unit: &str, not: bool) -> Check {
    let argv = words(&["systemctl", "show", "--property=ActiveState", unit]);
    let needle = "ActiveState=active\n".to_owned();
    if not {
        Check::CommandOutputExcludes { argv, needle }
    } else {
        Check::CommandOutputContains { argv, needle }
    }
}

/// A process of the name the kernel keeps, compared whole -- or none.
fn running(name: &str, not: bool) -> Check {
    let found = "for d in /proc/[0-9]*; do [ \"$(cat \"$d/comm\" 2>/dev/null)\" = \"$0\" ] && \
                 exit 0; done; exit 1";
    let script = if not {
        format!("! ( {found} )")
    } else {
        found.to_owned()
    };
    succeeds(&["sh", "-c", &script, name])
}

/// A kernel setting holding `value`, or not.
fn set_to(key: &str, value: Option<&str>, not: bool) -> Check {
    let path = format!("/proc/sys/{}", key.replace('.', "/"));
    let value = value.unwrap_or_default().to_owned();
    if not {
        succeeds(&[
            "sh",
            "-c",
            "test \"$(cat \"$0\")\" != \"$1\"",
            &path,
            &value,
        ])
    } else {
        Check::FileEquals {
            path,
            content: value,
        }
    }
}

/// A command as the test writes it: limited to `seconds`, and where `not`,
/// holding where it fails -- but not where it ran out of time, which is no
/// answer at all.
fn command(argv: &[String], seconds: u32, not: bool) -> Check {
    let limit = seconds.to_string();
    let mut run = vec!["timeout".to_owned(), limit];
    run.extend(argv.iter().cloned());
    if !not {
        return Check::CommandSucceeds { argv: run };
    }
    let mut turned = words(&[
        "sh",
        "-c",
        "\"$@\"; status=$?; test \"$status\" -ne 0 && test \"$status\" -ne 124",
        "sh",
    ]);
    turned.extend(run);
    Check::CommandSucceeds { argv: turned }
}

/// A script of `sh`'s, its arguments `$0` on, holding where it ends with 0
/// -- or, `not`, where it does not.
fn scripted(script: &str, arguments: &[&str], not: bool) -> Check {
    let script = if not {
        format!("! ( {script} )")
    } else {
        script.to_owned()
    };
    let mut argv = words(&["sh", "-c", &script]);
    argv.extend(arguments.iter().map(|word| (*word).to_owned()));
    Check::CommandSucceeds { argv }
}

/// Something on the machine listening on `port` -- `tcp/22`, `udp/53` --
/// as the kernel lists its sockets in the machine's own network: a TCP
/// socket listening, a UDP one bound. None for what is no port.
fn listening(port: &str, not: bool) -> Option<Check> {
    let port = parse_port(port)?;
    let (tables, state) = match port.protocol {
        crate::schema::firewall::Protocol::Tcp => ("/proc/net/tcp /proc/net/tcp6", "0A"),
        crate::schema::firewall::Protocol::Udp => ("/proc/net/udp /proc/net/udp6", "07"),
    };
    Some(scripted(
        &format!(
            "p=$(printf '%04X' \"$0\") && awk -v p=\"$p\" '$4 == \"{state}\" && $2 ~ (\":\" p \"$\") \
             {{ found = 1 }} END {{ exit !found }}' {tables}"
        ),
        &[&port.number.to_string()],
        not,
    ))
}

/// A program and its words, holding where it ends with 0, or -- `not` --
/// where it does not.
fn turned(argv: &[&str], not: bool) -> Check {
    if not {
        let mut turned = words(&["sh", "-c", "! \"$@\"", "sh"]);
        turned.extend(argv.iter().map(|word| (*word).to_owned()));
        Check::CommandSucceeds { argv: turned }
    } else {
        succeeds(argv)
    }
}

/// A program and its words, holding where it ends with 0.
fn succeeds(argv: &[&str]) -> Check {
    Check::CommandSucceeds { argv: words(argv) }
}

/// Words, owned.
fn words(argv: &[&str]) -> Vec<String> {
    argv.iter().map(|word| (*word).to_owned()).collect()
}

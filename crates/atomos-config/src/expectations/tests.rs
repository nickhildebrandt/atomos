// SPDX-License-Identifier: Apache-2.0

//! The operator's own tests (Q-186): each a claim, `tests:<name>`, which the
//! image carries beside the ones its configuration implies and its daemon
//! asks once, never again until it holds -- a test that holds only on its
//! third try is a test that failed twice.
//!
//! Each kind is a check the daemon asks already; `not` turns it round. A
//! command runs as the test writes it, with no shell between: where it is
//! turned round or limited in time, `sh` and `timeout` run it, its words
//! handed to them as arguments and never read as a line.

use super::{Breaker, Check, Expectation, Level, Origin, PathKind};
use crate::schema::Config;
use crate::schema::tests::{Kind, Test};

/// Why a command's test has no breaker: the operator's, which says what is
/// asked of the machine and not how to make it untrue.
const AN_OPERATORS_COMMAND: &str = "an operator's test of a command: it says what is asked, and \
                                    nothing says how to make that untrue";

/// Every test of the block, a claim each.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    config.tests.iter().filter_map(claimed).collect()
}

/// One test's claim, for a test with its one kind -- which the check holds
/// every test to.
fn claimed(test: &Test) -> Option<Expectation> {
    let not = test.negated();
    let (field, line, level, check, breaker) = match test.kind()? {
        Kind::Command(argv) => (
            "tests.command",
            argv.defined.line(),
            Level::Three,
            command(&argv.value, test.timeout_seconds(), not),
            Breaker::Unbreakable(AN_OPERATORS_COMMAND),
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
            {
                let (stop, start) = (
                    format!("systemctl stop {}", super::quoted(&unit.value)),
                    format!("systemctl start {}", super::quoted(&unit.value)),
                );
                let (breaks, mends) = if not { (start, stop) } else { (stop, start) };
                Breaker::Commands { breaks, mends }
            },
        ),
        Kind::Process(process) => (
            "tests.process",
            process.defined.line(),
            Level::Three,
            running(&process.value, not),
            Breaker::Unbreakable(
                "a process of the operator's, which nothing here knows how to stop and start",
            ),
        ),
        Kind::Sysctl(key, value) => (
            "tests.sysctl",
            key.defined.line(),
            Level::Three,
            set_to(&key.value, value.map(|value| value.value.as_str()), not),
            Breaker::Unbreakable(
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
                "a module of the operator's, which may be built into the kernel and so not \
                 taken out",
            ),
        ),
        Kind::User(account) => (
            "tests.user",
            account.defined.line(),
            Level::Two,
            turned(&["getent", "passwd", &account.value], not),
            Breaker::Unbreakable("an account of the operator's, which a service may be running as"),
        ),
    };
    Some(Expectation {
        breaker,
        id: format!("tests:{}", test.name.value),
        level,
        origin: Origin::declared(field, line),
        check,
    })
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

// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the machine's identity: `hostname`,
//! `timezone`, `keyboard`, `locale` and `sleep`.
//!
//! Each of the four settings produces at least two checks: one that the file
//! carrying it says what it should, and one that the running system actually
//! behaves that way. The second is the one that matters — reading back a file
//! the builder just wrote proves only that the builder can write files (§7).

use std::fmt::Write as _;

use atomos_yaml::Spanned;

use super::{
    Argv, Breaker, Check, Expectation, Level, MachineName, Origin, Outcome, Scripted, Why,
};
use crate::schema::Config;

/// The machine's identity, declared or entirely defaulted.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = hostname(config);
    out.extend(fully_qualified_name(config));
    out.extend(timezone(config));
    out.extend(keyboard(config));
    out.extend(locale(config));
    out.extend(sleep(config));
    out.push(root_cannot_be_logged_into());
    out.push(no_policy_against_starting_services());
    out.extend(caches_made_in_the_build());
    out.push(openssl_policy());
    out
}

/// Every unit of systemd's that runs only where `/etc` or `/var` needs an
/// update (`ConditionNeedsUpdate=`), and why its work is in the image once
/// the build has laid the stamps that say neither does (roadmap M15.102,
/// the last of the build's phase that makes the image's caches):
/// the build refuses an image with any other, and every image claims that
/// none of these ran at its start.
pub const UPDATED_IN_THE_BUILD: [(&str, &str); 5] = [
    (
        "ldconfig.service",
        "the image's ldconfig makes the linker's cache last in the build, once the package \
         tooling is out (CONTRIBUTING §15.18)",
    ),
    (
        "systemd-journal-catalog-update.service",
        "the build makes the journal's catalogue from the image's catalogue files, after the \
         image's cache builders",
    ),
    (
        "systemd-update-done.service",
        "its two stamps are laid in the build",
    ),
    (
        "systemd-hwdb-update.service",
        "udev's package compiles the hardware database into /usr/lib/udev/hwdb.bin as it is \
         installed, and the unit's other conditions -- a database or its files in /etc -- are \
         false in the image: the build refuses an image with this unit and without that file, \
         or with either in /etc",
    ),
    (
        "systemd-sysusers.service",
        "every package's maintainer script makes the accounts its sysusers.d file names as it is \
         installed: the build refuses an image without an account a sysusers.d file of it names, \
         and the claim system:caches/accounts_made holds it on the running machine",
    ),
];

/// What the build makes from the finished tree rather than leaving to a
/// start (roadmap M15.102), claimed of every image: none of the units that
/// would remake it ran, the loader finds the C library through the linker's
/// cache, `journalctl` reads the journal's catalogue, and no account a
/// sysusers file names is left for `systemd-sysusers` to make.
fn caches_made_in_the_build() -> Vec<Expectation> {
    let units: Vec<&str> = UPDATED_IN_THE_BUILD.iter().map(|(unit, _)| *unit).collect();
    // A unit the image does not have, or masks, runs at no start: the
    // build lets an image leave out or mask any of the five, and asks the
    // rest whether its condition was weighed and found false.
    let not_run = format!(
        "for unit in {}; do case \"$(systemctl show -P LoadState \"$unit\")\" in not-found|masked) \
         continue;; esac; test \"$(systemctl show -P ConditionResult \"$unit\")\" = no && test \
         \"$(systemctl show -P ConditionTimestampMonotonic \"$unit\")\" -gt 0 || exit 1; done",
        units.join(" ")
    );
    // A unit that asks for an update, a message of atomos's own in the
    // journal's catalogue and the account of a breaker's own.
    let (left_out, subject) = atomos_journal::message::journal::entries_left_out_in_the_catalogue();
    let (not_remade, not_run) =
        Scripted::SystemCachesNotRemadeAtStart.claim("", ["sh", "-c", not_run.as_str()]);
    let (linker_id, linker_argv) = Scripted::SystemCachesLinker.claim(
        "",
        [
            "sh",
            "-c",
            "LD_DEBUG=libs /usr/bin/true 2>&1 | grep -A1 'search cache=/etc/ld.so.cache' \
             | grep -q 'trying file=.*/libc.so.6$'",
        ],
    );
    let (accounts_made, dry_run) = Scripted::SystemCachesAccountsMade
        .claim("", ["sh", "-c", "systemd-sysusers --dry-run 2>&1"]);
    vec![
        Expectation {
            // The stamp of /etc taken away, and the linker's cache made again
            // as a start without it would; both put back, and the unit
            // started again with its condition false.
            breaker: Breaker::Commands {
                breaks: "cp -p /etc/.updated /run/atomos-broken-updated && cp -p \
                         /etc/ld.so.cache /run/atomos-broken-ld.so.cache && rm /etc/.updated && \
                         systemctl restart ldconfig.service"
                    .to_owned(),
                mends: "cp -p /run/atomos-broken-ld.so.cache /etc/ld.so.cache && cp -p \
                        /run/atomos-broken-updated /etc/.updated && rm \
                        /run/atomos-broken-updated /run/atomos-broken-ld.so.cache && systemctl \
                        restart ldconfig.service"
                    .to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: not_remade,
            level: Level::Three,
            origin: Origin::defaulted("(always)"),
            check: Check::CommandSucceeds { argv: not_run },
        },
        Expectation {
            // An empty cache in its place: the loader searches its
            // directories instead.
            breaker: Breaker::Commands {
                breaks: "cp -p /etc/ld.so.cache /run/atomos-broken-ld.so.cache && : > \
                         /etc/ld.so.cache"
                    .to_owned(),
                mends: "cp -p /run/atomos-broken-ld.so.cache /etc/ld.so.cache && rm \
                        /run/atomos-broken-ld.so.cache"
                    .to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: linker_id,
            level: Level::Three,
            origin: Origin::defaulted("(always)"),
            check: Check::CommandSucceeds { argv: linker_argv },
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: "mv /var/lib/systemd/catalog/database /run/atomos-broken-catalogue"
                    .to_owned(),
                mends: "mv /run/atomos-broken-catalogue /var/lib/systemd/catalog/database"
                    .to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: "system:caches/catalogue".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("(always)"),
            // `journalctl` itself, which the test daemon runs and reads
            // whole (`reading`): it reads back the stanza atomos's one
            // writer of the catalogue made of the message
            // (`atomos_catalogue::journal`), by its subject, and nothing
            // where the database is not there.
            check: Check::CommandOutputContains {
                argv: argv(&["journalctl", "--dump-catalog", &left_out]),
                needle: subject,
            },
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: "mkdir -p /etc/sysusers.d && printf 'u atomos-broken-account - \"A \
                         breaker\"\\n' > /etc/sysusers.d/atomos-broken.conf"
                    .to_owned(),
                mends: "rm /etc/sysusers.d/atomos-broken.conf".to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: accounts_made,
            level: Level::Two,
            origin: Origin::defaulted("(always)"),
            // What it would make it says as "Creating ...", and then which
            // files it "Would write" (systemd 257, read on Debian 13): with
            // nothing to make, it writes none.
            check: Check::CommandOutputExcludes {
                argv: dry_run,
                needle: "Would write".to_owned(),
            },
        },
    ]
}

/// What [`openssl_policy`] runs: OpenSSL's own server and client, neither
/// told a version, a suite or a group, over a socket of the claim's own --
/// the server's page (`s_server -www`) says the suites both ends have in
/// common and the groups the client's hello offered, in its order. A
/// client of a lower least version would offer the suites of TLS 1.2 too,
/// and the server, whose list holds them, would have them in common. The
/// certificate is made with an empty configuration, so that `openssl req`
/// is not refused where the machine's configuration is not read. The
/// socket is named within the directory the script stands in: OpenSSL
/// writes a socket's path into the 32 bytes it keeps for a port, and ends
/// with "Result too large for supplied buffer" where the path is longer.
const OPENSSL_POLICY: &str = "set -e
d=$(mktemp -d)
trap 'rm -r \"$d\"' EXIT
cd \"$d\"
openssl req -config /dev/null -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
-keyout key.pem -out certificate.pem -subj /CN=localhost -days 1 2>/dev/null
timeout 10 openssl s_server -unix socket -cert certificate.pem -key key.pem -www \
-naccept 1 </dev/null >/dev/null 2>server.said &
n=0
until [ -S socket ]; do
n=$((n + 1)); [ \"$n\" -lt 50 ] || { cat server.said >&2; exit 1; }; sleep 0.1
done
printf 'GET / HTTP/1.0\\r\\n\\r\\n' | timeout 10 openssl s_client -unix socket -quiet \
2>/dev/null >page
wait
grep -a -A1 '^Ciphers common' page
grep -a '^Supported groups' page";

/// The machine's OpenSSL configuration, which Debian's `libssl` reads
/// through its link `/usr/lib/ssl/openssl.cnf` and OpenSSL built as its own
/// install lays it (`--openssldir=/etc/ssl`) reads where it is.
const OPENSSL_CONFIGURATION: &str = "/etc/ssl/openssl.cnf";

/// What [`OPENSSL_POLICY`] says on a machine whose OpenSSL reads the
/// machine's configuration: the policy's two suites of TLS 1.3 alone in
/// common, laid out as the server's page lays them -- each but the last
/// padded to 26 columns, three to a line --, and the policy's groups, in
/// its order, as OpenSSL names them (X25519's name in lower case, no `*`).
fn openssl_policy_said() -> String {
    let suites: Vec<&str> = atomos_cryptography::policy::TLS13_SUITES
        .split(':')
        .collect();
    let mut common = String::new();
    for (at, suite) in suites.iter().enumerate() {
        common.push_str(suite);
        if at + 1 < suites.len() {
            common.push_str(&" ".repeat(26usize.saturating_sub(suite.len())));
            common.push(if (at + 1) % 3 == 0 { '\n' } else { ' ' });
        }
    }
    let groups: Vec<&str> = atomos_cryptography::tls::GROUPS
        .split(':')
        .map(|group| group.trim_start_matches('*'))
        .map(|group| if group == "X25519" { "x25519" } else { group })
        .collect();
    format!(
        "Ciphers common between both SSL end points:\n{common}\nSupported groups: {}\n",
        groups.join(":")
    )
}

/// The machine's OpenSSL configuration as a program that says nothing of
/// its own TLS meets it on the running machine (roadmap M4.25, the
/// cryptography standard's section 3.5): read where the image's `libssl`
/// reads it -- Debian's through its link -- the least version TLS 1.3, the
/// policy's suites and its groups, the hybrid first. Derived from no
/// declaration: every image carries the file. It runs `openssl`, which
/// Debian's `ca-certificates` brings onto every image today; the first
/// image of atomos's own base carries it once OpenSSL's recipe lays it.
///
/// The breaker lays an empty file over the configuration, as either
/// `libssl` reaches it, and OpenSSL's defaults speak: TLS 1.2's suites, the
/// suite of 128 bits and its own groups, `ffdhe2048` among them.
fn openssl_policy() -> Expectation {
    let (id, argv) = Scripted::SystemOpensslPolicy.claim("", ["sh", "-c", OPENSSL_POLICY]);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mount --bind /dev/null {OPENSSL_CONFIGURATION}"),
            mends: format!("umount {OPENSSL_CONFIGURATION}"),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin: Origin::defaulted("(always)"),
        check: Check::CommandOutputContains {
            argv,
            needle: openssl_policy_said(),
        },
    }
}

/// No `policy-rc.d` on any image: `invoke-rc.d` and `deb-systemd-invoke` ask
/// that file before they start, stop or restart a service, and one that
/// answers "forbidden" makes every such action on the machine a silent no.
///
/// Docker's `debian:trixie-slim` carried one, `exit 101`, and every image
/// built on it shipped it until 2026-12-13 (measurement 0091). The package
/// module writes its own for the length of each run of dpkg in the build
/// sandbox and takes it away again (M15.30); this is the claim that it is
/// gone. Derived from no declaration: true of every image.
fn no_policy_against_starting_services() -> Expectation {
    let (id, argv) = Scripted::SystemServicesNoStartPolicy
        .claim("", ["sh", "-c", "test ! -e /usr/sbin/policy-rc.d"]);
    Expectation {
        // Docker's file, put back for a moment.
        breaker: Breaker::Commands {
            breaks: "printf '#!/bin/sh\\nexit 101\\n' > /usr/sbin/policy-rc.d && chmod 755 \
                     /usr/sbin/policy-rc.d"
                .to_owned(),
            mends: "rm /usr/sbin/policy-rc.d".to_owned(),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::One,
        origin: Origin::defaulted("(always)"),
        check: Check::CommandSucceeds { argv },
    }
}

/// Nobody logs in as `root` with a password, on any image, ever.
///
/// Derived from no declaration at all, which is the point: it is true of every
/// image this project builds (master prompt section 20), and a claim that is
/// only made when somebody remembers to ask for it is the one that is missing
/// on the machine where it mattered. A password field may hold a hash, which
/// a password opens, be empty -- which a login with no password at all gets
/// through -- or begin with `!` or `*`, which no hash does: locked. So the
/// claim is the positive one, locked, read from the shadow file's entry
/// ([`Check::PasswordLocked`]).
///
/// Level two, and that is a stop-short: the account database says it, and
/// asking the running system whether a password is refused would need a
/// password to try.
fn root_cannot_be_logged_into() -> Expectation {
    Expectation {
        // A password set on the account, and the account database as it was
        // put back.
        breaker: Breaker::Commands {
            breaks: "cp -p /etc/shadow /run/atomos-broken-shadow && usermod -p broken root"
                .to_owned(),
            mends: "cp -p /run/atomos-broken-shadow /etc/shadow && rm /run/atomos-broken-shadow"
                .to_owned(),
            outcome: Outcome::Otherwise,
        },
        id: "system:root/no_password".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("(always)"),
        check: Check::PasswordLocked {
            account: "root".to_owned(),
        },
    }
}

/// The hostname defaults to the build name, so there is always one to check
/// -- and on a machine its settings name, it is theirs: what the hostname
/// module writes is what is claimed (`Config::hostname_or_default`). Said of
/// the line the name is written on: in a project, the machine's entry.
fn hostname(config: &Config) -> Vec<Expectation> {
    let value = config.host_name().to_owned();
    let origin = match &config.hostname {
        Some(h) => Origin::placed("hostname", h),
        None => Origin::placed("name", &config.name),
    };
    if let Some(class) = config.device_of() {
        return device_s(class, origin);
    }
    vec![
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "system:hostname/file".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileEquals {
                path: "/etc/hostname".to_owned(),
                content: value.clone(),
            },
        },
        // The whole name, not a part of it: `host` is in `localhost`, which
        // is what a machine whose name was never applied answers.
        // As the kernel keeps it (uname(2)'s node name), which `hostname`
        // prints: read by the daemon itself.
        Expectation {
            breaker: renamed(&value),
            id: "system:hostname/live".to_owned(),
            level: Level::Three,
            origin,
            check: Check::FileEquals {
                path: KERNEL_HOSTNAME.to_owned(),
                content: value,
            },
        },
    ]
}

/// A class's device's host name (Q-273): the class's name and the first
/// eight digits of its machine ID, which `atomos-init` filled in -- in the
/// file, and as the kernel has it. The kernel's broken as a single
/// machine's is, and mended to the name the file says; the file's written
/// over, its own kept aside to be put back, as only the file knows it.
fn device_s(class: &str, origin: Origin) -> Vec<Expectation> {
    let named = device_named(class);
    let (file, read) = Scripted::SystemHostnameFile.claim(
        "",
        [
            "sh",
            "-c",
            &format!("test \"$(cat /etc/hostname)\" = {named}"),
        ],
    );
    let (live, held) = Scripted::SystemHostnameLive
        .claim("", ["sh", "-c", &format!("test \"$(hostname)\" = {named}")]);
    vec![
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "cp /etc/hostname {HOSTNAME_ASIDE} && echo broken-by-a-test > /etc/hostname"
                ),
                mends: format!("cp {HOSTNAME_ASIDE} /etc/hostname"),
                outcome: Outcome::Otherwise,
            },
            id: file,
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandSucceeds { argv: read },
        },
        Expectation {
            breaker: renamed_back(),
            id: live,
            level: Level::Three,
            origin,
            check: Check::CommandSucceeds { argv: held },
        },
    ]
}

/// A class's device's name as a shell word that says it: the class's name
/// and the first eight digits of the machine's ID.
fn device_named(class: &str) -> String {
    format!("\"{class}-$(cut -c1-8 /etc/machine-id)\"")
}

/// With a domain, the machine has a fully qualified name, and it is one name.
///
/// The host name is a machine's name, which holds no dot, so the two compose
/// without ambiguity. The claim is worth
/// making separately from the hostname because it is the one that fails when
/// `/etc/hosts` is wrong: `hostname` reads a file, `hostname -f` resolves.
fn fully_qualified_name(config: &Config) -> Vec<Expectation> {
    let Some(domain) = &config.domain else {
        return Vec::new();
    };
    let short = config.host_name();
    // A class's device's, with the digits it filled in.
    let (name, breaker) = match config.device_of() {
        Some(class) => (MachineName::Device(class.to_owned()), renamed_back()),
        None => (MachineName::Host(short.to_owned()), renamed(short)),
    };
    vec![Expectation {
        breaker,
        id: "system:fqdn".to_owned(),
        level: Level::Three,
        origin: Origin::placed("domain", domain),
        check: Check::FullyNamed {
            name,
            domain: domain.value.clone(),
        },
    }]
}

fn timezone(config: &Config) -> Vec<Expectation> {
    let value = config.timezone.value.as_str().to_owned();
    let origin = super::system_or_site(config, ("timezone", "sites.timezone"), &config.timezone);
    vec![
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "system:timezone/link".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::SymlinkTargetEndsWith {
                path: "/etc/localtime".to_owned(),
                suffix: value.clone(),
            },
        },
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "system:timezone/live".to_owned(),
            level: Level::Three,
            origin,
            check: Check::TimeZoneIs { zone: value },
        },
    ]
}

/// The console's two units, of Debian's `console-setup-linux`, which the
/// keyboard module lays: both start early, without
/// systemd's default dependencies, and are stopped with the machine
/// ([`super::STOPPED_DROP_IN`]) -- a reboot asked while the first start
/// still ran made the console's, queued before the stop, with the machine
/// half stopped and its font refused (shutdownjudged, 2026-12-29).
pub const CONSOLE_STOPPED_WITH_THE_MACHINE: [&str; 2] =
    ["keyboard-setup.service", "console-setup.service"];

fn keyboard(config: &Config) -> Vec<Expectation> {
    let value = config.keyboard.value.as_str().to_owned();
    let origin = Origin::placed("keyboard", &config.keyboard);
    vec![
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "system:keyboard/file".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: "/etc/default/keyboard".to_owned(),
                needle: format!("XKBLAYOUT=\"{value}\""),
            },
        },
        // systemd's spelling of the same fact, in the same file: Debian points
        // /etc/vconsole.conf at it, and systemd reads KEYMAP from there.
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "system:keyboard/console".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: "/etc/default/keyboard".to_owned(),
                needle: format!("KEYMAP={value}\n"),
            },
        },
        // The live half, asked of the console rather than of whatever set it:
        // what the kernel is holding, against what the named layout compiles
        // to. True whichever service applied it, and false when nothing did.
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "system:keyboard/live".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::ConsoleKeymapIs { layout: value },
        },
        keymap_compiled_once(origin.clone()),
    ]
    .into_iter()
    .chain(CONSOLE_STOPPED_WITH_THE_MACHINE.iter().map(|unit| {
        super::stopped_with_the_machine(
            format!("system:keyboard/stopped_with_the_machine/{unit}"),
            unit,
            origin.clone(),
        )
    }))
    .collect()
}

/// No boot compiles the keymap (M15.31): the console is set from what the
/// build compiled, and `setupcon --save`, which compiles it again with
/// `ckbcomp`, writes the caches anew when it runs. Every time stamp in an
/// image is 0, so a cache written since the build is one with a later one.
/// The negative half is the cache rewritten, as a compile at boot rewrites
/// it.
fn keymap_compiled_once(origin: Origin) -> Expectation {
    let cache = "/etc/console-setup/cached_setup_keyboard.sh";
    let (id, argv) = Scripted::SystemKeyboardCompiledOnce.claim(
        "",
        [
            "sh",
            "-c",
            &format!(
                "test -e {cache} && test -z \"$(find /etc/console-setup -maxdepth 1 -name \
                 'cached_*' -newermt @0)\""
            ),
        ],
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("touch {cache}"),
            mends: format!("touch -d @0 {cache}"),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

fn locale(config: &Config) -> Vec<Expectation> {
    let value = config.locale.value.as_str().to_owned();
    let origin = Origin::placed("locale", &config.locale);
    let (live, said) = Scripted::SystemLocaleLive.claim("", ["sh", "-c", "echo $LANG"]);
    let mut out = vec![
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "system:locale/file".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: "/etc/locale.conf".to_owned(),
                needle: format!("LANG={value}"),
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::SetAtStart,
                "the daemon's own environment, which systemd gave it at boot from the configured \
                 locale: no command changes it for a process that is running",
            ),
            id: live,
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: said,
                needle: value,
            },
        },
        // The one that says the machine can speak it: a locale that was written
        // down and never compiled is one the C library quietly falls back from,
        // and `echo $LANG` says the name either way. `locale -a` lists what is
        // compiled, under the C library's spelling of the name.
        Expectation {
            // The compiled locales moved aside, which is where `locale -a`
            // finds them, and back.
            breaker: Breaker::Commands {
                // Every compiled locale, the archive's and those of their own
                // directory, as C.UTF-8 is.
                breaks: "mv /usr/lib/locale /usr/lib/atomos-broken-locale".to_owned(),
                mends: "mv /usr/lib/atomos-broken-locale /usr/lib/locale".to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: "system:locale/compiled".to_owned(),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: argv(&["locale", "-a"]),
                needle: as_compiled(config.locale.value.as_str()),
            },
        },
        // The other half: there is one file, under two names. systemd reads
        // /etc/locale.conf and PAM reads /etc/default/locale, and a system
        // with both as files has a locale for its services and another for its
        // people -- one to change and one to forget (§11c). The claim is that
        // the second is a link to the first.
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "system:locale/single".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::SymlinkTargetEndsWith {
                path: "/etc/default/locale".to_owned(),
                suffix: "locale.conf".to_owned(),
            },
        },
    ];
    out.extend(command_line(config.locale.value.as_str(), &origin));
    out
}

/// What a command-line session speaks on a machine whose locale is
/// `locale` (decision 0413 point 6; D-20261227-1936-3, D-20261229-2100-4):
/// English, its messages and its formats, in UTF-8 -- `LANG` the command
/// line's locale and no other variable that chooses one -- asked of
/// `run0`'s session, which the service manager starts from its own
/// environment, the machine's locale in it, as root asks for it. sshd's
/// sessions take the same line of the same file, which a login from
/// outside asks (the tests' scenario of a German machine).
///
/// Every machine claims the environment; one whose language is not English
/// claims besides what that environment makes of a foreign program: an
/// error the C library and coreutils say in English, a number and a day's
/// and a month's names as English writes them -- each true only through
/// the environment there, where the machine's language has its own words.
/// Each claim runs one program in the session, with its own words and no
/// shell. Each breaker puts the machine's locale back into the session
/// through the one file that takes it away ([`command_line_broken`]): into
/// `LC_MESSAGES`, `LC_NUMERIC` or `LC_TIME`.
fn command_line(locale: &str, origin: &Origin) -> Vec<Expectation> {
    let session =
        |command: &[&str]| Argv::new(std::iter::once("run0").chain(command.iter().copied()));
    let mut out = vec![Expectation {
        breaker: command_line_broken(&["LC_MESSAGES"], locale),
        id: "system:locale/command_line/environment".to_owned(),
        level: Level::Three,
        origin: origin.clone(),
        // `locale`'s whole answer: `LANG` the command line's locale, and
        // every other variable that chooses one unset, which it says by
        // the value `LANG` gives it, between quotes -- a variable set says
        // its own, without them.
        check: Check::CommandOutputContains {
            argv: session(&["locale"]),
            needle: command_line_said(),
        },
    }];
    if !matches!(atomos_gettext::language(locale), "C" | "POSIX" | "en") {
        out.extend([
            Expectation {
                breaker: command_line_broken(&["LC_MESSAGES"], locale),
                id: "system:locale/command_line/messages".to_owned(),
                level: Level::Three,
                origin: origin.clone(),
                // coreutils' sentence and the C library's error after it, on
                // the standard error of a command that fails.
                check: Check::CommandRefused {
                    argv: session(&["ls", "/nonexistent"]),
                    needle: "cannot access '/nonexistent': No such file or directory".to_owned(),
                },
            },
            Expectation {
                breaker: command_line_broken(&["LC_NUMERIC"], locale),
                id: "system:locale/command_line/numbers".to_owned(),
                level: Level::Three,
                origin: origin.clone(),
                // A decimal point, which a decimal comma refuses.
                check: Check::CommandOutputContains {
                    argv: session(&["printf", "[%.1f]", "3.5"]),
                    needle: "[3.5]".to_owned(),
                },
            },
            Expectation {
                breaker: command_line_broken(&["LC_TIME"], locale),
                id: "system:locale/command_line/dates".to_owned(),
                level: Level::Three,
                origin: origin.clone(),
                // The first day of the epoch's names.
                check: Check::CommandOutputContains {
                    argv: session(&["date", "-u", "-d", "@0", "+[%A %B]"]),
                    needle: "[Thursday January]".to_owned(),
                },
            },
        ]);
    }
    out
}

/// What `locale` says in a session whose environment holds `LANG`, the
/// command line's locale, and no other variable that chooses one: the C
/// library's lines, in its order -- `LANG`, `LANGUAGE` empty, each category
/// the value `LANG` gives it between quotes, `LC_ALL` empty.
fn command_line_said() -> String {
    let language = atomos_gettext::COMMAND_LINE;
    let categories = atomos_gettext::BESIDE_LANG
        .iter()
        .filter(|variable| !matches!(**variable, "LANGUAGE" | "LC_ALL"))
        .fold(String::new(), |mut lines, variable| {
            let _ = writeln!(lines, "{variable}=\"{language}\"");
            lines
        });
    format!("LANG={language}\nLANGUAGE=\n{categories}LC_ALL=\n")
}

/// Where [`COMMAND_LINE_LOCALE`] is kept while a breaker has written into
/// it: in memory, gone at the next boot.
///
/// [`COMMAND_LINE_LOCALE`]: crate::schema::COMMAND_LINE_LOCALE
const COMMAND_LINE_ASIDE: &str = "/run/atomos-command-line-locale-aside";

/// A breaker of the command line's locale: the machine's `locale` set in
/// `variables` after the file has taken them away, as a module after it
/// would, and the file put back as it was. The claims' of `run0`'s
/// session, and the tests' of an SSH login's, which reads the same file.
#[must_use]
pub fn command_line_broken(variables: &[&str], locale: &str) -> Breaker {
    let file = crate::schema::COMMAND_LINE_LOCALE;
    let lines = variables.iter().fold(String::new(), |mut lines, variable| {
        let _ = write!(lines, "{variable} OVERRIDE={locale}\\n");
        lines
    });
    Breaker::Commands {
        breaks: format!("cp -p {file} {COMMAND_LINE_ASIDE} && printf '{lines}' >> {file}"),
        mends: format!("mv {COMMAND_LINE_ASIDE} {file}"),
        outcome: Outcome::Otherwise,
    }
}

/// A locale as `locale -a` spells it: the codeset in lower case and without
/// its hyphen, and a modifier after it. The check step has made sure the
/// codeset is UTF-8, so `de_DE.UTF-8` is listed as `de_DE.utf8` and
/// `sr_RS.UTF-8@latin` as `sr_RS.utf8@latin`.
/// A breaker for what the machine calls itself: another name, and back to
/// `name`. Its claim, the name asked of the machine, meets another answer.
fn renamed(name: &str) -> Breaker {
    Breaker::Commands {
        breaks: format!("printf broken-by-a-test > {KERNEL_HOSTNAME}"),
        mends: format!("printf %s {} > {KERNEL_HOSTNAME}", super::quoted(name)),
        outcome: Outcome::Otherwise,
    }
}

/// The name the running kernel has, as procfs gives it to read and to write
/// (proc(5): `/proc/sys/kernel/hostname`).
const KERNEL_HOSTNAME: &str = "/proc/sys/kernel/hostname";

/// Where a class's device's `/etc/hostname` is kept while a test has written
/// over it: in memory, gone at the next boot.
const HOSTNAME_ASIDE: &str = "/run/atomos-hostname-aside";

/// [`renamed`], for a class's device, whose name only its file knows: its
/// claim meets another answer too.
fn renamed_back() -> Breaker {
    Breaker::Commands {
        breaks: format!("printf broken-by-a-test > {KERNEL_HOSTNAME}"),
        mends: format!("cat /etc/hostname > {KERNEL_HOSTNAME}"),
        outcome: Outcome::Otherwise,
    }
}

fn as_compiled(locale: &str) -> String {
    let language = locale
        .split_once('.')
        .map_or(locale, |(language, _)| language);
    let modifier = locale
        .split_once('@')
        .map_or(String::new(), |(_, modifier)| format!("@{modifier}"));
    format!("{language}.utf8{modifier}")
}

/// Where logind reads what the machine does with its lid and its keys.
pub const SLEEP_LOGIND: &str = "/etc/systemd/logind.conf.d/atomos.conf";

/// Where systemd reads whether the machine may sleep at all.
pub const SLEEP_CONFIGURATION: &str = "/etc/systemd/sleep.conf.d/atomos.conf";

/// The unit of the service that holds every file the way to sleep and back
/// reads in memory, on every machine that may sleep (decision 0400).
pub const SLEEP_RESIDENT_UNIT: &str = "atomos-resident.service";

/// A machine that never sleeps: the lid ignored, in the file and by logind
/// itself, and asked to suspend it says it cannot. Nothing of the sleep
/// itself is claimed of one that may sleep: it is the system's own
/// behaviour, which no file of atomos's says, and whether it can is the
/// hardware's; the service that holds its way in memory is held running
/// under its ceiling with every other unit (`hardening:confined/`).
fn sleep(config: &Config) -> Vec<Expectation> {
    if config.may_sleep() {
        return Vec::new();
    }
    let origin = origin_of(config.sleep.as_ref(), "sleep");
    let property = |name: &str| {
        argv(&[
            "busctl",
            "get-property",
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            name,
        ])
    };
    vec![
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "system:sleep/lid-file".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: SLEEP_LOGIND.to_owned(),
                needle: "HandleLidSwitch=ignore\n".to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "system:sleep/never-file".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: SLEEP_CONFIGURATION.to_owned(),
                needle: "AllowSuspend=no\n".to_owned(),
            },
        },
        // What logind holds, which is what it does when the lid shuts: read
        // from it, not from the file. Its configuration moved aside and
        // logind told to read it again, and back.
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "mv {SLEEP_LOGIND} /run/atomos-broken-logind && systemctl reload systemd-logind"
                ),
                mends: format!(
                    "mv /run/atomos-broken-logind {SLEEP_LOGIND} && systemctl reload systemd-logind"
                ),
                outcome: Outcome::Otherwise,
            },
            id: "system:sleep/lid".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: property("HandleLidSwitch"),
                needle: "s \"ignore\"".to_owned(),
            },
        },
        // Asked whether it can suspend, logind answers "no" where the sleep
        // configuration forbids it -- to root here, which may otherwise, so
        // the "no" is the configuration's and not a missing permission (what
        // systemd 257 answers, measured; "na" is hardware that cannot). The
        // same question decides for a key, a desktop and `systemctl
        // suspend`. logind reads the configuration at every question, so
        // moving it aside is enough to break it.
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("mv {SLEEP_CONFIGURATION} /run/atomos-broken-sleep"),
                mends: format!("mv /run/atomos-broken-sleep {SLEEP_CONFIGURATION}"),
                outcome: Outcome::Otherwise,
            },
            id: "system:sleep/refused".to_owned(),
            level: Level::Three,
            origin,
            check: Check::CommandOutputContains {
                argv: argv(&[
                    "busctl",
                    "call",
                    "org.freedesktop.login1",
                    "/org/freedesktop/login1",
                    "org.freedesktop.login1.Manager",
                    "CanSuspend",
                ]),
                needle: "s \"no\"".to_owned(),
            },
        },
    ]
}

fn origin_of<T>(field: Option<&Spanned<T>>, name: &str) -> Origin {
    field.map_or_else(|| Origin::defaulted(name), |v| Origin::placed(name, v))
}

fn argv(parts: &[&str]) -> Argv {
    Argv::new(parts.iter().copied())
}

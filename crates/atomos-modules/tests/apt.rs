// SPDX-License-Identifier: Apache-2.0

//! Installing a package, for real.
//!
//! Everything about what the module asks for is checked next door without a
//! network. What only this can answer is whether apt is content with the tree
//! it is handed: whether a root filesystem materialised out of an image, owned
//! by ids a user namespace made up, with `/proc` bound in from the machine
//! outside, is a system `dpkg` will install into.
//!
//! Like the sandbox's own test, this binary is **both halves** — run with the
//! sentinel it is the inside of a sandbox — so it has a `main` rather than the
//! usual harness.
//!
//! Behind the `network` feature: it talks to a Debian mirror.

use std::path::PathBuf;
use std::process::ExitCode;

mod common;

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// What is installed: small, with one dependency nobody named.
///
/// The question here is whether apt is content with the tree it is handed, not
/// how long a big package takes.
const PACKAGES: &[&str] = &["tcpdump"];

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_journal::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    // What the sandbox says of its own is logged, from a thread of its own,
    // so whatever listens has to listen everywhere.
    tracing::subscriber::set_global_default(Heard).expect("the only listener");
    run()
}

/// What one installed package leaves behind, claim by claim.
///
/// Out of line only because there is a limit on how long a function may be, and
/// a list of claims is the part of a test that should be readable straight
/// through.
fn what_the_package_left(
    image: &atomos_modulekit::rootfs::Rootfs,
    base: &std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
) -> Vec<(&'static str, bool)> {
    vec![
        (
            "the package is in the image",
            image.exists("/usr/bin/tcpdump"),
        ),
        (
            "dpkg says it is installed and configured",
            String::from_utf8_lossy(image.read("/var/lib/dpkg/status").unwrap_or_default())
                .contains("Package: tcpdump"),
        ),
        (
            // tcpdump cannot capture anything without libpcap, and nothing in
            // the configuration mentioned it: what is being checked is that apt
            // resolved rather than that a name was copied.
            "its dependencies came with it",
            image.len() > base.len() && image.entries().keys().any(|path| path.contains("libpcap")),
        ),
        (
            "the index it was found through does not ship",
            !holds_files(image, "/var/lib/apt/lists"),
        ),
        (
            "and neither do the archives it was unpacked from",
            !holds_files(image, "/var/cache/apt/archives"),
        ),
        (
            // What apt downloads goes where the cache would be, cached or not,
            // so its directories are the base image's: the base has neither
            // `archives/` nor the `partial/` directories, and the image does
            // not gain them (Q-103).
            "apt's download directories are the base image's",
            [
                "var/cache/apt/archives",
                "var/cache/apt/archives/partial",
                "var/lib/apt/lists/partial",
                "var/lib/apt/lists/auxfiles",
            ]
            .iter()
            .all(|path| image.exists(&format!("/{path}")) == base.contains_key(*path)),
        ),
        (
            "the binary belongs to root, as the package says",
            image
                .entry("/usr/bin/tcpdump")
                .is_some_and(|entry| entry.owner == atomos_modulekit::rootfs::Owner::ROOT),
        ),
        (
            // The one thing that cannot be checked from inside the image: that
            // the machine the sandbox ran on is not part of it.
            "the machine it was built on is not in the image",
            !image.exists("/proc/self") && !image.exists("/sys/kernel"),
        ),
        (
            // The bits `chown(2)` takes away. Every file in the tree is written
            // by the builder and then given away inside the sandbox, and the
            // kernel clears set-user-ID on every chown of a file -- so without
            // the mode being applied again afterwards, `su` and `mount` come
            // back as 0755 on every build that installs anything, silently.
            // Every one the base image had, not a few by name.
            "every setuid and setgid file of the base image keeps its bits",
            privileged_lost(base, image).is_some_and(|lost| lost.is_empty()),
        ),
        (
            // What `useradd` leaves behind when a package's script makes a
            // service account: the previous contents of files this project
            // writes itself.
            "the account files a package's script replaced do not ship",
            !image.exists("/etc/passwd-") && !image.exists("/etc/group-"),
        ),
        (
            // The login records base-files' script makes (Q-145): with none
            // there, what would write them writes nothing.
            "wtmp, btmp and lastlog do not ship",
            ["/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog"]
                .iter()
                .all(|path| !image.exists(path)),
        ),
        (
            // Two copies of a one-and-a-half-megabyte template database, for
            // questions nothing will ask again.
            "the answers dpkg asked for while installing do not ship",
            !holds_files(image, "/var/cache/debconf"),
        ),
        (
            // Debian's presets enable a daily apt upgrade on any machine that
            // installs apt. This one updates by being replaced, so a timer that
            // fetches indexes every day is a network call that can achieve
            // nothing -- and a database backup into a RAM overlay is worse.
            "nothing periodic tries to administer the machine",
            [
                "apt-daily.timer",
                "apt-daily-upgrade.timer",
                "dpkg-db-backup.timer",
            ]
            .iter()
            .all(|unit| !image.exists(&format!("/etc/systemd/system/timers.target.wants/{unit}"))),
        ),
        (
            // And the cron half is turned off rather than taken away: those files
            // are the apt and dpkg packages' own, §12a says nothing a package
            // ships is deleted, and both of them read APT::Periodic.
            "the cron scripts a package shipped are neutralised, not deleted",
            image.exists("/etc/cron.daily/apt-compat")
                && image.exists("/etc/cron.daily/dpkg")
                && String::from_utf8_lossy(
                    image
                        .read("/etc/apt/apt.conf.d/99-atomos.conf")
                        .unwrap_or_default(),
                )
                .contains("APT::Periodic::Unattended-Upgrade \"0\""),
        ),
        (
            // And the sharpest case of it. apt had to resolve the mirror, which
            // it did through the builder's own resolver, bound over the image's
            // for the duration -- so what the image carries is the empty file
            // the base image's Cloudflare one was replaced with, and not a
            // resolver anybody inherited.
            "the resolver the build used is not the image's resolver",
            image
                .read("/etc/resolv.conf")
                .is_some_and(|holds| holds.trim_ascii().is_empty()),
        ),
    ]
}

/// What installing left under `/var/log`: nothing of anybody's own, as
/// everything logs to the journal.
fn what_it_logged(
    image: &atomos_modulekit::rootfs::Rootfs,
    base: &std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
) -> Vec<(&'static str, bool)> {
    vec![
        (
            // Everything logs to the journal: what dpkg and
            // update-alternatives would keep a file of goes nowhere, by a link
            // that is there after a real install. That dpkg's record reaches
            // the journal is the booted machine's to show.
            "dpkg's, update-alternatives' and fontconfig's logs are links to /dev/null",
            [
                "/var/log/dpkg.log",
                "/var/log/alternatives.log",
                "/var/log/fontconfig.log",
            ]
            .iter()
            .all(|path| {
                image.entry(path).map(|entry| &entry.content)
                    == Some(&atomos_modulekit::rootfs::Content::Symlink(
                        "/dev/null".to_owned(),
                    ))
            }),
        ),
        (
            // And no file of anybody's own is left under /var/log by
            // installing something -- what is there, the base image had.
            "installing writes no log file",
            image.entries().iter().all(|(path, entry)| {
                !path.starts_with("var/log/")
                    || !matches!(entry.content, atomos_modulekit::rootfs::Content::File(_))
                    || base.contains_key(path)
            }),
        ),
    ]
}

/// What a build gives its package steps in place of a network (§15.5),
/// found out as a build does: the archive asked about the base image's
/// suites, its release files verified and its indexes read.
struct Archive {
    established: atomos_engine::upstream::Established,
    indexes: Vec<atomos_engine::index::Index>,
    catalogue: atomos_engine::index::Catalogue,
    /// The moment its release files carry, every program's
    /// `SOURCE_DATE_EPOCH` as a build gives it (Q-277).
    epoch: Option<u64>,
}

impl Archive {
    fn asked(
        base: &atomos_modulekit::rootfs::Rootfs,
        fetch: atomos_engine::upstream::Fetch<'_>,
    ) -> Self {
        let registry = atomos_modules::registry().expect("it registers");
        let cache = atomos_engine::store::Cache::none();
        let heard = atomos_engine::upstream::ask(
            &registry,
            base,
            &cache,
            true,
            fetch,
            std::time::SystemTime::now(),
        );
        let (catalogue, _) =
            atomos_engine::index::read(&heard.indexes, &cache, fetch).expect("the indexes");
        Self {
            established: heard.established.expect("the archive answered"),
            indexes: heard.indexes,
            catalogue,
            epoch: heard.asked.epoch(),
        }
    }

    /// Put the indexes where `sandbox` keeps what apt reads, as a build does
    /// before its first step.
    fn given_to(
        &self,
        sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
        fetch: atomos_engine::upstream::Fetch<'_>,
    ) {
        let lists = sandbox
            .kept_packages()
            .expect("a sandbox that keeps packages")
            .join("lists");
        self.established
            .keep(&lists, &self.indexes, fetch)
            .expect("the indexes, where apt reads them");
    }
}

/// One request, on a tree of its own.
fn install_of(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
    packages: &[&str],
) -> Result<atomos_modulekit::rootfs::Rootfs, atomos_modulekit::module::Error> {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::sources::Sources;

    let mut image =
        atomos_modulekit::rootfs::Rootfs::seeded(entries).expect("a tree the image can hold");
    atomos_modules::apt::install(
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox,
            written: &atomos_modulekit::written::Written::default(),
        },
        &atomos_modules::apt::Request {
            packages: packages.iter().map(|name| (*name).to_owned()).collect(),
        },
    )?;
    Ok(image)
}

/// An error and everything it says caused it: a claim that failed says why
/// down to what the programs printed, not only which step it was.
fn why(error: &dyn std::error::Error) -> String {
    let mut said = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        said.push_str(": ");
        said.push_str(&next.to_string());
        cause = next.source();
    }
    said
}

/// The same request again, on the same tree, on the same day.
///
/// §13 says packages are the exception to byte identity *because a mirror
/// changes on somebody else's schedule*, and that is the only latitude it
/// gives. Two runs a second apart that disagree mean something inside the step
/// is not a function of its inputs — a timestamp, a map iterated, a temporary
/// name — and every layer built on it is a different image for a reason nobody
/// can see.
fn install_again(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> Result<atomos_modulekit::rootfs::Rootfs, atomos_modulekit::module::Error> {
    install_of(entries, sandbox, PACKAGES)
}

/// What maintainer scripts decide, as the image keeps it: an identity they
/// made is not kept, a user unit they enabled is.
fn what_scripts_decide(
    for_identity: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    for_user_units: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> Vec<(String, bool)> {
    let mut claims = Vec::new();
    // A package whose maintainer script gives the thing it was installed into an
    // identity. `dbus` is the one that matters, because `network-manager` brings
    // it: `/var/lib/dbus/machine-id` belongs to no package on a Debian machine,
    // which means somebody's script wrote it -- and a script that ran in the
    // build sandbox wrote it once, for every machine built from that
    // configuration.
    match install_of(for_identity, sandbox, &["dbus"]) {
        Ok(tree) => {
            let found = an_identity_in(&tree);
            claims.push((
                format!(
                    "a package that makes an identity does not leave one in the image{}",
                    found
                        .as_deref()
                        .map_or_default(|found| format!(": it is {found}"))
                ),
                found.is_none(),
            ));
        }
        Err(error) => claims.push((format!("installing dbus: {}", why(&error)), false)),
    }

    // A package that enables a *user* unit. §12a says whether a shipped unit
    // starts is this project's decision -- but where the decision is left to the
    // package, it has to actually happen: `pipewire`'s maintainer script runs
    // `deb-systemd-helper --user enable`, and the audio category's claim that a
    // sound server starts for whoever logs in rests on that running inside a
    // sandbox rather than on a machine. It is the cheapest package that does it.
    match install_of(for_user_units, sandbox, &["pipewire"]) {
        Ok(tree) => claims.push((
            "a package that enables a user unit gets to keep that decision".to_owned(),
            tree.entry("/etc/systemd/user/sockets.target.wants/pipewire.socket")
                .is_some(),
        )),
        Err(error) => claims.push((format!("installing pipewire: {}", why(&error)), false)),
    }
    claims
}

/// The questions [`who_the_answers_say`] has Perl ask.
const SCRIPT: &str = r#"
use strict; use warnings; use Socket; use POSIX ();
# Where an account writes what it found: the tree's root is root's, and the
# kernel holds an account to that.
mkdir "/said" or die "mkdir: $!";
chmod 01777, "/said" or die "chmod: $!";
my $path = "/run/peer.sock";
socket(my $server, AF_UNIX, SOCK_STREAM, 0) or die "socket: $!";
bind($server, pack_sockaddr_un($path)) or die "bind: $!";
# Anybody may connect, as to D-Bus's socket: connecting takes the right to
# write it, which the kernel holds an account to.
chmod 0777, $path or die "chmod: $!";
listen($server, 1) or die "listen: $!";
my $client = fork() // die "fork: $!";
if ($client == 0) {
    POSIX::setgid(43) or die "setgid: $!";
    POSIX::setuid(42) or die "setuid: $!";
    socket(my $to, AF_UNIX, SOCK_STREAM, 0) or die "socket: $!";
    connect($to, pack_sockaddr_un($path)) or die "connect: $!";
    sleep 2;
    POSIX::_exit(0);
}
accept(my $from, $server) or die "accept: $!";
my $peer = getsockopt($from, SOL_SOCKET, SO_PEERCRED) or die "getsockopt: $!";
my (undef, $uid, $gid) = unpack("iII", $peer);
waitpid($client, 0);
my $starter = fork() // die "fork: $!";
if ($starter == 0) {
    POSIX::setuid(44) or die "setuid: $!";
    # clone(CLONE_PARENT | SIGCHLD): a child of this one's parent.
    my $started = syscall(56, 0x8000 | 17, 0, 0, 0, 0);
    if ($started == 0) {
        open(my $said, ">", "/said/beside.said") or POSIX::_exit(1);
        print $said POSIX::getuid(), "\n";
        close $said;
    }
    POSIX::_exit(0);
}
1 while waitpid(-1, 0) > 0;
mkdir "/shared" or die "mkdir: $!";
chown 0, 45, "/shared" or die "chown: $!";
# Anybody may write here: what is asked is the group the directory gives.
chmod 02777, "/shared" or die "chmod: $!";
my $maker = fork() // die "fork: $!";
if ($maker == 0) {
    my $failed = sub {
        # Taken before open, which sets it again (Perl asks the new file
        # whether it is a terminal).
        my $error = $! + 0;
        open(my $why, ">", "/said/made.said") or POSIX::_exit(1);
        print $why "$_[0]: $error\n";
        close $why;
        POSIX::_exit(1);
    };
    POSIX::setgid(46) or $failed->("setgid");
    POSIX::setuid(47) or $failed->("setuid");
    # O_TMPFILE | O_WRONLY, then named with linkat(fd, "", ..., AT_EMPTY_PATH).
    sysopen(my $made, "/shared", 020200000 | 1, 0640) or $failed->("O_TMPFILE");
    # syscall takes strings as buffers it may write, so not as constants.
    my ($empty, $name) = ("", "/shared/made");
    syscall(265, fileno($made), $empty, -100, $name, 0x1000) == 0
        or $failed->("linkat");
    POSIX::_exit(0);
}
waitpid($maker, 0);
# A child that ended without saying why: its status says something.
if ($? != 0 && !-e "/said/made.said") {
    open(my $status, ">", "/said/made.said") or die "open: $!";
    print $status "ended with status $?\n";
    close $status;
}
my $keeper = fork() // die "fork: $!";
if ($keeper == 0) {
    # prctl(PR_SET_KEEPCAPS, 1), then root given up: the bit is still set,
    # and reading it back says so, as SECBIT_KEEP_CAPS (16).
    syscall(157, 8, 1, 0, 0, 0) == 0 or die "keepcaps: $!";
    POSIX::setuid(48) or die "setuid: $!";
    my $keeps = syscall(157, 7, 0, 0, 0, 0);
    my $bits = syscall(157, 27, 0, 0, 0, 0);
    # Securebits are set only with CAP_SETPCAP, which an account lacks.
    my $newer = syscall(157, 28, 0x100, 0, 0, 0) == -1 ? $! + 0 : 0;
    open(my $kept, ">", "/said/kept.said") or POSIX::_exit(1);
    print $kept "$keeps $bits $newer\n";
    close $kept;
    POSIX::_exit(0);
}
waitpid($keeper, 0);
# An ACL that names group 4 (adm), as systemd's tmpfiles sets on the journal:
# version 2, then user::rwx, group::r-x, group:4:r-x, mask::r-x, other::r-x.
# Set and read back as the kernel keeps it; the image's filesystem keeps none.
my ($target, $acl_name) = ("/acl.target", "system.posix_acl_access");
open(my $touched, ">", $target) or die "open: $!";
close $touched;
my $acl = pack("V", 2) . pack("vvV", 1, 7, 0xffffffff) . pack("vvV", 4, 5, 0xffffffff)
    . pack("vvV", 8, 5, 4) . pack("vvV", 0x10, 5, 0xffffffff) . pack("vvV", 0x20, 5, 0xffffffff);
my $set = syscall(188, $target, $acl_name, $acl, length($acl), 0) == -1 ? $! + 0 : 0;
my $buffer = "\0" x 64;
my $get = syscall(191, $target, $acl_name, $buffer, 64) == -1 ? $! + 0 : 0;
open(my $acl_said, ">", "/acl.said") or die "open: $!";
print $acl_said "$set $get\n";
close $acl_said;
# The same as a directory's default, which what is made in it inherits.
my ($directory, $default_name) = ("/acl.dir", "system.posix_acl_default");
mkdir $directory or die "mkdir: $!";
syscall(188, $directory, $default_name, $acl, length($acl), 0) == 0
    or die "default ACL: $!";
# clone with CLONE_NEWUSER | SIGCHLD: refused, ENOSPC (28), as the sandbox's
# namespace may make no other.
my $nested = syscall(56, 0x10000000 | 17, 0, 0, 0, 0);
POSIX::_exit(0) if $nested == 0;
my $nested_said = $nested == -1 ? $! + 0 : "started $nested";
open(my $nest_said, ">", "/nested.said") or die "open: $!";
print $nest_said "$nested_said\n";
close $nest_said;
open(my $said, ">", "/peer.said") or die "open: $!";
print $said "$uid:$gid\n";
close $said;
unlink $path;
"#;

// A program that is somebody else starts a child and ends at once at a
// signal from the kernel (SIGSEGV, a read of address 8): the child is who
// its parent was, never root.
const CRASHING: &str = r#"
use strict; use warnings; use POSIX ();
# Where an account writes what it found: the tree's root is root's, and the
# kernel holds an account to that.
mkdir "/said" or die "mkdir: $!";
chmod 01777, "/said" or die "chmod: $!";
my $parent = fork() // die "fork: $!";
if ($parent == 0) {
    POSIX::setuid(49) or die "setuid: $!";
    my $child = fork() // die "fork: $!";
    if ($child == 0) {
        sleep 1;
        open(my $said, ">", "/said/orphan.said") or POSIX::_exit(1);
        print $said POSIX::getuid(), "\n";
        close $said;
        POSIX::_exit(0);
    }
    my $nothing = unpack("p", pack("J", 8));
    POSIX::_exit(0);
}
waitpid($parent, 0);
sleep 2;
"#;

// A parent starts a process that becomes 52 and starts a child beside
// itself (CLONE_PARENT), and at once starts another of its own: the first is
// 52 and the second root, never one taken for the other.
const SIBLINGS: &str = r#"
use strict; use warnings; use POSIX ();
# Where an account writes what it found: the tree's root is root's, and the
# kernel holds an account to that.
mkdir "/said" or die "mkdir: $!";
chmod 01777, "/said" or die "chmod: $!";
my $caller = fork() // die "fork: $!";
if ($caller == 0) {
    POSIX::setuid(52) or die "setuid: $!";
    my $started = syscall(56, 0x8000 | 17, 0, 0, 0, 0);
    if ($started == 0) {
        sleep 2;
        open(my $said, ">", "/said/caller.said") or POSIX::_exit(1);
        print $said POSIX::getuid(), "\n";
        close $said;
        POSIX::_exit(0);
    }
    POSIX::_exit(0);
}
my $sibling = fork() // die "fork: $!";
if ($sibling == 0) {
    sleep 2;
    open(my $said, ">", "/said/sibling.said") or POSIX::_exit(1);
    print $said POSIX::getuid(), "\n";
    close $said;
    POSIX::_exit(0);
}
1 while waitpid(-1, 0) > 0;
"#;

/// Whether a child started beside its starter, while the parent started
/// another, is told apart from it, and what was found.
fn siblings_kept(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> (bool, String) {
    let mut tree =
        atomos_modulekit::rootfs::Rootfs::seeded(entries).expect("a tree the image can hold");
    let ran = sandbox.run(
        &mut tree,
        &[vec![
            "/usr/bin/perl".to_owned(),
            "-e".to_owned(),
            SIBLINGS.to_owned(),
        ]],
        &std::collections::BTreeMap::new(),
    );
    if let Err(error) = ran {
        return (false, format!("refused: {}", why(&error)));
    }
    let said = |path: &str| match tree.entry(path).map(|entry| &entry.content) {
        Some(atomos_modulekit::rootfs::Content::File(bytes)) => {
            String::from_utf8_lossy(bytes).trim().to_owned()
        }
        _ => "nothing".to_owned(),
    };
    let (caller, sibling) = (said("/said/caller.said"), said("/said/sibling.said"));
    (
        caller == "52" && sibling == "0",
        format!("the caller's child is {caller}, the parent's {sibling}"),
    )
}

/// Whether a child whose parent the kernel ended as it started it is its
/// parent's, and what was found.
fn provenance_kept(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> (bool, String) {
    let mut crashed =
        atomos_modulekit::rootfs::Rootfs::seeded(entries).expect("a tree the image can hold");
    let ran = sandbox.run(
        &mut crashed,
        &[vec![
            "/usr/bin/perl".to_owned(),
            "-e".to_owned(),
            CRASHING.to_owned(),
        ]],
        &std::collections::BTreeMap::new(),
    );
    if let Err(error) = ran {
        return (false, format!("refused: {}", why(&error)));
    }
    let uid = match crashed
        .entry("/said/orphan.said")
        .map(|entry| &entry.content)
    {
        Some(atomos_modulekit::rootfs::Content::File(bytes)) => {
            String::from_utf8_lossy(bytes).trim().to_owned()
        }
        _ => "nothing".to_owned(),
    };
    (uid == "49", format!("it is {uid}"))
}

/// What a program learns of who another is, with real ids under the
/// sandbox's subordinate range (decision 0055), asked by Debian's own Perl,
/// which every Debian image has:
///
/// - a server that is root asks a client that became `42:43` who it is
///   (`SO_PEERCRED`, as D-Bus and PostgreSQL's `peer` ask): `42:43`;
/// - a process that became `44` starts a child beside itself, its own
///   parent's (`clone` with `CLONE_PARENT`): the child is `44`, as the one
///   that started it, not its parent's root;
/// - a process that became `47:46` makes a file without a name (`O_TMPFILE`)
///   in a set-group-ID directory of group `45`, and names it: `47:45`;
/// - `clone` with `CLONE_NEWUSER` is refused, `ENOSPC`: the sandbox's
///   namespace may make no other (R6);
/// - root sets a POSIX ACL that names a group, and a default one on a
///   directory, as the kernel takes them -- and neither is in the image,
///   whose filesystem has no place for one, and each is said (Q-305).
fn who_the_answers_say(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> Vec<(String, bool)> {
    let orphan = provenance_kept(entries.clone(), sandbox);
    let siblings = siblings_kept(entries.clone(), sandbox);
    let mut image =
        atomos_modulekit::rootfs::Rootfs::seeded(entries).expect("a tree the image can hold");
    let commands = vec![vec![
        "/usr/bin/perl".to_owned(),
        "-e".to_owned(),
        SCRIPT.to_owned(),
    ]];
    let environment = std::collections::BTreeMap::from([(
        "PATH".to_owned(),
        "/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
    )]);
    let orphaned = (
        format!(
            "a child whose parent the kernel ended as it started it is its parent's: {}",
            orphan.1
        ),
        orphan.0,
    );
    if let Err(error) = sandbox.run(&mut image, &commands, &environment) {
        return vec![
            orphaned,
            (format!("asking who is who: {}", why(&error)), false),
        ];
    }
    let said = |path: &str| match image.entry(path).map(|entry| &entry.content) {
        Some(atomos_modulekit::rootfs::Content::File(bytes)) => {
            String::from_utf8_lossy(bytes).trim().to_owned()
        }
        _ => "nothing".to_owned(),
    };
    let made = image.entry("/shared/made").map_or_else(
        || format!("nothing ({})", said("/said/made.said")),
        |entry| format!("{}:{}", entry.owner.uid, entry.owner.gid),
    );
    let mut claims = vec![
        orphaned,
        (
            format!(
                "a child beside its starter is told from one its parent started at once: {}",
                siblings.1
            ),
            siblings.0,
        ),
        (
            format!(
                "a file made without a name in a set-group-ID directory is its group's: {made}"
            ),
            // 95, EOPNOTSUPP: the kernel's own answer where its overlayfs makes
            // no unnamed file (Ubuntu 24.04's Linux 6.8).
            made == "47:45" || made == "nothing (O_TMPFILE: 95)",
        ),
    ];
    claims.extend(ANSWERS.iter().map(|(file, claim, expected)| {
        let found = said(file);
        (format!("{claim}: {found}"), found == *expected)
    }));
    claims.push(acls_said(&image));
    claims
}

/// Each access control list a program set is said, with its path and kind,
/// and none is in the image (Q-305): squashfs, the image's filesystem, has no
/// place for one.
fn acls_said(image: &atomos_modulekit::rootfs::Rootfs) -> (String, bool) {
    let heard = HEARD.lock().expect("what was heard").clone();
    let said: Vec<&String> = heard
        .iter()
        .filter(|line| line.contains("access control list"))
        .collect();
    let access = said.iter().any(|line| {
        line.starts_with("an access control list was set on /acl.target, and is not in the image")
    });
    let default = said.iter().any(|line| {
        line.starts_with(
            "a default access control list was set on /acl.dir, and is not in the image",
        )
    });
    let carried = image.entries().values().any(|entry| {
        entry
            .xattrs
            .keys()
            .any(|name| name.starts_with("system.posix_acl"))
    });
    (
        format!("each access control list set is said, and none is in the image: {said:?}"),
        access && default && !carried,
    )
}

/// Every line logged at `info` or louder, in the order it was: what the
/// sandbox said of its own among it.
static HEARD: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// A listener for the log that keeps what it says at `info` and louder.
struct Heard;

impl tracing::Subscriber for Heard {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::INFO
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        use std::fmt::Write as _;
        let mut message = String::new();
        event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                if field.name() == "message" {
                    let _ = write!(message, "{value:?}");
                }
            },
        );
        HEARD.lock().expect("what was heard").push(message);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// What [`SCRIPT`] writes, what it shows, and what it must say.
const ANSWERS: &[(&str, &str, &str)] = &[
    (
        "/nested.said",
        "clone that makes a user namespace is refused, ENOSPC",
        "28",
    ),
    // 0 and 0: set, and read back, as the kernel keeps it.
    (
        "/acl.said",
        "a POSIX ACL is set and read back as the kernel keeps one",
        "0 0",
    ),
    // 1: kept; 16: SECBIT_KEEP_CAPS; 1: EPERM, without CAP_SETPCAP.
    (
        "/said/kept.said",
        "what was set of capabilities is what is read back",
        "1 16 1",
    ),
    (
        "/peer.said",
        "a socket's other end is who it became",
        "42:43",
    ),
    (
        "/said/beside.said",
        "a child started beside its starter is who its starter was",
        "44",
    ),
];

/// Every file the packages installed in this run hold as their `.deb`s say,
/// or as `dpkg-statoverride` says (M15.6), by what the build asks after a
/// step: every path of the image held to the packages dpkg lists for it,
/// each `.deb` in the cache first held to the SHA-256 the indexes the test
/// verified give it, and a package passed over only if the base image had
/// it -- `given`, at the same version.
fn as_their_packages_say(
    tree: &atomos_modulekit::rootfs::Rootfs,
    supplied: &atomos_engine::run::Supplied<'_>,
    given: &atomos_engine::integrity::Installed,
) -> (String, bool) {
    use atomos_modulekit::sandbox::Sandbox as _;
    let (Some(archives), Some(indexes)) = (supplied.archives(), supplied.supplies) else {
        return (
            "a sandbox that hands packages over, and indexes".to_owned(),
            false,
        );
    };
    let every: std::collections::BTreeSet<String> = tree.entries().keys().cloned().collect();
    let installed = atomos_engine::integrity::installed(tree);
    let new = installed
        .iter()
        .filter(|(package, version)| given.get(*package) != Some(*version))
        .count();
    match atomos_engine::integrity::held_to_their_packages(
        tree,
        &archives,
        &every,
        given,
        Some(indexes.catalogue),
    ) {
        Ok(unlike) => (
            format!(
                "every file of the {new} packages installed is as its verified .deb or its \
                 statoverride says{}",
                if unlike.is_empty() {
                    String::new()
                } else {
                    format!(
                        ", and these are not: {}",
                        atomos_engine::integrity::said(&unlike)
                    )
                }
            ),
            unlike.is_empty() && new > 0,
        ),
        Err(why) => (format!("the packages could not be held to: {why}"), false),
    }
}

/// The owners Debian's own packages give what they install, held to what
/// Debian says rather than to what an earlier build happened to make.
///
/// The kernel keeps them, under the sandbox's range of subordinate ids
/// (decision 0055): what is checked here is that every `chown` a maintainer
/// script made reached the image as it made it. Each is a different way a
/// package sets an owner:
///
/// - `dbus`'s script gives its launch helper to the group it made and sets
///   it set-user-ID afterwards (`dpkg-statoverride`): `root:messagebus 4754`;
/// - `chrony`'s script makes `_chrony` and gives it the key file to read:
///   `root:_chrony 0640`;
/// - `man-db`'s script hands its cache to `man`, and `mandb` writes it as
///   `man`: every directory in it is `man:man`;
/// - `fping`'s script gives its program `cap_net_raw` with `setcap`, and
///   makes it set-user-ID only where that fails: the image holds the
///   capability in the form a machine's own root is given it (revision 2,
///   no namespace's root in it), and the program is not set-user-ID.
fn what_owners_debian_gives(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    supplied: &atomos_engine::run::Supplied<'_>,
) -> Vec<(String, bool)> {
    let sandbox: &dyn atomos_modulekit::sandbox::Sandbox = supplied;
    // What the base image had, which the build was given rather than
    // fetched as packages.
    let given = atomos_modulekit::rootfs::Rootfs::seeded(entries.clone())
        .map_or_default(|base| atomos_engine::integrity::installed(&base));
    let tree = match install_of(entries, sandbox, &["dbus", "chrony", "man-db", "fping"]) {
        Ok(tree) => tree,
        Err(error) => {
            return vec![(
                format!("installing dbus, chrony, man-db and fping: {}", why(&error)),
                false,
            )];
        }
    };
    // An id by its name, from the image's own account files.
    let id = |file: &str, name: &str| -> Option<u32> {
        String::from_utf8_lossy(tree.read(file)?)
            .lines()
            .find_map(|line| {
                let mut fields = line.split(':');
                (fields.next() == Some(name))
                    .then(|| fields.nth(1)?.parse().ok())
                    .flatten()
            })
    };
    let is = |path: &str, user: Option<u32>, group: Option<u32>, mode: u32| {
        tree.entry(path).is_some_and(|entry| {
            Some(entry.owner.uid) == user && Some(entry.owner.gid) == group && entry.mode == mode
        })
    };
    let root = Some(0);
    let man = (id("/etc/passwd", "man"), id("/etc/group", "man"));
    let cache: Vec<_> = tree
        .entries()
        .iter()
        .filter(|(path, entry)| {
            (path.as_str() == "var/cache/man" || path.starts_with("var/cache/man/"))
                && matches!(entry.content, atomos_modulekit::rootfs::Content::Directory)
        })
        .collect();
    vec![
        as_their_packages_say(&tree, supplied, &given),
        (
            "dbus's launch helper is root:messagebus and set-user-ID (4754), as its script \
             leaves it"
                .to_owned(),
            is(
                "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
                root,
                id("/etc/group", "messagebus"),
                0o4754,
            ),
        ),
        (
            "chrony's key file is root:_chrony 0640, for the account its script made".to_owned(),
            is(
                "/etc/chrony/chrony.keys",
                root,
                id("/etc/group", "_chrony"),
                0o640,
            ),
        ),
        (
            // VFS_CAP_REVISION_2 with the effective flag, CAP_NET_RAW (13)
            // permitted, nothing inheritable: what `setcap cap_net_raw+ep`
            // writes for a machine's own root.
            "fping holds cap_net_raw for the machine's root, and is not set-user-ID".to_owned(),
            tree.entry("/usr/bin/fping").is_some_and(|entry| {
                entry.mode == 0o755
                    && entry.owner == atomos_modulekit::rootfs::Owner::ROOT
                    && entry.xattrs.get("security.capability").map(Vec::as_slice)
                        == Some(
                            &[
                                1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                            ][..],
                        )
            }),
        ),
        (
            format!(
                "every directory of man-db's cache is man:man, written as man ({} of them)",
                cache.len()
            ),
            man.0.is_some()
                && cache.len() > 1
                && cache
                    .iter()
                    .all(|(_, entry)| (Some(entry.owner.uid), Some(entry.owner.gid)) == man),
        ),
    ]
}

/// The real base image, because the question is whether apt is content with a
/// root filesystem this project produced.
fn the_base_image() -> atomos_modulekit::rootfs::Rootfs {
    atomos_engine::bootstrap::fetch(
        atomos_engine::bootstrap::BASE_IMAGE,
        &atomos_engine::store::Cache::none(),
    )
    .expect("the base image")
    .rootfs
}

/// A machine identity in a tree, if there is one.
///
/// Two files, and neither may travel: a build machine's idea of who it is,
/// copied into every image, makes a fleet of machines that agree about
/// something they should each have decided for themselves (master prompt
/// section 25).
fn an_identity_in(image: &atomos_modulekit::rootfs::Rootfs) -> Option<String> {
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if image
            .read(path)
            .is_some_and(|holds| !holds.trim_ascii().is_empty())
        {
            return Some(path.to_owned());
        }
    }
    None
}

/// Where two trees disagree, in the words a person would want.
///
/// The first difference, not all of them: a list of four thousand paths is a
/// list nobody reads, and the first one is nearly always the reason.
fn differ(
    one: &atomos_modulekit::rootfs::Rootfs,
    other: &atomos_modulekit::rootfs::Rootfs,
) -> Option<String> {
    for (path, entry) in one.entries() {
        match other.entries().get(path) {
            None => return Some(format!("{path:?} is in the first tree and not the second")),
            Some(theirs) if theirs != entry => {
                return Some(format!("{path:?} is not the same file in both"));
            }
            Some(_) => {}
        }
    }
    for path in other.entries().keys() {
        if !one.entries().contains_key(path) {
            return Some(format!("{path:?} is in the second tree and not the first"));
        }
    }
    None
}

/// The package cache every build shares (§13), claim by claim.
///
/// Two installs through it: the first fetches, the second must find the same
/// file and leave it alone -- the same inode, the same modification time -- and
/// neither may put any of the cache into the image. And the cache is the
/// builder's: apt downloads as `_apt`, which on the host is an id the builder
/// cannot delete as.
fn through_the_cache(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    work: &std::path::Path,
    (archive, supplies, fetch): (
        &Archive,
        &atomos_engine::run::Supplies<'_>,
        atomos_engine::upstream::Fetch<'_>,
    ),
) -> Vec<(String, bool)> {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-packages-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let packages = temporary.path();
    // Made here, by this process, so that its owner is the person building.
    std::fs::create_dir_all(packages).expect("a directory for the cache");
    let cached = atomos_engine::sandbox::Sandbox::with_helper(
        work.join("cached"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own")
    .with_packages(packages);
    archive.given_to(&cached, fetch);
    let cached = atomos_engine::run::Supplied {
        sandbox: &cached,
        supplies: Some(supplies),
    };

    let first = install_of(entries.clone(), &cached, PACKAGES);
    let fetched = find_deb(packages, supplies.catalogue, "tcpdump");
    let second = install_of(entries.clone(), &cached, PACKAGES);
    let kept = find_deb(packages, supplies.catalogue, "tcpdump");
    // And once without it, which must make the same image (Q-103).
    let fresh = atomos_engine::sandbox::Sandbox::with_helper(
        work.join("fresh"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    archive.given_to(&fresh, fetch);
    let fresh = atomos_engine::run::Supplied {
        sandbox: &fresh,
        supplies: Some(supplies),
    };
    let without = install_of(entries, &fresh, PACKAGES);

    match (first, second) {
        (Ok(one), Ok(two)) => vec![
            (
                "a package is kept in the shared cache".to_owned(),
                fetched.is_some(),
            ),
            (
                "and the second build uses it rather than fetching it again".to_owned(),
                fetched.is_some() && fetched == kept,
            ),
            (
                "the cache belongs to the person building, not to apt's account".to_owned(),
                owned_by_the_builder(packages, owner(packages)),
            ),
            (
                "and nothing of it is in the image".to_owned(),
                !holds_files(&one, "/var/cache/apt/archives")
                    && !holds_files(&two, "/var/lib/apt/lists"),
            ),
            match &without {
                Ok(without) => {
                    let difference = differ(&one, without);
                    (
                        format!(
                            "and the image is the one a build without the cache makes{}",
                            difference
                                .as_deref()
                                .map_or_default(|why| format!(": {why}"))
                        ),
                        difference.is_none(),
                    )
                }
                Err(error) => (
                    format!("installing without the cache: {}", why(&error)),
                    false,
                ),
            },
        ],
        (first, second) => [first, second]
            .into_iter()
            .filter_map(Result::err)
            .map(|error| {
                (
                    format!("installing through the cache: {}", why(&error)),
                    false,
                )
            })
            .collect(),
    }
}

/// Whether anything but a directory lies beneath `directory`.
fn holds_files(image: &atomos_modulekit::rootfs::Rootfs, directory: &str) -> bool {
    let within = format!("{}/", directory.trim_start_matches('/'));
    image.entries().iter().any(|(path, entry)| {
        path.starts_with(&within) && entry.content != atomos_modulekit::rootfs::Content::Directory
    })
}

/// A downloaded package in the cache's pool, by the hash the verified
/// indexes give its newest version, as the inode and time that would change
/// if it were fetched again.
fn find_deb(
    packages: &std::path::Path,
    catalogue: &atomos_engine::index::Catalogue,
    name: &str,
) -> Option<(u64, std::time::SystemTime)> {
    use std::os::unix::fs::MetadataExt as _;

    let (_, entry) = catalogue.newest(name, "amd64")?;
    std::fs::metadata(packages.join(atomos_engine::pool::DIRECTORY).join(format!(
        "{}{}",
        entry.sha256,
        atomos_engine::pool::ENDING
    )))
    .ok()
    .and_then(|metadata| Some((metadata.ino(), metadata.modified().ok()?)))
}

/// Who a path belongs to.
fn owner(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path).map_or(u32::MAX, |metadata| metadata.uid())
}

/// Whether everything in the cache belongs to the person running the build.
fn owned_by_the_builder(directory: &std::path::Path, me: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let Ok(entries) = std::fs::read_dir(directory) else {
        return false;
    };
    entries.flatten().all(|entry| {
        let owned = entry.metadata().is_ok_and(|metadata| metadata.uid() == me);
        let inside = !entry.file_type().is_ok_and(|kind| kind.is_dir())
            || owned_by_the_builder(&entry.path(), me);
        owned && inside
    })
}

/// Which of the base image's setuid and setgid files came back without
/// their bits; `None` when it had none, which would make the question empty.
fn privileged_lost(
    base: &std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    image: &atomos_modulekit::rootfs::Rootfs,
) -> Option<Vec<String>> {
    let privileged: Vec<(&String, u32)> = base
        .iter()
        .filter(|(_, entry)| {
            matches!(entry.content, atomos_modulekit::rootfs::Content::File(_))
                && entry.mode & 0o6000 != 0
        })
        .map(|(path, entry)| (path, entry.mode & 0o6000))
        .collect();
    if privileged.is_empty() {
        return None;
    }
    Some(
        privileged
            .iter()
            .filter(|(path, bits)| {
                image
                    .entries()
                    .get(path.as_str())
                    .is_none_or(|entry| entry.mode & 0o6000 != *bits)
            })
            .map(|(path, _)| (*path).clone())
            .collect(),
    )
}

fn run() -> ExitCode {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-apt-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let work = temporary.path();
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        work,
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");

    // Kept so that the second run below starts from the same tree rather than
    // from a second download.
    let base = the_base_image();
    let base_entries = base.entries().clone();

    // What a build gives its package steps in place of a network (§15.5),
    // found out as a build does.
    let client = atomos_oci::archive::Archive::default();
    let fetch = |url: &str| {
        client
            .fetch(url, 64 << 20)
            .map_err(atomos_engine::upstream::Unfetched::from)
    };
    let packages = |url: &str, size: u64| {
        client
            .fetch(url, size.saturating_add(1))
            .map_err(atomos_engine::upstream::Unfetched::from)
    };
    let archive = Archive::asked(&base, &fetch);
    let supplies = atomos_engine::run::Supplies {
        catalogue: &archive.catalogue,
        fetch: &packages,
        epoch: archive.epoch,
        admitted: None,
        recipes: None,
    };
    archive.given_to(&sandbox, &fetch);
    let given = atomos_engine::run::Supplied {
        sandbox: &sandbox,
        supplies: Some(&supplies),
    };

    // One small package with one dependency, so the test is about the
    // mechanism rather than about how long a big package takes.
    let image = match install_of(base_entries.clone(), &given, PACKAGES) {
        Ok(tree) => tree,
        Err(error) => {
            println!("FAILED: {}", why(&error));
            return ExitCode::FAILURE;
        }
    };

    let for_identity = base_entries.clone();
    let for_user_units = base_entries.clone();
    let for_cache = base_entries.clone();
    let for_owners = base_entries.clone();
    let for_answers = base_entries.clone();
    let again = match install_again(base_entries, &given) {
        Ok(tree) => tree,
        Err(error) => {
            println!("FAILED: the same request a second time: {}", why(&error));
            return ExitCode::FAILURE;
        }
    };

    let (mut passed, mut failed) = (0, 0);
    let mut check = |claim: &str, ok: bool| {
        if ok {
            println!("ok: {claim}");
            passed += 1;
        } else {
            println!("FAILED: {claim}");
            failed += 1;
        }
    };

    for (claim, ok) in what_the_package_left(&image, &for_cache)
        .into_iter()
        .chain(what_it_logged(&image, &for_cache))
    {
        check(claim, ok);
    }

    for (claim, ok) in what_scripts_decide(for_identity, for_user_units, &given)
        .into_iter()
        .chain(what_owners_debian_gives(for_owners, &given))
        .chain(who_the_answers_say(for_answers, &given))
    {
        check(&claim, ok);
    }

    for (claim, ok) in through_the_cache(for_cache, work, (&archive, &supplies, &fetch)) {
        check(&claim, ok);
    }
    // Last: every install above goes through it.

    match differ(&image, &again) {
        None => check("the same request twice produces the same tree", true),
        Some(why) => check(
            &format!("the same request twice produced the same tree: {why}"),
            false,
        ),
    }

    println!("test result: ok. {passed} passed; {failed} failed;");
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

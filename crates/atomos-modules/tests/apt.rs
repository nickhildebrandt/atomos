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

#[cfg(feature = "network")]
mod base;

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// What is installed: small, with one dependency nobody named.
///
/// The question here is whether apt is content with the tree it is handed, not
/// how long a big package takes.
#[cfg(feature = "network")]
const PACKAGES: &[&str] = &["tcpdump"];

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_modulekit::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    // What the sandbox says of its own is logged, from a thread of its own,
    // so whatever listens has to listen everywhere.
    #[cfg(feature = "network")]
    tracing::subscriber::set_global_default(Heard).expect("the only listener");
    run()
}

#[cfg(not(feature = "network"))]
fn run() -> ExitCode {
    println!("test result: ok. 0 passed; 0 failed; the network feature is off");
    ExitCode::SUCCESS
}

/// What one installed package leaves behind, claim by claim.
///
/// Out of line only because there is a limit on how long a function may be, and
/// a list of claims is the part of a test that should be readable straight
/// through.
#[cfg(feature = "network")]
fn what_the_package_left(
    image: &atomos_modulekit::Rootfs,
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
#[cfg(feature = "network")]
fn what_it_logged(
    image: &atomos_modulekit::Rootfs,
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
#[cfg(feature = "network")]
struct Archive {
    established: atomos_engine::upstream::Established,
    indexes: Vec<atomos_engine::index::Index>,
    catalogue: atomos_engine::index::Catalogue,
}

#[cfg(feature = "network")]
impl Archive {
    fn asked(base: &atomos_modulekit::Rootfs, fetch: atomos_engine::upstream::Fetch<'_>) -> Self {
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
        }
    }

    /// Put the indexes where `sandbox` keeps what apt reads, as a build does
    /// before its first step.
    fn given_to(
        &self,
        sandbox: &dyn atomos_modulekit::Sandbox,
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
#[cfg(feature = "network")]
fn install_of(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::Sandbox,
    packages: &[&str],
) -> Result<atomos_modulekit::Rootfs, atomos_modulekit::Error> {
    use atomos_modulekit::{Build, Sources};

    let mut image = atomos_modulekit::Rootfs::seeded(entries).expect("a tree the image can hold");
    atomos_modules::apt::install(
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &atomos_modulekit::builds::NoBuilds,
        },
        &atomos_modules::apt::Request {
            packages: packages.iter().map(|name| (*name).to_owned()).collect(),
        },
    )?;
    Ok(image)
}

/// An error and everything it says caused it: a claim that failed says why
/// down to what the programs printed, not only which step it was.
#[cfg(feature = "network")]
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
#[cfg(feature = "network")]
fn install_again(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::Sandbox,
) -> Result<atomos_modulekit::Rootfs, atomos_modulekit::Error> {
    install_of(entries, sandbox, PACKAGES)
}

/// What maintainer scripts decide, as the image keeps it: an identity they
/// made is not kept, a user unit they enabled is.
#[cfg(feature = "network")]
fn what_scripts_decide(
    for_identity: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    for_user_units: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::Sandbox,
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
#[cfg(feature = "network")]
const SCRIPT: &str = r#"
use strict; use warnings; use Socket; use POSIX ();
my $path = "/run/peer.sock";
socket(my $server, AF_UNIX, SOCK_STREAM, 0) or die "socket: $!";
bind($server, pack_sockaddr_un($path)) or die "bind: $!";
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
        open(my $said, ">", "/beside.said") or POSIX::_exit(1);
        print $said POSIX::getuid(), "\n";
        close $said;
    }
    POSIX::_exit(0);
}
1 while waitpid(-1, 0) > 0;
# The same, by a starter that then works in its own code for two seconds,
# asking nothing -- to /proc it is not through its call -- before it ends.
my $busy = fork() // die "fork: $!";
if ($busy == 0) {
    POSIX::setuid(51) or die "setuid: $!";
    my $started = syscall(56, 0x8000 | 17, 0, 0, 0, 0);
    if ($started == 0) {
        sleep 3;
        open(my $said, ">", "/busy.said") or POSIX::_exit(1);
        print $said POSIX::getuid(), "\n";
        close $said;
        POSIX::_exit(0);
    }
    my $until = time + 2;
    1 while time < $until;
    POSIX::_exit(0);
}
1 while waitpid(-1, 0) > 0;
mkdir "/shared" or die "mkdir: $!";
chown 0, 45, "/shared" or die "chown: $!";
chmod 02775, "/shared" or die "chmod: $!";
my $maker = fork() // die "fork: $!";
if ($maker == 0) {
    my $failed = sub {
        # Taken before open, which sets it again (Perl asks the new file
        # whether it is a terminal).
        my $error = $! + 0;
        open(my $why, ">", "/made.said") or POSIX::_exit(1);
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
if ($? != 0 && !-e "/made.said") {
    open(my $status, ">", "/made.said") or die "open: $!";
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
    # A securebit newer than Linux 6.12 is refused as 6.12 refuses it.
    my $newer = syscall(157, 28, 0x100, 0, 0, 0) == -1 ? $! + 0 : 0;
    open(my $kept, ">", "/kept.said") or POSIX::_exit(1);
    print $kept "$keeps $bits $newer\n";
    close $kept;
    POSIX::_exit(0);
}
waitpid($keeper, 0);
# An ACL that names group 4 (adm), as systemd's tmpfiles sets on the journal:
# version 2, then user::rwx, group::r-x, group:4:r-x, mask::r-x, other::r-x.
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
# One larger than the sandbox reads -- 65 entries -- which may say anything:
# said too, not taken for the mode.
my $large_target = "/acl.large";
open(my $large, ">", $large_target) or die "open: $!";
close $large;
my $long = pack("V", 2) . pack("vvV", 1, 7, 0xffffffff) x 65;
syscall(188, $large_target, $acl_name, $long, length($long), 0);
# The same, by a program a package's maintainer script runs: dpkg says which
# in the environment, and the notice names the package.
{
    local $ENV{DPKG_MAINTSCRIPT_PACKAGE} = "acl-demo";
    local $ENV{DPKG_MAINTSCRIPT_NAME} = "postinst";
    my $script = fork() // die "fork: $!";
    if ($script == 0) {
        exec($^X, "-e", 'my ($p, $n, $v) = ("/acl.target", "system.posix_acl_default", "x");'
            . ' syscall(188, $p, $n, $v, 1, 0); exit 0') or POSIX::_exit(1);
    }
    waitpid($script, 0);
}
# stat(2) of a file the sandbox answers for -- one owned by 50 -- into a
# buffer in Perl's own code, which the program cannot write: EFAULT (14),
# as the kernel answers, and Perl's code is left as it was.
my $owned = "/owned.target";
open(my $made_owned, ">", $owned) or die "open: $!";
close $made_owned;
chown 50, 50, $owned or die "chown: $!";
open(my $maps, "<", "/proc/self/maps") or die "maps: $!";
my ($code) = map { /^([0-9a-f]+)-\S+ r-xp/ ? do { no warnings "portable"; hex($1) } : () } <$maps>;
close $maps;
my $faulted = syscall(4, $owned, $code) == -1 ? $! + 0 : 0;
open(my $fault_said, ">", "/fault.said") or die "open: $!";
print $fault_said "$faulted\n";
close $fault_said;
# A path the program put at the very end of a page before one it cannot read
# (PROT_NONE), and one in that page: the first is read and answered -- the
# file is 50's -- the second is EFAULT (14), as the kernel's getname says.
my $pages = syscall(9, 0, 8192, 3, 0x22, -1, 0);
die "mmap: $!" if $pages == -1;
my $edge_path = "$owned\0";
my $at = $pages + 4096 - length($edge_path);
open(my $put, ">", "/path.src") or die "open: $!";
print $put $edge_path;
close $put;
open($put, "<", "/path.src") or die "open: $!";
syscall(0, fileno($put), $at, length($edge_path)) == length($edge_path) or die "read: $!";
close $put;
syscall(10, $pages + 4096, 4096, 0) == 0 or die "mprotect: $!";
my $stat = "\0" x 144;
my $edge = syscall(4, $at, $stat) == -1 ? $! + 0 : 0;
my $edge_uid = unpack("x28 L", $stat);
my $locked = syscall(4, $pages + 4096, $stat) == -1 ? $! + 0 : 0;
open(my $edge_said, ">", "/edge.said") or die "open: $!";
print $edge_said "$edge $edge_uid $locked\n";
close $edge_said;
# Who is at the other end of a socket that has none: the kernel's answer,
# pid 0 and ids -1, asked by somebody who switched (so the sandbox is asked).
my $lonely = fork() // die "fork: $!";
if ($lonely == 0) {
    POSIX::setuid(42) or POSIX::_exit(1);
    socket(my $unix, AF_UNIX, SOCK_STREAM, 0) or POSIX::_exit(1);
    socket(my $tcp, AF_INET, SOCK_STREAM, 0) or POSIX::_exit(1);
    my @said = map {
        my $value = getsockopt($_, SOL_SOCKET, SO_PEERCRED);
        defined $value ? join(":", unpack("iII", $value)) : "error " . ($! + 0)
    } ($unix, $tcp);
    open(my $lonely_said, ">", "/lonely.said") or POSIX::_exit(1);
    print $lonely_said "@said\n";
    close $lonely_said;
    POSIX::_exit(0);
}
waitpid($lonely, 0);
# clone with CLONE_NEWUSER | SIGCHLD: refused, EPERM (1), before it is asked.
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
// signal from the kernel (SIGSEGV, a read of address 8), which the filter
// does not see. Either the child is who its parent was, or the run is
// refused as one whose provenance cannot be known (R3) -- never a child
// that is silently root.
#[cfg(feature = "network")]
const CRASHING: &str = r#"
use strict; use warnings; use POSIX ();
my $parent = fork() // die "fork: $!";
if ($parent == 0) {
    POSIX::setuid(49) or die "setuid: $!";
    my $child = fork() // die "fork: $!";
    if ($child == 0) {
        sleep 1;
        open(my $said, ">", "/orphan.said") or POSIX::_exit(1);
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
// itself (CLONE_PARENT), and at once starts another of its own. Either the
// first is 52 and the second root, or the run is refused because which is
// whose cannot be known (R3) -- never one taken for the other.
#[cfg(feature = "network")]
const SIBLINGS: &str = r#"
use strict; use warnings; use POSIX ();
my $caller = fork() // die "fork: $!";
if ($caller == 0) {
    POSIX::setuid(52) or die "setuid: $!";
    my $started = syscall(56, 0x8000 | 17, 0, 0, 0, 0);
    if ($started == 0) {
        sleep 2;
        open(my $said, ">", "/caller.said") or POSIX::_exit(1);
        print $said POSIX::getuid(), "\n";
        close $said;
        POSIX::_exit(0);
    }
    POSIX::_exit(0);
}
my $sibling = fork() // die "fork: $!";
if ($sibling == 0) {
    sleep 2;
    open(my $said, ">", "/sibling.said") or POSIX::_exit(1);
    print $said POSIX::getuid(), "\n";
    close $said;
    POSIX::_exit(0);
}
1 while waitpid(-1, 0) > 0;
"#;

/// Whether a child started beside its starter, while the parent started
/// another, is told apart from it or the run refused, and what was found.
#[cfg(feature = "network")]
fn siblings_kept(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::Sandbox,
) -> (bool, String) {
    let mut tree = atomos_modulekit::Rootfs::seeded(entries).expect("a tree the image can hold");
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
        let said = why(&error);
        return (said.contains("provenance R3"), format!("refused: {said}"));
    }
    let said = |path: &str| match tree.entry(path).map(|entry| &entry.content) {
        Some(atomos_modulekit::rootfs::Content::File(bytes)) => {
            String::from_utf8_lossy(bytes).trim().to_owned()
        }
        _ => "nothing".to_owned(),
    };
    let (caller, sibling) = (said("/caller.said"), said("/sibling.said"));
    (
        caller == "52" && sibling == "0",
        format!("the caller's child is {caller}, the parent's {sibling}"),
    )
}

/// Whether a child whose parent the kernel ended as it started it is its
/// parent's, or the run is refused, and what was found.
#[cfg(feature = "network")]
fn provenance_kept(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::Sandbox,
) -> (bool, String) {
    let mut crashed = atomos_modulekit::Rootfs::seeded(entries).expect("a tree the image can hold");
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
        let said = why(&error);
        return (said.contains("provenance R3"), format!("refused: {said}"));
    }
    let uid = match crashed.entry("/orphan.said").map(|entry| &entry.content) {
        Some(atomos_modulekit::rootfs::Content::File(bytes)) => {
            String::from_utf8_lossy(bytes).trim().to_owned()
        }
        _ => "nothing".to_owned(),
    };
    (uid == "49", format!("it is {uid}"))
}

/// What a program learns of who another is, where the kernel would tell it
/// and the sandbox answers instead (decision 0050), asked by Debian's own
/// Perl, which every Debian image has:
///
/// - a server that is root asks a client that became `42:43` who it is
///   (`SO_PEERCRED`, as D-Bus and PostgreSQL's `peer` ask): `42:43`;
/// - a process that became `44` starts a child beside itself, its own
///   parent's (`clone` with `CLONE_PARENT`): the child is `44`, as the one
///   that started it, not its parent's root;
/// - a process that became `47:46` makes a file without a name (`O_TMPFILE`)
///   in a set-group-ID directory of group `45`, and names it: `47:45`;
/// - `stat` into a buffer the program cannot write is `EFAULT`, as the
///   kernel's, and not written past the page's protection;
/// - a path that ends just before a page the program cannot read is read,
///   and one in that page is `EFAULT`;
/// - `SO_PEERCRED` on a socket with nobody at the other end is the
///   kernel's answer, pid 0;
/// - `clone` with `CLONE_NEWUSER` is refused, `EPERM`;
/// - root sets a POSIX ACL that names a group, and reads it back: both are
///   answered `EOPNOTSUPP`, as squashfs, which has no place for one, would.
#[cfg(feature = "network")]
fn who_the_answers_say(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::Sandbox,
) -> Vec<(String, bool)> {
    let orphan = provenance_kept(entries.clone(), sandbox);
    let siblings = siblings_kept(entries.clone(), sandbox);
    let mut image = atomos_modulekit::Rootfs::seeded(entries).expect("a tree the image can hold");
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
            "a child whose parent the kernel ended as it started it is its parent's, or the \
             run is refused: {}",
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
        || format!("nothing ({})", said("/made.said")),
        |entry| format!("{}:{}", entry.owner.uid, entry.owner.gid),
    );
    let mut claims = vec![
        orphaned,
        (
            format!(
                "a child beside its starter is told from one its parent started at once, or the \
                 run is refused: {}",
                siblings.1
            ),
            siblings.0,
        ),
        (
            format!(
                "a file made without a name in a set-group-ID directory is its group's: {made}"
            ),
            // 95, EOPNOTSUPP: the kernel's own answer where its overlayfs makes
            // no unnamed file (Ubuntu 24.04's Linux 6.8), not the sandbox's.
            made == "47:45" || made == "nothing (O_TMPFILE: 95)",
        ),
    ];
    claims.extend(ANSWERS.iter().map(|(file, claim, expected)| {
        let found = said(file);
        (format!("{claim}: {found}"), found == *expected)
    }));
    claims.push(acls_said());
    claims
}

/// Each access control list refused that says more than a file's mode is
/// said, with its path and who wanted it (Q-305): a program, or the package
/// whose maintainer script ran it.
#[cfg(feature = "network")]
fn acls_said() -> (String, bool) {
    let heard = HEARD.lock().expect("what was heard").clone();
    let refused: Vec<&String> = heard
        .iter()
        .filter(|line| line.contains("access control list"))
        .collect();
    // The journal's ACL names group 4: more than the mode, and said.
    let by_a_program = refused
        .iter()
        .any(|line| line.starts_with("`perl` was refused an access control list on /acl.target"));
    // One too large to read is said, as one that may say more.
    let too_large = refused
        .iter()
        .any(|line| line.starts_with("`perl` was refused an access control list on /acl.large"));
    // What coreutils' `install` sets is the mode alone, and is not.
    let only_what_says_more = !refused.iter().any(|line| line.contains("(install)"));
    let by_a_package = refused.iter().any(|line| {
        line.starts_with(
            "package acl-demo, in its postinst (perl) was refused a default access control \
             list on /acl.target",
        )
    });
    (
        format!("each access control list refused is said, with who wanted it: {refused:?}"),
        by_a_program && by_a_package && too_large && only_what_says_more,
    )
}

/// Every line logged at `info` or louder, in the order it was: what the
/// sandbox said of its own among it.
#[cfg(feature = "network")]
static HEARD: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// A listener for the log that keeps what it says at `info` and louder.
#[cfg(feature = "network")]
struct Heard;

#[cfg(feature = "network")]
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
#[cfg(feature = "network")]
const ANSWERS: &[(&str, &str, &str)] = &[
    // 0 and 50: read up to the locked page and answered; 14: EFAULT.
    (
        "/edge.said",
        "a path that ends just before a page the program cannot read is read, one in that \
         page is EFAULT",
        "0 50 14",
    ),
    (
        "/lonely.said",
        "a socket with nobody at the other end is the kernel's answer",
        "0:4294967295:4294967295 0:4294967295:4294967295",
    ),
    (
        "/busy.said",
        "a child started beside a starter busy in its own code is who the starter was",
        "51",
    ),
    (
        "/nested.said",
        "clone that makes a user namespace is refused, EPERM",
        "1",
    ),
    (
        "/fault.said",
        "an answer for a buffer the program cannot write is EFAULT, as the kernel's",
        "14",
    ),
    // 95: EOPNOTSUPP, set and read, as squashfs, which keeps no ACL.
    (
        "/acl.said",
        "a POSIX ACL is answered as the image's filesystem, which keeps none, answers it",
        "95 95",
    ),
    // 1: kept; 16: SECBIT_KEEP_CAPS; 1: EPERM for Linux 6.14's bit.
    (
        "/kept.said",
        "what was set of capabilities is what is read back",
        "1 16 1",
    ),
    (
        "/peer.said",
        "a socket's other end is who it became",
        "42:43",
    ),
    (
        "/beside.said",
        "a child started beside its starter is who its starter was",
        "44",
    ),
];

/// Every file the packages installed in this run hold as their `.deb`s say,
/// or as `dpkg-statoverride` says (M15.6): the packages are those whose
/// `.deb` is in the cache, at the version dpkg says is installed.
#[cfg(feature = "network")]
fn as_their_packages_say(
    tree: &atomos_modulekit::Rootfs,
    sandbox: &dyn atomos_modulekit::Sandbox,
) -> (String, bool) {
    let Some(packages) = sandbox.kept_packages() else {
        return ("a sandbox that keeps packages".to_owned(), false);
    };
    let status = tree
        .read("/var/lib/dpkg/status")
        .map_or_default(String::from_utf8_lossy);
    let installed: Vec<String> = status
        .split("\n\n")
        .filter(|paragraph| paragraph.contains("\nStatus: install ok installed"))
        .filter_map(|paragraph| {
            let field = |name: &str| {
                paragraph
                    .lines()
                    .find_map(|line| line.strip_prefix(name).map(str::trim))
            };
            Some(format!(
                "{}_{}_",
                field("Package:")?,
                field("Version:")?.replace(':', "%3a")
            ))
        })
        .collect();
    let mut read = Vec::new();
    for entry in std::fs::read_dir(packages.join("archives"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let file = entry.file_name().to_string_lossy().into_owned();
        let Some(named) = installed
            .iter()
            .find(|named| file.starts_with(named.as_str()))
        else {
            continue;
        };
        let shipped = std::fs::read(entry.path())
            .map_err(|error| error.to_string())
            .and_then(|deb| atomos_engine::deb::shipped(&deb));
        match shipped {
            Ok(files) => read.push((
                named.split('_').next().unwrap_or_default().to_owned(),
                files,
            )),
            Err(why) => return (format!("{file} reads: {why}"), false),
        }
    }
    let unlike = atomos_engine::integrity::unlike_their_packages(tree, &read);
    let said: Vec<String> = unlike
        .iter()
        .map(|unlike| format!("{} {}: {}", unlike.package, unlike.path, unlike.what))
        .collect();
    (
        format!(
            "every file the {} packages installed is as its package or its statoverride \
             says{}",
            read.len(),
            if said.is_empty() {
                String::new()
            } else {
                format!(", and these are not:\n      {}", said.join("\n      "))
            }
        ),
        unlike.is_empty() && !read.is_empty(),
    )
}

/// The owners Debian's own packages give what they install, held to what
/// Debian says rather than to what an earlier build happened to make.
///
/// The sandbox keeps owners as data and answers a program's questions about
/// them (decision 0050): what is checked here is that the answers add up to
/// the system the packages describe. Each is a different way a package sets
/// an owner, and each was the same in images built when the kernel kept
/// owners itself:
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
#[cfg(feature = "network")]
fn what_owners_debian_gives(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::Sandbox,
) -> Vec<(String, bool)> {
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
        as_their_packages_say(&tree, sandbox),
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
/// A web app built on Node (Q-253), as its step builds it: what Node's
/// program needs beside the base image -- `libatomic1` -- installed by apt in
/// the image and handed to the environment the build runs in, where Node's
/// newest release, fetched and held to its keys, writes the app and npm --
/// a link into the release -- says its version.
#[cfg(feature = "network")]
fn built_on_node(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    given: &dyn atomos_modulekit::Sandbox,
    sandbox: &atomos_engine::sandbox::Sandbox,
    work: &std::path::Path,
) -> Vec<(String, bool)> {
    use atomos_engine::runtimes;
    use atomos_modulekit::{Build, Sources};

    let fetch = runtimes::fetched;
    let pin = match runtimes::newest("node", &fetch)
        .and_then(|version| runtimes::pin("node", &version, &fetch, std::time::SystemTime::now()))
    {
        Ok(pin) => pin,
        Err(error) => {
            return vec![(
                format!("Node's newest release is pinned: {}", why(&error)),
                false,
            )];
        }
    };
    let source = work.join("project");
    let written = std::fs::create_dir_all(source.join("web")).and_then(|()| {
        std::fs::write(
            source.join("web/build.js"),
            "const fs = require(\"fs\");\nfs.mkdirSync(\"dist\");\n\
             fs.writeFileSync(\"dist/index.js\", `console.log(${JSON.stringify(process.version)});\\n`);\n",
        )
    });
    if let Err(error) = written {
        return vec![(
            format!("the app's source is written: {}", why(&error)),
            false,
        )];
    }
    let mut image = atomos_modulekit::Rootfs::seeded(entries).expect("a tree the image can hold");
    let cache = atomos_engine::store::Cache::none();
    let building = atomos_engine::builds::Building::new(&image, &cache, &fetch, sandbox);
    let step = atomos_modulekit::Step::new(
        "apps",
        "Build app: web on node",
        atomos_modulekit::Limit::minutes(1),
    )
    .with("name", "web")
    .with("build", "node build.js && npm --version > dist/npm")
    .with("artifact", "dist")
    .with("runtime", "node")
    .with("source", "web")
    .with("version", &pin.version)
    .with("digest", &pin.digest);
    let built = atomos_modulekit::Module::run(
        &atomos_modules::apps::Apps,
        &step,
        &mut Build {
            image: &mut image,
            sources: &Sources::new(&source),
            sandbox: given,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &building,
        },
    );
    if let Err(error) = built {
        return vec![(
            format!(
                "a web app is built on Node: {}",
                atomos_modulekit::said(&error)
            ),
            false,
        )];
    }
    let read = |path: &str| image.read(path).map(String::from_utf8_lossy);
    vec![
        (
            "a web app is built on Node, with what its program needs beside it".to_owned(),
            read("/usr/lib/atomos/apps/web/index.js").as_deref()
                == Some(format!("console.log(\"v{}\");\n", pin.version).as_str()),
        ),
        (
            "and npm, a link into Node's release, runs there".to_owned(),
            read("/usr/lib/atomos/apps/web/npm").is_some_and(|said| !said.trim().is_empty()),
        ),
        (
            "Node's program and what it needs are in the image it runs in".to_owned(),
            image.exists("/usr/lib/atomos/runtimes/node/bin/node")
                && image.exists("/usr/lib/x86_64-linux-gnu/libatomic.so.1"),
        ),
    ]
}

/// A Rust app built as its step builds it (Q-212): the Rust project's
/// newest stable toolchain, held to its key, and what it links with --
/// `build-essential` -- installed by apt in the environment the build runs
/// in and in no image; cargo building a program of a few lines with nothing
/// to fetch, and the program, alone, what the image has of it.
#[cfg(feature = "network")]
fn built_with_rust(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    given: &dyn atomos_modulekit::Sandbox,
    sandbox: &atomos_engine::sandbox::Sandbox,
    work: &std::path::Path,
) -> Vec<(String, bool)> {
    use atomos_engine::runtimes;
    use atomos_modulekit::{Build, Sources};

    let fetch = runtimes::fetched;
    let pin = match runtimes::newest("rust", &fetch)
        .and_then(|version| runtimes::pin("rust", &version, &fetch, std::time::SystemTime::now()))
    {
        Ok(pin) => pin,
        Err(error) => {
            return vec![(
                format!("Rust's newest stable is pinned: {}", why(&error)),
                false,
            )];
        }
    };
    let source = work.join("rusty");
    let written = std::fs::create_dir_all(source.join("hello/src"))
        .and_then(|()| {
            std::fs::write(
                source.join("hello/Cargo.toml"),
                "[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
        })
        .and_then(|()| {
            std::fs::write(
                source.join("hello/src/main.rs"),
                "fn main() {\n    println!(\"hello from a build\");\n}\n",
            )
        });
    if let Err(error) = written {
        return vec![(
            format!("the app's source is written: {}", why(&error)),
            false,
        )];
    }
    let mut image = atomos_modulekit::Rootfs::seeded(entries).expect("a tree the image can hold");
    let cache = atomos_engine::store::Cache::none();
    let building = atomos_engine::builds::Building::new(&image, &cache, &fetch, sandbox);
    let step = atomos_modulekit::Step::new(
        "apps",
        "Build app: hello on rust",
        atomos_modulekit::Limit::minutes(1),
    )
    .with("name", "hello")
    .with("build", "cargo build --release --offline")
    .with("artifact", "target/release/hello")
    .with("runtime", "rust")
    .with("source", "hello")
    .with("version", &pin.version)
    .with("digest", &pin.digest);
    let built = atomos_modulekit::Module::run(
        &atomos_modules::apps::Apps,
        &step,
        &mut Build {
            image: &mut image,
            sources: &Sources::new(&source),
            sandbox: given,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &building,
        },
    );
    if let Err(error) = built {
        return vec![(
            format!(
                "a Rust app is built by cargo: {}",
                atomos_modulekit::said(&error)
            ),
            false,
        )];
    }
    let program = image.read("/usr/lib/atomos/apps/hello/hello");
    vec![
        (
            "a Rust app is built by cargo, linked by what its environment was given".to_owned(),
            program.is_some_and(|program| {
                program.starts_with(b"\x7fELF")
                    && program
                        .windows(b"hello from a build".len())
                        .any(|window| window == b"hello from a build")
            }),
        ),
        (
            "and the image has the program, and neither the toolchain nor the compiler".to_owned(),
            !image.exists("/usr/lib/atomos/runtimes/rust")
                && !image.exists("/usr/bin/gcc")
                && !image.exists("/usr/bin/cc"),
        ),
    ]
}

#[cfg(feature = "network")]
fn the_base_image() -> atomos_modulekit::Rootfs {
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
#[cfg(feature = "network")]
fn an_identity_in(image: &atomos_modulekit::Rootfs) -> Option<String> {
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
#[cfg(feature = "network")]
fn differ(one: &atomos_modulekit::Rootfs, other: &atomos_modulekit::Rootfs) -> Option<String> {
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
#[cfg(feature = "network")]
fn through_the_cache(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    work: &std::path::Path,
    (archive, supplies, fetch): (
        &Archive,
        &atomos_engine::run::Supplies<'_>,
        atomos_engine::upstream::Fetch<'_>,
    ),
) -> Vec<(String, bool)> {
    let packages = std::env::temp_dir().join(format!("atomos-packages-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&packages);
    // Made here, by this process, so that its owner is the person building.
    std::fs::create_dir_all(&packages).expect("a directory for the cache");
    let cached = atomos_engine::sandbox::Sandbox::with_helper(
        work.join("cached"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own")
    .with_packages(&packages);
    archive.given_to(&cached, fetch);
    let cached = atomos_engine::run::Supplied {
        sandbox: &cached,
        supplies: Some(supplies),
    };

    let first = install_of(entries.clone(), &cached, PACKAGES);
    let fetched = find_deb(&packages, "tcpdump");
    let second = install_of(entries.clone(), &cached, PACKAGES);
    let kept = find_deb(&packages, "tcpdump");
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

    let claims = match (first, second) {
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
                owned_by_the_builder(&packages, owner(&packages)),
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
    };
    let _ = std::fs::remove_dir_all(&packages);
    claims
}

/// Whether anything but a directory lies beneath `directory`.
#[cfg(feature = "network")]
fn holds_files(image: &atomos_modulekit::Rootfs, directory: &str) -> bool {
    let within = format!("{}/", directory.trim_start_matches('/'));
    image.entries().iter().any(|(path, entry)| {
        path.starts_with(&within) && entry.content != atomos_modulekit::rootfs::Content::Directory
    })
}

/// A downloaded package in the cache, as the inode and time that would change
/// if it were fetched again.
#[cfg(feature = "network")]
fn find_deb(packages: &std::path::Path, name: &str) -> Option<(u64, std::time::SystemTime)> {
    use std::os::unix::fs::MetadataExt as _;

    std::fs::read_dir(packages.join("archives"))
        .ok()?
        .flatten()
        .find(|entry| {
            let file = entry.file_name();
            let file = file.to_string_lossy();
            file.starts_with(&format!("{name}_")) && file.ends_with(".deb")
        })
        .and_then(|entry| entry.metadata().ok())
        .and_then(|metadata| Some((metadata.ino(), metadata.modified().ok()?)))
}

/// Who a path belongs to.
#[cfg(feature = "network")]
fn owner(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path).map_or(u32::MAX, |metadata| metadata.uid())
}

/// Whether everything in the cache belongs to the person running the build.
#[cfg(feature = "network")]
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
#[cfg(feature = "network")]
fn privileged_lost(
    base: &std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    image: &atomos_modulekit::Rootfs,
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

#[cfg(feature = "network")]
fn run() -> ExitCode {
    let work = std::env::temp_dir().join(format!("atomos-apt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        &work,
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
            .map_err(|error| error.to_string())
    };
    let packages = |url: &str, size: u64| {
        client
            .fetch(url, size.saturating_add(1))
            .map_err(|error| error.to_string())
    };
    let archive = Archive::asked(&base, &fetch);
    let supplies = atomos_engine::run::Supplies {
        catalogue: &archive.catalogue,
        fetch: &packages,
        images: None,
        builds: None,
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
            let _ = std::fs::remove_dir_all(&work);
            println!("FAILED: {}", why(&error));
            return ExitCode::FAILURE;
        }
    };

    let for_identity = base_entries.clone();
    let for_user_units = base_entries.clone();
    let for_cache = base_entries.clone();
    let for_node = base_entries.clone();
    let for_rust = base_entries.clone();
    let for_owners = base_entries.clone();
    let for_answers = base_entries.clone();
    let again = match install_again(base_entries, &given) {
        Ok(tree) => tree,
        Err(error) => {
            let _ = std::fs::remove_dir_all(&work);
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

    for (claim, ok) in through_the_cache(for_cache, &work, (&archive, &supplies, &fetch))
        .into_iter()
        .chain(built_on_node(for_node, &given, &sandbox, &work))
        .chain(built_with_rust(for_rust, &given, &sandbox, &work))
    {
        check(&claim, ok);
    }
    // Last: every install above goes through it.
    let _ = std::fs::remove_dir_all(&work);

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

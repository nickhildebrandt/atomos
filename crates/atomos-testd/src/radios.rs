// SPDX-License-Identifier: Apache-2.0

//! The access points of the WLANs the machine joins, which the test stands
//! for, each as an access point is on a network: a bridge from the air to a
//! wire. The air is the kernel's `mac80211_hwsim`, whose simulated radios
//! share one: the machine is given one, and the access point has the next,
//! moved into a network namespace of its own -- so that the machine reaches
//! it through the air alone -- with `wpa_supplicant` as the access point on
//! it. The wire is a card the test gives the machine, moved there too: the
//! prober is on its other end and stands on the network as on any wire, its
//! DHCP server, its names and its probes.
//!
//! In a test image alone: the build that made it wrote the list, with each
//! network's passphrase, root's alone -- the passphrase the test's copy of the
//! vault holds, which the machine's keyring gives NetworkManager. An image
//! that ships has neither the list nor this daemon.

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use atomos_test_answer::unescape;

use crate::answer::output_within;

/// How long one of the commands that stand an access point up is given.
const PATIENCE: Duration = Duration::from_secs(10);

/// How long a radio or the card is waited for: the kernel loads the radios
/// before this runs, and the card is found as the machine starts.
const ARRIVING: Duration = Duration::from_secs(30);

/// How long a radio or the card not there yet is waited for before it is
/// looked for again.
const LOOKING: Duration = Duration::from_millis(200);

/// Where the kernel lists its devices by class.
const CLASSES: &str = "/sys/class";

/// What the access point's two sides are bridged by, in its namespace.
const BRIDGE: &str = "bridge";

/// Where the test's layer lists the access points: what `air` is handed,
/// and what the access points are found by again to take them off the air.
const LIST: &str = "/usr/lib/atomos/test-radios";

/// How long an access point taken off the air is given to stop, in seconds.
const STOPPING_SECONDS: i64 = 10;

/// The access point of one WLAN.
#[derive(PartialEq, Eq)]
struct Point {
    network: String,
    ssid: String,
    passphrase: String,
    /// The hardware address of the card that is its wire.
    wire: String,
}

impl std::fmt::Debug for Point {
    /// Without the passphrase.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Point")
            .field("network", &self.network)
            .field("ssid", &self.ssid)
            .field("wire", &self.wire)
            .finish_non_exhaustive()
    }
}

/// The access points `text` lists, a line each: the network, the name it
/// broadcasts, the passphrase and its wire's card, escaped. A line that is
/// not one is passed over, as the build wrote every one.
fn read(text: &str) -> Vec<Point> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split('\t').map(unescape);
            let (Some(network), Some(ssid), Some(passphrase), Some(wire), None) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                return None;
            };
            Some(Point {
                network,
                ssid,
                passphrase,
                wire,
            })
        })
        .collect()
}

/// The hardware address `mac80211_hwsim` gives its `index`th radio: the
/// machine's are the first, one a network, and the access points' after
/// them.
fn simulated(index: usize) -> String {
    format!(
        "02:00:00:{:02x}:{:02x}:00",
        (index >> 8) & 0xff,
        index & 0xff
    )
}

/// What `wpa_supplicant` is told to be: an access point on the 2.4 GHz
/// band's first channel as an atomos access point is to be (the
/// cryptography standard of 2026-12-13) -- WPA3-Personal alone, SAE with
/// hash-to-element alone (`sae_pwe=1`, which the supplicant reads globally
/// and its access point takes as its own) and protected management frames
/// required, so that a machine that joins it has used all three -- which
/// stage 3 is to show on a booted machine: nothing short of a boot shows the
/// supplicant's access-point mode carrying `sae_pwe` through. The name
/// and the passphrase in hex, so that nothing in either needs quoting and
/// SAE's passphrase, of any length, is a line of the file whole.
fn configuration(point: &Point) -> String {
    format!(
        "sae_pwe=1\nnetwork={{\n\tssid={}\n\tmode=2\n\tfrequency=2412\n\tkey_mgmt=SAE\n\t\
         ieee80211w=2\n\tproto=RSN\n\tpairwise=CCMP\n\tgroup=CCMP\n\tsae_password={}\n}}\n",
        atomos_hexadecimal::encode(&point.ssid),
        atomos_hexadecimal::encode(&point.passphrase)
    )
}

/// Run `argv`, and say what went wrong if it did not work.
fn run(argv: &[&str]) -> Result<String, String> {
    let ran = output_within(argv, PATIENCE)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!("{}: {}", argv.join(" "), ran.said.trim()))
    }
}

/// The entry of `class` under `/sys/class` whose `file` says `address`, by
/// its name, once the kernel has it.
fn found(class: &str, file: &str, address: &str) -> Result<String, String> {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/polls.tsv): a poll of /sys/class for the entry at the address; the event would be the \
                  kernel's uevent of its arrival (a NETLINK_KOBJECT_UEVENT socket)"
    )]
    let pause = std::thread::sleep;
    found_in(
        std::path::Path::new(CLASSES),
        (class, file, address),
        ARRIVING,
        pause,
    )
}

/// The entry of `class` under `classes` whose `file` says `address`, by its
/// name: looked for again [`LOOKING`] after each look that found none,
/// paused by `pause`, until `within` has been waited -- the kernel's one
/// address a device, so that at most one entry says it.
fn found_in(
    classes: &std::path::Path,
    (class, file, address): (&str, &str, &str),
    within: Duration,
    mut pause: impl FnMut(Duration),
) -> Result<String, String> {
    let mut waited = Duration::ZERO;
    loop {
        let found = std::fs::read_dir(classes.join(class))
            .into_iter()
            .flatten()
            .flatten()
            .find(|entry| {
                std::fs::read_to_string(entry.path().join(file))
                    .is_ok_and(|read| read.trim() == address)
            });
        if let Some(entry) = found {
            return Ok(entry.file_name().to_string_lossy().into_owned());
        }
        if waited >= within {
            return Err(format!(
                "nothing at {address} within {} seconds",
                within.as_secs()
            ));
        }
        pause(LOOKING);
        waited += LOOKING;
    }
}

/// The card at `address` moved into `namespace`, by the name it has there.
/// Found by its address, and found again where it was renamed between --
/// udev names the machine's cards as it starts, and a name read a moment
/// before is then no card's.
fn moved(address: &str, namespace: &str) -> Result<String, String> {
    let started = std::time::Instant::now();
    loop {
        let wire = found("net", "address", address)?;
        match run(&["ip", "link", "set", &wire, "netns", namespace]) {
            Ok(_) => return Ok(wire),
            Err(why) if why.contains("Cannot find device") && started.elapsed() < ARRIVING => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/polls.tsv): a poll of the card's name after udev renamed it; the event would \
                              be the kernel's `move` uevent of the card (a \
                              NETLINK_KOBJECT_UEVENT socket)"
                )]
                std::thread::sleep(LOOKING);
            }
            Err(why) => return Err(why),
        }
    }
}

/// The radio's interface in `namespace`: the one that is neither its
/// loopback nor the wire.
fn radio(namespace: &str, wire: &str) -> Result<String, String> {
    let listed = run(&["ip", "-n", namespace, "-o", "link", "show"])?;
    the_radio(&listed, wire).ok_or_else(|| format!("no radio in {namespace}"))
}

/// The radio among the links `ip -o link show` `listed`, a link a line as
/// `<index>: <name>[@<parent>]: <flags> ...`: the one that is neither the
/// loopback nor `wire` -- the namespace holds those three alone.
fn the_radio(listed: &str, wire: &str) -> Option<String> {
    listed
        .lines()
        .filter_map(|line| line.split(": ").nth(1))
        .map(|name| name.split('@').next().unwrap_or(name).to_owned())
        .find(|name| name != "lo" && name != wire)
}

/// Stand up the `index`th of `count` access points: its radio and its wire
/// moved into a namespace of their own and bridged, and the access point on
/// the radio.
fn stand(index: usize, count: usize, point: &Point) -> Result<String, String> {
    let namespace = format!("air{index}");
    let configuration = configuration(point);
    let phy = found("ieee80211", "macaddress", &simulated(count + index))?;
    run(&["ip", "netns", "add", &namespace])?;
    run(&["iw", "phy", &phy, "set", "netns", "name", &namespace])?;
    let wire = moved(&point.wire, &namespace)?;
    let radio = radio(&namespace, &wire)?;
    let within = |argv: &[&str]| {
        let mut all = vec!["ip", "netns", "exec", namespace.as_str()];
        all.extend_from_slice(argv);
        run(&all)
    };
    within(&["ip", "link", "add", BRIDGE, "type", "bridge"])?;
    // A radio joins a bridge as an access point and not as a station, so it
    // is made one first.
    within(&["iw", "dev", &radio, "set", "type", "__ap"])?;
    for port in [radio.as_str(), wire.as_str()] {
        within(&["ip", "link", "set", port, "master", BRIDGE])?;
    }
    for link in ["lo", wire.as_str(), BRIDGE] {
        within(&["ip", "link", "set", link, "up"])?;
    }

    // Root's alone, as the list it came from is.
    crate::restricted::file(std::path::Path::new(&told(index)), configuration.as_bytes())?;
    on_the_air(index, &radio)?;
    Ok(namespace)
}

/// Where the `index`th access point's configuration is, as `wpa_supplicant`
/// is told it.
fn told(index: usize) -> String {
    format!("/run/atomos-air{index}.conf")
}

/// Where the `index`th access point's process says it is.
fn pid_of(index: usize) -> String {
    format!("/run/atomos-air{index}.pid")
}

/// The rights the access point keeps once it broadcasts: `nl80211`, the
/// bridge and its interfaces administered, and the raw socket the
/// authentication's frames come and go by on the bridge -- and no other.
/// Standing it up takes more -- a network namespace made and entered, which
/// is `CAP_SYS_ADMIN`'s -- and that is done by this daemon, which ends;
/// what stays in the unit that ran it is the access point alone, which
/// holds no right to load a program into the kernel (`ingress:privilege_unheld`,
/// decision 0086) nor any it does not use.
const KEPT: &str = "-all,+net_admin,+net_raw";

/// What starts the `index`th access point on `radio`, in its namespace:
/// `wpa_supplicant` as an access point, in the background, started by
/// `setpriv` with every right but [`KEPT`] out of its bounding set and none
/// inheritable -- root's, so its permitted and effective sets are what the
/// bounding set leaves.
fn starting(index: usize, radio: &str) -> Vec<String> {
    [
        "ip",
        "netns",
        "exec",
        &format!("air{index}"),
        "setpriv",
        &format!("--bounding-set={KEPT}"),
        "--inh-caps=-all",
        "wpa_supplicant",
        "-B",
        "-D",
        "nl80211",
        "-i",
        radio,
        "-b",
        BRIDGE,
        "-c",
        &told(index),
        "-P",
        &pid_of(index),
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// The `index`th access point broadcasting on `radio`, in its namespace.
fn on_the_air(index: usize, radio: &str) -> Result<(), String> {
    let argv = starting(index, radio);
    run(&argv.iter().map(String::as_str).collect::<Vec<_>>()).map(drop)
}

/// The radio's interface in the `index`th access point's namespace, as
/// `iw` lists the wireless ones there.
fn radio_of(index: usize) -> Result<String, String> {
    let namespace = format!("air{index}");
    let listed = run(&["ip", "netns", "exec", &namespace, "iw", "dev"])?;
    interface_of(&listed).ok_or_else(|| format!("no radio in {namespace}"))
}

/// The wireless interface `iw dev` `listed`: its `Interface <name>` line,
/// the namespace's one radio.
fn interface_of(listed: &str) -> Option<String> {
    listed
        .lines()
        .find_map(|line| line.trim().strip_prefix("Interface "))
        .map(str::to_owned)
}

/// The `index`th access point off the air: its process asked to stop, and
/// gone ([`stopped`]).
fn off_the_air(index: usize) -> Result<(), String> {
    stopped(
        Path::new(&pid_of(index)),
        &atomos_syscall::time::Timespec {
            tv_sec: STOPPING_SECONDS,
            tv_nsec: 0,
        },
    )
}

/// The process the file `pid` names asked to stop by its pidfd, which
/// names it whatever takes its number meanwhile, and waited for `within`
/// until that descriptor says it has ended (`pidfd_open(2)`).
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 05-testdpolls takes it onto atomos-syscall's one pidfd wait, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
fn stopped(pid: &Path, within: &atomos_syscall::time::Timespec) -> Result<(), String> {
    use atomos_syscall::event::{PollFd, PollFlags, poll};
    use atomos_syscall::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
    use atomos_syscall_process::process::{Pid, Signal};

    let failed = |what: &str, error: &dyn std::error::Error| {
        format!("{}: {what}: {}", pid.display(), atomos_error::said(error))
    };
    let said = std::fs::read_to_string(pid).map_err(|error| failed("read", &error))?;
    let named = said
        .trim()
        .parse::<i32>()
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| format!("{} names no process: {:?}", pid.display(), said.trim()))?;
    let process = pidfd_open(named, PidfdFlags::empty())
        .map_err(|error| failed(&format!("process {}", said.trim()), &error))?;
    pidfd_send_signal(&process, Signal::TERM).map_err(|error| failed("told to stop", &error))?;
    let mut ended = [PollFd::new(&process, PollFlags::IN)];
    match poll(&mut ended, Some(within)) {
        Ok(0) => Err(format!(
            "{}: its process did not stop within {} seconds",
            pid.display(),
            within.tv_sec
        )),
        Ok(_) => Ok(()),
        Err(error) => Err(failed("its end waited for", &error)),
    }
}

/// Every access point the test stands for taken off the air, or put back
/// on it: what a disturbance does to a machine that joins a WLAN.
///
/// # Errors
///
/// One that could not be stopped or started again, naming it.
pub(crate) fn aired(on: bool) -> Result<(), String> {
    airing(
        &read(&std::fs::read_to_string(LIST).unwrap_or_default()),
        on,
    )
}

/// [`aired`], of the access points `points`.
fn airing(points: &[Point], on: bool) -> Result<(), String> {
    if points.is_empty() {
        return Err("the machine joins no WLAN the test stands for".to_owned());
    }
    for index in 0..points.len() {
        if on {
            on_the_air(index, &radio_of(index)?)?;
        } else {
            off_the_air(index)?;
        }
    }
    Ok(())
}

/// `air LIST`: stand up the access point of every WLAN the list names,
/// and say of each where it is -- a list that is not there names none.
/// They outlive this, in the unit that ran it.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn air(list: &Path) -> ExitCode {
    let points = read(&std::fs::read_to_string(list).unwrap_or_default());
    let mut stood = true;
    for (index, point) in points.iter().enumerate() {
        match stand(index, points.len(), point) {
            Ok(namespace) => println!(
                "TESTD air {} broadcasts {:?} in {namespace}, bridged to {}",
                point.network, point.ssid, point.wire
            ),
            Err(why) => {
                println!("TESTD air {} could not be stood for: {why}", point.network);
                stood = false;
            }
        }
    }
    if stood {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        LOOKING, Point, airing, configuration, found_in, interface_of, read, simulated, starting,
        stopped, the_radio,
    };

    #[test]
    fn an_access_point_s_process_is_stopped_by_its_pidfd_and_waited_for() {
        use atomos_syscall::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
        use atomos_syscall_process::process::{Pid, Signal, WaitId, WaitIdOptions, waitid};

        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("air0.pid");
        let seconds = |tv_sec| atomos_syscall::time::Timespec { tv_sec, tv_nsec: 0 };
        let started = || {
            let child = atomos_testkit::run::command("sleep")
                .arg("60")
                .spawn()
                .expect("started");
            std::fs::write(&file, format!("{}\n", child.id())).expect("written");
            child
        };
        // Asked, and gone within its time.
        let mut child = started();
        assert_eq!(stopped(&file, &seconds(10)), Ok(()));
        assert!(!child.wait().expect("reaped").success());
        // Stopped already: the signal waits, and so does its end, past the
        // time it is given.
        let mut child = started();
        let named = Pid::from_raw(i32::try_from(child.id()).expect("a number")).expect("a pid");
        let process = pidfd_open(named, PidfdFlags::empty()).expect("its pidfd");
        pidfd_send_signal(&process, Signal::STOP).expect("stopped");
        // Stopped indeed before it is told to end: a stop still on its way
        // when the end comes lets the end in first.
        assert_eq!(
            waitid(
                WaitId::Pid(named),
                WaitIdOptions::STOPPED | WaitIdOptions::NOWAIT
            ),
            Ok(Some(named))
        );
        assert_eq!(
            stopped(&file, &seconds(1)),
            Err(format!(
                "{}: its process did not stop within 1 seconds",
                file.display()
            ))
        );
        pidfd_send_signal(&process, Signal::CONT).expect("continued");
        assert!(!child.wait().expect("reaped").success());
        // A file that names no process, and none at all.
        std::fs::write(&file, "air\n").expect("written");
        assert_eq!(
            stopped(&file, &seconds(1)),
            Err(format!("{} names no process: \"air\"", file.display()))
        );
        let gone = directory.path().join("air1.pid");
        let why = stopped(&gone, &seconds(1)).expect_err("no file");
        assert!(
            why.starts_with(&format!("{}: read: ", gone.display())),
            "{why}"
        );
    }

    fn point(ssid: &str, passphrase: &str) -> Point {
        Point {
            network: "shop".to_owned(),
            ssid: ssid.to_owned(),
            passphrase: passphrase.to_owned(),
            wire: "52:54:00:a2:00:00".to_owned(),
        }
    }

    #[test]
    fn the_access_points_are_read_as_the_build_lists_them() {
        assert_eq!(
            read("shop\tCafe\\\\Guest\tpass word 1\t52:54:00:a2:00:00\nnot a line\n"),
            vec![Point {
                network: "shop".to_owned(),
                ssid: "Cafe\\Guest".to_owned(),
                passphrase: "pass word 1".to_owned(),
                wire: "52:54:00:a2:00:00".to_owned(),
            }]
        );
        assert_eq!(read("a\tb\tc\n"), Vec::new());
        assert_eq!(read("a\tb\tc\td\te\n"), Vec::new());
    }

    #[test]
    fn the_radios_are_told_apart_by_the_addresses_the_kernel_gives_them() {
        assert_eq!(simulated(0), "02:00:00:00:00:00");
        assert_eq!(simulated(1), "02:00:00:00:01:00");
        assert_eq!(simulated(300), "02:00:00:01:2c:00");
    }

    #[test]
    fn an_access_point_takes_sae_with_hash_to_element_alone_and_protected_frames() {
        let told = configuration(&point("Cafe \"x\"", "a \"quoted\" one"));
        assert_eq!(
            told,
            "sae_pwe=1\nnetwork={\n\tssid=4361666520227822\n\tmode=2\n\tfrequency=2412\n\t\
             key_mgmt=SAE\n\tieee80211w=2\n\tproto=RSN\n\tpairwise=CCMP\n\tgroup=CCMP\n\t\
             sae_password=61202271756f74656422206f6e65\n}\n"
        );
        // Neither WPA2 nor the transition mode, and the passphrase never in
        // the clear: any length SAE takes, on one line, whatever it holds.
        for passphrase in ["short", &"x".repeat(80), "with a\nline"] {
            let told = configuration(&point("shop", passphrase));
            assert!(!told.contains(passphrase), "{told}");
            assert!(
                !told.contains("WPA-PSK") && !told.contains("psk="),
                "{told}"
            );
            assert_eq!(told.lines().count(), 12, "{told}");
        }
    }

    #[test]
    fn an_access_point_keeps_the_rights_it_broadcasts_with_alone() {
        let argv = starting(1, "wlan1");
        assert_eq!(
            argv[..7],
            [
                "ip",
                "netns",
                "exec",
                "air1",
                "setpriv",
                "--bounding-set=-all,+net_admin,+net_raw",
                "--inh-caps=-all"
            ]
        );
        assert_eq!(
            argv[7..],
            [
                "wpa_supplicant",
                "-B",
                "-D",
                "nl80211",
                "-i",
                "wlan1",
                "-b",
                "bridge",
                "-c",
                "/run/atomos-air1.conf",
                "-P",
                "/run/atomos-air1.pid"
            ]
        );
        // Neither right to load a program into the kernel.
        assert!(
            !argv
                .iter()
                .any(|word| word.contains("sys_admin") || word.contains("bpf"))
        );
    }

    /// Technique: partition. Oracle: invariant.
    ///
    /// No derived Debug prints a secret (§5d rule 48, decision 0156).
    ///
    /// Decided by: what names the access point is printed, and the passphrase is not.
    #[test]
    fn an_access_point_is_never_printed_with_its_passphrase() {
        let printed = format!("{:?}", point("Cafe", "secret phrase"));
        assert_eq!(
            printed,
            "Point { network: \"shop\", ssid: \"Cafe\", wire: \"52:54:00:a2:00:00\", .. }"
        );
    }

    /// A class of the kernel's laid out in `classes`: each entry's name and
    /// what its `file` says, or none where it has no such file.
    fn lay(classes: &std::path::Path, class: &str, entries: &[(&str, Option<&str>)]) {
        for (name, said) in entries {
            let entry = classes.join(class).join(name);
            std::fs::create_dir_all(&entry).expect("an entry");
            if let Some(said) = said {
                std::fs::write(entry.join("macaddress"), format!("{said}\n")).expect("written");
            }
        }
    }

    /// Technique: state-transition. Oracle: specification.
    ///
    /// A radio is found by the address the kernel gives it, once the kernel has it (`found`).
    ///
    /// The cases: not there at the first look and there after a pause -- among entries of other
    /// addresses and one without the file.
    ///
    /// Decided by: the entry's name, found after one pause of LOOKING.
    #[test]
    fn a_radio_is_found_by_its_address_once_the_kernel_has_it() {
        let scratch = tempfile::Builder::new()
            .prefix("atomos-classes-")
            .tempdir()
            .expect("a directory of the test's own");
        let classes = scratch.path();
        lay(
            classes,
            "ieee80211",
            &[("phy0", Some("02:00:00:00:00:00")), ("phy9", None)],
        );
        let mut paused = Vec::new();
        let found = found_in(
            classes,
            ("ieee80211", "macaddress", "02:00:00:00:01:00"),
            LOOKING,
            |pause| {
                paused.push(pause);
                lay(classes, "ieee80211", &[("phy1", Some("02:00:00:00:01:00"))]);
            },
        );
        assert_eq!(found.as_deref(), Ok("phy1"));
        assert_eq!(paused, [LOOKING]);
    }

    /// Technique: boundary. Oracle: specification.
    ///
    /// A radio the kernel does not have within its time is said so (`found`'s errors).
    ///
    /// The cases: no time to wait, and a class the kernel does not list.
    ///
    /// Decided by: the error names the address and the time waited, and nothing was paused for.
    #[test]
    fn a_radio_that_does_not_come_is_said_with_its_address() {
        let scratch = tempfile::Builder::new()
            .prefix("atomos-classes-")
            .tempdir()
            .expect("a directory of the test's own");
        let classes = scratch.path();
        lay(classes, "ieee80211", &[("phy0", Some("02:00:00:00:00:00"))]);
        for class in ["ieee80211", "net"] {
            let mut paused = 0;
            let found = found_in(
                classes,
                (class, "macaddress", "02:00:00:00:01:00"),
                Duration::ZERO,
                |_| paused += 1,
            );
            assert_eq!(
                found,
                Err("nothing at 02:00:00:00:01:00 within 0 seconds".to_owned()),
                "{class}"
            );
            assert_eq!(paused, 0, "{class}");
        }
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The access point's radio is the namespace's one link that is neither the loopback nor
    /// its wire (`radio`).
    ///
    /// The cases: a radio with a parent named after `@`, a namespace without one.
    ///
    /// Decided by: ip-link(8)'s one-line form, `<index>: <name>[@<parent>]: <flags> ...`.
    #[test]
    fn the_radio_is_the_link_that_is_neither_the_loopback_nor_the_wire() {
        let listed = "1: lo: <LOOPBACK,UP> mtu 65536 qdisc noqueue\n\
                      2: ens5: <BROADCAST> mtu 1500 qdisc noop\n\
                      3: wlan1@phy1: <BROADCAST> mtu 1500 qdisc noop\n";
        assert_eq!(the_radio(listed, "ens5").as_deref(), Some("wlan1"));
        let without = "1: lo: <LOOPBACK,UP> mtu 65536\n2: ens5: <BROADCAST> mtu 1500\n";
        assert_eq!(the_radio(without, "ens5"), None);
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The access point put back on the air is started on the radio its namespace holds
    /// (`aired`).
    ///
    /// The cases: a listing with an interface and one with none.
    ///
    /// Decided by: iw(8)'s `dev` listing, `Interface <name>` under its phy.
    #[test]
    fn the_radio_put_back_on_the_air_is_the_interface_iw_lists() {
        let listed = "phy#1\n\tInterface wlan1\n\t\tifindex 5\n\t\ttype AP\n";
        assert_eq!(interface_of(listed).as_deref(), Some("wlan1"));
        assert_eq!(interface_of("phy#1\n"), None);
    }

    /// Technique: boundary. Oracle: specification.
    ///
    /// A disturbance of the air is asked only of a machine that joins a WLAN the test stands
    /// for (`aired`'s errors).
    ///
    /// The cases: no access point listed.
    ///
    /// Decided by: the error says so, whether the air is to go or come back.
    #[test]
    fn the_air_of_a_machine_that_joins_no_wlan_is_neither_taken_nor_given() {
        for on in [false, true] {
            assert_eq!(
                airing(&[], on),
                Err("the machine joins no WLAN the test stands for".to_owned()),
                "{on}"
            );
        }
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// `air <list>` stands up every access point the list names (its usage; how many lists
    /// it is told is the daemon's tree's, `crate::command_line`).
    ///
    /// The cases: a list of none.
    ///
    /// Decided by: a list of none stands none and fails nothing.
    #[test]
    fn a_list_of_none_stands_none() {
        let scratch = tempfile::Builder::new()
            .prefix("atomos-air-")
            .tempdir()
            .expect("a directory of the test's own");
        let list = scratch.path().join("test-radios");
        std::fs::write(&list, "").expect("written");
        assert_eq!(super::air(&list), std::process::ExitCode::SUCCESS);
    }
}

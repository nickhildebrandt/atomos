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

use atomos_test_world::unescape;

use crate::answer::output_within;

/// How long one of the commands that stand an access point up is given.
const PATIENCE: Duration = Duration::from_secs(10);

/// How long a radio or the card is waited for: the kernel loads the radios
/// before this runs, and the card is found as the machine starts.
const ARRIVING: Duration = Duration::from_secs(30);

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
        hex::encode(&point.ssid),
        hex::encode(&point.passphrase)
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
    let started = std::time::Instant::now();
    loop {
        let found = std::fs::read_dir(format!("/sys/class/{class}"))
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
        if started.elapsed() > ARRIVING {
            return Err(format!(
                "nothing at {address} within {} seconds",
                ARRIVING.as_secs()
            ));
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of /sys/class for the entry at the address; the event would be the \
                      kernel's uevent of its arrival (a NETLINK_KOBJECT_UEVENT socket)"
        )]
        std::thread::sleep(Duration::from_millis(200));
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
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(why) => return Err(why),
        }
    }
}

/// The radio's interface in `namespace`: the one that is neither its
/// loopback nor the wire.
fn radio(namespace: &str, wire: &str) -> Result<String, String> {
    let listed = run(&["ip", "-n", namespace, "-o", "link", "show"])?;
    listed
        .lines()
        .filter_map(|line| line.split(": ").nth(1))
        .map(|name| name.split('@').next().unwrap_or(name).to_owned())
        .find(|name| name != "lo" && name != wire)
        .ok_or_else(|| format!("no radio in {namespace}"))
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
    let file = told(index);
    #[expect(
        clippy::disallowed_methods,
        reason = "the radio's configuration is root's alone at 0600, as the list it came from is"
    )]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&file)
            .and_then(|mut written| written.write_all(configuration.as_bytes()))
            .map_err(|error| format!("{file}: {}", atomos_error::said(&error)))?;
    }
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
    run(&["ip", "netns", "exec", &namespace, "iw", "dev"])?
        .lines()
        .find_map(|line| line.trim().strip_prefix("Interface "))
        .map(str::to_owned)
        .ok_or_else(|| format!("no radio in {namespace}"))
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
    let points = read(&std::fs::read_to_string(LIST).unwrap_or_default());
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

/// `air <list>`: stand up the access point of every WLAN the list names,
/// and say of each where it is. They outlive this, in the unit that ran it.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn air(arguments: &[String]) -> ExitCode {
    let [list] = arguments else {
        eprintln!("air <the list of access points>");
        return ExitCode::FAILURE;
    };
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
    use super::{Point, configuration, read, simulated, starting, stopped};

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
        assert!(
            !atomos_testkit::run::reaped(&mut child, atomos_testkit::timeout::Timeout::Answer)
                .expect("reaped")
                .success()
        );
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
        assert!(
            !atomos_testkit::run::reaped(&mut child, atomos_testkit::timeout::Timeout::Answer)
                .expect("reaped")
                .success()
        );
        // A file that names no process, and none at all.
        std::fs::write(&file, "air\n").expect("written");
        assert_eq!(
            stopped(&file, &seconds(1)),
            Err(format!("{} names no process: \"air\"", file.display()))
        );
        // A number whose process has ended and been reaped: no pidfd names it.
        let mut ended = atomos_testkit::run::command("true")
            .spawn()
            .expect("started");
        let number = ended.id();
        assert!(
            atomos_testkit::run::reaped(&mut ended, atomos_testkit::timeout::Timeout::Answer)
                .expect("reaped")
                .success()
        );
        std::fs::write(&file, format!("{number}\n")).expect("written");
        let why = stopped(&file, &seconds(1)).expect_err("no process");
        assert!(
            why.starts_with(&format!("{}: process {number}: ", file.display())),
            "{why}"
        );
        // A wait the kernel refuses: a time it cannot wait (`EINVAL`, a
        // second's worth of nanoseconds), the one failure of poll(2) a
        // caller brings about with a single descriptor -- its other,
        // `ENOMEM`, is the kernel's alone. Told to stop all the same.
        let mut child = started();
        let unwaitable = atomos_syscall::time::Timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000_000,
        };
        assert_eq!(
            stopped(&file, &unwaitable),
            Err(format!(
                "{}: its end waited for: {}",
                file.display(),
                atomos_error::said(&atomos_syscall_process::Errno::INVAL)
            ))
        );
        assert!(
            !atomos_testkit::run::reaped(&mut child, atomos_testkit::timeout::Timeout::Answer)
                .expect("reaped")
                .success()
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
}

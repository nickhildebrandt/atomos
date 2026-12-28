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

use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_syscall::net::netlink::uevent::{self, Action, Awaited};
use atomos_test_world::said::{AccessPoint, Broadcast};

use crate::answer::{failed, output_within};
use crate::claim::unescape;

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

/// How long an access point taken off the air is given to stop.
const STOPPING: Duration = Duration::from_secs(10);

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

/// The kernel's announcements of its devices, heard from the moment this is
/// made: what a wait for a device that is not there yet wakes on.
struct Announcements {
    socket: std::os::fd::OwnedFd,
    buffer: Vec<u8>,
}

impl Announcements {
    /// Heard from now on, before anything is looked at.
    fn heard() -> Result<Self, String> {
        uevent::listen(atomos_syscall::net::Waiting::Returns)
            .map(|socket| Self {
                socket,
                buffer: vec![0; uevent::LONGEST],
            })
            .map_err(failed(
                "the kernel's announcements of its devices were not heard",
            ))
    }

    /// The first announcement `wanted` takes, by `deadline`: [`Awaited`]
    /// says what else came instead.
    fn awaited<T>(
        &mut self,
        deadline: Instant,
        wanted: impl FnMut(&uevent::Announcement<'_>) -> Option<T>,
    ) -> Result<Awaited<T>, String> {
        uevent::awaited(&self.socket, &mut self.buffer, deadline, wanted).map_err(failed(
            "the kernel's announcements of its devices were not read",
        ))
    }
}

/// The entry of `class` under `/sys/class` whose `file` says `address`, by
/// its name, where the kernel has it now.
fn entry(class: &str, file: &str, address: &str) -> Option<String> {
    std::fs::read_dir(format!("/sys/class/{class}"))
        .into_iter()
        .flatten()
        .flatten()
        .find(|entry| {
            std::fs::read_to_string(entry.path().join(file))
                .is_ok_and(|read| read.trim() == address)
        })
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
}

/// How long a wait is given, and when that ends: what a wait that came to
/// its end is said late by.
#[derive(Debug, Clone, Copy)]
struct Bound {
    until: Instant,
    given: Duration,
}

impl Bound {
    /// `given` from now.
    fn from_now(given: Duration) -> Self {
        Self {
            until: Instant::now() + given,
            given,
        }
    }
}

/// The entry of `class` whose `file` says `address`, by its name, once the
/// kernel has it: looked at once, and again only when the kernel announces
/// a device of the class added or renamed -- or lost announcements, among
/// which one may have been -- within `bound`.
fn found(
    kernel: &mut Announcements,
    (class, file, address): (&str, &str, &str),
    bound: Bound,
) -> Result<String, String> {
    loop {
        if let Some(name) = entry(class, file, address) {
            return Ok(name);
        }
        let came = kernel.awaited(bound.until, |announcement| {
            (announcement.subsystem() == class.as_bytes()
                && matches!(announcement.action(), Action::Add | Action::Move))
            .then_some(())
        })?;
        match came {
            Awaited::Announced(()) | Awaited::Lost => {}
            Awaited::Ended => return Err("the kernel's announcements ended".to_owned()),
            Awaited::Late => {
                return Err(format!("nothing at {address} within {:?}", bound.given));
            }
        }
    }
}

/// The name the kernel's `move` announcement gives the card that was
/// `old`: its `INTERFACE`, where `DEVPATH_OLD` names `old`.
fn renamed_from(announcement: &uevent::Announcement<'_>, old: &str) -> Option<String> {
    let was = announcement.field("DEVPATH_OLD")?;
    (announcement.action() == Action::Move
        && announcement.subsystem() == b"net"
        && was.rsplit(|byte| *byte == b'/').next() == Some(old.as_bytes()))
    .then(|| announcement.field("INTERFACE"))
    .flatten()
    .map(|name| String::from_utf8_lossy(name).into_owned())
}

/// The card at `address` moved into `namespace`, by the name it has there.
/// Found by its address, and where udev renamed it between -- it names the
/// machine's cards as it starts, and a name read a moment before is then no
/// card's -- by the name the kernel announces it renamed to: its rename is
/// udev's one rename of it, made by the kernel, which announces it as it
/// makes it.
fn moved(address: &str, namespace: &str) -> Result<String, String> {
    let bound = Bound::from_now(ARRIVING);
    let mut kernel = Announcements::heard()?;
    let mut wire = found(&mut kernel, ("net", "address", address), bound)?;
    loop {
        match run(&["ip", "link", "set", &wire, "netns", namespace]) {
            Ok(_) => return Ok(wire),
            Err(why) if why.contains("Cannot find device") => {
                wire = renamed(&mut kernel, (address, &wire), bound)?;
            }
            Err(why) => return Err(why),
        }
    }
}

/// The name the card at `address`, which was `old`, has once the kernel
/// renamed it: the one its `move` announcement gives, or where
/// announcements were lost, among which it may have been, the one it has
/// now, within `bound`.
fn renamed(
    kernel: &mut Announcements,
    (address, old): (&str, &str),
    bound: Bound,
) -> Result<String, String> {
    match kernel.awaited(bound.until, |announcement| renamed_from(announcement, old))? {
        Awaited::Announced(name) => Ok(name),
        Awaited::Lost => found(kernel, ("net", "address", address), bound),
        Awaited::Ended => Err("the kernel's announcements ended".to_owned()),
        Awaited::Late => Err(format!(
            "{old} at {address}, no card by that name when it was moved, was not renamed \
             within {:?}",
            bound.given
        )),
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
    let phy = found(
        &mut Announcements::heard()?,
        ("ieee80211", "macaddress", &simulated(count + index)),
        Bound::from_now(ARRIVING),
    )?;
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

/// The `index`th access point off the air: its process stopped, and gone.
fn off_the_air(index: usize) -> Result<(), String> {
    stopped(index, &pid_of(index), STOPPING)
}

/// The `index`th access point's process, as `file` names it, sent `SIGTERM`
/// and gone within `stopping`: told by its pidfd -- which names it whatever
/// takes its number afterwards -- turning readable.
fn stopped(index: usize, file: &str, stopping: Duration) -> Result<(), String> {
    use atomos_syscall::process::{PidfdFlags, pidfd_ended_by, pidfd_open, pidfd_send_signal};
    use atomos_syscall_process::process::{Pid, Signal};

    let read = std::fs::read_to_string(file).map_err(failed(file))?;
    let pid = read
        .trim()
        .parse()
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| format!("{file}: no process ID: {:?}", read.trim()))?;
    let deadline = Instant::now() + stopping;
    let process = pidfd_open(pid, PidfdFlags::empty()).map_err(failed(format_args!(
        "the access point {index}, {}",
        pid.as_raw_nonzero()
    )))?;
    pidfd_send_signal(&process, Signal::TERM).map_err(failed(format_args!(
        "the access point {index} was not sent SIGTERM"
    )))?;
    if pidfd_ended_by(&process, deadline).map_err(failed(format_args!(
        "the access point {index}'s end was not waited for"
    )))? {
        Ok(())
    } else {
        Err(format!(
            "the access point {index} did not stop within {stopping:?}"
        ))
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
        let standing = stand(index, points.len(), point);
        stood &= standing.is_ok();
        println!("{}", access_point(point, standing).written());
    }
    if stood {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// What is said of `point` stood up in the namespace `standing` names, or
/// of why it could not be.
fn access_point(point: &Point, standing: Result<String, String>) -> AccessPoint {
    AccessPoint {
        network: point.network.clone(),
        stood: standing.map(|namespace| Broadcast {
            ssid: point.ssid.clone(),
            namespace,
            wire: point.wire.clone(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_syscall::net::netlink::uevent::Announcement;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Announcements, Bound, Point, access_point, configuration, entry, found, read, renamed,
        renamed_from, simulated, starting, stopped,
    };

    /// The kernel's announcement of `action` on the card `name` of
    /// `subsystem`, renamed from `old`, as `net/core/dev.c` and
    /// `lib/kobject_uevent.c` make it.
    fn announced(action: &str, subsystem: &str, old: &str, name: &str) -> Vec<u8> {
        format!(
            "{action}@/devices/pci0000:00/0000:00:05.0/virtio2/net/{name}\0\
             ACTION={action}\0DEVPATH=/devices/pci0000:00/0000:00:05.0/virtio2/net/{name}\0\
             SUBSYSTEM={subsystem}\0DEVPATH_OLD=/devices/pci0000:00/0000:00:05.0/virtio2/\
             net/{old}\0INTERFACE={name}\0IFINDEX=3\0SEQNUM=2104\0"
        )
        .into_bytes()
    }

    /// Announcements a test sends, on the other end of a datagram pair:
    /// the kernel's as a test makes them.
    fn told() -> (std::os::unix::net::UnixDatagram, Announcements) {
        let (sent, heard) = std::os::unix::net::UnixDatagram::pair().expect("a pair");
        heard.set_nonblocking(true).expect("not waiting");
        let kernel = Announcements {
            socket: heard.into(),
            buffer: vec![0; atomos_syscall::net::netlink::uevent::LONGEST],
        };
        (sent, kernel)
    }

    /// Announcements that have ended: the other end of a stream shut.
    fn ended() -> Announcements {
        let (written, read) = std::os::unix::net::UnixStream::pair().expect("a pair");
        written.shutdown(std::net::Shutdown::Write).expect("shut");
        Announcements {
            socket: read.into(),
            buffer: vec![0; atomos_syscall::net::netlink::uevent::LONGEST],
        }
    }

    /// The loopback card's hardware address, as the kernel says it.
    fn loopback() -> String {
        std::fs::read_to_string("/sys/class/net/lo/address")
            .expect("the loopback card")
            .trim()
            .to_owned()
    }

    /// State transitions of a wait for a device, oracle the kernel's
    /// announcements (`lib/kobject_uevent.c`): one there is found at the
    /// first look, the kernel's own announcements heard; one absent is
    /// looked for again at an addition of its class and at a loss, and
    /// said absent at the deadline, or when the announcements end.
    #[test]
    fn a_device_is_found_at_once_or_looked_for_again_at_each_announcement_of_its_class() {
        let bound = Timeout::Answer.duration();
        let address = loopback();
        let name = entry("net", "address", &address).expect("the loopback card's entry");
        assert_eq!(
            found(
                &mut Announcements::heard().expect("heard"),
                ("net", "address", &address),
                Bound::from_now(bound),
            ),
            Ok(name)
        );

        let absent = "02:00:00:ff:ff:00";
        let (sent, mut kernel) = told();
        sent.send(&announced("add", "net", "eth9", "eth9"))
            .expect("sent");
        sent.send(&vec![
            b'a';
            atomos_syscall::net::netlink::uevent::LONGEST + 1
        ])
        .expect("sent");
        let short = Duration::from_millis(50);
        let began = Instant::now();
        assert_eq!(
            found(
                &mut kernel,
                ("net", "address", absent),
                Bound::from_now(short)
            ),
            Err(format!("nothing at {absent} within 50ms"))
        );
        assert!(began.elapsed() >= short, "{:?}", began.elapsed());
        assert_eq!(
            found(
                &mut ended(),
                ("net", "address", absent),
                Bound::from_now(bound)
            ),
            Err("the kernel's announcements ended".to_owned())
        );
    }

    /// State transitions of a wait for a card's new name: the kernel's
    /// `move` of it gives it; a loss looks the card up by its address;
    /// nothing by the deadline, or the announcements' end, is said.
    #[test]
    fn a_card_s_new_name_is_its_move_or_after_a_loss_its_name_by_its_address() {
        let bound = Timeout::Answer.duration();
        let (sent, mut kernel) = told();
        sent.send(&announced("move", "net", "eth1", "enp0s6"))
            .expect("sent");
        sent.send(&announced("move", "net", "eth0", "enp0s5"))
            .expect("sent");
        assert_eq!(
            renamed(
                &mut kernel,
                ("52:54:00:00:00:05", "eth0"),
                Bound::from_now(bound)
            ),
            Ok("enp0s5".to_owned())
        );
        let address = loopback();
        let name = entry("net", "address", &address).expect("the loopback card's entry");
        sent.send(&vec![
            b'a';
            atomos_syscall::net::netlink::uevent::LONGEST + 1
        ])
        .expect("sent");
        assert_eq!(
            renamed(&mut kernel, (&address, "eth0"), Bound::from_now(bound)),
            Ok(name)
        );
        let short = Duration::from_millis(50);
        assert_eq!(
            renamed(
                &mut kernel,
                ("52:54:00:00:00:05", "eth0"),
                Bound::from_now(short)
            ),
            Err(
                "eth0 at 52:54:00:00:00:05, no card by that name when it was moved, was not \
                 renamed within 50ms"
                    .to_owned()
            )
        );
        assert_eq!(
            renamed(
                &mut ended(),
                ("52:54:00:00:00:05", "eth0"),
                Bound::from_now(bound)
            ),
            Err("the kernel's announcements ended".to_owned())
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

    /// Verifies: C-FORMATS-1. Technique: partition. Oracle: specification.
    /// An access point stood up and one that was not, as docs/boot/testd.md
    /// says them.
    #[test]
    fn an_access_point_is_said_where_it_broadcasts_or_why_it_could_not_be_stood_up() {
        let shop = point("Shop Floor", "secret");
        assert_eq!(
            access_point(&shop, Ok("air0".to_owned())).written(),
            "TESTD access-point shop broadcasts\tShop Floor\tair0\t52:54:00:a2:00:00"
        );
        assert_eq!(
            access_point(&shop, Err("no radio".to_owned())).written(),
            "TESTD access-point shop failed\tno radio"
        );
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

    /// Equivalence partitioning of the kernel's announcements, oracle
    /// `net/core/dev.c`'s `dev_change_name` (a `move` with `DEVPATH_OLD`
    /// and the new `INTERFACE`): the card's rename is taken, and neither
    /// another card's nor another action nor another subsystem's.
    #[test]
    fn a_card_s_rename_is_read_off_the_kernel_s_move_of_it() {
        let renamed = |action: &str, subsystem: &str, old: &str| {
            let message = announced(action, subsystem, old, "enp0s5");
            renamed_from(&Announcement::read(&message).expect("read"), "eth0")
        };
        assert_eq!(renamed("move", "net", "eth0"), Some("enp0s5".to_owned()));
        assert_eq!(renamed("move", "net", "eth1"), None, "another card");
        assert_eq!(
            renamed("move", "net", "xeth0"),
            None,
            "a name ending as it does"
        );
        assert_eq!(renamed("add", "net", "eth0"), None, "no rename");
        assert_eq!(renamed("move", "block", "eth0"), None, "no card");
    }

    /// State transition, oracle `pidfd_open(2)`: an access point's process
    /// sent `SIGTERM` is said gone as soon as it ends; one that stays is
    /// said so at the bound; a file that names none is said so.
    #[test]
    fn an_access_point_off_the_air_is_waited_for_by_its_end() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("air.pid");
        let file = file.to_str().expect("UTF-8");
        let mut running = atomos_testkit::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("started");
        std::fs::write(file, format!("{}\n", running.id())).expect("written");
        let bound = Timeout::Answer.duration();
        let began = Instant::now();
        assert_eq!(stopped(0, file, bound), Ok(()));
        assert!(began.elapsed() < bound, "woken by its end");
        assert!(!running.wait().expect("reaped").success());

        let mut staying = atomos_testkit::run::command("sh")
            .args(["-c", "trap '' TERM; echo; exec sleep 60"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("started");
        let mut said = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(staying.stdout.take().expect("its output")),
            &mut said,
        )
        .expect("its word that it ignores SIGTERM");
        std::fs::write(file, staying.id().to_string()).expect("written");
        let short = Duration::from_millis(50);
        let began = Instant::now();
        assert_eq!(
            stopped(1, file, short),
            Err("the access point 1 did not stop within 50ms".to_owned())
        );
        assert!(began.elapsed() >= short, "{:?}", began.elapsed());
        staying.kill().expect("killed");
        staying.wait().expect("reaped");

        std::fs::write(file, "none").expect("written");
        assert_eq!(
            stopped(2, file, short),
            Err(format!("{file}: no process ID: \"none\""))
        );
    }
}

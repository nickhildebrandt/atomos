// SPDX-License-Identifier: Apache-2.0

//! `capture wifi`: what the machine's Wi-Fi radios can do -- the
//! decemberplan's #17, for the fixtures of atomos-network-manager's
//! supplicant client and the radio's interface combinations for the
//! hotspot (M21.30).
//!
//! - each radio's files in sysfs (`/sys/class/ieee80211/<phy>`), never its
//!   addresses (an allowlist, [`PHY`]); each wireless interface's device by its
//!   identity and its driver's name; the regulatory domain cfg80211 was
//!   started with;
//! - `wpa_supplicant`'s capabilities over the system bus: its own and its
//!   EAP methods, and each interface's;
//! - of every access point its last scans found -- no scan is asked for --
//!   what the supplicant itself read of its elements ([`BSS`]): its
//!   frequency, rates, mode, privacy and its RSN's and WPA's suites, a
//!   line each, never its name, its address or its raw elements. The raw
//!   elements would need a reader of their own here -- their one reader,
//!   `atomos-network-manager`'s `supplicant::elements`, links OpenSSL,
//!   which this program may not (decision 0263) -- and they hold what no
//!   check can vouch for: WPS names a neighbour's router by its model,
//!   serial and UUID, none of which the machine knows. An access point
//!   whose lines the check still finds an identifier in is withheld, not
//!   written over. Each is a member `capture/wifi/bss-<n>`, numbered in
//!   the order of its lines, never of an address.
//!
//! nl80211's own view (`NL80211_CMD_GET_WIPHY`, `NL80211_CMD_GET_REG`) is
//! not captured: no generic netlink client is on the harness's side of the
//! workspace (`atomos_syscall::net::netlink` has no `NETLINK_GENERIC`).

use std::fmt::Write as _;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::Message;
use atomos_dbus::specified::{UNKNOWN_METHOD, UNKNOWN_OBJECT};
use atomos_dbus::value::Value as BusValue;
use atomos_namespace::ReverseDomainName;

use super::Captured;
use super::archive::Archive;
use super::identifiers::{
    ANSWER, BUS, NOBODY, SUPPLICANT, SUPPLICANT_BSS, SUPPLICANT_INTERFACE, SUPPLICANT_PATH, paths,
};
use super::privacy::Check;
use crate::machine::Machine;

/// Where the radios are.
pub const RADIOS: &str = "/sys/class/ieee80211";

/// A radio's files that are read: its number, its name and its device's
/// description -- never its addresses (`macaddress`, `addresses`,
/// `address_mask`), nor a file a later kernel adds unseen.
pub const PHY: [&str; 3] = ["index", "name", "uevent"];

/// What identifies a wireless interface's device.
pub const DEVICE: [&str; 5] = [
    "uevent",
    "vendor",
    "device",
    "subsystem_vendor",
    "subsystem_device",
];

/// The regulatory domain cfg80211 was started with.
pub const REGULATORY_DOMAIN: &str = "/sys/module/cfg80211/parameters/ieee80211_regdom";

/// What is kept of an access point: the properties the supplicant read
/// of its elements that name neither the network nor its maker
/// (`fi.w1.wpa_supplicant1.BSS`).
pub const BSS: [&str; 6] = ["Frequency", "Rates", "Mode", "Privacy", "RSN", "WPA"];

/// What the supplicant said: its own capabilities, each interface's, and
/// the elements of each access point its scans found.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Supplicant {
    /// Its capabilities and EAP methods, a line each.
    pub capabilities: String,
    /// Each interface it knows, by name, and its capabilities.
    pub interfaces: Vec<(String, String)>,
    /// Each access point's [`BSS`] properties, a line each.
    pub points: Vec<String>,
    /// How many access points the supplicant listed and then forgot before
    /// they were read: one a background scan aged out between the list and
    /// its reading, whose object the supplicant then refuses.
    pub gone: usize,
}

/// What the supplicant on `bus` says of itself and of `interfaces`; an
/// interface it does not know is passed over.
///
/// # Errors
///
/// What the bus or the supplicant refused, or an answer of another type.
pub fn asked(bus: &mut Connection, interfaces: &[String]) -> Result<Supplicant, connection::Error> {
    let mut supplicant = Supplicant::default();
    for property in ["Capabilities", "EapMethods"] {
        let value = bus.property(
            SUPPLICANT.word(),
            SUPPLICANT_PATH,
            SUPPLICANT,
            property,
            ANSWER,
        )?;
        let _ = writeln!(supplicant.capabilities, "{property}\t{}", rendered(&value));
    }
    for interface in interfaces {
        let get = Message::method_call(SUPPLICANT_PATH, "GetInterface")
            .and_then(|get| get.with_interface(SUPPLICANT))
            .and_then(|get| get.with_destination(SUPPLICANT.word()))
            .and_then(|get| get.with_body(vec![interface.as_str().into()]))?;
        let path = match bus.call(&get, ANSWER) {
            Ok(answer) => answer
                .body()?
                .first()
                .and_then(BusValue::string_or_path)
                .map(str::to_owned)
                .ok_or(connection::Error::Unexpected {
                    method: "GetInterface",
                })?,
            Err(connection::Error::Refused { name, .. })
                if name == "fi.w1.wpa_supplicant1.InterfaceUnknown" =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        let capabilities = bus.property(
            SUPPLICANT.word(),
            &path,
            SUPPLICANT_INTERFACE,
            "Capabilities",
            ANSWER,
        )?;
        supplicant
            .interfaces
            .push((interface.clone(), lines(&capabilities)));
        for bss in paths(&bus.property(
            SUPPLICANT.word(),
            &path,
            SUPPLICANT_INTERFACE,
            "BSSs",
            ANSWER,
        )?) {
            match point(bus, &bss) {
                Ok(point) => supplicant.points.push(point),
                Err(connection::Error::Refused { name, .. })
                    if GONE.iter().any(|gone| gone.word() == name) =>
                {
                    supplicant.gone += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(supplicant)
}

/// What the bus answers for an object that is no longer there: an access
/// point the supplicant aged out after it listed it. libdbus says the
/// first; older versions of it said the second.
pub const GONE: [ReverseDomainName; 2] = [UNKNOWN_OBJECT, UNKNOWN_METHOD];

/// The access point `bss`'s [`BSS`] properties, a line each.
fn point(bus: &mut Connection, bss: &str) -> Result<String, connection::Error> {
    let mut point = String::new();
    for property in BSS {
        let value = bus.property(SUPPLICANT.word(), bss, SUPPLICANT_BSS, property, ANSWER)?;
        let _ = writeln!(point, "{property}\t{}", rendered(&value));
    }
    Ok(point)
}

/// A dictionary's entries a line each, its key and its value apart by a
/// tab; an array's items a line each; any other value on its line.
#[must_use]
pub fn lines(value: &BusValue) -> String {
    let items = match value {
        BusValue::Array(array) => array.items().to_vec(),
        other => vec![other.clone()],
    };
    let mut lines = String::new();
    for item in &items {
        let _ = match item.pair() {
            Some((key, value)) => writeln!(lines, "{}\t{}", rendered(key), rendered(value)),
            None => writeln!(lines, "{}", rendered(item)),
        };
    }
    lines
}

/// A value as text: a string as it is, a number in decimal, an array's
/// items apart by spaces, a dictionary's entry as `key=value`, a
/// structure's fields in brackets, a variant as what it holds.
#[must_use]
pub fn rendered(value: &BusValue) -> String {
    let joined = |values: &[BusValue]| values.iter().map(rendered).collect::<Vec<_>>().join(" ");
    match value {
        BusValue::String(text) => text.clone(),
        BusValue::ObjectPath(path) => path.to_string(),
        BusValue::Signature(signature) => signature.to_string(),
        BusValue::Byte(number) => number.to_string(),
        BusValue::Boolean(truth) => truth.to_string(),
        BusValue::Int16(number) => number.to_string(),
        BusValue::Uint16(number) => number.to_string(),
        BusValue::Int32(number) => number.to_string(),
        BusValue::Uint32(number) | BusValue::UnixFd(number) => number.to_string(),
        BusValue::Int64(number) => number.to_string(),
        BusValue::Uint64(number) => number.to_string(),
        BusValue::Double(number) => number.to_string(),
        BusValue::Array(array) => joined(array.items()),
        BusValue::Struct(fields) => format!("({})", joined(fields)),
        BusValue::DictEntry(pair) => format!("{}={}", rendered(&pair.0), rendered(&pair.1)),
        BusValue::Variant(inner) => rendered(inner),
    }
}

/// The radios captured, each access point held to `check`.
#[must_use]
pub fn captured(machine: &Machine, check: &Check) -> Captured {
    let radios = machine.names(RADIOS);
    let wireless: Vec<String> = machine
        .names("/sys/class/net")
        .into_iter()
        .filter(|name| {
            machine
                .path(&format!("/sys/class/net/{name}/wireless"))
                .is_dir()
        })
        .collect();
    if radios.is_empty() && wireless.is_empty() {
        return Captured {
            unmet: Some("the machine has no Wi-Fi radio".to_owned()),
            ..Captured::default()
        };
    }
    let mut archive = Archive::default();
    for radio in &radios {
        let directory = format!("{RADIOS}/{radio}");
        archive.copied_all(machine, &directory, &PHY);
    }
    for interface in &wireless {
        let device = format!("/sys/class/net/{interface}/device");
        archive.copied_all(machine, &device, &DEVICE);
        if let Some(driver) = std::fs::read_link(machine.path(&format!("{device}/driver")))
            .ok()
            .and_then(|link| {
                link.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
        {
            archive.put(
                format!("capture/wifi/{interface}/driver"),
                format!("{driver}\n").into_bytes(),
            );
        }
    }
    let domain = archive.copied(machine, REGULATORY_DOMAIN);
    let mut evidence = vec![format!(
        "{} radios, {} wireless interfaces, the regulatory domain {}",
        radios.len(),
        wireless.len(),
        if domain { "read" } else { "not there" }
    )];
    evidence.push(supplicant_kept(machine, check, &wireless, &mut archive));
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

/// What the supplicant says of `wireless`, put into `archive` -- an
/// access point whose lines `check` finds an identifier in withheld --
/// and the sentence that says it.
fn supplicant_kept(
    machine: &Machine,
    check: &Check,
    wireless: &[String],
    archive: &mut Archive,
) -> String {
    if wireless.is_empty() || !machine.path(BUS).exists() {
        return "no supplicant was asked: no wireless interface, or no system bus".to_owned();
    }
    let address = format!("unix:path={}", machine.path(BUS).display());
    let supplicant =
        match Connection::open(&address, ANSWER).and_then(|mut bus| asked(&mut bus, wireless)) {
            Ok(supplicant) => supplicant,
            Err(connection::Error::Refused { name, .. })
                if NOBODY.iter().any(|nobody| nobody.word() == name) =>
            {
                return "no supplicant holds its name on the system bus".to_owned();
            }
            Err(error) => {
                return format!(
                    "the supplicant was not asked: {}",
                    atomos_error::said(&error)
                );
            }
        };
    archive.put(
        "capture/wifi/supplicant",
        supplicant.capabilities.into_bytes(),
    );
    for (interface, capabilities) in &supplicant.interfaces {
        archive.put(
            format!("capture/wifi/{interface}/capabilities"),
            capabilities.clone().into_bytes(),
        );
    }
    let mut points: Vec<&String> = supplicant
        .points
        .iter()
        .filter(|point| check.found(point.as_bytes()).is_none())
        .collect();
    let withheld = supplicant.points.len() - points.len();
    points.sort();
    for (number, point) in points.iter().enumerate() {
        archive.put(
            format!("capture/wifi/bss-{number}"),
            point.as_bytes().to_vec(),
        );
    }
    format!(
        "the supplicant's capabilities and {} interfaces'; {} access points, {withheld} withheld for an identifier in what the supplicant said of them, {} gone before they were read",
        supplicant.interfaces.len(),
        points.len(),
        supplicant.gone,
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_dbus::connection::Connection;
    use atomos_dbus::message::{Kind as MessageKind, Message};
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::signature::Type;
    use atomos_dbus::specified::{FAILED, UNKNOWN_OBJECT};
    use atomos_dbus::value::{Array, Value as BusValue};
    use atomos_namespace::{ReverseDomainName, Standard};
    use atomos_testkit::bus::Bus;
    use atomos_testkit::timeout::Timeout;

    use super::{captured, lines, rendered};
    use crate::capture::identifiers::BUS;
    use crate::capture::privacy::{Check, Identifier, Kind, Value};
    use crate::machine::Machine;

    /// How long the test's supplicant waits for a question.
    const PATIENCE: Duration = Timeout::Answer.duration();

    /// A neighbour's network's name, which an access point's mode is made
    /// to say in the test.
    const NEIGHBOUR: &str = "FRITZ!Box 7590 QX";

    #[test]
    fn a_value_of_the_bus_is_rendered_as_text_of_each_type() {
        let path = ObjectPath::read("/fi/w1").expect("a path");
        let strings = Array::new(
            Type::String,
            vec![
                BusValue::String("ccmp".to_owned()),
                BusValue::String("tkip".to_owned()),
            ],
        )
        .expect("an array");
        for (value, said) in [
            (BusValue::String("sae".to_owned()), "sae"),
            (BusValue::ObjectPath(path.clone()), "/fi/w1"),
            (BusValue::Byte(7), "7"),
            (BusValue::Boolean(true), "true"),
            (BusValue::Int16(-3), "-3"),
            (BusValue::Uint16(3), "3"),
            (BusValue::Int32(-4), "-4"),
            (BusValue::Uint32(4), "4"),
            (BusValue::UnixFd(0), "0"),
            (BusValue::Int64(-5), "-5"),
            (BusValue::Uint64(5), "5"),
            (BusValue::Double(0.5), "0.5"),
            (BusValue::Array(strings.clone()), "ccmp tkip"),
            (
                BusValue::Struct(vec![BusValue::Byte(1), BusValue::Byte(2)]),
                "(1 2)",
            ),
            (
                BusValue::DictEntry(Box::new((
                    BusValue::String("Pairwise".to_owned()),
                    BusValue::Array(strings.clone()),
                ))),
                "Pairwise=ccmp tkip",
            ),
            (BusValue::Variant(Box::new(BusValue::Byte(9))), "9"),
        ] {
            assert_eq!(rendered(&value), said, "{value:?}");
        }
        let signature = atomos_dbus::signature::Signature::read("as").expect("a signature");
        assert_eq!(rendered(&BusValue::Signature(signature)), "as");
        let dictionary = BusValue::Array(Array::variant_dictionary([(
            "Pairwise".to_owned(),
            BusValue::Array(strings.clone()),
        )]));
        assert_eq!(lines(&dictionary), "Pairwise\tccmp tkip\n");
        assert_eq!(lines(&BusValue::Array(strings)), "ccmp\ntkip\n");
        assert_eq!(lines(&BusValue::Int32(1)), "1\n");
    }

    /// What the test's supplicant answers.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Answer {
        /// Its capabilities, an interface, and two access points.
        Known,
        /// `InterfaceUnknown`, after its own capabilities.
        Unknown,
        /// An error of another kind to `GetInterface`.
        Broken,
        /// No program holds the name.
        Nobody,
        /// As [`Answer::Known`], but the second access point is gone when
        /// it is read.
        Vanishing,
        /// As [`Answer::Known`], but the second access point's reading
        /// fails.
        Failing,
    }

    /// An array of strings, `as`.
    fn strings(items: &[&str]) -> BusValue {
        BusValue::Array(
            Array::new(
                Type::String,
                items
                    .iter()
                    .map(|item| BusValue::String((*item).to_owned()))
                    .collect(),
            )
            .expect("an array"),
        )
    }

    /// The test's supplicant's answer to `call`, as `answer` says.
    fn answered(call: &Message, answer: Answer) -> Message {
        let member = call.member().map_or_default(ToString::to_string);
        let at = call.path().map_or_default(ToString::to_string);
        let body = call.body().expect("a body");
        let property = body
            .get(1)
            .and_then(BusValue::string)
            .unwrap_or_default()
            .to_owned();
        let returned = |value: BusValue| {
            Message::method_return(call)
                .and_then(|reply| reply.with_body(vec![BusValue::Variant(Box::new(value))]))
        };
        let first = at.ends_with('1');
        match (member.as_str(), answer, property.as_str()) {
            ("GetInterface", Answer::Unknown, _) => Message::error(
                call,
                ReverseDomainName::standard(
                    Standard::WpaSupplicant,
                    "fi.w1.wpa_supplicant1.InterfaceUnknown",
                ),
                "wpa_supplicant knows nothing about this interface.",
            ),
            ("GetInterface", Answer::Broken, _) => Message::error(call, FAILED, "broken"),
            (_, Answer::Vanishing, "Frequency") if !first => {
                Message::error(call, UNKNOWN_OBJECT, "no such access point")
            }
            (_, Answer::Failing, "Frequency") if !first => Message::error(call, FAILED, "broken"),
            ("GetInterface", _, _) => Message::method_return(call).and_then(|reply| {
                reply.with_body(vec![BusValue::ObjectPath(
                    ObjectPath::read("/fi/w1/wpa_supplicant1/Interfaces/0").expect("a path"),
                )])
            }),
            (_, _, "Capabilities") if at == "/fi/w1/wpa_supplicant1" => {
                returned(strings(&["ap", "sae", "mesh"]))
            }
            (_, _, "EapMethods") => returned(strings(&["TLS", "PEAP"])),
            (_, _, "Capabilities") => returned(BusValue::Array(Array::variant_dictionary([(
                "KeyMgmt".to_owned(),
                strings(&["wpa-psk", "sae"]),
            )]))),
            (_, _, "BSSs") => returned(BusValue::Array(Array::of_paths(
                ["1", "2"]
                    .iter()
                    .map(|number| {
                        ObjectPath::read(&format!(
                            "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/{number}"
                        ))
                        .expect("a path")
                    })
                    .collect(),
            ))),
            (_, _, "Frequency") => returned(BusValue::Uint16(if first { 5_180 } else { 2_437 })),
            (_, _, "Rates") => returned(BusValue::Array(
                Array::new(
                    Type::Uint32,
                    vec![BusValue::Uint32(54_000_000), BusValue::Uint32(6_000_000)],
                )
                .expect("an array"),
            )),
            // The second access point says a neighbour's name where its
            // mode would be.
            (_, _, "Mode") => returned(BusValue::String(
                if first { "infrastructure" } else { NEIGHBOUR }.to_owned(),
            )),
            (_, _, "Privacy") => returned(BusValue::Boolean(true)),
            (_, _, "RSN") => returned(BusValue::Array(Array::variant_dictionary([
                ("KeyMgmt".to_owned(), strings(&["wpa-psk", "sae"])),
                ("Pairwise".to_owned(), strings(&["ccmp"])),
            ]))),
            _ => returned(BusValue::Array(Array::variant_dictionary([]))),
        }
        .expect("a reply")
    }

    /// A supplicant on `bus` answering `questions` questions as `answer`
    /// says.
    fn supplicant(bus: &Bus, answer: Answer, questions: usize) -> std::thread::JoinHandle<()> {
        let mut connection = Connection::open(bus.address(), PATIENCE).expect("connected");
        if answer != Answer::Nobody {
            connection
                .request_name(
                    const {
                        ReverseDomainName::standard(
                            Standard::WpaSupplicant,
                            "fi.w1.wpa_supplicant1",
                        )
                    },
                    2 | 4,
                    PATIENCE,
                )
                .expect("the name");
        }
        std::thread::spawn(move || {
            let mut asked = 0;
            while asked < questions {
                let call = connection
                    .receive(PATIENCE)
                    .expect("the bus")
                    .expect("a question within the patience");
                if call.kind() != MessageKind::MethodCall {
                    continue;
                }
                asked += 1;
                connection
                    .send(&answered(&call, answer), PATIENCE)
                    .expect("answered");
            }
        })
    }

    /// A laptop's radio under `directory`: a radio with its addresses, its
    /// interface's device and driver, and the regulatory domain.
    fn radio(directory: &std::path::Path) -> Machine {
        let machine = Machine::under(directory);
        for path in [
            "/sys/class/ieee80211/phy0/device",
            "/sys/class/net/wlan0/wireless",
            "/sys/class/net/wlan0/device",
            "/sys/bus/pci/drivers/iwlwifi",
            "/sys/module/cfg80211/parameters",
            "/run/dbus",
        ] {
            std::fs::create_dir_all(machine.path(path)).expect("laid out");
        }
        for (path, text) in [
            ("/sys/class/ieee80211/phy0/index", "0\n"),
            ("/sys/class/ieee80211/phy0/name", "phy0\n"),
            (
                "/sys/class/ieee80211/phy0/macaddress",
                "3c:52:82:0a:bc:de\n",
            ),
            ("/sys/class/ieee80211/phy0/addresses", "3c:52:82:0a:bc:de\n"),
            ("/sys/class/net/wlan0/device/vendor", "0x8086\n"),
            ("/sys/class/net/wlan0/device/device", "0x51f1\n"),
            ("/sys/module/cfg80211/parameters/ieee80211_regdom", "00\n"),
        ] {
            machine.write(path, text).expect("written");
        }
        std::os::unix::fs::symlink(
            machine.path("/sys/bus/pci/drivers/iwlwifi"),
            machine.path("/sys/class/net/wlan0/device/driver"),
        )
        .expect("linked");
        machine
    }

    /// What is captured of a laptop's radio whose supplicant answers
    /// `questions` questions as `answer` says, held to `check`.
    fn asked(answer: Answer, questions: usize, check: &Check) -> super::Captured {
        let bus = Bus::start("capture-wifi");
        // The kit's directory (§5d rule 31), whose path is short wherever it
        // lies: the supplicant's bus is reached by the link below it.
        let directory = atomos_testkit::shallow::directory("harness-wifi")
            .expect("a directory of the test's own");
        let machine = radio(directory.path());
        let socket = bus
            .address()
            .strip_prefix("unix:path=")
            .and_then(|address| address.split(',').next())
            .expect("a path address");
        std::os::unix::fs::symlink(socket, machine.path(BUS)).expect("linked");
        let answering = supplicant(&bus, answer, questions);
        let captured = captured(&machine, check);
        answering.join().expect("answered");
        captured
    }

    /// The check of a neighbour's network's name.
    fn neighbours() -> Check {
        Check::of(&[
            Identifier::new(Kind::Ssid, Value::Text(NEIGHBOUR.to_owned())).expect("an identifier"),
        ])
        .expect("searchable")
    }

    #[test]
    fn an_access_point_is_kept_by_what_the_supplicant_read_and_withheld_where_it_names_one() {
        let check = neighbours();
        let captured = asked(Answer::Known, 17, &check);
        assert_eq!(captured.unmet, None);
        let members: Vec<(String, Vec<u8>)> = captured
            .archive
            .members()
            .map(|(name, bytes)| (name.to_owned(), bytes.to_vec()))
            .collect();
        let names: Vec<&str> = members.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "capture/wifi/bss-0",
                "capture/wifi/supplicant",
                "capture/wifi/wlan0/capabilities",
                "capture/wifi/wlan0/driver",
                "sys/class/ieee80211/phy0/index",
                "sys/class/ieee80211/phy0/name",
                "sys/class/net/wlan0/device/device",
                "sys/class/net/wlan0/device/vendor",
                "sys/module/cfg80211/parameters/ieee80211_regdom",
            ]
        );
        let member = |name: &str| {
            members
                .iter()
                .find(|(member, _)| member == name)
                .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
                .expect("the member")
        };
        assert_eq!(
            member("capture/wifi/bss-0"),
            "Frequency\t5180\nRates\t54000000 6000000\nMode\tinfrastructure\nPrivacy\ttrue\nRSN\tKeyMgmt=wpa-psk sae Pairwise=ccmp\nWPA\t\n"
        );
        for (_, bytes) in &members {
            assert_eq!(check.found(bytes), None);
        }
        assert_eq!(
            member("capture/wifi/supplicant"),
            "Capabilities\tap sae mesh\nEapMethods\tTLS PEAP\n"
        );
        assert_eq!(
            member("capture/wifi/wlan0/capabilities"),
            "KeyMgmt\twpa-psk sae\n"
        );
        assert_eq!(member("capture/wifi/wlan0/driver"), "iwlwifi\n");
        assert_eq!(
            captured.evidence,
            [
                "1 radios, 1 wireless interfaces, the regulatory domain read",
                "the supplicant's capabilities and 1 interfaces'; 1 access points, 1 withheld for an identifier in what the supplicant said of them, 0 gone before they were read",
            ]
        );
    }

    #[test]
    fn an_access_point_gone_before_it_is_read_is_counted_and_the_others_kept() {
        let captured = asked(Answer::Vanishing, 12, &Check::of(&[]).expect("searchable"));
        assert_eq!(captured.unmet, None);
        let points: Vec<&str> = captured
            .archive
            .members()
            .map(|(name, _)| name)
            .filter(|name| name.starts_with("capture/wifi/bss-"))
            .collect();
        assert_eq!(points, ["capture/wifi/bss-0"]);
        assert!(
            captured.evidence.iter().any(|said| said.ends_with(
                "1 access points, 0 withheld for an identifier in what the supplicant said of them, 1 gone before they were read"
            )),
            "{:?}",
            captured.evidence
        );
    }

    #[test]
    fn a_supplicant_that_fails_while_its_access_points_are_read_is_said_and_the_radio_kept() {
        // The second access point's first property is refused for another
        // reason than an access point gone.
        let captured = asked(Answer::Failing, 12, &Check::of(&[]).expect("searchable"));
        assert_eq!(captured.unmet, None);
        assert!(
            captured
                .evidence
                .iter()
                .any(|said| said.starts_with("the supplicant was not asked: ")),
            "{:?}",
            captured.evidence
        );
        assert!(
            !captured
                .archive
                .members()
                .any(|(name, _)| name.starts_with("capture/wifi/bss-"))
        );
    }

    #[test]
    fn a_supplicant_that_does_not_know_the_interface_says_only_its_own_capabilities() {
        let captured = asked(Answer::Unknown, 3, &Check::of(&[]).expect("searchable"));
        assert!(
            captured
                .archive
                .members()
                .all(|(name, _)| !name.contains("bss-") && !name.ends_with("/capabilities")),
            "{:?}",
            captured.archive
        );
        assert_eq!(
            captured.evidence.last().map(String::as_str),
            Some(
                "the supplicant's capabilities and 0 interfaces'; 0 access points, 0 withheld for an identifier in what the supplicant said of them, 0 gone before they were read"
            )
        );
    }

    #[test]
    fn a_supplicant_that_fails_or_is_not_there_is_said_and_the_radio_still_captured() {
        let check = Check::of(&[]).expect("searchable");
        let said = asked(Answer::Broken, 3, &check);
        assert!(
            said.evidence
                .last()
                .is_some_and(|said| said.starts_with("the supplicant was not asked: ")),
            "{:?}",
            said.evidence
        );
        assert_eq!(said.archive.len(), 6);
        let said = asked(Answer::Nobody, 0, &check);
        assert_eq!(
            said.evidence.last().map(String::as_str),
            Some("no supplicant holds its name on the system bus")
        );
        // No system bus at all, and a radio without its interface.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = radio(directory.path());
        let said = captured(&machine, &check);
        assert_eq!(
            said.evidence.last().map(String::as_str),
            Some("no supplicant was asked: no wireless interface, or no system bus")
        );
        std::fs::remove_dir_all(machine.path("/sys/class/net")).expect("removed");
        std::fs::remove_file(machine.path("/sys/module/cfg80211/parameters/ieee80211_regdom"))
            .expect("removed");
        let said = captured(&machine, &check);
        assert_eq!(
            said.evidence,
            [
                "1 radios, 0 wireless interfaces, the regulatory domain not there",
                "no supplicant was asked: no wireless interface, or no system bus",
            ]
        );
    }

    #[test]
    fn a_machine_without_a_radio_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let captured = captured(
            &Machine::under(directory.path()),
            &Check::of(&[]).expect("searchable"),
        );
        assert_eq!(
            captured.unmet.as_deref(),
            Some("the machine has no Wi-Fi radio")
        );
    }

    #[test]
    fn an_interface_whose_device_has_no_driver_is_captured_without_one() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/sys/class/net/wlan9/wireless")).expect("laid out");
        std::fs::create_dir_all(machine.path("/sys/class/net/wlan9/device")).expect("laid out");
        machine
            .write("/sys/class/net/wlan9/device/vendor", "0x8086\n")
            .expect("written");
        let captured = captured(&machine, &Check::of(&[]).expect("searchable"));
        assert_eq!(captured.unmet, None);
        let names: Vec<&str> = captured.archive.members().map(|(name, _)| name).collect();
        assert!(
            names.contains(&"sys/class/net/wlan9/device/vendor"),
            "{names:?}"
        );
        assert!(
            !names.iter().any(|name| name.ends_with("/driver")),
            "{names:?}"
        );
    }
}

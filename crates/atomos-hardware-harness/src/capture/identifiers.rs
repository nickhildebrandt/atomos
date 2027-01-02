// SPDX-License-Identifier: Apache-2.0

//! The identifiers of the machine, gathered on it at capture time for the
//! privacy check ([`super::privacy`]): every value the machine holds that
//! tells it, its disks, its networks or its people apart from any other.
//!
//! Each kind is read from where the kernel and the machine's own services
//! keep it -- files alone, never a disk's sectors: the internal disk and
//! its Windows are read through sysfs and udev's database only.
//!
//! | Kind | Read from |
//! | --- | --- |
//! | DMI serials, product UUID | `/sys/class/dmi/id/{product,board,chassis}_serial`, the asset tags, `product_uuid`; every serial number and asset tag of the firmware's SMBIOS table (`/sys/firmware/dmi/tables/DMI`): the system's, the board's, the chassis', each processor's, memory module's, battery's and power supply's |
//! | MACs | `/sys/class/net/*/address`, `/sys/class/ieee80211/*/{macaddress,addresses}`, a Bluetooth adapter's `identity` in debugfs; each link's permanent address (`IFLA_PERM_ADDRESS`), which a randomised or bonded one hides, and the neighbours' of both IP families, the router's among them -- the last two from the kernel's route family ([`Network`]); each with its EUI-64; the interface identifier of each IPv6 link-local address, the machine's own (`/proc/net/if_inet6`) and its neighbours', which stable privacy addressing makes of no MAC |
//! | disk serials, WWNs | `/sys/class/block/*/{device/serial,device/wwid,wwid,eui,nguid}`, `device/vpd_pg80`, `/sys/class/nvme/*/serial`, udev's `ID_SERIAL_SHORT`, `ID_WWN` |
//! | partition and file system UUIDs | udev's `ID_PART_TABLE_UUID`, `ID_PART_ENTRY_UUID`, `ID_FS_UUID`, `ID_FS_UUID_SUB`; `/dev/disk/by-partuuid` and `by-uuid`; a namespace's `uuid` |
//! | machine and boot ids | `/etc/machine-id`, `/proc/sys/kernel/random/boot_id` |
//! | the TPM's keys | its endorsement keys, made again ([`super::tpm`]); systemd's storage root key |
//! | host name | the kernel's, `/etc/hostname`, `/etc/machine-info`'s pretty name |
//! | people | `/etc/passwd`'s and userdb's people (UID 1000 to 60513, decision 0122): user name, real name and its words; `/home`'s directories |
//! | Wi-Fi | `wpa_supplicant`'s networks and every access point its scans found (SSID and BSSID), over the system bus |
//! | batteries, USB, displays, input | `power_supply/*/serial_number`, `/sys/bus/usb/devices/*/serial`, each connector's EDID ([`atomos_hardware::edid`]), `input/*/uniq` |
//! | global IPv6 addresses | `/proc/net/if_inet6`, scope global; the neighbours' global addresses |
//! | the processor's inventory number | each processor's `topology/ppin`, where the kernel reads Intel's PPIN |
//! | saved connections | NetworkManager's connection profiles (`/etc`, `/run` and `/usr/lib/NetworkManager/system-connections`): each one's name and UUID, its Wi-Fi network's name, the access points it has seen and the hardware addresses it binds or clones |
//!
//! A source that is not there holds nothing. One that is there and cannot
//! be read is [`Unread`]: the check would not know what to look for, so the
//! capture writes nothing.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;

use atomos_dbus::address::Address;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::Message;
use atomos_dbus::specified::{NAME_HAS_NO_OWNER, SERVICE_UNKNOWN};
use atomos_dbus::value::Value as BusValue;
use atomos_hardware::edid;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_netlink::Heard;
use atomos_netlink::route::{KernelLink, KernelNeighbour, LinkMessage, RouteNetlinkMessage};
use atomos_node::isolation::kernel::{self, Error as KernelError};

use super::privacy::{self, Identifier, Kind, SHORTEST, Value};
use crate::machine::Machine;
use crate::tpm::identity::{self, STORAGE_ROOT_KEY};
use crate::tpm::{DEVICE, Error as TpmError};

/// The system bus's socket.
pub const BUS: &str = "/run/dbus/system_bus_socket";

/// `wpa_supplicant`'s name on the bus and its root object's interface.
pub(super) const SUPPLICANT: ReverseDomainName =
    ReverseDomainName::standard(Standard::WpaSupplicant, "fi.w1.wpa_supplicant1");

/// The interface of one of its network interfaces' objects.
pub(super) const SUPPLICANT_INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::WpaSupplicant, "fi.w1.wpa_supplicant1.Interface");

/// The interface of an access point a scan found.
pub(super) const SUPPLICANT_BSS: ReverseDomainName =
    ReverseDomainName::standard(Standard::WpaSupplicant, "fi.w1.wpa_supplicant1.BSS");

/// The interface of a network the supplicant is configured with.
const SUPPLICANT_NETWORK: ReverseDomainName =
    ReverseDomainName::standard(Standard::WpaSupplicant, "fi.w1.wpa_supplicant1.Network");

/// `wpa_supplicant`'s root object.
pub(super) const SUPPLICANT_PATH: &str = "/fi/w1/wpa_supplicant1";

/// How long the bus and the supplicant are given to answer, on a machine.
pub(super) const ANSWER: Duration = Duration::from_secs(2);

/// What the bus says where no program holds a name.
pub(super) const NOBODY: [ReverseDomainName; 2] = [SERVICE_UNKNOWN, NAME_HAS_NO_OWNER];

/// Where the machine lists the netlink sockets of its network namespace:
/// where it is there, the kernel speaks the route family, and its links
/// and neighbours are asked of it ([`network`]); a machine a test lays out
/// has none, and its test hands the gathering a network of its own.
pub const NETLINK: &str = "/proc/net/netlink";

/// What the kernel's route family is named by where it was not read.
pub const ROUTE_FAMILY: &str = "the kernel's links and neighbours (route netlink)";

/// The firmware's SMBIOS table, as the kernel hands it over.
pub const SMBIOS_TABLE: &str = "/sys/firmware/dmi/tables/DMI";

/// The fields of the SMBIOS structures that name a serial number or an
/// asset tag, by type and offset (DMTF DSP0134 3.7.0): the system's serial
/// (7.2), the board's and the chassis' serials and asset tags (7.3, 7.4),
/// a processor's (7.5), a memory module's (7.18), a portable battery's
/// serial (7.23) and a power supply's serial and asset tag (7.40).
pub const SMBIOS_SERIALS: [(u8, usize); 12] = [
    (1, 0x07),
    (2, 0x07),
    (2, 0x08),
    (3, 0x07),
    (3, 0x08),
    (4, 0x20),
    (4, 0x21),
    (17, 0x18),
    (17, 0x19),
    (22, 0x07),
    (39, 0x08),
    (39, 0x09),
];

/// The type of the structure that names the system (DSP0134 7.2).
pub const SYSTEM: u8 = 1;

/// Where the system's structure holds its UUID, its first three fields
/// least significant byte first (DSP0134 7.2.1, from 2.6 on).
pub const SYSTEM_UUID: usize = 0x08;

/// Where the processors are, each `cpu<n>`.
pub const PROCESSORS: &str = "/sys/devices/system/cpu";

/// Where NetworkManager keeps the connections it is given: by an
/// administrator, at run time, and by the image.
pub const CONNECTIONS: [&str; 3] = [
    "/etc/NetworkManager/system-connections",
    "/run/NetworkManager/system-connections",
    "/usr/lib/NetworkManager/system-connections",
];

/// The keys of a connection profile that hold a hardware address, by
/// group: the address a link is bound to and the one it is given instead.
const PROFILE_ADDRESSES: [(&str, &str); 4] = [
    ("ethernet", "mac-address"),
    ("ethernet", "cloned-mac-address"),
    ("wifi", "mac-address"),
    ("wifi", "cloned-mac-address"),
];

/// What the kernel's route family says of the machine's network: every
/// link -- its permanent hardware address among what it says -- and every
/// neighbour of either IP family.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Network {
    /// The links.
    pub links: Vec<KernelLink>,
    /// The neighbours.
    pub neighbours: Vec<KernelNeighbour>,
}

/// The machine's network as the kernel's route family says it now: its
/// links and its neighbour table, each dumped by atomos-node's dump of a
/// table (`RTM_GETLINK`, `RTM_GETNEIGH`).
///
/// # Errors
///
/// What the kernel refused, or an answer it did not end.
pub fn network() -> Result<Network, KernelError> {
    let links = kernel::dumped(
        || RouteNetlinkMessage::GetLink(LinkMessage::default()),
        ("asking for the links", "reading the links"),
        |answer, datagram, found: &mut Vec<KernelLink>| {
            let heard = answer.read(datagram, |message| {
                found.extend(atomos_netlink::route::link_in(&message));
            })?;
            Ok(heard != Heard::Continues)
        },
    )?;
    Ok(Network {
        links,
        neighbours: kernel::neighbours()?,
    })
}

/// A source that is there and was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unread {
    /// What it would have said.
    pub kind: Kind,
    /// Where, as the machine names it; a userdb record, which is named
    /// for its person, by its directory and its number among the
    /// directory's records instead (no person's name in a hardware
    /// record).
    pub source: String,
    /// Why not.
    pub why: String,
}

/// What was gathered.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Gathered {
    /// The identifiers, each once.
    pub identifiers: Vec<Identifier>,
    /// The sources that were not read.
    pub unread: Vec<Unread>,
}

impl Gathered {
    /// `value` of `kind`, where it identifies anything and is not known
    /// already.
    fn found(&mut self, kind: Kind, value: Value) {
        if let Some(identifier) = Identifier::new(kind, value)
            && !self.identifiers.contains(&identifier)
        {
            self.identifiers.push(identifier);
        }
    }

    /// `value` of `kind`, read from `written`; and where `written` -- a
    /// designator's `naa.`, `eui.` or `0x` taken off -- is decimal digits
    /// alone that are also whole hexadecimal bytes, those bytes too. A WWN
    /// (`5000039781234567`) or an MBR's partition table id (`00123456`)
    /// may be written in digits alone, and which reading a program meant
    /// the text cannot say: both are searched for.
    fn read(&mut self, kind: Kind, written: &str, value: Value) {
        if matches!(value, Value::Number(_))
            && let Some(bytes) = digits_as_bytes(written)
        {
            self.found(kind, Value::Bytes(bytes));
        }
        self.found(kind, value);
    }

    /// A hardware address, and where it is a MAC, the EUI-64 IPv6 makes of
    /// it, as bytes and as an interface identifier's text.
    fn hardware(&mut self, value: Value) {
        if let Value::Bytes(mac) = &value
            && let Ok(mac) = <[u8; 6]>::try_from(mac.as_slice())
        {
            let eui = eui64(mac);
            self.found(Kind::Mac, Value::Bytes(eui.to_vec()));
            self.found(Kind::Mac, Value::Text(interface_identifier(eui)));
        }
        self.found(Kind::Mac, value);
    }

    /// A saved connection's name, but where it names nothing of the
    /// machine's own: a link's name among `links` -- a profile named for
    /// the interface it binds -- or the name NetworkManager gives a wired
    /// connection by itself ([`WIRED_BY_ITSELF`] and its number).
    ///
    /// A name of fewer than [`SHORTEST`] bytes is left out too: a profile
    /// the configuration writes is named for its network's role (`lan`,
    /// `wan`, `vpn`), the same on every machine of a project, and so few
    /// bytes could not be told apart from any others.
    fn connection(&mut self, name: &str, links: &[String]) {
        let by_itself = name
            .strip_prefix(WIRED_BY_ITSELF)
            .is_some_and(|number| number.parse::<u32>().is_ok());
        let short = name.trim().len() < SHORTEST;
        if !by_itself && !short && !links.iter().any(|link| link == name) {
            self.found(Kind::Connection, text(name));
        }
    }

    /// An IPv6 address: a link-local one by its interface identifier alone
    /// -- its prefix, `fe80::/64`, is every link's --, any other but the
    /// loopback whole, with its network prefix. An interface identifier
    /// whose upper half is nought is one a person or a vendor numbered
    /// (`fe80::1`, a household router's) and is left out: no EUI-64 is (its
    /// `ff:fe` is there), a random one is by a chance of 2^-32, and its
    /// bytes, a small number's, are in every binary file.
    fn address(&mut self, address: &Ipv6Addr, link_local: bool) {
        let [_, _, _, _, _, _, _, _, interface @ ..] = address.octets();
        if link_local {
            if interface[..4] == [0; 4] {
                return;
            }
            self.found(Kind::Mac, Value::Bytes(interface.to_vec()));
            self.found(Kind::Mac, Value::Text(interface_identifier(interface)));
        } else if !address.is_loopback() {
            self.found(Kind::GlobalAddress, Value::Address(*address));
        }
    }

    /// `source` of `kind` not read, for `why`.
    fn unread(&mut self, kind: Kind, source: &str, why: String) {
        self.unread.push(Unread {
            kind,
            source: source.to_owned(),
            why,
        });
    }

    /// The names in the machine's directory `directory`, sorted; said
    /// unread for `kind` where it is there and cannot be listed, none where
    /// it is not there.
    fn names(&mut self, machine: &Machine, kind: Kind, directory: &str) -> Vec<String> {
        let listed = std::fs::read_dir(machine.path(directory)).and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
                .collect::<std::io::Result<Vec<String>>>()
        });
        let mut names = match listed {
            Ok(names) => names,
            Err(error) if absent(&error) => Vec::new(),
            Err(error) => {
                self.unread(kind, directory, atomos_error::said(&error));
                Vec::new()
            }
        };
        names.sort();
        names
    }

    /// The text of the machine's file `path`, said unread for `kind` where
    /// it is there and cannot be read; none where it is not there.
    fn text(&mut self, machine: &Machine, kind: Kind, path: &str) -> Option<String> {
        self.bytes(machine, kind, path)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    /// The bytes of the machine's file `path`, as [`Gathered::text`].
    fn bytes(&mut self, machine: &Machine, kind: Kind, path: &str) -> Option<Vec<u8>> {
        self.bytes_shown(machine, kind, path, path)
    }

    /// The bytes of the machine's file `path`, as [`Gathered::bytes`], said
    /// unread as `shown` where its path must not be said.
    fn bytes_shown(
        &mut self,
        machine: &Machine,
        kind: Kind,
        path: &str,
        shown: &str,
    ) -> Option<Vec<u8>> {
        match std::fs::read(machine.path(path)) {
            Ok(bytes) => Some(bytes),
            Err(error) if absent(&error) => None,
            Err(error) => {
                self.unread(kind, shown, atomos_error::said(&error));
                None
            }
        }
    }

    /// The text of `path` as a value of `kind` read by `valued`.
    fn file(&mut self, machine: &Machine, kind: Kind, path: &str, valued: fn(&str) -> Value) {
        if let Some(text) = self.text(machine, kind, path) {
            for line in text.lines() {
                self.read(kind, line.trim(), valued(line.trim()));
            }
        }
    }
}

/// Every identifier of `machine`.
#[must_use]
pub fn gathered(machine: &Machine) -> Gathered {
    gathered_through(machine, crate::tpm::open, network)
}

/// Every identifier of `machine`, its TPM's device opened by `open` and its
/// network asked by `asked` where the machine speaks netlink
/// ([`NETLINK`]): the kernel's resource manager and route family on a
/// machine, a test's TPM and network in a test.
pub fn gathered_through<D: Read + Write>(
    machine: &Machine,
    open: impl FnOnce(&Path) -> Result<D, std::io::Error>,
    asked: impl FnOnce() -> Result<Network, KernelError>,
) -> Gathered {
    gathered_within(machine, open, asked, ANSWER)
}

/// [`gathered_through`], the bus and the supplicant given `patience` for
/// each answer: [`ANSWER`] on a machine; a test's own bound in a test,
/// whose supplicant is a thread of the test's that a loaded test host may
/// leave unrun for longer than a machine's supplicant takes.
fn gathered_within<D: Read + Write>(
    machine: &Machine,
    open: impl FnOnce(&Path) -> Result<D, std::io::Error>,
    asked: impl FnOnce() -> Result<Network, KernelError>,
    patience: Duration,
) -> Gathered {
    let mut gathered = Gathered::default();
    firmware(machine, &mut gathered);
    smbios(machine, &mut gathered);
    addresses(machine, &mut gathered);
    if machine.path(NETLINK).exists() {
        match asked() {
            Ok(network) => neighbourhood(&network, &mut gathered),
            Err(error) => gathered.unread(Kind::Mac, ROUTE_FAMILY, atomos_error::said(&error)),
        }
    }
    disks(machine, &mut gathered);
    gathered.file(machine, Kind::MachineId, "/etc/machine-id", identifier);
    gathered.file(
        machine,
        Kind::BootId,
        "/proc/sys/kernel/random/boot_id",
        identifier,
    );
    keys(machine, &mut gathered, open);
    names(machine, &mut gathered);
    people(machine, &mut gathered);
    wifi(machine, &mut gathered, patience);
    connections(machine, &mut gathered);
    devices(machine, &mut gathered);
    processors(machine, &mut gathered);
    gathered
}

/// Whether `error` says a file is not there: none of its name, or a path
/// through a file -- `/sys/class/drm/version/edid`, the class listing a
/// file beside its devices.
fn absent(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// `text` as the value it is: a UUID, hexadecimal bytes apart by colons,
/// dashes, dots or spaces or not at all, a decimal number, or text.
#[must_use]
pub fn identifier(text: &str) -> Value {
    let text = text.trim();
    let digits: String = text
        .chars()
        .filter(|character| !matches!(character, ':' | '-' | '.' | ' '))
        .collect();
    if let Ok(bytes) = atomos_hexadecimal::decode_either_case::<Vec<u8>>(&digits)
        && !digits.is_empty()
    {
        let uuid_shaped = text.len() == 36 && text.matches('-').count() == 4;
        return match <[u8; 16]>::try_from(bytes.as_slice()) {
            Ok(uuid) if uuid_shaped || text.len() == 32 => Value::Uuid(uuid),
            _ if text.bytes().all(|byte| byte.is_ascii_digit()) => {
                text.parse().map_or(Value::Bytes(bytes), Value::Number)
            }
            _ => Value::Bytes(bytes),
        };
    }
    if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) {
        return text
            .parse()
            .map_or_else(|_| Value::Text(text.to_owned()), Value::Number);
    }
    Value::Text(text.to_owned())
}

/// What a disk's designator may begin with before its hexadecimal.
const DESIGNATED: [&str; 3] = ["naa.", "eui.", "0x"];

/// The bytes a number's text `written` holds, after a designator's
/// prefix, where its digits are also whole hexadecimal bytes, and are as
/// many as a number that identifies something has
/// ([`super::privacy::SHORTEST_DIGITS`]): fewer, and the text is no
/// identifier read either way, as a number below 2^24 is none.
fn digits_as_bytes(written: &str) -> Option<Vec<u8>> {
    let bare = DESIGNATED
        .iter()
        .find_map(|prefix| written.trim().strip_prefix(prefix))
        .unwrap_or_else(|| written.trim());
    atomos_hexadecimal::decode_either_case::<Vec<u8>>(bare)
        .ok()
        .filter(|_| bare.len() >= super::privacy::SHORTEST_DIGITS)
}

/// A text that is a serial or a name, whatever its characters.
fn text(text: &str) -> Value {
    Value::Text(text.trim().to_owned())
}

/// The firmware's serials and UUID.
fn firmware(machine: &Machine, gathered: &mut Gathered) {
    for name in [
        "product_serial",
        "board_serial",
        "chassis_serial",
        "board_asset_tag",
        "chassis_asset_tag",
    ] {
        gathered.file(
            machine,
            Kind::DmiSerial,
            &format!("/sys/class/dmi/id/{name}"),
            text,
        );
    }
    gathered.file(
        machine,
        Kind::ProductUuid,
        "/sys/class/dmi/id/product_uuid",
        identifier,
    );
}

/// Each network interface's and radio's hardware address, a Bluetooth
/// adapter's, the IPv6 interface identifier made of each, and the global
/// IPv6 addresses.
fn addresses(machine: &Machine, gathered: &mut Gathered) {
    let mut sources: Vec<String> = gathered
        .names(machine, Kind::Mac, "/sys/class/net")
        .into_iter()
        .map(|name| format!("/sys/class/net/{name}/address"))
        .collect();
    for radio in gathered.names(machine, Kind::Mac, "/sys/class/ieee80211") {
        sources.push(format!("/sys/class/ieee80211/{radio}/macaddress"));
        sources.push(format!("/sys/class/ieee80211/{radio}/addresses"));
    }
    for adapter in gathered.names(machine, Kind::Mac, "/sys/class/bluetooth") {
        if adapter.contains(':') {
            continue;
        }
        let source = format!("/sys/kernel/debug/bluetooth/{adapter}/identity");
        if !machine.path(&source).exists() {
            gathered.unread(
                Kind::Mac,
                &source,
                "the adapter is there and debugfs does not say its address".to_owned(),
            );
        }
        sources.push(source);
    }
    for source in sources {
        let Some(text) = gathered.text(machine, Kind::Mac, &source) else {
            continue;
        };
        for line in text.lines() {
            let Some(word) = line.split_whitespace().next() else {
                continue;
            };
            gathered.hardware(identifier(word));
        }
    }
    // The machine's own addresses: each global one whole, and the interface
    // identifier of each link-local one (scope 0x20), which stable privacy
    // addressing (RFC 7217) makes of a secret rather than of the MAC.
    if let Some(text) = gathered.text(machine, Kind::GlobalAddress, "/proc/net/if_inet6") {
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if let [address, _, _, scope @ ("00" | "20"), ..] = fields.as_slice()
                && let Ok(octets) = atomos_hexadecimal::decode_either_case::<[u8; 16]>(address)
            {
                gathered.address(&Ipv6Addr::from(octets), *scope == "20");
            }
        }
    }
}

/// What the kernel's route family says that tells the machine apart: each
/// link's permanent hardware address, and each neighbour's hardware
/// address and IPv6 address -- an IPv4 neighbour's address is one of a
/// household's private network's, every household's alike.
fn neighbourhood(network: &Network, gathered: &mut Gathered) {
    for link in &network.links {
        if let Some(permanent) = &link.permanent_address {
            gathered.hardware(Value::Bytes(permanent.clone()));
        }
    }
    // A multicast group's entry is every machine's: its address and the
    // hardware address made of it (`33:33:...`) name nobody.
    for neighbour in &network.neighbours {
        if neighbour.address.is_multicast() {
            continue;
        }
        if let Some(hardware) = &neighbour.link_layer {
            gathered.hardware(Value::Bytes(hardware.clone()));
        }
        if let IpAddr::V6(address) = neighbour.address {
            gathered.address(&address, link_local(&address));
        }
    }
}

/// Whether `address` is link-local, `fe80::/10`.
const fn link_local(address: &Ipv6Addr) -> bool {
    address.segments()[0] & 0xffc0 == 0xfe80
}

/// The serial numbers and asset tags of the firmware's SMBIOS table
/// ([`SMBIOS_SERIALS`]), beyond the four the kernel shows in
/// `/sys/class/dmi/id`: those of the processors, the memory modules, the
/// batteries and the power supplies, which a raw table holds and a
/// capture of it would carry; and the system's UUID (7.2, offset 8), which
/// the kernel shows as `product_uuid` too.
///
/// A string a field points past -- dmidecode's `<BAD INDEX>` -- is no
/// string, and a serial of fewer than [`SHORTEST`] bytes (`0`) is a
/// firmware's filler: neither has bytes to search for, and neither refuses
/// the check.
fn smbios(machine: &Machine, gathered: &mut Gathered) {
    let Some(table) = gathered.bytes(machine, Kind::DmiSerial, SMBIOS_TABLE) else {
        return;
    };
    match atomos_hardware::smbios::structures(&table) {
        Ok(structures) => {
            for structure in &structures {
                for (kind, at) in SMBIOS_SERIALS {
                    if structure.kind != kind {
                        continue;
                    }
                    if let Ok(Some(serial)) = structure.string(at)
                        && serial.trim_ascii().len() >= SHORTEST
                    {
                        gathered.found(Kind::DmiSerial, text(&String::from_utf8_lossy(serial)));
                    }
                }
                if structure.kind == SYSTEM
                    && let Some(uuid) = structure.formatted.get(SYSTEM_UUID..SYSTEM_UUID + 16)
                    && let Ok(uuid) = <[u8; 16]>::try_from(uuid)
                {
                    gathered.found(Kind::ProductUuid, Value::Uuid(privacy::guid(&uuid)));
                }
            }
        }
        Err(error) => gathered.unread(Kind::DmiSerial, SMBIOS_TABLE, atomos_error::said(&error)),
    }
}

/// Each processor's protected inventory number, where the kernel reads it
/// (`topology/ppin`, root's alone, `0x` and hexadecimal): one number a
/// package, the same for each of its processors.
fn processors(machine: &Machine, gathered: &mut Gathered) {
    for processor in gathered.names(machine, Kind::Ppin, PROCESSORS) {
        let numbered = processor.strip_prefix("cpu").is_some_and(|number| {
            !number.is_empty() && number.bytes().all(|digit| digit.is_ascii_digit())
        });
        if !numbered {
            continue;
        }
        let path = format!("{PROCESSORS}/{processor}/topology/ppin");
        let Some(written) = gathered.text(machine, Kind::Ppin, &path) else {
            continue;
        };
        let written = written.trim();
        match written
            .strip_prefix("0x")
            .and_then(|digits| u64::from_str_radix(digits, 16).ok())
        {
            Some(number) => gathered.found(Kind::Ppin, Value::Number(number)),
            None => gathered.unread(
                Kind::Ppin,
                &path,
                "it holds no number written as the kernel writes one, 0x and hexadecimal"
                    .to_owned(),
            ),
        }
    }
}

/// Every connection NetworkManager is given ([`CONNECTIONS`]): its name
/// and UUID, its Wi-Fi network's name and the access points it has seen,
/// and the hardware addresses it binds or clones. A profile's file is
/// often named for its connection, so one not read is said by its number
/// among its directory's files, as a userdb record is.
fn connections(machine: &Machine, gathered: &mut Gathered) {
    let links = gathered.names(machine, Kind::Mac, "/sys/class/net");
    for directory in CONNECTIONS {
        let files = gathered.names(machine, Kind::Connection, directory);
        let count = files.len();
        for (number, file) in files.iter().enumerate() {
            let path = format!("{directory}/{file}");
            let shown = format!("{directory}, connection {} of {count}", number + 1);
            let stem = file.strip_suffix(".nmconnection").unwrap_or(file);
            gathered.connection(stem, &links);
            let Some(bytes) = gathered.bytes_shown(machine, Kind::Connection, &path, &shown) else {
                continue;
            };
            match atomos_desktop_entry::keyfile::read(&String::from_utf8_lossy(&bytes)) {
                Ok(profile) => profile_identifiers(&profile, gathered, &shown, &links),
                Err(error) => gathered.unread(Kind::Connection, &shown, atomos_error::said(&error)),
            }
        }
    }
}

/// What one connection `profile` holds that identifies a network or the
/// machine; a value its reader refuses is said unread as `shown`.
fn profile_identifiers(
    profile: &atomos_desktop_entry::keyfile::KeyFile,
    gathered: &mut Gathered,
    shown: &str,
    links: &[String],
) {
    let mut value = |group: &str, key: &str| match profile.string(group, key) {
        Ok(value) => value,
        Err(error) => {
            gathered.unread(Kind::Connection, shown, atomos_error::said(&error));
            None
        }
    };
    let name = value("connection", "id");
    let uuid = value("connection", "uuid");
    let ssid = value("wifi", "ssid");
    let seen = value("wifi", "seen-bssids");
    let addresses: Vec<String> = PROFILE_ADDRESSES
        .iter()
        .filter_map(|(group, key)| value(group, key))
        .collect();
    if let Some(name) = name {
        gathered.connection(&name, links);
    }
    if let Some(uuid) = uuid {
        gathered.found(Kind::Connection, identifier(&uuid));
    }
    if let Some(ssid) = ssid {
        gathered.found(Kind::Ssid, profile_ssid(&ssid));
    }
    // An address's keyword -- `random`, `stable`, `permanent` -- is
    // NetworkManager's, the same everywhere: only bytes are an address.
    for bssid in seen.iter().flat_map(|seen| seen.split(';')) {
        if let bytes @ Value::Bytes(_) = identifier(bssid) {
            gathered.found(Kind::Bssid, bytes);
        }
    }
    for address in addresses {
        if let bytes @ Value::Bytes(_) = identifier(&address) {
            gathered.hardware(bytes);
        }
    }
}

/// The name NetworkManager gives a wired connection it makes by itself,
/// before its number: the same on every machine, so no identifier.
pub const WIRED_BY_ITSELF: &str = "Wired connection ";

/// A Wi-Fi network's name as a connection profile holds it, `written` as
/// its string reads: its bytes where it is a list of them -- `78;121;61;`,
/// NetworkManager's form for a name that is no text --, else its text.
fn profile_ssid(written: &str) -> Value {
    let listed: Option<Vec<u8>> = written.strip_suffix(';').and_then(|list| {
        list.split(';')
            .map(|byte| byte.trim().parse().ok())
            .collect()
    });
    listed.map_or_else(|| text(written), |bytes| network_name(&bytes))
}

/// The EUI-64 of a MAC, as IPv6's SLAAC makes an interface identifier of
/// it (RFC 4291 appendix A): `ff:fe` in its middle, the universal bit
/// flipped.
#[must_use]
pub fn eui64(mac: [u8; 6]) -> [u8; 8] {
    [
        mac[0] ^ 0x02,
        mac[1],
        mac[2],
        0xff,
        0xfe,
        mac[3],
        mac[4],
        mac[5],
    ]
}

/// An interface identifier as an IPv6 address's text writes it: four
/// groups of up to four hexadecimal digits, their leading noughts left out.
#[must_use]
pub fn interface_identifier(eui: [u8; 8]) -> String {
    eui.as_chunks::<2>()
        .0
        .iter()
        .map(|pair| format!("{:x}", u16::from_be_bytes(*pair)))
        .collect::<Vec<_>>()
        .join(":")
}

/// What identifies a disk, a partition and a file system.
fn disks(machine: &Machine, gathered: &mut Gathered) {
    for device in gathered.names(machine, Kind::DiskSerial, "/sys/class/block") {
        let at = format!("/sys/class/block/{device}");
        gathered.file(
            machine,
            Kind::DiskSerial,
            &format!("{at}/device/serial"),
            text,
        );
        for name in ["device/wwid", "wwid", "eui", "nguid"] {
            gathered.file(machine, Kind::Wwn, &format!("{at}/{name}"), designator);
        }
        gathered.file(
            machine,
            Kind::PartitionUuid,
            &format!("{at}/uuid"),
            identifier,
        );
        if let Some(page) =
            gathered.bytes(machine, Kind::DiskSerial, &format!("{at}/device/vpd_pg80"))
            && let Some(length) = page.get(3)
            && let Some(serial) = page.get(4..4 + usize::from(*length))
        {
            gathered.found(Kind::DiskSerial, text(&String::from_utf8_lossy(serial)));
        }
    }
    for controller in gathered.names(machine, Kind::DiskSerial, "/sys/class/nvme") {
        gathered.file(
            machine,
            Kind::DiskSerial,
            &format!("/sys/class/nvme/{controller}/serial"),
            text,
        );
    }
    for entry in gathered.names(machine, Kind::DiskSerial, "/run/udev/data") {
        if !entry.starts_with('b') {
            continue;
        }
        let path = format!("/run/udev/data/{entry}");
        let Some(database) = gathered.text(machine, Kind::DiskSerial, &path) else {
            continue;
        };
        for (key, value) in properties(&database) {
            let kind = match key {
                "ID_SERIAL_SHORT" => Kind::DiskSerial,
                "ID_WWN" | "ID_WWN_WITH_EXTENSION" => Kind::Wwn,
                "ID_PART_TABLE_UUID" | "ID_PART_ENTRY_UUID" => Kind::PartitionUuid,
                "ID_FS_UUID" | "ID_FS_UUID_SUB" => Kind::FilesystemUuid,
                _ => continue,
            };
            gathered.read(kind, value, value_of(kind, value));
        }
    }
    for (directory, kind) in [
        ("/dev/disk/by-partuuid", Kind::PartitionUuid),
        ("/dev/disk/by-uuid", Kind::FilesystemUuid),
    ] {
        for name in gathered.names(machine, kind, directory) {
            gathered.read(kind, &name, identifier(&name));
        }
    }
}

/// The properties of a device in udev's database, `E:KEY=VALUE` a line.
#[must_use]
pub fn properties(database: &str) -> Vec<(&str, &str)> {
    database
        .lines()
        .filter_map(|line| line.strip_prefix("E:")?.split_once('='))
        .collect()
}

/// `value` of udev's as an identifier of `kind`: a WWN's `0x` taken off, a
/// serial as text.
fn value_of(kind: Kind, value: &str) -> Value {
    match kind {
        Kind::DiskSerial => text(value),
        Kind::Wwn => designator(value),
        _ => identifier(value),
    }
}

/// A disk's designator, `naa.`, `eui.`, `0x` or none before its
/// hexadecimal, or text -- a `t10.` vendor's designator, which holds the
/// serial.
fn designator(value: &str) -> Value {
    let bare = DESIGNATED
        .iter()
        .find_map(|prefix| value.strip_prefix(prefix))
        .unwrap_or(value);
    match identifier(bare) {
        Value::Text(_) => text(value),
        other => other,
    }
}

/// The TPM's endorsement keys and storage root key.
fn keys<D: Read + Write>(
    machine: &Machine,
    gathered: &mut Gathered,
    open: impl FnOnce(&Path) -> Result<D, std::io::Error>,
) {
    let version_two = gathered
        .names(machine, Kind::EndorsementKey, "/sys/class/tpm")
        .iter()
        .any(|tpm| {
            machine
                .text(&format!("/sys/class/tpm/{tpm}/tpm_version_major"))
                .is_ok_and(|major| major.trim() == "2")
        });
    if version_two {
        let made = open(&machine.path(DEVICE))
            .map_err(TpmError::Reached)
            .and_then(|mut device| identity::endorsement_keys(&mut device));
        match made {
            Ok(made) => {
                for key in made {
                    gathered.found(Kind::EndorsementKey, Value::Key(key));
                }
            }
            Err(error) => {
                gathered.unread(Kind::EndorsementKey, DEVICE, atomos_error::said(&error));
            }
        }
    }
    if let Some(public) = gathered.bytes(machine, Kind::EndorsementKey, STORAGE_ROOT_KEY) {
        match identity::read(&public) {
            Ok(key) => gathered.found(Kind::EndorsementKey, Value::Key(key)),
            Err(error) => gathered.unread(
                Kind::EndorsementKey,
                STORAGE_ROOT_KEY,
                atomos_error::said(&error),
            ),
        }
    }
}

/// The machine's host names: the kernel's, the static and the pretty one,
/// and the first label of each that has a domain.
fn names(machine: &Machine, gathered: &mut Gathered) {
    let mut found = Vec::new();
    for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Some(name) = gathered.text(machine, Kind::HostName, path) {
            found.extend(name.lines().next().map(str::to_owned));
        }
    }
    if let Some(information) = gathered.text(machine, Kind::HostName, "/etc/machine-info") {
        found.extend(information.lines().filter_map(|line| {
            let pretty = line.strip_prefix("PRETTY_HOSTNAME=")?;
            Some(pretty.trim_matches('"').to_owned())
        }));
    }
    for name in found {
        if let Some((label, _)) = name.split_once('.') {
            gathered.found(Kind::HostName, text(label));
        }
        gathered.found(Kind::HostName, text(&name));
    }
}

/// The machine's people: each one's user name, real name and the words of
/// it, from the password file, userdb's records and `/home`.
fn people(machine: &Machine, gathered: &mut Gathered) {
    let mut found: Vec<String> = Vec::new();
    if let Some(passwords) = gathered.text(machine, Kind::UserName, "/etc/passwd") {
        for line in passwords.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if let [name, _, uid, _, comment, ..] = fields.as_slice()
                && uid
                    .parse::<u32>()
                    .is_ok_and(|uid| atomos_accounts::person::Rule::Systemd.counts(uid))
            {
                found.push((*name).to_owned());
                found.extend(comment.split(',').next().map(str::to_owned));
            }
        }
    }
    for directory in ["/etc/userdb", "/run/userdb", "/usr/lib/userdb"] {
        let records: Vec<String> = gathered
            .names(machine, Kind::UserName, directory)
            .into_iter()
            .filter(|name| {
                std::path::Path::new(name)
                    .extension()
                    .is_some_and(|ending| ending == "user")
            })
            .collect();
        let count = records.len();
        for (number, name) in records.iter().enumerate() {
            let path = format!("{directory}/{name}");
            // A record's file is named for its person: one not read is said
            // by its number among the directory's records, and how many
            // there are, never by its name.
            let shown = format!("{directory}, user record {} of {count}", number + 1);
            let Some(record) = gathered
                .bytes_shown(machine, Kind::UserName, &path, &shown)
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            else {
                continue;
            };
            match atomos_json::from_str::<atomos_json::Value>(&record) {
                Ok(record) => {
                    let person = record["uid"]
                        .as_u64()
                        .and_then(|uid| u32::try_from(uid).ok())
                        .is_some_and(|uid| atomos_accounts::person::Rule::Systemd.counts(uid));
                    if person {
                        for field in ["userName", "realName"] {
                            found.extend(record[field].as_str().map(str::to_owned));
                        }
                    }
                }
                Err(error) => gathered.unread(Kind::UserName, &shown, atomos_error::said(&error)),
            }
        }
    }
    found.extend(gathered.names(machine, Kind::UserName, "/home"));
    for name in found {
        let words: Vec<&str> = name.split_whitespace().collect();
        if words.len() > 1 {
            for word in words {
                if word.len() >= super::privacy::SHORTEST {
                    gathered.found(Kind::UserName, text(word));
                }
            }
        }
        gathered.found(Kind::UserName, text(&name));
    }
}

/// Every Wi-Fi network's name and access point's address
/// `wpa_supplicant` knows: its configured networks, and what its scans
/// found, neighbours' among them.
fn wifi(machine: &Machine, gathered: &mut Gathered, patience: Duration) {
    let interfaces: Vec<String> = gathered
        .names(machine, Kind::Mac, "/sys/class/net")
        .into_iter()
        .filter(|name| {
            machine
                .path(&format!("/sys/class/net/{name}/wireless"))
                .is_dir()
        })
        .collect();
    if interfaces.is_empty() || !machine.path(BUS).exists() {
        return;
    }
    let address = Address::of_socket(&machine.path(BUS)).to_string();
    let asked = Connection::open(&address, patience).and_then(|mut bus| {
        let mut found = Vec::new();
        for interface in &interfaces {
            found.extend(supplicant(&mut bus, interface, patience)?);
        }
        Ok(found)
    });
    match asked {
        Ok(found) => {
            for (kind, value) in found {
                gathered.found(kind, value);
            }
        }
        Err(connection::Error::Refused { name, .. })
            if NOBODY.iter().any(|nobody| nobody.word() == name) => {}
        Err(error) => gathered.unread(Kind::Ssid, BUS, atomos_error::said(&error)),
    }
}

/// What the supplicant on `bus` knows of `interface`: its networks' names
/// and the names and addresses of the access points its scans found; none
/// where it does not know the interface. Each answer is waited for
/// `patience`.
fn supplicant(
    bus: &mut Connection,
    interface: &str,
    patience: Duration,
) -> Result<Vec<(Kind, Value)>, connection::Error> {
    let get = Message::method_call(SUPPLICANT_PATH, "GetInterface")
        .and_then(|get| get.with_interface(SUPPLICANT))
        .and_then(|get| get.with_destination(SUPPLICANT.word()))
        .and_then(|get| get.with_body(vec![interface.into()]))?;
    let path = match bus.call(&get, patience) {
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
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    let mut found = Vec::new();
    let supplicant = SUPPLICANT.word();
    for bss in paths(&bus.property(supplicant, &path, SUPPLICANT_INTERFACE, "BSSs", patience)?) {
        let ssid = bus.property(supplicant, &bss, SUPPLICANT_BSS, "SSID", patience)?;
        found.push((Kind::Ssid, network_name(&bytes_of(&ssid, "SSID")?)));
        let bssid = bus.property(supplicant, &bss, SUPPLICANT_BSS, "BSSID", patience)?;
        found.push((Kind::Bssid, Value::Bytes(bytes_of(&bssid, "BSSID")?)));
    }
    for network in paths(&bus.property(
        supplicant,
        &path,
        SUPPLICANT_INTERFACE,
        "Networks",
        patience,
    )?) {
        let properties = bus.property(
            supplicant,
            &network,
            SUPPLICANT_NETWORK,
            "Properties",
            patience,
        )?;
        let items = properties.array().map_or(&[][..], |array| array.items());
        for item in items {
            if let Some((key, value)) = item.pair()
                && key.string() == Some("ssid")
                && let Some(ssid) = value.variant().and_then(BusValue::string)
            {
                found.push((Kind::Ssid, configured_name(ssid)));
            }
        }
    }
    Ok(found)
}

/// The object paths of an `ao`.
pub(super) fn paths(value: &BusValue) -> Vec<String> {
    value.array().map_or_else(Vec::new, |array| {
        array
            .items()
            .iter()
            .filter_map(BusValue::string_or_path)
            .map(str::to_owned)
            .collect()
    })
}

/// The bytes of the `ay` the property `property` answered with.
///
/// # Errors
///
/// [`connection::Error::Unexpected`] where it is anything else: what the
/// check would look for is not known.
pub(super) fn bytes_of(
    value: &BusValue,
    property: &'static str,
) -> Result<Vec<u8>, connection::Error> {
    value
        .array()
        .and_then(|array| {
            array
                .items()
                .iter()
                .map(|item| match item {
                    BusValue::Byte(byte) => Some(*byte),
                    _ => None,
                })
                .collect()
        })
        .ok_or(connection::Error::Unexpected { method: property })
}

/// A network's name as a scan found it: its text where it is UTF-8, its
/// bytes where it is not.
fn network_name(ssid: &[u8]) -> Value {
    std::str::from_utf8(ssid).map_or_else(|_| Value::Bytes(ssid.to_vec()), text)
}

/// A configured network's name as the supplicant writes it: quoted text,
/// or its bytes in hexadecimal.
fn configured_name(ssid: &str) -> Value {
    ssid.strip_prefix('"')
        .and_then(|quoted| quoted.strip_suffix('"'))
        .map_or_else(
            || {
                atomos_hexadecimal::decode_either_case::<Vec<u8>>(ssid)
                    .map_or_else(|_| text(ssid), |bytes| network_name(&bytes))
            },
            text,
        )
}

/// What identifies a battery, a USB device, a display and an input device.
fn devices(machine: &Machine, gathered: &mut Gathered) {
    for supply in gathered.names(machine, Kind::BatterySerial, "/sys/class/power_supply") {
        gathered.file(
            machine,
            Kind::BatterySerial,
            &format!("/sys/class/power_supply/{supply}/serial_number"),
            text,
        );
    }
    // A root hub (`usb1`) is the kernel's: its serial is its controller's
    // PCI address (`0000:00:14.0`), the same on every machine of a model,
    // and an input device's `phys` begins with it.
    for device in gathered
        .names(machine, Kind::UsbSerial, "/sys/bus/usb/devices")
        .into_iter()
        .filter(|device| !device.starts_with("usb"))
    {
        gathered.file(
            machine,
            Kind::UsbSerial,
            &format!("/sys/bus/usb/devices/{device}/serial"),
            text,
        );
    }
    for connector in gathered.names(machine, Kind::DisplaySerial, "/sys/class/drm") {
        let path = format!("/sys/class/drm/{connector}/edid");
        let Some(bytes) = gathered.bytes(machine, Kind::DisplaySerial, &path) else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        match edid::read(&bytes) {
            Ok(edid) => {
                if let Some(serial) = edid.serial() {
                    gathered.found(Kind::DisplaySerial, Value::Number(serial.into()));
                }
                for serial in edid.serial_texts() {
                    gathered.found(Kind::DisplaySerial, text(&serial));
                }
            }
            Err(error) => gathered.unread(Kind::DisplaySerial, &path, atomos_error::said(&error)),
        }
    }
    for device in gathered.names(machine, Kind::InputUniq, "/sys/class/input") {
        gathered.file(
            machine,
            Kind::InputUniq,
            &format!("/sys/class/input/{device}/uniq"),
            identifier,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;
    use std::time::Duration;

    use atomos_attestation::endorsement::Template;
    use atomos_dbus::connection::Connection;
    use atomos_dbus::message::{Kind as MessageKind, Message};
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::specified::FAILED;
    use atomos_dbus::value::{Array, Value as BusValue};
    use atomos_namespace::{ReverseDomainName, Standard};
    use atomos_testkit::bus::Bus;
    use atomos_testkit::timeout::Timeout;

    use super::{
        BUS, SUPPLICANT, eui64, gathered, gathered_within, identifier, interface_identifier,
        properties,
    };
    use crate::capture::privacy::{Check, Identifier, Kind, Value};
    use crate::machine::Machine;
    use crate::tpm::identity::STORAGE_ROOT_KEY;
    use crate::tpm::identity::tests::{Scripted, created_primary, response};

    /// How long the test's supplicant waits for a question, and the
    /// harness for each of its answers.
    const PATIENCE: Duration = Timeout::Answer.duration();

    /// A machine under a test's directory with `files` laid out.
    fn laid_out(directory: &std::path::Path, files: &[(&str, &[u8])]) -> Machine {
        let machine = Machine::under(directory);
        for (path, bytes) in files {
            let at = machine.path(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("laid out");
            std::fs::write(at, bytes).expect("written");
        }
        machine
    }

    #[test]
    fn a_directory_that_is_there_and_cannot_be_listed_is_said_unread() {
        // A link to itself: the kernel refuses to list it (ELOOP), for
        // root as for anyone; a class that is not there is none.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/sys/class")).expect("laid out");
        std::os::unix::fs::symlink("input", machine.path("/sys/class/input")).expect("linked");
        let found = gathered(&machine);
        assert_eq!(found.unread.len(), 1, "{:?}", found.unread);
        assert_eq!(found.unread[0].kind, Kind::InputUniq);
        assert_eq!(found.unread[0].source, "/sys/class/input");
    }

    /// A network that never answers: a test's machine speaks no netlink
    /// ([`super::NETLINK`]) and is never asked it, and a gathering that
    /// asked would say its source unread.
    fn unasked() -> Result<super::Network, super::KernelError> {
        Err(super::KernelError::Unended)
    }

    /// A link the kernel says, named `name`, with the permanent address
    /// `permanent` where it has one.
    fn link(name: &str, permanent: Option<&[u8]>) -> atomos_netlink::route::KernelLink {
        use atomos_netlink::route::link_attribute;
        let mut writer = atomos_netlink::attributes::Writer::new();
        writer.string(link_attribute::NAME, name);
        if let Some(permanent) = permanent {
            writer.put(link_attribute::PERMANENT_ADDRESS, permanent);
        }
        let message = atomos_netlink::route::LinkMessage {
            attributes: writer.bytes().expect("short").into_vec(),
            ..atomos_netlink::route::LinkMessage::default()
        };
        atomos_netlink::route::link(&message).expect("a link")
    }

    /// A neighbour at `address`, with the hardware address `hardware`
    /// where it is resolved.
    fn neighbour(
        address: &str,
        hardware: Option<Vec<u8>>,
    ) -> atomos_netlink::route::KernelNeighbour {
        atomos_netlink::route::KernelNeighbour {
            link: 2,
            address: address.parse().expect("an address"),
            link_layer: hardware,
            state: atomos_netlink::route::NeighbourState::Reachable,
        }
    }

    #[test]
    fn each_link_s_permanent_address_and_each_neighbour_are_gathered_where_the_machine_speaks_netlink()
     {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                (super::NETLINK, b"sk Eth Pid Groups\n"),
                ("/sys/class/net/wlp0s20f3/address", b"02:11:22:33:44:55\n"),
            ],
        );
        let network = super::Network {
            links: vec![
                link("lo", None),
                // A radio whose address is randomised: its own stays its
                // permanent address.
                link("wlp0s20f3", Some(&[0x3c, 0x52, 0x82, 0x0a, 0xbc, 0xde])),
            ],
            neighbours: vec![
                neighbour(
                    "192.168.1.1",
                    Some(vec![0x44, 0x4e, 0x6d, 0xaa, 0xbb, 0xcc]),
                ),
                neighbour("192.168.1.7", None),
                neighbour(
                    "2a02:8070:a28e:4f00::1",
                    Some(vec![0x44, 0x4e, 0x6d, 0xaa, 0xbb, 0xcc]),
                ),
                neighbour(
                    "fe80::1c2d:3e4f:5061:7283",
                    Some(vec![0x52, 0x54, 0, 0x12, 0x34, 0x56]),
                ),
                neighbour("ff02::1", Some(vec![0x33, 0x33, 0, 0, 0, 1])),
                // A router numbered by hand: its interface identifier, a
                // small number's bytes, names nothing.
                neighbour("fe80::1", None),
            ],
        };
        let found = gathered_within(&machine, crate::tpm::open, || Ok(network), PATIENCE);
        assert_eq!(found.unread, Vec::new());
        let has_value = |kind: Kind, value: Value| {
            found
                .identifiers
                .contains(&Identifier::new(kind, value).expect("an identifier"))
        };
        for mac in [
            "3c:52:82:0a:bc:de",
            "02:11:22:33:44:55",
            "44:4e:6d:aa:bb:cc",
            "52:54:00:12:34:56",
        ] {
            assert!(has_value(Kind::Mac, identifier(mac)), "{mac}");
        }
        // The permanent address's EUI-64, which a link-local address made
        // before the randomisation holds.
        assert!(has_value(
            Kind::Mac,
            Value::Text("3e52:82ff:fe0a:bcde".to_owned())
        ));
        assert!(has_value(
            Kind::GlobalAddress,
            Value::Address("2a02:8070:a28e:4f00::1".parse().expect("an address"))
        ));
        assert!(has_value(
            Kind::Mac,
            Value::Text("1c2d:3e4f:5061:7283".to_owned())
        ));
        // A multicast group is every machine's, and no IPv4 address is
        // gathered: a household's private network is every household's.
        assert!(!found.identifiers.iter().any(|identifier| matches!(
            identifier.value(),
            Value::Address(address) if address.is_multicast()
        ) || identifier.value()
            == &Value::Bytes(vec![0x33, 0x33, 0, 0, 0, 1])));
        assert!(!found.identifiers.iter().any(|identifier| matches!(
            identifier.value(),
            Value::Bytes(bytes) if bytes.len() == 8 && bytes[..4] == [0; 4]
        )));
        // The breakers: a neighbour's address, as `ip neigh` writes it, and
        // a radio's permanent address, as `ip link` does.
        let check = Check::of(&found.identifiers).expect("searchable");
        assert_eq!(
            check
                .found(b"fe80::1c2d:3e4f:5061:7283 dev wlp0s20f3 lladdr 00:00:00:00:00:01")
                .map(|finding| finding.kind),
            Some(Kind::Mac)
        );
        assert_eq!(
            check
                .found(b"link/ether 02:00:00:00:00:01 permaddr 3c:52:82:0a:bc:de")
                .map(|finding| finding.kind),
            Some(Kind::Mac)
        );
        assert_eq!(check.found(b"lladdr fe80::1 router"), None);
        // The route family refusing: nothing is known of the network, and
        // the capture is invalid.
        let found = gathered_within(
            &machine,
            crate::tpm::open,
            || Err(super::KernelError::Unended),
            PATIENCE,
        );
        assert_eq!(found.unread.len(), 1, "{:?}", found.unread);
        assert_eq!(found.unread[0].kind, Kind::Mac);
        assert_eq!(found.unread[0].source, super::ROUTE_FAMILY);
        assert_eq!(
            found.unread[0].why,
            "the kernel's answer to a dump stopped before its end"
        );
    }

    #[test]
    fn the_kernel_s_route_family_says_the_links_and_neighbours_of_the_machine_the_test_runs_on() {
        // Dumping either table is every process's: the loopback is in the
        // namespace of any process.
        let network = super::network().expect("the route family answers");
        assert!(
            network.links.iter().any(|link| link.name == "lo"),
            "{:?}",
            network.links
        );
    }

    /// A structure of a test's SMBIOS table: its type, its formatted area
    /// after its header, its strings.
    type Laid<'a> = (u8, &'a [u8], &'a [&'a [u8]]);

    /// A table of SMBIOS structures.
    fn smbios_table(structures: &[Laid<'_>]) -> Vec<u8> {
        let mut table = Vec::new();
        for (kind, formatted, strings) in structures {
            table.extend([
                *kind,
                u8::try_from(4 + formatted.len()).expect("short"),
                0,
                0,
            ]);
            table.extend(*formatted);
            for text in *strings {
                table.extend(*text);
                table.push(0);
            }
            if strings.is_empty() {
                table.push(0);
            }
            table.push(0);
        }
        table
    }

    #[test]
    fn every_serial_and_asset_tag_of_the_smbios_table_is_gathered() {
        let directory = tempfile::tempdir().expect("a directory");
        // A processor's serial and asset tag at 0x20 and 0x21, a memory
        // module's at 0x18 and 0x19, a battery's at 0x07, the system's UUID
        // at 0x08; a vendor's structure and the system's product name are
        // no serial, nor a placeholder, a filler all of one character, a
        // serial too short to search for, or a string the structure lacks.
        let mut system = vec![1_u8, 2, 0, 0];
        system.extend([
            0x44, 0x45, 0x4c, 0x4c, 0x42, 0x00, 0x10, 0x35, 0x80, 0x51, 0xb4, 0xc0, 0x4f, 0x4e,
            0x31, 0x32,
        ]);
        let mut processor = vec![0_u8; 0x1e];
        processor[0x1c] = 1;
        processor[0x1d] = 2;
        let mut module = vec![0_u8; 0x16];
        module[0x14] = 1;
        module[0x15] = 2;
        let mut soldered = module.clone();
        soldered[0x15] = 9;
        let table = smbios_table(&[
            (1, &system, &[b"HP", b"EliteBook 650"]),
            (
                4,
                &processor,
                &[b"PSN-0042-ABCD", b"To Be Filled By O.E.M."],
            ),
            (17, &module, &[b"8A1B2C3D", b"9876543210"]),
            (17, &soldered, &[b"00000000"]),
            (22, &[0, 0, 0, 1], &[b"BAT-7788-XY"]),
            (39, &[0, 0, 0, 0, 1], &[b"0"]),
            (0xdd, &[1], &[b"a vendor's own"]),
            (127, &[], &[]),
        ]);
        let machine = laid_out(directory.path(), &[(super::SMBIOS_TABLE, &table)]);
        for serial in ["PSN-0042-ABCD", "8A1B2C3D", "BAT-7788-XY"] {
            assert!(
                has(&machine, Kind::DmiSerial, Value::Text(serial.to_owned())),
                "{serial}"
            );
        }
        let uuid: [u8; 16] =
            atomos_hexadecimal::decode_either_case("4c4c4544004235108051b4c04f4e3132")
                .expect("a UUID");
        assert!(has(&machine, Kind::ProductUuid, Value::Uuid(uuid)));
        for not in [
            "HP",
            "EliteBook 650",
            "a vendor's own",
            "9876543210",
            "00000000",
            "0",
        ] {
            assert!(!has_any(&machine, not), "{not}");
        }
        assert_eq!(gathered(&machine).identifiers.len(), 4);
        assert_eq!(gathered(&machine).unread, Vec::new());
        // A table that does not read: what to look for is not known.
        let broken = laid_out(directory.path(), &[(super::SMBIOS_TABLE, &table[..3])]);
        let unread = gathered(&broken).unread;
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert_eq!(unread[0].kind, Kind::DmiSerial);
        assert_eq!(unread[0].source, super::SMBIOS_TABLE);
        let past = smbios_table(&[(2, &[0, 0, 0, 9], &[b"BOARD-1234"])]);
        let past = laid_out(directory.path(), &[(super::SMBIOS_TABLE, &past)]);
        let held = gathered(&past);
        assert_eq!(held.unread, Vec::new());
        assert_eq!(held.identifiers, Vec::new());
    }

    #[test]
    fn the_processor_s_inventory_number_is_gathered_once_for_its_processors() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                (
                    "/sys/devices/system/cpu/cpu0/topology/ppin",
                    b"0x1a2b3c4d5e6f7081\n",
                ),
                (
                    "/sys/devices/system/cpu/cpu11/topology/ppin",
                    b"0x1a2b3c4d5e6f7081\n",
                ),
                ("/sys/devices/system/cpu/cpu1/topology/core_id", b"1\n"),
                ("/sys/devices/system/cpu/possible", b"0-11\n"),
                ("/sys/devices/system/cpu/cpu/x", b""),
            ],
        );
        let found = gathered(&machine);
        let numbers: Vec<&Identifier> = found
            .identifiers
            .iter()
            .filter(|identifier| identifier.kind() == Kind::Ppin)
            .collect();
        assert_eq!(
            numbers,
            [&Identifier::new(Kind::Ppin, Value::Number(0x1a2b_3c4d_5e6f_7081)).expect("one")]
        );
        assert_eq!(found.unread, Vec::new());
        let check = Check::of(&found.identifiers).expect("searchable");
        assert_eq!(
            check
                .found(b"ppin=0x1A2B3C4D5E6F7081")
                .map(|finding| finding.kind),
            Some(Kind::Ppin)
        );
        let garbled = laid_out(
            directory.path(),
            &[("/sys/devices/system/cpu/cpu2/topology/ppin", b"1a2b\n")],
        );
        let unread = gathered(&garbled).unread;
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert_eq!(
            unread[0].source,
            "/sys/devices/system/cpu/cpu2/topology/ppin"
        );
    }

    /// A machine with NetworkManager's profiles laid out in `directory`.
    fn profiles(directory: &std::path::Path) -> Machine {
        laid_out(
            directory,
            &[
                ("/sys/class/net/enp0s31f6/address", b"00:00:00:00:00:00\n"),
                (
                    "/etc/NetworkManager/system-connections/Ada at home.nmconnection",
                    b"[connection]\nid=Ada at home\nuuid=0b5f1c3e-2d4a-4b6c-8e9f-a1b2c3d4e5f6\ntype=wifi\n\n[wifi]\nssid=Lovelace\\sNet\nseen-bssids=44:4E:6D:01:02:03;44:4E:6D:01:02:04;\nmac-address=3C:52:82:0A:BC:DE\n",
                ),
                (
                    "/run/NetworkManager/system-connections/hidden",
                    b"[connection]\nid=hidden\n[wifi]\nssid=72;101;105;100;105;255;\ncloned-mac-address=random\n",
                ),
                // A profile named for the link it binds, and one
                // NetworkManager made by itself: neither name is the
                // machine's.
                (
                    "/usr/lib/NetworkManager/system-connections/enp0s31f6.nmconnection",
                    b"[connection]\nid=enp0s31f6\n",
                ),
                (
                    "/etc/NetworkManager/system-connections/Wired connection 1.nmconnection",
                    b"[connection]\nid=Wired connection 1\n",
                ),
                // A profile the configuration writes, named for its
                // network's role: too short to search for, and every
                // machine's of the project.
                (
                    "/etc/NetworkManager/system-connections/lan.nmconnection",
                    b"[connection]\nid=lan\n",
                ),
            ],
        )
    }

    #[test]
    fn a_saved_connection_s_name_uuid_network_and_addresses_are_gathered() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = profiles(directory.path());
        let found = gathered(&machine);
        assert_eq!(found.unread, Vec::new());
        let has_value = |kind: Kind, value: Value| {
            found
                .identifiers
                .contains(&Identifier::new(kind, value).expect("an identifier"))
        };
        assert!(has_value(
            Kind::Connection,
            Value::Text("Ada at home".to_owned())
        ));
        assert!(has_value(
            Kind::Connection,
            Value::Text("hidden".to_owned())
        ));
        assert!(has_value(
            Kind::Connection,
            identifier("0b5f1c3e-2d4a-4b6c-8e9f-a1b2c3d4e5f6")
        ));
        assert!(has_value(
            Kind::Ssid,
            Value::Text("Lovelace Net".to_owned())
        ));
        assert!(has_value(Kind::Ssid, Value::Bytes(b"Heidi\xff".to_vec())));
        assert!(has_value(Kind::Bssid, identifier("44:4e:6d:01:02:04")));
        assert!(has_value(Kind::Mac, identifier("3c:52:82:0a:bc:de")));
        for not in ["enp0s31f6", "Wired connection 1", "random", "lan"] {
            assert!(!has_any(&machine, not), "{not}");
        }
        // The breakers: the connection's and the network's names as
        // NetworkManager and the supplicant log them.
        let check = Check::of(&found.identifiers).expect("searchable");
        assert_eq!(
            check
                .found(b"device (wlp0s20f3): Activation: starting connection 'Ada at home'")
                .map(|finding| finding.kind),
            Some(Kind::Connection)
        );
        assert_eq!(
            check
                .found(b"wlp0s20f3: SME: Trying to authenticate with SSID='Lovelace Net'")
                .map(|finding| finding.kind),
            Some(Kind::Ssid)
        );
    }

    #[test]
    fn a_saved_connection_that_does_not_read_is_said_by_its_number() {
        let directory = tempfile::tempdir().expect("a directory");
        profiles(directory.path());
        // A profile that does not read, one that is no file, and one whose
        // value holds an escape a key file refuses, are said by their
        // number, never their names.
        let broken = laid_out(
            directory.path(),
            &[
                (
                    "/etc/NetworkManager/system-connections/Ada at home.nmconnection",
                    b"no group\n",
                ),
                (
                    "/etc/NetworkManager/system-connections/zz-office.nmconnection/held",
                    b"",
                ),
                (
                    "/run/NetworkManager/system-connections/hidden",
                    b"[connection]\nid=bad\\q\n",
                ),
            ],
        );
        let unread = gathered(&broken).unread;
        assert_eq!(
            unread
                .iter()
                .map(|unread| (unread.kind, unread.source.as_str()))
                .collect::<Vec<_>>(),
            [
                (
                    Kind::Connection,
                    "/etc/NetworkManager/system-connections, connection 1 of 4"
                ),
                (
                    Kind::Connection,
                    "/etc/NetworkManager/system-connections, connection 4 of 4"
                ),
                (
                    Kind::Connection,
                    "/run/NetworkManager/system-connections, connection 1 of 1"
                ),
            ]
        );
    }

    fn has(machine: &Machine, kind: Kind, value: Value) -> bool {
        let identifier = Identifier::new(kind, value).expect("an identifier");
        gathered(machine).identifiers.contains(&identifier)
    }

    #[test]
    fn a_text_is_read_as_the_value_it_is() {
        assert_eq!(
            identifier(" 0123456789abcdef0123456789ABCDEF\n"),
            Value::Uuid([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef
            ])
        );
        assert!(matches!(
            identifier("01234567-89ab-cdef-0123-456789abcdef"),
            Value::Uuid(_)
        ));
        assert_eq!(
            identifier("3c:52:82:0a:bc:de"),
            Value::Bytes(vec![0x3c, 0x52, 0x82, 0x0a, 0xbc, 0xde])
        );
        assert_eq!(
            identifier("ABCD-1234"),
            Value::Bytes(vec![0xab, 0xcd, 0x12, 0x34])
        );
        assert_eq!(
            identifier("13249744939465382412"),
            Value::Number(13_249_744_939_465_382_412)
        );
        assert_eq!(
            identifier("1324974493946538241"),
            Value::Number(1_324_974_493_946_538_241)
        );
        // Digits too many for 64 bits stay their bytes, or their text.
        assert_eq!(
            identifier("123456789012345678901234"),
            Value::Bytes(
                atomos_hexadecimal::decode_either_case::<Vec<u8>>("123456789012345678901234")
                    .expect("hexadecimal")
            )
        );
        assert_eq!(
            identifier("12345678901234567890123"),
            Value::Text("12345678901234567890123".to_owned())
        );
        assert_eq!(identifier("elitebook"), Value::Text("elitebook".to_owned()));
        assert_eq!(identifier(""), Value::Text(String::new()));
    }

    #[test]
    fn a_mac_s_interface_identifier_is_ipv6_s_eui_64() {
        let eui = eui64([0x3c, 0x52, 0x82, 0x0a, 0xbc, 0xde]);
        assert_eq!(eui, [0x3e, 0x52, 0x82, 0xff, 0xfe, 0x0a, 0xbc, 0xde]);
        assert_eq!(interface_identifier(eui), "3e52:82ff:fe0a:bcde");
        assert_eq!(
            interface_identifier([0x02, 0x11, 0x00, 0xff, 0xfe, 0x00, 0x00, 0x01]),
            "211:ff:fe00:1"
        );
    }

    #[test]
    fn udev_s_properties_are_its_e_lines() {
        assert_eq!(
            properties(
                "S:disk/by-id/x\nE:ID_FS_UUID=ABCD-1234\nE:ID_BUS=nvme\nG:systemd\nE:broken\n"
            ),
            [("ID_FS_UUID", "ABCD-1234"), ("ID_BUS", "nvme")]
        );
    }

    #[test]
    fn a_disk_is_known_by_every_place_that_names_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut page = vec![0x00, 0x80, 0x00, 0x0c];
        page.extend(b"WD-WX12A3456");
        let machine = laid_out(
            directory.path(),
            &[
                ("/sys/class/block/sda/device/serial", b"  SN-0042  \n"),
                ("/sys/class/block/sda/device/vpd_pg80", &page),
                ("/sys/class/block/sda/device/wwid", b"naa.5000c500a1b2c3d4\n"),
                ("/sys/class/block/nvme0n1/wwid", b"t10.NVMe Samsung SSD S6XXNE0T123456\n"),
                ("/sys/class/block/nvme0n1/eui", b"0025385b71b01234\n"),
                ("/sys/class/block/nvme0n1/uuid", b"6e1e7c52-1d64-4a4b-9a7e-6f1a2b3c4d5e\n"),
                ("/sys/class/nvme/nvme0/serial", b"S6XXNE0T123456      \n"),
                (
                    "/run/udev/data/b8:1",
                    b"E:ID_SERIAL_SHORT=4C530001220528118461\nE:ID_WWN=0x5000c500a1b2c3d5\nE:ID_PART_TABLE_UUID=11111111-2222-4333-8444-555555555555\nE:ID_FS_UUID=7A3F-12CD\nE:ID_FS_UUID_SUB=13249744939465382412\nE:ID_BUS=usb\n",
                ),
                ("/run/udev/data/c13:64", b"E:ID_SERIAL_SHORT=never-a-disk\n"),
                ("/dev/disk/by-partuuid/9d4b6c1e-0000-4000-8000-00000000abcd", b""),
            ],
        );
        // A record of a disk gone while the database was listed.
        std::os::unix::fs::symlink("b8:9", machine.path("/run/udev/data/b8:2")).expect("linked");
        for (kind, value) in [
            (Kind::DiskSerial, Value::Text("SN-0042".to_owned())),
            (Kind::DiskSerial, Value::Text("WD-WX12A3456".to_owned())),
            (Kind::DiskSerial, Value::Text("S6XXNE0T123456".to_owned())),
            (
                Kind::DiskSerial,
                Value::Text("4C530001220528118461".to_owned()),
            ),
            (Kind::Wwn, identifier("5000c500a1b2c3d4")),
            (Kind::Wwn, identifier("5000c500a1b2c3d5")),
            (Kind::Wwn, identifier("0025385b71b01234")),
            (
                Kind::Wwn,
                Value::Text("t10.NVMe Samsung SSD S6XXNE0T123456".to_owned()),
            ),
            (
                Kind::PartitionUuid,
                identifier("6e1e7c52-1d64-4a4b-9a7e-6f1a2b3c4d5e"),
            ),
            (
                Kind::PartitionUuid,
                identifier("11111111-2222-4333-8444-555555555555"),
            ),
            (
                Kind::PartitionUuid,
                identifier("9d4b6c1e-0000-4000-8000-00000000abcd"),
            ),
            (Kind::FilesystemUuid, identifier("7A3F-12CD")),
            (
                Kind::FilesystemUuid,
                Value::Number(13_249_744_939_465_382_412),
            ),
        ] {
            assert!(has(&machine, kind, value.clone()), "{kind:?} {value:?}");
        }
        assert!(!has(
            &machine,
            Kind::DiskSerial,
            Value::Text("never-a-disk".to_owned())
        ));
        assert_eq!(gathered(&machine).unread, Vec::new());
    }

    #[test]
    fn a_tpm_that_does_not_answer_or_a_key_file_that_does_not_read_is_said_unread() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/sys/class/tpm/tpm0/tpm_version_major", b"2\n"),
                ("/dev/tpmrm0", b""),
                (STORAGE_ROOT_KEY, b"\x00"),
            ],
        );
        let unread = gathered(&machine).unread;
        assert_eq!(unread.len(), 2, "{unread:?}");
        assert_eq!(unread[0].kind, Kind::EndorsementKey);
        assert_eq!(unread[0].source, "/dev/tpmrm0");
        assert_eq!(unread[0].why, "the TPM's answer ends before its header");
        assert_eq!(unread[1].source, STORAGE_ROOT_KEY);
        // A TPM 1.2 is asked nothing.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[("/sys/class/tpm/tpm0/tpm_version_major", b"1\n")],
        );
        assert_eq!(gathered(&machine), super::Gathered::default());
    }

    #[test]
    fn a_number_s_digits_are_read_as_bytes_too_from_as_many_as_a_number_that_identifies() {
        assert_eq!(
            super::digits_as_bytes("naa.5000039781234567"),
            Some(vec![0x50, 0x00, 0x03, 0x97, 0x81, 0x23, 0x45, 0x67])
        );
        assert_eq!(
            super::digits_as_bytes(" 00123456\n"),
            Some(vec![0x00, 0x12, 0x34, 0x56])
        );
        // Fewer digits than a number of 2^24 has, or an odd count of them.
        assert_eq!(super::digits_as_bytes("0x123456"), None);
        assert_eq!(super::digits_as_bytes("123456789"), None);
    }

    #[test]
    fn the_tpm_s_endorsement_key_is_gathered_as_the_chip_makes_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[("/sys/class/tpm/tpm0/tpm_version_major", b"2\n")],
        );
        let mut public = Template::Rsa2048.marshalled();
        let length = public.len();
        for (index, byte) in public[length - 256..].iter_mut().enumerate() {
            *byte = u8::try_from(index).expect("a byte");
        }
        let found = super::gathered_through(
            &machine,
            |path| {
                assert_eq!(path, machine.path(crate::tpm::DEVICE));
                Ok(Scripted {
                    // The ECC key refused with TPM_RC_CURVE: the chip has no
                    // P-256, and the RSA key is the one gathered.
                    responses: vec![
                        created_primary(0x8000_0000, &public),
                        response(0, &[]),
                        response(0x2e6, &[]),
                    ],
                    written: Vec::new(),
                })
            },
            unasked,
        );
        assert_eq!(found.unread, Vec::new());
        assert_eq!(
            found.identifiers,
            [
                Identifier::new(Kind::EndorsementKey, Value::Key((0..=255).collect()))
                    .expect("a key")
            ]
        );
    }

    #[test]
    fn a_bluetooth_adapter_whose_address_debugfs_does_not_say_is_said_unread() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/sys/class/bluetooth/hci0/type", b"primary\n"),
                ("/sys/class/bluetooth/hci0:12/type", b"link\n"),
            ],
        );
        let unread = gathered(&machine).unread;
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert_eq!(
            unread[0].source,
            "/sys/kernel/debug/bluetooth/hci0/identity"
        );
        let machine = laid_out(
            directory.path(),
            &[(
                "/sys/kernel/debug/bluetooth/hci0/identity",
                b"F4:A4:75:12:34:56 (type 0) 00000000000000000000000000000000 00:00:00:00:00:00\n",
            )],
        );
        assert!(has(&machine, Kind::Mac, identifier("f4:a4:75:12:34:56")));
        assert_eq!(gathered(&machine).unread, Vec::new());
    }

    #[test]
    fn a_file_that_is_there_and_cannot_be_read_is_said_unread() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[("/sys/class/dmi/id/product_serial/inner", b"")],
        );
        let unread = gathered(&machine).unread;
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert_eq!(unread[0].kind, Kind::DmiSerial);
        assert_eq!(unread[0].source, "/sys/class/dmi/id/product_serial");
    }

    #[test]
    fn people_are_known_by_name_and_real_name_and_system_users_are_not() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                (
                    "/etc/passwd",
                    b"root:x:0:0:root:/root:/bin/sh\nada:x:1000:1000:Ada King Lovelace,,,:/home/ada:/bin/sh\nnobody:x:65534:65534:nobody:/:/usr/sbin/nologin\n",
                ),
                (
                    "/etc/userdb/grace.user",
                    br#"{"userName":"grace","realName":"Grace Hopper","uid":1001}"#,
                ),
                ("/etc/userdb/sshd.user", br#"{"userName":"sshd","uid":101}"#),
                ("/etc/userdb/1001.uid", b"grace"),
                ("/home/charles/.profile", b""),
                ("/etc/hostname", b"elitebook.home.arpa\n"),
                ("/proc/sys/kernel/hostname", b"elitebook\n"),
                ("/etc/machine-info", b"PRETTY_HOSTNAME=\"Ada's Laptop\"\nCHASSIS=laptop\n"),
            ],
        );
        for name in [
            "ada",
            "Ada King Lovelace",
            "Lovelace",
            "grace",
            "Grace Hopper",
            "Hopper",
            "charles",
        ] {
            assert!(
                has(&machine, Kind::UserName, Value::Text(name.to_owned())),
                "{name}"
            );
        }
        // A word of a real name is one where it is long enough to search.
        assert!(has(
            &machine,
            Kind::UserName,
            Value::Text("King".to_owned())
        ));
        for name in ["root", "nobody", "sshd", "Ada"] {
            assert!(!has_any(&machine, name), "{name}");
        }
        for name in ["elitebook", "elitebook.home.arpa", "Ada's Laptop"] {
            assert!(
                has(&machine, Kind::HostName, Value::Text(name.to_owned())),
                "{name}"
            );
        }
        // A record not read is said by its number and the directory's
        // count, never by its file's name, which is its person's.
        let broken = laid_out(
            directory.path(),
            &[
                ("/run/userdb/ada.user", b"{"),
                ("/run/userdb/ada.uid", b"ada"),
                ("/run/userdb/zed.user", br#"{"userName":"zed","uid":1002}"#),
            ],
        );
        let unread = gathered(&broken).unread;
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert_eq!(unread[0].source, "/run/userdb, user record 1 of 2");
        assert!(!unread[0].why.contains("ada"), "{unread:?}");
    }

    fn has_any(machine: &Machine, text: &str) -> bool {
        gathered(machine)
            .identifiers
            .iter()
            .any(|identifier| identifier.value() == &Value::Text(text.to_owned()))
    }

    /// A panel's EDID with its serial number and its serial as text, and a
    /// monitor's that says its serial as text alone, its number nought: no
    /// number is found for it.
    fn edids() -> (Vec<u8>, Vec<u8>) {
        let mut edid = vec![0_u8; 128];
        edid[..8].copy_from_slice(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]);
        edid[12..16].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
        edid[54..59].copy_from_slice(&[0, 0, 0, 0xff, 0]);
        edid[59..72].copy_from_slice(b"CN0ABC1234\n  ");
        // Its checksum, without which it is no EDID.
        let summed = |edid: &mut Vec<u8>| {
            let total = edid[..127]
                .iter()
                .fold(0_u8, |total, &byte| total.wrapping_add(byte));
            edid[127] = 0_u8.wrapping_sub(total);
        };
        summed(&mut edid);
        let mut texted = edid.clone();
        texted[12..16].fill(0);
        texted[59..72].copy_from_slice(b"HD0TEXT0001\n ");
        summed(&mut texted);
        (edid, texted)
    }

    #[test]
    fn devices_and_addresses_are_known_by_what_identifies_them() {
        let directory = tempfile::tempdir().expect("a directory");
        let (edid, texted) = edids();
        let machine = laid_out(
            directory.path(),
            &[
                ("/sys/class/net/lo/address", b"00:00:00:00:00:00\n"),
                ("/sys/class/net/wlp0s20f3/address", b"3c:52:82:0a:bc:de\n"),
                // A radio's addresses with an empty line among them, and an
                // InfiniBand port's address of twenty bytes, no MAC.
                (
                    "/sys/class/ieee80211/phy0/addresses",
                    b"3c:52:82:0a:bc:df\n\n3c:52:82:0a:bc:e0\n",
                ),
                (
                    "/sys/class/net/ib0/address",
                    b"80:00:00:48:fe:80:00:00:00:00:00:00:f4:52:14:03:00:7b:cb:a1\n",
                ),
                ("/sys/class/net/wwan0/type", b"519\n"),
                (
                    "/proc/net/if_inet6",
                    b"2a028070a28e4f001c2d3e4f50617283 02 40 00 00 wlp0s20f3\nfe80000000000000a8bbccfffeddeeff 02 40 20 80 wlp0s20f3\n00000000000000000000000000000001 01 80 10 80 lo\n",
                ),
                ("/sys/class/power_supply/BAT0/serial_number", b"41167 2023/05/04\n"),
                ("/sys/bus/usb/devices/2-1/serial", b"0123456789ABCDEF0123\n"),
                ("/sys/bus/usb/devices/usb2/serial", b"0000:00:14.0\n"),
                ("/sys/class/drm/card1-eDP-1/edid", &edid),
                ("/sys/class/drm/card1-HDMI-A-1/edid", &texted),
                ("/sys/class/drm/version", b"drm 1.1.0 20060810\n"),
                ("/sys/class/drm/card1-DP-1/edid", b""),
                ("/sys/class/drm/card1-DP-2/edid", b"short"),
                ("/sys/class/input/input3/uniq", b"a1:b2:c3:d4:e5:f6\n"),
            ],
        );
        let found = gathered(&machine);
        let has_value = |kind: Kind, value: Value| {
            found
                .identifiers
                .contains(&Identifier::new(kind, value).expect("an identifier"))
        };
        assert!(has_value(Kind::Mac, identifier("3c:52:82:0a:bc:de")));
        assert!(has_value(Kind::Mac, identifier("3c:52:82:0a:bc:df")));
        // A link-local address's interface identifier, whatever made it.
        assert!(has_value(
            Kind::Mac,
            Value::Bytes(vec![0xa8, 0xbb, 0xcc, 0xff, 0xfe, 0xdd, 0xee, 0xff])
        ));
        assert!(has_value(
            Kind::Mac,
            Value::Text("a8bb:ccff:fedd:eeff".to_owned())
        ));
        assert!(has_value(
            Kind::Mac,
            Value::Text("3e52:82ff:fe0a:bcde".to_owned())
        ));
        assert!(has_value(
            Kind::GlobalAddress,
            Value::Address(
                "2a02:8070:a28e:4f00:1c2d:3e4f:5061:7283"
                    .parse::<Ipv6Addr>()
                    .expect("an address")
            )
        ));
        assert!(!found.identifiers.iter().any(|identifier| matches!(
            identifier.value(),
            Value::Address(address) if address.is_loopback() || address.segments()[0] == 0xfe80
        )));
        assert!(has_value(
            Kind::BatterySerial,
            Value::Text("41167 2023/05/04".to_owned())
        ));
        assert!(has_value(
            Kind::UsbSerial,
            Value::Text("0123456789ABCDEF0123".to_owned())
        ));
        // The root hub's serial, its controller's address, is no device's.
        assert_eq!(
            found
                .identifiers
                .iter()
                .filter(|identifier| identifier.kind() == Kind::UsbSerial)
                .count(),
            1
        );
        assert!(has_value(Kind::DisplaySerial, Value::Number(0x1234_5678)));
        for text in ["CN0ABC1234", "HD0TEXT0001"] {
            assert!(has_value(Kind::DisplaySerial, Value::Text(text.to_owned())));
        }
        assert_eq!(
            found
                .identifiers
                .iter()
                .filter(|identifier| {
                    identifier.kind() == Kind::DisplaySerial
                        && matches!(identifier.value(), Value::Number(_))
                })
                .count(),
            1,
            "the one monitor with a serial number"
        );
        assert!(has_value(Kind::InputUniq, identifier("a1:b2:c3:d4:e5:f6")));
        assert_eq!(found.unread.len(), 1, "{:?}", found.unread);
        assert_eq!(found.unread[0].source, "/sys/class/drm/card1-DP-2/edid");
    }

    /// What the test's supplicant answers.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Answer {
        /// The interface, a neighbour's access point and a network.
        Known,
        /// `InterfaceUnknown`.
        Unknown,
        /// Nobody holds the supplicant's name.
        Nobody,
        /// An error of another kind.
        Broken,
        /// An access point's address that is no `ay`.
        Garbled,
    }

    /// The supplicant's answer to a question of an interface it does not
    /// know.
    const INTERFACE_UNKNOWN: ReverseDomainName = ReverseDomainName::standard(
        Standard::WpaSupplicant,
        "fi.w1.wpa_supplicant1.InterfaceUnknown",
    );

    /// A supplicant on `bus` answering `questions` questions as `answer`
    /// says.
    fn supplicant(bus: &Bus, answer: Answer, questions: usize) -> std::thread::JoinHandle<()> {
        let mut connection = Connection::open(bus.address(), PATIENCE).expect("connected");
        if answer != Answer::Nobody {
            connection
                .request_name(SUPPLICANT, 2 | 4, PATIENCE)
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
                let member = call.member().map_or_default(ToString::to_string);
                let body = call.body().expect("a body");
                let property = body
                    .get(1)
                    .and_then(BusValue::string)
                    .unwrap_or_default()
                    .to_owned();
                let path =
                    |text: &str| BusValue::ObjectPath(ObjectPath::read(text).expect("a path"));
                let variant = |value: BusValue| vec![BusValue::Variant(Box::new(value))];
                let reply = match (member.as_str(), answer, property.as_str()) {
                    ("GetInterface", Answer::Unknown, _) => Message::error(
                        &call,
                        INTERFACE_UNKNOWN,
                        "wpa_supplicant knows nothing about this interface.",
                    ),
                    ("GetInterface", Answer::Broken, _) => Message::error(&call, FAILED, "broken"),
                    ("GetInterface", _, _) => Message::method_return(&call).and_then(|reply| {
                        reply.with_body(vec![path("/fi/w1/wpa_supplicant1/Interfaces/0")])
                    }),
                    (_, _, "BSSs") => Message::method_return(&call).and_then(|reply| {
                        reply.with_body(variant(BusValue::Array(Array::of_paths(vec![
                            ObjectPath::read("/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/1")
                                .expect("a path"),
                        ]))))
                    }),
                    (_, _, "SSID") => Message::method_return(&call).and_then(|reply| {
                        reply.with_body(variant(BusValue::Array(Array::of_bytes(
                            b"FRITZ!Box 7590 QX",
                        ))))
                    }),
                    (_, Answer::Garbled, "BSSID") => {
                        Message::method_return(&call).and_then(|reply| {
                            reply.with_body(variant(BusValue::Array(Array::of_paths(vec![
                                ObjectPath::read("/fi").expect("a path"),
                            ]))))
                        })
                    }
                    (_, _, "BSSID") => Message::method_return(&call).and_then(|reply| {
                        reply.with_body(variant(BusValue::Array(Array::of_bytes(&[
                            0x44, 0x4e, 0x6d, 0x01, 0x02, 0x03,
                        ]))))
                    }),
                    (_, _, "Networks") => Message::method_return(&call).and_then(|reply| {
                        reply.with_body(variant(BusValue::Array(Array::of_paths(vec![
                            ObjectPath::read("/fi/w1/wpa_supplicant1/Interfaces/0/Networks/0")
                                .expect("a path"),
                            ObjectPath::read("/fi/w1/wpa_supplicant1/Interfaces/0/Networks/1")
                                .expect("a path"),
                        ]))))
                    }),
                    _ => {
                        let ssid = if call
                            .path()
                            .is_some_and(|path| path.to_string().ends_with('0'))
                        {
                            "\"Home Ada\""
                        } else {
                            "4f6666696365"
                        };
                        Message::method_return(&call).and_then(|reply| {
                            reply.with_body(variant(BusValue::Array(Array::variant_dictionary([
                                ("key_mgmt".to_owned(), BusValue::String("SAE".to_owned())),
                                ("ssid".to_owned(), BusValue::String(ssid.to_owned())),
                            ]))))
                        })
                    }
                };
                connection
                    .send(&reply.expect("a reply"), PATIENCE)
                    .expect("answered");
            }
        })
    }

    /// What is gathered of a machine with one wireless interface whose
    /// supplicant answers `questions` questions as `answer` says.
    fn asked(answer: Answer, questions: usize) -> super::Gathered {
        let bus = Bus::start("capture");
        // A root whose path holds a comma: an address that does not escape
        // it names another socket. In the kit's directory (§5d rule 31),
        // whose path is short wherever it lies: the supplicant's bus is
        // reached by the link below the root.
        let directory = atomos_testkit::shallow::directory("harness-identifiers")
            .expect("a directory of the test's own");
        let root = directory.path().join("a,root");
        let machine = laid_out(&root, &[("/sys/class/net/wlan0/wireless/x", b"")]);
        std::fs::create_dir_all(machine.path("/run/dbus")).expect("laid out");
        std::os::unix::fs::symlink(bus.path(), machine.path(BUS)).expect("linked");
        let answering = supplicant(&bus, answer, questions);
        let found = gathered_within(&machine, crate::tpm::open, unasked, PATIENCE);
        answering.join().expect("answered");
        found
    }

    #[test]
    fn every_network_and_access_point_the_supplicant_knows_is_gathered_and_refuses_an_archive() {
        let found = asked(Answer::Known, 7);
        // The breakers of the two kinds: a neighbour's network's name, and
        // its access point's address, as an archive would hold them.
        let check = Check::of(&found.identifiers).expect("searchable");
        assert_eq!(
            check
                .found(b"scan: fritz!box 7590 qx ch 6")
                .map(|finding| finding.kind),
            Some(Kind::Ssid)
        );
        assert_eq!(
            check
                .found(&[0, 0x44, 0x4e, 0x6d, 0x01, 0x02, 0x03, 0])
                .map(|finding| finding.kind),
            Some(Kind::Bssid)
        );
        assert!(found.unread.is_empty(), "{:?}", found.unread);
        let values: Vec<(Kind, Value)> = found
            .identifiers
            .iter()
            .map(|identifier| (identifier.kind(), identifier.value().clone()))
            .collect();
        assert_eq!(
            values,
            [
                (Kind::Ssid, Value::Text("FRITZ!Box 7590 QX".to_owned())),
                (
                    Kind::Bssid,
                    Value::Bytes(vec![0x44, 0x4e, 0x6d, 0x01, 0x02, 0x03])
                ),
                (Kind::Ssid, Value::Text("Home Ada".to_owned())),
                (Kind::Ssid, Value::Text("Office".to_owned())),
            ]
        );
    }

    #[test]
    fn a_supplicant_that_is_not_there_or_does_not_know_the_interface_holds_nothing() {
        assert_eq!(asked(Answer::Unknown, 1), super::Gathered::default());
        let found = asked(Answer::Broken, 1);
        assert_eq!(found.unread.len(), 1, "{found:?}");
        assert_eq!(found.unread[0].kind, Kind::Ssid);
        assert_eq!(found.unread[0].source, BUS);
        // An access point's address that is no array of bytes: what to
        // look for is not known, and the capture is invalid.
        let found = asked(Answer::Garbled, 4);
        assert_eq!(found.unread.len(), 1, "{found:?}");
        assert_eq!(found.unread[0].kind, Kind::Ssid);
        assert!(found.unread[0].why.contains("BSSID"), "{found:?}");
        // No program holds the name: the bus answers for it.
        assert_eq!(asked(Answer::Nobody, 0), super::Gathered::default());
        // A wireless interface and no bus at all.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[("/sys/class/net/wlan0/wireless/x", b"")],
        );
        assert_eq!(gathered(&machine), super::Gathered::default());
    }
}

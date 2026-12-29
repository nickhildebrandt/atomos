// SPDX-License-Identifier: Apache-2.0

//! A device's descriptors, read (decision 0305, roadmap M22.95; SC-6),
//! listed from a sysfs of the test's own, and its interfaces of IPP over
//! USB found in them.
//!
//! The oracle of the owner's Canon `LiDE 400` is what `lsusb -v` showed of
//! it (the scan strand's `lide400-lsusb-v.txt`): three interfaces, the
//! vendor's own on 0 and IPP over USB at setting 1 of 1 and 2. The
//! descriptors are written here as USB 2.0 chapter 9.6 lays them out.

use std::path::Path;

use atomos_usb::attached::{self, Unread};
use atomos_usb::descriptor::{
    self, Configuration, Counted, Endpoint, Malformed, Setting, Transfer,
};
use atomos_usb::ippusb::{self, Interface};
use proptest::prelude::*;

/// A device's descriptor: USB 2.0, its class `class`, the default
/// endpoint's packet 64 bytes, release 1.00, strings 1 to 3, and
/// `configurations` configurations.
fn device(vendor: u16, product: u16, class: u8, configurations: u8) -> Vec<u8> {
    let [vendor_low, vendor_high] = vendor.to_le_bytes();
    let [product_low, product_high] = product.to_le_bytes();
    vec![
        18,
        1,
        0x00,
        0x02,
        class,
        0,
        0,
        64,
        vendor_low,
        vendor_high,
        product_low,
        product_high,
        0x00,
        0x01,
        1,
        2,
        3,
        configurations,
    ]
}

/// A configuration's descriptor, valued `value`, followed by `body`, its
/// total length counted.
fn configuration(value: u8, interfaces: u8, body: &[u8]) -> Vec<u8> {
    let total = u16::try_from(9 + body.len()).expect("a configuration's length");
    let [low, high] = total.to_le_bytes();
    let mut out = vec![9, 2, low, high, interfaces, value, 0, 0x80, 250];
    out.extend_from_slice(body);
    out
}

/// An interface's descriptor.
fn interface(number: u8, alternate: u8, class: (u8, u8, u8), endpoints: u8) -> Vec<u8> {
    vec![
        9, 4, number, alternate, endpoints, class.0, class.1, class.2, 0,
    ]
}

/// An endpoint's descriptor: its address, its attributes and its packet.
fn endpoint(address: u8, attributes: u8, packet: u16) -> Vec<u8> {
    let [low, high] = packet.to_le_bytes();
    vec![7, 5, address, attributes, low, high, 0]
}

/// An interface of the `LiDE 400`'s that switches to IPP over USB at its
/// setting 1: bulk `out` and `inward` in both settings.
fn switching(number: u8, out: u8, inward: u8) -> Vec<u8> {
    [
        interface(number, 0, (255, 255, 255), 2),
        endpoint(out, 2, 512),
        endpoint(inward, 2, 512),
        interface(number, 1, (7, 1, 4), 2),
        endpoint(out, 2, 512),
        endpoint(inward, 2, 512),
    ]
    .concat()
}

/// The `LiDE 400`'s descriptors, as its node and sysfs hand them on.
fn lide_400() -> Vec<u8> {
    let body = [
        interface(0, 0, (255, 0, 255), 3),
        endpoint(0x07, 2, 512),
        endpoint(0x88, 2, 512),
        endpoint(0x89, 3, 64),
        switching(1, 0x03, 0x86),
        switching(2, 0x0a, 0x8b),
    ]
    .concat();
    let mut out = device(0x04a9, 0x1912, 0, 1);
    out.extend(configuration(1, 3, &body));
    out
}

/// A bulk endpoint of 512-byte packets.
fn bulk(address: u8) -> Endpoint {
    Endpoint {
        address,
        transfer: Transfer::Bulk,
        packet: 512,
    }
}

/// A setting of the `LiDE 400`'s switching interfaces.
fn setting(interface: u8, alternate: u8, class: (u8, u8, u8), out: u8, inward: u8) -> Setting {
    Setting {
        interface,
        alternate,
        class: class.0,
        subclass: class.1,
        protocol: class.2,
        endpoints: vec![bulk(out), bulk(inward)],
    }
}

// Requirement: SC-6 and decision 0305 -- the LiDE 400 is read as the
// kernel and lsusb read it. Technique: specification; oracle: lsusb -v.
#[test]
fn the_lide_400_s_descriptors_read_as_lsusb_showed_them() {
    let bytes = lide_400();
    assert_eq!(bytes.len(), 18 + 0x83, "wTotalLength 0x0083, as lsusb said");
    let read = descriptor::read(&bytes).expect("the LiDE 400's descriptors");
    assert_eq!((read.vendor, read.product, read.class), (0x04a9, 0x1912, 0));
    assert_eq!(
        read.configurations,
        vec![Configuration {
            value: 1,
            settings: vec![
                Setting {
                    interface: 0,
                    alternate: 0,
                    class: 255,
                    subclass: 0,
                    protocol: 255,
                    endpoints: vec![
                        bulk(0x07),
                        bulk(0x88),
                        Endpoint {
                            address: 0x89,
                            transfer: Transfer::Interrupt,
                            packet: 64
                        },
                    ],
                },
                setting(1, 0, (255, 255, 255), 0x03, 0x86),
                setting(1, 1, (7, 1, 4), 0x03, 0x86),
                setting(2, 0, (255, 255, 255), 0x0a, 0x8b),
                setting(2, 1, (7, 1, 4), 0x0a, 0x8b),
            ],
        }]
    );
    assert_eq!(read.configuration(1).map(|found| found.value), Some(1));
    assert_eq!(read.configuration(2), None);
    assert!(bulk(0x86).is_in() && !bulk(0x03).is_in());
}

// Requirement: decision 0305, IPP over USB at setting 1 of interfaces 1
// and 2. Technique: specification; oracle: scan.md section 9.
#[test]
fn the_lide_400_carries_ipp_over_usb_on_interfaces_one_and_two_at_their_setting_one() {
    let read = descriptor::read(&lide_400()).expect("read");
    assert_eq!(
        ippusb::interfaces(&read.configurations[0]),
        vec![
            Interface {
                number: 1,
                alternate: 1,
                inward: 0x86,
                outward: 0x03,
                packet: 512
            },
            Interface {
                number: 2,
                alternate: 1,
                inward: 0x8b,
                outward: 0x0a,
                packet: 512
            },
        ]
    );
}

// Requirement: an interface of IPP over USB is one of class 7/1/4 with a
// bulk endpoint each way, counted once. Technique: partition -- each
// condition broken alone.
#[test]
fn only_a_setting_of_ipp_over_usb_with_bulk_both_ways_is_an_interface_of_it() {
    let ipp = (7, 1, 4);
    let body = [
        // Interface 3: IPP over USB at setting 0 and again at 1, the first
        // counted.
        interface(3, 0, ipp, 2),
        endpoint(0x04, 2, 64),
        endpoint(0x85, 2, 64),
        interface(3, 1, ipp, 2),
        endpoint(0x06, 2, 512),
        endpoint(0x87, 2, 512),
        // Interface 1: the bidirectional printer's protocol, 7/1/2.
        interface(1, 0, (7, 1, 2), 2),
        endpoint(0x01, 2, 512),
        endpoint(0x81, 2, 512),
        // Interface 2: no endpoint in.
        interface(2, 0, ipp, 1),
        endpoint(0x02, 2, 512),
        // Interface 4: interrupt in, not bulk.
        interface(4, 0, ipp, 2),
        endpoint(0x08, 2, 512),
        endpoint(0x88, 3, 512),
        // Interface 5: the printer class's other subclass.
        interface(5, 0, (7, 2, 4), 2),
        endpoint(0x09, 2, 512),
        endpoint(0x89, 2, 512),
    ]
    .concat();
    let mut bytes = device(1, 2, 0, 1);
    bytes.extend(configuration(1, 5, &body));
    let read = descriptor::read(&bytes).expect("read");
    assert_eq!(
        ippusb::interfaces(&read.configurations[0]),
        vec![Interface {
            number: 3,
            alternate: 0,
            inward: 0x85,
            outward: 0x04,
            packet: 64
        }]
    );
}

// Requirement: SC-6, every length checked before a byte under it is read.
// Technique: boundary -- every prefix of the LiDE 400's descriptors is
// either refused or read as the configurations it holds whole.
#[test]
fn every_cut_of_the_descriptors_is_refused_or_read_as_far_as_it_is_whole() {
    let bytes = lide_400();
    for cut in 0..bytes.len() {
        let read = descriptor::read(&bytes[..cut]);
        match cut {
            0..18 => assert_eq!(read, Err(Malformed::NoDevice), "cut at {cut}"),
            // A device whose configurations the kernel could not read.
            18 => assert_eq!(read.map(|device| device.configurations.len()), Ok(0)),
            _ => assert_eq!(
                read,
                Err(Malformed::Configuration { index: 0 }),
                "cut at {cut}"
            ),
        }
    }
}

// Requirement: SC-6, a descriptor's own length is held to its kind's and
// to its configuration's end. Technique: boundary, each malformation alone.
#[test]
fn each_malformation_is_named() {
    let mut no_device = lide_400();
    no_device[1] = 2;
    assert_eq!(descriptor::read(&no_device), Err(Malformed::NoDevice));
    let mut short_device = lide_400();
    short_device[0] = 17;
    assert_eq!(descriptor::read(&short_device), Err(Malformed::NoDevice));
    let mut too_many = lide_400();
    too_many[17] = 9;
    assert_eq!(
        descriptor::read(&too_many),
        Err(Malformed::TooMany(Counted::Configurations))
    );
    // A configuration whose total is shorter than its own descriptor.
    let mut short_total = lide_400();
    short_total[18 + 2] = 8;
    short_total[18 + 3] = 0;
    assert_eq!(
        descriptor::read(&short_total),
        Err(Malformed::Configuration { index: 0 })
    );
    // Not a configuration where one is due.
    let mut not_configuration = lide_400();
    not_configuration[18 + 1] = 4;
    assert_eq!(
        descriptor::read(&not_configuration),
        Err(Malformed::Configuration { index: 0 })
    );
    // An interface descriptor of eight bytes.
    let body = [vec![8, 4, 0, 0, 0, 7, 1], vec![4]].concat();
    let mut short_interface = device(1, 2, 0, 1);
    short_interface.extend(configuration(1, 1, &body));
    assert_eq!(
        descriptor::read(&short_interface),
        Err(Malformed::Descriptor {
            index: 0,
            offset: 9
        })
    );
    // An endpoint descriptor of six bytes.
    let body = [interface(0, 0, (7, 1, 4), 1), vec![6, 5, 0x81, 2, 0, 2]].concat();
    let mut short_endpoint = device(1, 2, 0, 1);
    short_endpoint.extend(configuration(1, 1, &body));
    assert_eq!(
        descriptor::read(&short_endpoint),
        Err(Malformed::Descriptor {
            index: 0,
            offset: 18
        })
    );
    // A descriptor of length one, which would never end.
    let mut endless = device(1, 2, 0, 1);
    endless.extend(configuration(1, 0, &[1, 36]));
    assert_eq!(
        descriptor::read(&endless),
        Err(Malformed::Descriptor {
            index: 0,
            offset: 9
        })
    );
    // One that runs past its configuration's end.
    let mut past = device(1, 2, 0, 1);
    past.extend(configuration(1, 0, &[5, 36, 0]));
    assert_eq!(
        descriptor::read(&past),
        Err(Malformed::Descriptor {
            index: 0,
            offset: 9
        })
    );
    assert_eq!(
        Malformed::TooMany(Counted::Endpoints).to_string(),
        "the device describes more endpoints than any device has"
    );
}

// Requirement: the kernel's bounds -- USB_MAXENDPOINTS endpoints of a
// setting, and the settings of a configuration bounded. Technique:
// boundary, at the bound and one past it.
#[test]
fn settings_and_endpoints_beyond_what_the_kernel_keeps_are_refused() {
    // Thirty endpoints of thirty addresses -- every number each way; the
    // thirty-first, which can only repeat one, is refused for its count
    // before its address is weighed.
    let endpoints = |count: u8| {
        let mut body = interface(0, 0, (255, 0, 0), count);
        for number in 1..=count {
            let address = match number {
                1..=15 => 0x80 | number,
                16..=30 => number - 15,
                _ => 0x81,
            };
            body.extend(endpoint(address, 2, 512));
        }
        let mut bytes = device(1, 2, 0, 1);
        bytes.extend(configuration(1, 1, &body));
        descriptor::read(&bytes)
    };
    assert_eq!(
        endpoints(30).map(|device| device.configurations[0].settings[0].endpoints.len()),
        Ok(30)
    );
    assert_eq!(endpoints(31), Err(Malformed::TooMany(Counted::Endpoints)));
    let settings = |count: usize| {
        let body: Vec<u8> = (0..count)
            .flat_map(|index| {
                interface(
                    0,
                    u8::try_from(index % 256).expect("a setting"),
                    (255, 0, 0),
                    0,
                )
            })
            .collect();
        let mut bytes = device(1, 2, 0, 1);
        bytes.extend(configuration(1, 1, &body));
        descriptor::read(&bytes)
    };
    assert_eq!(
        settings(descriptor::MOST_SETTINGS).map(|device| device.configurations[0].settings.len()),
        Ok(descriptor::MOST_SETTINGS)
    );
    assert_eq!(
        settings(descriptor::MOST_SETTINGS + 1),
        Err(Malformed::TooMany(Counted::Settings))
    );
    assert_eq!(
        Counted::Configurations.to_string() + " " + &Counted::Settings.to_string(),
        "configurations interface settings"
    );
}

// Requirement: what the kernel passes over is passed over (config.c's
// `usb_parse_endpoint`): an endpoint before any interface, one numbered
// nought, one of packets of no bytes, and descriptors of other kinds.
// Technique: partition.
#[test]
fn what_the_kernel_passes_over_is_passed_over() {
    let body = [
        endpoint(0x81, 2, 512),
        // An interface association and a class's own descriptor.
        vec![8, 11, 0, 1, 7, 1, 4, 0],
        interface(0, 0, (7, 1, 4), 4),
        vec![4, 36, 1, 2],
        endpoint(0x80, 2, 512),
        endpoint(0x82, 2, 0),
        endpoint(0x83, 1, 1024 | 0x1800),
        // The `wMaxPacketSize` of a high-bandwidth endpoint: its size bits
        // alone.
        endpoint(0x04, 2, 512 | 0x0800),
    ]
    .concat();
    let mut bytes = device(1, 2, 0, 2);
    bytes.extend(configuration(7, 1, &body));
    bytes.extend(configuration(8, 0, &[]));
    let read = descriptor::read(&bytes).expect("read");
    assert_eq!(read.configurations.len(), 2);
    assert_eq!(read.configurations[1].value, 8);
    assert_eq!(
        read.configurations[0].settings[0].endpoints,
        vec![
            Endpoint {
                address: 0x83,
                transfer: Transfer::Isochronous,
                packet: 1024
            },
            Endpoint {
                address: 0x04,
                transfer: Transfer::Bulk,
                packet: 512
            },
        ]
    );
    let control = descriptor::read(
        &[
            device(1, 2, 0, 1),
            configuration(
                1,
                1,
                &[interface(0, 0, (255, 0, 0), 1), endpoint(0x05, 0, 64)].concat(),
            ),
        ]
        .concat(),
    )
    .expect("read");
    assert_eq!(
        control.configurations[0].settings[0].endpoints[0].transfer,
        Transfer::Control
    );
}

// Requirement: SC-6, what the kernel passes over as a repeat
// (`usb_parse_interface`, `config_endpoint_is_duplicate`) is refused: a
// setting an interface describes twice; an endpoint whose address one
// before it holds in its own setting or in another interface's, or whose
// number a control endpoint's holds. Technique: partition, each repeat
// alone, and what is no repeat -- an address again in another setting of
// the same interface, a number again the other way. Oracle: specification,
// the kernel's checks.
#[test]
fn a_setting_or_an_endpoint_described_again_is_refused() {
    let read = |body: &[Vec<u8>]| {
        let mut bytes = device(1, 2, 0, 1);
        bytes.extend(configuration(1, 2, &body.concat()));
        descriptor::read(&bytes)
    };
    let repeated =
        |offset| Err::<descriptor::Device, Malformed>(Malformed::Repeated { index: 0, offset });
    // Interface 1's setting 0 twice: refused at the second.
    assert_eq!(
        read(&[
            interface(1, 0, (255, 0, 0), 0),
            interface(1, 0, (7, 1, 4), 0)
        ]),
        repeated(18)
    );
    // An address twice in one setting.
    assert_eq!(
        read(&[
            interface(0, 0, (7, 1, 4), 2),
            endpoint(0x81, 2, 512),
            endpoint(0x81, 3, 64)
        ]),
        repeated(25)
    );
    // An address another interface's setting holds.
    assert_eq!(
        read(&[
            interface(0, 0, (7, 1, 4), 1),
            endpoint(0x02, 2, 512),
            interface(1, 0, (7, 1, 4), 1),
            endpoint(0x02, 2, 512)
        ]),
        repeated(34)
    );
    // A control endpoint's number, the other way.
    assert_eq!(
        read(&[
            interface(0, 0, (255, 0, 0), 2),
            endpoint(0x03, 0, 64),
            endpoint(0x83, 2, 512)
        ]),
        repeated(25)
    );
    // No repeats: an address again in another setting of the same
    // interface, and a number again the other way.
    let read = read(&[
        interface(0, 0, (7, 1, 4), 2),
        endpoint(0x01, 2, 512),
        endpoint(0x81, 2, 512),
        interface(0, 1, (7, 1, 4), 2),
        endpoint(0x01, 2, 512),
        endpoint(0x81, 2, 512),
    ])
    .expect("read");
    assert_eq!(
        read.configurations[0]
            .settings
            .iter()
            .map(|setting| setting.endpoints.len())
            .collect::<Vec<_>>(),
        [2, 2]
    );
    assert_eq!(
        Malformed::Repeated {
            index: 0,
            offset: 18
        }
        .to_string(),
        "the descriptor at byte 18 of configuration 0 repeats a setting or an endpoint described before it"
    );
}

/// Descriptors written from a model: each configuration's settings, each
/// setting's endpoints.
type Model = Vec<Vec<(u8, u8, (u8, u8, u8), Vec<(u8, u8, u16)>)>>;

fn written(model: &Model) -> Vec<u8> {
    let mut bytes = device(0x1234, 0x5678, 0, u8::try_from(model.len()).expect("few"));
    for (index, settings) in model.iter().enumerate() {
        let body: Vec<u8> = settings
            .iter()
            .flat_map(|(number, alternate, class, endpoints)| {
                let mut out = interface(
                    *number,
                    *alternate,
                    *class,
                    u8::try_from(endpoints.len()).expect("few"),
                );
                for (address, attributes, packet) in endpoints {
                    out.extend(endpoint(*address, *attributes, *packet));
                }
                out
            })
            .collect();
        bytes.extend(configuration(
            u8::try_from(index + 1).expect("few"),
            u8::try_from(settings.len()).expect("few"),
            &body,
        ));
    }
    bytes
}

fn model() -> impl Strategy<Value = Model> {
    let endpoint = (1_u8..=15, any::<bool>(), 0_u8..4, 1_u16..=1024).prop_map(
        |(number, inward, attributes, packet)| {
            (number | if inward { 0x80 } else { 0 }, attributes, packet)
        },
    );
    let setting = (
        any::<u8>(),
        any::<u8>(),
        any::<(u8, u8, u8)>(),
        prop::collection::vec(endpoint, 0..6),
    );
    // A model repeats nothing: each setting once, each endpoint number
    // once in its configuration -- the first of each kept.
    let configuration = prop::collection::vec(setting, 0..6).prop_map(|settings| {
        let mut named = Vec::new();
        let mut numbers = Vec::new();
        let mut kept = Vec::new();
        for (number, alternate, class, endpoints) in settings {
            if named.contains(&(number, alternate)) {
                continue;
            }
            named.push((number, alternate));
            let endpoints: Vec<(u8, u8, u16)> = endpoints
                .into_iter()
                .filter(|(address, _, _)| {
                    let fresh = !numbers.contains(&(address & 0x0f));
                    numbers.push(address & 0x0f);
                    fresh
                })
                .collect();
            kept.push((number, alternate, class, endpoints));
        }
        kept
    });
    prop::collection::vec(configuration, 0..4)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    // Requirement: SC-6, the reader is total -- any bytes are read or
    // refused, never a panic. Technique: property over arbitrary input,
    // and over the LiDE 400's bytes with one byte changed.
    #[test]
    fn any_bytes_are_read_or_refused(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = descriptor::read(&bytes);
    }

    #[test]
    fn the_lide_400_with_any_one_byte_changed_is_read_or_refused(at in 0_usize..149, byte in any::<u8>()) {
        let mut bytes = lide_400();
        bytes[at] = byte;
        if let Ok(read) = descriptor::read(&bytes) {
            for configuration in &read.configurations {
                prop_assert!(configuration.settings.len() <= descriptor::MOST_SETTINGS);
                let _ = ippusb::interfaces(configuration);
            }
        }
    }

    // Requirement: the reader reads what was written. Technique: property,
    // a round trip through a model; oracle: the model itself.
    #[test]
    fn descriptors_written_from_a_model_read_back_as_the_model(model in model()) {
        let read = descriptor::read(&written(&model)).expect("read");
        prop_assert_eq!(read.configurations.len(), model.len());
        for (configuration, settings) in read.configurations.iter().zip(&model) {
            prop_assert_eq!(configuration.settings.len(), settings.len());
            for (setting, (number, alternate, class, endpoints)) in configuration.settings.iter().zip(settings) {
                prop_assert_eq!((setting.interface, setting.alternate), (*number, *alternate));
                prop_assert_eq!((setting.class, setting.subclass, setting.protocol), *class);
                let addresses: Vec<u8> = setting.endpoints.iter().map(|endpoint| endpoint.address).collect();
                let written: Vec<u8> = endpoints.iter().map(|(address, _, _)| *address).collect();
                prop_assert_eq!(addresses, written);
            }
        }
    }
}

/// A device's directory under `sysfs`'s `bus/usb/devices`, its files as
/// `files` names them.
fn plugged(sysfs: &Path, port: &str, files: &[(&str, &[u8])]) {
    let directory = sysfs.join("bus/usb/devices").join(port);
    std::fs::create_dir_all(&directory).expect("a directory");
    for (name, bytes) in files {
        std::fs::write(directory.join(name), bytes).expect("written");
    }
}

/// The `LiDE 400`'s files, as sysfs gives them.
fn lide_400_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("busnum", b"1\n".to_vec()),
        ("devnum", b"2\n".to_vec()),
        ("descriptors", lide_400()),
        ("bConfigurationValue", b"1\n".to_vec()),
        ("manufacturer", b"Canon\n".to_vec()),
        ("product", b"LiDE 400\n".to_vec()),
    ]
}

fn borrowed<'a>(files: &'a [(&'static str, Vec<u8>)]) -> Vec<(&'static str, &'a [u8])> {
    files
        .iter()
        .map(|(name, bytes)| (*name, bytes.as_slice()))
        .collect()
}

// Requirement: SC-1, a device is found as sysfs lists it, nothing opened
// but sysfs's files. Technique: specification; oracle: the kernel's ABI
// documentation of sysfs-bus-usb, and the LiDE 400's own files.
#[test]
fn the_devices_attached_are_listed_by_port_as_sysfs_says_them() {
    let sysfs = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
        "CARGO_TARGET_TMPDIR"
    ))
    .expect("a directory of the test's own");
    plugged(sysfs.path(), "1-1", &borrowed(&lide_400_files()));
    // A root hub, and the LiDE 400's interfaces, are no devices of a port.
    plugged(sysfs.path(), "usb1", &[("busnum", b"1\n".as_slice())]);
    plugged(
        sysfs.path(),
        "1-1:1.0",
        &[("bInterfaceNumber", b"00\n".as_slice())],
    );
    // An unconfigured device, with a serial number and no strings else.
    let files = lide_400_files();
    let mut unconfigured = borrowed(&files);
    unconfigured.retain(|(name, _)| !matches!(*name, "manufacturer" | "product"));
    unconfigured.push(("serial", b"KM0123\n".as_slice()));
    unconfigured[1] = ("devnum", b"7\n".as_slice());
    unconfigured[3] = ("bConfigurationValue", b"\n".as_slice());
    plugged(sysfs.path(), "2-1.4", &unconfigured);
    let (listed, unread) = attached::listed(sysfs.path());
    assert!(unread.is_empty(), "{unread:?}");
    assert_eq!(listed.len(), 2);
    let lide = &listed[0];
    assert_eq!(
        (
            lide.port.as_str(),
            lide.bus,
            lide.number,
            lide.configuration
        ),
        ("1-1", 1, 2, Some(1))
    );
    assert_eq!(lide.manufacturer.as_deref(), Some("Canon"));
    assert_eq!(lide.product.as_deref(), Some("LiDE 400"));
    assert_eq!(lide.serial, None);
    assert_eq!(lide.device.product, 0x1912);
    assert_eq!(
        attached::node(Path::new("/dev/bus/usb"), lide.bus, lide.number),
        Path::new("/dev/bus/usb/001/002")
    );
    let other = &listed[1];
    assert_eq!(
        (other.port.as_str(), other.number, other.configuration),
        ("2-1.4", 7, None)
    );
    assert_eq!(
        (other.manufacturer.as_deref(), other.serial.as_deref()),
        (None, Some("KM0123"))
    );
}

// Requirement: a device whose files do not read is passed over with why,
// never guessed at. Technique: partition, each file broken alone.
#[test]
fn a_device_whose_files_do_not_read_is_passed_over_with_why() {
    let broken = |name: &'static str, bytes: Option<&'static [u8]>| {
        let sysfs = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
            "CARGO_TARGET_TMPDIR"
        ))
        .expect("a directory of the test's own");
        let mut files = lide_400_files();
        files.retain(|(file, _)| *file != name);
        if let Some(bytes) = bytes {
            files.push((name, bytes.to_vec()));
        }
        plugged(sysfs.path(), "3-2", &borrowed(&files));
        let (listed, unread) = attached::listed(sysfs.path());
        assert_eq!(listed, []);
        unread
            .into_iter()
            .map(|error| atomos_error::said(&error))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        broken("busnum", None),
        ["3-2: busnum could not be read: entity not found"]
    );
    assert_eq!(
        broken("devnum", Some(b"two\n")),
        ["3-2: devnum does not say a number"]
    );
    assert_eq!(
        broken("bConfigurationValue", Some(b"300\n")),
        ["3-2: bConfigurationValue does not say a number"]
    );
    assert_eq!(
        broken("bConfigurationValue", Some(b"one\n")),
        ["3-2: bConfigurationValue does not say a number"]
    );
    assert_eq!(
        broken("descriptors", Some(b"\x12\x01")),
        ["3-2: its descriptors do not read: the bytes do not begin with a device descriptor"]
    );
    // A file that cannot be opened as one: a directory in its place.
    let sysfs = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
        "CARGO_TARGET_TMPDIR"
    ))
    .expect("a directory of the test's own");
    plugged(sysfs.path(), "3-2", &borrowed(&lide_400_files()));
    let product = sysfs.path().join("bus/usb/devices/3-2/product");
    std::fs::remove_file(&product).expect("removed");
    std::fs::create_dir(&product).expect("a directory");
    let (listed, unread) = attached::listed(sysfs.path());
    assert_eq!(listed, []);
    assert!(
        matches!(
            &unread[..],
            [Unread::File {
                file: "product",
                ..
            }]
        ),
        "{unread:?}"
    );
    // A file that cannot be opened at all: a link that loops.
    let sysfs = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
        "CARGO_TARGET_TMPDIR"
    ))
    .expect("a directory of the test's own");
    plugged(sysfs.path(), "3-2", &borrowed(&lide_400_files()));
    let manufacturer = sysfs.path().join("bus/usb/devices/3-2/manufacturer");
    std::fs::remove_file(&manufacturer).expect("removed");
    std::os::unix::fs::symlink(&manufacturer, &manufacturer).expect("a loop");
    let (listed, unread) = attached::listed(sysfs.path());
    assert_eq!(listed, []);
    assert!(
        matches!(
            &unread[..],
            [Unread::File {
                file: "manufacturer",
                ..
            }]
        ),
        "{unread:?}"
    );
    // A device whose configuration sysfs does not say -- no file at all --
    // is listed unconfigured.
    let sysfs = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
        "CARGO_TARGET_TMPDIR"
    ))
    .expect("a directory of the test's own");
    let mut files = lide_400_files();
    files.retain(|(file, _)| *file != "bConfigurationValue");
    plugged(sysfs.path(), "3-3", &borrowed(&files));
    let (listed, unread) = attached::listed(sysfs.path());
    assert!(unread.is_empty(), "{unread:?}");
    assert_eq!(listed[0].configuration, None);
    // No sysfs at all: nothing attached.
    let (listed, unread) = attached::listed(&sysfs.path().join("nowhere"));
    assert!(listed.is_empty() && unread.is_empty());
}

// Requirement: a file is read up to its bound. Technique: boundary; a
// string past MOST_TEXT is cut there, descriptors past MOST_DESCRIPTORS
// read as far as the bound holds them.
#[test]
fn each_file_is_read_up_to_its_bound() {
    let sysfs = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
        "CARGO_TARGET_TMPDIR"
    ))
    .expect("a directory of the test's own");
    let mut files = lide_400_files();
    let long = vec![b'x'; 2000];
    files.push(("serial", long));
    let mut descriptors = lide_400();
    descriptors.resize(70_000, 0);
    files[2] = ("descriptors", descriptors);
    plugged(sysfs.path(), "1-2", &borrowed(&files));
    let (listed, unread) = attached::listed(sysfs.path());
    assert!(unread.is_empty(), "{unread:?}");
    assert_eq!(
        listed[0].serial.as_ref().map(String::len),
        Some(usize::try_from(attached::MOST_TEXT).expect("small"))
    );
}

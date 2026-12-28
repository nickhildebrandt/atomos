// SPDX-License-Identifier: Apache-2.0

//! A device's announcements by multicast DNS and SSDP and a client hearing
//! them, as the prober's two sides of a reflection are (docs/boot/testd.md:
//! `reflected`): the daemon's `announce` in a network namespace the test
//! makes, and its `hear-reflections` in this one, a wire between them. No
//! reflector stands between the two, so the device's own address is the
//! one the client hears from -- where the machine's would be -- and what it
//! hears is what a reflector that passed everything would send: by
//! multicast DNS each announcement, by SSDP each announcement and the
//! answer to each of the client's two searches, sent back to the port it
//! searched from.

use atomos_dns::message::{Data, TYPE_SRV};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The daemon.
const DAEMON: &str = env!("CARGO_BIN_EXE_atomos-testd");

/// Two namespaces: this one, the client's, at 10.40.0.1; the device's, at
/// 10.40.0.2, a wire between them. The client hears by the protocol the
/// second argument names for as long as the third says, and the device,
/// given half a second to let it join its group, runs the daemon with the
/// arguments after them; what the device said, then what the client
/// heard, is said last.
const SCRIPT: &str = r#"
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
testd="$1"
protocol="$2"
hearing="$3"
shift 3
here=/proc/$$/ns/net
unshare --net sleep 120 & device=$!
tries=0
until [ "$(readlink /proc/$device/ns/net)" != "$(readlink $here)" ]; do
    tries=$((tries + 1)); [ $tries -lt 200 ] || { echo "no namespace"; exit 1; }; sleep 0.05
done
s() { nsenter --net=/proc/$device/ns/net "$@"; }
ip link set lo up; s ip link set lo up
ip link add wire type veth peer name lan netns $device
ip address add 10.40.0.1/24 dev wire; ip link set wire up
s ip address add 10.40.0.2/24 dev lan; s ip link set lan up
"$testd" hear-reflections "$protocol" 10.40.0.1 10.40.0.2 "$hearing" > heard &
client=$!
sleep 0.5
s "$testd" "$@"
wait $client
cat heard
"#;

/// What the device said, running the daemon with `device`, and what the
/// client heard by `protocol` for `hearing` milliseconds: each datagram,
/// as `heard` or `answered`, and its bytes.
fn heard(protocol: &str, hearing: u64, device: &[&str]) -> (Vec<String>, Vec<(String, Vec<u8>)>) {
    let scratch = tempfile::tempdir().expect("a directory");
    let ran = Run::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
            SCRIPT,
            "sh",
            DAEMON,
            protocol,
            &hearing.to_string(),
        ])
        .args(device)
        .current_dir(scratch.path())
        .timeout(Timeout::Start)
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(
        ran.status.success(),
        "{protocol}: {said}{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let mut device_said = Vec::new();
    let mut client_heard = Vec::new();
    for line in said.lines() {
        match line.split_once('\t') {
            Some((word @ ("heard" | "answered"), bytes)) => {
                client_heard.push((
                    word.to_owned(),
                    atomos_hexadecimal::decode::<Vec<u8>>(bytes).expect("hexadecimal"),
                ));
            }
            _ => device_said.push(line.to_owned()),
        }
    }
    (device_said, client_heard)
}

/// The device the tests announce, at port 80 of its address.
const DEVICE: &str = "seen-1,tcp/80,10.40.0.2";

#[test]
#[ignore = "an oracle: needs unshare, nsenter and ip, and the mechanism stage runs it"]
fn a_device_s_multicast_dns_announcements_are_heard_from_its_address() {
    // Technique: a system test of the two commands over a real wire.
    // Oracle: RFC 6762 section 8.3 -- the device announces itself three
    // times, a second apart, each an unsolicited response the client
    // reads as the reflector reads one, with the service's SRV at its port.
    let (_, heard) = heard("mdns", 4_000, &["announce", "mdns", "10.40.0.2", DEVICE]);
    assert_eq!(heard.len(), 3, "{heard:?}");
    for (word, datagram) in &heard {
        assert_eq!(word, "heard");
        let message = atomos_dns::message::read(datagram).expect("a multicast DNS message");
        assert!(
            message
                .answers
                .iter()
                .any(|record| record.kind() == TYPE_SRV
                    && matches!(record.data, Data::Service { port: 80, .. })
                    && record.name.to_string() == "seen-1._atomos-probe._tcp.local"),
            "{message:?}"
        );
    }
}

#[test]
#[ignore = "an oracle: needs unshare, nsenter and ip, and the mechanism stage runs it"]
fn a_device_s_ssdp_announcements_and_answers_to_the_client_s_searches_are_heard() {
    // Technique: a system test of the two commands over a real wire.
    // Oracle: UDA 2.0 sections 1.2.2 and 1.3 -- three announcements to the
    // group, and an answer to each of the client's two searches sent to
    // the port it searched from, each naming the device at its `LOCATION`.
    let (_, heard) = heard("ssdp", 7_000, &["announce", "ssdp", "10.40.0.2", DEVICE]);
    let of = |kind: &str| -> Vec<atomos_reflect::ssdp::Message> {
        heard
            .iter()
            .filter(|(word, _)| word == kind)
            .map(|(_, datagram)| atomos_reflect::ssdp::read(datagram).expect("an SSDP message"))
            .collect()
    };
    let (announced, answered) = (of("heard"), of("answered"));
    assert_eq!((announced.len(), answered.len()), (3, 2), "{heard:?}");
    for message in announced.iter().chain(&answered) {
        assert_eq!(
            message.location().map(|location| location.at.to_string()),
            Some("10.40.0.2:80".to_owned())
        );
    }
    assert!(
        announced
            .iter()
            .all(|message| message.kind() == atomos_reflect::ssdp::Kind::Notify)
    );
    assert!(
        answered
            .iter()
            .all(|message| message.kind() == atomos_reflect::ssdp::Kind::Answer)
    );
}

#[test]
#[ignore = "an oracle: needs unshare, nsenter and ip, and the mechanism stage runs it"]
fn a_flood_of_one_device_s_announcements_is_sent_paced_and_heard_whole() {
    // Technique: a system test of the flood over a real wire, nothing
    // limiting it. Oracle: the flood's own account -- two hundred sent,
    // paced over two and a half seconds -- and the client's: every one of
    // them heard, as no budget stands between them.
    let (said, heard) = heard(
        "mdns",
        4_000,
        &["flood-announcements", "10.40.0.2", "200", DEVICE],
    );
    let sent = said.last().expect("the flood said what it sent");
    let fields: Vec<&str> = sent.split('\t').collect();
    let ["sent", "200", took] = fields[..] else {
        panic!("{sent:?}");
    };
    let took: u64 = took.parse().expect("milliseconds");
    assert!((2_400..3_500).contains(&took), "{sent}");
    assert_eq!(heard.len(), 200);
}

#[test]
fn each_reflection_command_refuses_what_it_does_not_take_and_says_what_it_takes() {
    // Technique: equivalence partitioning of each command's arguments --
    // none, and a protocol or an address it cannot read -- all refused
    // before any socket is opened. Oracle: docs/boot/testd.md's grammar of
    // the three commands, and §6: a refusal ends the program with a failure
    // and says, on its standard error, what the command takes.
    for (arguments, said) in [
        (
            &["announce"][..],
            "announce: announce takes mdns or ssdp, the address it announces from",
        ),
        (
            &["announce", "llmnr", "10.40.0.2", "seen-1,tcp/80,10.40.0.2"],
            "announce: announce takes mdns or ssdp",
        ),
        (
            &["hear-reflections", "mdns", "10.40.0.1", "10.40.0.2"],
            "hear-reflections: hear-reflections takes mdns or ssdp, the address it hears at",
        ),
        (
            &[
                "flood-announcements",
                "10.40.0.2",
                "many",
                "seen-1,tcp/80,10.40.0.2",
            ],
            "flood-announcements: flood-announcements takes the address it floods from",
        ),
    ] {
        let out = Run::new(DAEMON)
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(1), "{arguments:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.starts_with(said), "{arguments:?}: {stderr}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "", "{arguments:?}");
    }
}

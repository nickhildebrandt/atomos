// SPDX-License-Identifier: Apache-2.0

//! The overlap model of two sockets held to the kernel the tests run on
//! (roadmap M3.163; the draft decision on conflict detection, point 2:
//! "`listen:` overlaps by the kernel's own rule, held to the kernel by a
//! property test that binds both sockets in a private network namespace").
//!
//! Each pair of keys is bound as the keys say, the first and then the
//! second -- a TCP socket and a Unix socket of a connected type made to
//! listen, as a key is a socket listened on -- and the kernel's verdict is
//! whether it refuses the second with `EADDRINUSE`, at its bind or its
//! `listen`; [`SocketKey::overlaps`] must say the same of every pair, in
//! either order. Any other refusal fails the test: a key the kernel cannot
//! bind by itself is no key (the vocabulary's introduction in
//! `socket.rs`).
//!
//! **Where.** Every test runs itself again in a user namespace of its own
//! that maps the person to root and the person's subordinate ids beside
//! (`unshare --map-root-user --map-auto --net`, through `newuidmap` and
//! `newgidmap`), so that a socket can belong to another user --
//! `SO_REUSEPORT` shares a port between sockets of one user alone -- and in
//! a network namespace of its own, which stands for the machine's (`host`).
//! There it makes a second card (`card0`, a dummy, beside the loopback,
//! with `ip`), a second network namespace on a thread of its own, which
//! stands for `netns=n` (a socket is the namespace's its maker is in,
//! whichever thread binds it), and allows non-local binds in both
//! (`ip_nonlocal_bind`), so that an address binds on any card and whether
//! it is on one never decides a verdict: the model's premise, that an
//! address is one the machine binds.
//!
//! **Each pair on names of its own.** A close is not the moment a socket is
//! let go (CONTRIBUTING §5d rule 42): each pair is bound on ports, Unix
//! paths and abstract names no recent pair used, drawn from a counter and
//! mapped one to one from the keys' own, so that whether two keys name one
//! port, path or name is kept and nothing of an earlier pair is met.
//!
//! **What varies besides the keys.** What a key leaves open changes no
//! bind, and the generated pairs vary it (a metamorphic relation: one key,
//! many binds, one verdict): `IPV6_V6ONLY` on an IPv6 address that is
//! neither `::` nor IPv4-mapped, `SO_REUSEADDR` on a TCP socket, the user
//! of a socket that does not share its port, and the type of a Unix socket
//! on a path.

use std::cell::Cell;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};

use atomos_interface_name::InterfaceName;
use atomos_objects::{
    InetSocket, NetworkNamespace, Port, SocketKey, SocketPath, Transport, UnixType,
};
use atomos_syscall::net::{self, AddressFamily, SocketAddrUnix, SocketType, sockopt};
use atomos_syscall_process::Errno;
use atomos_syscall_process::netdevice;
use atomos_syscall_process::thread::UnshareFlags;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;
use proptest::test_runner::{TestCaseError, TestRunner};

/// Set where a test runs inside its namespaces.
const INSIDE: &str = "ATOMOS_COMPOSITION_OVERLAP_INSIDE";

/// The second card of the namespace that stands for the machine's.
const CARD: &str = "card0";

/// The lowest port a pair is bound on, and how many there are from it.
const PORTS: (u16, u16) = (1024, 64_512);

/// Runs `inside` in a user namespace that maps the person's subordinate
/// ids and a network namespace of its own: the test `name` runs itself
/// again there, and passes where it passed there.
fn namespaced(name: &str, inside: fn()) {
    if std::env::var_os(INSIDE).is_some() {
        inside();
        return;
    }
    let program = std::env::current_exe()
        .unwrap_or_else(|error| panic!("the test's own binary: {}", atomos_error::said(&error)));
    let arguments: Vec<OsString> = ["--map-root-user", "--map-auto", "--net"]
        .into_iter()
        .map(OsString::from)
        .chain([program.into_os_string()])
        .chain(
            ["--exact", name, "--nocapture", "--test-threads=1"]
                .into_iter()
                .map(OsString::from),
        )
        .collect();
    let out = Run::new("unshare")
        .args(arguments)
        .env(INSIDE, "1")
        .timeout(Timeout::Start)
        .stderr_to_stdout()
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

/// Non-local binds allowed in the network namespace of the calling thread
/// (ip(7), ipv6(7): `ip_nonlocal_bind`).
fn nonlocal() {
    for family in ["ipv4", "ipv6"] {
        let file = format!("/proc/sys/net/{family}/ip_nonlocal_bind");
        std::fs::write(&file, "1")
            .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
    }
}

/// A thread of the process in a network namespace of its own, making the
/// sockets of keys in `netns=n`.
struct Elsewhere {
    asked: Sender<(AddressFamily, SocketType)>,
    made: Receiver<Result<OwnedFd, Errno>>,
}

impl Elsewhere {
    /// The thread, once its namespace allows non-local binds.
    fn entered() -> Self {
        let (asked, asking) = mpsc::channel::<(AddressFamily, SocketType)>();
        let (making, made) = mpsc::channel();
        let (ready, entered) = mpsc::channel();
        std::thread::spawn(move || {
            let unshared = atomos_syscall_process::thread::unshare(UnshareFlags::NEWNET);
            if unshared.is_ok() {
                nonlocal();
            }
            if ready.send(unshared).is_ok() {
                for (family, kind) in asking {
                    if making.send(net::socket(family, kind, None)).is_err() {
                        break;
                    }
                }
            }
        });
        entered
            .recv()
            .unwrap_or_else(|_| panic!("the second network namespace's thread ended"))
            .unwrap_or_else(|errno| panic!("a second network namespace: {errno:?}"));
        Self { asked, made }
    }

    /// A socket of `family` and `kind` in the thread's namespace.
    fn socket(&self, family: AddressFamily, kind: SocketType) -> OwnedFd {
        self.asked
            .send((family, kind))
            .unwrap_or_else(|_| panic!("the second network namespace's thread ended"));
        self.made
            .recv()
            .unwrap_or_else(|_| panic!("the second network namespace's thread ended"))
            .unwrap_or_else(|errno| panic!("a socket in the second namespace: {errno:?}"))
    }
}

/// Where the sockets of a run are made, and the names each pair binds.
struct Places {
    /// The second network namespace's maker.
    elsewhere: Elsewhere,
    /// The test's directory, its Unix sockets' paths in it.
    _directory: tempfile::TempDir,
    /// The directory held open: a socket is bound through its descriptor,
    /// `/proc/self/fd/N` (§5d rule 31), whatever its path's length.
    held: std::fs::File,
    /// The pairs bound so far.
    pairs: Cell<u32>,
}

impl Places {
    /// The places a test inside its namespaces binds in: `card0` made, both
    /// namespaces allowing non-local binds, and a directory for paths.
    fn made() -> Self {
        nonlocal();
        let out = Run::new("ip")
            .args(["link", "add", CARD, "type", "dummy"])
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stderr_to_stdout()
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            out.status.success(),
            "ip link add {CARD} type dummy: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let directory = tempfile::Builder::new()
            .prefix("atomos-composition-overlap-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let held = std::fs::File::open(directory.path())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        Self {
            elsewhere: Elsewhere::entered(),
            _directory: directory,
            held,
            pairs: Cell::new(0),
        }
    }

    /// The names of the next pair.
    fn next(&self) -> Pair<'_> {
        let number = self.pairs.get();
        self.pairs.set(number.wrapping_add(1));
        Pair {
            places: self,
            number,
        }
    }
}

/// The names one pair binds on: its own ports, paths and abstract names.
#[derive(Clone, Copy)]
struct Pair<'p> {
    places: &'p Places,
    number: u32,
}

impl Pair<'_> {
    /// The port the pair binds for the key's `port`: one of its own for
    /// each of the keys' ports, 4000 and 4001, the same for the same.
    fn port(self, port: Port) -> u16 {
        let second = match port.number.get() {
            4000 => 0,
            4001 => 1,
            other => panic!("{other} is none of the test's ports"),
        };
        let slot = (u64::from(self.number) * 2 + second) % u64::from(PORTS.1);
        PORTS.0 + u16::try_from(slot).unwrap_or_else(|_| panic!("{slot} is past the ports"))
    }

    /// Where the pair binds the Unix socket of `path`.
    fn path(self, path: &SocketPath) -> PathBuf {
        PathBuf::from(format!(
            "/proc/self/fd/{}/{}-{}",
            self.places.held.as_raw_fd(),
            self.number,
            path.path().text().replace('/', "%")
        ))
    }

    /// The abstract name the pair binds for `name`.
    fn name(self, name: &str) -> String {
        format!("{}-{name}", self.number)
    }

    /// A socket of `family` and `kind` in `namespace`.
    fn socket(
        self,
        namespace: &NetworkNamespace,
        family: AddressFamily,
        kind: SocketType,
    ) -> OwnedFd {
        match namespace {
            NetworkNamespace::Host => net::socket(family, kind, None)
                .unwrap_or_else(|errno| panic!("a socket: {errno:?}")),
            NetworkNamespace::Named(_) => self.places.elsewhere.socket(family, kind),
        }
    }
}

/// What a key leaves open, which changes no bind (the module's
/// introduction).
#[derive(Debug, Clone, Copy)]
struct Leeway {
    /// `IPV6_V6ONLY` on an IPv6 address that is neither `::` nor
    /// IPv4-mapped.
    v6only: bool,
    /// `SO_REUSEADDR` on a TCP socket.
    reuse_address: bool,
    /// The user of a socket that does not share its port.
    user: u32,
    /// The type of a Unix socket on a path.
    kind: UnixType,
}

impl Default for Leeway {
    fn default() -> Self {
        Self {
            v6only: false,
            reuse_address: false,
            user: 0,
            kind: UnixType::Stream,
        }
    }
}

/// A Unix socket's type as the kernel's call names it.
fn unix_type(kind: UnixType) -> SocketType {
    match kind {
        UnixType::Stream => SocketType::STREAM,
        UnixType::Datagram => SocketType::DGRAM,
        UnixType::SequencedPacket => SocketType::SEQPACKET,
    }
}

/// The Unix socket `made`, bound to `address`, and listening where its type
/// takes connections.
fn unix_bound(made: OwnedFd, address: &SocketAddrUnix, kind: UnixType) -> Result<OwnedFd, Errno> {
    net::bind(&made, address)?;
    if kind != UnixType::Datagram {
        net::listen(&made, 1)?;
    }
    Ok(made)
}

/// The socket `key` says, made with `leeway` on the pair's names, bound --
/// and listening where it takes connections -- or what the kernel answered
/// its bind or its `listen`. Every other step must succeed.
fn bound(key: &SocketKey, leeway: Leeway, pair: Pair<'_>) -> Result<OwnedFd, Errno> {
    match key {
        SocketKey::Inet(socket) => inet(socket, leeway, pair),
        SocketKey::Unix(path) => {
            let made = pair.socket(
                &NetworkNamespace::Host,
                AddressFamily::UNIX,
                unix_type(leeway.kind),
            );
            let address = SocketAddrUnix::new(pair.path(path))
                .unwrap_or_else(|errno| panic!("{key}'s address: {errno:?}"));
            unix_bound(made, &address, leeway.kind)
        }
        SocketKey::Abstract {
            namespace,
            kind,
            name,
        } => {
            let made = pair.socket(namespace, AddressFamily::UNIX, unix_type(*kind));
            let address = SocketAddrUnix::new_abstract_name(pair.name(name.text()).as_bytes())
                .unwrap_or_else(|errno| panic!("{key}'s address: {errno:?}"));
            unix_bound(made, &address, *kind)
        }
    }
}

/// [`bound`] for an internet socket.
fn inet(socket: &InetSocket, leeway: Leeway, pair: Pair<'_>) -> Result<OwnedFd, Errno> {
    let set = |what: &str, done: Result<(), Errno>| {
        done.unwrap_or_else(|errno| panic!("{socket}: {what}: {errno:?}"));
    };
    let address = socket.endpoint().address();
    let (family, kind) = (
        match address {
            IpAddr::V4(_) => AddressFamily::INET,
            IpAddr::V6(_) => AddressFamily::INET6,
        },
        match socket.port().transport {
            Transport::Tcp => SocketType::STREAM,
            Transport::Udp => SocketType::DGRAM,
        },
    );
    let made = pair.socket(socket.namespace(), family, kind);
    if let IpAddr::V6(address) = address {
        let open = !address.is_unspecified() && address.to_ipv4_mapped().is_none();
        set(
            "IPV6_V6ONLY",
            sockopt::set_ipv6_v6only(&made, socket.endpoint().only() || (open && leeway.v6only)),
        );
    }
    let tcp = socket.port().transport == Transport::Tcp;
    set(
        "SO_REUSEADDR",
        sockopt::set_socket_reuseaddr(
            &made,
            socket.sharing().reuse_address || (tcp && leeway.reuse_address),
        ),
    );
    let user = match socket.sharing().reuse_port {
        Some(user) => {
            set("SO_REUSEPORT", sockopt::set_socket_reuseport(&made, true));
            user
        }
        None => leeway.user,
    };
    // The socket's owner is the one `SO_REUSEPORT` compares (sock_i_uid).
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the socket this test bound, given the user its port compares"
    )]
    std::os::unix::fs::fchown(&made, Some(user), None).unwrap_or_else(|error| {
        panic!("{socket}: owned by {user}: {}", atomos_error::said(&error))
    });
    let scope = match socket.device() {
        Some(device) => {
            let card = InterfaceName::read(device.text().as_bytes()).unwrap_or_else(|error| {
                panic!("{socket}: {device}: {}", atomos_error::said(&error))
            });
            set(
                "SO_BINDTODEVICE",
                sockopt::set_socket_bindtodevice(&made, Some(&card)),
            );
            netdevice::name_to_index(&made, &card)
                .unwrap_or_else(|errno| panic!("{socket}: {device}'s index: {errno:?}"))
        }
        None => 0,
    };
    let number = pair.port(socket.port());
    match address {
        IpAddr::V4(address) => net::bind(&made, &SocketAddrV4::new(address, number))?,
        // A link-local address's scope is its device; any other ignores it.
        IpAddr::V6(address) => net::bind(&made, &SocketAddrV6::new(address, number, 0, scope))?,
    }
    if tcp {
        net::listen(&made, 1)?;
    }
    Ok(made)
}

/// Whether the kernel refuses the second of `first` and `second`, each made
/// with its leeway on names of a pair of their own, once the first is
/// bound: `EADDRINUSE`.
fn refused(
    (first, first_leeway): (&SocketKey, Leeway),
    (second, second_leeway): (&SocketKey, Leeway),
    places: &Places,
) -> bool {
    let pair = places.next();
    let _held = bound(first, first_leeway, pair)
        .unwrap_or_else(|errno| panic!("{first} is not bound by itself: {errno:?}"));
    match bound(second, second_leeway, pair) {
        Ok(_) => false,
        Err(errno) if errno.kind() == ErrorKind::AddrInUse => true,
        Err(errno) => panic!("{second} beside {first}: {errno:?}"),
    }
}

/// The kernel's release, said beside a verdict that is not the model's.
fn kernel() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease").map_or_else(
        |error| atomos_error::said(&error),
        |text| text.trim().to_owned(),
    )
}

/// The key `text` spells.
fn key(text: &str) -> SocketKey {
    SocketKey::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Every ordered pair of `keys`, `pairs` of them, bound and judged; each
/// pair the model judges otherwise than the kernel, said.
fn judged(keys: &[SocketKey], pairs: usize) {
    let places = Places::made();
    let mut judged = 0_usize;
    let mut wrong = Vec::new();
    for first in keys {
        for second in keys {
            judged += 1;
            let kernel = refused(
                (first, Leeway::default()),
                (second, Leeway::default()),
                &places,
            );
            if first.overlaps(second) != kernel {
                wrong.push(format!("{first} then {second}: the kernel says {kernel}"));
            }
        }
    }
    assert_eq!(judged, pairs, "the domain changed");
    assert!(
        wrong.is_empty(),
        "on Linux {}, {} of {judged} pairs are not as the model says:\n{}",
        kernel(),
        wrong.len(),
        wrong.join("\n")
    );
}

/// Every key of the machine's namespace on one port of `transport`: each
/// kind of address the overlap rule tells apart -- both wildcards, `::`
/// taking IPv6 alone, two addresses of each family, the loopbacks, the
/// address Linux gives an IPv6 socket's IPv4 side (`127.0.0.6`), an IPv4
/// group and the broadcast, IPv4-mapped ones and the mapped wildcard, a
/// link-local address and IPv6 groups -- on no card, the loopback and
/// `card0`, sharing the port in every way a key of the transport can. A
/// text the vocabulary refuses (a scoped address on no card, a TCP socket
/// on an IPv6 group) is no key and is left out.
fn every_key(transport: Transport) -> Vec<SocketKey> {
    let addresses = [
        "0.0.0.0",
        "192.0.2.1",
        "192.0.2.2",
        "127.0.0.1",
        "127.0.0.6",
        "224.0.0.251",
        "255.255.255.255",
        "[::]",
        "[::];v6only",
        "[2001:db8::1]",
        "[2001:db8::2]",
        "[::1]",
        "[::ffff:192.0.2.1]",
        "[::ffff:0.0.0.0]",
        "[::ffff:224.0.0.251]",
        "[fe80::1]",
        "[ff02::fb]",
        "[ff05::1]",
    ];
    let reuse_address: &[&str] = match transport {
        Transport::Tcp => &[""],
        Transport::Udp => &["", ";reuseaddr"],
    };
    let mut keys = Vec::new();
    for address in addresses {
        for device in ["", ";device=lo", ";device=card0"] {
            for shared in reuse_address {
                for reuse_port in ["", ";reuseport=0", ";reuseport=1"] {
                    let text = format!(
                        "inet:host:{}/4000:{address}{device}{shared}{reuse_port}",
                        transport.word()
                    );
                    if let Ok(read) = SocketKey::read(&text) {
                        keys.push(read);
                    }
                }
            }
        }
    }
    keys
}

/// Verifies: REQ-RESOURCE-21. Technique: exhaustive over every ordered
/// pair of the TCP keys of one port in the machine's namespace (141 keys,
/// 19,881 pairs), differential against the kernel. Oracle: the kernel the
/// test runs on, each pair bound in a network namespace of the test's own.
#[test]
fn the_model_says_what_the_kernel_does_of_every_pair_of_tcp_sockets_of_one_port() {
    namespaced(
        "the_model_says_what_the_kernel_does_of_every_pair_of_tcp_sockets_of_one_port",
        || judged(&every_key(Transport::Tcp), 141 * 141),
    );
}

/// Verifies: REQ-RESOURCE-21. Technique: exhaustive over every ordered
/// pair of the UDP keys of one port in the machine's namespace (312 keys,
/// 97,344 pairs), differential against the kernel. Oracle: the kernel the
/// test runs on, each pair bound in a network namespace of the test's own.
#[test]
fn the_model_says_what_the_kernel_does_of_every_pair_of_udp_sockets_of_one_port() {
    namespaced(
        "the_model_says_what_the_kernel_does_of_every_pair_of_udp_sockets_of_one_port",
        || judged(&every_key(Transport::Udp), 312 * 312),
    );
}

/// Verifies: REQ-RESOURCE-21. Technique: exhaustive over every ordered
/// pair of keys of every class in both network namespaces: Unix sockets on
/// two paths, abstract ones of every type on two names, and internet
/// sockets of both transports on two ports, on the wildcard and on an
/// address on the loopback, and sharing their port (30 keys, 900 pairs),
/// differential against the kernel. Oracle: the kernel the test runs on.
#[test]
fn the_model_says_what_the_kernel_does_of_every_pair_of_every_class_and_namespace() {
    namespaced(
        "the_model_says_what_the_kernel_does_of_every_pair_of_every_class_and_namespace",
        || {
            let mut keys: Vec<SocketKey> = ["/run/a", "/run/b"]
                .into_iter()
                .map(|path| key(&format!("unix:{path}")))
                .collect();
            for namespace in ["host", "netns=n"] {
                for kind in UnixType::EVERY {
                    for name in ["a", "b"] {
                        keys.push(key(&format!("abstract:{namespace}:{}:{name}", kind.word())));
                    }
                }
                for port in ["tcp/4000", "udp/4000", "udp/4001"] {
                    for address in ["[::]", "192.0.2.1;device=lo"] {
                        keys.push(key(&format!("inet:{namespace}:{port}:{address}")));
                    }
                }
                for shared in ["tcp/4000:[::];reuseport=1", "udp/4000:0.0.0.0;reuseaddr"] {
                    keys.push(key(&format!("inet:{namespace}:{shared}")));
                }
            }
            judged(&keys, 30 * 30);
        },
    );
}

/// Any key, of every class: both network namespaces, two ports of UDP
/// and one of TCP, addresses of each kind [`every_key`] holds, the cards of
/// each namespace, every sharing, two Unix paths and two abstract names of
/// every type.
fn any_key() -> impl Strategy<Value = SocketKey> {
    let addresses = vec![
        "0.0.0.0",
        "192.0.2.1",
        "127.0.0.1",
        "127.0.0.6",
        "224.0.0.251",
        "[::]",
        "[::];v6only",
        "[2001:db8::1]",
        "[::1]",
        "[::ffff:192.0.2.1]",
        "[::ffff:0.0.0.0]",
        "[fe80::1]",
        "[ff02::fb]",
    ];
    let inet = (
        prop::sample::select(vec!["host", "netns=n"]),
        prop::sample::select(vec!["tcp/4000", "udp/4000", "udp/4001"]),
        prop::sample::select(addresses),
        prop::sample::select(vec!["", ";device=lo", ";device=card0"]),
        prop::sample::select(vec!["", ";reuseaddr"]),
        prop::sample::select(vec!["", ";reuseport=0", ";reuseport=1"]),
    )
        .prop_filter_map(
            "a key the kernel binds in the test's namespaces",
            |(namespace, port, address, device, reuse_address, reuse_port)| {
                // The second namespace has the loopback alone.
                if namespace != "host" && device.contains(CARD) {
                    return None;
                }
                SocketKey::read(&format!(
                    "inet:{namespace}:{port}:{address}{device}{reuse_address}{reuse_port}"
                ))
                .ok()
            },
        );
    let unix = prop::sample::select(vec!["/run/a", "/run/b"])
        .prop_map(|path| key(&format!("unix:{path}")));
    let abstract_ = (
        prop::sample::select(vec!["host", "netns=n"]),
        prop::sample::select(UnixType::EVERY.to_vec()),
        prop::sample::select(vec!["a", "b"]),
    )
        .prop_map(|(namespace, kind, name)| {
            key(&format!("abstract:{namespace}:{}:{name}", kind.word()))
        });
    prop_oneof![8 => inet, 1 => unix, 1 => abstract_]
}

/// Any leeway.
fn any_leeway() -> impl Strategy<Value = Leeway> {
    (
        any::<bool>(),
        any::<bool>(),
        0_u32..3,
        prop::sample::select(UnixType::EVERY.to_vec()),
    )
        .prop_map(|(v6only, reuse_address, user, kind)| Leeway {
            v6only,
            reuse_address,
            user,
            kind,
        })
}

/// Verifies: REQ-RESOURCE-20, REQ-RESOURCE-21. Technique: property over
/// generated pairs of keys of every class and namespace, at the tier's
/// count of cases, differential against the kernel, and metamorphic: each
/// socket made with a generated leeway, as what a key leaves open changes
/// no verdict. Oracle: the kernel the test runs on, both orders of each
/// pair; and every key binds by itself (REQ-RESOURCE-20).
#[test]
fn the_model_says_what_the_kernel_does_of_generated_pairs_however_each_is_made() {
    namespaced(
        "the_model_says_what_the_kernel_does_of_generated_pairs_however_each_is_made",
        || {
            let places = Places::made();
            let pairs = (any_key(), any_leeway(), any_key(), any_leeway());
            let ran = TestRunner::default().run(
                &pairs,
                |(first, first_leeway, second, second_leeway)| {
                    let model = first.overlaps(&second);
                    for (one, another) in [
                        ((&first, first_leeway), (&second, second_leeway)),
                        ((&second, second_leeway), (&first, first_leeway)),
                    ] {
                        let kernel = refused(one, another, &places);
                        if kernel != model {
                            return Err(TestCaseError::fail(format!(
                                "{} ({:?}) then {} ({:?}): the kernel says {kernel}, the \
                                 model {model}",
                                one.0, one.1, another.0, another.1
                            )));
                        }
                    }
                    Ok(())
                },
            );
            if let Err(failure) = ran {
                panic!("on Linux {}: {}", kernel(), atomos_error::said(&failure));
            }
        },
    );
}

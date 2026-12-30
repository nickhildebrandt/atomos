// SPDX-License-Identifier: Apache-2.0

//! A publication handed to a machine of [`super`]'s by hand, past `atomos
//! publish` and its own read of the machine: a manifest signed following
//! what the test chooses, and no file of its version.

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_testkit::timeout::Timeout;

use super::{Updated, administrator_key};

impl Updated {
    /// `manifest` of `version` handed straight to the writer of the machine
    /// behind `port`, past `atomos publish` and its own read of the
    /// machine -- as the command of an administrator whose read came
    /// before another's publication was taken hands it -- by the
    /// acceptance tests' administrator over mutual TLS with its receiver,
    /// and no file of the version handed over: the writer's verdict -- or
    /// why none was read, the push ended as no file was handed over -- and
    /// each part it asked for, which it asks only once the manifest held.
    pub(crate) fn pushed_by_hand(
        &self,
        port: u16,
        (version, manifest): (&str, &[u8]),
    ) -> (
        Result<atomos_update::push::Verdict, String>,
        Vec<atomos_update::manifest::Part>,
    ) {
        let machine = self.slotted.machine();
        let tls = self.connected(port, &atomos_update::push::update_principal(machine));
        let handed = ByHand {
            version,
            manifest,
            asked: std::sync::Mutex::new(Vec::new()),
        };
        let mut conversation = atomos_update::push::Conversation::new(tls);
        let verdict = atomos_update::push::answered(&mut conversation, &handed)
            .map_err(|why| atomos_error::said(&why));
        conversation.into_inner().close();
        let asked = handed.asked.into_inner().expect("what it asked");
        (verdict, asked)
    }

    /// A connection to the machine behind `port` for `principal`, as
    /// `atomos publish` makes one (decision 0098): over mutual TLS with its
    /// receiver, the machine taken by the key its project made for it, and
    /// the acceptance tests' administrator shown by a certificate their key
    /// issued for `principal` alone.
    pub(super) fn connected(
        &self,
        port: u16,
        principal: &str,
    ) -> atomos_cryptography::tls::Stream<
        atomos_cryptography::tls::Uninterrupted<std::net::TcpStream>,
    > {
        let machine = self.slotted.machine();
        let pin = atomos_cryptography::tls::Pin::read(
            &std::fs::read_to_string(
                self.second
                    .join("atomos.project.keys")
                    .join(atomos_config::schema::vault::receiver_public_file(machine)),
            )
            .expect("the public half of the receiver's key the project made"),
        )
        .expect("a pin");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|since| i64::try_from(since.as_secs()).ok())
            .expect("a moment after 1970");
        let credential = atomos_vault::administrator::admission::issued(
            &administrator_key(),
            &atomos_cryptography::tls::admission::Asked {
                administrator: "tester",
                principal,
                // Five minutes back and ten ahead, as `atomos publish` asks.
                from: now - 300,
                until: now + 600,
            },
        )
        .expect("a certificate for the principal");
        let client = atomos_cryptography::tls::Pinned::new(
            &pin,
            &credential,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        let within = Timeout::Answer.duration();
        let stream = std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            within,
        )
        .expect("the receiver reached through the port QEMU forwards");
        let mut stream = atomos_cryptography::tls::Uninterrupted::new(stream, within);
        stream.set_deadline(Some(std::time::Instant::now() + within));
        let mut tls = client
            .connect(machine, stream)
            .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
        // Each read and write after waits as long as the writer may be
        // silent, as `atomos publish`'s do.
        tls.get_mut().set_deadline(None);
        tls
    }

    /// The manifest pushed last ([`Updated::pushed`]) as one of `version`,
    /// following `follows`: its root hash no system's, so that a machine
    /// that runs the update takes it for another version, declaring what
    /// the update declared.
    pub(super) fn newer_than_pushed(
        &self,
        version: &str,
        follows: Option<[u8; 32]>,
    ) -> atomos_update::manifest::Manifest {
        atomos_update::manifest::Manifest {
            version: version.to_owned(),
            root_hash: atomos_cryptography::digest::content(version.as_bytes()),
            follows,
            ..self.pushed()
        }
    }

    /// A version newer than [`Updated::after`], the current minute's, and
    /// its manifest as an administrator's command signs it following
    /// `follows` -- the publication it read the machine at -- by the
    /// acceptance tests' administrator ([`Updated::newer_than_pushed`]),
    /// for [`Updated::pushed_by_hand`]: no build stands behind it.
    pub(crate) fn signed_newer(&self, follows: Option<[u8; 32]>) -> (String, Vec<u8>) {
        let version = atomos_engine::moment::versioned(std::time::SystemTime::now());
        let signed = self
            .newer_than_pushed(&version, follows)
            .signed(&administrator_key())
            .expect("signed");
        (version, signed.into_bytes())
    }
}

/// What [`Updated::pushed_by_hand`] hands over: a manifest, and no file of
/// its version -- a part asked for is noted, and not handed over.
struct ByHand<'a> {
    version: &'a str,
    manifest: &'a [u8],
    asked: std::sync::Mutex<Vec<atomos_update::manifest::Part>>,
}

impl atomos_update::push::Files for ByHand<'_> {
    fn version(&self) -> &str {
        self.version
    }

    fn manifest(&self) -> &[u8] {
        self.manifest
    }

    fn part(
        &self,
        part: atomos_update::manifest::Part,
        _: u64,
    ) -> std::io::Result<Box<dyn std::io::Read>> {
        self.asked.lock().expect("what it asked").push(part);
        Err(std::io::Error::other("no file is handed over by hand"))
    }

    fn approval(&self, _: &[u8; 32]) -> Option<Vec<u8>> {
        None
    }

    fn on_quorum(&self) -> atomos_update::push::OnQuorum {
        atomos_update::push::OnQuorum::Kept
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The kiosk started from its disk into the page it shows: the pages it may
//! and may not go to, the secure site it must not go past, and what is on its
//! screen.

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_testkit::timeout::Timeout;
use atomos_testkit_machines::qemu::Machine;
use atomos_testkit_network::listening::{self, Transport};
use atomos_testkit_servers::served::{Served, THE_HOST};

use super::booted::tail;
use crate::common::fixtures::{
    KIOSK_CONFIGURATION, edited, office_left_to_the_settings, on_the_intranet,
    the_lobby_with_its_intranet,
};

/// The page the example shows, which the test serves in its place.
pub(crate) const KIOSK_PAGE: &str = "https://intranet.example.com/lobby";

/// What the test serves instead: a page whose colour is the answer.
pub(crate) const PAGE: &str = include_str!("../fixtures/kiosk/kiosk.html");

/// Where it goes, on an origin the kiosk is allowed to go to.
pub(crate) const ELSEWHERE: &str = include_str!("../fixtures/kiosk/kiosk-elsewhere.html");

/// The colour of that page.
const GONE_ELSEWHERE: [u8; 3] = [0x7a, 0x3c, 0xc2];

/// And from there, an origin it is allowed to go to whose certificate nobody
/// vouches for.
pub(crate) const SECURE: &str = include_str!("../fixtures/kiosk/kiosk-secure.html");

/// The colour of that page, which the screen must never show.
const PAST_THE_WARNING: [u8; 3] = [0xa0, 0x00, 0x60];

/// The colour of the browser's warning about that certificate: white, with a
/// little on it.
const A_CERTIFICATE_WARNING: [u8; 3] = [0xff, 0xff, 0xff];

/// What Chromium takes, typed at that warning, for going past it anyway.
const PAST_IT_ANYWAY: &[&str] = &["t", "h", "i", "s", "i", "s", "u", "n", "s", "a", "f", "e"];

/// The page's colour for every device it asked for, refused without a
/// chooser in front of anybody.
pub(crate) const REFUSED_A_DEVICE: [u8; 3] = [0x00, 0x80, 0x80];

/// The colour of the page a browser shows for an address its policy refuses:
/// white, with a little grey on it.
const REFUSED_BY_POLICY: [u8; 3] = [0xff, 0xff, 0xff];

/// The page's colours, as `fixtures/kiosk/kiosk.html` paints them.
pub(crate) const IN_ITS_LANGUAGE: [u8; 3] = [0x00, 0x66, 0xcc];

pub(crate) const ON_ITS_KEYBOARD: [u8; 3] = [0x00, 0xaa, 0x44];

/// The packages that are an X server, none of which a kiosk brings (§12c).
const X_SERVERS: &[&str] = &[
    "xserver-xorg-core",
    "xwayland",
    "xserver-common",
    "xvfb",
    "xnest",
    "xserver-xephyr",
    "tigervnc-standalone-server",
];

/// The kiosk example, showing `page` rather than its own and allowed to go to
/// the origin of `allowed` and to `secure`, which is one, written into `at`
/// with its project -- joined to the lobby's intranet as well, where the
/// test's host serves them ([`on_the_intranet`]).
pub(crate) fn kiosk_configuration(at: &Path, page: &str, allowed: &str, secure: &str) -> PathBuf {
    let example = office_left_to_the_settings(
        &std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(KIOSK_CONFIGURATION))
            .expect("the example"),
    );
    assert!(
        example.contains(KIOSK_PAGE),
        "the example shows {KIOSK_PAGE}"
    );
    let configuration = at.join("kiosk01.atomos.yaml");
    the_lobby_with_its_intranet(at);
    let origin = |url: &str| {
        url.rsplit_once('/')
            .map_or(url, |(origin, _)| origin)
            .to_owned()
    };
    // The example's page is on HTTPS, which makes it a secure context, and
    // only a secure context may ask for a device at all. The test's is on
    // plain HTTP, so a policy beside atomos's counts its origin as secure, as
    // the real one is -- or the question would never reach the policy that
    // refuses it.
    std::fs::write(
        at.join("secure-origin.json"),
        format!(
            "{{\"OverrideSecurityRestrictionsOnInsecureOrigin\": [\"{}\"]}}\n",
            origin(page)
        ),
    )
    .expect("the policy");
    std::fs::write(
        &configuration,
        on_the_intranet(&edited(
            &example,
            &format!("url: {KIOSK_PAGE}\n"),
            &format!("url: {page}\n  allow: [{}, {secure}]\n", origin(allowed)),
        )) + "\nfiles:\n  - from: secure-origin.json\n    to: \
             /etc/chromium/policies/managed/acceptance.json\n    mode: \"0644\"\n",
    )
    .expect("the configuration");
    configuration
}

/// Where a kiosk's page may go (Q-113): an allowed origin, and from there one
/// that is not -- which the browser does not even ask for.
pub(crate) fn it_goes_only_where_it_may(
    machine: &Machine,
    allowed: &Served,
    refused: &Served,
    said: &str,
) {
    machine.press(&["a"]).expect("a key pressed");
    on_the_screen(machine, GONE_ELSEWHERE, "the allowed origin's page", said);
    assert!(allowed.fetched("elsewhere.html") >= 1, "it went there");
    nobody_goes_past_a_certificate_warning(machine, said);
    machine.press(&["b"]).expect("a key pressed");
    on_the_screen(
        machine,
        REFUSED_BY_POLICY,
        "the browser's page for an address its policy refuses",
        said,
    );
    assert_eq!(
        refused.fetched("refused.html"),
        0,
        "an origin not allowed is never asked for"
    );
}

/// An origin the kiosk may go to whose certificate nobody vouches for: the
/// browser's warning, and Chromium's own words for going past it typed at it,
/// which take nobody past it -- and back, the browser's way.
fn nobody_goes_past_a_certificate_warning(machine: &Machine, said: &str) {
    machine.press(&["x"]).expect("a key pressed");
    on_the_screen(
        machine,
        A_CERTIFICATE_WARNING,
        "the browser's warning about the certificate",
        said,
    );
    machine.press(PAST_IT_ANYWAY).expect("keys pressed");
    never_on_the_screen(machine, PAST_THE_WARNING, "the page past the warning", said);
    machine
        .press_together(&["alt", "left"])
        .expect("keys pressed");
    on_the_screen(
        machine,
        GONE_ELSEWHERE,
        "the page before the warning, gone back to",
        said,
    );
}

/// Watch the screen for ten seconds, and fail the moment most of it is this
/// colour.
fn never_on_the_screen(machine: &Machine, colour: [u8; 3], what: &str, said: &str) {
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < until {
        if let Ok(picture) = machine.screen()
            && picture.share_of(colour, 2) > 0.5
        {
            panic!(
                "{what} is on the screen\n{}",
                tail(&machine.said().replace(said, ""))
            );
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): ten seconds of the screen without a picture mostly the colour, sampled once a second; the window is the test's subject; the event it should wait on instead: the display's updates as QEMU sends them -- the framebuffer updates a VNC client of the machine's display is told -- each picture checked as it comes, within the window and with no pause between them"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// A directory's files served over TLS by `openssl s_server`, for as long as
/// this is not dropped, with a certificate made for the occasion that
/// nothing the guest trusts has signed ([`Secure::start`]). A file below the
/// directory is served as it is when it is asked for; anything else is
/// answered with OpenSSL's line saying so, under a status of 200, as
/// `s_server` answers every request.
pub(crate) struct Secure {
    server: std::process::Child,
    port: u16,
}

impl Secure {
    /// Serve `directory`, with the key and the certificate kept in `beside`
    /// rather than among what is served.
    pub(crate) fn start(directory: &Path, beside: &Path) -> Self {
        let key = beside.join("secure-key.pem");
        let certificate = beside.join("secure-certificate.pem");
        let made = atomos_testkit::run::command("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
            .args(["ec_paramgen_curve:prime256v1", "-nodes", "-days", "1"])
            .args([
                "-subj".to_owned(),
                format!("/CN={THE_HOST}"),
                "-addext".to_owned(),
                format!("subjectAltName=IP:{THE_HOST}"),
            ])
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&certificate)
            .output()
            .expect("openssl runs; the effect stage checks that it is installed");
        assert!(
            made.status.success(),
            "a certificate: {}",
            String::from_utf8_lossy(&made.stderr)
        );
        Self::serving(directory, beside, &key, &certificate)
    }

    /// `openssl s_server` serving `directory` with `key` and `certificate`,
    /// what it says kept in `beside`.
    fn serving(directory: &Path, beside: &Path, key: &Path, certificate: &Path) -> Self {
        let said = beside.join("secure-said");
        // On a port proven its own before the page that goes there is
        // shown (`atomos_testkit_network::listening`).
        let (server, port) = listening::started(
            Transport::Tcp,
            |port| {
                atomos_testkit::run::command("openssl")
                    .args(["s_server", "-WWW", "-accept"])
                    .arg(format!("127.0.0.1:{port}"))
                    .arg("-cert")
                    .arg(certificate)
                    .arg("-key")
                    .arg(key)
                    .current_dir(directory)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::fs::File::create(&said)?)
                    .spawn()
            },
            std::process::Child::id,
        )
        .expect("openssl s_server listens on a port of its own");
        Self { server, port }
    }

    /// Its origin, as the guest reaches it.
    pub(crate) fn origin(&self) -> String {
        format!("https://{THE_HOST}:{}", self.port)
    }

    /// The port it listens at, at [`THE_HOST`] as the guest reaches it.
    pub(crate) fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for Secure {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

/// Wait until most of the screen is this colour, and fail naming what it
/// showed instead.
pub(crate) fn on_the_screen(machine: &Machine, colour: [u8; 3], what: &str, said: &str) {
    let deadline = std::time::Instant::now() + Timeout::Boot.duration();
    loop {
        let picture = machine.screen();
        if let Ok(picture) = &picture
            && picture.share_of(colour, 2) > 0.9
        {
            return;
        }
        if std::time::Instant::now() > deadline {
            let shown = picture.map_or_else(
                |error| atomos_error::said(&error),
                |picture| {
                    let (commonest, share) = picture.commonest();
                    format!(
                        "{}x{}, mostly {commonest:?} ({:.0}%)",
                        picture.width,
                        picture.height,
                        share * 100.0
                    )
                },
            );
            panic!(
                "{what} is not on the screen: it shows {shown}\n{}",
                tail(&machine.said().replace(said, ""))
            );
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): most of the screen the colour, a picture taken every two seconds; the event it should wait on instead: the display's updates as QEMU sends them -- the framebuffer updates a VNC client of the machine's display is told -- each picture checked as it comes"
        )]
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// None of what the kiosk installed is an X server, by the build's own record
/// of every package in the image.
pub(crate) fn nothing_of_it_is_an_x_server(at: &Path) {
    let record: atomos_json::Value = atomos_json::from_str(
        &std::fs::read_to_string(at.join("image.manifest.json")).expect("the record"),
    )
    .expect("the record is JSON");
    let installed: Vec<&str> = record["packages"]
        .as_array()
        .expect("the packages")
        .iter()
        .filter_map(|package| package["name"].as_str())
        .collect();
    assert!(
        installed.contains(&"libinput10") && !installed.contains(&"weston"),
        "the kiosk's compositor's, and no Weston (M22.15): {installed:?}"
    );
    let servers: Vec<&&str> = installed
        .iter()
        .filter(|name| X_SERVERS.contains(name))
        .collect();
    assert!(servers.is_empty(), "an X server came with it: {servers:?}");
}

// SPDX-License-Identifier: Apache-2.0

//! A desktop session's secrets (decision 0242): `ada`, logged in, keeps a
//! secret with libsecret's `secret-tool` -- what every app of hers keeps
//! its secrets through -- and reads it back, while a capture of her
//! session bus records everything on it. The secret is nowhere in the
//! capture, and the attribute it is found by is there: the control that
//! the capture saw the traffic. The store on disk does not hold it
//! either; the journal says who read and kept it, told by the cgroup of
//! its process; and `plain`, asked for on the bus, is refused.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use atomos_testkit::timeout::Timeout;

use super::alarms::Desktop;

/// The secret: no other message of the machine carries it.
const SECRET: &str = "qemu-secret-4f1c9a27d03b";

/// The attribute it is kept and found by, which is no secret.
const CONTROL: &str = "qemu-control-77e25b10c9a4";

/// The label the person reads it as.
const LABEL: &str = "QEMU secret";

/// How the provider tells a process of the person's login session, which
/// runs outside her service manager.
const OUTSIDE: &str = "a process outside the person's service manager";

/// What the capture of `ada`'s session bus and her store hold of the
/// secret and of its attribute, while she keeps it and reads it back: the
/// lines `read=`, `secret=`, `control=` and `sealed=`.
fn kept_and_read(desktop: &Desktop) -> String {
    desktop.as_ada(&format!(
        "busctl --user capture > /tmp/secrets.pcap 2>/dev/null & watcher=$!\n\
         sleep 2\n\
         printf %s '{SECRET}' | secret-tool store --label='{LABEL}' purpose {CONTROL}\n\
         echo \"read=$(secret-tool lookup purpose {CONTROL})\"\n\
         sleep 2\n\
         kill $watcher; wait $watcher\n\
         echo \"secret=$(grep -c -a {SECRET} /tmp/secrets.pcap)\"\n\
         echo \"control=$(grep -c -a {CONTROL} /tmp/secrets.pcap)\"\n\
         echo \"sealed=$(grep -c -a {SECRET} ~/.local/share/atomos-secret-service/secrets)\"\n\
         rm -f /tmp/secrets.pcap\n"
    ))
}

/// The value of the line `name=` of `said`.
fn value_of<'a>(said: &'a str, name: &str) -> &'a str {
    said.lines()
        .find_map(|line| line.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no {name}= in:\n{said}"))
}

/// The step: kept, read, never on the bus in the clear, sealed on disk,
/// said in the journal; and `plain` refused on the bus.
pub(crate) fn a_secret_is_kept_and_read_and_never_seen_on_the_bus(desktop: &Desktop) {
    let said = kept_and_read(desktop);
    println!("{said}");
    assert_eq!(value_of(&said, "read"), SECRET, "{said}");
    assert_eq!(
        value_of(&said, "secret"),
        "0",
        "the secret crossed the bus in the clear"
    );
    assert_ne!(
        value_of(&said, "control"),
        "0",
        "the capture saw nothing: {said}"
    );
    assert_eq!(
        value_of(&said, "sealed"),
        "0",
        "the store holds the secret unsealed"
    );

    // `secret-tool` runs in ada's login session, not under her service
    // manager: the provider tells it so, by the cgroup of its process,
    // and never as a process it could not tell.
    let selected = "_SYSTEMD_USER_UNIT=atomos-secret-service.service";
    let gave = desktop.line_of(
        selected,
        |line| {
            line.contains("gave the secret of item ")
                && line.contains(&format!(" in login to {OUTSIDE} as :1."))
        },
        Timeout::Answer.duration(),
    );
    println!("{gave}");
    let kept = desktop.line_of(
        selected,
        |line| {
            line.contains("kept the secret of item ")
                && line.contains(&format!(" in login for {OUTSIDE} as :1."))
        },
        Timeout::Answer.duration(),
    );
    println!("{kept}");

    // The breaker's other half: asked for on the bus, `plain` is refused.
    let plain = desktop.as_ada(
        "busctl --user call org.freedesktop.secrets /org/freedesktop/secrets \
         org.freedesktop.Secret.Service OpenSession sv plain s '' 2>&1; echo status=$?",
    );
    assert!(!plain.contains("status=0"), "{plain}");
    assert!(plain.contains("plain"), "{plain}");
}

# kiosk

## Summary

One thing on the machine's screen, as one account, and nothing else
([Q-109, Q-113](../QUESTIONS.md#settled)) — in three dimensions that combine
freely:

- **A page**: **Weston**, in its kiosk shell, runs from a unit of atomos's as the
  account, in a login session on the first console; in it **Chromium**, in kiosk
  mode, shows the page — and goes nowhere but the page's origin and what
  `allow` lists, and not to what `deny` lists. **Or an application**: Weston again, with the command in it
  instead of the browser; or, on `display: text`, the command alone on the
  first console, drawing in text. Weston starts what it shows itself and stops
  when it does, so a program that exits is a unit systemd starts again rather
  than an empty screen.
- **As a declared service account**, and never as root (Q-226): what a kiosk
  shows, and whoever gets at it through the screen, would have the whole
  machine.
- **Waiting for what it shows**: the network, and the service on the machine
  that serves the page, when the block names one.

It speaks the machine's language and types on the machine's keyboard: both are
read from where they already live — `locale` and `keyboard` — and
not written into the block a second time
([a block may require what another declares](../../CONTRIBUTING.md#a-block-may-require-what-another-declares)).
Which graphics stack draws it is `hardware`'s to say. On Wayland, always: nothing
atomos ships brings an X server
([§12c](../../CONTRIBUTING.md#the-display-server-is-not-ours-to-decide)), which
is the reason it is Weston rather than `cage` (Q-109); an application shown in
it speaks Wayland. No unit Debian ships is changed, and no shipped file touched:
the unit, the PAM service, Weston's configuration and Chromium's policy are
atomos's own (§12a).

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `kiosk.url` | address | — | this or `command` | A page: an absolute `http` or `https` address with a host, written as RFC 3986 writes it — a space or a character beyond ASCII percent-encoded, as a browser's address bar would |
| `kiosk.allow` | list of entries | none | no | Where the page may go besides its own origin. An entry is a scheme, a host — with `*.` before it for the host and every name under it — a port if not the scheme's, and the start of a path: `https://cdn.example.com`, `https://*.example.com`, `https://example.com/docs/`. Only with `url` |
| `kiosk.deny` | list of entries | none | no | Where it may not go, though `allow` or its own origin would let it: the same form, `https://intranet.example.com/admin/`. The entry that says the most about an address decides it ([below](#where-the-page-may-go)). Only with `url` |
| `kiosk.command` | list of words | — | this or `url` | An application: its program by its absolute path, then its arguments, run as written — no shell, no `PATH` lookup. Installed with `packages`, put there with `files`. A word with a control character is refused, and so is a program whose path ends in a backslash: the unit's description names it, and systemd would join the next line onto that one |
| `kiosk.display` | `graphical` or `text` | `graphical` | no | What it is shown on: a graphical screen, Weston's kiosk shell, or text alone on the first console with no display server, for a command that draws in text. A page needs a graphical screen. A graphical one is refused where the project takes nothing proprietary (`proprietary: false`, Q-521): Debian links Weston's library with FFmpeg through its VNC backend, and builds Chromium with H.264 and AAC |
| `kiosk.user` | account name | — | always | The account the kiosk runs as. **A requirement**: it has to be declared under `users`, and as a service account (`service: true`) — the kiosk is shown to whoever walks past, so the account it runs as has no password, shell, home or key that would let somebody in as it. Refused otherwise, at this field, naming the service accounts there are |

Absent, the machine shows nothing of its own accord.

What it takes from elsewhere, and what it decides from that:

| Read from | What it decides |
| --- | --- |
| `keyboard` | Weston's layout (`keymap_layout`), on a `pc105` |
| `locale` | The language Chromium speaks, which every service starts with; and whether Chromium's other languages are installed — `chromium-l10n`, a hundred megabytes, for every locale but American English and none |
| `hardware` | Whether the unit may open the graphics card's render node: only when a graphics category is named, and only on Weston. Without one, Weston and Chromium draw with Mesa's software renderer |

## Prerequisites

[`apt`](apt.md) installs `weston` for a kiosk on Weston, and `chromium` — with `chromium-l10n` where the locale asks — for a
page, all without their recommendations, which is what keeps `xwayland` out.
What opens its session in logind, `libpam-systemd`, every image has: the
[`memory`](memory.md) module installs it for every login, and the kiosk runs
after it.
The application a `command` runs is the configuration's to install. [`system-file`](system-file.md) writes Weston's
configuration, the PAM service and Chromium's policy;
[`systemd-unit`](systemd-unit.md) writes the unit. The account is
[`users`](users.md)'.

## Declared ports

None. The kiosk reaches the network for its page; it answers nothing.

## Hardening

The unit carries the [§12](../../CONTRIBUTING.md#12-the-hardening-maxim)
baseline every unit of atomos's carries; a kiosk that shows an application
carries it as it is. One that shows a page has the one case a browser is
(`Exception::Browser` in [`systemd-unit`](systemd-unit.md#hardening)), each
part measured — Chromium does not start without it:

- **`MemoryDenyWriteExecute` lifted**: it compiles the pages' scripts as it
  runs them.
- **`ProcSubset` lifted**: it reads the processor and the memory the machine has
  from `/proc`.
- **`RestrictNamespaces` narrowed to `user pid net`**, not lifted: the three its
  sandbox confines every page in. With fewer it does not start.
- **`chroot` allowed** beyond the baseline's system calls: its sandbox shuts each
  page's process out of the file system with it.

Chromium keeps its own sandbox — there is no `--no-sandbox` anywhere — and runs
inside the unit's.

The session:

- **On the first console**, whose getty makes way. logind hands a session the
  screen only while its console is the one in front, and nothing would switch
  to another.
- **The screen and the input are logind's to hand over.** The unit's device
  policy is closed: the console is the one device it opens itself, and the
  graphics card's render node the one more when `hardware` names a card. **On
  the unit, and not on the session:** logind moves the session's processes
  into a scope of its own, which the unit's cgroup — and with it the device
  policy — does not reach, while everything systemd sets when it starts a
  process (namespaces, the system call filter, capabilities) goes with them
  ([measurement 0042](../measurements/0042-kiosk.md), Q-154).
- **So a `/dev` of its own** holds what it may open, in the mount namespace
  the session's processes keep (Q-154): `PrivateDevices=yes` — the pseudo
  devices and nothing else — with the console bound in, and for a kiosk that
  draws `/dev/dri` and `/dev/input`, whose nodes Weston names to logind by
  their numbers to be handed them. Not the machine's disks, its memory, its
  kernel log or anything else plugged in.
- **What it keeps is in memory of its own**: its state directory,
  `/var/lib/atomos-kiosk` — the browser's profile and cache, its `HOME` — is a
  tmpfs of a tenth of the memory, mounted at boot before the kiosk starts
  (Q-229). On the writable layer it would be bounded by nothing but the layer,
  which is most of the memory; here the browser sizes its cache to what it
  finds, and what fills it is told the disk is full. Gone at the next boot,
  on a machine with a pool as well: the state model has it **rebuilt**
  ([decision 0094](../decisions/0094-one-state-model.md), `state::REBUILT`),
  so that every start shows the page from a clean profile and nothing a
  passer-by left in the browser — a session, a cookie, what a form
  remembered — outlives it. What the page needs, it fetches from its origin
  again.
- **Its own runtime directory**, `/run/atomos-kiosk`, mode 0700, made by systemd
  before the confinement exists. The one logind makes under `/run/user` comes
  after it and is not there inside it.
- **Local and netlink sockets** whatever else it reaches: Weston's clients talk
  to it locally, and udev says over netlink that a screen or a keyboard came or
  went.
- **No password.** The PAM service checks the account as `login` does and
  registers the session with logind; systemd opens it, and nobody types into it.
- **The account's service manager runs beside it**, because logind starts one
  for every session that can hold the screen; nothing is installed to run in
  it, and it is named among the services that run as shipped
  ([hardening](hardening.md#hardening)).

Chromium, by policy (`/etc/chromium/policies/managed/atomos-kiosk.json`) and by
its command line:

- **Nothing that wanders off**: no developer tools, downloads, file dialogs,
  sign-in, sync, password manager, autofill, extensions, printing, incognito or
  guest windows, camera, microphone, screen capture, notifications or location.
- **Nothing put in front of whoever walks past**: a page that asks for a USB
  device, a serial port, a HID device or a Bluetooth one is refused at once,
  with no chooser, and one that asks for a Cast screen is refused without the
  machine looking for one; **no way past a certificate warning**, by its
  *Advanced* link or by Chromium's typed words for it.
- **Nobody asked anything on its own that a switch or a policy can stop**: no
  safe-browsing lookups, search suggestions, translation, spell-checking
  downloads, metrics, URL-keyed data, domain reliability reports, WebRTC logs,
  feedback reports, network prediction, alternate error pages, background
  networking, component updates or the time from Google. **Debian's
  `chromium` wrapper is not used** — it turns background networking back on
  and adds its own API keys — the browser is started as
  `/usr/lib/chromium/chromium`. What Chromium 155 still sends to Google is in
  [the pitfalls](#pitfalls).
- **No questions**: no first-run page, no default-browser check, no error
  dialogs, and no keyring.

Weston: its kiosk shell, **its X support off** (`xwayland=false`), a screen
that never blanks or locks, and no requirement that a keyboard be plugged in.

### Where the page may go

**Nowhere but where it may go** (Q-113, Q-153, Q-194): the policy refuses every
address (`URLBlocklist: ["*"]`), allows the page's own origin and what `allow`
lists (`URLAllowlist`), and refuses again what `deny` lists — a link anywhere
else is shown the browser's own refusal, and never asked for. An entry says:

| Written | Means |
| --- | --- |
| `https://intranet.example.com` | That host alone, every path, on the scheme's own port |
| `https://*.example.com` | `example.com` **and** every name under it, `www.example.com` and `a.b.example.com` — not only what is under it: Chromium has no way to say that, and a list that meant something its browser does not would be one nobody can check. Leave the domain itself out with a `deny` of it |
| `https://example.com/docs/` | That host, the addresses whose path starts `/docs/`. A path is the start of the address's, character for character: `/docs` is `/docs2` too, so write `/docs/` for the directory |
| `http://10.0.2.2:8080` | Another scheme or port is another entry |

**The entry that says the most about an address decides it**, the way
Chromium decides between its filters: the longer host first — a host alone
saying more than the same host with what is under it — then the longer path.
**Where an allowing and a denying entry say as much, the address is denied**;
Chromium would allow it, so the build leaves such an allowing entry out of the
policy. Nothing else the two could differ in: with these meanings an entry is
one of Chromium's filters, and the precedence is the browser's own. And the
page the kiosk shows has to be one it may go to: a `deny` that covers it is
refused. A query, a fragment, who logs in and a wildcard anywhere but before
the host are not an entry's to say; a wildcard before a single name —
`https://*.com` — or an address is refused.

**An `http` entry is plain HTTP to its host.** Chromium upgrades an address to
`https` of its own accord, which nothing allowed, and would show its refusal
instead; the host of every `http` entry is in `HttpAllowlist`, which it does
not upgrade.

```yaml
# kiosk01.atomos.yaml
users:
  - name: kiosk
    service: true

kiosk:
  user: kiosk
  url: https://intranet.example.com/lobby
  allow:
    - https://*.example.com            # the domain and every name under it
    - https://cdn.other.org/assets/    # these paths of another host
  deny:
    - https://intranet.example.com/admin/
    - https://*.ads.example.com
```

`chromium_goes_where_the_kiosk_s_list_says_and_nowhere_else` asks Chromium
itself — Debian's, on the build machine, in a user and mount namespace of the
test's own with the build's policy laid over `/etc/chromium` and a home of its
own — about twenty addresses under two lists, every name answered by a server
of the test's on the loopback: a host and its domain, paths that start alike,
schemes and ports, a tie, plain HTTP, and redirects to where the page may and
may not go. What the browser blocks is what the list denies, and what it
reaches is what it allows. Left out of its copy of the policy is one line,
`DeveloperToolsAvailability`: headless Chromium hands back what it loaded
through the developer tools, which the kiosk's policy takes away.

On the console, `display: text`: the command has the first console as its
terminal and writes to it (`StandardOutput=tty`), in a session logind knows; no
compositor is installed or started.

## Cut to atomos

**Checked:** 2026-10-17

What was read:

- the DISA [Google Chrome Current Windows STIG, V2R9](https://cyber.trackr.live/stig/Google_Chrome_Current_Windows/2/9),
  every rule and the policy it sets — written for Windows, and every policy
  it names is Chromium's on Linux as well;
- the [CIS Google Chrome Benchmark, Level 2, v2.1.0](https://www.tenable.com/audits/CIS_Google_Chrome_L2_v2.1.0);
- Chromium's own definitions of each policy taken or left, in
  [`components/policy/resources/templates/policy_definitions`](https://github.com/chromium/chromium/tree/main/components/policy/resources/templates/policy_definitions);
- the Playwright project's report on what headed Chromium 154 and 155 send
  despite `--disable-background-networking`,
  [microsoft/playwright#42910](https://github.com/microsoft/playwright/issues/42910).

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | `DefaultWebUsbGuardSetting`, `DefaultSerialGuardSetting`, `DefaultWebHidGuardSetting`, `DefaultWebBluetoothGuardSetting`: 2 | A page's request for a device put a chooser in front of whoever walks past — a question about the machine's hardware for somebody who has no business answering it. STIG SV-221591 (USB) and SV-241787 (Bluetooth), CIS 2.2.2, 2.2.3 and 4.2.1 (serial) |
| Security | `SSLErrorOverrideAllowed: false` | Typing `thisisunsafe` at a certificate warning took the kiosk to the page behind it. CIS 2.10 |
| Security | `EnableMediaRouter: false` | A Cast request put a dialog on the screen and sent the machine looking for screens on its network. STIG SV-221594 |
| Privacy | `--disable-features=NetworkTimeServiceQuerying`; `ComponentUpdatesEnabled: false` | The time from Google and a component download, both made despite the switches that were there |
| Privacy | `UrlKeyedAnonymizedDataCollectionEnabled`, `DomainReliabilityAllowed`, `UserFeedbackAllowed`, `WebRtcEventLogCollectionAllowed`, `WebRtcTextLogCollectionAllowed`: false | Reports to Google that a page or a key combination could start. STIG SV-221597 and SV-221598 |
| Speed | Nothing to change | The page loads and the browser holds what it did |

What was left, and why:

- **`PostQuantumKeyAgreementEnabled`**: Chromium agrees a key in the
  post-quantum hybrid X25519MLKEM768 with every server that has it, by its
  own BoringSSL, and has since 131; the policy that could turn it off was
  removed in 147, so there is nothing left to say ([decision
  0066](../decisions/0066-post-quantum-key-exchange.md)).
- **`QuicAllowed: false`** (STIG SV-245538): the STIG's reason is a proxy
  that inspects traffic, which atomos's firewall is not; it lets QUIC out as it
  lets TCP out.
- **`EnableOnlineRevocationChecks: true`** (STIG SV-221579): such checks
  "provide no effective security benefit", as Chromium's own definition says,
  and each costs a round trip; **`RequireOnlineRevocationChecksForLocalAnchors`**
  (CIS 2.17) would leave an intranet's page dark whenever its own CA's
  responder is.
- **`SafeBrowsingProtectionLevel` 1 or 2** (STIG SV-221580): every lookup goes
  to Google, about pages the kiosk may go to only because they are its own.
- **`DnsOverHttpsMode: secure`** (CIS 4.8): it bypasses the network's resolver,
  which is the one that knows an intranet's names.
- **`DefaultCookiesSetting: 4`** (STIG SV-245539, CIS 3.1.1) and the history
  rules: nothing changes while the browser runs, and what a page keeps between
  starts is the page's own.
- **`AutoplayAllowed: false`** (STIG SV-221595): it stops a muted video
  playing by itself too, which a sign showing one needs; sound nobody started
  is refused already, by Chromium's own rule, measured.
- **`DefaultSensorsSetting: 2`** (CIS 4.2.2): a page reading a sensor puts no
  question to anybody, the kiosk's pages are its own, and a kiosk on a tablet
  may have its page follow the way it is held.

Open, and asked rather than chosen: what Chromium 155 still sends to Google
with no switch or policy to stop it (Q-153), and the device policy that does
not reach the session (Q-154).

What it changes, on a running kiosk: [measurement 0042](../measurements/0042-kiosk.md).

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/kiosk.rs`, against an
in-memory image with a stand-in for the sandbox:

| Assertion | Why it is there |
| --- | --- |
| A machine without a `kiosk` block has none of the kiosk's files and installs none of its packages | Absent means nothing |
| `weston`, `chromium` and — the memory module's — `libpam-systemd` are installed, `chromium-l10n` for `de_DE` and `en_GB` and not for `en_US` or the default, and nothing that is an X server | The languages where they are needed, and only there |
| Weston's configuration is the kiosk shell, without X, never idle, not waiting for input, telling systemd when it is up, on the machine's keyboard — `us` when none is written | The keyboard is the machine's |
| The PAM service registers the session with logind and asks for no password | Nobody types into it |
| The policy is JSON, with no comment on top, and takes away developer tools, downloads, the password manager, extensions, safe-browsing lookups, metrics, the camera, every device chooser, Cast, the way past a certificate warning and component updates | What a kiosk has no use for |
| The unit starts Weston through its own runtime directory and the browser in it — not Debian's wrapper, and without the time from Google — as the account, in a session on the first console, with the browser's case, a closed device policy, the page last; the render node only with a graphics driver; never `--no-sandbox` | The unit is the kiosk |
| A step without its inputs is refused | Nothing is guessed |
| The policy refuses every address but the page's origin, as this host and not its subdomains, and the allowed ones, lowered | Where a page may go (Q-113) |
| An application on Weston runs in it as the account, with none of a browser's exceptions, no policy, no `chromium` installed | Any application |
| An application on the console is the command alone, `simple`, its output the console's, a `tty` session, no `weston` installed | With or without a display |
| An application on the console whose program `packages` brings hands the package facility no name of its own, none empty, and its step says each file it writes; and, planned and run whatever the locale, the display, the page and the configuration's own packages, every dpkg hand-over is exactly one step's declaration, the kiosk's among them (a property test) | The step runs no dpkg where it installs nothing (stage 3, 2026-12-13); a run installs what its step declared (`apt::Request::declared`) |

The unit writer's own tests (`crates/atomos-modules/tests/systemd.rs`) hold the
browser's case to its three differences and one system call, with every other
directive where it was, and the session to its console, its device and its
socket families; a session that cannot be said — a dynamic user, a PAM name
that is not one, a console that is not one — is refused.

**Derived claims**, asked on the running machine:

| Claim | Level | What is asked |
| --- | --- | --- |
| `kiosk:running` | L3 | `systemctl show --property=ActiveState atomos-kiosk.service` says `ActiveState=active`: with Weston telling systemd itself, the compositor has the screen |
| `kiosk:shows` | L3 | A process of the account's, started as `chromium` with the page's address among its words — or as the command's program — the process, not the unit file. Split at spaces as well as at NULs, because Chromium writes its command line back as one string; not matched by the process's name, which Chromium changes to its main thread's |
| `kiosk:as` | L3 | `systemctl show --property=User` names the account |
| `kiosk:display` | L3 | On Weston: a `weston` of the account's runs. On the console: the program's process has `/dev/tty1` as its standard input |
| `kiosk:kept` | L3 | `/var/lib/atomos-kiosk` is on a tmpfs of nine or ten percent of `MemTotal`, as the kernel answers for the file system the directory is on | What the kiosk keeps is bounded, and its own. Broken by remounting it at the size of the writable layer, 80 %, and mended at 10 % |
| `kiosk:devices` | L3 | Inside the kiosk's own mount namespace, by `nsenter`: no block device, no `/dev/mem`, no `/dev/kmsg`; the console there, and for one that draws `/dev/input` | What its processes can open, as they see it. Broken by a drop-in with `PrivateDevices=no` and a restart |
| `kiosk:hardened` | L2 | `systemctl show` for every property of the baseline, compared whole: for a page the browser's three differences, for an application none, and nothing else moved |

The `kiosk:shows` script is run in the config crate's tests against a real
process called `chromium` of the test's own account, with an address that holds
a `'`: found for the right account and address, not for another of either.

**Acceptance (L4).** `a_kiosk_starts_from_its_disk_into_the_page_it_shows`
(`crates/atomos-cli/tests/qemu.rs`) builds [the kiosk example](../../examples/lobby/kiosk01.atomos.yaml)
showing a page the host serves, signed with the test's db key, starts it from
its disk as an installed PC -- Secure Boot on firmware that enrols the key,
a TPM (`swtpm`), a screen -- and reads the screen with QEMU's `screendump`:

- **the page, in the machine's language**: the page turns blue when
  `navigator.language` is German, red when not, and grey when its script never
  ran — and the screen has to be blue;
- **typed on the machine's keyboard**: the test presses the key a US keyboard
  has `y` on, and the page turns green only when that typed a `z`, which is what
  a German keyboard puts there;
- **no device asked about**: `u` has the page ask for a USB device, a serial
  port and a HID device at once, and the screen turns teal only when each was
  refused there and then, with no chooser — a policy beside atomos's counts the
  test's plain-HTTP origin as secure, as the example's HTTPS page is, because
  nothing that is not a secure context may ask;
- **only where it may go**: `a` takes the page to a second origin the test
  serves and the configuration allows — the screen turns purple — and `b` from
  there to a third it does not: the screen shows the browser's refusal, and the
  third server is never asked for the page;
- **nobody past a certificate warning**: `x`, from the allowed origin, goes to
  a fourth that `openssl s_server` serves with a certificate nobody signed —
  the screen shows the browser's warning, and stays on it for ten seconds after
  the test types `thisisunsafe` at it; `Alt`+`Left` goes back.

The same test reads the build's record of every installed package and finds no
X server in it.

## Pitfalls

**The first console is the kiosk's.** Its login prompt makes way; a machine
with a keyboard has the other consoles, which nothing switches to.

**A page that needs a camera, a microphone, a download, a USB device, a serial
port, a HID or Bluetooth device, or a Cast screen does not get one.** The
policy takes them away and there is no field to give them back.

**What was there at boot is what it has** (Q-231). A keyboard, a mouse or a
screen plugged in later is there — its node appears in `/dev/input` or
`/dev/dri`, which the kiosk's own `/dev` holds whole — but a kind of device
that was not there when the kiosk started is not, and nothing restarts the
kiosk to look again: changed hardware is a reboot. A kiosk that restarted
whenever something was plugged in would be one a passer-by can make blink.

**A sound nobody started is not played.** Chromium's rule: no sound until
somebody has touched the page. A muted video plays.

**Chromium still tells Google it is there.** Chromium 155 asks
`accounts.google.com` for the signed-in accounts, `update.googleapis.com` about
a component, and holds a connection to Google's messaging service
(`mtalk.google.com`, port 5228) open, with no switch or policy that stops any
of the three ([measurement 0042](../measurements/0042-kiosk.md), Q-153). None
of it carries the page.

**The first page load may be an error page.** The unit waits for the network to
be up, and Chromium reloads an error page by itself once the page is reachable;
a page on a network the machine does not reach stays an error page.

**Chromium complains about a session bus.** There is none on the machine, and
the browser says so in the journal as it starts; nothing it does on a kiosk
needs one.

## Example

Minimal:

```yaml
# kiosk01.atomos.yaml
users:
  - name: kiosk
    service: true
kiosk:
  user: kiosk
  url: https://intranet.example.com/lobby
```

Realistic: [the kiosk example](../../examples/lobby/kiosk01.atomos.yaml) — an
installed machine that keeps nothing, in German, on a German keyboard.

## See also

- [`systemd-unit`](systemd-unit.md) — the session and the browser's case
- [`drivers`](drivers.md) — the graphics stack
- [`users`](users.md) — the account
- [`hardening`](hardening.md) — what runs as shipped beside it

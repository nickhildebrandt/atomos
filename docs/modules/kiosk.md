# kiosk

## Summary

One page on the machine's screen, as one account, and nothing else
([Q-109](../QUESTIONS.md#settled)). **Weston**, in its kiosk shell, runs from a
unit of atomos's as the account the block names, in a login session on the
first console; in it **Chromium**, in kiosk mode, shows the page. Weston starts
Chromium itself and stops when Chromium does, so a browser that exits is a unit
systemd starts again rather than an empty screen.

It speaks the machine's language and types on the machine's keyboard: both are
read from where they already live — `system.locale` and `system.keyboard` — and
not written into the block a second time
([a block may require what another declares](../../CONTRIBUTING.md#a-block-may-require-what-another-declares)).
Which graphics stack draws it is `drivers`' to say. On Wayland, always: nothing
atomos ships brings an X server
([§12c](../../CONTRIBUTING.md#the-display-server-is-not-ours-to-decide)), which
is the reason it is Weston rather than `cage` (Q-109). A general `session:`
block, for a desktop rather than one page, stays possible later; this is not
it.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `kiosk.user` | account name | — | yes | The account the kiosk runs as. **A requirement**: it has to be declared under `users`, and as a service account (`service: true`) — the kiosk is shown to whoever walks past, so the account it runs as has no password, shell, home or key that would let somebody in as it. Refused otherwise, at this field, naming the service accounts there are |
| `kiosk.url` | address | — | yes | The page: an absolute `http` or `https` address with a host, written as RFC 3986 writes it — a space or a character beyond ASCII percent-encoded, as a browser's address bar would |

Absent, the machine shows nothing of its own accord.

What it takes from elsewhere, and what it decides from that:

| Read from | What it decides |
| --- | --- |
| `system.keyboard` | Weston's layout (`keymap_layout`), on a `pc105` |
| `system.locale` | The language Chromium speaks, which every service starts with; and whether Chromium's other languages are installed — `chromium-l10n`, a hundred megabytes, for every locale but American English and none |
| `drivers` | Whether the unit may open the graphics card's render node: only when a graphics category is named. Without one, Weston and Chromium draw with Mesa's software renderer |

## Prerequisites

[`apt`](apt.md) installs `weston`, `chromium` and `libpam-systemd` — and
`chromium-l10n` where the locale asks — without their recommendations, which is
what keeps `xwayland` out. [`system-file`](system-file.md) writes Weston's
configuration, the PAM service and Chromium's policy;
[`systemd-unit`](systemd-unit.md) writes the unit. The account is
[`users`](users.md)'.

## Declared ports

None. The kiosk reaches the network for its page; it answers nothing.

## Hardening

The unit carries the [§12](../../CONTRIBUTING.md#12-the-hardening-maxim)
baseline every unit of atomos's carries, with the one case a browser is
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
  graphics card's render node the one more when `drivers` names a card.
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
- **Nobody asked anything on its own**: no safe-browsing lookups, search
  suggestions, translation, spell-checking downloads, metrics, network
  prediction, alternate error pages, background networking or component
  updates. **Debian's `chromium` wrapper is not used** — it turns background
  networking back on and adds its own API keys — the browser is started as
  `/usr/lib/chromium/chromium`.
- **No questions**: no first-run page, no default-browser check, no error
  dialogs, and no keyring.

Weston: its kiosk shell, **its X support off** (`xwayland=false`), a screen
that never blanks or locks, and no requirement that a keyboard be plugged in.

What it does **not** do: keep the page from linking elsewhere. Whether the kiosk
may leave its page's site is open ([Q-113](../QUESTIONS.md)); until then a link
on the page is followed as a browser follows one.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/kiosk.rs`, against an
in-memory image with a stand-in for the sandbox:

| Assertion | Why it is there |
| --- | --- |
| A machine without a `kiosk` block has none of the kiosk's files and installs none of its packages | Absent means nothing |
| `weston`, `chromium` and `libpam-systemd` are installed, `chromium-l10n` for `de_DE` and `en_GB` and not for `en_US` or the default, and nothing that is an X server | The languages where they are needed, and only there |
| Weston's configuration is the kiosk shell, without X, never idle, not waiting for input, telling systemd when it is up, on the machine's keyboard — `us` when none is written | The keyboard is the machine's |
| The PAM service registers the session with logind and asks for no password | Nobody types into it |
| The policy is JSON, with no comment on top, and takes away developer tools, downloads, the password manager, extensions, safe-browsing lookups, metrics and the camera | What a kiosk has no use for |
| The unit starts Weston through its own runtime directory and the browser in it — not Debian's wrapper — as the account, in a session on the first console, with the browser's case, a closed device policy, the page last; the render node only with a graphics driver; never `--no-sandbox` | The unit is the kiosk |
| A step without its inputs is refused | Nothing is guessed |

The unit writer's own tests (`crates/atomos-modules/tests/systemd.rs`) hold the
browser's case to its three differences and one system call, with every other
directive where it was, and the session to its console, its device and its
socket families; a session that cannot be said — a dynamic user, a PAM name
that is not one, a console that is not one — is refused.

**Derived claims**, asked on the running machine:

| Claim | Level | What is asked |
| --- | --- | --- |
| `kiosk:running` | L3 | `systemctl show --property=ActiveState atomos-kiosk.service` says `ActiveState=active`: with Weston telling systemd itself, the compositor has the screen |
| `kiosk:shows` | L3 | A process of the account's, started as `chromium` with the page's address among its words — the process, not the unit file. Split at spaces as well as at NULs, because Chromium writes its command line back as one string; not matched by the process's name, which Chromium changes to its main thread's |
| `kiosk:hardened` | L2 | `systemctl show` for every property of the baseline, compared whole: the browser's three differences, and nothing else moved |

The `kiosk:shows` script is run in the config crate's tests against a real
process called `chromium` of the test's own account, with an address that holds
a `'`: found for the right account and address, not for another of either.

**Acceptance (L4).** `a_kiosk_boots_over_the_network_into_the_page_it_shows`
(`crates/atomos-cli/tests/qemu.rs`) builds [the kiosk example](../../examples/kiosk.atomos.yaml)
showing a page the host serves beside the image, boots it over the network
with a screen, and reads the screen with QEMU's `screendump`:

- **the page, in the machine's language**: the page turns blue when
  `navigator.language` is German, red when not, and grey when its script never
  ran — and the screen has to be blue;
- **typed on the machine's keyboard**: the test presses the key a US keyboard
  has `y` on, and the page turns green only when that typed a `z`, which is what
  a German keyboard puts there.

The same test reads the build's record of every installed package and finds no
X server in it.

## Pitfalls

**The first console is the kiosk's.** Its login prompt makes way; a machine
with a keyboard has the other consoles, which nothing switches to.

**A page that needs a camera, a microphone or a download does not get one.**
The policy takes them away and there is no field to give them back.

**The first page load may be an error page.** The unit waits for the network to
be up, and Chromium reloads an error page by itself once the page is reachable;
a page on a network the machine does not reach stays an error page.

**Chromium complains about a session bus.** There is none on the machine, and
the browser says so in the journal as it starts; nothing it does on a kiosk
needs one.

## Example

Minimal:

```yaml
schema: 2
name: lobby
users:
  - name: kiosk
    service: true
kiosk:
  user: kiosk
  url: https://intranet.example.com/lobby
```

Realistic: [the kiosk example](../../examples/kiosk.atomos.yaml) — a machine
booted over the network, in German, on a German keyboard.

## See also

- [`systemd-unit`](systemd-unit.md) — the session and the browser's case
- [`drivers`](drivers.md) — the graphics stack
- [`users`](users.md) — the account
- [`hardening`](hardening.md) — what runs as shipped beside it

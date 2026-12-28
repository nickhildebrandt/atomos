# kiosk

## Summary

One thing on the machine's screen, as one account, and nothing else
([Q-109, Q-113](../QUESTIONS.md#settled)) — in three dimensions that combine
freely:

- **A page**: **the atomos Desktop's compositor**, in its kiosk profile, runs
  from a unit of atomos's as a service account of its own, in a login session
  on the first console; beside it, in a unit of its own and as the account,
  **Chromium**, in kiosk mode, shows the page — and goes nowhere but the
  page's origin and what `allow` lists, and not to what `deny` lists. **Or an
  application**: the compositor again, with the command in the second unit
  instead of the browser; or, on `display: text`, the command alone on the
  first console, drawing in text, in the one unit.
- **The compositor alone, and one program in it** (M22.15; the owner,
  2026-12-22): no shell, no dock, top bar, notification or overview, and no
  app of the desktop's. The image carries the compositor and what it runs
  on, the program and what it runs on, and nothing else of the desktop. The
  compositor serves **one socket and one client**: `wayland-0` in the
  kiosk's runtime directory, which only the compositor's account and its
  group -- the program's unit -- reach, and a second client is refused
  while the program is connected -- nothing else on the machine can put a
  window on the screen. Its windows are **full screen on
  the output and undecorated**, and stay so.
- **The program in a unit of its own**, `atomos-kiosk-program.service`,
  bound to the compositor's and started by it once it serves: the
  compositor starts no program ([CONTRIBUTING §3](../../CONTRIBUTING.md)),
  and the program holds none of the compositor's devices -- no console, no
  card's primary node, no input; the render node alone, with a graphics
  driver.
- **Each program its own account** (least privilege per program, §12b; the
  coordinator, 2026-12-22): the compositor runs as `atomos-kiosk-screen`,
  a service account the module makes and no configuration declares; the
  program as the block's account, a member of the compositor's account's
  group -- its one way to the socket -- and the first of a PID namespace of
  its own (`PrivatePIDs=yes`): it sees no process but its own, and has
  neither a number nor the right to signal the compositor. The login
  session is the compositor's, which logind lets its own account alone end:
  the program cannot end it either.
- **Started again whatever ended it**: the program's unit starts it again a
  second after it ends, each wait longer up to ten seconds, never given up
  (`Restart=always`, `RestartSteps=`, `StartLimitIntervalSec=0`), and systemd
  says so in the journal. Ten seconds at the longest, because systemd counts a
  unit's restarts for as long as it is not stopped, never from its last stable
  run (measured 2026-12-22 on systemd 257.13): a kiosk that has ended four
  times in its life waits the longest at every later end. Meanwhile the
  compositor keeps the screen, says that the program left and that it
  connected again, and the screen is not set up anew. The compositor's unit is
  started again the same way, and the program's with it -- and by **systemd's
  watchdog** too: while it works, the compositor's loop says it is alive
  every five seconds (`WATCHDOG=1`), and one silent for ten
  (`WatchdogSec=10s`), stopped by a signal or caught in a loop, is killed
  and started again; at rest it tells systemd once that it rests and is not
  woken for the watchdog until something wakes it, whose first act gives
  the unit's time back (the desktop's module page says what that does not
  find). A program on the
  console is started again by its unit the same way.
- **No way out by keys**: every key reaches the program — no switch of the
  console, no window switcher, no overview, no closing shortcut, no logout —
  but the administrator's chord, where `administrator_key` names one, which
  asks logind for the second console -- no login prompt there since no
  image starts one on any console (D-20261226-1715), and the chord goes
  with M22.623 unless the owner gives it another end -- logind's
  `SwitchTo`, the one way of every profile (decision 0293), which logind
  refuses until atomos's authority answers its question (roadmap M4.125).
  Refused, the chord leaves the screen as it is and the compositor says why
  in the journal. **A kiosk is not releasable before M4.125**: until then
  its administrator has no way to the console by the keyboard (the
  coordinator, 2026-12-23).
- **The program as a declared service account**, and never as root
  (Q-226): what a kiosk shows, and whoever gets at it through the screen,
  would have the whole machine.
- **Waiting for what it shows**: the network, and the service on the machine
  that serves the page, when the block names one.

It speaks the machine's language and types on the machine's keyboard: both are
read from where they already live — `locale` and `keyboard` — and
not written into the block a second time
([a block may require what another declares](../../CONTRIBUTING.md#a-block-may-require-what-another-declares)).
Which graphics stack draws it is `hardware`'s to say. On Wayland, always: nothing
atomos ships brings an X server
([§12c](../../CONTRIBUTING.md#the-display-server-is-not-ours-to-decide)); an
application shown in it speaks Wayland. Weston, the kiosk's compositor until
M22.15, left every image with it: the kiosk is the atomos Desktop's
compositor in its kiosk profile, as the desktop's session is in its desktop
one. No unit Debian ships is changed, and no shipped file touched: the unit,
the PAM service and Chromium's policy are atomos's own (§12a).

**Its own unit, and never a desktop's** (the owner, 2026-12-22). The kiosk
logs its account in at boot with no password, from a unit of its own,
strictly apart from the desktop's session, the login daemon and the
greeter ([login](../desktop/login.md#recovery-and-the-kiosk)): no PAM
conversation and nothing a passer-by could type into. A machine with a
session for people never carries it, held three times: the check of the
file refuses a `kiosk` beside a `desktop`; the build's audit refuses an image
whose kiosk unit stands beside any other unit that opens a login session on
a console (`the_kiosk_logs_in_alone`); and a desktop's machine claims that
systemd knows no kiosk unit (`desktop:no-kiosk`).

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `kiosk.url` | address | — | this or `command` | A page: an absolute `http` or `https` address with a host, written as RFC 3986 writes it — a space or a character beyond ASCII percent-encoded, as a browser's address bar would. It holds no user name or password, nothing between its `//` and an `@` before the host: such an address is an error at its line, and so is an entry of `allow` or `deny` with one, for the address is written into the image, into the kiosk's unit and the browser's command line, where every account can read it. A kiosk page cannot be given a user name or a password until the vault can name a page's credentials ([D-20261224-1424-2](../planning/decided.md)) |
| `kiosk.allow` | list of entries | none | no | Where the page may go besides its own origin. An entry is a scheme, a host — with `*.` before it for the host and every name under it — a port if not the scheme's, and the start of a path: `https://cdn.example.com`, `https://*.example.com`, `https://example.com/docs/`. Only with `url` |
| `kiosk.deny` | list of entries | none | no | Where it may not go, though `allow` or its own origin would let it: the same form, `https://intranet.example.com/admin/`. The entry that says the most about an address decides it ([below](#where-the-page-may-go)). Only with `url` |
| `kiosk.command` | list of words | — | this or `url` | An application: its program by its absolute path, then its arguments, run as written — no shell, no `PATH` lookup. Installed with `packages`, put there with `files`. A word with a control character is refused, and so is a program whose path ends in a backslash: the unit's description names it, and systemd would join the next line onto that one |
| `kiosk.display` | `graphical` or `text` | `graphical` | no | What it is shown on: a graphical screen, the atomos Desktop's compositor in its kiosk profile, or text alone on the first console with no display server, for a command that draws in text. A page needs a graphical screen |
| `kiosk.administrator_key` | key chord | — | no | The one chord that leads out of a graphical kiosk: it switches to the second console, for an administrator; that console carries no login since no image starts one on any console (D-20261226-1715), and the key goes with M22.623 unless the owner gives it another end. Two or more of `Ctrl`, `Alt`, `Shift` and `Super`, in that order, and a function key from `F1` to `F12`, joined by `+`: `Ctrl+Alt+F12`. A function key because it is the same key on every layout, and two modifiers so that nothing typed into the program is the chord by accident. Absent, no key leads out. Refused on `display: text` |
| `kiosk.blank_after` | duration | — | no | How long the screen stays lit with nobody touching the machine, from `1s` to `24h`: `10min`. Then the compositor turns the output off; the first key, button or motion turns it on again and reaches nothing, so a touch that wakes the screen presses nothing on it. Absent, the screen never blanks. Refused on `display: text`. Whether the machine itself sleeps is [`sleep`](sleep.md)'s |
| `kiosk.fonts` | list of fonts | none | no | The project's own fonts the page or the application is drawn with, as a desktop's ([`desktop.fonts`](desktop.md#parameters)): laid in `/usr/share/fonts/project` by the same step, found by Chromium and the application through fontconfig. Refused on `display: text`, whose console draws with its own font |
| `kiosk.user` | account name | — | always | The account the kiosk runs as. **A requirement**: it has to be declared under `users`, and as a service account (`service: true`) — the kiosk is shown to whoever walks past, so the account it runs as has no password, shell, home or key that would let somebody in as it. Refused otherwise, at this field, naming the service accounts there are |

Absent, the machine shows nothing of its own accord.

What it takes from elsewhere, and what it decides from that:

| Read from | What it decides |
| --- | --- |
| `keyboard` | The compositor's keymap, read from `/etc/default/keyboard`, where the keyboard module writes it |
| `locale` | The language Chromium speaks, which every service starts with. Chromium's other languages, `chromium-l10n`, are installed with it whatever the locale (the owner, 2026-12-20): a page may ask for its own |
| `hardware` | Whether the program may open the graphics card's render node, the one device vocabulary's `gpu` ([services](services.md#devices), Q-193): admitted by its unit's device policy and opened as a member of the node's group, `render` (`0660` by udev's own rule), as the program runs in no session whose seat gives it the node -- only when a graphics category is named, and only on a graphical display. The compositor draws on the card logind hands it either way. Without a category, Mesa draws in software: an application's kiosk, under `MemoryDenyWriteExecute`, with softpipe (`GALLIUM_DRIVER=softpipe`), as the desktop's session does; a page's, whose browser is excepted from it, with Mesa's own choice |

## Prerequisites

[`apt`](apt.md) installs what the compositor runs on for a graphical kiosk —
`libinput10`, GBM, EGL, GLES, `libxkbcommon0`, Mesa's drivers and
`xkb-data` (`atomos_modules::desktop::COMPOSITOR_PACKAGES`), and nothing else
of the desktop's — and `chromium`, always with `chromium-l10n`, for a page,
all without their recommendations, which is what keeps `xwayland` out. The
compositor itself, `/usr/lib/atomos/atomos-compositor`, is laid by the build
from the atomos Desktop's bundle, the one part of it a kiosk's image carries
(`atomos_config::schema::desktop::carried`): a working copy hands it in the
directory `--programs` names, a release finds it beside `atomos`.
What opens its session in logind, `libpam-systemd`, every image has: the
[`memory`](memory.md) module installs it for every login, and the kiosk needs
it on its machine ([`atomos module show kiosk`](../../manual/src/concepts/how-a-configuration-is-checked.md#modules-pulled-in)),
so it comes with the kiosk and runs before it.
The application a `command` runs is the configuration's to install.
[`system-file`](system-file.md) writes the PAM service and Chromium's
policy; [`systemd-unit`](systemd-unit.md) writes the units. The program's
account is [`users`](users.md)'; the compositor's, `atomos-kiosk-screen`,
the kiosk module makes with [`account`](account.md)'s helper.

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
- **`RestrictNamespaces` narrowed to `net pid user`**, not lifted: the three its
  sandbox confines every page in. With fewer it does not start.
- **`chroot` allowed** beyond the baseline's system calls: its sandbox shuts each
  page's process out of the file system with it.

Chromium keeps its own sandbox — there is no `--no-sandbox` anywhere — and runs
inside the unit's.

The session:

- **On the first console**, which carries no getty (D-20261226-1715). logind hands a session the
  screen only while its console is the one in front, and nothing would switch
  to another.
- **The console is its holder's**, `atomos-kiosk-console.service`:
  `atomos-init hold-the-console`, root with no capability and no socket,
  the leader of a session of its own whose controlling terminal the console
  is, for as long as the kiosk's session lives; the session's unit is bound
  to it and ends with it. The compositor holds no terminal, so neither its
  end nor anything it does lets the console go to another process
  ([decision 0293](../decisions/0293-the-graphics-device-s-five-rules.md),
  rule 2).
- **The screen and the input are logind's to hand over.** The session's unit
  — the compositor's — has a closed device policy, and opens no device
  itself. **On the unit, and not on the session:**
  logind moves the session's processes into a scope of its own, which the
  unit's cgroup — and with it the device policy — does not reach, while
  everything systemd sets when it starts a process (namespaces, the system
  call filter, capabilities) goes with them
  ([measurement 0042](../measurements/0042-kiosk.md), Q-154).
- **So a `/dev` of its own** holds what it may open, in the mount namespace
  the session's processes keep (Q-154): `PrivateDevices=yes` — the pseudo
  devices and the GPUs' nodes. No console, keyboard or mouse: the
  compositor reads each device's numbers from `/sys` and takes the device
  from logind by them, so the one descriptor it holds is the one logind
  hands over and takes back. The GPUs' nodes are bound in — every card's
  primary node, by which Mesa names the driver of the card logind hands
  over and draws on it, and which no account of the kiosk's may open
  ([decision 0293](../decisions/0293-the-graphics-device-s-five-rules.md),
  rule 1), and every render node. Not the machine's disks, its memory, its
  kernel log or anything else plugged in.
- **The program's unit keeps its control group**, no session taking its
  processes to logind's scope, so its closed device policy holds them: no
  device at all, and the card's render node where `hardware` names a card —
  what the program draws with on the card — never the card's primary node,
  the console or the input.
- **What it may hold of the memory is a seat session's**
  ([`memory`](memory.md), Q-229, measurement 0193 as amended 2026-12-24): the
  kiosk runs as logins do, as a desktop session does, with one memory model
  for both. The program's unit -- the page's browser, or the application --
  runs in its account's slice, `Slice=user-<uid>.slice` by the id the plan
  gives the account, under `user.slice`, as a person's programs live in the
  person's user slice (D-20261223-0720-3), never among the services, where it
  was held by nothing and the services were kept nothing; where the bound
  kills a process of it, the kernel kills all of it at once
  (`OOMPolicy=kill`), so no second kill takes another account's process while
  the first one's memory is given back. There every login together, the
  kiosk's program among them, holds three fifths of the memory and three
  twentieths more in swap, protected from the machine's background work up to
  three tenths; the account's slice holds as much, not an account's quarter --
  a step of this module's lays it once the account is made, by the memory
  module's one function for it; and the services are guaranteed 8 % and each
  that must survive its working set. A program on the console is its session's
  leader instead, in the session's scope in the same slice, and holds a
  login's fifth.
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
- **Its own runtime directory**, `/run/atomos-kiosk`, mode 0750, its
  group's to enter, made by systemd before the confinement exists; in it
  the socket, mode 0660, which the compositor opens to its group --
  `connect(2)` asks write permission on it -- while everything else it
  makes stays its own (`UMask=0077`). The one logind makes under
  `/run/user` comes after it and is not there inside it. The unit starts
  `/usr/lib/atomos/atomos-compositor` itself, no wrapper in front of it,
  and systemd names the directory to it in `$RUNTIME_DIRECTORY`; the
  session's `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS`, which PAM
  sets last of all to what the confinement hides, systemd takes out again
  (`UnsetEnvironment=`, applied after PAM), as in every session's unit,
  with the `HOME` systemd sets for its account, as in every compositor's
  (decision 0297, point 2). The rest of its environment is written whole,
  as every compositor's is: what systemd and the PAM session tell it
  (`atomos_program_manifest::COMPOSITOR_TOLD`) and what its unit says
  (`COMPOSITOR_OWN`), the unit's writer refusing any other variable.
- **The compositor reaches no network**: local and netlink sockets in the
  machine's network namespace alone -- the program talks to it over its
  socket, and udev says over netlink that a screen or a keyboard came or
  went. The program's unit reaches the network, which a page is shown from.
- **No password.** The PAM service checks the compositor's account as
  `login` does and registers the session with logind; systemd opens it, and
  nobody types into it.
- **The account's service manager runs beside it**, because logind starts one
  for every session that can hold the screen; nothing is installed to run in
  it, and it is named among the services that run as shipped
  ([hardening](hardening.md#hardening)).

Chromium, by policy (`/etc/chromium/policies/managed/atomos-kiosk.json`, beside
atomos's own of every browser, `atomos.json`: no NTLM, no Negotiate) and by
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

The compositor, in its kiosk profile (`atomos-compositor --kiosk`, [the
port's notes](../desktop/ports/compositor.md)): no X support at all, no shell
and no program started, one socket served, `wayland-0` in the kiosk's runtime
directory, to one client at a time, a screen that never locks and blanks only
after `blank_after`, no keyboard required, and `READY=1` told to systemd once
it serves the screen and its socket (`Type=notify`), which starts the
program's unit. It says, as messages of the journal's catalogue (decision
0256; [the journal's messages](../warnings/journal/README.md)),
`compositor-kiosk-program-connected`, `compositor-kiosk-program-left`,
`compositor-kiosk-client-refused` for a second client while one is
connected, and `compositor-kiosk-first-frame`, with the milliseconds since
the program connected, the first time each connection shows on the screen:
what the time from power-on to the program is measured by. From its
loop it tells systemd it is alive every half of `WATCHDOG_USEC` while it
works, so that a loop that stands still falls silent and is started again,
and that it rests once it waited half of it with nothing due
(`WATCHDOG_USEC=0`), watched again in the unit's time as it next wakes.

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
| Availability | `--enable-auto-reload`; the kiosk started without waiting for the network | A page that could not be loaded is loaded again by Chromium as the network comes; the kiosk waits for no network as the machine starts, which the boot would wait for with it, so that a network that never answers holds no boot and fails no version's trial (the brief trialnetwork) |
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
| What the compositor runs on, `chromium`, `chromium-l10n` and — the memory module's — `libpam-systemd` are installed, for `de_DE`, `en_GB`, `en_US` and the default alike, and nothing that is an X server or Weston | Chromium's languages on every kiosk (the owner, 2026-12-20); Weston left (M22.15) |
| An application's kiosk installs every package the compositor runs on and none of the desktop's own — no toolkit, theme, sound or app library | The compositor alone, no shell, no app (the owner, 2026-12-22) |
| The PAM service registers the session with logind and asks for no password | Nobody types into it |
| The policy is JSON, with no comment on top, and takes away developer tools, downloads, the password manager, extensions, safe-browsing lookups, metrics, the camera, every device chooser, Cast, the way past a certificate warning and component updates | What a kiosk has no use for |
| The kiosk's unit starts the compositor itself, its runtime directory the unit's, which systemd names to it, and PAM's runtime directory and bus taken out again, with `--kiosk` and nothing after it, as `atomos-kiosk-screen` and never the program's account, in a session on the first console, `notify`, watched for ten seconds, started again whatever ended it with a backoff and no start limit, its runtime directory its group's to enter and its umask the baseline's, Mesa's interpreting renderer and no shader cache on disk, wanting the program's unit; no input device bound in, every card's primary node and every render node bound in with or without a graphics driver, no network, nothing of the browser's or of the program's state, no PID namespace of its own, no administrator's key and no blanking unless written | The compositor has the screen and starts nothing |
| A graphical kiosk makes the compositor's account, a service account with no home and no shell, and its group; the program's unit runs as the block's account in that group. A kiosk on the console makes none | Least privilege per program (§12b) |
| The program's unit starts the browser — not Debian's wrapper, and without the time from Google — as the account, in the compositor's account's group, the first of a PID namespace of its own, bound to the compositor's unit and after it, told the compositor's socket, `simple`, started again with the same backoff and no start limit, with the browser's case, the page last; no session, console, input or card, no runtime directory of its own, the render node granted under the closed device policy only with a graphics driver, never the card's primary node, no `/dev` of its own taken away and handed back; never `--no-sandbox`, no `GALLIUM_DRIVER` | The program apart from the compositor |
| The administrator's key and the blanking reach the compositor's command line as written, the duration in seconds, and each is an input of the step, so that a change of either is a change of the plan | What leads out, and how long the screen is lit |
| A step without its inputs is refused | Nothing is guessed |
| The kiosk's account is held to what every login together may by a step of its own, after the account is made, over the slice of the id the plan gives it; the program's unit is in that slice and killed whole where its bound kills; a kiosk whose account the plan has no id for, and a step whose id is no number, refused | A kiosk is a seat session, with the desktop's memory model (Q-229, measurement 0193 as amended 2026-12-24) |
| The policy refuses every address but the page's origin, as this host and not its subdomains, and the allowed ones, lowered | Where a page may go (Q-113) |
| An application in the compositor runs in the program's unit as the account, told the compositor's socket, with none of a browser's exceptions, Mesa's software renderer the interpreting one, no policy, no `chromium` installed | Any application |
| An application on the console is the command alone, `simple`, its output the console's, a `tty` session, started again with the same backoff, no compositor installed and no unit beside it | With or without a display |
| An application on the console whose program `packages` brings hands the package facility no name of its own, none empty, and its step says each file it writes; and, planned and run whatever the locale, the display, the page and the configuration's own packages, every dpkg hand-over is exactly one step's declaration, the kiosk's among them (a property test) | The step runs no dpkg where it installs nothing (stage 3, 2026-12-13); a run installs what its step declared (`apt::Request::declared`) |

The unit writer's own tests (`crates/atomos-modules/tests/systemd.rs`) hold
the browser's case to its three differences and one system call, with every
other directive where it was, the session to its console, its device and its
socket families, and a restart that persists to its waits and no start limit;
a session that cannot be said — a dynamic user, a PAM name that is not one, a
console that is not one — is refused. A session whose group connects to its
socket says `RuntimeDirectoryMode=0750` once, and never for a user of the
moment; a unit asked for its own processes says `PrivatePIDs=yes`, once for
root, and nothing where it is not asked; a unit in its account's slice says
`Slice=user-<uid>.slice` once and `OOMPolicy=kill`, and one beside a session
or of no fixed account is refused. The engine's audit test
(`crates/atomos-engine/tests/audit/consoles.rs`) refuses the kiosk's unit beside a
desktop's session or any other unit that opens a session on a console, and
passes it beside the account's service manager and a unit that holds a
console with no session of PAM's. The compositor's
own tests (`crates/atomos-compositor/tests`) hold the kiosk profile itself:
one socket, one client at a time and a second refused, full screen, the keys,
the administrator's chord, the blanking, the program leaving and connecting
again, the socket opened to its group alone (mode 0660), and its rest:
told once, the compositor unwoken for longer than the watchdog's time, and
watched again in the unit's time first as a client comes. The chord's
grammar and the blanking's longest time are `atomos-kiosk-options`'s alone,
read by the configuration and by the compositor's command line alike; its
tests and its fuzz target, `read_key_chord`, hold that a chord written reads
back as itself and nothing else is read.

**Derived claims**, asked on the running machine:

| Claim | Level | What is asked |
| --- | --- | --- |
| `kiosk:running` | L3 | its manager says `atomos-kiosk.service` `active` ([`unit-active`](../boot/testd.md#the-file-it-reads)): with the compositor telling systemd itself, it has the screen |
| `kiosk:shows` | L3 | A process of the account's, started as `chromium` with the page's address among its words — or as the command's program — the process, not the unit file. Split at spaces as well as at NULs, because Chromium writes its command line back as one string; not matched by the process's name, which Chromium changes to its main thread's |
| `kiosk:as` | L3 | `systemctl show --property=User` names each unit's account: on a graphical display `atomos-kiosk-screen` for the kiosk's unit, the compositor's, and the block's account for the program's; on the console the block's account for the one unit |
| `kiosk:display` | L3 | On a graphical display: an `atomos-compositor` of `atomos-kiosk-screen`'s runs, with `--kiosk` among its words. On the console: the program's process, the account's, has `/dev/tty1` as its standard input |
| `kiosk:apart` | L3 | On a graphical display: the program's unit's main process is the account's, its parent is the service manager, not the compositor, which starts nothing; it is in a PID namespace other than PID 1's, number 1 there; and `atomos-kiosk-screen`'s group is among its groups. Broken by stopping the program's unit |
| `kiosk:watched` | L3 | On a graphical display: `run-watched atomos-kiosk.service 10000000`, the unit's main process started with `WATCHDOG_USEC=10000000` (`WatchdogUSec` says `0` while it rests), so a compositor whose loop falls silent is killed and started again. Broken by a drop-in with `WatchdogSec=0` and a restart of the unit, as systemd fixes a run's watchdog time as it starts |
| `kiosk:compositor/as-shipped` | L2 | On a graphical display: `systemctl show --property=ExecStart atomos-kiosk.service` says no `--check-every-frame`: the compositor starts as it ships, the check of every frame asked for only by a test image's drop-in (`desktop:compositor/as-shipped`). Broken by a drop-in that starts it with `--check-every-frame` |
| `kiosk:administrator-key` | L3 | Where `administrator_key` is written: the compositor, `atomos-kiosk-screen`'s, has the chord right after `--administrator-key` on its command line. Broken by stopping the kiosk |
| `kiosk:blank-after` | L3 | Where `blank_after` is written: the compositor has the seconds right after `--blank-after`. Broken by stopping the kiosk |
| `kiosk:font/<name>` | L1 | `file-matches-source`: `/usr/share/fonts/project/<name>` is the project's file, byte for byte, one claim for each font the block names: the image carries it as it is. Broken by the daemon's own breaker, the file's content replaced |
| `kiosk:font_found/<name>` | L3 | `fc-list --format=%{file}\n` names `/usr/share/fonts/project/<name>`: fontconfig, which the browser and the application ask, finds it. Broken by a tmpfs over the directory |
| `kiosk:kept` | L3 | `/var/lib/atomos-kiosk` is on a tmpfs of nine or ten percent of `MemTotal`, as the kernel answers for the file system the directory is on | What the kiosk keeps is bounded, and its own. Broken by remounting it at the size of the writable layer, 80 %, and mended at 10 % |
| `kiosk:devices` | L3 | Inside the session's own mount namespace, by `nsenter`: no block device, no `/dev/mem`, no `/dev/kmsg`; a text session's console there, and for one that draws no console -- its holder holds it (decision 0293, rule 2) -- and no `/dev/input` either, which logind hands the compositor (its cards: `kiosk:cards`); and the program's unit beside it under a closed device policy whose grants, as systemd shows them, are exactly the clock's read-only one the baseline implies (`char-rtc r`, for `ProtectClock=`) and the render node of a card the hardware names, nothing else | What its processes can open, as they see it. Broken by a drop-in that binds the console in (`BindPaths=/dev/tty1`) where it draws, and with `PrivateDevices=no` on a text screen, and a restart |
| `kiosk:cards` | L3 | Where it draws: inside the compositor's mount namespace, as the compositor runs -- its user, group and supplementary groups read from `/proc/<pid>/status` and set by `setpriv` -- every card's primary node there, one at least, refused for want of permission: it holds only the card logind hands it, though the nodes are there for Mesa to name the card's driver by (decision 0293, rule 1) | No group added to the compositor, by its unit or a drop-in, opens a card. Broken by a drop-in that adds `SupplementaryGroups=video`, which owns the cards, and a restart |
| `kiosk:hardened` | L2 | `systemctl show` for every property of the baseline, compared whole, for each unit: the compositor's as the baseline is, the program's with a browser's three differences for a page and none for an application, and nothing else moved; and in each unit but a browser's, what holds `MemoryDenyWriteExecute=yes` as systemd shows it: `NoExecPaths=` beginning `/ /dev /tmp /var/tmp`, `ExecPaths=` beginning `/usr`, and no `shmat` or `shmget` in the allow list of calls |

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
X server and no Weston in it, and the compositor's packages.

`a_kiosk_s_page_holds_what_its_seat_session_may_and_meets_its_bound` builds a
kiosk of a page of its own, in Chromium, with root reachable over SSH to read
the memory, on the test machine of 4 GiB (Q-229, measurement 0193 as amended
2026-12-24): the memory claims of a seat session answered, `memory:seat/kiosk`
among them; every process of the browser's unit in the kiosk account's slice;
a page that holds 1.25 GiB written with a sequence that does not compress --
more than a quarter of the memory -- holds it in the browser's group, nothing
killed for it on the console or by any group, and answers a key, how soon said
for the record; a page that then holds without end is killed whole at the seat
session's bound, every kill inside `user.slice` and among the browser's
processes until the page is shown again, `system.slice`'s `oom_kill`
unchanged, the compositor and logind, the journal, NetworkManager and the time service's two
the processes they were; and every claim holds again. Everything the kernel
says of the memory around each step is printed under `READ memory` lines.

`a_kiosk_s_page_is_drawn_and_reaches_its_server_again_once_its_browser_lost_a_part`
boots the same kiosk and page, and ends two parts of the browser in turn,
each its one process of the browser's unit found by the argument Chromium
starts it with, by `SIGKILL`: the graphics process first, while the page
shows its first state, then the network service. After each, Chromium says
the end on the console (`GPU process exited unexpectedly`, `Network service
crashed or was terminated`) within a minute, the page answers a key within
another -- its answer presented, and its name fetched from its server
through the network service started again -- a process of the part runs
again, and the kiosk sent on its intranet the test's own alone. A wait on
the page that runs out prints the browser as it is under `READ`: each
process of its unit with its kind, the unit's memory and task events, and
the files of Chromium's crash database, which a part that crashed writes and
a part that was killed does not.

`a_kiosk_shows_its_one_program_full_screen_and_lets_nobody_out` builds the
minimal image — a kiosk of `foot`, a terminal that speaks Wayland alone, told
a background colour nothing else on the screen has, running a command that
prints nothing, with `administrator_key: Ctrl+Alt+F12` and `blank_after:
1min` — starts it from its disk the same way, and holds:

- **the program, full screen, alone**: the screen is the program's colour at
  every corner but the cursor's and over 99 % of it; the compositor runs with
  `--kiosk` last and no program, no process of the shell's
  or the notifications' runs, the one Wayland socket is the compositor's,
  `/run/atomos-kiosk/wayland-0`, and a second client on it -- root's `foot`
  -- is refused and the compositor says so, the program unchanged; the
  program is the main process of its own unit, in its account's slice
  (`0::/user.slice/user-<uid>.slice/atomos-kiosk-program.service`), and the
  service manager's child; every claim the machine makes held, `kiosk:apart`,
  `kiosk:watched`, `kiosk:administrator-key` and `kiosk:blank-after` among
  them;
- **no key leads out**: `Ctrl+Alt+F2`, `Ctrl+Alt+F3`, `Alt+Tab`,
  `Alt+Escape`, `Super`, `Alt+F4`, `Ctrl+Alt+Backspace` and
  `Ctrl+Alt+Delete`, each pressed: the first console still in front, the same
  compositor and program, the program still filling the screen;
- **the administrator's key is logind's to grant**: `Ctrl+Alt+F12` asks
  logind for the second console, which it refuses until atomos's authority
  answers (M4.125; no owner of polkit's name on the bus): every picture taken
  after it is the program's, the first console stays in front with the same
  compositor and program, and the compositor says
  `org.freedesktop.DBus.Error.AccessDenied` in the journal. That the chord
  reaches the console is the authority's claim (07-authority);
- **a program killed comes back**: `kill -KILL` of the program, and a new one
  runs beside the same compositor; the program's unit says `Scheduled
  restart job` and the compositor `compositor-kiosk-program-left` in the journal,
  and the program fills the screen again;
- **the program cannot reach the compositor**: the compositor's process is
  `atomos-kiosk-screen`'s, the program's the account's and number 1 in its
  own PID namespace; with the program's credentials -- its account, its
  group and the compositor's -- `kill -STOP` of the compositor is refused
  from the program's own namespaces (`No such process`) and from the
  machine's (`Operation not permitted`), and so is logind's
  `TerminateSession` of the compositor's session; the compositor still runs,
  its session is not closing, and the kiosk is the same;
- **a compositor killed comes back**: `kill -KILL` of the compositor, and a
  new compositor and a new program run within the backoff's longest wait
  and fill the screen; the kiosk's unit says `Scheduled restart job`;
- **a compositor stopped comes back**: `kill -STOP` of the compositor, by
  root, right after it refused a second client -- a wake that watches it
  again, for at rest it is not --, and systemd says `Watchdog timeout`, kills it and starts it again
  with a new program, filling the screen;
- **the screen blanks, and wakes**: left alone, the screen goes dark no
  sooner than its minute; `Shift` lights it again with the same compositor
  and program on it. Every check before it presses `Shift` first, which the
  compositor swallows when it wakes the screen, so that no chord of the
  test is spent waking it;
- **how long it took**: the time from the kernel's start to the compositor's
  line that the program showed its first frame, and from power-on -- the
  moment QEMU was started, as the desktop's test counts it -- printed;
  and the size of every file the build wrote and how many packages its
  record lists, printed for the comparison with the desktop's image
  ([measurement](#measured)).

Both tests, and the session's readout beside them
(`a_session_s_processes_live_in_logind_s_scope`), stand the kiosk in a
world the test serves (CONTRIBUTING §7, roadmap M0.458;
`crates/atomos-cli/tests/acceptance/kiosk_world.rs`). Its office, the
network the internet is behind, is a wire to the prober, which hands it its
address, answers its names from the world's zone and serves the project's
time servers over NTS at their addresses, certified by the test world's
authority, which only a test image trusts: `time:synchronised` holds against
that world, never against PTB's or Netnod's real servers. The tests add the
lobby an `intranet`, a network the internet is not behind, at QEMU's first
address written, on QEMU's user network: the host serves the pages there and
forwards root's SSH to it. Every frame of the kiosk's card there is
captured, and each test ends by holding that every packet the kiosk sent
there was the test's own with the host -- to a port a server of the test's
listens at, or from the port SSH is forwarded to.

## Measured

Measured 2026-12-22 (block desktopkiosk, and its first fix round) by the
two acceptance tests, each image built and booted in QEMU on an Azure build
VM with emulated VGA and Mesa's software renderer. The times of the last
three rows were taken on one VM, atomos-build3, one test after the other,
power-on counted alike in both: from the moment QEMU was started. A time is
an order of magnitude, not a benchmark.

| | Kiosk of one program (`foot`) | Desktop machine (`ada`'s session) |
| --- | --- | --- |
| Packages installed (the image's record) | 262 | 431 |
| Root file system, `image.root.raw` | 303,280,128 bytes (289 MiB) | 499,580,928 bytes (476 MiB) |
| Its verity tree | 4,816,896 bytes | 7,925,760 bytes |
| Kernel start to the compositor serving (its journal line's stamp) | — | 8.5 s and 6.8 s (two boots) |
| Kernel start to the first app's frame (the kiosk compositor's journal line's stamp) | 8.2 s, 8.8 s and 10.2 s (three boots) | — |
| Power-on to the first app's frame | 11.5 s, 12.0 s and 13.6 s (the same boots; the compositor's line read off the console) | 16.6 s and 13.2 s (the same boots; the first app's window read off the screen, while the session started every app) |

The kiosk carries two fifths fewer packages and a root two fifths smaller
than the desktop: no shell, no app, no toolkit, theme, sound or app library
— the compositor, what it runs on, and the program. From power-on to the
first app on the screen it was up to five seconds sooner on the same VM,
and with the desktop's quicker boot as good as level: one VM's boots spread
as widely as the two images differ.
The two are read differently, as each test can: the kiosk's compositor says
when the program's first frame was shown, a line the desktop's has no
counterpart of, so the desktop's first app is read from the screen, every
quarter of a second from when the compositor says it serves (so that no
picture slows the start before), once the compositor's background shows and
a window covers part of it. Earlier single boots on other VMs (atomos-build5,
atomos-build8, atomos-build12) put the same lines from 8 s to 25 s after
the kernel's start: the times are the VMs' more than the images'. The UKIs
are not compared: the kiosk's is an installer's (`target: installation`),
the desktop's a disk's.

Since 2026-12-25 (rulebook R22.63) the desktop starts no app at login, and
its test reads power-on to the session's first screen instead: the
compositor's line that it reveals the session, off the console, as the
kiosk's first frame is read. The desktop column above is of the session
that still started every app, and is to be measured again in that form.

**With the faces** (2026-12-27, block fontfaces). Since [the faces of every
script](../desktop/faces.md), every kiosk on a graphical display carries the faces of
every script and colour emoji. A page or a program may show any language,
so the faces are not only the desktop's. The documents' faces, the serif faces the
PDF engine draws a document's text in where it embeds none, are the
desktop's alone: a kiosk opens no document of the engine's. The same test's kiosk of one
program was built from the tree before the faces (develop at `fbcd013c92`)
and from the tree with them, each on an Azure build VM (atomos-build20,
atomos-build3):

| Kiosk of one program (`foot`) | Before the faces | With the faces | Difference |
| --- | ---: | ---: | ---: |
| Packages installed (the image's record) | 262 | 262 | 0 |
| Root file system, `image.root.raw` | 303,362,048 bytes (289.3 MiB) | 328,916,992 bytes (313.7 MiB) | +25,554,944 bytes, +8.4 % |
| Its verity tree | 4,825,088 bytes | 5,222,400 bytes | +397,312 bytes |

The faces were files beside the image's other faces, with no package, the
emoji among them, as they are again since block emojivector
(D-20261230-2239; the [faces](../desktop/faces.md)). For
the desktop's root, the same 24 MB are 3.8 %
([0438](../measurements/0438-the-starts-and-the-image-with-the-faces-and-without.md)).
The two runs' first frames were timed on different VMs, so they are not
compared.

## Pitfalls

**The first console is the kiosk's.** No console has a login prompt; a
machine with a keyboard has the other consoles, which nothing switches to
but the administrator's chord, where one is written.

**One client at a time.** The compositor serves one connection while it
lasts: a program that connects once and stays connected -- GTK, Qt,
Chromium, `foot` -- is shown; one that starts a second program wanting a
display of its own while it is connected itself, finds that one refused.
That is the point: nothing but the program reaches the screen. A program
that probes the display, disconnects and connects again is served again.

**The pointer is the program's.** The compositor of a kiosk carries no
cursor theme of its own (no icon theme is installed): where the program sets
no cursor, none is shown, which a touch screen wants anyway. GTK, Qt and
Chromium set their own.

**A page that needs a camera, a microphone, a download, a USB device, a serial
port, a HID or Bluetooth device, or a Cast screen does not get one.** The
policy takes them away and there is no field to give them back.

**What was there at boot is what it has** (Q-231). A keyboard, a mouse or a
screen plugged in later is what logind says it is — the compositor takes
each device from logind; its own `/dev` holds no input device, and the
cards' nodes there, which Mesa names the card's driver by, are refused to
its account — but a kind of
device that was not there when the kiosk started is not, and nothing
restarts the kiosk to look again: changed hardware is a reboot. A kiosk
that restarted whenever something was plugged in would be one a passer-by
can make blink.

**The program fills the primary monitor; every other one shows the
background.** As gnome-kiosk lays its program out, the program's windows
are full screen on the primary monitor -- the built-in panel, else the
first connected -- and stay there wherever the monitors go: a monitor
plugged in later is laid out beside it and shows the background, one
unplugged takes nothing of the program with it, and the primary replaced
or gone has the program configured anew to the next primary's size. No
monitor at all at the compositor's start is a start refused, which the
unit's backoff repeats until one is plugged. Blanking turns every monitor
off, and a monitor plugged while they are off stays off with them until
input wakes them all.

**The program is the first of its own PID namespace**, and so is given no
signal it has no handler for: its unit's stop reaches it as `SIGTERM` where
it handles that -- Chromium and `foot` do -- and as `SIGKILL` five seconds
into the stop where it does not (`TimeoutStopSec=5s`, in place of systemd's
ninety): the stop stands between the screen and the next program, after a
compositor that ended. A program that leaves processes of its own
behind when they end has them reaped by nobody but itself.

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

**A browser that loses its renderer, or its network service as it starts,
shows nothing, and nothing tells the kiosk** (measured 2026-12-28 on the test
machine of the tests above). Chromium starts its graphics process and its
network service again whenever either ends, and a page already on the screen
is drawn again and reaches its server again
(`a_kiosk_s_page_is_drawn_and_reaches_its_server_again_once_its_browser_lost_a_part`). Two ends it does not come back from: every renderer of the page
killed leaves the screen white while the browser runs on and the journal
says nothing; and the network service ended as it starts -- before the
page's first load, as on a machine under heavy load, where Chromium says
`Network service crashed or was terminated` -- leaves the page unloaded and
the screen white for good. The unit runs, the compositor holds one frame and
nothing follows, exactly as for a page that is still: neither the unit nor
the compositor can tell them apart, and only the browser knows its page is
gone. As long as the browser does not tell the kiosk, such a kiosk shows
white until it is started again.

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
- [The faces of every script](../desktop/faces.md) — a page's and colour emoji, laid by this module's step of the fonts library on a machine with no desktop
- [`users`](users.md) — the account
- [`hardening`](hardening.md) — what runs as shipped beside it

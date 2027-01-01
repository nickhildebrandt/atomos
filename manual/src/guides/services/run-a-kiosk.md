---
type: how-to
area: services
listing: services/lobby-screens
---

# Run a kiosk

Show one web page or one app full screen, on a machine that does
nothing else: a screen in a lobby, a timetable, a terminal at a counter.
The machine's file says what it shows and as which account, and atomos
lays the rest: a compositor that serves the one program and no other, the
program in a unit of its own and no key that leads anywhere but where the
file says.

## Before you begin

- A project with a machine for the screen, as [Create a project and add
  machines](../projects/create-a-project.md) makes one. A kiosk is the
  machine's one session: a machine whose file has a `desktop` shows no
  kiosk.
- For a page: its address, and the addresses it loads from. A page is
  shown by Chromium, which Debian builds with patented codecs; every
  image carries them, as [What is not free in an
  image](../../concepts/what-is-not-free.md) says.
- For an app: the program, built for the machine, that draws by
  Wayland. atomos runs no X server.

## Declare the account it runs as

The kiosk runs as an account the machine's file declares, a service's
(`service: true`): it has no password, shell or home that would let
anybody who walks past in as it. It is never root.

## Show a page

The lobby's first screen shows the hotel's welcome page:

```yaml
{{#include ../../../listings/services/lobby-screens/welcome.atomos.yaml}}
```

- `url` is the page, an `http` or `https` address. It holds no user name
  or password: the address is written into the image, where every account
  can read it.
- The page goes to its own origin and nowhere else, unless `allow` names
  another: an address, a host with `*.` for every name under it or the
  start of a path.
- `deny` closes an address that its origin or `allow` would open. The
  entry that says the most about an address decides it.

## Show an app

The second screen shows the next departures from the stop outside, drawn
by an app of the hotel's own. Its file brings the program with
`files` and names it in `command` instead of `url`:

```yaml
{{#include ../../../listings/services/lobby-screens/departures.atomos.yaml}}
```

`command` is the program by its absolute path, then its arguments, run as
written: no shell reads it. `display: graphical` says that it draws by
Wayland; a program that draws in text needs no screen of graphics, and
`display: text` runs it alone on the first console. Whatever the program
needs beside itself, you bring with it and tend, as [Choose where a
program of your own runs](choose-where-a-program-runs.md) says of every
program of your own. The app runs under the baseline every unit of
atomos's carries, unchanged: no memory that is both written and run, so a
program that compiles its code as it runs does not start. The listing holds
a stand-in at `bin/departures`, a few lines of text that say what belongs
there: put your app in its place before you build.

## Decide how it is left and when it rests

Every key reaches the program: no key switches the console, closes the
window or ends the session.

- `administrator_key` is the one chord that leads out, to the second
  console, which carries no login: two or more of `Ctrl`, `Alt`, `Shift`
  and `Super`, in that order, and a function key. Without it no key leads
  out. Until atomos's own authority answers the request it makes, the
  chord is refused and the screen stays as it is, so a kiosk is not yet
  one to put where people rely on it.
- `blank_after` turns the screen off after so long with nobody using it.
  The first key, button or motion turns it on again and reaches nothing
  on it.

Whatever ends the program, its unit starts it again within ten seconds,
and the compositor keeps the screen meanwhile. A page starts from a clean
browser every time the machine starts: nothing a passer-by left in it
outlives a restart of the machine.

## Verify

Run `atomos validate` with the machine's name in the project's directory.
It refuses a kiosk whose account is not a declared service account, a
page with a user name or a password in its address and a kiosk beside a
desktop, and it reads every file the machine brings, the app among them,
which has to be in the repository:

```console
$ atomos validate departures
Validate ./departures.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
 ✓ [2/6] Check schema and coherence [..] s
 ✓ [3/6] Check build inputs on this machine [..] s
...
```

With `--expectations` it lists the claims the kiosk implies, each with
the line it follows from:

```console
$ atomos validate welcome --expectations
...
│ kiosk:running                    Three  kiosk (default)                                          │
│ kiosk:shows                      Three  kiosk.url:26:8                                           │
│ kiosk:as                         Three  kiosk.user:25:9                                          │
│ kiosk:display                    Three  kiosk.display (default)                                  │
│ kiosk:apart                      Three  kiosk.display (default)                                  │
│ kiosk:watched                    Three  kiosk (default)                                          │
│ kiosk:compositor/as-shipped      Two    kiosk (default)                                          │
│ kiosk:administrator-key          Three  kiosk.administrator_key:33:22                            │
│ kiosk:blank-after                Three  kiosk.blank_after:34:16                                  │
│ kiosk:hardened                   Two    kiosk.user:25:9                                          │
│ kiosk:kept                       Three  kiosk (default)                                          │
│ kiosk:devices                    Three  kiosk (default)                                          │
│ kiosk:cards                      Three  kiosk (default)                                          │
...
```

Among them: that the kiosk runs and shows the page as its account, that
the program runs apart from the compositor, which starts nothing, that a
watchdog restarts a compositor that falls silent, and that the session
opens no device but what it draws with. `atomos test` asks them of the
running machine, and [Test your
project](../testing/test-your-project.md) runs them.

## Related

- [Choose where a program of your own runs](choose-where-a-program-runs.md)
- [Graphics and Wayland](../../foundations/linux/graphics-and-wayland.md)
- [Users, permissions and capabilities](../../foundations/linux/users-and-permissions.md)

# desktop

## Summary

What a desktop session needs of the image (Q-465): **the atomos Manual**,
which every app's Help opens, and **the browser** it opens in, offline. The
seed of the atomos Desktop's module (roadmap M12.1), which grows it by the
compositor, the login and the session's units; today it is what Help needs
(M12.16, the owner, 2026-12-20: no Help app, no online fallback). Each app's
Help hands its page, `file:///usr/share/doc/atomos/html/desktop/<app>.html`,
to `GtkUriLauncher`, which asks GIO what `text/html` opens in.

- **The manual**, built as HTML by mdBook with its own offline search, at
  `/usr/share/doc/atomos/html`: directories 0755, files 0644, owned by root.
  It is atomos's own, as its programs are, so no package brings it: the build
  lays it into the image from beside the `atomos` that runs it -- a release
  puts it there, `/usr/lib/atomos/manual` in the Debian package -- or from
  where `--manual` says. A working copy builds it with
  `ci/manual-diagrams.sh` and `cargo xtask manual build --into <directory>`;
  the effect stage builds it into `target/release/manual`, beside the
  programs (`ci/release-flags.sh`'s `release_manual`). A build for a machine
  without a desktop session is handed no manual and lays none.
- **The browser**: Chromium, Debian's package, installed as the
  [kiosk](kiosk.md) installs it (`atomos_modules::browser`): without its
  recommendations, always with its other languages, `chromium-l10n` (the
  owner, 2026-12-20): a page may ask for its own.
- **The browser as the default** for web pages, the freedesktop way: a
  `mimeapps.list` in `/usr/share/applications`, the place the MIME
  applications associations specification gives a distribution's defaults,
  naming Chromium's desktop entry, `chromium.desktop`, for `text/html`,
  `application/xhtml+xml` and the `http` and `https` schemes. GIO reads it for
  every person of the machine; a person's own choice, in their
  `~/.config/mimeapps.list`, comes before it, as the specification has it,
  and so does an administrator's in `/etc/xdg/mimeapps.list`.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `desktop.users` | list of account names | — | always | The people who sit at the machine. **A requirement**: each is declared under `users`, as a person (`service: false`), each once. A service's account, a name `users` does not declare, or an empty list is refused at this field |

Absent, the machine has no desktop session: no browser, no manual in HTML,
nothing graphical of its own. **Refused beside a `kiosk`**: a kiosk gives the
screen to one page or one program, a desktop session to people.

What it takes from elsewhere:

| Read from | What it decides |
| --- | --- |
| `users` | That each person the block names is one |

## Prerequisites

[`apt`](apt.md) installs `chromium`, always with `chromium-l10n`; [`system-file`](system-file.md) writes `mimeapps.list`. The manual is
laid by the build itself as it lays atomos's programs, after every module,
and needs no module.

## Declared ports

None.

## Hardening

Nothing runs: the module installs a browser and writes one file. The manual
is static pages and scripts that run in the browser, loaded from the disk; it
makes no request to a third party (decision 0070), so a page opens on a
machine with no network as it does on one with a network. How the browser
itself is confined in a session is the desktop's milestone's (M12.1, M12.3).

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `desktop:manual/<page>` | L2 | `manual-page`: the page, every file it loads or links to on the disk, and the search index it names (`path_to_searchindex_js`) are there | One claim for each page of the manual's part The atomos Desktop -- `desktop/index.html` and every app's page, `desktop/calculator.html` among them -- read from the manual's own table of contents, never a second list (`atomos_config::schema::desktop::pages`). Help's page shows, with its style and its search, offline. The breaker moves the page aside |
| `desktop:opens/text/html` | L3 | `default-application text/html chromium.desktop`: the type resolved as GIO resolves it for a person with no choice of their own -- the `mimeapps.list` files of `XDG_CONFIG_DIRS` (`/etc/xdg`), then of `XDG_DATA_DIRS`' `applications` (`/usr/local/share`, `/usr/share`), in that order, their defaults, added and removed associations, then the entries that declare the type, each skipped where it is hidden or its program is not there to run | A page handed to the desktop opens in the browser -- with the project's own `mimeapps.list`, `default-application text/html -`: in whichever installed application it names. The breaker mounts an empty tmpfs over `/usr/share/applications`, every entry hidden, and the type opens in nothing |

Both are answered by `atomos-testd` ([its protocol](../boot/testd.md)).
`atomos-cli`'s QEMU test `a_desktop_session_carries_its_manual_and_opens_it_in_the_browser`
builds a desktop session's image with the manual, boots it, reads every claim
back and breaks each; the module's own tests
(`crates/atomos-modules/tests/desktop.rs`) hold what it plans: nothing without
the block, the browser with its languages and the defaults with it.

## Pitfalls

**The manual is the build's, not the configuration's.** A desktop session's
image is built only where the manual is found: beside `atomos`, or where
`--manual` says. A working copy that has not built it is told how.

**The page list is the manual's.** A page added to the manual's part The
atomos Desktop is a page every desktop session's image is held to carry,
with nothing else to change; a page taken out of it is no longer claimed.

**Chromium owns web pages.** It is the desktop image's browser and the
default of `text/html` (Q-528). A project that installs another browser
makes that one the default only by its own configuration -- a
`mimeapps.list` of its own, laid by `files` in a directory GIO reads it
from, `/etc/xdg` above all -- and F1 then opens the manual in it. The claim
follows: where the project lays such a list, `desktop:opens/text/html` holds
that the type opens in an application installed on the machine, whichever
the list names, rather than in Chromium.

## Example

```yaml
# workstation.atomos.yaml
users:
  - name: ben
    service: false
    shell: /bin/bash
desktop:
  users: [ben]
```

Realistic: [the reference desk](../schema/reference/desk.atomos.yaml), a
class of desks for the people of an office.

## See also

- [`kiosk`](kiosk.md) -- the browser installed the same way, and the screen
  given to one page instead of to people
- [`system-file`](system-file.md) -- which writes `mimeapps.list`
- [`users`](users.md) -- the people the session is for
- [The `desktop` block](../schema/README.md#a-desktop-session-is-for-the-people-it-names)

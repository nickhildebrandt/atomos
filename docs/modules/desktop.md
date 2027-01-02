# desktop

## Summary

The atomos Desktop on the machine's screen, for the person the configuration
names (Q-465, roadmap M12.1): a machine with a `desktop` block starts
straight into that person's session, the compositor drawing on the screen
and the Settings and the applications it takes in it -- every one by
default, the atomos Desktop Utilities an image carries: Text Editor,
Calculator, Clocks, Sound Recorder, Archive Manager, Files, System Monitor
and Console, each there to be opened and none started before it is used
(rulebook R22.63) -- with **the atomos Manual**, which every app's Help
opens, and **the browser** it opens in, offline.

- **The applications chosen, and what each needs, nothing else** (the
  owner, 2026-12-22: the desktop in sensible blocks; roadmap M22.298).
  The image carries the closure of its roots in atomos's one table of
  programs (`atomos_programs::desktop_of`, decision 0264): the session's
  own programs -- the compositor and the grant of realtime scheduling it
  needs, the Secret Service, the Settings -- and each application chosen,
  with the programs it needs (the Clocks their alarm service and the
  broker that wakes the machine, Files and the Document Scanner the
  decode helper, the Archive Manager its archive reader) and the Debian packages of the libraries it
  links beyond the toolkit, as its crate's manifest names them once --
  the image installs them, and its about dialog reads them from the table
  of programs to credit them (`packages`: GtkSourceView for the Text Editor and the
  Calculator, GMP, MPFR and MPC for the Calculator's numbers, VTE for the
  Console, GStreamer for the Sound Recorder and the Clocks, libgweather's
  catalogues of its conditions and its places' names for the Clocks and
  the Weather (decision 0108), the
  compressors for the Archive Manager). An application not chosen leaves
  nothing behind: no program, no entry, no icon, no catalogue, no schema
  file, no unit, no file of the session bus, no claim that it runs, and no
  package that it alone needs -- GStreamer stays on every desktop, which
  plays sound through it ([`media`](media.md)), and the compressors are
  Debian's base system's. What follows from the entries laid
  follows with them: which apps open a type (`mimeinfo.cache`), the
  shell's search providers and live items (decision 0262). One part stays
  whole: the compiled settings schemas, `gschemas.compiled`, which the
  release compiles once from every application's schema with GLib's
  compiler; an image of fewer applications carries their compiled schemas
  in that one file until atomos compiles them itself, and the atomos
  Manual stays whole, its page of an application not chosen and that
  page's claim included (both open in roadmap M22.298).

- **The atomos Desktop's own programs and data** -- its internal programs,
  which no person starts by name: under `/usr/lib/atomos` those a unit
  runs (`atomos-compositor`, the broker that wakes the machine,
  `atomos-wake`, the Clocks' alarm service, `atomos-clocks-alarms`, the
  Secret Service, `atomos-secret-service`, the grant of realtime
  scheduling, `atomos-realtime`, the session manager,
  `atomos-session-manager`, the search service, `atomos-search`, the feed
  of a home's changes, `atomos-search-feed`, and the scan service,
  `atomos-scand`, once the Desktop root takes it, roadmap M22.130 -- the
  power service the Settings and the settings daemon ask, `atomos-power`,
  is every machine's, the [`sleep`](sleep.md) module's),
  under `/usr/libexec/atomos`
  the helpers apps start (the decode helper, `atomos-picture-loader`, and
  the Archive Manager's archive reader, `atomos-archive-reader`), each
  app at
  `/usr/bin/<app>`, the apps' desktop entries with every language's
  translations, their icons in the hicolor theme, their message
  catalogues -- the desktop's languages, English and the 24 of the
  owner's D-20261227-2016, every app complete in each (`atomos_gettext::languages`;
  many of the translations are atomos's own, made with a language model
  and checked by an independent back-translation, and no native speaker
  has reviewed them yet) -- and their settings schemas, compiled, at
  `/usr/share/atomos/desktop/schemas` -- are atomos's own, as its programs
  are: no package brings them, and no `files` entry may. The
  build lays them into the image from beside the `atomos` that runs it -- a
  release puts them there, `/usr/lib/atomos/desktop` in the Debian package
  -- or from the directory `--programs` names, once the steps have run, and
  holds each program to the image's libraries first (decision 0039). The
  directory is a tree rooted where the image is, and a file in it anywhere
  but the desktop's own places refuses it: it can put nothing over a program
  of the image's (`atomos_engine::desktop`). The effect stage builds it into
  `target/release/desktop` with every program of the release (`cargo xtask
  build programs`, which gathers it with `atomos-manual-build build
  desktop`).
- **Their libraries and what those load**, Debian's packages: GTK 4,
  libadwaita, GLib's catalogue of its messages (`libglib2.0-data`, which
  GLib only recommends), GtkSourceView, GStreamer's core and base libraries, libinput,
  GBM, EGL and Mesa's drivers (the software rasteriser among them), the
  keymaps, Cantarell and DejaVu (Noto's script faces and its colour emoji
  are no package: the
  [fonts library](../desktop/faces.md) lays them, the screen's and those the
  PDF engine draws a document's text with where the document embeds none,
  [decision
  0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
  section 5), the Adwaita and hicolor icon themes, the
  MIME database, the SVG loader, dconf, and the person's own bus
  (`dbus-user-session`) (`atomos_modules::desktop::PACKAGES`, and the
  compositor's own, `COMPOSITOR_PACKAGES`, which a [kiosk](kiosk.md)
  installs alone). No X server, Xwayland, Mutter, gnome-shell, GDM or
  Weston. GStreamer's plugins and
  PipeWire with WirePlumber and its PulseAudio server are the
  [`media`](media.md) module's, which a desktop session brings.
- **The session**, `atomos-desktop@<account>.service`: a unit of atomos's
  for each person -- started at boot for the machine's one person until
  07-setuppersons turns the boot to the login screen, and by the login
  daemon once a person signed in (below) -- that opens a login session for
  the person on the first console through PAM (`/etc/pam.d/atomos-desktop`),
  as logind keeps every session, and runs `atomos-compositor` in it, as
  the person. The login screen's session is on the second console, so
  that both stand on the seat while one hands over to the other
  (decision 0269, point 5). logind starts the person's own
  service manager beside the session, and the session bus in it. The
  baseline hides the person's runtime directory, `/run/user/<uid>`, from
  the session; of it, the session has the bus's socket alone, bound in
  read-only at `/run/atomos-desktop/bus` by the account's id
  (`BindReadOnlyPaths=`), which the compositor's privileged interfaces are
  served on (decision 0219). Of the person's home, which the baseline
  hides too, the session has one directory alone, writable: the
  compositor's state, `~/.local/state/atomos-compositor`, bound in at
  `/run/atomos-desktop/state/atomos-compositor` and named on its command
  line (`--state`), where it keeps the places of the person's windows
  (decision 0361): a place the person owns, as each part of the shell
  sees its own (`atomos_programs::COMPOSITOR_HOME_PLACES`), which the
  storage module makes with the two directories it is in, the person's
  and closed (0700), at every start before the session, and which the
  compositor judges by the object as it starts. The
  session starts once the home is mounted (`RequiresMountsFor=`). The session's unit is a step of its
  own, which reads the person's account: it is written once the accounts'
  composer has made the account.
  **How the compositor is told where the session is:** by systemd's own
  interfaces and its command line, never by the session's variables. The
  unit starts `/usr/lib/atomos/atomos-compositor --bus
  unix:path=/run/atomos-desktop/bus --state
  /run/atomos-desktop/state/atomos-compositor`
  itself, no wrapper in front of it: the
  bus's address is an argument the module writes, from the one path the
  socket is bound at. Its runtime directory is the unit's own,
  `/run/atomos-desktop` (`RuntimeDirectory=`, mode 0700, the person's),
  which systemd names to it in `$RUNTIME_DIRECTORY`; it binds its Wayland
  socket there. PAM sets the session's `XDG_RUNTIME_DIR` and
  `DBUS_SESSION_BUS_ADDRESS` last of all, after the unit's `Environment=`,
  to the person's runtime directory the baseline hides, and systemd takes
  both out again once PAM's environment is merged (`UnsetEnvironment=`,
  applied after PAM: measured on systemd 257, the sessionpaths block's
  report). The desktop shell's components are handed the same two places as
  `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS`. `HOME`, which systemd
  sets to the person's home for the unit's `User=`, goes with them: the
  compositor sees every key typed into the protected dialog, and its
  environment names no place of the person's home, where libxkbcommon,
  the cursor themes, Mesa and fontconfig would look (decision 0297,
  point 2; REQ-COMPOSITOR-22). The rest of its environment is written
  whole, by name: what systemd and the session's PAM stack (`pam_unix`,
  `pam_systemd`, no `pam_env`, so no file of the person's) tell it,
  `atomos_program_manifest::COMPOSITOR_TOLD`, and what its unit says,
  `COMPOSITOR_OWN` -- the unit's writer refuses any other variable of a
  compositor's unit, and the desktop's QEMU test reads the running
  compositor's environment and holds it to the two. It compiles its keymaps from `/usr/share/X11/xkb` and reads
  the pointer's image from `/usr/share/icons` whatever its environment
  says (REQ-COMPOSITOR-20, REQ-COMPOSITOR-21); it is undumpable from its
  exec (decision 0365), and its unit writes no dump of its memory
  (`LimitCORE=0`, REQ-SEC-141): killed by a signal whose action is a
  core, it leaves none,
  and what a crash says on its standard error, a panic's line, place and
  message, is in the journal. The confinement's `ProtectHome=` is not
  what keeps the person's files out of it.
- **What of the person's a session's unit is handed, judged by the
  object** (the coordinator's ruling on block shellinimage, 2026-12-25):
  systemd binds a unit's places as root and follows every link on the path
  it binds from (systemd 257's `namespace.c`). The bus's socket the
  session's unit binds, and the settings' directory each part of the desktop
  shell's binds read-only (`~/.config/dconf`, from
  `atomos_programs::SHELL_HOME_PLACES`, made by the person's own unit of
  the [storage](storage.md) module's, as the person, which each part
  wants and starts after), lie below directories of the
  person's, where she may lay a link at any time -- between any check of
  the path and the bind -- to something she could not reach herself.
  What must hold is that nothing she could not read herself is read or
  acted on by a program of her session. So the program judges the object
  mounted, not the path: once the unit's namespace is made its mounts no
  longer change, and as it starts, before it reads or connects, the
  compositor opens its bus's place, and each part its settings' place,
  without following a link, and holds the object itself to a socket, or a
  directory, of its own user's (`atomos_syscall::fs::handed`). Settings
  that are not hers are not read -- the part runs on their defaults,
  said in one line --, and a bus that is not hers is not reached: the
  compositor serves its privileged interfaces on no bus and starts no
  session's target over it, so that the person's graphical session does
  not start, and says both as an error. Handing the directory over
  by a descriptor a process of hers opened was the other way: it would
  carry her right to write it, so that read-only would rest on the part's
  own discipline rather than on a mount; and a place of root's to bind it
  from would need a service of root's that mounts in the machine's own
  namespace, a greater risk than the one it removes. What remains: the
  foreign object stays mounted in the unit's namespace, which she cannot
  enter, and nothing of the program reads it; and a directory or socket
  that is hers but lies below one she cannot enter passes -- it is hers.
  A part's bus is not judged: it is in her runtime directory, bound whole
  from `/run/user/<uid>`, a mount point she cannot replace, and the part
  resolves it itself, as the person, so that a link of hers there leads
  only where she could go herself. Nor could a part keep from it: GTK and
  GApplication connect by `DBUS_SESSION_BUS_ADDRESS`, which only setting
  the environment would withhold, a call Rust 2024 makes `unsafe`; and
  judged as the part starts, the socket her service manager has not made
  yet would count as foreign.
- **The login screen** (roadmap M22.366; Q-652, answered 2026-12-25;
  M22.17): laid on every desktop, and started where the session the
  machine opens as it starts failed for good, until 07-setuppersons turns
  the boot to it. Its compositor's unit,
  `atomos-greeter-session.service`, opens a logind
  session of the greeter class on the second console as the account
  `atomos-greeter`, through its PAM service `/etc/pam.d/atomos-greeter`
  (the session's three lines), and runs `atomos-compositor --greeter` in
  it, which binds `/run/atomos-greeter-session/wayland-1` and serves the
  login screen's unit alone. The login screen's, `atomos-greeter.service`,
  runs `atomos-greeter --login-socket /run/atomos-login/de.ts13.atomos.Login`
  as the same account in that account's session slice,
  `user-<uid>-session.slice` -- the place by which its compositor and the
  login daemon know it. The compositor's unit wants the login screen's, and
  each is bound to the other (`BindsTo=`): a stop of either stops the
  other. The login screen is ordered after its compositor and after the
  login daemon's unit (an order alone: started together, it finds the
  daemon's socket bound). It is started again alone a second after a failure
  (`RestartMode=direct`, its compositor kept), three times in a minute at
  most (`StartLimitBurst=3`, `StartLimitIntervalSec=60`, DQ-18), and is
  failed then, which stops its compositor and puts the consoles back on
  the screen (its `OnFailure=`): nobody signs in there
  (D-20261226-1715), and atomos Setup is the one way out. The compositor is started again
  directly on a failure, which systemd passes to no unit bound to it: the
  login screen ends of itself as its display goes -- GTK exits at a lost
  connection -- and is started again behind the new compositor, whose
  start, 100 ms after its crash, comes before the login screen's second:
  one start of its three. A compositor that cannot start puts the consoles
  back on the screen too -- the login screen's failures are the one way
  there: a person's session that cannot start gives the screen to the
  login screen --; no getty follows a failed login screen
  (D-20261226-1715). The greeter's program and the
  login daemon's are the Desktop root's. The module declares the
  account, which the accounts' composer makes; a step of its own, after
  it, writes the PAM service and the units, the login screen's by the
  account's id as the image has it.
- **The login daemon**, `atomos-login.service` (roadmap M22.16): the one
  program that asks a person's password, through PAM's service
  `/etc/pam.d/atomos-login` (`pam_unix`'s `auth` and `account` lines
  without `nullok`, each ended by `pam_deny`, and `password` and
  `session` `pam_deny` alone: it calls neither, and a facility the file
  lacked would be `other`'s), laid in the step that installs the daemon.
  It runs as its own account,
  `atomos-login`, its unit in `shadow` and `tss` alone
  (`SupplementaryGroups=`), as which `pam_unix`'s helper reads the
  password's hash and the daemon reaches the TPM for the persons' records
  (`/var/lib/atomos-persons`, a kept place of its own alone); it binds its socket in its runtime
  directory, `/run/atomos-login`, says it is ready once it serves
  (`Type=notify`), and is started at boot. Its failures' record, the
  waits after a wrong password, is the file
  `/var/lib/atomos-login/attempts`, the login daemon's own file in a kept
  place of its own (`/var/lib/atomos-login`, its other kept place, its
  own alone, under the early key), mode 0600 and the daemon's
  account's, so that a start of the machine buys no attempt. Both of its
  places are [state model](../decisions/0094-one-state-model.md) places
  (roadmap M6.44): on a machine with a pool, the datasets
  `<pool>/atomos-persons` and `<pool>/atomos-login`, which outlive every
  start; without a pool, in memory and lost at every start -- every
  guesser's tries fresh again, every person's record made anew -- which
  the build says and holds until it is acknowledged
  ([`state-in-memory`](../warnings/state-in-memory.md)). Its unit reaches
  both by their paths (`ReadWritePaths=`) and requires their mounts
  (`RequiresMountsFor=`), so that it stops before they are unmounted, with
  no `StateDirectory=` to give them their owner and mode again at each
  start: the image carries both directories, the daemon's, 0700, and the
  storage module gives a pool's datasets the same. Neither its memory nor a core of
  it reaches the disk: no swap, no compressed swap (`MemorySwapMax=0`,
  `MemoryZSwapMax=0`) and no core (`LimitCORE=0`). It is started again a
  second after a failure, then with growing waits up to a minute.
  Every PAM service the Desktop opens -- `atomos-desktop`, `atomos-greeter`
  and `atomos-login` -- is a row of one table of the module's
  (`atomos_modules::desktop::PAM_SERVICES`), each unit's `PAMName=` from
  the same row.
- **From the login to the session** (decision 0269): once the password is
  right, the daemon asks systemd to start the person's session's unit,
  `atomos-desktop@<account>.service`, while the login screen still holds
  the screen; it waits for the start job's end, asks logind for the
  session of the unit's main process and asks logind to bring it in front
  (`Activate`), and waits until logind says it is (`Active`) -- the whole
  start within 45 seconds, before the login screen's own minute is out. Then it answers the login screen, which ends: its unit stays
  stopped, and its compositor, bound to it, ends with it. No unit
  conflicts with another (`Conflicts=`): once the machine starts to its
  login screen (07-setuppersons), the person's unit, at its clean end -- a
  logout -- starts the login screen's compositor again (`OnSuccess=`),
  whose unit wants the login screen's; until then the session that opens
  at boot is started again whenever it ends, as before the login
  screen. systemd starts the
  person's unit for the daemon's account and logind brings its session in
  front for it by the authority's rules (`LOGIN_DAEMON`), which the image
  carries once the authority's daemon does (01-authority).
- **The session's end** (roadmap M0.200): the person logs out as logind
  ends every session -- logind's `TerminateSession` for her own session,
  which logind grants its own account. The machine's shutdown ends it
  through logind too, but differently: the person's service manager stops
  at the same time and may refuse the call below, and no test measures
  that path yet. logind's scope of the session sends the compositor
  SIGTERM and, at once, SIGHUP; it takes either as the request to stop.
  The desktop shell's components, its own children, are stopped first. It removes
  its public socket, so that nothing connects through it and nothing
  starts the graphical session again by it; then, as the session's
  display server -- the compositor that holds its seat through logind --
  it asks the person's service manager, on the session bus, to stop
  `graphical-session.target`, which stops every app, the alarm service
  and the Secret Service, each as a stopped unit, while the compositor
  still serves them. It waits for its clients to leave, at most five
  seconds (`atomos_compositor::ending::ENDING`), says how long they took,
  gives the screen and its devices back, and exits with status 0. A
  compositor started headless in a terminal of her session and told her
  session's bus (`--bus`) is not its display server: it leaves her graphical
  session as it is, as a nested Mutter does. The session's unit then
  ends, and starts again (`Restart=always`) until 07-setuppersons has
  its clean end start the login screen for whoever comes next. Two parts wait:
  - The apps are stopped without being asked: decision 0209's inhibitors
    -- `Writing` and `Unsaved` hold the logout off, and the session asks
    before a window with such work closes -- need a session manager the
    desktop does not have yet, so that unsaved work is lost at a logout
    or a shutdown today (roadmap M0.208).
  - GNOME ends a session in another order: gnome-session ends the apps,
    and gnome-shell goes last. Here the desktop shell's components leave before
    the apps, and are counted among the clients waited for; the desktop shell is
    to be stopped after the wait, its clients left out of the count
    (roadmap M0.209).
- **The person's account's memory**: a drop-in over the account's slice,
  `user-<uid>.slice.d/30-atomos-seat-account.conf`, holds it to what every
  login together may -- three fifths of the memory, three twentieths more in
  swap, three tenths protected -- and the same over its session slice,
  `user-<uid>-session.slice`, where the desktop shell's parts run, which an
  account's own quarter over `user-.slice` would otherwise reach by the
  prefix of its name: the desktop shell shares the person's budget with the apps,
  where every other account holds a quarter, as it holds a kiosk's account:
  a desktop session is a seat session, with one memory model for both
  ([memory](memory.md), [measurement
  0193](../measurements/0193-the-memory-of-a-desktop-session.md)). A step of
  its own for the same reason as the session's unit, laid by the memory
  module's one function for it: the slice is named by the account's id,
  which the image has once the account is made, and which must be the one
  the plan gave it. Not the memory module's own step: it comes before this
  module's packages, which every account comes after.
- **The apps** the image carries -- the Settings and the applications
  chosen --, each a unit of the person's service manager,
  `app-<identifier>.service` in `app.slice` (systemd's convention for an
  app's unit, named by `atomos_app_id::app_unit`, which the Console's
  host service admits the Console's own by, and read back by the portal
  and the permission service through `atomos_app_id::app_named`,
  decision 0227), wanted by `atomos-desktop.target`, which binds
  `graphical-session.target`. The compositor starts the target itself,
  once it serves and every monitor on has presented its first frame after
  the mode set, as its session's display server -- the apps, started
  together, took the processors from that frame and left a mode set's
  black on the screen 650 ms on a loaded machine of two processors
  (2026-12-25); away from the front, or with no monitor on, it starts it
  at once, and a monitor that joins meanwhile delays nothing: its unit
  tells it the
  target (`--session-target atomos-desktop.target`), and it asks the
  person's service manager on the session bus (`StartUnit`), as its end
  asks the manager to stop the graphical session -- one program starts and
  ends the session, and nothing watches a file for it. A path unit that
  watched for the compositor's socket did before, and missed the socket of
  a second login: the person's manager woke at the runtime directory made
  anew and could not watch it while it was still root's, before systemd
  handed it to the person, and its watch of `/run` heard neither the
  handover nor the socket ([measurement
  0364](../measurements/0364-a-path-unit-misses-a-socket-in-a-directory-made-anew.md),
  roadmap M0.203). Where the manager is not on the bus yet, the compositor
  waits for its name and asks then, within 90 s; a session whose target is
  still active -- its compositor killed, its session never ended -- starts
  nothing twice: an app that runs is left as it is, and one that lost its
  display comes back by its own unit or by the start, whichever is first.
  The compositor's end closes the start before it asks the manager to stop
  the graphical session, so that a logout right after it served meets no
  start behind it.
  Each app's unit is a D-Bus service of the app's identifier
  (`Type=dbus`, `BusName=`), and each app has a file of the session bus,
  `/usr/share/dbus-1/services/<identifier>.service`, whose `SystemdService=`
  names that unit: a launcher -- Files, and the dock and the desktop shell when
  they come -- asks an app to show itself or to open files by D-Bus
  activation (`org.freedesktop.Application`), and the bus starts the app by
  its own unit where it does not run, with no unit, command line or
  environment of the launcher's
  ([decision 0238](../decisions/0238-apps-are-launched-by-d-bus-activation.md),
  [decision 0239](../decisions/0239-every-app-is-activatable-by-its-own-unit.md)).
  Beside each app's unit is its profile (Q-591), written from the same
  description of the app the unit is: `/usr/share/atomos/app-profiles/<identifier>.yaml`,
  root's and `0644`, which the sandbox, the bus's launcher and the firewall
  read by the app's ID -- today every section at the closed end, each
  filled by the block that owns it ([the app profile](../desktop/app-profile.md)).
  The image's test
  `every_app_the_desktop_image_carries_has_exactly_one_profile_but_those_named_without_one_yet`
  holds that every app of atomos's own the image carries with a desktop
  entry has exactly one, its own by the one reader, and that the directory
  holds no other. Chromium, which the image carries with its entry, has no
  profile yet -- its table ID, `chromium`, is no app's ID -- and the test
  names it so: block 06-browserconfine brings its profile.
  These units, like every unit and drop-in the image lays for a
  person's service manager, are under `/usr/lib/systemd/user`, which only
  the image writes: what an image ships is the vendor's, `/etc` is what a
  machine says of itself, and a service judging an app by its unit takes
  the unit's file for the image's (rulebook R22.35) -- the compositor
  judges a privileged caller by a unit read from under `/usr` alone
  (decision 0219, point 3 and its amendment of 2026-12-22). Every service
  manager on the
  machine reads that directory (root's at an SSH login, `nobody`'s for a
  probe), so each of these units carries `ConditionUser=` with the
  person's name: no other manager starts the person's apps. Each unit
  says the session's environment itself (`Environment=`), from the one
  list every unit of the session takes
  (`atomos_program_manifest::SessionEnvironment`, the desktop module's
  `session_environment`): the socket (`WAYLAND_DISPLAY`), the session's
  type, the kit's schemas (`GSETTINGS_SCHEMA_DIR`), the decoders' ranks
  (`GST_PLUGIN_FEATURE_RANK`, the [media module](media.md)'s) and two
  switches that keep every program from asking for an accessibility bus:
  GTK 4's (`GTK_A11Y=none`) and Chromium's (`ACCESSIBILITY_ENABLED=0`),
  for nothing of atomos owns `org.a11y.Bus` and any program of the
  person's could (decision 0228's amendment of 2027-01-01, attack-r62-1).
  The login screen is told GTK 4's switch as well. While a
  part of the session -- its apps, its bus, the Console's tabs -- still
  runs under the person's own manager, that manager is told the same list
  by one file, `/etc/environment.d/60-atomos-desktop.conf`, rendered from
  it: an app a person starts from the Console finds its settings.
  An app started without that environment -- from a login by ssh -- says
  in one line that it is started from the person's session, and ends
  with 1.
- **The manual**, built as HTML by mdBook with its own offline search, at
  `/usr/share/doc/atomos/html`: directories 0755, files 0644, owned by root.
  It reaches the image as the desktop's programs do: from beside `atomos` --
  `/usr/lib/atomos/manual` in the Debian package -- or from the directory
  `--programs` names. A working copy builds it into its `target/release`
  with the programs, by `cargo xtask build programs`.
- **The browser**: Chromium, Debian's package, installed as the
  [kiosk](kiosk.md) installs it (`atomos_modules::browser`): without its
  recommendations, always with its other languages, `chromium-l10n` (the
  owner, 2026-12-20): a page may ask for its own. It is given atomos's
  managed policy (`/etc/chromium/policies/managed/atomos.json`): it
  authenticates to a server by Basic and Digest alone, never by NTLM,
  which Chromium builds in with no switch to leave it out ([decision
  0300](../decisions/0300-the-exit-from-debian.md), point 3), nor by
  Negotiate, Kerberos's.
- **The browser as the default** for web pages, the freedesktop way: a
  `mimeapps.list` in `/usr/share/applications`, the place the MIME
  applications associations specification gives a distribution's defaults,
  naming Chromium's desktop entry, `chromium.desktop`, for `text/html`,
  `application/xhtml+xml` and the `http` and `https` schemes. GIO reads it for
  every person of the machine; a person's own choice, in their
  `~/.config/mimeapps.list`, comes before it, as the specification has it,
  and so does an administrator's in `/etc/xdg/mimeapps.list`.
- **Which apps open a type**: the index beside the entries,
  `/usr/share/applications/mimeinfo.cache`, of every entry's `MimeType`
  -- the kit's apps' and the packages' -- which GIO lists an app for a
  type by. The build writes it once the desktop is laid, as Debian's
  `update-desktop-database` trigger would where `desktop-file-utils` is
  installed; the image has none. So Files opens a text file in the Text
  Editor, and offers the app of any type the kit's entries name.
- **The Clocks' alarms** ([decision 0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md)):
  an alarm rings, and a timer ends, while the Clocks are closed and while
  the machine is suspended.
  - *The alarm service*, `atomos-clocks-alarms`, one per person: a user
    unit, `/usr/lib/systemd/user/atomos-clocks-alarms.service`, of the session's
    infrastructure (`Slice=session.slice`), `Type=dbus` with the bus name
    `de.ts13.atomos.Clocks.Alarms`, started with the graphical session
    (`WantedBy=graphical-session.target`) and by its name -- the session
    bus's file in `/usr/share/dbus-1/services` hands its activation to
    systemd (`SystemdService=`) -- in the desktop's person's service
    manager alone (`ConditionUser=`), as the apps' units are. A hidden
    desktop entry,
    `de.ts13.atomos.Clocks.Alarms.desktop` (`NoDisplay=true`), gives its
    notifications the Clocks' name and icon, and declares the service the desktop
    shell's provider of the timers', the ringing alarms' and the next alarm's live items
    (`Implements=de.ts13.atomos.DesktopShell.LiveItems1;`, decision 0262). It links GLib, GIO and
    GStreamer: the module installs `libglib2.0-0t64`, `libgstreamer1.0-0`,
    `libgstreamer-plugins-base1.0-0`, `gstreamer1.0-plugins-base` and `gstreamer1.0-plugins-good` -- the bell
    is Ogg Vorbis, played by `autoaudiosink` -- and `dbus-user-session`, the
    bus a person's service manager starts.
  - *The broker*, `atomos-wake`: the one process of the machine that holds
    `CAP_WAKE_ALARM`. Its socket, `atomos-wake.socket`, listens at
    `/run/atomos-wake/socket` (`SOCK_SEQPACKET`, mode 0666) and starts it at
    the first connection, handing it the socket as its standard input. A
    person's alarm service asks it for one instant on the boot clock, at
    most eight days ahead, and holds it as long as its connection; the
    broker keeps one `CLOCK_BOOTTIME_ALARM` timer for each person, which
    the kernel sets the real-time clock to as the machine suspends. It
    answers the alarm service of a person logged in and nobody else: the
    process that connected, named by its pidfd, is one of
    `user@<uid>.service/session.slice/atomos-clocks-alarms.service` as the
    control group's `cgroup.procs` lists them, logind says the person is
    `online` or `active`, and the process is still there once all of that
    was read.
  - Both programs are internal programs of the atomos Desktop, laid by the
    build from its bundle with the compositor and the apps: one delivery
    for every program of the desktop's own.
- **The person's secrets** ([decision 0242](../decisions/0242-atomos-s-own-secret-service.md)):
  atomos's own Secret Service, `atomos-secret-service`, in place of GNOME
  Keyring -- a user unit,
  `/usr/lib/systemd/user/atomos-secret-service.service`, of the session's
  infrastructure (`session.slice`), owning `org.freedesktop.secrets` on
  the person's session bus and started by that name alone, wanted by no
  target (`Type=dbus`, its bus file `org.freedesktop.secrets.service`
  naming the unit): a session that asks for no secret starts no provider.
  It keeps every app's passwords and keys in one sealed file under
  `~/.local/share/atomos-secret-service` and hands a secret out on the bus
  only encrypted to its caller's session, refusing `plain`; it serves the
  Secret Service's interfaces alone, no portal's. With it comes OpenSSL,
  which it links. Its clients are the apps, over the bus, and no
  command-line client is laid: no `secret-tool`, and with it no libsecret,
  which no program of the image links or needs, Chromium included: it
  speaks the Secret Service on the bus itself. It opens its session with
  the algorithm `plain`, which the Secret Service refuses on the bus
  (decision 0242, point 3), and so encrypts its cookies under its own
  `basic` store, whose key is a constant of Chromium's (Debian's Chromium
  156, measured with and without libsecret on 2026-12-31). That its saved
  logins lie under the same constant is inferred from Chromium's one key,
  not measured. Its Safe Storage key from the person's store waits for
  roadmap M22.275, whose route through the Secret Service the bus refuses
  as decided; the lasting answer for the person's passwords is atomos's
  own browser, which fills them from the password manager.
- **Realtime scheduling** ([decision 0253](../decisions/0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md),
  rulebook R22.47): a thread that must keep a deadline -- the sound
  server's data threads, and the compositor's KMS thread once it has one
  (M22.9) -- runs ahead of every ordinary thread only under a realtime
  policy, which no program of a person's may set for itself. It is granted
  by `atomos-realtime`, the one process of the machine that holds
  `CAP_SYS_NICE`:
  - its unit, `/etc/systemd/system/atomos-realtime.service`, runs as its
    own account, `atomos-realtime`, under the baseline but for
    `RestrictRealtime=` -- setting another user's thread's realtime policy
    is its work -- and `ProtectProc=` -- it reads the caller's
    `/proc/<pid>/limits` and task list -- (`Exception::RealtimeGrant`),
    reaching local sockets alone, in the base's agent layer,
    `base-agent.slice` ([decision 0152](../decisions/0152-layer-isolation.md)):
    its canary guards the machine's processors and has to see realtime
    threads alone, where in the workload the exhaustion catalogue's fork
    bomb kept the canary unheard past its 750 ms in 10 of 20 storms
    ([measurement 0424](../measurements/0424-the-realtime-grant-s-canary-beside-a-fork-bomb.md));
    the claim `exhaustion:realtime_grant_beside_fork_bomb` holds it, while that
    bomb is at its bound, below `base.slice` as the kernel says of its
    process, answering within the canary's 750 ms, the same run, its canary
    never said starved;
  - the system bus starts it for its name's first call
    (`/usr/share/dbus-1/system-services/org.freedesktop.RealtimeKit1.service`,
    through systemd), and its policy
    (`/usr/share/dbus-1/system.d/atomos-realtime.conf`) lets its account
    alone own `org.freedesktop.RealtimeKit1` and every account call it --
    RealtimeKit's interface, which PipeWire's `module-rt` asks; no
    RealtimeKit and no polkit are on the image;
  - it grants `SCHED_RR` with `SCHED_RESET_ON_FORK` to a thread of the
    caller's own whose hard `RLIMIT_RTTIME` the caller set to at most
    200 ms, and only to the compositor of the session in the foreground of
    a seat, at priority 1, and to that person's sound server --
    `pipewire.service` and `pipewire-pulse.service` -- at 1 to 20, each
    named by the bus's pidfd of the caller; anybody else -- WirePlumber, a
    login over SSH, another user, another unit -- is refused, and every
    grant and refusal is said in its journal. A user is answered at most 25
    times in 20 s; a person's sound server holds at most 2 threads at
    realtime at once, what PipeWire uses (measurement 0188), and their
    compositor 1. A canary thread of the service's own, at the top of
    ordinary scheduling, cheeps every 250 ms while a thread is held at
    realtime or grants are refused; unheard for 750 ms, every thread
    granted is demoted to `SCHED_OTHER` and grants are refused for 5
    minutes, said as a warning in its journal. With no thread held and no
    refusal under way, the canary and its watchdog wait on a condition no
    timer wakes.
- **The apps' inhibitions and the session's end** ([decision 0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md),
  roadmap M22.94): atomos's own session manager, `atomos-session-manager`,
  serves on the person's session bus the part of GNOME's
  `org.gnome.SessionManager` that GTK and the desktop shell ask -- `Inhibit` and
  its kin, `Logout`, `Shutdown`, `Reboot`, `Suspend`, and `CanShutdown`,
  `CanReboot`, `CanSuspend` answering gnome-session main's
  `ActionAvailability` -- and no more of gnome-session. The shell's power
  menu asks it alone, as gnome-shell main does, and makes no call on the
  system bus (roadmap M22.377). Where logind refuses one of the `Can`
  questions, the session manager refuses the question with logind's own
  error, where gnome-session answers "unavailable", so that the menu
  shows the entry greyed with why rather than hiding it; where logind
  does not answer, or the bus answers for it, with gnome-session's
  general error. Every inhibition an app asks through GTK
  (the kit's `inhibit::Inhibitor`) is held for the session for as long as
  the app holds it, and asked of logind as a `block` inhibitor in the
  app's name, with atomos's own mapping (decision 0209's table) -- the
  session's end to `shutdown`, suspend to `sleep`, idle to `idle` --, so
  that
  `systemd-inhibit --list` names the app and the machine's sleep and idle
  honour it. A logout, power-off or restart is asked of the person in the desktop
  shell's end-session dialog, as gnome-session asks it: always, where the desktop
  shell's menu asks in gnome-session's `normal` mode, and where an app
  holds the session's end off, the busy apps listed; a question not
  answered within a minute and a half is closed and the session goes on,
  and a dialog listing busy apps is told to stay open a minute longer
  than that, so that no countdown of its own ends the session.
  A logout ends the person's graphical session alone, by logind, and what
  they left running from an SSH login runs on; the session manager's end
  lets go of every inhibition it held, and the apps' later ones are held
  by the one started anew. Its unit, `atomos-session-manager.service`, is
  one of the system manager's, run as the person in their session slice
  (`user-<uid>-session.slice`, inside `user-<uid>.slice`), bound to their
  runtime directory and shown their session bus alone of it; it is ready
  once it holds its name, and the session's unit starts after it: GTK
  looks for the session manager once, as each app starts up. systemd
  watches it (`WatchdogSec=120s`) while it works; asked nothing, it tells
  systemd once, half that after its last work, that it rests, and wakes no
  more until something comes, whose first act has it watched again
  (REQ-OBSERVE-392, roadmap M22.626) -- the beat once a minute at an idle
  desktop gone.
- **The power service** the Settings and the settings daemon ask,
  `de.ts13.atomos.Power`, is not this module's: every machine runs it,
  whatever its image ([`sleep`](sleep.md), [decision
  0202](../decisions/0202-atomos-s-own-power-service.md), roadmap M12.104).
  The session's unit starts after it, so that the row of the boot -- the
  profile kept, or balanced's on battery -- is written before the
  desktop's first frame.
- **The scanners** ([decision 0224](../decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md),
  roadmap M22.96): atomos's scan service, `atomos-scand`, the one owner of
  every scanner of the local networks, serving `de.ts13.atomos.Scanner` to the
  apps over Varlink -- laid where the machine runs it
  (`atomos_config::schema::desktop::scans`): a desktop, once the Desktop
  root takes the service, which it does not until the service's reach is
  held to the scanners found (M22.130; the coordinator, 2026-12-24). Until
  then no image holds any of what follows. A system service, `atomos-scand.service`, of an
  account of its own, `atomos-scand`, started by its socket,
  `atomos-scand.socket` -- a stream at `/run/atomos-scand/de.ts13.atomos.Scanner`
  (`ListenStream=`, `Accept=no`, mode 0666: the service judges each caller
  by the kernel's word, `SO_PEERCRED`), enabled for `sockets.target` --
  and by nothing else: no target wants it, and it ends after a minute
  nobody asked. Its socket is its standard input (`StandardInput=socket`),
  what it says goes to the journal (`StandardOutput=journal`,
  `StandardError=journal`), it tells systemd it is ready (`Type=notify`),
  and the keys of the scanners a person confirmed are in its state
  directory, `/var/lib/atomos-scand/keys` (`StateDirectory=atomos-scand`).
  That directory is a place of the [state model](../decisions/0094-one-state-model.md)
  (roadmap M22.261): on a machine with a pool, a dataset of its own,
  `<pool>/atomos-scand`, mounted there, the service's account's, with
  16 MiB of room, so that a key confirmed outlives a start and a scanner
  whose key changed since is refused as changed, not shown as one nobody
  confirmed; claimed `storage:owned/var/lib/atomos-scand` and
  `state:outlived/var/lib/atomos-scand` ([storage](storage.md)). Without a
  pool it is in memory and lost at every start: a person confirms each
  scanner's key again after a start, and the build says so and is held
  until it is acknowledged ([`state-in-memory`](../warnings/state-in-memory.md)).
  With it comes OpenSSL, which it links.
- **The person's search of their files' names** ([decision 0205](../decisions/0205-the-central-search-s-names-index.md), roadmap M22.48):
  - *The search service*, `atomos-search serve` (its one command; it
    answers `--help` and `--version` as every program does): a user unit,
    `/usr/lib/systemd/user/atomos-search.service`, of the session's
    infrastructure, owning `de.ts13.atomos.Search` on the person's session
    bus, started with the graphical session and by that name, opening local
    sockets alone (`RestrictAddressFamilies=AF_UNIX`), under the whole
    unprivileged baseline, `RestrictSUIDSGID=` among it: its walk opens
    each directory beneath the home name by name with `openat(2)`, which
    that directive's filter lets pass, where it answers `openat2(2)`
    `ENOSYS` (roadmap M22.741); its hidden entry,
    `de.ts13.atomos.Search.desktop`, declares it the desktop shell's provider of the
    overview's file results (`Implements=org.gnome.Shell.SearchProvider2`),
    under Files' name and icon.
  - *The feed of a home's changes*, `atomos-search-feed`: an instance of
    `atomos-search-feed@.service` for each connection to
    `/run/atomos-search-feed/de.ts13.atomos.SearchFeed` (`Accept=yes`), which every person may connect
    to (`0666`; the feed judges the caller by `SO_PEERCRED`) and none more
    than twice at once (`MaxConnectionsPerSource=2`, counted per user for a
    local socket since systemd 256), 64 at once in all; an account of its
    own, `atomos-search-feed`, whose one capability is `CAP_SYS_ADMIN`,
    reaching no network, with fanotify's two calls beyond `@system-service`,
    `/home` read-only rather than hidden, and `RestrictSUIDSGID=` left out
    for the `openat2(2)` it opens them with
    ([systemd-unit](systemd-unit.md), "A program that opens beneath a
    directory").
- **A person's units of programs that open beneath a directory**
  (REQ-PERM-280, roadmap M0.512): a unit of the person's service manager
  -- an app's, a service's of the session's infrastructure or a host-spawn
  service's -- names its
  program by its row of the table of programs, and where that row says the
  program opens files beneath a directory with `openat2(2)`
  (`opens_beneath`, which atomos-conformance's C-HARDENING-4 holds to the
  program's crates' calls), `RestrictSUIDSGID=` is left out of the unit,
  with the reason in a comment where its line would be: systemd's rule for
  it answers that call `ENOSYS` as a whole. Harmless for a unit of the
  person's: a set-user-ID or set-group-ID file it makes grants no more
  than the person's own user and groups, which any program of theirs may
  grant so anyway, and `NoNewPrivileges=yes` keeps whatever it runs from
  gaining by one. The Archive Manager, which
  extracts every member beneath its destination by `openat2` alone
  (decision 0114), and the search service are such programs today; the
  Archive Manager's reader, a helper it starts, runs in its unit.

### What the scan service may reach, and why

A scanner is found by a browse -- DNS-SD over multicast DNS, asked at the
groups `224.0.0.251` and `ff02::fb` -- and spoken to in eSCL over TLS at
the address the browse found, on the machine's own networks. So the
service reaches, over IP, the local networks and those two groups alone,
and the kernel holds it there (`IPAddressDeny=any`, and `IPAddressAllow=`
the networks `10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12
192.168.0.0/16 fc00::/7 fe80::/10` and the two groups): private, shared
and link-local IPv4, unique local and link-local IPv6 -- never the internet,
and never this machine's loopback. The list is the service's own
(`atomos_scand::found::LOCAL_NETWORKS` and `MDNS_GROUPS`), drawn from the
one scope table the service itself admits a scanner's address by
(`atomos_ip_address::LOCAL_NETWORK`, decision 0364), never a copy. Its socket
families are local sockets, IPv4 and IPv6, and netlink, which glibc asks
the kernel the interfaces' names over as a browse lists the cards it asks
out of (`if_nameindex`). It runs in the machine's own network namespace,
whose cards the networks are on, and holds no capability and no device.

The answers to a browse need one opening of the [firewall](firewall.md):
each responder answers by unicast, from its own address, to the port the
browse asked from (RFC 6762 section 6.7), and the connection tracker ties
that answer to no question, since the question went to a group. The
ruleset lets in what comes from port 5353 of the local networks to the
address and port a question of the service's account went out from, for
the browse's window, and nothing else of multicast DNS.

### What stands in for what is not built yet

- **The login** (roadmap M22.16, the login daemon; M22.17, the greeter):
  the login screen and its daemon are laid, and the login screen asks
  every person's password, but no image gives a person a password yet, so
  the session opens at boot for the machine's one person with nothing
  asked -- an automatic login, a stopgap with its last day
  (`ci/temporary-code.tsv`, M22.16, Q-712), which 07-setuppersons turns to
  the login screen and takes out. The module selects that start itself: no
  field or setting does. A session of hers that fails for good -- past its
  start limit -- gives the screen to the login screen, so that a person at
  the seat can sign in (the coordinator, 2027-01-01; D-20270102-0530-24):
  it comes on the second console, the first being hers, and its list says
  in one sentence that the automatic login failed (its unit starts it with
  `--automatic-login-failed`). Nothing starts her session again by itself
  -- systemd starts a failed unit only when asked, as the login daemon asks
  it once she signed in --, so no loop starts; the consoles take the
  screen only where the login screen itself fails. A desktop for more than
  one person is refused until the walls between persons stand
  (REQ-LOGIN-175) -- the lock, no device kept by a session at the back,
  each person's bus and network profiles their own, the lock before a
  switch --, which the login screen alone does not build; the session's
  units are laid for the first person alone. Whoever holds the machine is
  that person, and the risk analysis says so on every machine where a
  session opens so, read from no physical fact, which atomos keeps none of
  (D-20261230-0028-4; decision
  [0080](../decisions/0080-physical-access-and-the-pin.md), amended
  2026-12-30): [`session-opens-unasked`](../warnings/session-opens-unasked.md),
  held until the machine's file acknowledges it (Q-338 as confirmed by
  Q-479).
- **Apps on use** (roadmap M22.430, rulebook R22.63): no app starts at
  login. The session's target, `atomos-desktop.target`, wants no unit; an
  app's unit is started by the session bus when the app is used -- the
  dock, a file opened in it, the alarm service -- and runs the app as a
  `GApplication` service, which shows the window its call asks and no
  other. An app the person closed stays closed, and one that ended by a
  fault is said in the journal by the person's service manager and not
  started again, until the session's one restart form is decided. Every
  window opens centred.
- **The notifications** (M22.382: the desktop shell's notification
  daemon, `atomos-notifications`, is built, and its unit in the session is not
  built until that row): no notification server runs in the session, so
  an alarm's or a timer's
  notification, which the alarm service sends to
  `org.freedesktop.Notifications`, reaches nobody (the QEMU test sees it
  sent, and the bus answers that no one serves the name). For a ringing
  alarm, which asks the person to Stop or Snooze it, the alarm service
  opens the Clocks instead: where no notification server owns that name,
  it calls `Activate` of the Clocks' `org.freedesktop.Application` at
  `de.ts13.atomos.Clocks`, which their file of the session bus,
  `/usr/share/dbus-1/services/de.ts13.atomos.Clocks.service`, starts by
  their unit, `app-de.ts13.atomos.Clocks.service`, where they do not run,
  as it starts every app for a launcher, and they show their window;
  their ringing page has Stop and Snooze. A timer asks nothing of the
  person and opens nothing. The stand-in goes when M22.382 lands. Whether
  the bell is heard -- GStreamer's `autoaudiosink` reaching a sound card --
  is not yet measured in QEMU.
- **The end-session dialog** (the desktop shell's, M22.12): no shell asks the
  person yet, so a logout, power-off or restart asked while an app holds
  the session's end off -- a page not saved, a copy running -- is refused,
  said in the journal, and the session goes on; one asked with nothing
  held comes at once, and a logout in gnome-session's `force` mode ends
  the session whatever is held.
- **logind's half of the inhibitions** (decision 0209; 01-authority): on
  today's image an app's inhibition holds nothing at logind until atomos's
  authority answers for polkit. logind asks polkit before it hands a
  `block` inhibitor -- or a power-off, a restart or a suspend -- to a
  process other than root, and no image has polkit's daemon, so logind
  refuses each inhibition the session manager asks, which it says in the
  journal ("logind holds no ... for ..."): the machine's sleep is not held
  off by the apps, and an idle suspend needs the same authority. The
  session's end is held off still: the session asks it. For the same
  reason logind refuses the session manager every `CanSuspend`,
  `CanReboot` and `CanPowerOff` (`AccessDenied`, "Permission denied": its
  polkit check treats polkit's name without an owner as a refusal), so
  the shell's menu shows Suspend, Restart and Power Off greyed, "Not
  allowed on this computer", and Log Out alone offered. The grant that
  ends it is the authority's, for `atomos-session-manager.service`
  alone: logind's `power-off`, `reboot` and `suspend`, compiled from the
  session manager's one table of its logind calls (`logind::Action`).
  It is the least grant together with the session manager's own check,
  which holds without the grant too: the session manager takes
  `Suspend`, `Shutdown` and `Reboot` from the shell's top bar's unit
  (`atomos-shell-panel.service` in the person's session slice) alone,
  read of the caller's credentials on the session bus -- its user and a
  pidfd of its process, placed by `atomos-peer` -- and refuses every
  other client with `AccessDenied`, logind unasked; else logind's grant
  to the session manager would be every program's of the session. The
  questions (`CanSuspend`, `CanReboot`, `CanShutdown`) and `Logout`
  stay every client's.
- **The apps' own confinement** (M22.3, the sandbox helper): an app runs as
  the person in the person's service manager, under no more than an
  unprivileged process lays on itself -- no new privileges, no other
  personality, no realtime scheduling, no set-user programs, native system
  calls alone, and the dynamic loader's variables (`LD_PRELOAD`,
  `LD_LIBRARY_PATH`, `LD_AUDIT`) unset from the person's manager's
  environment. The module paths GLib, GTK, GStreamer and Mesa read from
  that environment still reach an app until the sandbox M22.3 brings,
  which builds the app's environment itself and is laid on the same unit.
  A GNOME app started by its shell lays none of it on itself. Until then an app
  may reach a scanner of the local network itself, past the scan service.
- **The scan service's reach held to the scanners found** (M22.130): the
  service's unit lets it reach every address of the local networks, so a
  browse's answer could point it at any device of them -- for a TLS
  `ClientHello` at most, since it speaks to a scanner only once a person
  confirmed its key. A map of the addresses each browse admitted, which a
  program of the service's unit holds it to, narrows that to the scanners
  found; until it is there, no image carries the service at all.
- **Scanners over USB** (M22.95, eSCL over IPP-USB): the service has the
  code that opens a scanner over USB, but its unit grants it no device yet
  (`PrivateDevices=yes`); SC-18's `DeviceAllow=char-usb_device rw`, for
  the usbfs node of a device with an IPP-over-USB interface alone, comes
  with that grant.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `desktop.users` | list of account names | — | always | The people who sit at the machine. **A requirement**: each is declared under `users`, as a person (`service: false`), each once. A service's account, a name `users` does not declare, or an empty list is refused at this field. **One person** until the walls between persons stand (REQ-LOGIN-175) -- the lock, no device kept by a session at the back, each person's bus and network profiles their own, the lock before a switch --, a login screen alone lifting nothing: a second is refused |
| `desktop.applications` | list of application names | every application | no | The applications the desktop takes, **these alone**, each once: `[files, calculator]`; `[]` for the session alone. A new application atomos adds does not come. Refused beside `without` |
| `desktop.without` | list of application names | none left out | no | The applications the desktop leaves out, each once: **every other comes**, an application atomos adds later too. Refused beside `applications`, and written empty |

An application is named by its program's name without `atomos-`, written
in `snake_case` as every value of the file is: `archive_manager`,
`calculator`, `clocks`, `console`, `files`, `sound_recorder`,
`system_monitor`, `text_editor` -- the applications of the atomos Desktop
Utilities in atomos's one table of programs that an image carries, each
in it by a line of its manifest (`set = "utilities"`) and none declared
`carried = false`, so that one atomos adds is a name the file takes with
nothing else to change. A name of no application is refused,
naming the nearest and every name there is; so is a part of the session,
`system_settings`, which every desktop has. What an application needs is never named: it comes with it.

Absent, the machine has no desktop session: no compositor, no apps, no
browser, no manual in HTML, nothing graphical of its own. **Refused beside a
`kiosk`**: a kiosk gives the screen to one page or one program, a desktop
session to people.

What it takes from elsewhere:

| Read from | What it decides |
| --- | --- |
| `users` | That each person the block names is one, and the account the session runs as, whose id the session binds the bus of |
| `keyboard` | The compositor's keymap, read from `/etc/default/keyboard` |
| `locale` | The apps' language |

## Prerequisites

[`apt`](apt.md) installs the packages, the alarm service's libraries and
bus and the Secret Service's and the scan service's among them;
[`system-file`](system-file.md) writes `mimeapps.list`, the PAM service,
the environment, the person's units and the alarm service's, the Secret
Service's and the search service's units and files;
[`systemd-unit`](systemd-unit.md) writes the session's unit and the
session manager's under the baseline, the broker's and the scan
service's services and sockets, and the feed's; the module declares the
accounts of its own services -- the drawing unit's, the grant of realtime
scheduling's, the scan service's, the login screen's and the search
feed's, each where it lays the service -- through
[`account`](account.md)'s constructors, and the accounts' composer makes
them; [`memory`](memory.md), which the desktop needs on its machine and
which comes first ([`atomos module show desktop`](../../manual/src/concepts/how-a-configuration-is-checked.md#modules-pulled-in)),
installs what opens a login session in logind; the [firewall](firewall.md)
lets the scan service's browse's answers in. The desktop's programs -- the
alarms' two, the Secret Service, the search's two and the scan service
among them -- and the manual are laid
by the build itself as it lays atomos's programs, after every module, and
need no module.

## Declared ports

None.

## Hardening

**The compositor runs under the baseline every unit of atomos's carries,
with no exception** (CONTRIBUTING §12): no new privileges, the file system
read-only, no home, `@system-service` and nothing beyond it,
`MemoryDenyWriteExecute`, no capability, a `/dev` of its own. It speaks to
logind over the system bus through `atomos-dbus` (decision 0150), whose
connection owns its socket; the demo's defect -- libdbus handing out only a
descriptor's number, duplicated by `pidfd_getfd(2)`, which systemd puts in
`@debug` -- is gone with libdbus.

**`MemoryDenyWriteExecute` stays.** Where the machine's graphics has no
driver of its own -- a virtual machine's, or a card Mesa has none for --
Mesa draws in software, and its default there, llvmpipe, compiles every
shader into machine code while it runs, which needs memory both writable
and executable: measured, the compositor dies of a segmentation fault under
the baseline with llvmpipe, and draws with softpipe, Mesa's interpreting
rasteriser. So where the machine draws in software the unit is started
with softpipe (`GALLIUM_DRIVER=softpipe`), which reaches only the software
path; a card's own driver compiles for the card, not for the processor, and
is untouched.

**What the machine draws with is found before each start of the session,
by `atomos-drawing.service`** (the coordinator's ruling of 2026-12-24). It
runs the compositor's own program, `atomos-compositor --drawing`, as an
account of its own in the render group, which decides: the card's driver
and render node, read from `/sys/class/drm`, and a renderer made on the
render node, Mesa's own driver for it or none, let go once it answered. A card that is not there yet -- none, or only the
firmware's framebuffer (`simpledrm`, `efifb`) -- is waited for, ten seconds
at most, on udev's word that a DRM device came, so that a GPU whose driver
binds late does not leave its machine in software; during the boot alone,
the kernel's first thirty seconds, so that a later start and a machine
with no card at all -- whose session fails at every start until systemd's
start limit gives the screen to the login screen, whose own failure gives
it to the consoles -- wait for nothing. It writes one file,
`/run/atomos-drawing/drawing.env`, whole and renamed, which systemd reads
into the compositor's unit and each of the desktop shell's parts'
(`EnvironmentFile=`): empty for the GPU, or exactly `GALLIUM_DRIVER=softpipe`
and `GSK_RENDERER=cairo` in software. The desktop shell's parts draw with GTK's
cairo renderer there, as GSK's GL renderer on softpipe costs each about
190 MiB of address space and seconds per frame (measurement 0193's
amendment of 2026-12-24). Once its file is written it tells systemd it is
ready (`Type=notify`), and the session starts; it holds the render node it
opened until the compositor has the card, and then exits -- a hold that
draws nothing (`drawing::Hold`), for the one reason that follows. The kernel counts
the opens of a DRM device across all its nodes, the render node's among
them, and at the last close restores the console's own picture over the
screen (`drm_release`, `drm_lastclose`, the fbdev emulation's restore,
Linux 6.12): a unit that exited before the compositor opened the card
would put that picture, black where no console has drawn, between the
firmware's logo and the session. It watches `/dev/dri`, which its account
may read, for the card's opens and closes, and lets go once the card was
opened more often than closed since it began to watch -- a short open
closed again is no reason. Its start alone is bounded; its hold is not,
and ends at the compositor's open or at systemd's stop: a session that
fails for good no longer needs it (`StopWhenUnneeded=`), and the last
close gives the screen to the consoles. The session's unit requires it, so
that each start job of the session's unit -- its own restart after a crash
among them -- runs it again once it exited; the session's unit restarts
directly (`RestartMode=direct`), which propagates no restart to a unit
part of it, so a unit that stays up would not. A part that restarts
alone reads the file as it stands. The compositor itself opens no node of
the GPU before the card: it waits for the card as the unit does, makes its
renderer on the card logind hands it, and where that renderer is not what
the file was written for -- software where the unit found the GPU, or the
other way round -- it says both in one warning; the next session starts
both as the unit then finds it. Where it fails -- a GPU's driver
that crashes or hangs as the renderer is made, past its thirty seconds --
the session's start job fails by dependency, which systemd answers with
the session's own `OnFailure=` as it answers a failure of the session's
own: the login screen is started again, its start fails the same way, and
its `OnFailure=` gives the consoles the screen rather than the firmware's
logo left standing (decision 0269). The drawing unit has no start limit of its own
(`StartLimitIntervalSec=0`): it runs once for each start of the session,
and the session's start limit is the one that ends a crash loop, the
session's unit then failed for good -- a limit of the drawing unit's would
end the loop first and leave the session's unit waiting to restart. The
desktop's QEMU test makes it fail and reads the consoles' unit run again,
neither compositor started.

**No shader cache on disk.** Mesa keeps the shaders a card's driver
compiled in a cache under the home, which the unit hides (`ProtectHome`);
left to it, Mesa says at every start that it failed and goes without. The
unit says it instead (`MESA_SHADER_CACHE_DISABLE=true`). A cache kept
elsewhere would be no measurable gain and a risk. On the test
laptop's GPU a warm cache did not bring the first frame sooner beyond
chance (248.5 against 267.4 ms from the unit's start, the medians of 14
starts each in random order, p 0.18 -- a lead of about 20 ms, which 14
starts this spread cannot tell from chance), and the longest drawing time
of the first ten seconds was the same with or without one (measurement
0237); `/var`, where it could be kept, is memory, empty at every boot. And
the person's apps run as the compositor's account: a directory the
compositor writes is one they could write, and a shader binary planted
there would be run by the compositor's driver. It is the
session's confinement's (`systemd::MESA_ENVIRONMENT`), which refuses a
unit that says it again, so the kiosk's compositor says it too, and so
does the login screen's; the software rasteriser is the
drawing unit's to say, above, and the kiosk's compositor's own, as a
kiosk has none. On a machine with a GPU the hardware
harness's `renderer` claim reads the compositor's lines of the boot and
fails on any line of Mesa's about a shader cache (decision 0263).

**The overview keeps the shaders it compiled, in a place of its own.**
The shell's parts are units of their own, not the compositor's, and its
variable does not reach them. Their GTK draws with GL where the machine
has a GPU, and the overview draws its first picture unseen at each of
its starts (roadmap M22.738). On the desktop's QEMU machine drawn with
virgl, a start that compiles its shaders spends 1.47 times the processor
time of one that finds them kept (measurement 0588). So the overview's
unit gives Mesa a runtime directory of the person's own,
`atomos-overview-shaders-<person>` (`MESA_SHADER_CACHE_DIR`, bounded by
`MESA_SHADER_CACHE_MAX_SIZE=16M`, far below what `/run` holds), and keeps
it past each run (`RuntimeDirectoryPreserve=yes`), so that a restart finds
it. The directory carries the person: it outlasts a session, and systemd
makes it for the person the unit runs as and gives it to no other, so
what one person's overview compiled is never another person's, in the
same boot as well -- compiled shaders run on the person's graphics
unasked. It is withheld from every other process of the
person's (`Alone::withheld`): systemd's private place below root's `0700`
`/run/private`, made by `DynamicUser=yes` said beside `User=` of the
person, which systemd then runs it as, and bound into the overview's own
mount namespace alone -- no new state directory, as the coordinator ruled
on 2027-01-01. A shader a program of hers planted there would be run by
the overview's driver: the desktop's QEMU test has her login and a unit
of her own manager list it and write into it by the link and by the
private path, each refused, while the same tries list and write a place
of her own; and it restarts the overview and finds root's mark in the
place again. What stays open is the overview's own root,
`/proc/<pid>/root`, which the kernel opens to a process of hers that sees
the overview in `/proc`: the way into every place the overview writes,
this one among them. An undumpable shell would close it, but the
compositor reads a part's unit from its `/proc/<pid>/cgroup` under
`ProtectProc=invisible`, which hides an undumpable process, and granted
no part its role (measurement 0588); so the shell stays as it is laid.
`/run` is memory, so the place is empty at each boot, and only the
starts after a boot's first gain. The hardware harness, as root, empties,
reads and marks it only through the directory it opened, never through a
link: what is in it is the overview's to write. The hardware harness's
`overview-shaders` claim judges on a GPU that a second start adds no
entry to Mesa's index of what the first kept. The image carries no
shaders compiled ahead: they are the GPU's driver's own, and no cache
builder of §15.18 makes them. The panel, which compiles about as much,
keeps none (measurement 0588).

**Where there is a GPU, an app's pixels reach the screen without a copy.**
The compositor serves `zwp_linux_dmabuf_v1` (version 5) and names in it the
GPU it draws on by its render node, or by the card where it has
none; Mesa in each app opens that device's render node, draws there, and hands the compositor each finished frame as DMA-BUFs --
buffers in the card's memory -- which the compositor samples where they lie
and gives back once nothing on the screen still shows them. Where the
card has no render node -- a virtual machine's display, `bochs-drm` among
them -- or the compositor draws on no card at all, Mesa in each app finds
nothing to draw on and draws in software into shared memory (`wl_shm`),
which the compositor reads each frame. The compositor says at its start
what it serves -- the version, and the device by its number, `226:128` for
a GPU's first render node, `226:0` for a virtual machine's first card -- or
why it serves no DMA-BUF. A
DMA-BUF is judged before it is imported, because Mesa's software
rasteriser maps it and reads it as far as its planes say: a descriptor that
is no DMA-BUF, or planes that reach past their buffer, are refused, never
read (`docs/desktop/ports/compositor.md`, F-17). The descriptors an app may
have the compositor keep, its pools and its planes together, are bounded
(`quota::DESCRIPTORS`, 256), and so are its connections: 16 a process or
a sandboxed app's instance, 256 in all, of which the last 32 are kept for
the shell's own parts, so that the lock screen connects whatever the apps
hold. A program that forks counts each child as a process of its own, so
one that forks a few times can still take the apps' whole share and keep
the other apps from connecting until its children end; the shell's parts
keep theirs. Counting an app's processes together, by its unit, is planned
(roadmap M22.313). A connection past a bound is closed at once; an app's
refusal is said at most once in ten seconds, with how many were refused
meanwhile and by which bound, and those left unsaid are said once the ten
seconds have passed though no refusal follows; a part of the shell's is
said always. The
session's unit lets the compositor open every descriptor those bounds
allow and its own 1024 besides (`LimitNOFILE=88573`), derived from the
bounds rather than written as a number, so that no app can fill the
compositor's table by what these bounds count. Each connection counts
three of the compositor's own: its socket, the duplicate it watches, and
the pidfd of the process that connected, by which the person's Force Quit
ends it. The limit also counts the
descriptors held before their count is judged: one read's, up to the 253
the kernel passes in one message, and one event's past a client's
outgoing bound; and for each client the 16 messages carrying descriptors
that may wait for its reading, each a selection's pipe at most. A test
holds the compositor at every bound at once under exactly this limit,
counting its descriptors at each step, and its breaker one read lower
finds the limit met (roadmap M22.5). The descriptors a client
sends beside messages that take none count against the same bound while
they wait: past it the client is ended and they are closed, and another
client's pool arrives with its file (roadmap M22.5; before it, 300 such
messages left 8,401 descriptors held, and at a limit of 256 an innocent
client's surfaces were never made). A message the compositor queues for a
client that does not read is held up to 1 MiB and 64 descriptors beyond
what its socket takes; past either, the client is disconnected and the
journal says so.

**A hung compositor is found.** The session's unit has systemd's watchdog
(`WatchdogSec=10s`, `atomos_config::schema::desktop::COMPOSITOR_WATCHDOG`,
the kiosk's compositor's too: one program, one loop). While the
compositor works, its loop tells systemd it is alive (`WATCHDOG=1`) every
half of that time, from the loop itself, so that a loop that stands still
-- the process stopped by a signal, or caught in a turn -- falls silent:
systemd says `Watchdog timeout` in the journal, ends the compositor
(`SIGABRT`), and the unit's `Restart=` acts as on any other end, the lock
kept as below. **At rest it is not woken for the watchdog**
(`atomos_journal::notify::Watch`, REQ-OBSERVE-392): a loop that has waited
half the time with nothing due tells systemd once that it rests
(`WATCHDOG_USEC=0`, which stops systemd's timer for the run), and the first
act of its next wake, before any work, gives the unit's time back
(`WATCHDOG_USEC=10000000`), so a hang in the work that follows is ended in
the unit's time as before. An untouched desktop's compositor wakes for it
once after each turn of the bar's minute, the rest, not 720 times an hour.
What the watchdog does not find: a compositor stopped while it rests, or a
wait that never ends -- its socket and the seat's devices still wake it,
and a client that waits for an answer in vain (an app's frame, the shell's
call) is what shows it. While it rests, `systemctl show
--property=WatchdogUSec` says `0`; the unit's time is the run's
`WATCHDOG_USEC`, which the claim below reads. The watchdog watches the
session while it serves, from `READY=1` until the compositor says it
stops (`STOPPING=1`); its start and its end are bounded by their own
timeouts. The desktop's QEMU test wakes the compositor by a client's
round trip, stops it (`SIGSTOP`) at once and reads systemd's timeout, the
end it gives the compositor, and the restart scheduled; and its rest of
two minutes at an untouched desktop ends no run of the unit.

**No app stops the session's programs from passing descriptors**
(rulebook R22.64). The kernel counts the descriptors a user's processes
have sent over Unix sockets and nobody has read, one count for every
process of the person's, and refuses a sender the count has passed its own
soft limit of open files (`ETOOMANYREFS`). One process brings that count
to its hard limit and one message's 253 at the most; a second adds
nothing ([measurement
0497](../measurements/0497-descriptors-in-flight-per-kernel-user.md)). So
each app's unit is written with `LimitNOFILE=1024:16384`
(`person::APP_FILES`, the most Chromium asks for itself), and every
program of the session that must go on -- the session manager, the
shell's parts, the clipboard history, the person's service units and the
sound server's -- with `LimitNOFILE=65536` (`person::SESSION_FILES`),
above what any app can leave in flight; the compositor's limit lies above
that again, and each order is asserted where the units are built.

What the compositor passes would stay on its own count where its client
never reads it, so it writes a message that carries descriptors to a
client only while one message's worth, 253, that it passed there is
unread; only while the client's holder -- its process, or its sandboxed
app's instance, whose processes count together -- holds at most 1,024 so
over all its connections; and only while the apps together hold at most
11,324 so, the shell's roles 5,060, 16,384 in all: no app's hoard takes
the roles' part. A message held back waits in the compositor's own queue
for that client -- 16 at most, whatever they wait for, past which the
client is ended -- and goes once the client read, which the compositor
looks at as each turn begins and its waker sees by the edge of the
client's socket; a keyboard whose keymap waits is told nothing else
before it. A
part's bound reached is put down to that part's holder that holds the
most -- its connection that holds the most ended and said in the journal
with how many it held --, never to another holder, and to none where that
holder holds it all in connections ended before: their sockets are kept,
what they hold counted, until their peers read or closed, and their
places among their holder's connections with them. Ten holders hoarding
at once fill the apps' part, and the apps then wait (rulebook R22.64).
The bus is to hold the same bound, so that with an app's most the two
brokers stay below 65,536; it waits for the broker's one wait on epoll,
which alone tells a connection's
reading (roadmap M22.108). Should the kernel refuse the compositor a send
all the same, its flush of every client goes on: what it could not pass
waits for that client until the count falls -- the server's side ends a
client only once more than 1 MiB or 64 descriptors wait for it -- and
every other client is served; a part of the shell's, whose turn is
flushed on its own, is not ended for it either: its next piece waits,
its connection not awaited for room it cannot use, and goes at the
compositor's next flush after the count fell.
A limit keeps no app from another: an app that
hoards to its hard limit stops another app's passing as well, until each
app runs as a kernel user of its own (roadmap M22.3). The session bus,
while that is Debian's `dbus-daemon`, raises its own soft limit to
524,288, but neither bound reaches it: an app's connection that never
reads makes it carry descriptors on the person's count past the
session's 65,536 (roadmap M22.728).

**A crash is never a way past the lock.** The session's unit is started
again whenever its compositor ends, so the compositor keeps whether its
session is locked in the unit's file descriptor store
(`FileDescriptorStoreMax=1`, `NotifyAccess=main`): one byte of a memfd,
sealed against growing and shrinking, stored once at the unit's first
start, before the first client is served. No other process of the person's
reaches the record: systemd's copy is the service manager's, and the
compositor is undumpable from its `execve(2)` on -- its program laid
executable and not readable by those who run it (`0711`, owned by root),
which the kernel
starts undumpable before its first instruction -- so that nobody reaches
the record through its `/proc/<pid>/fd` -- to open it anew, or to change
its mode --, `pidfd_getfd(2)` or its memory, not even in the moment before
a process could make itself undumpable, in which the descriptor systemd
hands in is already there; root reads its `/proc`. A compositor the kernel
started dumpable -- its program readable after all -- does not take back a
record handed to it: the record is in doubt, and the session is not served
([decision 0365](../decisions/0365-the-lock-s-record-is-reached-by-its-compositor-alone.md)).
The compositor writes it locked
before a lock engages and unlocked once an unlock is released -- a write
to the file systemd holds too, with no message to systemd that a flooded
socket could hold up. systemd hands the record to the compositor it starts
in the place of the one before -- after a crash, a restart asked for, or a
logout, which the unit answers with a restart -- and that compositor
starts unlocked only where the record says unlocked and nothing else; any
other content starts it locked: nothing drawn but the solid colour and no
input reaching any client, from before its first client is served. Where
the unit keeps a store and the first start's record cannot be made or sent
to it, or a record handed back cannot be taken, the compositor does not
run, and it ends before it takes the screen or the seat. A record sent is
not yet a record kept -- systemd lets a descriptor go unsaid where the unit
keeps none or no more, or where the sender is not its main process -- so
that it is kept is held by the unit this module writes: `FileDescriptorStoreMax=1`
and `NotifyAccess=main`, with the compositor itself its main process
(`/usr/bin/env` executes it in its place; the unit's golden), and by the
QEMU test that reads systemd's own `NFileDescriptorStore=1` of the running
session, kills the compositor and sees it come back as the record says.
systemd lets
the record go once the unit has stopped for good -- stopped, the machine
shut down, or past its start limit -- so that the next run starts afresh,
as a session that was never locked always did
(`atomos_compositor::lock_record`; roadmap M22.17, the security review's
S3).

**Its devices come from logind alone**
(`atomos_program_manifest::Screen::NodesFromLogind`): its `/dev` holds the
pseudo devices and the GPUs' nodes and nothing else of the seat's -- no
`/dev/input`, no console -- so the one descriptor it holds of the graphics
card or a keyboard is the one logind's `TakeDevice` hands over and takes
back while another session is in front, never one it opened itself. No
person is granted a card's node: the `hardening` module's udev rule takes
Debian's `uaccess` tag off every `/dev/dri/card*`, which a process that
becomes DRM's master would otherwise read every session's framebuffers
through ([decision 0293](../decisions/0293-the-graphics-device-s-five-rules.md),
rule 1). So the cards' nodes, `card0` to `card63`, are bound into the
compositor's `/dev` beside the render nodes and it can open none of them;
they are there because Mesa names a GPU's driver by the node of the
descriptor it draws on. The compositor draws and scans out on the card's
descriptor logind handed over, with the renderer Mesa makes for the card --
one way for every GPU, as Mutter's -- and opens no node of the GPU before
it: the first it holds is logind's. A monitor connected to a second GPU is
not shown, which the compositor says as it opens the screen. It holds no terminal and has no console in its `/dev`: the kernel
lets the process whose terminal a console is switch the consoles, and gives
a console no session holds to the next leader of a session that opens it --
any process of the person's, whose file logind made the console. So the
console is held for the session's life by
`atomos-desktop-console@<account>.service` (the login screen's by
`atomos-greeter-session-console.service`, which also asks its console to
the front as it starts: `atomos-init hold-the-console-in-front`),
`atomos-init hold-the-console` in root's name, the leader of a session of
its own that holds the console's descriptor and nothing else; the session's
unit is bound to it, and ends with it (rule 2). The first thing the
compositor does on the machine's screen, its command line read, is put
itself under a seccomp filter that ends it at any request of the console's
own kind (`VT_ACTIVATE` among them); without it, it does not serve. Its switches
are logind's `SwitchTo`. As the session leaves the front it removes every
framebuffer it made and lets go of every buffer that held its picture, and
as the screen locks it draws into new ones (rules 3 and 4); it gives no
buffer a global name (rule 5). It reads each device's
numbers from `/sys` instead of from the node. It reaches no network: its
clients reach it by its socket, and udev's word that a screen or a keyboard
came or went arrives over netlink in the machine's own network namespace
(`RestrictAddressFamilies=AF_NETLINK AF_UNIX`).

**The broker** runs under the whole baseline but one directive: a user of
the moment (`DynamicUser=yes`) whose one capability is `CAP_WAKE_ALARM`,
ambient and bounding -- and so without `ProtectClock=`, which takes that
capability out of the bounding set again (the wake was refused with
`EPERM` under it, in QEMU); the clock stays closed to it all the same, its
system calls outside `@system-service` and the real-time clock's device
behind `DevicePolicy=closed`; no network (`PrivateNetwork=yes`, `AF_UNIX` alone, and only the
socket systemd hands it); `ProtectProc=invisible` and `ProcSubset=pid` kept
-- it learns which processes are the alarm service from the control
group's own list, which everyone may read, never from another user's
`/proc`; logind's records read-only; 32 MiB and two tasks. Its bounds hold
every person to one instant at a time, 60 requests and 60 connections a
minute, and the broker to 256 connections. Its answers never wait: each
connection is non-blocking with the least send buffer, and one whose
service leaves its answers unread until none fits is ended, its wake with
it. It answers `Held` only once the kernel set the timer, and `Unset`
(byte 5) where it would not, no wake held. The boundary is the user: no
person sets, moves or ends another's wake. Within one user the group is
a hurdle, not a boundary -- the person's service manager is delegated its
subtree, and a process of theirs may move itself into the service's group
and then ask; what it gains is a wake the person may ask for anyway.

**The scan service** runs under the whole baseline, as its own account,
with no capability and no device (`PrivateDevices=yes`), its reach over IP
held to the local networks and the multicast DNS groups (above), at most
64 MiB -- SC-5's 48 MiB during a scan, and room above it: a page is never
held whole, read from the scanner 64 KiB at a time and written into the
app's pipe 4 KiB at a time, and the service's peak over the desktop
machine's scans is recorded in
[measurement 0328](../measurements/0328-the-scan-service-in-a-desktop-machine.md)
-- and 194 tasks, twice the
service's own count of its threads at most
(`atomos_scand::serving::MOST_THREADS`, `1 + 2 * MOST_CONNECTIONS +
atomos_mdns::browse::INSTANCES_KEPT`): one thread that accepts; two for
each of its 16 connections at most -- the connection's, and one beside its
scan that watches for the app's going; and one that tells a scanner to
stop a job for each of the 64 scanners a browse keeps at most. Twice,
since the service counts a thread out as its work ends, a moment before
the kernel does: the threads counted and as many again with only their
exit left. A thread past them ends the service, and its socket starts it
again at the next connection. `systemd-analyze security`
scores its unit 1.4 (systemd 257, `--offline`, 2026-12-23), within SC-18's
2.0; what is left is the machine's network namespace and IP's sockets,
which reaching a scanner is, and the system calls of `@system-service`.
The claims hold it under 1.7 on the running machine
(`hardening:confined/atomos-scand.service`), and its socket active
(`hardening:listening/atomos-scand.socket`) and listening at its path as a
stream (`hardening:listening_at/atomos-scand.socket`) -- not running, since
its socket starts it.

**The Secret Service** runs as the person under the same baseline, and
makes itself undumpable at its start: no core of its memory is written,
and no other process of the person's may trace it, for the service
manager executes it in the machine's user namespace
([who may trace a process](hardening.md#who-may-trace-a-process)). It
holds the person's secrets, so none of its memory leaves it
(`MemorySwapMax=0`, `MemoryZSwapMax=0`, `LimitCORE=0`, as a system unit
that holds a key);
each secret is kept sealed on its own and opened into secret memory, which
the kernel itself does not map (`memfd_secret(2)`, through atomos-secret),
only while it is answered with, so that its secret memory is a few pages
whatever the store holds, within the person's memory-lock limit. What it protects, and
what not yet -- the stand-in key beside the store until the login daemon
hands the session's key over -- is decision 0242's.

**The feed of a home's changes** runs under the whole baseline but three
directives, two its case's (`Exception::ChangeFeed`) and one its
program's: an account of its own,
`atomos-search-feed`, never root, whose one capability is `CAP_SYS_ADMIN`,
ambient and bounding, which alone may mark a whole file system
(`FAN_MARK_FILESYSTEM`): effective for the group's creation and its marks
alone, every call of the person's read with none effective (M22.774), and
given up once the mark is made;
`fanotify_init` and `fanotify_mark` allowed beyond `@system-service`
(systemd puts both in `@privileged`); `ProtectHome=read-only` instead of
`yes`, so that it opens each home's mount point where the mount table names
it and writes none; and, its program's row saying it opens beneath a
directory, `RestrictSUIDSGID=` left out of its walls, whose seccomp rule
answers `openat2(2)` -- which it opens them with, beneath a directory and
following no link -- `ENOSYS` as a whole. A user of the moment would carry
that rule whatever its unit said (`DynamicUser=` implies it), hence the
account. The lift is harmless because the feed writes nowhere:
`ProtectSystem=strict`, no writable path and no directory of its own, and
`NoNewPrivileges=yes` -- which its unit's test holds. No network
(`PrivateNetwork=yes`, `RestrictAddressFamilies=none`: it opens no socket,
its connection is handed to it); 32 MiB -- its own few MiB and the kernel's
queue of its group's events, at most 16384 -- and one task.

**The search service** runs as the person, under all an unprivileged
service manager may lay on it, and opens local sockets alone
(`RestrictAddressFamilies=AF_UNIX`): the session bus and the feed's socket.

**The alarm service** runs as the person, as their session's other
services do, with no new privileges, no realtime scheduling, no set-user
programs, native system calls alone and the loader's variables unset. It
asks the broker for no more
than the person may ask: a wake, of theirs, at most eight days ahead.

The apps run as the person, with no new privileges, no realtime
scheduling, no set-user programs, native system calls alone and the
loader's variables unset, and otherwise unconfined until the sandbox
helper (M22.3).
The manual is static pages and scripts that run in the browser, loaded from
the disk; it makes no request to a third party (decision 0070), so a page
opens on a machine with no network as it does on one with a network. How
the browser itself is confined in a session is the desktop's milestone's
(M12.1, M12.3).

**The control groups favour the changes an app's start makes** (rule
R22.51): every start of an app in a unit of its own changes the control
group hierarchy while the session runs, and the kernel's line of a
desktop machine has the cgroup2 hierarchy favour such changes
(`cgroup_favordynmods=true`), at the price the kernel states for it --
forks and exits take a shared semaphore's slow path. [Measurement
0216](../measurements/0216-the-start-of-an-app-stage-by-stage.md) holds
both sides on one guest, in boots alternated with and without the word
(`desktop_session::the_start_of_an_app_is_measured_stage_by_stage`, a
QEMU test run by name with `--ignored`). A machine with no desktop session
keeps the kernel's default.

**The screen keeps the firmware's logo from power-on** (decision 0269):
the kernel's line of a desktop machine maps every virtual console to a
framebuffer no driver registers (`fbcon=map:9`), so that the framebuffer
console takes over neither the firmware's framebuffer nor the GPU
driver's, and no text is drawn on the screen on the way -- Debian's
kernel has no deferred takeover, and its console otherwise wipes the logo
half a second after the kernel starts (measurement 0187). A boot that
cannot go on puts the consoles back on the screen before `atomos-init`
says why ([atomos-init](../boot/atomos-init.md)), and so does every
failure after it: emergency and rescue mode, by a drop-in that starts
`atomos-consoles.service` before what they say, and a login screen that
cannot start -- its compositor's restarts past systemd's start limit, or
its own past its own -- by their `OnFailure=`. A person's session that
cannot start gives the screen back to the login screen instead (its
`OnFailure=`; the coordinator's ruling 1 on greeter2's review, decision 3,
and his note of 2027-01-01 on a machine that signs its person in as it
starts): no console logs anybody in. atomos Setup, which is no failure, puts them there
too, by the same drop-in over its install program's
`atomos-setup.service`: every disk it writes over, why it stops and the
way out are read on the screen (decision 0269 point 3 as amended
2026-12-28). The unit runs `atomos-init
consoles-onto-the-screen`, which the build lays in every image's root,
and a shutdown ends it as it ends every unit of a layer: a session that
outlives its stop time in a power-off fails and asks for it, and nothing
goes on the screen. Every unit whose failure halts the machine --
decision 0065's barrier, the early key's units -- starts the same program in
a unit of its own by its own `OnFailure=`, `atomos-consoles-halted.service`
(the [unit module](systemd-unit.md)'s `Halted`; point 3 as amended
2026-12-28, the coordinator's ruling (b') of 2026-12-29), so that each
unit's start says why and the program asks nobody. A shutdown waits for
that unit and never cancels it (`Before=shutdown.target`, no `Conflicts=`,
`Slice=system.slice`, which no shutdown stops as it stops a layer's slice):
the failed unit queues its start before the halt, whose shutdown would
otherwise cancel it, so that the consoles are on the screen before the
machine stops. It runs under its `AppArmor` profile, enforced, which its
own loader loads as the failure starts it, the shutdown waiting for the
loader as well ([hardening](hardening.md#enforced-profiles)). The compositor reads
the logo from the firmware's table (`/sys/firmware/acpi/bgrt`), draws it
where the firmware did as its first frame, and fades the session in
through it -- from its first frame, as it starts no client of its own to
wait for; asked to stop, it fades back to it. The serial line and the
journal keep every line the kernel and systemd say.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `desktop:session` | L3 | its manager says `atomos-desktop@<person>.service` `active` ([`unit-active`](../boot/testd.md#the-file-it-reads)) | The person whose session opens as the machine starts (`Desktop::opened_at_boot`, until persons have their ways to sign in; `ci/temporary-code.tsv`, M22.16) is logged in on the first console with the compositor in the session. The breaker stops the session's unit, and starts it again |
| `desktop:login_screen` | L3 | its manager says `atomos-greeter-session.service` `active` ([`unit-active`](../boot/testd.md#the-file-it-reads)) | Once the machine starts to its login screen (07-setuppersons; claimed where no session opens at boot, which no configuration reaches until then): the greeter's compositor's unit runs once the machine has started (roadmap M22.17); that no person's session is started at boot is the module's tests' (her unit is wanted by nothing). The breaker stops the unit, and starts it again |
| `desktop:cgroup/favordynmods` | L2 | `mount-option /sys/fs/cgroup cgroup2 favordynmods`: the own options of the cgroup2 hierarchy seen at its place, as the kernel's mount table shows them to the process that asks -- not a word anywhere in the table | Every start of an app changes the control group hierarchy, and the kernel's line of a desktop machine has it favour such changes (`cgroup_favordynmods=true`, rule R22.51, [measurement 0216](../measurements/0216-the-start-of-an-app-stage-by-stage.md)): what an app's start gains against what forks and exits pay, measured on one guest. Unbreakable: a word of the kernel's line, the default of every later mount and remount of the hierarchy, which no option of it takes away |
| `desktop:app/<application>` | L3 | `systemctl --global is-enabled app-<identifier>.service` says `static` | One claim for each app the image carries -- the Settings and each application chosen, `desktop.applications`, or every one but those `desktop.without` names -- each a unit every person's service manager reads, there to be opened, with no `[Install]` of its own: nothing starts an app before it is used (rulebook R22.63). Asked of the files every person's manager reads, as no person's manager runs before somebody signed in. The breaker masks the unit for every person for as long as the machine runs (`--global mask --runtime`), and takes the mask away |
| `desktop:compositor/as-shipped` | L2 | `systemctl show --property=ExecStart atomos-desktop@<person>.service` says no `--check-every-frame` | The compositor of a machine in use starts as it ships: the check of every frame is asked for only by `--check-every-frame`, the compositor's word of a test, which only a test image's drop-in gives (the image's own units are held to it at its build; the coordinator's ruling Q1, 2026-12-27: no signal, and no argument but a test's, changes what a shipped program does). Its debug detail -- each frame's record, the diagnosis of ends and frames, the attribution of frames -- is no argument: it follows the image's `diagnostics` block (decision 0352). The breaker lays a drop-in that starts it with `--check-every-frame`, read by systemd as it is laid; the running compositor is left as it is |
| `desktop:compositor/undumpable` | L2 | `file-mode`: `/usr/lib/atomos/atomos-compositor` is `0711` | The compositor's program is executable and not readable by the person it runs as, so that the kernel starts it undumpable from its `execve(2)` on, and no other process of the person's reaches the lock's record it is handed at its start (decision 0365). PID 1 executes it in the machine's user namespace, and a program its person cannot read stays the machine's even where she starts it in a namespace of her own ([who may trace a process](hardening.md#who-may-trace-a-process)). The breaker binds a readable copy over it |
| `desktop:compositor/owner` | L2 | `file-owner`: `/usr/lib/atomos/atomos-compositor` is `root`'s | The compositor's program is owned by root: its mode keeps it from its person's reading only where the person is not its owner, for an owner reads by the owner's bits (decision 0365). The breaker binds a copy of the same mode owned by another user over it, under which the mode's claim still holds |
| `desktop:fonts/mapped` | L3 | `command-succeeds`: `atomos-testd mapping /usr/share/fonts /run/systemd/volatile-root` | The image's fonts are mapped as the user interface library maps them, and a file another than root may write or a squashfs reached another way is read (decision 0393, SC-20; decision 0061, amended 2026-12-27): the record of the verified layer's device atomos-init writes before the first unit starts, `/run/atomos/verified-layer`, and its directory are root's and written by no one else; the first face is a file of the verified layer, and its mapping is the bytes a read gives; the last face, its times set to their own values by root -- which copies it up into the root's layer in memory, keeping the layer's device -- is mapped still, its bytes as before, and once given to another user (`nobody`) is refused a mapping and read, then given back to root; the partition the system was read from, mounted as squashfs through a loop device as a person's image is -- the same bytes, past dm-verity -- holds the first face, which is refused a mapping and read whole, its bytes the face's. The breaker lays a face of a file system in memory over the fonts |
| `desktop:manual/<page>` | L2 | `manual-page`: the page, every file it loads or links to on the disk, and the search index it names (`path_to_searchindex_js`) are there | One claim for each page of the manual's part The atomos Desktop -- `desktop/index.html` and every app's page, `desktop/calculator.html` among them -- read from the manual's own table of contents, never a second list (`atomos_config::schema::desktop::pages`). Help's page shows, with its style and its search, offline. The breaker moves the page aside |
| `desktop:no-kiosk` | L2 | `systemctl show --property=LoadState atomos-kiosk.service` says `LoadState=not-found` | A machine with a session for people carries no kiosk's login, which logs its account in at boot with no password (the owner, 2026-12-22); the check of the file refuses a `kiosk` beside a `desktop`, and the build's audit an image with both units. The breaker lays a kiosk unit that does nothing in `/run/systemd/system` and reloads |
| `desktop:opens/text/html` | L3 | `default-application text/html chromium.desktop`: the type resolved as GIO resolves it for a person with no choice of their own -- the `mimeapps.list` files of `XDG_CONFIG_DIRS` (`/etc/xdg`), then of `XDG_DATA_DIRS`' `applications` (`/usr/local/share`, `/usr/share`), in that order, their defaults, added and removed associations, then the entries that declare the type, each skipped where it is hidden or its program is not there to run | A page handed to the desktop opens in the browser -- with the project's own `mimeapps.list`, `default-application text/html -`: in whichever installed application it names. The breaker mounts an empty tmpfs over `/usr/share/applications`, every entry hidden, and the type opens in nothing |
| `desktop:screen/console` | L2 | `command-succeeds`: no virtual console in `/sys/class/vtconsole` is drawn by the framebuffer console (`(M) frame buffer device` with `bind` 1) | The firmware's logo stays on the screen from power-on until the compositor takes it with the same picture (decision 0269): the kernel's line maps every virtual console to a framebuffer no driver registers (`fbcon=map:9`), as Debian's kernel has no deferred takeover. Unbreakable: a word of the kernel's line, read once as it boots |
| `desktop:watched` | L3 | `run-watched atomos-desktop@<person>.service 10000000`: the unit's main process was started with `WATCHDOG_USEC=10000000` (`/proc/<MainPID>/environ`), the time systemd watches each of its wakes by -- `WatchdogUSec` says `0` while the compositor rests | The compositor of the session that opens as the machine starts is watched as the kiosk's is: while it works its loop tells systemd it is alive every five seconds, and one silent for ten -- stopped by a signal, or caught in a turn -- is ended by systemd, whose `Restart=` of the unit decides what follows. The breaker lays a drop-in with `WatchdogSec=0`, reloads and restarts the unit -- systemd fixes a run's watchdog time as it starts --, and its mend restarts it again without the drop-in |
| `desktop:translated/<domain>` | L2 | `translated <domain> <release> <locale> ...`: each message asked of the catalogue, looked up as the C library looks it up for the machine's `locale` -- `/usr/share/locale/<language>/LC_MESSAGES/<domain>.mo` in the locale's lookup order, `de_AT.UTF-8` down to `de` -- is the translation its upstream release gives it | The desktop's toolkit speaks its person's language (roadmap M12.36, decision 0105): GTK's (`gtk40`: the file dialog's title "Pick a File" and the key `Ctrl` as a shortcut's name writes it), libadwaita's (the About page's sections "Credits" and "Legal") and GLib's on every desktop, and where an application the desktop carries lays them, GtkSourceView's (the Text Editor's and the Calculator's package) and libgweather's two (its conditions, its places' names: the Clocks' and the Weather's package) -- the desktop of the Settings alone claims neither (`atomos_config::expectations::toolkit::APPLICATION_CATALOGUES`). One claim a catalogue, where the locale's lookup order reaches a language the release translates the message into -- none for `C` and POSIX, which look nowhere, or `en_US`, whose `en` catalogue -- GTK's alone -- translates none of the messages asked; `en_GB` has its own. The translation expected is the release's (GTK 4.18.6, libadwaita 1.7.6, GLib 2.84.4, GtkSourceView 5.16.0, libgweather 4.4.4), named by its SHA-256 in `atomos-config`'s `data/toolkit-translations.tsv`, which an oracle test makes from the catalogues the releases install. The breaker moves every catalogue of the domain on the locale's way aside, to `/run/atomos-broken-<language>-<domain>.mo` -- the first alone would leave a fallback that may translate alike (GLib's `pt_BR` and `pt` say "Unnamed" the same) |

| `hardening:confined/atomos-scand.service` | L3 | `systemd-analyze security --threshold=` the ceiling the unit says -- the last `X-AtomosExposure=` `systemctl cat atomos-scand.service` shows, which the unit builder derives from its walls -- for `atomos-scand.service` | The scan service's unit is held under the ceiling it says, which SC-18's 2.0 bounds, though nothing started it: systemd measures a unit it loaded. The breaker lays a drop-in that lifts its confinement |
| `hardening:listening/atomos-scand.socket` | L3 | its manager says the socket `active` ([`unit-active`](../boot/testd.md#the-file-it-reads)) -- listening, or running while the service it started serves | The service an app connects to is there to be started: what is claimed of a service its socket starts, in place of its running. The breaker stops the socket |
| `hardening:listening_at/atomos-scand.socket` | L3 | `systemctl show --property=Listen` of the socket says `Listen=/run/atomos-scand/de.ts13.atomos.Scanner (Stream)` | At its path, as a stream. The breaker lays a drop-in that has the socket listen elsewhere, and reloads |

All are answered by `atomos-testd` ([its protocol](../boot/testd.md)).
`atomos-cli`'s QEMU test
`a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`
builds the image of a machine with a desktop session and the manual, starts it
under Secure Boot with a screen, and holds that the compositor serves on the
screen -- how long after the kernel's start said in the run's log and
judged by nothing, waited for only until a boot that hangs fails it, and
measured apart on a quiet machine ([measurement
0208](../measurements/0208-the-desktop-s-time-to-serve.md)) -- that the
session revealed its first screen -- printing how long after power-on, read
from the compositor's line on the console as the kiosk's first frame is,
what the kiosk's image is compared with ([kiosk](kiosk.md#measured)) --
that no app ran since the login, before any is opened (rulebook R22.63),
and that what does start with the session runs -- her session's target,
the graphical session, the alarm service (which ends once idle, so started
and ended with success), the search and each part of the shell -- and that
each app, opened alone by its name on the session bus as a
launcher opens it, draws its window: the screen, once still, held to the app's reference picture
(`tests/golden/desktop/<app>.ppm.gz`, blessed with `ATOMOS_BLESS=1`). Once
the machine has answered its claims, `ada` opens every app and logs out
with every app open (`acceptance::desktop_logout`): the compositor says it ended the graphical
session and that every app left, systemd that it exited with status 0 within
five seconds of the logout, each app was stopped by her service manager, the
session's scope holds no process, logind gave the card back -- the card's
one client left is logind's own opening, its master, which it holds for the
session logged in to again -- and nothing on the machine said an error; then
in the second login no app ran until one is opened -- each closed with the
session stays closed -- and every app, opened again, draws, in the login
every later step of the test is of. What the logout and the login said is printed under
`READ logout`. The ends of the compositor are a test of their own,
`a_desktop_session_s_compositor_ended_leaves_its_apps_closed`, on a machine
of its own after its first login, so that none waits on a step of the
session's work: the graphics device the compositor's alone, the drawing unit
run again as the session's unit restarts by itself, and the compositor
killed with every app open -- each app ends with its display, its end said a
failure by her service manager, and stays closed until it is opened again,
then running for the compositor that serves anew -- and a boot made to break
what the machine claims. The console held against her processes, and the
session ended with its holder, is another,
`a_desktop_session_s_console_stays_its_holder_s_until_the_session_ends`.
What the compositor holds of the apps it served is a fourth,
`a_desktop_session_s_compositor_holds_nothing_of_apps_opened_and_closed_twenty_times`
(REQ-COMPOSITOR-10, REQ-COMPOSITOR-11, roadmap M22.636): every app opened
and closed twenty times, the compositor's resident memory growing by at
most 256 KiB a round over the rounds after the first, by the slope of its
readings, and none of it in transparent huge pages, each reading printed
under `READ memory`; four rounds more, each keeping one more app open, its
buffers held, fail the same judgement. In the second login of the first of these
tests it holds the desktop's memory to its budgets
(`crates/atomos-cli/tests/fixtures/desktop/memory-budgets.tsv`, rulebook
R22.7 and R22.9; [measurement
0186](../measurements/0186-the-desktop-apps-memory.md)): with the session
idle and every app stopped, the memory the machine holds (`MemTotal` less
`MemAvailable`, what `free` calls used, less the free pages on the
processors' own lists, which `MemAvailable` counts as used and the kernel
fills as it likes: 34 to 103 MiB between runs), the proportional set size of
the compositor's login session -- its control group, the compositor and its
PAM helper -- and, apart from it, that of the person's other processes, said
by the kernel's own account -- among it what the zones' watermarks and the
processors' free lists keep free, dm-verity's hash blocks, what no counter
names; and each app of the kit, idle once it has drawn alone, by the
proportional set size of its unit's processes, said with its largest
mappings and its threads, its own process being its unit's main process. The
apps are those of the kit, the programs table's carried apps
(`atomos_programs::desktop`, role `App`), each with its row: an app added
to the kit has none until it is measured, and the test fails until then. All of it is read as root by the desktop machine's
one memory reader, `readout` of
`crates/atomos-cli/tests/acceptance/desktop_memory.rs`, and judged in
`crates/atomos-cli/tests/acceptance/memory_budgets.rs`. A row of the table
changes only with its measurement and a reason; each is a regression budget
of today's state, not a goal (Q-655, Q-656) -- but one, `idle-desktop`, the
owner's ceiling: what GNOME on Debian 13 holds on the same machine, read by
the same lines ([measurement
0389](../measurements/0389-the-idle-desktop-s-memory-against-gnome-s.md)).
It is judged not in the second login but in a test of its own in the first,
`a_desktop_at_rest_holds_no_more_than_gnome_does_on_the_same_machine`: once
the stand-in's apps came up the machine is read with them open, said and not
judged -- what a login costs today, 1.4 to 1.75 times GNOME's --, then the
apps are stopped, and after five minutes at rest with no app every process's
proportional set size, the measuring's own apart, is held to the row, by the
hardware harness's own account (`claims::memory`), and ballast past it is
refused. Judging it without the apps is the coordinator's reading, which the
owner is asked (roadmap M22.424). And whether each draws on a GPU
where the machine has one (rulebook R20.1): with a render node of a GPU's
driver in `/sys/class/drm` (a software driver's, as vgem's, aside), the
compositor and every app must have had work run on its render engine, as
their DRM descriptors count it in `/proc/<pid>/fdinfo`, read by the hardware
harness's one reader of `drm-usage-stats` -- a descriptor of the GPU alone
is not enough, as the laptop's compositor held the card and drew in
software; a driver whose render engine that reader does not know is not
judged. The test's own machine has no render node (QEMU's VGA, bochs-drm),
so there it says what each draws with in software: the check judges only a
test booted on a GPU, and no test does yet. Its breakers: ballast past the
margin -- a bash string in a service of the person's own -- puts the machine
and the person's other processes past their budgets, moved by root into the
compositor's control group puts its login session past its own, and moved
into the first app's control group puts the app past its own; and the first
app's process, judged as if the machine had a GPU, draws as it may not.
It reads every claim back, holds that no unit failed and no generator
failed, and breaks each claim on a second boot. The module's
own tests (`crates/atomos-modules/tests/desktop.rs`) hold what it plans:
nothing without the block; the session's unit under the whole baseline with
no device directory bound; the person's units and environment; the packages,
and no X server among them; the browser with its languages and the defaults
with it; and the person's account's memory, laid over the slice of the id
the plan gave it and refused without the account, or where the image gave
the account another id; and the scan service -- its unit's directives, its
reach held to the service's own lists, its stream socket enabled for
`sockets.target`, its account, no link that wants it, and nothing of it
without the block -- where the configuration claims it and the program
says it is; the accounts of its services declared exactly where it plans
their steps, over every choice of applications, and made by the build; and the oracle
`systemd_analyze_scores_the_scan_service_under_its_ceiling`, which the
`mechanism` stage runs, scores the unit as the build writes it under the
ceiling its claim holds the machine to.

The scan service is held by `atomos-cli`'s QEMU test
`a_desktop_s_scan_service_finds_ten_scanners_scans_cancels_and_outlives_a_lost_network`:
ten eSCL scanners over TLS, each at an address of its own on a network of
the test's behind the machine's own card, which `atomos-testd
serve-scanners` stands up and answers multicast DNS for, and the service
asked about them by a person logged in, as an app of hers asks it. The
ten are listed, twenty times; a scanner whose key nobody confirmed is
refused with the key it showed, and spoken to once it is confirmed; a page
is scanned byte for byte the scanner's own; an app that goes mid-page has
the job's `DELETE` told to the scanner; a network lost mid-page ends the
scan as `Unreachable` within the connection's ten seconds, and the ten are
listed again once it is back; a scanner that moved is found and scanned
from at its new address; after a listing no socket of the service's
listens or is a UDP one; and the service ends a minute after its last
connection, not before.

The same machine on a virtio GPU (`virtio-vga`) holds the pointer on the
GPU's cursor plane (decision 0289):
`on_a_gpu_with_a_cursor_plane_the_pointer_moves_without_a_frame` stops
the session's apps, moves the pointer over the bare background, and holds
every picture of the screen to the one before -- QEMU's picture is the
scanned-out frame alone, which a pointer on its plane is not in --, moves
it across a window again, and reads the compositor's word that it shows
the pointer on the cursor planes and its count of the moves shown there.

On a virtio GPU whose monitor asks for a scale above 1, the desktop is drawn
at that scale on the KMS path (roadmap M22.9):
`on_a_monitor_asking_for_1_5_an_app_is_drawn_at_its_logical_size_and_meets_its_clicks`
tells the GPU's head a monitor of 1920x1200 on 300x190 mm before the
machine runs -- QEMU has no option for a monitor's size, so its D-Bus
display joins a bus of the test's own and the head's console is told
`SetUIInfo`, and QEMU makes the monitor's EDID of it; the image is the one
shipped. It holds the EDID the machine's kernel read to the fixture QEMU
made (`fuzz/corpus/read_edid/`), reads the compositor's word that it chose
1.5, holds the Calculator's window to its logical size and place at 1.5 in
the monitor's pixels -- its reference at 1, taken on a screen of 1280x800,
the monitor's logical size, says where -- and the screen to its reference
at the scale, and clicks its 7 key where it is drawn. Its breaker plugs a
monitor of the same mode on 520x330 mm into the same head: the compositor
chooses 1, and the window is drawn at its logical size in the monitor's
pixels.

The alarms are held by `atomos-cli`'s QEMU test
`a_desktop_session_s_timer_wakes_the_suspended_machine_at_its_end`: a
person logged in starts a timer of 90 seconds through the alarm service's
D-Bus interface, the machine suspends to memory, QEMU says `SUSPEND` and then
`WAKEUP` with nothing of the host's asking -- the real-time clock woke it --
and the timer has ended. Its breakers: a transient unit under the service's
name is refused while the unit exists, and a process of the person's outside
the unit is refused by the broker, while the same request from the service's
own process is held (the control). The broker's own tests
(`crates/atomos-wake/tests`) hold its caller check against real processes --
another unit, another person, a person not logged in, a process that ended
before it was judged -- each beside a control that shows the request held
without the check (rulebook R22.52).

## Pitfalls

**Without a pool, the homes start clean.** A person's home lies on a pool
(D-20261229-1348). On a machine without one it lies in the writable layer,
in memory, and what the person saved is gone at the next start: the build
is held by [`state-in-memory`](../warnings/state-in-memory.md), which names
each home, until the machine has a pool or the configuration acknowledges
it -- a classroom's or a lending laptop that starts clean.

**The desktop and the manual are the build's, not the configuration's.** A
desktop session's image is built only where both are found: beside
`atomos`, or in the directory `--programs` names. A working copy that has
not built them is told how.

**The compositor's socket is `wayland-1`.** Its runtime directory is new at
every start of the session, and the compositor binds the first free name in
it; the apps connect to it by its path.

**The page list is the manual's.** A page added to the manual's part The
atomos Desktop is a page every desktop session's image is held to carry,
with nothing else to change; a page taken out of it is no longer claimed.

**Chromium owns web pages.** It is the browser of an image with a desktop session and the
default of `text/html` (Q-528). A project that installs another browser
makes that one the default only by its own configuration -- a
`mimeapps.list` of its own, laid by `files` in a directory GIO reads it
from, `/etc/xdg` above all -- and F1 then opens the manual in it. The claim
follows: where the project lays such a list, `desktop:opens/text/html` holds
that the type opens in an application installed on the machine, whichever
the list names, rather than in Chromium.

**A wake needs the real-time clock's alarm.** The broker wakes a machine
whose firmware programs the real-time clock's alarm and resumes from
suspend to memory (S3) or from `s2idle`; a machine that does neither rings
its alarm when it is woken, not before.

**A socket-started service's output is its socket's.** systemd hands the
broker its socket as standard input (`StandardInput=socket`), and left to
itself sends standard output and standard error the same way -- into the
socket, not the journal. The unit says `StandardOutput=journal` and
`StandardError=journal`; without them the broker's lines were lost (found
in QEMU).

## Example

A workstation without a pool keeps the login daemon's places in memory,
which each example acknowledges (`state-in-memory`).

```yaml
# workstation.atomos.yaml
users:
  - name: ben
    service: false
    shell: /bin/bash
desktop:
  users: [ben]
acknowledge:
  - warning: state-in-memory
    digest: 0d3b569b9a9f52d5278aebfc806052fbbf937c31d9f310c18123516d2d522725
    because: a desk that starts clean at every start, for whoever sits at it next
  - warning: session-opens-unasked
    digest: 3d46e772cccbfb960d05bceb2b5ba6957890bec28650df866320dd6907292d9e
    because: the workstation stands in ben's own room, which nobody else enters
```

The same desktop without the Text Editor, every other application with it,
and those atomos adds later:

```yaml
# workstation.atomos.yaml
users:
  - name: ben
    service: false
    shell: /bin/bash
desktop:
  users: [ben]
  without: [text_editor]
acknowledge:
  - warning: state-in-memory
    digest: 0d3b569b9a9f52d5278aebfc806052fbbf937c31d9f310c18123516d2d522725
    because: a desk that starts clean at every start, for whoever sits at it next
  - warning: session-opens-unasked
    digest: 3d46e772cccbfb960d05bceb2b5ba6957890bec28650df866320dd6907292d9e
    because: the workstation stands in ben's own room, which nobody else enters
```

A desktop of Files and the Calculator alone -- the session and those two:

```yaml
# workstation.atomos.yaml
users:
  - name: ben
    service: false
    shell: /bin/bash
desktop:
  users: [ben]
  applications: [files, calculator]
acknowledge:
  - warning: state-in-memory
    digest: 0d3b569b9a9f52d5278aebfc806052fbbf937c31d9f310c18123516d2d522725
    because: a desk that starts clean at every start, for whoever sits at it next
  - warning: session-opens-unasked
    digest: 3d46e772cccbfb960d05bceb2b5ba6957890bec28650df866320dd6907292d9e
    because: the workstation stands in ben's own room, which nobody else enters
```

The choice is said one way:

```yaml refused desktop.without
# workstation.atomos.yaml
users:
  - name: ben
    service: false
    shell: /bin/bash
desktop:
  users: [ben]
  applications: [files]
  without: [text_editor]
```

Realistic: [the reference desk](../schema/reference/desk.atomos.yaml), a
class of desks for the people of an office, every application but the
Console; and [the reference lab](../schema/reference/lab.atomos.yaml), a
class with Files, the Calculator and the Console alone.

## See also

- [`kiosk`](kiosk.md) -- the browser installed the same way, and the screen
  given to one page instead of to people
- [`system-file`](system-file.md) -- which writes `mimeapps.list`
- [The faces of every script](../desktop/faces.md) -- beside Cantarell and
  DejaVu, with the order by language and colour emoji, laid by this
  module's step of the fonts library
- [The app profile](../desktop/app-profile.md) -- each app's rights, laid
  with its unit
- [`users`](users.md) -- the people the session is for
- [The `desktop` block](../schema/README.md#a-desktop-session-is-for-the-people-it-names)

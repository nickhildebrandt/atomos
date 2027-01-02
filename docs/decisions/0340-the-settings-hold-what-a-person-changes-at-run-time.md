# 0340 -- The Settings hold what a person changes at run time, and nothing the project decides

**Date:** 2026-12-24 · **Status:** amended 2026-12-27 by 0413 (point 3's
Region & Language row and point 1's "the language and region": a
person's own, the machine's for everything else, changed by the person
in the Settings, D-20261227-2253-6), 2026-12-28 by 0410 (point 6:
the project may preset or lock the lock's delay within its bound, as
every setting of a person, D-20261227-1526-26), and 2027-01-02 by 0410
(point 1: the machine's keyboard layout and time zone changed at the
machine by an administrator, D-20261227-2253-14); amended 2026-12-24 and 2026-12-26 by the owner
(D-20261224-1421-2, D-20261226-1638: the Appearance page; no accessibility
page); accepted 2026-12-24 by the owner
(voice, call with QA, about 05:50: D-20261224-0550 and D-20261224-0550-3;
this record is their carrier, lane settingsscope) for what he said: the
rule (point 1), the pages kept and gone (points 2 and 3) and the lock
that cannot be switched off (point 6); proposed by the block, put to the
owner in its report, and no word of his until he rules: the lock delay's
bound of one to fifteen minutes, five by default, nought read as fifteen
(point 6), the four accessibility switches and the cursor's size (point
5, the block's reading of his "sensible features that come for free"),
the Wacom and Mobile Network row (point 3), the clock format kept the
person's and the avatar chooser not built (point 4), and the readings of
point 7, each with its question · **Amends:**
[0217](0217-atomos-system-settings-and-its-page-to-service-map.md) (its
page table and the keyboard layouts' owner),
[0215](0215-the-settings-daemon-without-glib.md) (a lock that never
comes), [0241](0241-the-settings-speak-the-pulseaudio-protocol-and-read-accountsservice.md)
(the avatar chooser) · roadmap M22.18, M22.54, M22.76, M22.138, M22.359,
M12.51 · rulebook R1.5, R1.6, R22.61 · D-20261223-0251-3 ·
**Amended by:** [0413](0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)
(the language, region and formats the person's; point 7's layouts carried);
[0410](0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
(point 6: the lock's delay preset or locked by the project; 2027-01-02,
point 1: the machine's two machine settings); the owner's decisions of 2026-12-24
(D-20261224-1421-2: light or dark stays, chosen on the background
picture's page) and of 2026-12-26 (D-20261226-1638: nothing of
accessibility is built)

## Context

Roadmap M22.18 planned "a reduced Settings of about 15 pages": Region and
Language, Accessibility, Account, Updates and Printers' queues among them.
The owner re-cut the list on 2026-12-24. His words, in German, were relayed
verbatim by QA (the brief of lane settingsscope and the register,
D-20261224-0550); in English, by excerpts:

> "We have to show much less in the Settings ... what is run-time state ...
> Wi-Fi, network, Bluetooth, internet ... the wallpaper and some basic
> settings there ... as for customisability, it may be less than GNOME's
> ... default applications [we do not need], because we set them anyway
> ... Notifications are still of interest. Search -- which search results
> are included, how and where -- matters for privacy. Online accounts we
> do not need, sharing we do not need either ... screen time ... can go
> completely. Mouse and keyboard have to be really sophisticated ... as
> under GNOME ... which keyboard layout one has ... But the language and
> such, we do not change that. Colour management ... we need none of it
> ... Printers ... only show whether one is connected to the print service
> or not ... Accessibility ... we do not really need either. Much can go
> ... where there are sensible features that come for free anyway, we can
> keep them. Under privacy and security ... that one can see one's grants
> ... under System, that one can show the information ... adding users,
> SSH, changing the date and time ... cannot be changed in the Settings,
> only seen ... Multitasking ... we do not support any of it ... the
> different power modes and when the screen dims again and locks ...
> whether a PC goes to sleep or not ... that may be switched off, that is
> fine ... And so the lock cannot be switched off."

His word for the machine, as QA relayed it, was a "desktop role", which
names no role: atomos has none (the owner,
2026-12-23 08:52, D-20261223-0852 and D-20261223-0852-2); the fact it
means is a configuration with a desktop session (Q-465).

## Decision

1. **The rule.** The Settings hold what a person changes while the machine
   runs -- the state of its networks, devices and power -- and the few
   choices where people differ in what they need: their hands (pointer
   and keyboard), their sight (light or dark, the four switches of point
   5), their privacy (search sources, notifications, grants). What the
   project decides -- the language and region, the default apps, the
   accounts, remote access, the date, time and zone, the printers -- is
   shown where a person needs to know it, and never changed in the
   Settings. Fewer settings than GNOME's are the aim; GNOME's remain the
   upper bound (D-20261223-0251-3, read with this decision: "it may be
   less than GNOME's").

2. **The pages.** The table below is the one list: the Settings' panel
   list (`atomos_system_settings_model::panel::ALL`) is exactly its rows
   whose state begins "built", in its order, and a test of the model reads
   this table to hold it so (`panel::tests::the_panels_are_the_record_s_built_pages`).
   A row's word is the panel's name on the command line and in the
   window's `show-panel` action, upstream's panel id where upstream has
   the page. "Built" says that the page is in the sidebar; what a built
   page is still to hold names the block that brings it in the row's
   description. A page "to build" names the block that builds it, and is
   not in the sidebar until it is built: what the sidebar lists is a page
   whose model exists, which may still wait for its service and says so
   (0217: "A new page is a model function, its owner's interface and a
   row in this table").

   | Page | Word | What it holds, and its owner | Roadmap | State |
   | --- | --- | --- | --- | --- |
   | Wi-Fi | `wifi` | the wireless networks seen, joined and forgotten: the Network Manager's wireless part (M21.31) | M22.77 | built, waits for its service |
   | Network | `network` | the wired networks and their state: the atomos Network Manager; the configuration's networks read only (0217) | M22.18 | built |
   | Bluetooth | `bluetooth` | devices paired, connected and forgotten: the Bluetooth service | M22.20 | built |
   | Displays | `display` | each display's arrangement, mode and scale: the compositor, remembered per set of monitors (D-20261224-0550-2, lane displaylayouts) | M22.76 | built, waits for its service |
   | Sound | `sound` | the output and input devices and their volumes: PipeWire's `PulseAudio` server (0241) | M22.75, M22.137 | built |
   | Power | `power` | the battery, the power modes (0202); the dim, the screen's delay and with it the lock's, the suspend on battery and on mains, which may be off: the settings daemon (0215), these to build: brief sessionidle | M22.18, M22.71 | built |
   | Keyboard | `keyboard` | the person's layouts, their switching, the shortcuts and typing, as GNOME's Keyboard panel; the compose key (M22.151); shown today: the configuration's layouts, the rest to build: brief settingskeyboard | M22.18 | built |
   | System | `system` | the rows that lead to System's subpages | M22.18 | built |
   | Date & Time | `datetime` | the date, time, zone and the clock's synchronisation, shown; the clock format, the person's (0217) | M22.128 | built |
   | Users | `users` | the person's account, name and picture, shown (0241) | M22.78 | built |
   | About | `about` | the machine's information: the system and its image's version; the overview of D-20261223-0322 to come with the statusview study's record | M22.18 | built |
   | Mouse & Touchpad | `mouse` | the pointer and the touchpad, as fully as GNOME's Mouse & Touchpad panel | M22.18 | to build: brief settingsmouse |
   | Appearance | `background` | the background picture, light or dark | M22.18 | to build: brief settingsappearance's view, on the desktop's own interface library; its model built 2026-12-26 (`appearance`) |
   | Notifications | `notifications` | Do Not Disturb, notifications on the lock screen, each app's notifications through the permission service (0274) | M22.18 | to build: brief settingsnotifications |
   | Search | `search` | which sources the overview's search asks and what Files' index reads | M22.54 | to build: brief settingssearch |
   | Printers | `printers` | whether the print service is reached, and its printers, shown | M22.18 | to build: brief settingsprinters |
   | Privacy & Security | `privacy` | the grants a person gave, seen and withdrawn (0274), their history, and what atomos holds for the person -- the lock that cannot be switched off and its delay, devices refused while locked -- shown | M22.174 | to build: briefs consentservice, privacyindicator and settingsprivacy |
   | Secure Shell | `secure-shell` | whether SSH is served on the machine and to whom, shown | M22.18 | to build: brief settingssystem |
   | Region & Language | `region` | the person's language and region, chosen apart among the project's `languages` and `regions` and kept in the person's account, which the project may preset or lock (0413 points 1 and 2, D-20261227-2253-6); the machine's language shown. **Added 2026-12-27 by 0413** | M3.321 | to build: brief 05-languagesetting |

   The sidebar groups them by upstream's categories: connectivity
   (Wi-Fi, Network, Bluetooth), devices (Displays, Sound, Power,
   Keyboard, Mouse & Touchpad, Printers), personalisation (Appearance,
   Notifications, Search), accounts (Privacy & Security) and details
   (Accessibility; System, with its subpages Date & Time, Region &
   Language, Users, About and Secure Shell; Region & Language added
   2026-12-27 by 0413).

3. **Gone, with GNOME's panel each:**

   | GNOME's | Why |
   | --- | --- |
   | Apps and Default Apps (`applications`), Removable Media | the project sets the default apps; what an app may do is a grant, on Privacy & Security |
   | Online Accounts (`online-accounts`) | not wanted (the owner); a person's accounts are the project's Identity |
   | Sharing (`sharing`), Remote Desktop (`system`'s `remote-desktop`) | not wanted (the owner); remote access is the project's (SSH, shown) |
   | Wellbeing (`wellbeing`), screen time, parental controls | out everywhere (R1.6) |
   | Region & Language (`system`'s `region`) | the language, region and formats are the machine's, chosen when it is installed (03-yamlchoices) and never changed in the Settings. **Amended 2026-12-27 by 0413:** the person's, set where the person is defined, the machine's for everything else; the person changes them in the Settings, the project may preset or lock them (D-20261227-2253-6; see the amendment below); the page is point 2's, to build |
   | Color (`color`) | no colour management |
   | Multitasking (`multitasking`) | the desktop's behaviour is fixed (D-20261223-0742) |
   | Software Updates | the project's updates; the image's version is shown on About |
   | Printers' queues, adding printers | the project's print service (M12.2); the page shows its state |
   | Accessibility beyond point 5: the screen reader, zoom, the on-screen keyboard, visual alerts, typing and pointing assistance (sticky, slow and bounce keys, mouse keys, hover click, locate pointer), overamplification | not wanted (the owner; R1.5's middle ground) |
   | Accessibility (`universal-access`): the four switches of point 5 and the cursor's size | nothing of accessibility is built (the owner, 2026-12-26, D-20261226-1638; amendment of 2026-12-26) |
   | Wacom (`wacom`), Mobile Network (`wwan`) | not named by the owner; a tablet or a modem gets a page only with a decision of its own (the block's proposal, put to the owner) |

   No crate or Settings page exists for what is gone, no schema key of
   atomos's own, and GNOME's keys for it, which the desktop's schemas
   still carry, are read by nothing; a page that shows what the project
   decides says so in one line, as the Network, Keyboard and Date & Time
   pages do (0217).

4. **What stays the person's on the pages that exist.** Date & Time keeps
   the clock format (12 or 24 hours), a matter of reading, not of the
   date; Users shows the name and the picture and changes neither, so the
   avatar chooser (M22.138) is not built -- whether a person may still
   choose their own picture, as they choose their background picture, is
   asked of the owner in the block's report; the Keyboard page's layouts
   become the person's (point 7).

5. **Accessibility: what GTK and libadwaita give for nothing.** High
   contrast, large text, reduced animation and always-shown scroll bars:
   each is one key of GNOME's (`org.gnome.desktop.a11y.interface
   high-contrast`, `org.gnome.desktop.interface text-scaling-factor`,
   `enable-animations`, `overlay-scrolling`) that GTK 4 and libadwaita
   already apply in every app through the settings portal, so the
   Settings add a switch and nothing else; they serve sight, where people
   differ. The cursor's size stays too: not given for nothing, as the
   compositor draws the cursor, but each person's by decision 0294.
   Everything else of GNOME's Accessibility panel is gone (point 3).
   **Amended 2026-12-26** (the owner, D-20261226-1638): nothing of
   accessibility is built, so neither the four switches nor the cursor's
   size, and the Accessibility page is gone (point 3). Reduced motion
   goes on following its key, `enable-animations`, which the settings
   portal serves; no switch sets it.

6. **The lock cannot be switched off** (D-20261224-0550-3). On a machine
   with a desktop session the session locks before the machine sleeps,
   when the lid closes on a machine not docked (0215), when the person
   presses Super+L, when logind is asked, and after the person has been
   away for the lock's delay; no page, key of any schema, field of the
   configuration or settings write turns any of these off. The person
   chooses only the delay, **from one to fifteen minutes**, five before
   they choose -- the bound this block proposes, as the owner asked for
   one: GNOME's own choices for its screen's delay (`cc-power-panel.blp`:
   1, 2, 3, 4, 5, 8, 10, 12 and 15 minutes) without the switch that turns
   it off; fifteen minutes is the most inactivity the DISA STIGs for
   GNOME, the CIS benchmarks and PCI DSS 4.0 (8.2.8) allow before a
   session locks (NIST SP 800-53's AC-11 leaves the period to the
   organisation), and one minute keeps the dim, at half the delay, at
   thirty seconds or more. The settings daemon holds the delay as a type
   that is made only within that bound
   (`atomos_settingsd::idle::LockDelay`), and `LockDelay::nearest` is the
   one way a stored value becomes a delay: nought -- GNOME's
   `idle-delay` "never" -- becomes the longest, so that the reader of the
   person's settings (brief sessionidle; today the daemon takes the
   default) cannot express "never"; GNOME's
   `org.gnome.desktop.screensaver lock-enabled` and
   `org.gnome.desktop.lockdown disable-lock-screen` are read, written and
   defaulted by no part of atomos: the lint stage's repository rule
   R22.61 (`atomos-conformance`'s `lock`) fails a string of a crate's code
   outside its tests, or a line of a text under a crate's `data/` -- a
   schema, an override -- that names either.
   The suspend may be off, on battery and on mains alike. A program that
   holds an idle inhibitor -- a film playing, and pure music, whose
   holding the lock back too the owner chose on 2026-12-23 (07:42,
   D-20261223-0742; option (b) of his C9, "everything stays on") -- keeps
   the screen on, and with it unlocked, while it holds it, as in GNOME
   and macOS: that is the program's use, not a setting. That use is also
   a way round the lock: logind lets any process of the person take an
   idle inhibitor, and a visible surface's `zwp_idle_inhibitor_v1` (a web
   page's wake lock among them) holds the compositor's count, so a
   program that never lets go keeps the session unlocked; whether the
   lock is held back by media playing and a visible, focused surface
   alone is asked of the owner in the block's report. The keep-awake
   toggle of the quick settings (M12.41, the owner's of 2026-12-20, brief
   keepawake) is a person's switch, so it
   holds back the suspend and keeps the screen lit, and the lock still
   comes at its delay; the owner's 2026-12-20 words had it hold the idle
   lock back too, and which of the two holds is asked of him in the
   block's report. A kiosk is no desktop session: it has no lock (the
   coordinator's ruling D6 of 2026-12-21).

7. **Contradictions with earlier words of the owner's, the newer holding:**
   - *The keyboard layouts.* 0217 made them the system configuration's,
     read only, and Q-088 the configuration's one layout. The person now
     chooses "which keyboard layout one has": the Keyboard page offers
     the layouts the project supports (03-yamlchoices' one list) and the
     person chooses one or more, switched as in GNOME; the configuration's
     `keyboard` stays the machine's one layout for the console, the login
     screen and a person who has chosen none (Q-088 stands for the
     configuration).
   - *Language and accessibility.* The owner's rule of 2026-12-23 03:08
     named language and accessibility among the ways people differ; the
     language is now never changed in the Settings, and accessibility is
     point 5.
   - *Light or dark.* 2026-12-23 07:42 (D-20261223-0742) kept of the look
     only the background picture; the newer "the wallpaper and some basic
     settings there" is read, as QA relayed it, as the picture and
     light or dark; the owner's ruling on that reading is asked in the
     block's report. **Answered 2026-12-24** (D-20261224-1421-2): light
     or dark stays, chosen once in the Settings on the background
     picture's page, and every app follows it.
   - *Keep awake.* The owner's 2026-12-20 keep-awake toggle turned
     "idle and suspend off"; the lock that cannot be switched off holds
     the lock on beside it (point 6), the owner's ruling asked.
   - *Media playing.* 2026-12-23 07:42 let pure music, and C9 option (b)
     "everything" playing, hold the lock back; the newer "the lock cannot
     be switched off" is read as being about settings, so that stands,
     with the way round it named in point 6 and put to the owner.
   - *M22.18's list.* Region and Language, Accessibility as a whole,
     Account, Updates and Printers' queues are gone or reduced as above.

## Consequences

- `panel::ALL` and this table are one list: a page added to the code
  without its row here, or a row marked built without its panel, fails
  the model's test; each "to build" row is built by the block it names,
  which changes its state to "built".
- The pages' descriptions say what the pages show, each an upstream
  message every shipped language translates: System "View information
  about your system", Date & Time "Time zone and clock settings", Users
  "Your Account", About "Hardware details and software versions", each
  the line under its row on System as well. The panels' search keywords
  stay upstream's: a list without the words of the pages gone (language
  and region, remote desktop, default apps, parental controls) would be
  a message no catalogue translates, and every one of the 43 shipped
  languages would lose its translated list of System, About and Users;
  such a word finds the page that shows the machine's facts instead.
  Leaving such a word's results out by its position in the list, with a
  table of position and page checked against upstream's list, cannot
  hold: each catalogue translates a list as one string of its own length
  and order. Of the 43 shipped languages, 11 keep System's 27 entries, 8
  Users' 12 and 10 About's 20 (Belarusian has 60, 32 and 40). German's
  Users list keeps the twelve English words and appends 13 German ones;
  French makes "Parental" two entries, its words for "control" and
  "parental", so that every later position moves by one. Roadmap M22.359
  asks for a search
  that leaves out a page that is gone by another way.
- The settings daemon's policy has no lock that never comes: the "dim
  after a minute without a lock" of 0215 is gone with it.
- Until roadmap M22.109 wires the compositor's lock (brief lockclient1)
  and M22.71 serves the idle notifier (brief sessionidle), a desktop
  machine does not lock at all: logind's `Lock` and the sleep are read
  and dropped (`atomos-compositor`'s `session.rs`), Super+L is bound
  nowhere (`screen_lock`'s `Cause::Keys` has no caller), and nothing
  counts the person's absence. This decision states what those blocks
  build; it switches nothing on by itself.
- The idle lock rests on the settings daemon, a process of the person's,
  which without the compositor's notifier "dims, locks and suspends by
  nothing" (0215, M22.71): brief sessionidle carries a claim that a
  desktop session's idle lock comes at its delay, so that a session
  without its idle policy is a red, not a quiet absence.

## Amended 2026-12-27 by 0413: the language and region are the person's

[Decision 0413](0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)
(the study languagestudy on the owner's delegation of 2026-12-27 15:26;
the owner's D-20261227-1936-3 for "the desktop is multilingual") changes point 1's
"the language and region" and point 3's Region & Language row: the
language, region and formats are **the person's**, set where the person is
defined (`language:` and `region:` on a person the YAML fixes, Identity's
attributes for a person Identity holds), and the machine's for everything
else -- services, the login screen, the kiosk, persons without their own.
The person changes them in the Settings, and the project may preset or
lock them, as every setting of a person (the owner, 2026-12-27 22:53,
D-20261227-2253-6): the Region & Language page comes back as the person's
own, a row of point 2's table (`region`, to build: brief
05-languagesetting); what is locked is shown there and not
changed. The keyboard
layouts of point 7 are carried by 0413 point 4. The date, time and zone
stay the project's and the machine's, shown and never changed in the
Settings: Date & Time says "automatic" with its state, or "set by the
project" (0413 point 5); the person's grant to follow the place is a
privacy grant, on Privacy & Security.

The old reason, kept: when this record was accepted the language was the
machine's, one compiled locale per image, chosen at installation, and the
owner's words, as this record renders them, were "But the language and
such, we do not change that"
(2026-12-24 05:50). What changed since: the owner asked on 2026-12-27 how
two people on one machine with different languages are served and left the
answer to the study ("you would have to settle that too").

## Amendment 2026-12-26: no accessibility page; the Appearance page's model

The owner decided on 2026-12-26 (16:38, D-20261226-1638) that nothing for
people with disabilities is built, planned or tested, and the coordinator
relayed for the block settingsappearance (16:45) that the Accessibility
page falls with it: no large text, no high contrast, no switch for reduced
animation. Point 5 is amended so and the page has moved from point 2's
table to point 3's; its old reason -- "sight, where people differ", and
GTK and libadwaita applying each key for nothing -- stands in point 5 as
it was written. Reduced motion goes on following GNOME's
`enable-animations`, as the portal serves it.

Light or dark stays (D-20261224-1421-2, which answers point 7's reading):
the Appearance page holds the style and the background picture, each
written to GNOME's keys (`org.gnome.desktop.interface color-scheme`;
`org.gnome.desktop.background picture-uri` and `picture-uri-dark`): the
portal serves the style to every app from the person's settings, and the
shell's background part is to draw the picture (brief 00-sessioncompose).
Each choice is to be a write of those keys to the desktop's
preferences: no service (D-20261225-0931 as narrowed by
D-20261226-2224-2, the study glibexit,
`~/tcc/offload-logs/glibexit-settings.md` sections 0, 3 and 6), but one
file of the desktop's, the values that differ from their defaults as one
CBOR map, which the Settings alone are to write whole, synced and
renamed into place. Its keys are to be declared once in `atomos-programs`
under GNOME's names by the claimed brief 01-prefsdefinitions (M22.617),
the two picture keys with the atomos default `""`, as the images carry
no pictures (the coordinator, 2026-12-27). The portal, the compositor
and the settings daemon read dconf today; the claimed brief
05-prefsdesktop (M22.618) is to move them to that file, and until it
lands a choice written there reaches no app. Its model,
`atomos_system_settings_model::appearance`, is built; its view waits for
the desktop's own interface library (the owner, 2026-12-26 12:11: no new
GTK page), and the panel joins `panel::ALL` with the view, as point 2
lists a page once it is built.

Read with this amendment: point 1's "the four switches of point 5" and
point 2's grouping "details (Accessibility; ...)" name a page that is
gone; point 3's "GNOME's keys for it ... are read by nothing" holds for
the Settings, while the portal goes on serving GNOME's accessibility
schemas to apps as xdg-desktop-portal-gnome serves them, reduced
motion's `enable-animations` among them. The cursor's size, which point 5
placed on the Accessibility page, has no page now: decision 0294 point 5
counts it among each person's own display settings rather than the
machine's, which still holds, and every person keeps its default.

## Amended 2026-12-28 by 0410: the project may preset or lock the lock's delay

[Decision 0410](0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
(the owner, D-20261227-1526-26: every setting of atomos's programs and of
the desktop can be preset or locked in the YAML) makes the lock's delay of
point 6 a person's setting the project may preset or lock, within the
bound point 6 gives -- one to fifteen minutes; nought read as fifteen --
and never past it: the lock itself stays on, and no preset or lock can
turn it off. A locked delay is shown on its page and not changed. Point
4's picture stays as it is until the owner answers 0410's question 1; if
he answers yes, a person chooses their own picture, and it travels with
the settings synchronisation.

## Amended 2027-01-02 by 0410: the machine's keyboard layout and time zone, selected at the machine

[Decision 0410](0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
point 12 (the owner, 2026-12-27 22:53 and 2026-12-28 03:05,
D-20261227-2253-14 and D-20261228-0305-9: at the machine "only
keyboards, time zones", kept over restart and update) changes point 1's
"the date, time and zone" and the amendment of 2026-12-27's "the date,
time and zone stay the project's and the machine's": the time zone and
the machine's keyboard layout -- the console's, the login screen's at
its start and that of persons who chose none -- are machine settings,
each among the values the image offers. Where the project does not lock
one and offers more than one value, an administrator selects it at the
machine: with `atomos preference set`, and on the Date & Time and
Keyboard pages once they are built on the desktop's own interface
library (the Settings' port, roadmap M22.544 to M22.548), after
authenticating as an administrator; a person who is none sees them and
their source. A locked one is shown "Set by" its holder and not changed.
The date and the time themselves stay shown and never changed: there is
no manual time. A person's own layouts stay the person's (point 7, 0413
point 4).

The old reason, kept: on 2026-12-24 the owner's words, as this record
renders them, were "changing the date and time ... cannot be changed in
the Settings, only seen", and the zone and the machine's layout were
then the configuration's alone, changed with a new version.

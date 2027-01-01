# 0331 -- The desktop's one system clock, and the locale's conventions read from the C library

**Date:** 2026-12-24 · **Status:** proposed 2026-12-24 by the clocklocale
block (architecture review r3, R3-5), for the coordinator's review; the
reading of the locale by `nl_langinfo` granted by the owner 2026-12-22
(D-20261222-2056-13, item 14.2 (a)), and beside it `newlocale`,
`nl_langinfo_l`, `freelocale` and the item `_NL_TIME_WEEK_1STDAY`, and
nothing else, granted by him 2026-12-24 (D-20261224-0545-3: one safe type
owning the locale, no `setlocale` or `uselocale`, a test of two languages
read by two threads at once) · **Amends:**
[0120](0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md)
(the binding's scope) · **Paragraphs:** §3, §5, §5d rules 11 and 16, §7

## Context

**The machine's clocks were watched three times.** The shell's top bar
(`atomos-shell`'s `wall_clock/system.rs`), the Clocks (`atomos-clocks`'
`clock/system.rs`) and their alarm service (`atomos-clocks-alarms`'
`clocks.rs`) each kept a `timerfd` on `CLOCK_REALTIME` set absolute with
`TFD_TIMER_CANCEL_ON_SET`, a file monitor on `/etc/localtime` with the zone
read again off the main thread, their own `LOCALTIME` constant, their own
`Error::Timer`, and -- the Clocks and the service -- their own timers on
`CLOCK_BOOTTIME`. The shell's file said of itself "the same watch as the
Clocks'".

**The locale's facts were scraped.** The radix was found between the `1`
and the `5` of GLib's long size text, `format_size_full (1500, LONG)`, in
four places (the kit's `numbers`, the Clocks' `locale`, the Calculator's
`engine` -- which took the group separator from it too -- and the
Weather's `locale`), and the first weekday from GTK's catalogue entry
`calendar:week_start:0` in two (the Clocks' `locale`, the shell model's
`calendar`). Upstream reads all three with `nl_langinfo` (GNOME
Calculator's `mp-serializer.vala`, GTK's `gtkcalendar.c`, gnome-shell's
`shell_util_get_week_start`); the Clocks' comment said "no safe binding
offers" it.

## Decision

1. **`atomos-system-clock`, one crate on GLib and GIO without GTK**, which
   the GTK-free alarm service links as the shell and the Clocks do
   (decision 0138). Its `SystemClock` is the wall clock's timer set to
   `Wall::Off`, `Wall::Every(Period)` -- re-armed at each whole second or
   minute and at each setting of the time -- or `Wall::At(instant)`, once;
   `Deadline`s on the time since boot, each a timer of its own that is
   set again and disarmed (`Deadline::set`), so that the alarm service
   keeps one for its life and the Clocks one per countdown; and the zone,
   watched by its file and read off the main thread. What happens is told
   to the one listener its owner gives it, as an `Event` -- `Wall`,
   `WallSet`, `Zone`, or a `Fault` the owner says in its own journal: the
   clock writes nothing itself. A fixed clock (`SystemClock::fixed`) models
   the kernel's absolute timers for tests -- an instant met once, at its
   own moment, at once where it is past; deadlines in their order; a
   setting of the time and a change of zone told as the system's are --
   and its order is held by property tests (two passes are one pass of
   their sum; what comes, comes in the order of its moments).
   Three things the copies left to chance are the clock's now: the timer
   is registered for a setting of the time from the start, so that a
   clock with nothing armed still hears it; an instant the time is set
   past is armed again and comes at once, where the kernel's cancelled
   read had swallowed its expiry; and of two reads of the zone that end
   out of order, only the one begun last applies. A read that finds
   nothing (`EAGAIN`, the timer set again between the main loop's poll
   and its read) tells nothing.
   The three copies are callers now: the shell's `WallClock` and the
   Clocks' `Clock` hold one and tick on its events (R22.38's top-bar
   clock stays the shell's); the alarm service keeps its scheduling, the
   boot's identity and its `Reading` on top.
2. **The locale's radix, digit group separator and first weekday read
   from the C library**, in `atomos-textdomain` (§3's third exception,
   widened by the grant above): one reading, `newlocale(LC_ALL_MASK, "")`
   into an object of its own -- the locale the environment names, as
   `setlocale(LC_ALL, "")` reads it for GTK -- then `nl_langinfo_l` for
   `RADIXCHAR`, `THOUSEP`, `_NL_TIME_WEEK_1STDAY` and
   `_NL_TIME_FIRST_WEEKDAY`, then `freelocale`, preconditions TD-4 to TD-6.
   The safe interface is `atomos_textdomain::conventions()`, a
   `Conventions { radix, group_separator, first_weekday }`, and
   `Conventions::C` for the locale a program runs in where the C library
   has none by the name the environment gives. The kit reads it once per
   program and surfaces it as `numbers::radix`, `numbers::group_separator`
   and `calendar::first_weekday`; the four radix scrapers and the two
   week-start readers are gone, and their callers ask the kit.
3. **The first weekday is counted from the week's origin**, as GTK and
   gnome-shell count it: the `first_weekday`th day of the week that starts
   on the `_NL_TIME_WEEK_1STDAY` date -- glibc's `19971130` (a Sunday) or
   `19971201` (a Monday) -- with jiff's weekday arithmetic. The grant
   named three items; the fourth, `_NL_TIME_WEEK_1STDAY`, is the origin
   the third is counted from, without which every locale whose `LC_TIME`
   counts from glibc's `i18n` origin, `19971201`, would read as starting a
   day early.

## Alternatives weighed

- **Plain `nl_langinfo(3)`**, as the grant's words say. It reads the
  process's global locale, which only GTK's `gtk_init` sets: the alarm
  service and every test process would read the C locale, and a test could
  set another only by `setlocale(3)`, which is not safe beside other
  threads. The `_l` form reads the same data for the same name, with no
  global state, and is what POSIX.1-2008 offers for exactly this. *Granted
  by the owner on 2026-12-24 with the fourth item (D-20261224-0545-3).*
- **A system clock in the kit.** The kit links GTK; the alarm service
  must not. In `atomos-clocks-interface`, the shell -- no Clocks crate --
  would reach the Clocks' library.
- **One boot timer, multiplexed, for every caller.** The alarm service
  needs one deadline, the Clocks one per countdown; a deadline of its own
  per caller keeps each dropped deadline cancelled by the kernel's close,
  with no queue to keep in step.

## What is left (roadmap M22.316)

The brief's item 3 -- one way to write dates and ages in the kit, used by
Files, the Sound Recorder, the Text Editor and the System Monitor, one
writer of a duration's face, and the Clocks' time of day written by the
same translatable formatter as the top bar's -- and the part of item 1
that has Files read "now" and the zone from the system clock (Files'
`format.rs` is rewritten by that same item) are the block's
continuation, roadmap M22.352 (the coordinator's ruling of 2026-12-24:
items 1 and 2 land alone); the shell's live items still read
`CLOCK_BOOTTIME` by a function of their own (`provided/mod.rs`,
`boot_time`), which M22.352 folds in too. The QEMU claim that a change of
zone is followed is written for what the image runs: the Clocks and their
alarm service, the zone changed by timedated's `SetTimezone` as GNOME's
Settings change it, each saying the new zone and the service's alarm
moving to seven of the new zone (`desktop_session::
a_desktop_session_s_clocks_and_alarm_service_follow_a_change_of_zone`).
The top bar joins it once the shell's parts run in the session, which
00-sessioncompose lays. Item 4 went to 02-togglenames.

M22.352 built the continuation in the leaf crate `atomos-time-notation`,
on no GTK and no GLib, in a message domain of its own that the kit binds
beside every app's: the time of day by gnome-desktop's sixteen layouts,
an hour of 12 unpadded and the ratio colon between hour and minute
(R31-10); one scheme of ages and dates, its days unpadded; one duration
writer, the running face and the span (R24-7), but for
`atomos_output::span` (atomos status's ages and a clock's offset), which
writes its own spans until the leaf has a precision below a second, which
its users need: the queued brief 05-durationonce adds it and moves atomos
status onto the leaf. Files reads "now" and the zone from
`atomos-system-clock`, says a change of zone and dates a folder it lists
from then on in the new zone, and joins the QEMU claim above (a window
open dating itself anew at once is the UI library's requirement); the
Camera names a capture's file and the Document Scanner dates a PDF it
saves by the same clock in the machine's zone, where both read GLib's
local time before (clarity round 56, N56-1), each saying its clock's
faults; the shell's live items count from `SystemClock::since_boot`,
their own `boot_time` deleted.

Beside the items granted above, M22.352 reads ten more of `LC_CTYPE`,
`_NL_CTYPE_OUTDIGIT0_MB` to `_NL_CTYPE_OUTDIGIT9_MB` (the coordinator's
ruling of 2026-12-27 under D-20261224-0545-3 and D-20261227-1526-33).
Each is needed: a pattern's `%O` numbers -- the shell's calendar grid's
day, a time's hour and minute where the catalogue asks for them -- are
written in the locale's own digits, as GLib's `g_date_time_format` writes
them from the same items; Persian's `fa_IR` names "۰" to "۹", and no
other source of them is in the C library. Each is read as the radix and
the separator are, by `nl_langinfo_l` on the crate's own locale object:
the answer is a zero-ended string in that object's data, copied up to its
zero byte before the object is freed, and taken only where it is exactly
one character of UTF-8 -- four bytes at most -- else the conventions are
refused (`Unread::Character`) and the C locale's ASCII digits stand. The
unsafe calls stay in `raw.rs`; the oracle test of `tests/conventions.rs`
reads them in five locales compiled from glibc's sources, `fa_IR`'s
Persian digits among them (its row in `ci/oracles.tsv`).

Which locale a category is in is resolved once, by
`atomos_textdomain::locale_of` (the coordinator's ruling of 2026-12-27):
`LC_ALL`, then the category's own variable, then `LANG`, an empty value
counting as unset, as POSIX orders them; its tests run the whole table.
The polkit agent's messages and the Weather's measurements are read by
it, a test asking each in every environment of `LC_ALL`, the category's
variable and `LANG` unset, empty and set. It covers the category of
characters too, `LC_CTYPE` (the coordinator's ruling of 2026-12-28 19:09
on clocklocale3): the compositor's composed characters are read by it,
`"C"` where none is set, its own reader (`session_locale`) gone, since
block clocklocale4 was laid on the line on 2026-12-30; the hardware
harness's dock claim reads a session's messages' locale by it too. The
portal's
direction of the session's language and the Text Editor's reader, which
train X brings, move onto it with that train, which brings
`atomos_textdomain::locale`, the resolver over the process's own
environment, with them. A second resolver written by hand in a shipped crate is
caught by review, since no compile-time refusal sees a list of variable
names; train X brings the technology's row of `ci/technologies.tsv`
("which locale a category is in") with the table.

## Licence

`atomos-system-clock` is Apache-2.0, as the kit and the microphones are:
a library the GPL apps and the alarm service link alike (§11). Its code
is atomos's own, written anew for this crate from the three callers'
watches, which were atomos's own too; gnome-desktop's `GnomeWallClock`
(LGPL) is cited for the mechanism it shares -- an absolute
`CLOCK_REALTIME` timer cancelled on a setting of the time -- and no code
of it was taken.

## Tests

The system clock: the kernel's absolute timers by the fixed clock's
property tests and by the system's own timers (an instant past, a tick, a
deadline set again and disarmed, a refused timer told as a fault), the
zone's file changed under its monitor. The conventions: glibc's built-in C
locale from eight threads at once (TD-4); the environment's locale read
in the test run again under `LC_ALL`; and the oracle -- glibc's own
locale sources for de_DE, en_US, ar_EG and fr_FR compiled by `localedef`
and read through the binding, held to what each source states, its
`copy` lines followed.

## What dropping it would cost

Three watches again, each with its own faults, and the locale's facts
scraped from another program's sentences, wrong wherever a translation
moves the digits.

## Amendment of 2026-12-27: the numbers as one value, and the measurement system (M22.628, block quantities; coretech-r9 R9-3)

`Conventions` holds the locale's numbers as one value,
`numbers: atomos_quantity_notation::Numbers { radix, group_separator }`,
in place of its two fields `radix` and `group_separator`: the one writer
of a quantity for a person (CONTRIBUTING §5d rule 55) takes that value,
and a figure is written by it alone, so there is one type for the
locale's numbers and the C library's reading fills it. Beside it,
`Conventions` gains `measurement: Measurement`, the measurement system a
temperature or a length is written in -- metric, or the United States'
customary units -- by the C library's own table of the locales that
measure in the latter, read for the name the environment gives
`LC_MEASUREMENT` as the C library resolves it (`LC_ALL`, then
`LC_MEASUREMENT`, then `LANG`): this amendment reads no item of its own by
`nl_langinfo_l`. The items clocklocale2 adds, the locale's ten digits
(`_NL_CTYPE_OUTDIGIT0_MB` to `_NL_CTYPE_OUTDIGIT9_MB`, allowed by the
coordinator, D-20261227-1526-33), go into `Numbers` beside the radix and
the group separator once both blocks stand, so that sizes, times and
counts are written in the locale's digits by one path; the block that
lands second puts them there and merges this text. The kit surfaces it
as `numbers::measurement`, which the Weather asks in place of its own
reading of the environment. `Conventions::C` holds `Numbers::C` and the
metric system.

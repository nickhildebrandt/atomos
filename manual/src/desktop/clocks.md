---
type: reference
area: desktop
offscreen: [Keys]
---

# Clocks

Clocks shows the time in other places of the world, rings alarms, and
measures time with stopwatches and timers. It is GNOME Clocks 51.0,
rewritten in Rust. A switcher at the top of the window, or at its bottom
where the window is narrow, chooses one of its four sections, **World**,
**Alarms**, **Stopwatch** and **Timer**.

{{#picture clocks-world-clocks}}

{{#picture clocks-narrow}}

The four sections are lists of one shape. Each row shows a title, a time
large and a line under it; then the row's own buttons; then a small round
delete button. A section with nothing in it shows what is missing and one
button that adds the first, **Add World Clock**, **Add Alarm**, **Add
Stopwatch** or **Add Timer**. The **+** button at the left of the header
bar does the same in any section.

{{#picture clocks-world-empty}}

Like every app of the desktop, Clocks takes its light or dark style from
the system ([The look comes from the
system](index.md#the-look-comes-from-the-system)). In the dark style:

{{#picture clocks-dark}}

## Delete, select and undo

The delete button of a row deletes its world clock, alarm, stopwatch or
timer at once. A message says what was deleted, and its **Undo** brings
it back where it was while the message shows: an alarm as it was set, a
running timer or stopwatch still counting.

To delete several at once, press the select button in the header bar, or
Ctrl+A to select all of them. Each row shows a checkbox at its start and
no delete button, and the header bar says how many are selected. Select a
row, or its checkbox, to select it or not. The bar at the bottom has
**Select All** and **Delete**; the Delete key deletes the selected ones
too, in one message with **Undo**. Escape, the select button, or another
section ends the selection, and nothing stays selected. In a section
with nothing in it, the select button is dimmed.

{{#picture clocks-selection}}

## Name and colour

An alarm, a stopwatch or a timer can have a name and a colour, chosen in
the dialog that adds it and changed in the dialog that edits it. The
colours are the nine accent colours of the desktop -- blue, teal, green,
yellow, orange, red, pink, purple and slate -- or none. A coloured item's
name is written in its colour, with a small round dot of it before the
name. The colours are drawn readable on the light and the dark style
alike, and a colour only helps you find an item: its name and time still
say what it is. World clocks have no colour.

{{#picture clocks-colour}}

## Add a world clock

In World, press **+**, or **Add World Clock** while there is none, and
type the name of a city, or of its state or country, into the search at
the top of the dialog. The places come from a table installed with the
app, the cities of GNOME's location database, so the search needs no
network connection; their names are shown in your language where it has
them. Choose a place to add its clock; the dialog closes. Each clock
shows the time there, the day where it is another than yours, Yesterday
or Tomorrow, and how far it is ahead or behind. Its colour follows the
sun: day, twilight or night.

{{#picture clocks-world-add}}

Select a clock to see it large, with the times of sunrise and sunset
there. Escape goes back to the list.

{{#picture clocks-world-large}}

## Set an alarm

In Alarms, press **+**, or **Add Alarm**, and set:

- The hour and the minute.
- The days it repeats on; an alarm with no day rings once.
- A name, which the alarm shows when it rings.
- A colour, or none.
- Its sound, one of 22, or none. An alarm's sound begins quietly and
  grows to its full volume over 30 seconds; a timer's sounds at full
  volume at once.
- How long it rings, and how long a snooze lasts: 1, 5, 10, 15, 20 or 30
  minutes.

{{#picture clocks-alarm-new}}

Clocks refuses a second alarm that would ring at the same minute on some
day. The switch of a row turns its alarm on and off; select a row to
change the alarm. When an alarm rings, the window shows it with **Stop**
and **Snooze**, and a notification says it too. An alarm that passed
without ringing says it was missed.

{{#picture clocks-alarm-list}}

{{#picture clocks-alarm-ringing}}

Alarms and timers ring whether Clocks runs or not. They are kept by the
alarm service, a program of your session that starts with it, rings them
and shows their notifications; Clocks only shows them and passes on what
you change. Closing the window, with Ctrl+W or its close button, or
quitting Clocks with Ctrl+Q changes nothing for them: the notification's
**Stop** and **Snooze** answer an alarm with Clocks closed. The atomos
Desktop shows no notifications yet; until it does, an alarm that rings
with Clocks closed opens Clocks, whose window shows it with **Stop** and
**Snooze**. A machine
that is asleep is woken for the next alarm or the end of a timer, where
its firmware can set the real-time clock's alarm. Where the alarm
service cannot be reached, Clocks shows no alarms and no timers and says
that a change could not be made.

## Measure with stopwatches

Stopwatch lists your stopwatches, one at first. **+** opens a
dialog to name a new one and choose its colour, and **Add** adds it, up
to 100; several run at once. Each row shows the stopwatch's name, or
Stopwatch, its time and how many laps it took, with a **Lap** button and
a **Start** or **Pause** button.

{{#picture clocks-stopwatch-list}}

Select a row to open the stopwatch's page: its time large, and under it
**Lap**, or **Reset** while it is paused, and **Start** or **Pause**.
**Undo Reset** in the message that follows a Reset brings the time and
the laps back, until the stopwatch is started or reset again. Each
lap shows its time and its difference from the lap before, slower in red
and faster in the accent colour; the newest is on top. From three laps
on, the fastest lap is marked **Fastest**, and the slowest lap is marked
**Slowest**. A
stopwatch keeps at most 10,000 laps. The menu of the page has:

- **Edit**, to change the stopwatch's name and colour.
- **Copy Laps**, which copies the laps as a table that a spreadsheet
  pastes into cells: the lap, its time and the total, in your language's
  decimal format.
- **Export Laps**, which saves them as a CSV file named after the
  stopwatch and the day. The file follows RFC 4180, with a header line
  `lap,lap seconds,total seconds` and seconds written with a point and
  three decimals, so that every spreadsheet and program reads it alike
  whatever its language.
- **Delete**, which removes the stopwatch; **Undo** in the message that
  follows brings it back, still counting.

{{#picture clocks-stopwatch-laps}}

On the list, Escape pauses every running stopwatch. On a stopwatch's page,
Escape pauses it, then goes back to the list; it never resets it.

Clocks keeps your stopwatches when it quits, a running one still counting.
It stores each one's state and laps in the file
`~/.local/state/atomos-clocks/stopwatches`, and for a running one the
moment it started, read on two clocks: the time since the machine booted,
and the date and time of day. Started again in the same boot, Clocks
counts on by the time since boot, which a change of the date and time does
not move. After a restart of the machine that count began anew, so Clocks
counts on by the date and time of day instead: setting the clock back
while the machine was off can make a stopwatch count too little, but
never makes it count less than it had when it was kept. If the file cannot
be read, Clocks shows one new stopwatch and leaves the file alone until
your stopwatches change.

## Count down with a timer

In Timer, press **+**, or **Add Timer**. In the dialog, choose
a duration from **Quick Start**, from one minute to an hour, or set
hours, minutes and seconds, up to 99 hours, 59 minutes and 59 seconds;
give it a name and a colour if you like, and press **Start**. Several
timers run at once. Each row shows the time left and the timer's whole
duration under it; a timer can be paused, started again, reset while it
is paused, and deleted. Select a row to change its timer's name and
colour. A timer that ends rings and sends a notification.
Escape pauses every running timer. The alarm service keeps the timers,
running ones too: a timer goes on counting when Clocks quits, and across
a restart of the machine by the clock's time.

{{#picture clocks-timer-new}}

{{#picture clocks-timer-list}}

## Time, zones and sleep

Clocks follows the system's time zone database, the files of
`/usr/share/zoneinfo`, and the machine's own zone: when the zone changes,
every clock follows at once, and an alarm set for 07:00 rings at 07:00 in
the new zone. Whether times are shown in 12 or 24 hours is the system's
setting, followed as it changes.

{{#picture clocks-alarm-12h}}

The stopwatches and the timers count on while the machine sleeps, so that
they say the time that really passed: a timer that ends during sleep
wakes the machine, where it can be woken, and rings. The time of sunrise and sunset and the colour
of a world clock come from one calculation of the sun's position, which
holds at the poles too, where the sun may neither rise nor set.

Clocks has no clock of your current place found by location: it uses no
location service, and you add the places you want.

## Keys

| Keys | Action |
| --- | --- |
| F1 | Opens this page |
| F10 | Opens the main menu |
| Ctrl+? | Lists the keys |
| Shift+Ctrl+P | Finds a command by its name |
| Ctrl+W | Closes the window |
| Ctrl+Q | Quits |
| Ctrl+Alt+Page Down | Goes to the next section |
| Ctrl+Alt+Page Up | Goes to the previous section |
| Alt+1 | Goes to World |
| Alt+2 | Goes to Alarms |
| Alt+3 | Goes to Stopwatch |
| Alt+4 | Goes to Timer |
| Ctrl+A | Selects every world clock, alarm, stopwatch or timer of the section |
| Delete | Deletes the selected ones |
| Escape | Ends a selection; else in Stopwatch, pauses every stopwatch, or on a stopwatch's page pauses it and goes back; in Timer, pauses every timer |

Clocks has no settings of its own, and so no Preferences.

---
type: reference
area: desktop
---

# Clocks

Clocks shows the time in other places of the world, rings alarms, and
measures time with a stopwatch and timers. It is GNOME Clocks 51.0,
rewritten in Rust. A switcher at the top of the window, or at its bottom
where the window is narrow, chooses one of its four sections, **World**,
**Alarms**, **Stopwatch** and **Timer**.

## Add a world clock

In World, press **Add World Clock**, or Ctrl+N, and type the name of a
city. The places come from a table installed with the app, the cities of
GNOME's location database, so the search needs no network connection;
their names are shown in your language where it has them. Choose a place
to add its clock. Each clock shows the time there, the day where it is
another than yours, Yesterday or Tomorrow, and how far it is ahead or
behind. Its colour follows
the sun: day, twilight or night.

Select a clock to see it large, with the times of sunrise and sunset
there. Escape goes back to the list. The delete button of a row removes
its clock.

## Set an alarm

In Alarms, press **Add Alarm**, or Ctrl+N, and set:

- The hour and the minute.
- The days it repeats on; an alarm with no day rings once.
- A name, which the alarm shows when it rings.
- Its sound, one of 22, or none.
- How long it rings, and how long a snooze lasts: 1, 5, 10, 15, 20 or 30
  minutes.

Clocks refuses a second alarm that would ring at the same minute on some
day. The switch of a row turns its alarm on and off; select a row to
change the alarm. When an alarm rings, the window shows it with **Stop**
and **Snooze**, and a notification says it too. An alarm that passed
without ringing says it was missed.

Alarms ring only while Clocks runs. Closing the window, with Ctrl+W or its
close button, hides it and keeps Clocks running for the alarms; Ctrl+Q
quits it, and no alarm rings until it starts again. Clocks does not wake
a machine that is asleep.

## Measure with the stopwatch

In Stopwatch, **Start** starts it, **Lap** records a lap with its time and
its difference from the lap before, **Pause** and **Resume** stop and go
on, and **Clear** sets it back to zero. A stopwatch keeps at most 10,000
laps. Escape pauses a running stopwatch and clears a paused one. The
stopwatch is not kept when Clocks quits.

## Count down with a timer

In Timer, choose a duration from **Quick Start**, from one minute to an
hour, or set hours, minutes and seconds, up to 99 hours, 59 minutes and 59
seconds; give it a title if you like, and start it. Ctrl+N adds another
timer, and several run at once. Each timer can be paused, started again,
reset and deleted. A timer that ends rings and sends a notification.
Escape pauses every running timer. Clocks keeps the timers' durations and
titles, but a timer running when Clocks quits does not go on.

## Time, zones and sleep

Clocks follows the system's time zone database, the files of
`/usr/share/zoneinfo`, and the machine's own zone: when the zone changes,
every clock follows at once, and an alarm set for 07:00 rings at 07:00 in
the new zone. Whether times are shown in 12 or 24 hours is the system's
setting, followed as it changes.

The stopwatch and the timers count on while the machine sleeps, so that
they say the time that really passed: a timer that ended during sleep
rings as the machine wakes. The time of sunrise and sunset and the colour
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
| Ctrl+W | Closes the window; Clocks keeps running for the alarms |
| Ctrl+Q | Quits |
| Ctrl+Alt+Page Down | Goes to the next section |
| Ctrl+Alt+Page Up | Goes to the previous section |
| Alt+1 | Goes to World |
| Alt+2 | Goes to Alarms |
| Alt+3 | Goes to Stopwatch |
| Alt+4 | Goes to Timer |
| Ctrl+N | Adds a world clock, an alarm or a timer, in that section |
| Escape | In Stopwatch, pauses or clears; in Timer, pauses every timer |

Clocks has no settings of its own, and so no Preferences.

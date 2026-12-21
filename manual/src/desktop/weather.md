---
type: reference
area: desktop
---

# Weather

Weather shows the weather of the places you keep and of where you are:
the conditions now, up to the next 48 hours, the next ten days and what
is about to change. It is GNOME Weather 50.0, rewritten in Rust. The
forecasts are MET Norway's, the Norwegian Meteorological Institute's,
licensed under the Creative Commons Attribution 4.0 International
licence; every page that shows them says so, and the about dialog names
the source and links the licence's text installed on the machine.

## Find a place

The first time, Weather welcomes you and offers the city of your
computer's time zone. **Search for a city or country**, or Ctrl+F at any
time, opens the places: type a city's name, or its state's or its
country's, and the places that match are listed, in your language where
it names them; Enter keeps the first one,
or choose one. The places come from a table installed with the app, the
cities of GNOME's location database, so the search needs no network
connection and nothing leaves the computer while you type.

The places button, the place's name at the top of its page, opens the
same list: the current location first, then the places you keep, the one
shown marked. Choose one to show it; the remove button of a row stops
keeping its place, whichever it is. Weather keeps up to 64 places.

## Read a forecast

A place's page shows, from the top:

- the condition's picture, the temperature, what it feels like where
  that differs, the condition, and today's low and high;
- what is about to change: rain, sleet or snow beginning or ending in
  the next 12 hours, frost tonight, a warmer or colder day tomorrow, and
  highs rising or falling over the coming days;
- **Hourly**: one graph of the hours MET forecasts hour by hour -- about
  two and a half days ahead, of which it shows at most 48 hours; fewer
  for a forecast held near the end of that range, and none past it, when
  the view says so and the daily view still shows the days -- the
  temperature as a line with the band MET gives it at 80 %
  certainty, and below it a bar for each hour's precipitation, as full as
  its probability, which is written under it. The buttons at its sides
  page through the hours;
- **Daily**: ten days from today, each with its low and high on one
  scale for the week, and what falls; a day's button, or the day itself,
  opens its night, morning, afternoon and evening;
- the details: wind with its gusts and direction, humidity, pressure,
  dew point, the ultraviolet index of a clear sky, fog, and the times of
  sunrise and sunset -- "Polar day" or "Polar night" on a day the sun
  does not set or does not rise;
- how long ago the forecast was fetched, and its source.

A value MET does not give is shown as a dash, never as zero; where MET
gives no forecast at all for a place, its page says so. An open window
moves on with the clock: each hour the graph starts at the hour now, and
after midnight the days start at the new day. Times are
the place's own, in its time zone, in 12 or 24 hours as the system is
set. Units follow your language and region: degrees Celsius, kilometres
per hour, millimetres and hectopascals, or the United States' units where
the region's measurement system is theirs; Weather has no switch of its
own for them, and so no Preferences.

## Where the forecasts come from

Weather itself reaches no network. A small service of the computer,
`atomos-forecasts`, is the one program that asks MET Norway, and Weather
asks it. The service asks for the centre of an area 2.2 to 4.5 kilometres
wide, never your exact position, so that MET learns no more than your
neighbourhood; it keeps every forecast until MET says a newer one may be
asked for, shares it with everyone on the computer who looks at the same
area, and keeps to MET's terms of use by itself: no request before a
forecast expires, a pause after MET says it is asked too often, at most
60 areas asked of MET an hour, and at most 40 areas an hour given to one
person.

### What the service keeps

The service keeps, in its own directory, which only it can read:

| What | For how long | Why |
| --- | --- | --- |
| The forecast of each area asked for | Seven days after the area was last asked for, taken away within the hour after; one MET gave more than seven days ago is never shown | So that it is not asked again before it expires, and a later request asks MET only whether it changed |
| For each area, the people whose programs asked for it: their user numbers, at most 16, each with when it last asked | A day after the person last asked; then forgotten at once, and taken out of the file within the hour while the computer runs, or at its next start | So that the desktop's search describes a place only to a person who looked at it today |
| Each area given to a person, by Weather or by the search, and each area asked of MET | An hour | To hold a person to 40 areas an hour and the computer to 60 |
| An area's pause after a failed request | Until an hour after the pause is over | So that a restart of the service does not lift it |
| MET's last request to pause all requests, which names no area | Until MET asks again | So that a restart of the service does not lift it |

These limits never lapse by accident. If the service cannot write down
what it counted, it gives no forecast until it can; if a start finds its
record of them unreadable, it gives none for an hour, the longest the
record remembers, rather than begin with nothing counted.

Who asked for an area is known to the service from these files, read
once at its start: when the search asks about an area the person never
asked for, the service answers that it holds nothing without opening any
file, so that how it answers says nothing about other people.

The service's journal names no area and no person: it says what MET
answered and how long it waits, and names a file only when the file of an
area cannot be read or written, by its path.
Two things one person can learn of another on the same computer, and
the service cannot hide without asking MET more often: a forecast that
someone else asked for a little earlier comes with its earlier time, so
that "Updated 20 minutes ago" says somebody looked at that area 20
minutes ago; and while an area pauses after a failed request, asking for
it says that it pauses, and so that somebody asked for it in the last
half hour -- or, after an answer that could not be read, in the last six
hours. Each costs one of the 40 areas a person is given an hour.

When the service cannot give a forecast, a banner says why: the service
is not running, it did not answer, it is not working for now, there is no
network connection, MET is not answering for now, or the answer could not
be read; a forecast past its expiry is
shown with a banner that says it is out of date. The banner's
**Refresh**, the header's, F5 or Ctrl+R ask again. Weather asks by
itself when a forecast expires; after a failed or out-of-date answer it
asks again after a minute, then after twice as long each time, at most
every half hour, and never more often than that.

## The current location

With **Automatic location** on, the switch of the current location's
row, Weather asks the desktop's location portal where the computer is,
at a city's accuracy, and shows the weather there, named after the
nearest city. The portal asks you first; what you allow there decides
how precise the position may be. Where the current location was shown
last, Weather shows your first place at once and changes to the current
location when the portal answers. Where no portal answers, the row says
the current location is not available. Weather asks the portal only
while the switch is on, and writes no position to the disk itself; the
service keeps the area of the position as "What the service keeps" says.

## In the search of the desktop

Weather answers the desktop's search with the places you keep that match
what you type, by name, region or country; "weather" alone answers with
the place shown last. Each result shows the forecast the service already
holds, "Clear sky, 14 °C": a search never makes the service ask MET.
Choosing a result opens Weather on that place.

## Keys

| Keys | Action |
| --- | --- |
| F1 | Opens this page |
| F10 | Opens the main menu |
| Ctrl+? | Lists the keys |
| F5, Ctrl+R | Asks for the forecast again |
| Ctrl+F | Opens the places and their search |
| Ctrl+W | Closes the window |
| Ctrl+Q | Quits |

---
type: reference
area: desktop
offscreen: [Keys]
awaiting:
  In the search of the desktop: M22.412
---

# Weather

**Weather is not in the images yet:** it shows the forecasts and the
location the system's forecast and location services give it, and it
comes into the images together with them, which no image has yet.

Weather shows the weather of the places you keep and of where you are:
the conditions now, up to the next 48 hours, the next ten days and what
is about to change. It is GNOME Weather 50.0, rewritten in Rust. The
forecasts are MET Norway's, the Norwegian Meteorological Institute's,
licensed under the Creative Commons Attribution 4.0 International
licence; every page that shows them says so, and the about dialog names
the source and links the licence's text installed on the machine.

{{#picture weather-hourly}}

Like every app of the desktop, Weather takes its light or dark style from
the system ([The look comes from the
system](index.md#the-look-comes-from-the-system)). In the dark style:

{{#picture weather-dark}}

## Find a place

The first time, Weather welcomes you and offers the city of your
computer's time zone. **Search for a city or country**, or Ctrl+F at any
time, opens the places: type a city's name, or its state's or its
country's, and the places that match are listed, in your language where
it names them; Enter keeps the first one,
or choose one. The places come from a table installed with the app, the
cities of GNOME's location database, so the search needs no network
connection and nothing leaves the computer while you type.

{{#picture weather-welcome}}

{{#picture weather-search}}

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

{{#picture weather-daily}}

{{#picture weather-day-parts}}

{{#picture weather-details}}

{{#picture weather-hourless}}

A value MET does not give is shown as a dash, never as zero; where MET
gives no forecast at all for a place, its page says so.

{{#picture weather-no-forecast}}

An open window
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
neighbourhood; it keeps each person's forecasts apart, each until MET
says a newer one may be asked for, and keeps to MET's terms of use by
itself: no request before a forecast expires, a pause after MET says it
is asked too often, at most 60 areas asked of MET an hour, and at most 40
areas an hour asked for one person.

What one person looks at is that person's own. The service never answers
one person with a forecast it fetched for another: when two people on
the computer look at the same area, it asks MET once for each. So nothing
it answers, and not how quickly it answers, tells you that someone else
on the computer looked at a place, or when. This costs MET a request
more for each further person, and the second person's first look waits
for MET, about a seventh of a second longer than an answer the service
already holds. Each request to MET is a connection of its own, with its
encryption agreed anew, so that MET cannot tell that two requests came
from one computer by the connection either.

### What the service keeps

The service keeps, in its own directory, which only it can read, and in
the computer's memory alone, so that a restart of the computer begins with
nothing of it:

| What | For how long | Why |
| --- | --- | --- |
| Each person's forecast of each area the person asked for, in a folder of that person's, named by the user number and the account's name | A day after the person last opened the area in Weather, taken away within the hour after, with the folder once it is empty; at most 64 areas a person; none shown was fetched more than a day and six hours before; the whole folder within the hour after the account is removed | So that it is not asked again before it expires, a later request asks MET only whether it changed, and the desktop's search can describe the places you looked at today |
| Each area asked of MET for a person | An hour | To hold a person to 40 areas an hour and the computer to 60 |
| A person's pause for an area after a failed request | Until an hour after the pause is over | So that a restart of the service does not lift it |
| MET's last request to pause all requests, which names no area | Until MET asks again | So that a restart of the service does not lift it |

These limits never lapse by accident while the computer runs; they are
kept in its memory, so a restart of the computer begins with none
counted. If the service cannot write down
what it counted, it asks MET nothing until it can; if a start finds its
record of them unreadable, it asks MET nothing for an hour, the longest
the record remembers, rather than begin with nothing counted. The
forecasts it holds for you are shown all the same.

When the search describes a place, the service reads your own forecast
of it and nothing else, and writes nothing.

A folder belongs to an account, not just to a user number: if a later
version of the computer's system removes an account and its number
passes to another account, the new account finds nothing of the old
one's, and the service takes the old folder away when it next starts.
A program that runs under no account of the computer, such as a
system service with a temporary user, has nothing kept for it, and the
service fetches nothing for it either.

The service's journal names no area and no person: it says what MET
answered and how long it waits, and, when a file cannot be read or
written, what kind of file it is and what went wrong -- "a person's
forecast could not be read or written: permission denied" -- never its
name, which holds the user and the area.
What one person can learn of the others on the same computer is the
network's alone: that MET asked the computer to pause, which names no
area; by asking for 60 areas within an hour, how many areas the others
were asked for, never which; and, because the computer remembers the
address of MET's server for a while after looking it up, that someone
asked MET for some forecast a moment before, never for which area.

When the service cannot give a forecast, a banner says why: the service
is not running, it did not answer, it is not working for now, there is no
network connection, MET is not answering for now, or the answer could not
be read; a forecast past its expiry is
shown with a banner that says it is out of date. The banner's
**Refresh**, the header's, F5 or Ctrl+R ask again. Weather asks by
itself when a forecast expires; after a failed or out-of-date answer it
asks again after a minute, then after twice as long each time, at most
every half hour, and never more often than that.

{{#picture weather-failed}}

{{#picture weather-out-of-date}}

## The current location

With the switch of the **Current Location** row on, Weather asks the
desktop's location portal where the computer is, at a city's accuracy, and shows the weather there, named after the
nearest city. The location is yours to allow
([Camera, microphone, location and the screen](index.md#camera-microphone-location-and-the-screen)),
and what you allow decides how precise the position may be. The question
comes with atomos's protected dialog, which is not built yet; until it
is, the location is refused, and the row says **Not available on this
computer**. Where the current location was shown
last, Weather shows your first place at once and changes to the current
location when the portal answers. Where no portal answers, the row says
the same. Weather asks the portal only
while the switch is on, and writes no position to the disk itself; the
service keeps the area of the position as "What the service keeps" says.

{{#picture weather-places}}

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
| Shift+Ctrl+P | Finds a command by its name |
| F5, Ctrl+R | Asks for the forecast again |
| Ctrl+F | Opens the places and their search |
| Ctrl+W | Closes the window |
| Ctrl+Q | Quits |

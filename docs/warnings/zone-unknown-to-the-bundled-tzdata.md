# zone-unknown-to-the-bundled-tzdata

**A timezone is not one the bundled tzdata has.** · Category:
configuration sense · Kind: [information](README.md#four-kinds) -- said as
a note, never acknowledged: the build decides, not this note.

## What it says

A site's `timezone` names a zone that the copy of tzdata atomos carries
does not have (Q-105). `atomos validate` says it at the zone's line, with
the release of that copy:

```text
note[zone-unknown-to-the-bundled-tzdata]: Europe/Berlinn is not a zone tzdata 2026f has: a zone newer than that copy is real, and the build decides against the image's own zoneinfo -- after the packages are installed. A name is spelled the way the zone directory spells it: Europe/Berlin, America/Sao_Paulo
```

## Why it is said

The copy atomos carries is a release of tzdata, and zones are added after
every release: a zone newer than the copy is real, and refusing it would
refuse a correct file. What decides is the image's own zoneinfo, which the
build reads once the packages are installed, and a zone the image does not
have either stops the build there. Until then a misspelt zone and a new
one look alike, so `validate` says what it noticed and stops nothing.

## What to do

Read the zone's name against the zone directory's spelling -- a region, a
slash, a city, with underscores for spaces, `America/Sao_Paulo`. Where it
is spelt right and newer than the copy, nothing: the build checks it
against the image.

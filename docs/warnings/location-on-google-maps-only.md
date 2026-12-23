# location-on-google-maps-only

**Google's terms allow the positions it finds on Google's maps alone.** ·
Category: configuration sense · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), the project's file, where
`location.lookup` is written.

## What it says

The project's `location.lookup` is `google`
([decision 0201](../decisions/0201-the-location-service.md)): every machine
of it with a desktop session asks Google's Geolocation API, with the
project's own key, where the access points around it are — for an
application a person granted its precise position, while it asks — and
where its public address is.

## Why it is held

Google's terms for the Geolocation API allow what it answers to be shown on
a Google map alone, and to be kept for no longer than thirty days. A
desktop's applications are the person's: a map application of another
maker, or a web page that draws OpenStreetMap, shows the position on a map
that is not Google's. Whether the project's use stays within the terms it
agreed to with its key is the project's to judge, and atomos says so where
the choice is written rather than deciding it.

atomos keeps no position longer than the service runs: the last one is held
in memory alone, and nothing is written to the disk or sent anywhere else.

## What to do

Take `lookup: beacondb`, which asks for no key and sets no such terms, or
acknowledge the warning with the reason the project's use is within the
terms:

```yaml
acknowledge:
  - warning: location-on-google-maps-only
    digest: <the digest its refusal says>
    because: the desktops show positions in Google Maps alone, under our agreement
```

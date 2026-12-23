#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Writes oslo.json, the answer the forecast service gives for Oslo
# (de.ts13.atomos.Forecasts, crates/atomos-forecasts/data/
# de.ts13.atomos.Forecasts.varlink): the parameters of a reply to Forecast,
# made from MET Norway's locationforecast/2.0/complete answer beside it,
# fetched on 2026-12-21 for 59.91 N, 10.75 E. Each step keeps the periods
# that start at it, shortest first; a value MET does not give is left out,
# as the interface lets a nullable field be. The service's cell for the
# position (decision 0206, point 3) is 59.92 N, 10.74 E.
#
# Run it from this directory: ./make-fixtures.py

import calendar
import json
import time

FETCHED = "2026-12-21T01:31:04Z"  # the answer's Date header
EXPIRES = "2026-12-21T01:37:13Z"  # the answer's Expires header


def seconds(text):
    return calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ"))


INSTANT = [
    ("temperature", "air_temperature"),
    ("temperature_percentile_10", "air_temperature_percentile_10"),
    ("temperature_percentile_90", "air_temperature_percentile_90"),
    ("apparent_temperature", "apparent_air_temperature"),
    ("wind_speed", "wind_speed"),
    ("wind_speed_of_gust", "wind_speed_of_gust"),
    ("wind_from_direction", "wind_from_direction"),
    ("relative_humidity", "relative_humidity"),
    ("air_pressure_at_sea_level", "air_pressure_at_sea_level"),
    ("cloud_area_fraction", "cloud_area_fraction"),
    ("fog_area_fraction", "fog_area_fraction"),
    ("dew_point_temperature", "dew_point_temperature"),
    ("ultraviolet_index_clear_sky", "ultraviolet_index_clear_sky"),
]

PERIOD = [
    ("precipitation", "precipitation_amount"),
    ("precipitation_minimum", "precipitation_amount_min"),
    ("precipitation_maximum", "precipitation_amount_max"),
    ("precipitation_probability", "probability_of_precipitation"),
    ("thunder_probability", "probability_of_thunder"),
    ("temperature_minimum", "air_temperature_min"),
    ("temperature_maximum", "air_temperature_max"),
]


def main():
    with open("met-oslo-complete.json", encoding="utf-8") as source:
        met = json.load(source)
    steps = []
    for entry in met["properties"]["timeseries"]:
        details = entry["data"]["instant"]["details"]
        step = {"time": seconds(entry["time"])}
        for ours, theirs in INSTANT:
            if theirs in details:
                step[ours] = details[theirs]
        periods = []
        for hours in (1, 6, 12):
            period = entry["data"].get(f"next_{hours}_hours")
            if period is None:
                continue
            written = {"hours": hours, "symbol": period["summary"]["symbol_code"]}
            for ours, theirs in PERIOD:
                if theirs in period.get("details", {}):
                    written[ours] = period["details"][theirs]
            periods.append(written)
        step["periods"] = periods
        steps.append(step)
    longitude, latitude, altitude = met["geometry"]["coordinates"]
    forecast = {
        "latitude": 59.92,
        "longitude": 10.74,
        "altitude": altitude,
        "updated": seconds(met["properties"]["meta"]["updated_at"]),
        "fetched": seconds(FETCHED),
        "expires": seconds(EXPIRES),
        "steps": steps,
    }
    with open("oslo.json", "w", encoding="utf-8") as target:
        json.dump({"forecast": forecast}, target, indent=1, sort_keys=True)
        target.write("\n")


main()

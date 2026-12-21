#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""MET Norway's complete answer for Oslo, trimmed: the first eleven entries
of its time series and its last, which holds the instant alone.

Fetched on 2026-12-21 at 01:31 UTC:
GET https://api.met.no/weatherapi/locationforecast/2.0/complete?lat=59.91&lon=10.75
with the User-Agent MET's terms ask for. Run with the answer's path:
make-fixtures.py oslo-complete-full.json > oslo-complete.json
"""

import json
import sys

answer = json.load(open(sys.argv[1]))
series = answer["properties"]["timeseries"]
answer["properties"]["timeseries"] = series[:11] + [series[-1]]
print(json.dumps(answer, separators=(",", ":"), ensure_ascii=True))

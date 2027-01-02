# SPDX-License-Identifier: Apache-2.0
import sys, json
for path in sys.argv[1:]:
    for line in open(path):
        r = json.loads(line)
        if "error" in r:
            print(r["cell"], "ERR", r["error"][:300]); continue
        c = r["counters"]; t = r["ttfb_ms"]
        print(f'{r["cell"]:42s} {r["outcomes"]} p50 {t["p50"]} p99 {t["p99"]} p999 {t["p999"]} >1s {r["over_1s"]} took {r["took_s"]} ck {c.get("synproxy.cookie_valid")}/{c.get("synproxy.cookie_invalid")}')

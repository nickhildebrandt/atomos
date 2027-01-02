# SPDX-License-Identifier: Apache-2.0
"""Lab: atomos's 4-channel palette images, taken as CMYK and turned to RGB
by OpenJPEG's color_cmyk_to_rgb, against OpenJPEG's 3 planes."""
import sys
diff = sys.argv[1]
for line in open(sys.argv[2]):
    name = line.split('\t')[0]
    a = open(f'{diff}/atomos-{name}.raw', 'rb').read()
    o = open(f'{diff}/openjpeg-{name}.raw', 'rb').read()
    if len(o) * 4 != len(a) * 3:
        continue
    n = len(o) // 3
    worst = 0
    differ = 0
    for i in range(n):
        k = 1 - a[4 * i + 3] / 255.0
        for c in range(3):
            v = int(255.0 * (1 - a[4 * i + c] / 255.0) * k)
            d = abs(v - o[c * n + i])
            worst = max(worst, d)
            differ += d > 1
    print(name, 'as CMYK to RGB: max diff', worst, ';', differ, 'of', 3 * n, 'differ by more than 1')

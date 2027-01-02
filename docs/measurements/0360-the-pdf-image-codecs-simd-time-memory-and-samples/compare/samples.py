# SPDX-License-Identifier: Apache-2.0
"""Lab: the samples of atomos, upstream and OpenJPEG compared, image by image."""
import os, sys, struct
lists, images, diff = sys.argv[1:-2], sys.argv[-2], sys.argv[-1]

def read(path):
    return open(path, 'rb').read() if os.path.exists(path) else None

def siz(data):
    """The SIZ marker's components: (precision, signed, dx, dy) each, and the size."""
    at = data.find(b'\xff\x51')
    if at < 0:
        return None
    lsiz, rsiz, xsiz, ysiz, xo, yo = struct.unpack('>HHIIII', data[at + 2:at + 22])
    csiz = struct.unpack('>H', data[at + 38:at + 40])[0]
    comps = [(data[at + 40 + 3 * i] & 0x7F) + 1 for i in range(csiz)]
    signed = [bool(data[at + 40 + 3 * i] & 0x80) for i in range(csiz)]
    sub = [(data[at + 41 + 3 * i], data[at + 42 + 3 * i]) for i in range(csiz)]
    return comps, signed, sub, xsiz - xo, ysiz - yo

LARGEST = 30_000_000

def stats(a, b):
    n = min(len(a), len(b))
    if n > LARGEST:
        return 'not computed (too large for the lab)', '?', n
    d = [abs(x - y) for x, y in zip(a[:n], b[:n])]
    return max(d, default=0), sum(1 for v in d if v > 1), n

for tsv in lists:
    for line in open(tsv):
        name = line.split('\t')[0]
        atom, up = read(f'{diff}/atomos-{name}.raw'), read(f'{diff}/upstream-{name}.raw')
        row = [name]
        if atom is None or up is None:
            row.append(f'missing atomos={atom is not None} upstream={up is not None}')
        elif atom == up:
            row.append(f'atomos==upstream ({len(atom)} bytes)')
        else:
            inverted = up.translate(bytes(range(255, -1, -1)))
            if atom == inverted:
                row.append(f'atomos==upstream inverted ({len(atom)} bytes)')
            else:
                m, over, n = stats(atom, up)
                row.append(f'atomos!=upstream: lengths {len(atom)} {len(up)}, max diff {m}, {over} of {n} samples differ by more than 1')
        opj = read(f'{diff}/openjpeg-{name}.raw')
        if opj is not None and atom is not None and len(atom) > LARGEST:
            row.append('vs openjpeg: not computed (too large for the lab)')
        elif opj is not None and atom is not None:
            info = siz(read(f'{images}/{name}'))
            if info is None:
                row.append('openjpeg: no SIZ')
            else:
                comps, signed, sub, w, h = info
                if len(opj) == len(atom) and len(comps) == 1 and len(atom) % (w * h) == 0 and len(atom) > w * h:
                    # OpenJPEG resolved a palette into planes of 8 bits:
                    # one plane a channel, as atomos interleaves them.
                    channels = len(atom) // (w * h)
                    planes = [opj[i * w * h:(i + 1) * w * h] for i in range(channels)]
                    interleaved = bytes(v for pixel in zip(*planes) for v in pixel)
                    m, over, n = stats(atom, interleaved)
                    row.append(f'vs openjpeg (palette resolved to {channels}): max diff {m}, {over} of {n} differ by more than 1')
                elif any(s != (1, 1) for s in sub) or any(signed):
                    row.append(f'openjpeg: not compared (subsampled or signed: {sub} {signed})')
                else:
                    planes, at = [], 0
                    for p in comps:
                        size = w * h * (1 if p <= 8 else 2)
                        plane = opj[at:at + size]; at += size
                        if p <= 8:
                            values = list(plane)
                        else:
                            values = [int.from_bytes(plane[i:i + 2], 'big') for i in range(0, len(plane), 2)]
                        planes.append([min(255, int(v * 255 / ((1 << p) - 1) + 0.5)) for v in values])
                    interleaved = bytes(v for pixel in zip(*planes) for v in pixel)
                    m, over, n = stats(atom, interleaved)
                    row.append(f'vs openjpeg: lengths {len(atom)} {len(interleaved)} (components {len(comps)} precision {comps}), max diff {m}, {over} of {n} differ by more than 1')
        print('\t'.join(row))

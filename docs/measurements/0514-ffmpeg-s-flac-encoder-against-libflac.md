# 0514 -- FFmpeg's FLAC encoder against libFLAC

**Date:** 2026-12-29
**Question:** atomos Media writes the Sound Recorder's FLAC with FFmpeg
9.1's own `flac` encoder, and libFLAC is built by no one (the brief
ffmpegrecipe, addendum clibsleft, 2026-12-27; decision 0399, point 4).
Measurement 0132 recommended libFLAC's compression level 8 for the
recorder. What does FFmpeg's encoder give at `compression_level` 8 against
libFLAC's level 8 -- the size of the file and the processor time -- on the
inputs 0132 used, speech and noise, mono and stereo?
**Answer:** **FFmpeg's encoder at level 8 is good enough for the
recorder: its files are 0.04 to 0.38 % larger, and its processor time is
16 to 22 % more than libFLAC's on mono and 22 to 46 % less on stereo.**
On speech its files are 0.11 to 0.38 % larger (stereo the most), on noise
0.04 to 0.06 %; still 3.3 to 4.2 % smaller on speech than libFLAC's level
5, the level 0132 compared against. Its processor time on the long inputs,
less its start and the reading of the file (FFmpeg run to decode the same
file to nothing), is 0.52 to 1.09 s against libFLAC's 0.45 to 1.39 s,
which include libFLAC's own start; on the ten minutes of noise, 1.8 ms of
processor time per second of audio at most, against 0132's bound of 16 ms
for any step. Every file FFmpeg wrote decodes by
libFLAC's own decoder to the same samples as its source. Level 8 is
FFmpeg's to use for the recorder; nothing calls for libFLAC.

---

## Input and hardware

A build VM, atomos-build20: an AMD EPYC 9V45 (64 of its cores given to
the VM), Linux 6.12.122+deb13-cloud-amd64; the run inside a throwaway
Debian 13 build root (mmdebstrap, unshare mode) with nothing else running
in it, started on the build machine in the lane's unit. The VM is shared
with other lanes: processor time, not wall time, is compared, and each
figure is the median of five runs with its least and greatest.

- **FFmpeg:** 9.1 from its signed release, the `ffmpeg-corpus` recipe's
  configuration as the block's lab built it (Clang 23.1.8, the line's
  profile, FFmpeg's own `-O3`): the `ffmpeg` program with
  `libavcodec_corpus.so.63`, whose `flac` encoder is the same code as the
  royalty-free build's (`libavcodec/flacenc.c@n9.1`).
- **libFLAC:** Debian 13's `flac` 1.5.0 (`flac --version`), the release
  0132 measured.
- **Speech:** `espeak-ng -v en -s 150` reading the paragraph below,
  resampled to 48 kHz by FFmpeg's `aresample` (0132 took GStreamer's; both
  encoders here read the same file) as 16-bit mono and stereo WAV:

> The sound recorder keeps what the microphone hears in a file on the disk. A recording begins when the button is pressed and ends when it is pressed again. While it runs, a line of bars shows how loud the room is, and a clock counts the minutes and the seconds. When it ends, the recording is given a name from the date and the time, and it appears at the top of the list. Each recording in the list can be played, paused, renamed, exported or deleted. The format a recording is made in is chosen in the preferences: Opus or Vorbis in an Ogg file, lossless FLAC, or MP3 for the oldest players. A smaller file keeps less of the sound, and a larger one keeps more. Speech needs far fewer bits than music does, since a voice covers a narrow band of frequencies and changes slowly. This paragraph is read by a speech synthesiser, so that anyone can make the same recording again, on any machine, at any time, without a microphone.

- **Noise:** one minute of pink noise, 48 kHz 16-bit, by this Python
  (seed 1 for the left channel and the mono file, 2 for the right):

```python
import random, struct, wave
def pink(seed, n):
    r = random.Random(seed); b = [0.0] * 7; out = []
    for _ in range(n):
        w = r.uniform(-1, 1)
        b[0] = 0.99886 * b[0] + w * 0.0555179; b[1] = 0.99332 * b[1] + w * 0.0750759
        b[2] = 0.96900 * b[2] + w * 0.1538520; b[3] = 0.86650 * b[3] + w * 0.3104856
        b[4] = 0.55000 * b[4] + w * 0.5329522; b[5] = -0.7616 * b[5] - w * 0.0168980
        v = sum(b[:6]) + b[6] + w * 0.5362; b[6] = w * 0.115926
        out.append(max(-32768, min(32767, int(v * 0.11 * 32767))))
    return out
n = 48000 * 60
for name, chans in (("noise-mono.wav", [pink(1, n)]), ("noise-stereo.wav", [pink(1, n), pink(2, n)])):
    w = wave.open(name, "wb"); w.setnchannels(len(chans)); w.setsampwidth(2); w.setframerate(48000)
    w.writeframes(b"".join(struct.pack("<" + "h" * len(chans), *f) for f in zip(*chans))); w.close()
```

- **Ten times each** (`-long`): each file written ten times end to end
  (Python's `wave`), since one minute costs 0.1 s of processor time,
  near the 10 ms resolution of `/usr/bin/time`.

## Commands

For each input, five times each, processor time (user plus system) by
`/usr/bin/time -f '%U %S %e'`:

```sh
ffmpeg -nostdin -hide_banner -loglevel error -y -i $input.wav -c:a flac -compression_level 8 $input.ffmpeg.flac
flac -8 -f -s -o $input.libflac.flac $input.wav
flac -5 -f -s -o $input.libflac5.flac $input.wav
ffmpeg -nostdin -hide_banner -loglevel error -i $input.wav -f null -
```

The last is FFmpeg's start and its reading of the file with no encoder,
subtracted below as "net". Lossless: `flac -d` of FFmpeg's file, and the
source, each decoded to raw samples by FFmpeg and hashed (SHA-256): equal
for every input.

## Results

Sizes in bytes (the same in every run); processor time in seconds,
medians.

| Input | FFmpeg level 8 | libFLAC level 8 | FFmpeg against libFLAC | libFLAC level 5 | FFmpeg | FFmpeg's start and read | FFmpeg net | libFLAC 8 | libFLAC 5 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| speech-mono | 1,725,080 | 1,722,688 | +0.14 % | 1,798,567 | 0.09 | 0.03 | 0.06 | 0.05 | 0.02 |
| speech-stereo | 1,648,306 | 1,642,010 | +0.38 % | 1,704,994 | 0.10 | 0.03 | 0.07 | 0.12 | 0.05 |
| noise-mono | 5,059,371 | 5,057,183 | +0.04 % | 5,057,249 | 0.08 | 0.03 | 0.05 | 0.04 | 0.02 |
| noise-stereo | 10,103,421 | 10,097,384 | +0.06 % | 10,098,056 | 0.14 | 0.03 | 0.11 | 0.14 | 0.06 |
| speech-mono-long | 17,200,457 | 17,180,815 | +0.11 % | 17,949,802 | 0.77 | 0.21 | 0.56 | 0.46 | 0.24 |
| speech-stereo-long | 16,434,382 | 16,376,772 | +0.35 % | 16,998,547 | 0.87 | 0.24 | 0.63 | 1.17 | 0.53 |
| noise-mono-long | 50,525,043 | 50,503,032 | +0.04 % | 50,504,060 | 0.72 | 0.20 | 0.52 | 0.45 | 0.27 |
| noise-stereo-long | 100,966,970 | 100,904,884 | +0.06 % | 100,912,898 | 1.33 | 0.24 | 1.09 | 1.39 | 0.68 |

The runs of the ten-times inputs (input, encoder, run, processor seconds,
wall seconds, bytes):

| Input | Encoder | Run | Processor | Wall | Bytes |
| --- | --- | --- | --- | --- | --- |
| speech-mono-long | ffmpeg-flac-8 | 1 | 0.780 | 0.570 | 17200457 |
| speech-mono-long | libflac-8 | 1 | 0.460 | 0.460 | 17180815 |
| speech-mono-long | libflac-5 | 1 | 0.240 | 0.240 | 17949802 |
| speech-mono-long | ffmpeg-flac-8 | 2 | 0.760 | 0.530 | 17200457 |
| speech-mono-long | libflac-8 | 2 | 0.460 | 0.460 | 17180815 |
| speech-mono-long | libflac-5 | 2 | 0.240 | 0.250 | 17949802 |
| speech-mono-long | ffmpeg-flac-8 | 3 | 0.750 | 0.540 | 17200457 |
| speech-mono-long | libflac-8 | 3 | 0.460 | 0.460 | 17180815 |
| speech-mono-long | libflac-5 | 3 | 0.240 | 0.240 | 17949802 |
| speech-mono-long | ffmpeg-flac-8 | 4 | 0.770 | 0.550 | 17200457 |
| speech-mono-long | libflac-8 | 4 | 0.460 | 0.470 | 17180815 |
| speech-mono-long | libflac-5 | 4 | 0.250 | 0.250 | 17949802 |
| speech-mono-long | ffmpeg-flac-8 | 5 | 0.770 | 0.550 | 17200457 |
| speech-mono-long | libflac-8 | 5 | 0.460 | 0.460 | 17180815 |
| speech-mono-long | libflac-5 | 5 | 0.240 | 0.240 | 17949802 |
| speech-stereo-long | ffmpeg-flac-8 | 1 | 0.870 | 0.650 | 16434382 |
| speech-stereo-long | libflac-8 | 1 | 1.170 | 1.180 | 16376772 |
| speech-stereo-long | libflac-5 | 1 | 0.530 | 0.530 | 16998547 |
| speech-stereo-long | ffmpeg-flac-8 | 2 | 0.830 | 0.630 | 16434382 |
| speech-stereo-long | libflac-8 | 2 | 1.180 | 1.190 | 16376772 |
| speech-stereo-long | libflac-5 | 2 | 0.530 | 0.540 | 16998547 |
| speech-stereo-long | ffmpeg-flac-8 | 3 | 0.870 | 0.650 | 16434382 |
| speech-stereo-long | libflac-8 | 3 | 1.170 | 1.170 | 16376772 |
| speech-stereo-long | libflac-5 | 3 | 0.530 | 0.540 | 16998547 |
| speech-stereo-long | ffmpeg-flac-8 | 4 | 0.870 | 0.650 | 16434382 |
| speech-stereo-long | libflac-8 | 4 | 1.180 | 1.180 | 16376772 |
| speech-stereo-long | libflac-5 | 4 | 0.550 | 0.560 | 16998547 |
| speech-stereo-long | ffmpeg-flac-8 | 5 | 0.910 | 0.650 | 16434382 |
| speech-stereo-long | libflac-8 | 5 | 1.170 | 1.180 | 16376772 |
| speech-stereo-long | libflac-5 | 5 | 0.540 | 0.540 | 16998547 |
| noise-mono-long | ffmpeg-flac-8 | 1 | 0.720 | 0.510 | 50525043 |
| noise-mono-long | libflac-8 | 1 | 0.430 | 0.440 | 50503032 |
| noise-mono-long | libflac-5 | 1 | 0.260 | 0.260 | 50504060 |
| noise-mono-long | ffmpeg-flac-8 | 2 | 0.710 | 0.510 | 50525043 |
| noise-mono-long | libflac-8 | 2 | 0.450 | 0.460 | 50503032 |
| noise-mono-long | libflac-5 | 2 | 0.270 | 0.270 | 50504060 |
| noise-mono-long | ffmpeg-flac-8 | 3 | 0.730 | 0.510 | 50525043 |
| noise-mono-long | libflac-8 | 3 | 0.450 | 0.450 | 50503032 |
| noise-mono-long | libflac-5 | 3 | 0.270 | 0.270 | 50504060 |
| noise-mono-long | ffmpeg-flac-8 | 4 | 0.720 | 0.520 | 50525043 |
| noise-mono-long | libflac-8 | 4 | 0.460 | 0.460 | 50503032 |
| noise-mono-long | libflac-5 | 4 | 0.270 | 0.270 | 50504060 |
| noise-mono-long | ffmpeg-flac-8 | 5 | 0.810 | 0.590 | 50525043 |
| noise-mono-long | libflac-8 | 5 | 0.450 | 0.450 | 50503032 |
| noise-mono-long | libflac-5 | 5 | 0.260 | 0.270 | 50504060 |
| noise-stereo-long | ffmpeg-flac-8 | 1 | 1.130 | 0.940 | 100966970 |
| noise-stereo-long | libflac-8 | 1 | 1.370 | 1.380 | 100904884 |
| noise-stereo-long | libflac-5 | 1 | 0.660 | 0.670 | 100912898 |
| noise-stereo-long | ffmpeg-flac-8 | 2 | 1.340 | 1.120 | 100966970 |
| noise-stereo-long | libflac-8 | 2 | 1.400 | 1.410 | 100904884 |
| noise-stereo-long | libflac-5 | 2 | 0.680 | 0.690 | 100912898 |
| noise-stereo-long | ffmpeg-flac-8 | 3 | 1.330 | 1.170 | 100966970 |
| noise-stereo-long | libflac-8 | 3 | 1.390 | 1.400 | 100904884 |
| noise-stereo-long | libflac-5 | 3 | 0.680 | 0.690 | 100912898 |
| noise-stereo-long | ffmpeg-flac-8 | 4 | 1.200 | 0.970 | 100966970 |
| noise-stereo-long | libflac-8 | 4 | 1.400 | 1.400 | 100904884 |
| noise-stereo-long | libflac-5 | 4 | 0.680 | 0.680 | 100912898 |
| noise-stereo-long | ffmpeg-flac-8 | 5 | 1.330 | 1.120 | 100966970 |
| noise-stereo-long | libflac-8 | 5 | 1.390 | 1.400 | 100904884 |
| noise-stereo-long | libflac-5 | 5 | 0.680 | 0.690 | 100912898 |
| speech-mono-long | ffmpeg-read-only | 1 | 0.190 | 0.080 | -- |
| speech-mono-long | ffmpeg-read-only | 2 | 0.240 | 0.090 | -- |
| speech-mono-long | ffmpeg-read-only | 3 | 0.180 | 0.070 | -- |
| speech-mono-long | ffmpeg-read-only | 4 | 0.230 | 0.090 | -- |
| speech-mono-long | ffmpeg-read-only | 5 | 0.210 | 0.080 | -- |
| speech-stereo-long | ffmpeg-read-only | 1 | 0.250 | 0.090 | -- |
| speech-stereo-long | ffmpeg-read-only | 2 | 0.210 | 0.070 | -- |
| speech-stereo-long | ffmpeg-read-only | 3 | 0.250 | 0.090 | -- |
| speech-stereo-long | ffmpeg-read-only | 4 | 0.190 | 0.070 | -- |
| speech-stereo-long | ffmpeg-read-only | 5 | 0.240 | 0.090 | -- |
| noise-mono-long | ffmpeg-read-only | 1 | 0.200 | 0.080 | -- |
| noise-mono-long | ffmpeg-read-only | 2 | 0.200 | 0.080 | -- |
| noise-mono-long | ffmpeg-read-only | 3 | 0.200 | 0.070 | -- |
| noise-mono-long | ffmpeg-read-only | 4 | 0.210 | 0.070 | -- |
| noise-mono-long | ffmpeg-read-only | 5 | 0.160 | 0.070 | -- |
| noise-stereo-long | ffmpeg-read-only | 1 | 0.250 | 0.090 | -- |
| noise-stereo-long | ffmpeg-read-only | 2 | 0.250 | 0.090 | -- |
| noise-stereo-long | ffmpeg-read-only | 3 | 0.210 | 0.080 | -- |
| noise-stereo-long | ffmpeg-read-only | 4 | 0.160 | 0.060 | -- |
| noise-stereo-long | ffmpeg-read-only | 5 | 0.240 | 0.090 | -- |

## Conclusion

The recorder's FLAC is FFmpeg's encoder at `compression_level` 8: 0.04 to
0.38 % above libFLAC's level 8 in size, at 16 to 22 % more processor
time on mono and 22 to 46 % less on stereo, far below 0132's bound,
lossless. libFLAC stays unbuilt. The script below reproduces it.

## Reproduction

The measurement's steps, the FLAC part of the script that ran it, for
any Debian 13 root holding `espeak-ng`, `flac`, `time`, `python3` and
FFmpeg 9.1 with the `flac` and `pcm_s16le` encoders, the `wav` muxer and
demuxer, `aresample`, and the `null` muxer (`FF` names its program). It
writes the paragraph and the noise of "Input and hardware" above;
`flac.tsv` holds every run, and its last step prints each median with
its least and greatest.

```sh
#!/bin/bash
set -uo pipefail
FF=${FF:-/usr/bin/ffmpeg_corpus}
$FF -hide_banner -version | head -n 3
flac --version
cat > paragraph.txt <<'TEXT'
The sound recorder keeps what the microphone hears in a file on the disk. A recording begins when the button is pressed and ends when it is pressed again. While it runs, a line of bars shows how loud the room is, and a clock counts the minutes and the seconds. When it ends, the recording is given a name from the date and the time, and it appears at the top of the list. Each recording in the list can be played, paused, renamed, exported or deleted. The format a recording is made in is chosen in the preferences: Opus or Vorbis in an Ogg file, lossless FLAC, or MP3 for the oldest players. A smaller file keeps less of the sound, and a larger one keeps more. Speech needs far fewer bits than music does, since a voice covers a narrow band of frequencies and changes slowly. This paragraph is read by a speech synthesiser, so that anyone can make the same recording again, on any machine, at any time, without a microphone.
TEXT
espeak-ng -v en -s 150 -f paragraph.txt -w speech-native.wav
for channels in 1:mono 2:stereo; do
  $FF -nostdin -hide_banner -loglevel error -i speech-native.wav -af aresample=48000 \
    -c:a pcm_s16le -ac "${channels%%:*}" -f wav "speech-${channels#*:}.wav"
done
python3 -I - <<'PY'
import random, struct, wave
def pink(seed, n):
    r = random.Random(seed); b = [0.0] * 7; out = []
    for _ in range(n):
        w = r.uniform(-1, 1)
        b[0] = 0.99886 * b[0] + w * 0.0555179; b[1] = 0.99332 * b[1] + w * 0.0750759
        b[2] = 0.96900 * b[2] + w * 0.1538520; b[3] = 0.86650 * b[3] + w * 0.3104856
        b[4] = 0.55000 * b[4] + w * 0.5329522; b[5] = -0.7616 * b[5] - w * 0.0168980
        v = sum(b[:6]) + b[6] + w * 0.5362; b[6] = w * 0.115926
        out.append(max(-32768, min(32767, int(v * 0.11 * 32767))))
    return out
n = 48000 * 60
for name, chans in (("noise-mono.wav", [pink(1, n)]), ("noise-stereo.wav", [pink(1, n), pink(2, n)])):
    w = wave.open(name, "wb"); w.setnchannels(len(chans)); w.setsampwidth(2); w.setframerate(48000)
    w.writeframes(b"".join(struct.pack("<" + "h" * len(chans), *f) for f in zip(*chans))); w.close()
for name in ("speech-mono", "speech-stereo", "noise-mono", "noise-stereo"):
    r = wave.open(name + ".wav", "rb"); params = r.getparams(); frames = r.readframes(r.getnframes()); r.close()
    w = wave.open(name + "-long.wav", "wb"); w.setparams(params); w.writeframes(frames * 10); w.close()
PY
sha256sum ./*.wav
cpu() {
  /usr/bin/time -f '%U %S %e' -o t.txt "$@" >/dev/null 2>&1 || { echo "FAILED: $*"; cat t.txt; }
  awk '{printf "%.3f %.3f\n", $1+$2, $3}' t.txt
}
echo "input encoder run cpu_s wall_s bytes" > flac.tsv
for input in speech-mono speech-stereo noise-mono noise-stereo \
    speech-mono-long speech-stereo-long noise-mono-long noise-stereo-long; do
  for run in 1 2 3 4 5; do
    r=$(cpu $FF -nostdin -hide_banner -loglevel error -y -i $input.wav -c:a flac -compression_level 8 $input.ffmpeg.flac)
    echo "$input ffmpeg-flac-8 $run $r $(stat -c %s $input.ffmpeg.flac)" >> flac.tsv
    r=$(cpu flac -8 -f -s -o $input.libflac.flac $input.wav)
    echo "$input libflac-8 $run $r $(stat -c %s $input.libflac.flac)" >> flac.tsv
    r=$(cpu flac -5 -f -s -o $input.libflac5.flac $input.wav)
    echo "$input libflac-5 $run $r $(stat -c %s $input.libflac5.flac)" >> flac.tsv
    r=$(cpu $FF -nostdin -hide_banner -loglevel error -i $input.wav -f null -)
    echo "$input ffmpeg-read-only $run $r 0" >> flac.tsv
  done
  flac -d -f -s -o $input.back.wav $input.ffmpeg.flac
  $FF -nostdin -hide_banner -loglevel error -i $input.back.wav -f s16le - | sha256sum
  $FF -nostdin -hide_banner -loglevel error -i $input.wav -f s16le - | sha256sum
done
python3 -I - <<'PY'
import statistics, collections
rows = [l.split() for l in open("flac.tsv").read().splitlines()[1:]]
g = collections.defaultdict(list)
for i, e, run, c, w, b in rows: g[(i, e)].append((float(c), int(b)))
for (i, e), v in sorted(g.items()):
    cpu = [c for c, _ in v]
    print(f"{i:18} {e:16} median cpu {statistics.median(cpu):.3f} s "
          f"(min {min(cpu):.3f} max {max(cpu):.3f}) bytes {v[0][1]}")
PY
```

The two hashes each input prints, FFmpeg's file decoded by libFLAC and
the source, are equal where the encoder is lossless.

# SPDX-License-Identifier: Apache-2.0
# Lab: the JPX images whose palette OpenJPEG resolved to 3 planes, against
# atomos's resolved samples, channel by channel.
set -e
cd "${TMPDIR:-/tmp}/scratch-pdfcodecs"
while IFS=$'\t' read -r name rest; do
  python3 -I -c "
a=open('target/diff/atomos-$name.raw','rb').read(); o=open('target/diff/openjpeg-$name.raw','rb').read()
if len(o)*4 != len(a)*3: raise SystemExit()
n=len(o)//3; ch=len(a)//n
worst=0; differ=0
for c in range(3):
    plane=o[c*n:(c+1)*n]; mine=a[c::ch]
    for x,y in zip(mine,plane):
        d=abs(x-y); worst=max(worst,d); differ+= d>0
alpha=set(a[3::ch])
rgb=[[int(255.0*(1-a[i*ch+c]/255.0)*(1-a[i*ch+3]/255.0)) for i in range(n)] for c in range(3)] if ch==4 else None
worst2=max((abs(rgb[c][i]-o[c*n+i]) for c in range(3) for i in range(n)), default=-1) if rgb else -1
print('$name', 'palette to', ch, 'channels; first three vs openjpeg max diff', worst, differ, 'of', 3*n, 'differ; the fourth channel takes', sorted(alpha)[:5], 'as CMYK to RGB by OpenJPEG'"'s formula max diff', worst2)"
done < target/largest-Jpx.tsv

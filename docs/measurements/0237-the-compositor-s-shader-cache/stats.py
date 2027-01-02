# SPDX-License-Identifier: Apache-2.0
import random, statistics as st, sys
cold=[291,303,248,259,245,269,293,371,281,295,257,294,266,299,345]
warm=[246,234,248,236,280,242,257,243,340,232,234,261,233,334,279]
off=[235,237,256,246,241,264,289,230,270,225,268,242,225,231,276]
def hl(a,b): return st.median([x-y for x in a for y in b])
def perm(a,b,n=200000):
    random.seed(1); obs=abs(st.median(a)-st.median(b)); pool=a+b; c=0
    for _ in range(n):
        random.shuffle(pool); x=pool[:len(a)]; y=pool[len(a):]
        if abs(st.median(x)-st.median(y))>=obs: c+=1
    return c/n
for nm,a in (("warm",warm),("cold",cold)):
    print(nm,"- off: median diff %.1f ms, Hodges-Lehmann %.1f ms, permutation p=%.3f"%(st.median(a)-st.median(off),hl(a,off),perm(a,off)))

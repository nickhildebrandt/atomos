# SPDX-License-Identifier: Apache-2.0
p='crates/atomos-wayland/tests/clients.rs'; s=open(p).read()
a='''        "the dispatch used {used:?}, bound {bound:?}, of a backlog of {backlog:?}"
    );'''
assert s.count(a)==1
s=s.replace(a,'''        "the dispatch used {used:?}, bound {bound:?}, of a backlog of {backlog:?}; PROBE2 {:?}", dropped[0]
    );''')
open(p,'w').write(s); print("probe2 applied")

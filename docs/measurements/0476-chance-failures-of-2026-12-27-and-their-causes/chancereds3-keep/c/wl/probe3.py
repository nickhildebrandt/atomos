# SPDX-License-Identifier: Apache-2.0
p='crates/atomos-wayland/tests/clients.rs'; s=open(p).read()
a="""fn a_client_that_never_stops_writing_is_ended_once_a_dispatch_uses_its_budget() {
    let mut served = Served::new(Hostile {
        add: COSTLY,
        ..Hostile::default()
    });"""
assert s.count(a)==1
s=s.replace(a,"""fn a_client_that_never_stops_writing_is_ended_once_a_dispatch_uses_its_budget() {
    let mut served = Served::charged(Hostile {
        add: COSTLY,
        ..Hostile::default()
    }, Served::no_machine());""")
open(p,'w').write(s); print("probe3 applied")

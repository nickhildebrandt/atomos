# SPDX-License-Identifier: Apache-2.0
# Applied inside a VM run to the block's copy only: prints each paced turn's
# thread time of the bound test, and on its BrokenPipe what the clients were dropped for.
import sys
p='crates/atomos-wayland/tests/clients.rs'; s=open(p).read()
s=s.replace("""    fn paced_turn(&mut self) {
        let used = self.timed_turn();""","""    fn paced_turn(&mut self) {
        let used = self.timed_turn();
        if std::thread::current().name().is_some_and(|name| name.contains("bound_of_objects")) {
            eprintln!("PROBE turn {} us", used.as_micros());
        }""",1)
s=s.replace("""    written(&mut served, &mut hostile, &made).expect("read");
    // Counted again at the bound, and kept.""","""    written(&mut served, &mut hostile, &made).unwrap_or_else(|error| panic!("read: {error:?}; PROBE dropped {:?}", served.clients.take_dropped()));
    // Counted again at the bound, and kept.""",1)
open(p,'w').write(s); print("probe applied")

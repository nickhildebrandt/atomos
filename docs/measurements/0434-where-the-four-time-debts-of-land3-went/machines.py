# SPDX-License-Identifier: Apache-2.0
# The four tests' times in the effect logs up to land3's, by machine and
# form: "old" the develop lines from 2026-12-24 15:16 (the desk test's
# first full run) to 2026-12-25 14:00, "new" the lines carrying
# foldtrain3's claims from its first run (2026-12-25 14:11) to land3's;
# develop's own runs beside the new form apart. Cut runs (a test under
# 100 s) and the lines of other content named below are left out, and
# printed.
import os, re, glob, statistics, collections, time
L = os.environ['EFFECT_LOGS']  # the folder of the landings' effect logs
tests = {'answered':'the_names_a_router_answers_of_its_neighbour_fail_from_its_network_while_broken','desk':'a_desk_trusts_the_instance_s_root_until_its_member_and_link_are_set_aside','link':'a_link_follows_the_dialling_end_to_its_next_way_out_and_back','manual':'every_page_of_the_manual_with_steps_for_stage_3_is_followed_as_written'}
cut = os.path.getmtime(L + '/land3-fbcd013c92-effect.log')
t0 = time.mktime(time.strptime('2026-12-24 15:10', '%Y-%m-%d %H:%M'))
step = time.mktime(time.strptime('2026-12-25 14:05', '%Y-%m-%d %H:%M'))
other = ('answerchannel', 'hermeticdns2')
develop = ('landing-shell',)
rows = []
for f in glob.glob(L + '/*effect*.log'):
    mt = os.path.getmtime(f)
    if mt > cut or mt < t0: continue
    text = open(f, errors='replace').read()
    m = re.search(r'L3-L4: atomos-cli/qemu: (\d+) tests in (\d+) s', text)
    if not m: continue
    vm = re.search(r'atomos-build\d+', text[:3000]); vm = vm.group(0)[6:] if vm else '?'
    r = {'file': os.path.basename(f), 'vm': vm, 'mt': mt}
    for k, t in tests.items():
        mm = re.search(r'^\s+([0-9.]+) s\s+[0-9.]+ GiB\s+(?:answered::)?' + re.escape(t) + r'\b', text, re.M)
        r[k] = float(mm.group(1)) if mm else None
    rows.append(r)
by = collections.defaultdict(list)
for r in sorted(rows, key=lambda r: r['mt']):
    name = r['file']
    if any(name.startswith(o) for o in other) or any(r[k] is None or r[k] < 100 for k in tests):
        print('left out:', name, r['vm'], [r[k] for k in tests]); continue
    if r['mt'] < step: form = 'old'
    elif name.startswith(develop): form = 'develop beside'
    else: form = 'new'
    by[(form, r['vm'])].append(r)
print('%-15s %-8s %3s  %s' % ('form', 'machine', 'n', '  '.join('%-17s' % k for k in tests)))
med = {}
for (form, vm), rs in sorted(by.items()):
    cells = []
    for k in tests:
        v = [r[k] for r in rs]
        med[(form, vm, k)] = statistics.median(v)
        cells.append('%5.0f [%4.0f-%4.0f]' % (statistics.median(v), min(v), max(v)))
    print('%-15s %-8s %3d  %s' % (form, vm, len(rs), '  '.join('%-17s' % c for c in cells)))
print('growth, new over old, on machines with both:')
for vm in sorted({vm for (f, vm, k) in med if f == 'old'}):
    if ('new', vm, 'desk') in med:
        print(' ', vm, ' '.join('%s %+.0f%%' % (k, 100 * (med[('new', vm, k)] / med[('old', vm, k)] - 1)) for k in tests))
print('new form across machines (lowest to highest median):')
for k in tests:
    v = [med[(f, vm, kk)] for (f, vm, kk) in med if f == 'new' and kk == k]
    print('  %s %.0f-%.0f, %+.0f%%' % (k, min(v), max(v), 100 * (max(v) / min(v) - 1)))

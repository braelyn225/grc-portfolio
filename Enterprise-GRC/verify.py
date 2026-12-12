"""Reperform the simulated audit using the exported baseline and follow-up files."""
import csv
from pathlib import Path

def read(name):
    with Path(__file__).with_name(name+'.csv').open(encoding='utf-8-sig') as f:
        return list(csv.DictReader(f))

tests, evidence, actions = map(read, ['Tests','Evidence','Actions'])
assert len(tests)==13 and len(evidence)==len({r['Record'] for r in evidence})==45
failed=set()
for t in tests:
    rows=[r for r in evidence if r['Control']==t['Control']]
    assert len(rows)==int(t['Tested'])
    bad=[r['Record'] for r in rows if float(r['Observed'])>float(t['Limit'])]
    assert len(bad)==int(t['Exceptions'])
    assert t['Baseline']==('Fail' if bad else 'Pass')
    if bad:
        failed.add(t['Control'])
        print(t['Control'],*bad)
assert failed=={a['Control'] for a in actions}=={'C01','C05','C08','C12'}
follow=read('Retest')
assert [r['Date'] for r in follow]==[f'2026-12-{i:02}' for i in range(6,13)]
limit=next(float(t['Limit']) for t in tests if t['Control']=='C08')
assert all(int(r['Sources'])==4 and float(r['Maximum minutes'])<=limit for r in follow)
assert [a['Control'] for a in actions if a['Status']=='Closed']==['C08']
assert sum(int(r['Current'])>=20 for r in read('Risks'))==2
print('Simulation verified. 9 passes, 4 failures, 1 closed, 3 open. Defer.')

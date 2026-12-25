"""Recompute R3 cloud results from the archived experiment directory, using the R2 study design."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import json
import math


def read(p):
    return json.loads(p.read_text())


def latency(rows):
    times = sorted(x['latency_ms'] for x in rows if x['executed'])
    assert times and all(math.isfinite(x) and x >= 0 for x in times)
    return dict(n=len(rows), executed=len(times), p50=times[round(.50*(len(times)-1))],
                p99=times[round(.99*(len(times)-1))], maximum=times[-1],
                late=sum(x > 16 for x in times))


def main(root):
    r2 = root/'r2'
    r3 = root/'r3'/'oracle'
    baseline = r2/'e16x-oracle'
    jobs = [j for j in read(baseline/'jobs.json') if j.get('workload') in
            ('isolations','isolations_loaded','polarity')]
    assert len(jobs)==9
    timing, approvals, ids, chains = [], [], set(), set()
    grouped = defaultdict(list)
    programs = read(baseline/'setup.json')
    version = (r3/'main/COMMIT').read_text().strip()
    assert version.startswith('cfaff52') and len(version)==40
    harness = read(r3/'main/HARNESS')
    assert not harness['harness_dirty']
    for group in ('main','repeat2','repeat3','repeat4'):
        d = r3/group
        expected = jobs if group=='main' else [dict(jobs[0], runs=1, first_run=int(group[-1]), sample_host=True)]
        assert read(d/'jobs.json')==expected
        assert (d/'COMMIT').read_text().strip()==version and read(d/'HARNESS')==harness
        setup=read(d/'setup.json')
        assert setup['commit']==version
        for key in ('opa','versions','netem','cometbft_sha256','cometbft_faults_sha256'):
            assert setup[key]==programs[key], (group,key)
        assert len(list(d.glob('*/run_*.json')))==sum(j['runs'] for j in expected)
        for job in expected:
            strategy,n,k,mode=job['cell']
            wl=job['workload']
            name=f'{strategy}_n{n}_k{k}_{mode}_{wl}'+('_sitehost' if job.get('site_host') else '')
            start=job.get('first_run',0)
            for i in range(start,start+job['runs']):
                f=d/name/f'run_{i}.json'
                run=read(f)
                chain=read(f.parent/f'chain_{i}.json')
                assert [run[x] for x in ('strategy','n','faulty','mode')]==job['cell']
                assert run['workload']==wl and run['run']==i and run['deployment']=='oracle'
                assert run['pace_ms']==job.get('pace_ms',0) and run['site_host']==job.get('site_host',False)
                assert chain['chain_id']==run['chain_id'] and chain['manifest_hash']==run['manifest_hash']
                assert run['chain_id'] not in chains
                chains.add(run['chain_id'])
                assert chain['validator_hosts']==list(range(int(run['site_host']),n+int(run['site_host'])))
                assert chain['faults']==({'0':mode} if k else {})
                p=run['provenance']
                assert run['commit']==version==p['commit'] and not p['dirty']
                assert not p['harness']['harness_dirty'] and p['harness']['harness_sha256']==harness['harness_sha256']
                rows=run['records']
                assert len(rows)==job['decisions']==run['summary']['decisions']
                assert [r['i'] for r in rows]==list(range(len(rows)))
                for r in rows:
                    assert r['decision_id'] not in ids
                    ids.add(r['decision_id'])
                old=read((baseline/name if i<2 else r2/'e16r-oracle'/f'launch_{i}')/f'run_{i}.json')
                assert len(old['records'])==len(rows)
                for x,y in zip(old['records'],rows):
                    assert all(x[a]==y[a] for a in ('label','node','action','reference','authorized','placement'))
                if wl=='polarity':
                    approvals.extend(rows)
                    print(mode,dict(Counter((r['reason'],r['executed']) for r in rows)))
                    continue
                assert all(r['deadline_ms']==16 and r['enforcement']=='local' for r in rows)
                sample=latency(rows)
                assert sample['p99']==run['summary']['local_p99_ms'] and sample['late']==run['summary']['deadline_misses']
                print(name,i,'R2',latency(old['records'])['p99'],'R3',sample,
                      'in flight',sum(r['ledger_in_flight'] for r in rows),
                      'background',run.get('background',{}).get('executed',0))
                timing.append(sample)
                grouped[name].extend(rows)
    for name,rows in grouped.items():
        print('pooled',name,latency(rows))
    print('runs meeting 16ms p99',sum(t['p99']<=16 for t in timing[:10]),'/10 +',
          sum(t['p99']<=16 for t in timing[10:]),'/3')
    print('late',sum(t['late'] for t in timing),'of',sum(t['executed'] for t in timing))
    print('denied before ledger',sum(r['reason']=='approval_token_missing' and not r['executed']
                                    and r['committed'] is None and r['verdict']=='deny' for r in approvals))
    assert len(timing)==13 and len(approvals)==144 and len(ids)==13144 and len(chains)==17


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ws18',type=Path)
    main(parser.parse_args().ws18)

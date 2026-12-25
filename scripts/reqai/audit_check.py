"""Public action graph and isolated recording binding. Read back audit and decision records."""
from agents.core.test_reqai import _site,RELEASE,EXPLICIT,PIN,REG
from agents.core.manifest import load_manifest,set_active_manifest
from agents.core import audit,ledger,reqai
from agents import graph
import json,csv
set_active_manifest(load_manifest('reqai-substation'))
with _site(n=4,edit=lambda t:t.replace('postgres = true','postgres = false')) as s:
 assert not s.m.get('audit.postgres')
 g=graph.build_action_graph()
 sink=audit.audit_sink(s.m)
 rows=[];ids=[]
 def trial(label,action='isolate_node',node='bus-634',conf=.95,cmd=None,approve=False):
  item=dict(telemetry={'node_id':node,'session_elapsed_s':float(10000+len(rows)*2000)},proposed_action=action,anomaly_score=conf,detection={'detector_id':'zscore','calibration_hash':s.m.calibration_hash})
  if cmd:item['proposed_command']=cmd
  if approve:item['approval']=dict(incident_id='sample',approval_token=s.h.approvals.issue('sample',node,ttl_s=3600.))
  res=g.invoke(item)
  did=res['decision_id'];ids.append(did)
  d=res['authorization']['decision']
  assert sink.flush(40)
  key=res['cometbft_commit']['queued']
  rec=ledger.query(s.st.rpcs[0],key)
  assert rec and rec['decision_id']==did
  dec=s.committed(did)
  extra=rec.get('extra') or {}
  row=dict(case=label,outcome=d['verdict'],executed=bool((res.get('dispatch_result') or {}).get('ok')),reason=d.get('reason'),declared=reqai.placement(s.m,action),audit_route=extra.get('enforcement'),audit_verdict=rec.get('policy_verdict'),audit_tier=rec.get('tier') or extra.get('tier'),audit_placement=rec.get('placement') or extra.get('placement'),audit_version=bool(rec.get('policy_version')),audit_endpoint=bool(rec.get('policy_endpoint')),decision_tier=d.get('tier'),separate_ledger_decision=bool(dec),separate_tier=(dec or {}).get('tier'),separate_placement=(dec or {}).get('placement'))
  assert row['audit_verdict']==row['outcome'] and rec.get('policy_version')==d.get('policy_version')
  print(label,row['outcome'],row['executed'],row['reason'],row['audit_version'],row['audit_tier'],row['audit_route'],row['separate_tier'],flush=True)
  rows.append(row)
 trial('normal')
 trial('high',node=REG)
 trial('low',conf=.2)
 trial('life',node='load-671')
 trial('unlisted',node='unlisted-test-asset')
 trial('unknown class','open_breaker')
 trial('protection','change_protection_setting')
 trial('unsupported target','set_regulator_tap','load-671',cmd=RELEASE)
 trial('missing approval','reintegrate_node')
 trial('valid approval','reintegrate_node',approve=True)
 for name,c in [('release',RELEASE),('explicit',EXPLICIT),('pinned',PIN)]:
  trial(name,'set_regulator_tap',REG,cmd=c)
 report=sink.reconcile(ids)
 print({k:report.get(k) for k in ('verified','total','on_ledger','unexplained')})
 with open('audit-fields.csv','w') as f:
  w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
 audit.reset_sinks()

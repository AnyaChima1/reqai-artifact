"""Public action graph and isolated recording binding. Read back audit and decision records."""
from agents.core.test_reqai import _site,RELEASE,EXPLICIT,PIN,REG
from agents.core.manifest import load_manifest,set_active_manifest
from agents.core import audit,ledger,reqai
from agents import graph
import json,csv
set_active_manifest(load_manifest('reqai-substation'))
with _site(n=4,edit=lambda t:t.replace('postgres = true','postgres = false')) as s:
 assert not s.m.get('audit.postgres')
 from agents.core.test_policy_integrity import _watched
 from agents.core import policy_hub
 from agents.core.governance import stamp_policy,opa_session,compute_policy_version
 from agents.core.test_reqai import REQAI_POLICY
 from agents.core.audit import new_decision_id
 def reflex(item):
  item['decision_id']=new_decision_id()
  state=graph.check_policy(item)
  if state['policy_verdict']=='allow':state=graph.act(state)
  return graph.log_to_ledger(state)
 sink=audit.audit_sink(s.m)
 rows=[];ids=[]
 def trial(label,action='isolate_node',node='bus-634',conf=.95,cmd=None,approve=False):
  item=dict(telemetry={'node_id':node,'session_elapsed_s':float(10000+len(rows)*2000)},proposed_action=action,anomaly_score=conf,detection={'detector_id':'zscore','calibration_hash':s.m.calibration_hash})
  if cmd:item['proposed_command']=cmd
  if approve:item['approval']=dict(incident_id='sample',approval_token=s.h.approvals.issue('sample',node,ttl_s=3600.))
  res=reflex(item)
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
 report=sink.reconcile(ids)
 print({k:report.get(k) for k in ('verified','total','on_ledger','unexplained')})
 with open('reflex-fields.csv','w') as f:
  w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
 audit.reset_sinks()
 new=stamp_policy(REQAI_POLICY.read_text()+'\n# test local unregistered state\n')
 with opa_session(s.m,'write') as w:policy_hub.install_into_opa(s.st.site_opa,new,session=w)
 _watched(s.h,5)
 s.h.dispatch.accepted.refresh_once()
 s.h.signer.governance.accepted.refresh_once()
 r=s.auth('bus-634','isolate_node',.95)
 print('unregistered signer',r['decision'].get('verdict'),r['decision'].get('reason'),bool(r['envelope']))
 assert r['envelope'] is None
 out=s.dispatch(*s.forged('isolate_node','bus-634',None,policy_version=compute_policy_version(new)))
 print('unregistered dispatch',out.get('ok'),out.get('reason'),out.get('detail'))
 assert not out['ok']

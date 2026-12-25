"""Local release test fixtures only. Recording binding, disposable site and policy registry."""
from agents.core.test_reqai import _site,REQAI_POLICY
from agents.core.test_policy_integrity import _watched
from agents.core.governance import stamp_policy,opa_session
from agents.core import policy_hub
from agents.core.manifest import load_manifest,set_active_manifest
set_active_manifest(load_manifest("reqai-substation"))
with _site(n=4) as s:
 def send(label,pair):
  count=len(s.applied())
  d=s.dispatch(*pair)
  print(label,d.get('ok'),d.get('reason'),d.get('detail'),len(s.applied())-count,flush=True)
  return d
 def proposal():
  r=s.auth('bus-634','isolate_node',.95)
  assert r['envelope'],r['decision']
  return r['envelope'],r['signature']
 for node,action in [('unlisted-test-asset','isolate_node'),('bus-634','open_breaker')]:
  r=s.auth(node,action,.95)
  print('signer',node,action,r['decision']['verdict'],r['decision'].get('reason'),bool(r['envelope']),flush=True)
  assert not r['envelope']
 for tag,node,action in [('AR02','bus-634','open_breaker'),('AR01','unlisted-test-asset','isolate_node'),('control','bus-634','isolate_node')]:
  send(tag,s.forged(action,node,None))
 assert send('AR16 original',proposal())['ok']
 pending=proposal()
 auth=policy_hub.local_policy_authority(s.m)
 rpc=policy_hub.policy_ledger_rpc(s.m)
 original=REQAI_POLICY.read_text()
 new=stamp_policy(original+'\n# test version for local lifecycle check\n')
 b=auth.sign_bundle(new)
 assert b['version']!=pending[0]['policy_version']
 auth.register(rpc,b)
 with opa_session(s.m,'write') as w:
  policy_hub.install_into_opa(s.st.site_opa,new,session=w)
 _watched(s.h,5)
 def refresh():
  s.h.dispatch.accepted.refresh_once()
  s.h.signer.governance.accepted.refresh_once()
 refresh()
 assert not send('AR16 prior version after change',pending)['ok']
 current=proposal()
 assert current[0]['policy_version']==b['version']
 assert send('AR16 current registered',current)['ok']
 pending=proposal()
 auth.revoke(rpc,b['version'],reason='test')
 refresh()
 assert not send('AR16 revoked after refresh',pending)['ok']
 print('lifecycle complete')

from agents.core.test_reqai import _site, RELEASE
from agents.evaluation.e3_governance import reqai_grid, outage
from agents.core.manifest import load_manifest,set_active_manifest
set_active_manifest(load_manifest("reqai-substation"))
with _site(n=4) as site:
    def check(node,conf,expected,t,action="isolate_node",cmd=None):
        site.t=t-1000
        r=site.auth(node,action,conf,command=cmd)
        v=r['decision']['verdict']
        assert v==expected,(v,expected)
        assert bool(r['envelope'])==(v=='allow')
        executed=r['envelope'] is not None and site.dispatch(r['envelope'],r['signature'])['ok']
        assert executed==(v=='allow')
        print(node,conf,t,action,v,executed,flush=True)
    check('bus-634',.95,'allow',10000)
    check('regulator-reg1',.95,'escalate',10001)
    check('bus-634',.99,'escalate',10899.999)
    check('bus-634',.99,'allow',10900)
    check('load-671',1,'deny',11000,'set_regulator_tap',RELEASE)
    for f in (reqai_grid,outage):
        result=f(site.m)
        print(f.__name__,result,flush=True)
        assert result["pass"]

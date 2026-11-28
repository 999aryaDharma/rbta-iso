import sys, pickle
sys.path.insert(0, "/home/claude/work/repo"); sys.path.insert(0, "/home/claude/work/exp")
from src.contracts.raw_alert import CanonicalRawAlert
F=("wazuh_alert_id","timestamp","agent_id","agent_name","rule_group_primary","rule_level","rule_id","mitre_tactics","srcip","agent_criticality")
def dump(alerts, path): pickle.dump([tuple(getattr(a,f) for f in F) for a in alerts], open(path,"wb"))
def load(path): return [CanonicalRawAlert(**dict(zip(F,t)), metadata={}) for t in pickle.load(open(path,"rb"))]

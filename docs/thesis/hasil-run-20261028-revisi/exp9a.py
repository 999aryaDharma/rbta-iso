import pickle, pandas as pd, json
from common import *
A=load("test.pkl")+load("ref.pkl")
from collections import defaultdict
ex={}
for a in A:
    if a.rule_id not in ex: ex[a.rule_id]=(a.rule_level,a.rule_group_primary,a.mitre_tactics)
for r in ["5760","5763","5715","5402","5503","2502","5712","5710","31104","31164","31153","100103","31103","554","550","500554","5401","5403","40111","31151","92657","533"]:
    print(r,ex.get(r))
s=pd.read_csv("/home/claude/work/thesis_run/hasil-run-20261001/meta_alerts_scored.csv")
print(s.columns.tolist()[:40])

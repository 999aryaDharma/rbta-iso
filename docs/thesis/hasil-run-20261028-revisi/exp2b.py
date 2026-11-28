import json, random
from datetime import timedelta
from common import *
from src.runners.batch_runner import BatchResearchRunner
A=load("test.pkl"); n=len(A); DT=timedelta(minutes=10)
def run(seq,cap): return BatchResearchRunner(DT,adaptive=True,reorder_capacity=cap).run(seq).meta_alerts
base=run(A,50); bset={frozenset(m.wazuh_alert_ids) for m in base}
res=[]
for p in (0.01,0.05,0.10):
  for D in (1,60,600):
    rng=random.Random(42); arr=[]
    for i,a in enumerate(A):
        d=rng.uniform(0,D) if rng.random()<p else 0.0
        arr.append((a.timestamp.timestamp()+d,i))
    arr.sort(); seq=[A[i] for _,i in arr]
    disordered=sum(1 for k in range(1,len(seq)) if seq[k].timestamp<max(seq[k-1].timestamp,seq[k].timestamp) and seq[k].timestamp<seq[k-1].timestamp)
    for cap in (50,500):
        M=run(seq,cap); tot=sum(m.alert_count for m in M)
        ids=[i for m in M for i in m.wazuh_alert_ids]
        same=sum(1 for m in M if frozenset(m.wazuh_alert_ids) in bset)
        r={"p":p,"D_s":D,"cap":cap,"disordered_pairs":disordered,"alerts_out":tot,"unique_ids":len(set(ids)),"lost":n-len(set(ids)),
           "meta":len(M),"arr":round(100*(1-len(M)/n),2),"meta_exact_match_pct":round(100*same/len(base),2)}
        res.append(r); print(r,flush=True)
json.dump({"n":n,"baseline_meta":len(base),"runs":res},open("exp2b_jitter.json","w"),indent=1)

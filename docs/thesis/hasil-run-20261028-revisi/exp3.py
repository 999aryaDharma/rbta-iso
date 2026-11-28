import json, numpy as np, time
from datetime import timedelta
from common import *
from src.rbta.engine import RBTAEngine
from src.rbta.reorder_buffer import LosslessReorderBuffer
from src.runners.batch_runner import BatchResearchRunner
from src.model.registry import ModelRegistry
from src.model.scoring_pipeline import ScoringPipeline
P=ScoringPipeline(ModelRegistry(base_dir="/home/claude/work/thesis_run/hasil-run-20261001").load_bundle("/home/claude/work/thesis_run/hasil-run-20261001/model"))
A=load("test.pkl"); DT=timedelta(minutes=10)
def stream(flush):
    buf=LosslessReorderBuffer(capacity=50); eng=RBTAEngine(base_delta_t=DT,adaptive=True); em=[]
    last=None
    for a in A:
        for r in buf.push(a):
            for m in eng.process(r): em.append((m,r.timestamp))
            if flush:
                for m in eng.flush_idle(r.timestamp): em.append((m,r.timestamp))
            last=r.timestamp
    for r in buf.drain():
        for m in eng.process(r): em.append((m,r.timestamp))
        last=r.timestamp
    for m in eng.drain(): em.append((m,None))
    return em
t=time.time(); E1=stream(True); t1=time.time()-t
E0=stream(False)
base=BatchResearchRunner(DT,adaptive=True).run(A).meta_alerts
bset={frozenset(m.wazuh_alert_ids) for m in base}
def stats(E,label):
    lat=np.array([(et-m.end_time).total_seconds() for m,et in E if et is not None])
    span=np.array([(et-m.start_time).total_seconds() for m,et in E if et is not None])
    same=sum(1 for m,_ in E if frozenset(m.wazuh_alert_ids) in bset)
    d={"label":label,"meta":len(E),"exact_match_pct":round(100*same/len(base),2),"drained_at_end":sum(1 for _,et in E if et is None),
       "lat_after_last_member_s":{"p50":float(np.median(lat)),"p90":float(np.percentile(lat,90)),"p99":float(np.percentile(lat,99)),"max":float(lat.max())},
       "lat_after_first_member_s":{"p50":float(np.median(span)),"p90":float(np.percentile(span,90)),"p99":float(np.percentile(span,99)),"max":float(span.max())}}
    # escalated
    sdf,_=P.score_meta_alerts([m for m,_ in E]); esc=set(sdf.loc[sdf.escalate,"meta_id"])
    el=[(et-m.end_time).total_seconds() for m,et in E if et is not None and m.meta_id in esc]
    d["escalated"]=len(esc); d["escalated_lat_after_last_s"]={"p50":float(np.median(el)),"max":float(max(el))} if el else None
    print(d,flush=True); return d
out={"with_flush_idle":stats(E1,"flush_idle"),"without_flush":stats(E0,"no_flush"),"flush_runtime_s":round(t1,1)}
json.dump(out,open("exp3_latency.json","w"),indent=1)

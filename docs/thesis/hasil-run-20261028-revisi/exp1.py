import json, time
from datetime import timedelta
from common import *
from src.runners.batch_runner import BatchResearchRunner
from src.evaluation.contextual_fixed_baseline import run_contextual_fixed_window_baseline
from src.model.registry import ModelRegistry
from src.model.scoring_pipeline import ScoringPipeline
B=ModelRegistry(base_dir="/home/claude/work/thesis_run/hasil-run-20261001").load_bundle("/home/claude/work/thesis_run/hasil-run-20261001/model")
P=ScoringPipeline(B)
out={}
for name in ["test","new"]:
    A=load(f"{name}.pkl"); n=len(A); res={}
    for lab,dt,ad in [("rbta_adaptive_10",10,True),("session_static_10",10,False),("session_static_5",5,False),("session_static_15",15,False)]:
        t=time.time(); r=BatchResearchRunner(timedelta(minutes=dt),adaptive=ad).run(A)
        m=len(r.meta_alerts); res[lab]={"meta":m,"arr":round(100*(1-m/n),2),"sec":round(time.time()-t,1)}
        if lab in("rbta_adaptive_10","session_static_10"):
            sdf,_=P.score_meta_alerts(r.meta_alerts)
            res[lab]["escalate"]=int(sdf["escalate"].sum()); res[lab]["decisions"]=sdf["decision"].value_counts().to_dict()
        print(name,lab,res[lab],flush=True)
    for dt in (5,10):
        r=run_contextual_fixed_window_baseline(A,timedelta(minutes=dt)); m=r.meta_alert_count if hasattr(r,"meta_alert_count") else len(r.meta_alerts)
        res[f"ctx_tumbling_{dt}"]={"meta":m,"arr":round(100*(1-m/n),2)}; print(name,dt,res[f"ctx_tumbling_{dt}"],flush=True)
    out[name]=res
json.dump(out,open("exp1_ablation.json","w"),indent=1)

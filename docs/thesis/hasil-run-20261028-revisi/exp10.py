import json, random, numpy as np, pickle, pandas as pd
from datetime import timedelta
from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import IsolationForest
from common import *
from src.runners.batch_runner import BatchResearchRunner
from src.features.extractor import FEATURE_COLUMNS, SevenFeatureExtractor
from src.model.threshold import compute_tukey_threshold
from src.model.decision import evaluate_decision
from src.model.registry import ModelRegistry
from src.model.scoring_pipeline import ScoringPipeline
P=ScoringPipeline(ModelRegistry(base_dir="/home/claude/work/thesis_run/hasil-run-20261001").load_bundle("/home/claude/work/thesis_run/hasil-run-20261001/model"))
T=load("test.pkl"); R=load("ref.pkl")
ex={}
for a in R+T:
    ex.setdefault(a.rule_id,(a.rule_level,a.rule_group_primary,a.mitre_tactics))
agents=sorted({(a.agent_id,a.agent_name,a.agent_criticality) for a in T})
SC={"S1_ssh_compromise":[("5760",10),("5763",1),("5712",1),("5715",1),("5402",1)],
    "S2_web_attack":[("31104",5),("31164",3),("31153",2),("100103",1)],
    "S3_webshell_fim":[("500554",1),("550",1),("554",1)],
    "S4_bruteforce_only":[("5760",6),("2502",1)]}
rng=random.Random(7); t0=T[0].timestamp; span=(T[-1].timestamp-t0).total_seconds()
inj=[]; truth={}
for s,steps in SC.items():
    for k in range(25):
        ag=rng.choice(agents); start=t0+timedelta(seconds=rng.uniform(600,span-600)); off=0.0; iid=f"{s}#{k}"
        for rid,cnt in steps:
            lvl,grp,tac=ex[rid]
            for c in range(cnt):
                off+=rng.uniform(2,15); aid=f"syn_{s}_{k}_{len(inj)}"
                inj.append(CanonicalRawAlert(wazuh_alert_id=aid,timestamp=start+timedelta(seconds=off),agent_id=ag[0],agent_name=ag[1],rule_group_primary=grp,rule_level=lvl,rule_id=rid,mitre_tactics=tac,srcip=None,agent_criticality=ag[2],metadata={}))
                truth[aid]=iid
S=sorted(T+inj,key=lambda a:(a.timestamp,a.wazuh_alert_id))
metas=BatchResearchRunner(timedelta(minutes=10),adaptive=True).run(S).meta_alerts
sdf,_=P.score_meta_alerts(metas); dec=dict(zip(sdf.meta_id,sdf.decision)); escd=dict(zip(sdf.meta_id,sdf.escalate))
# consensus 50 seeds
D=pickle.load(open("feat_dfs.pkl","rb")); C=list(FEATURE_COLUMNS)
sc=RobustScaler().fit(D["ref"][C]); Xr=sc.transform(D["ref"][C]); Xc=sc.transform(D["cal"][C])
F=SevenFeatureExtractor.extract_features_df(metas); X=sc.transform(F[C]); ac=[m.alert_count for m in metas]
votes=np.zeros(len(metas))
for sd in range(50):
    m=IsolationForest(n_estimators=200,random_state=sd,n_jobs=-1).fit(Xr); rc=-m.score_samples(Xc); lo,hi=rc.min(),rc.max()
    th=compute_tukey_threshold(list((rc-lo)/(hi-lo))).threshold; s=(-m.score_samples(X)-lo)/(hi-lo)
    votes+=np.array([evaluate_decision(float(a),th,int(b),int(c),int(e))[2] for a,b,c,e in zip(s,F.max_severity,ac,F.mitre_tactic_count)])
cons={m.meta_id:votes[i]/50>=0.5 for i,m in enumerate(metas)}
G={m.meta_id:(m.critical_mitre_present and m.max_severity>=10) for m in metas}
inst={}
for m in metas:
    for aid in m.wazuh_alert_ids:
        if aid in truth:
            d=inst.setdefault(truth[aid],{"esc42":False,"cons":False,"decs":set(),"sev10":False,"mixed_with_real":False})
            d["esc42"]|=bool(escd[m.meta_id]); d["cons"]|=bool(cons[m.meta_id]); d.setdefault("g42",False); d.setdefault("gcons",False); d["g42"]|=bool(escd[m.meta_id] or G[m.meta_id]); d["gcons"]|=bool(cons[m.meta_id] or G[m.meta_id]); d["decs"].add(dec[m.meta_id]); d["sev10"]|=m.max_severity>=10
            if any(not x.startswith("syn_") for x in m.wazuh_alert_ids): d["mixed_with_real"]=True
G={m.meta_id:(m.critical_mitre_present and m.max_severity>=10) for m in metas}
out={}
for s in SC:
    ks=[k for k in inst if k.startswith(s)]
    out[s]={"instances":len(ks),"escalated_seed42":sum(inst[k]["esc42"] for k in ks),"escalated_consensus":sum(inst[k]["cons"] for k in ks),
            "rule_sev_ge10":sum(inst[k]["sev10"] for k in ks),"guard_seed42":sum(inst[k]["g42"] for k in ks),"guard_consensus":sum(inst[k]["gcons"] for k in ks),"merged_with_real_alerts":sum(inst[k]["mixed_with_real"] for k in ks),
            "best_decision_if_not_escalated":pd.Series([sorted(inst[k]["decs"])[0] for k in ks if not inst[k]["esc42"]]).value_counts().to_dict()}
# cost of simple rule on clean test
clean=pd.read_csv("/home/claude/work/thesis_run/hasil-run-20261001/meta_alerts_scored.csv")
out["cost_rule_sev_ge10_on_test"]=int((clean.max_severity>=10).sum()); out["cost_rule_sev_ge12_on_test"]=int((clean.max_severity>=12).sum())
out["escalate_total_with_injection_seed42"]=int(sdf.escalate.sum()); out["escalate_total_consensus"]=int(sum(cons.values())); out["escalate_total_guard_seed42"]=int(sum(bool(escd[k] or G[k]) for k in G)); out["escalate_total_guard_cons"]=int(sum(bool(cons[k] or G[k]) for k in G))
print(json.dumps(out,indent=1,default=str)); json.dump(out,open("exp10_synthetic_guardrail.json","w"),indent=1,default=str)

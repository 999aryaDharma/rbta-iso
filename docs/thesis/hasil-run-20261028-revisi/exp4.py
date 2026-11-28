import json, numpy as np, pandas as pd, pickle
from datetime import timedelta
from scipy.stats import spearmanr
from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import IsolationForest
from common import *
from src.runners.batch_runner import BatchResearchRunner
from src.features.extractor import SevenFeatureExtractor, FEATURE_COLUMNS
from src.model.threshold import compute_tukey_threshold
from src.model.decision import evaluate_decision
DT=timedelta(minutes=10)
raw={k:load(f"{k}.pkl") for k in ("ref","cal","test")}
rule_mitre={}
for k in raw:
    for a in raw[k]:
        if a.mitre_tactics: rule_mitre[a.rule_id]=True
M={k:BatchResearchRunner(DT,adaptive=True).run(raw[k]).meta_alerts for k in raw}
def df(metas):
    d=SevenFeatureExtractor.extract_features_df(metas).copy()
    d["mitre_rule_count"]=[sum(1 for r in m.rule_id_distribution if rule_mitre.get(r)) for m in metas]
    d["meta_id"]=[m.meta_id for m in metas]; d["alert_count"]=[m.alert_count for m in metas]
    d["agent"]=[m.agent_name for m in metas]; d["group"]=[m.rule_group_primary for m in metas]
    return d
D={k:df(M[k]) for k in M}
pickle.dump(D,open("feat_dfs.pkl","wb"))
def fit_score(cols,seed):
    sc=RobustScaler().fit(D["ref"][cols]); m=IsolationForest(n_estimators=200,contamination="auto",random_state=seed,n_jobs=-1).fit(sc.transform(D["ref"][cols]))
    rc=-m.score_samples(sc.transform(D["cal"][cols])); lo,hi=rc.min(),rc.max()
    th=compute_tukey_threshold(list((rc-lo)/(hi-lo))).threshold
    rt=-m.score_samples(sc.transform(D["test"][cols])); s=(rt-lo)/(hi-lo)
    t=D["test"]; esc=[evaluate_decision(float(si),th,int(ms),int(ac),int(mc))[2] for si,ms,ac,mc in zip(s,t.max_severity,t.alert_count,t.mitre_tactic_count)]
    return s,np.array(esc),th
base_s,base_e,base_th=fit_score(list(FEATURE_COLUMNS),42)
B=set(D["test"].meta_id[base_e]); print("base",len(B),base_th)
def comp(s,e,th,label):
    S=set(D["test"].meta_id[e]); j=len(S&B)/len(S|B) if S|B else 1
    t=D["test"][e]
    r={"label":label,"theta":round(th,4),"escalate":int(e.sum()),"jaccard_vs_base":round(j,3),"overlap":len(S&B),"spearman_vs_base":round(spearmanr(s,base_s).correlation,4),
       "esc_from_crit1":int((t.agent_criticality==1).sum()),"esc_13874":bool(13874 in S),"esc_by_group":t.group.value_counts().to_dict(),"esc_by_agent":t.agent.value_counts().to_dict()}
    print(r,flush=True); return r
out={"base":comp(base_s,base_e,base_th,"base_7f_seed42")}
out["seeds"]=[comp(*fit_score(list(FEATURE_COLUMNS),sd),f"seed{sd}") for sd in range(10)]
c6=[c for c in FEATURE_COLUMNS if c!="agent_criticality"]
out["no_F7"]=comp(*fit_score(c6,42),"no_agent_criticality")
cF2=[("mitre_rule_count" if c=="mitre_tactic_count" else c) for c in FEATURE_COLUMNS]
out["F2_rulecount"]=comp(*fit_score(cF2,42),"F2_replaced_by_mitre_rule_count")
cB=[c for c in cF2 if c!="agent_criticality"]
out["both"]=comp(*fit_score(cB,42),"noF7_and_F2_rulecount")
json.dump(out,open("exp4_if_variants.json","w"),indent=1,default=str)

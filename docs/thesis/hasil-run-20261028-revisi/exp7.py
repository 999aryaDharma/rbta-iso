import json, numpy as np, pickle
from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import IsolationForest
from common import *
from src.features.extractor import FEATURE_COLUMNS
from src.model.threshold import compute_tukey_threshold
from src.model.decision import evaluate_decision
D=pickle.load(open("feat_dfs.pkl","rb")); C=list(FEATURE_COLUMNS)
sc=RobustScaler().fit(D["ref"][C]); Xr=sc.transform(D["ref"][C]); Xc=sc.transform(D["cal"][C]); Xt=sc.transform(D["test"][C])
T=D["test"]; ids=T.meta_id.values
def esc(s,th,d): return np.array([evaluate_decision(float(a),th,int(b),int(c),int(e))[2] for a,b,c,e in zip(s,d.max_severity,d.alert_count,d.mitre_tactic_count)])
votes={}
for sd in range(50):
    m=IsolationForest(n_estimators=200,contamination="auto",random_state=sd,n_jobs=-1).fit(Xr)
    rc=-m.score_samples(Xc); lo,hi=rc.min(),rc.max(); th=compute_tukey_threshold(list((rc-lo)/(hi-lo))).threshold
    votes[sd]=esc((-m.score_samples(Xt)-lo)/(hi-lo),th,T)
V=np.array([votes[s] for s in range(50)])
freq=V.mean(0)
base=set(pd.read_csv("/home/claude/work/thesis_run/hasil-run-20261001/meta_alerts_scored.csv").query("escalate==True").meta_id) if False else None
import pandas as pd
sc_csv=pd.read_csv("/home/claude/work/thesis_run/hasil-run-20261001/meta_alerts_scored.csv")
B=set(sc_csv.loc[sc_csv.escalate.astype(str).str.lower()=="true","meta_id"])
out={"n_seeds":50,"escalate_count_per_seed":V.sum(1).tolist(),"freq_hist":{f">={k/10:.1f}":int((freq>=k/10).sum()) for k in range(1,11)}}
# consensus stability across disjoint batches of 10 seeds
for thr in (0.5,0.6,0.7):
    sets=[set(ids[V[i*10:(i+1)*10].mean(0)>=thr]) for i in range(5)]
    js=[len(a&b)/len(a|b) if a|b else 1 for i,a in enumerate(sets) for b in sets[i+1:]]
    out[f"consensus_{thr}"]={"sizes":[len(s) for s in sets],"jaccard_mean":round(float(np.mean(js)),3),"jaccard_min":round(float(np.min(js)),3),"overlap_with_base22":[len(s&B) for s in sets]}
full=set(ids[freq>=0.5]); out["consensus50_all50seeds"]={"size":len(full),"in_base":len(full&B),"base_not_in":sorted(int(x) for x in B-full),"new_not_in_base":sorted(int(x) for x in full-B)}
out["base22_escalation_freq"]={int(i):round(float(freq[list(ids).index(i)]),2) for i in sorted(B)}
print(json.dumps(out,indent=1)); json.dump(out,open("exp7_consensus.json","w"),indent=1)
pickle.dump({"ids":ids,"V":V},open("votes.pkl","wb"))

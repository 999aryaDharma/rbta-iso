import json, numpy as np, pickle
from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import IsolationForest
from common import *
from src.features.extractor import FEATURE_COLUMNS
from src.model.threshold import compute_tukey_threshold
from src.model.decision import evaluate_decision
D=pickle.load(open("feat_dfs.pkl","rb")); C=list(FEATURE_COLUMNS)
sc=RobustScaler().fit(D["ref"][C]); Xr=sc.transform(D["ref"][C]); Xc=sc.transform(D["cal"][C]); Xt=sc.transform(D["test"][C])
def esc(s,th,d): return np.array([evaluate_decision(float(a),th,int(b),int(c),int(e))[2] for a,b,c,e in zip(s,d.max_severity,d.alert_count,d.mitre_tactic_count)])
res=[]
for T in (200,1000,2000):
  for ms in (256,1024):
    ths=[];ce=[];te=[];sets=[]
    for sd in range(10):
        m=IsolationForest(n_estimators=T,max_samples=ms,contamination="auto",random_state=sd,n_jobs=-1).fit(Xr)
        rc=-m.score_samples(Xc); lo,hi=rc.min(),rc.max(); cs=(rc-lo)/(hi-lo); th=compute_tukey_threshold(list(cs)).threshold
        ths.append(th); ce.append(int(esc(cs,th,D["cal"]).sum()))
        st=(-m.score_samples(Xt)-lo)/(hi-lo); e=esc(st,th,D["test"]); te.append(int(e.sum())); sets.append(set(D["test"].meta_id[e]))
    js=[len(a&b)/len(a|b) if a|b else 1 for i,a in enumerate(sets) for b in sets[i+1:]]
    r={"trees":T,"max_samples":ms,"theta_mean":round(float(np.mean(ths)),4),"theta_sd":round(float(np.std(ths)),4),"cal_escalate":ce,"test_escalate":te,"test_jaccard_mean":round(float(np.mean(js)),3)}
    res.append(r); print(r,flush=True)
json.dump(res,open("exp5_stability_grid.json","w"),indent=1)

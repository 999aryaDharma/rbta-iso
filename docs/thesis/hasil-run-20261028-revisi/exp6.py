import json, numpy as np, pickle
from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import IsolationForest
from common import *
from src.features.extractor import FEATURE_COLUMNS
from src.model.decision import evaluate_decision
D=pickle.load(open("feat_dfs.pkl","rb")); C=list(FEATURE_COLUMNS)
sc=RobustScaler().fit(D["ref"][C]); Xr=sc.transform(D["ref"][C])
cal_u=D["cal"][C].round(9).drop_duplicates(); Xcu=sc.transform(cal_u); Xc=sc.transform(D["cal"][C]); Xt=sc.transform(D["test"][C])
def esc(s,th,d): return np.array([evaluate_decision(float(a),th,int(b),int(c),int(e))[2] for a,b,c,e in zip(s,d.max_severity,d.alert_count,d.mitre_tactic_count)])
res=[]
for T in (200,1000):
  ths=[];te=[];sets=[];ce=[]
  for sd in list(range(10))+[42]:
    m=IsolationForest(n_estimators=T,contamination="auto",random_state=sd,n_jobs=-1).fit(Xr)
    rc=-m.score_samples(Xc); lo,hi=rc.min(),rc.max()
    cu=(-m.score_samples(Xcu)-lo)/(hi-lo); q1,q3=np.percentile(cu,[25,75]); th=q3+1.5*(q3-q1)
    cs=(rc-lo)/(hi-lo); ce.append(int(esc(cs,th,D["cal"]).sum()))
    st=(-m.score_samples(Xt)-lo)/(hi-lo); e=esc(st,th,D["test"]); te.append(int(e.sum())); sets.append(set(D["test"].meta_id[e])); ths.append(th)
  js=[len(a&b)/len(a|b) if a|b else 1 for i,a in enumerate(sets) for b in sets[i+1:]]
  r={"trees":T,"theta":[round(x,3) for x in ths],"theta_sd":round(float(np.std(ths)),4),"cal_esc":ce,"test_esc":te,"jaccard_mean":round(float(np.mean(js)),3),"jaccard_min":round(float(np.min(js)),3)}
  res.append(r); print(r,flush=True)
json.dump(res,open("exp6_unique_tukey.json","w"),indent=1)

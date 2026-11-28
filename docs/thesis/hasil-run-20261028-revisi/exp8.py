import json, numpy as np, pickle, pandas as pd
from datetime import timedelta
from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import IsolationForest
from common import *
from src.features.extractor import FEATURE_COLUMNS, SevenFeatureExtractor
from src.model.threshold import compute_tukey_threshold
from src.model.decision import evaluate_decision
from src.runners.batch_runner import BatchResearchRunner
D=pickle.load(open("feat_dfs.pkl","rb")); C=list(FEATURE_COLUMNS)
newm=BatchResearchRunner(timedelta(minutes=10),adaptive=True).run(load("new.pkl")).meta_alerts
N=SevenFeatureExtractor.extract_features_df(newm).copy(); N["meta_id"]=[m.meta_id for m in newm]; N["alert_count"]=[m.alert_count for m in newm]; N["agent"]=[m.agent_name for m in newm]
pickle.dump(N,open("feat_new.pkl","wb"))
sc=RobustScaler().fit(D["ref"][C]); Xr=sc.transform(D["ref"][C]); Xc=sc.transform(D["cal"][C]); Xt=sc.transform(D["test"][C]); Xn=sc.transform(N[C])
def esc(s,th,d): return np.array([evaluate_decision(float(a),th,int(b),int(c),int(e))[2] for a,b,c,e in zip(s,d.max_severity,d.alert_count,d.mitre_tactic_count)])
VT=[];VN=[];TH=[]
for sd in range(100):
    m=IsolationForest(n_estimators=200,contamination="auto",random_state=sd,n_jobs=-1).fit(Xr)
    rc=-m.score_samples(Xc); lo,hi=rc.min(),rc.max(); th=compute_tukey_threshold(list((rc-lo)/(hi-lo))).threshold; TH.append(th)
    VT.append(esc((-m.score_samples(Xt)-lo)/(hi-lo),th,D["test"])); VN.append(esc((-m.score_samples(Xn)-lo)/(hi-lo),th,N))
VT=np.array(VT); VN=np.array(VN); pickle.dump({"VT":VT,"VN":VN,"TH":TH},open("votes100.pkl","wb"))
it=D["test"].meta_id.values; inn=N.meta_id.values
def cons(V,ids,a,b,thr=0.5): return set(ids[V[a:b].mean(0)>=thr])
out={}
for lab,V,ids in (("test",VT,it),("new",VN,inn)):
    A=cons(V,ids,0,50); B=cons(V,ids,50,100); Al=cons(V,ids,0,100)
    out[lab]={"per_seed_escalate_min_med_max":[int(V.sum(1).min()),int(np.median(V.sum(1))),int(V.sum(1).max())],
      "cons50_seeds0_49":len(A),"cons50_seeds50_99":len(B),"jaccard_A_B":round(len(A&B)/len(A|B),3) if A|B else 1,"cons50_all100":len(Al)}
    if lab=="new":
        sub=N[N.meta_id.isin(Al)]; out[lab]["cons_by_agent"]=sub.agent.value_counts().to_dict(); out[lab]["cons_pct"]=round(100*len(Al)/len(N),2)
    else:
        out[lab]["cons_ids"]=sorted(int(x) for x in Al)
out["theta_quantiles"]=[round(float(x),4) for x in np.percentile(TH,[0,25,50,75,100])]
print(json.dumps(out,indent=1)); json.dump(out,open("exp8_consensus100.json","w"),indent=1)

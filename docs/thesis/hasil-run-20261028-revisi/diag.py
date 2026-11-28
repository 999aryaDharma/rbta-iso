import numpy as np, pickle
from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import IsolationForest
from common import *
from src.features.extractor import FEATURE_COLUMNS
D=pickle.load(open("feat_dfs.pkl","rb")); C=list(FEATURE_COLUMNS)
for k in D: print(k,len(D[k]),"distinct vectors",len(D[k][C].round(6).drop_duplicates()))
sc=RobustScaler().fit(D["ref"][C]); Xr=sc.transform(D["ref"][C]); Xc=sc.transform(D["cal"][C])
for sd in (0,2,42):
    m=IsolationForest(n_estimators=200,random_state=sd,n_jobs=-1).fit(Xr); rc=-m.score_samples(Xc); lo,hi=rc.min(),rc.max(); cs=(rc-lo)/(hi-lo)
    q1,q3=np.percentile(cs,[25,75]); th=q3+1.5*(q3-q1)
    vals,cnt=np.unique(np.round(cs,6),return_counts=True); top=np.argsort(-cnt)[:5]
    print(sd,"lo hi",round(lo,4),round(hi,4),"q1 q3 th",round(q1,4),round(q3,4),round(th,4),"share at q3 value",round(np.mean(np.isclose(cs,q3,atol=1e-6)),3),"top tie blocks",[(round(vals[i],3),int(cnt[i])) for i in top])

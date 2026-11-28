import json, numpy as np
from common import *
res={}
for name,files in [("old",["ref.pkl","cal.pkl","test.pkl"]),("new",["new.pkl"])]:
    rows=[]
    for f in files:
        for t in pickle.load(open(f,"rb")):
            i=t[0]; 
            try: ep,off=i.split("."); key=(int(ep),int(off))
            except: key=None
            rows.append((key,t[1].timestamp(),t[2]))
    rows=[r for r in rows if r[0] is not None]
    rows.sort(key=lambda r:r[0])
    ts=np.array([r[1] for r in rows]); ep=np.array([r[0][0] for r in rows],float)
    # lateness vs running max of event time, in arrival(id) order, global and per agent
    runmax=np.maximum.accumulate(ts); late=runmax-ts
    out={"n":len(rows),"late_global_n":int((late>0).sum()),"late_global_pct":round(100*(late>0).mean(),3),
         "late_p50_s":float(np.median(late[late>0])) if (late>0).any() else 0,"late_p99_s":float(np.percentile(late[late>0],99)) if (late>0).any() else 0,"late_max_s":float(late.max()),
         "late_gt_1s":int((late>1).sum()),"late_gt_60s":int((late>60).sum()),"late_gt_600s":int((late>600).sum()),
         "id_epoch_minus_ts_median":float(np.median(ep-ts)),"id_epoch_minus_ts_p99":float(np.percentile(ep-ts,99))}
    # per agent
    from collections import defaultdict
    mx=defaultdict(lambda:-1e18); pl=[]
    for (k,t,a) in rows:
        pl.append(max(0,mx[a]-t)); mx[a]=max(mx[a],t)
    pl=np.array(pl); out.update({"late_agent_n":int((pl>0).sum()),"late_agent_pct":round(100*(pl>0).mean(),3),"late_agent_gt_1s":int((pl>1).sum()),"late_agent_gt_60s":int((pl>60).sum()),"late_agent_max_s":float(pl.max())})
    res[name]=out; print(name,out,flush=True)
json.dump(res,open("exp2a_natural_disorder.json","w"),indent=1)

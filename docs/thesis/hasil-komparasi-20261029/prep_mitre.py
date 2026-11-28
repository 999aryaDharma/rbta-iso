import gzip, json, pickle, pandas as pd
from pathlib import Path
m={}
df=pd.read_csv("/mnt/user-data/uploads/rbta + iso/.test-tmp/claude/old.csv.gz",usecols=["wazuh_alert_id","mitre_id"],dtype=str,keep_default_na=False)
for i,t in zip(df.wazuh_alert_id,df.mitre_id):
    if t:
        try: v=json.loads(t)
        except Exception: v=[x.strip() for x in t.strip("[]").replace('"','').split(",") if x.strip()]
        if isinstance(v,str): v=[v]
        if v: m[i]=v[0]
print("old",len(m),flush=True)
for p in sorted(Path("/home/claude/work/data/indexer-export").glob("*.jsonl.gz")):
    with gzip.open(p,"rt") as f:
        for line in f:
            if '"mitre"' not in line: continue
            e=json.loads(line); v=e.get("rule",{}).get("mitre",{}).get("id")
            if v: m[str(e["id"])]=v[0] if isinstance(v,list) else v
print("all",len(m)); pickle.dump(m,open("mitre_id.pkl","wb"))

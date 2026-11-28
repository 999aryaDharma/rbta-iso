import time
from common import *
from loaders import load_old_csv, load_new_jsonl
t=time.time()
alerts, prov = load_old_csv("/mnt/user-data/uploads/rbta + iso/.test-tmp/claude/old.csv.gz")
n=len(alerts); r=int(n*0.6); c=r+int(n*0.2)
dump(alerts[:r],"ref.pkl"); dump(alerts[r:c],"cal.pkl"); dump(alerts[c:],"test.pkl")
print("old", n, time.time()-t, flush=True)
new, p2 = load_new_jsonl("/home/claude/work/data/indexer-export")
dump(new,"new.pkl"); print("new", p2["valid"], p2["file_count"], time.time()-t, flush=True)

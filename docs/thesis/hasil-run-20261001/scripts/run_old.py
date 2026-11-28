"""Main research run on the OLD corpus (May 2025 - Apr 2026) using the repo orchestrator."""
import json, sys, time
from pathlib import Path
sys.path.insert(0, "/home/claude/work")
from thesis_run.loaders import load_old_csv
from src.research.orchestrator import run_canonical_research_pipeline

GIT = "16ab5741233ff76e5d980f142971fea68e783c12"
OUT = Path("/home/claude/work/thesis_run/out")
OUT.mkdir(parents=True, exist_ok=True)

t = time.time()
alerts, prov = load_old_csv("/mnt/user-data/uploads/rbta + iso/.test-tmp/claude/old.csv.gz")
prov["load_seconds"] = round(time.time() - t, 1)
print("loaded", json.dumps(prov, indent=1), flush=True)
json.dump(prov, open(OUT / "old_corpus_provenance.json", "w"), indent=2)

summary = run_canonical_research_pipeline(
    raw_alerts=alerts, output_base_dir=OUT, model_version="rbta-if-thesis-v1",
    delta_t_mode="auto", random_seed=42, git_commit=GIT, training_run_id="old_main",
)
print("DONE", flush=True)

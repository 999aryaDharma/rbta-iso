"""External temporal validation on the NEW corpus (Apr - Aug 2026).

Frozen model from the old-corpus run is loaded from its registry directory and
applied WITHOUT refit, recalibration, or threshold recomputation.
"""
import json, sys, time
from collections import Counter
from datetime import timedelta
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import ks_2samp

sys.path.insert(0, "/home/claude/work")
from thesis_run.loaders import load_new_jsonl
from src.runners.batch_runner import BatchResearchRunner
from src.evaluation.fixed_window_baseline import run_fixed_window_baseline
from src.evaluation.contextual_fixed_baseline import run_contextual_fixed_window_baseline
from src.evaluation.context_quality import compute_context_quality
from src.evaluation.metrics import compute_arr
from src.evaluation.structural_silhouette import run_structural_silhouette_evaluation
from src.features.extractor import FEATURE_COLUMNS
from src.model.registry import ModelRegistry
from src.model.scoring_pipeline import ScoringPipeline

OUT = Path("/home/claude/work/thesis_run/out")
RUN = OUT / "old_main"
dt_min = json.load(open(RUN / "phase_a_results.json"))["selected_delta_t_minutes"]
mv = "rbta-if-thesis-v1"

bundle = ModelRegistry(base_dir=RUN / "models", explicit_version=mv).load_bundle(mv)

t = time.time()
alerts, prov = load_new_jsonl("/mnt/user-data/uploads/indexer-export")
prov.pop("files_detail", None)
prov["load_seconds"] = round(time.time() - t, 1)
json.dump(prov, open(OUT / "new_corpus_provenance.json", "w"), indent=2)
print("loaded new", prov["valid"], "rejected", prov["rejected"], "dups", prov["duplicates_dropped"], flush=True)

# corpus characterization
cdf = pd.DataFrame({
    "ts": [a.timestamp for a in alerts], "agent": [a.agent_name for a in alerts],
    "agent_id": [a.agent_id for a in alerts], "group": [a.rule_group_primary for a in alerts],
    "level": [a.rule_level for a in alerts], "mitre": [len(a.mitre_tactics) > 0 for a in alerts],
})
char = {
    "n": len(cdf), "start": str(cdf.ts.min()), "end": str(cdf.ts.max()),
    "agents": cdf.agent.value_counts().to_dict(), "n_agents": int(cdf.agent.nunique()),
    "n_groups": int(cdf.group.nunique()), "groups": cdf.group.value_counts().to_dict(),
    "mitre_alerts": int(cdf.mitre.sum()),
    "level_dist": {int(k): int(v) for k, v in cdf.level.value_counts().sort_index().items()},
}
daily = cdf.set_index("ts").resample("D").size()
char["daily"] = {"mean": float(daily.mean()), "median": float(daily.median()), "max": int(daily.max()),
                 "max_day": str(daily.idxmax().date()), "days": int(len(daily)), "zero_days": int((daily == 0).sum())}
q1, q3 = daily.quantile(.25), daily.quantile(.75)
char["daily"]["tukey_theta"] = float(q3 + 1.5 * (q3 - q1))
char["daily"]["days_above_theta"] = int((daily > char["daily"]["tukey_theta"]).sum())
json.dump(char, open(OUT / "new_corpus_characteristics.json", "w"), indent=2, default=str)
daily.to_csv(OUT / "new_daily_counts.csv")
print("characterized", flush=True)

# RBTA on full new corpus (same config as final old run)
dur = timedelta(minutes=dt_min)
t = time.time()
res = BatchResearchRunner(base_delta_t=dur, adaptive=True).run(alerts)
rbta_sec = time.time() - t
metas = res.meta_alerts
arr = compute_arr(len(alerts), len(metas))
print("rbta", len(metas), arr, flush=True)

tf = run_fixed_window_baseline(alerts, window_duration=dur)
cf = run_contextual_fixed_window_baseline(alerts, window_duration=dur)
abl = []
for name, m, a in [("time_only_fixed", tf.meta_alerts, tf.arr), ("contextual_fixed", cf.meta_alerts, cf.arr),
                   ("contextual_adaptive", metas, arr)]:
    q = compute_context_quality(m, alerts)
    abl.append({"variant": name, "n_raw": len(alerts), "n_meta": len(m), "arr": a,
                "context_purity_percent": q.context_purity_percent,
                "context_contamination_percent": q.context_contamination_percent})
print("ablation done", flush=True)

pipe = ScoringPipeline(bundle)
df, scored = pipe.score_meta_alerts(metas)
df.to_csv(OUT / "new_meta_alerts_scored.csv", index=False)
thr = bundle.threshold.threshold
dec = df.decision.value_counts().to_dict()
act = df.action.value_counts().to_dict()

# Silhouette: full if feasible, else deterministic uniform subsample (seed 42)
SIL_MAX = 20000
if len(scored) > SIL_MAX:
    rng = np.random.default_rng(42)
    idx = np.sort(rng.choice(len(scored), SIL_MAX, replace=False))
    sil_in = [scored[i] for i in idx]
else:
    sil_in = scored
sil = run_structural_silhouette_evaluation(sil_in, bundle, n_permutations=100, random_seed=42)

# Feature drift: old test meta features vs new meta features
old_df = pd.read_csv(RUN / "meta_alerts_scored.csv")
drift = []
for c in FEATURE_COLUMNS:
    ks = ks_2samp(old_df[c], df[c])
    drift.append({"feature": c, "old_mean": float(old_df[c].mean()), "new_mean": float(df[c].mean()),
                  "old_median": float(old_df[c].median()), "new_median": float(df[c].median()),
                  "ks_stat": float(ks.statistic), "ks_p": float(ks.pvalue)})

# Operational: per-day raw vs escalated units
df["day"] = pd.to_datetime(df.start_time, utc=True).dt.floor("D")
esc_daily = df[df.action == "ESCALATE"].groupby("day").size()
meta_daily = df.groupby("day").size()
ops = pd.DataFrame({"raw": daily, "meta": meta_daily, "escalate": esc_daily}).fillna(0)
ops.to_csv(OUT / "new_daily_ops.csv")

summary = {
    "frozen_model_version": mv, "frozen_training_run": "old_main",
    "threshold_used": thr, "selected_delta_t_minutes": dt_min,
    "n_raw": len(alerts), "n_meta": len(metas), "arr": arr, "rbta_seconds": round(rbta_sec, 2),
    "throughput_alerts_per_ms": len(alerts) / (rbta_sec * 1000),
    "ablation": abl,
    "singleton_meta_percent": float((df.alert_count == 1).mean() * 100),
    "alert_count_stats": df.alert_count.describe().to_dict(),
    "score_stats": df.anomaly_score.describe().to_dict(),
    "above_threshold": int((df.anomaly_score >= thr).sum()),
    "decisions": dec, "actions": act,
    "escalate_percent_of_meta": float(act.get("ESCALATE", 0) / len(df) * 100),
    "escalate_percent_of_raw_units": float(act.get("ESCALATE", 0) / len(alerts) * 100),
    "escalated_raw_alert_coverage": int(df.loc[df.action == "ESCALATE", "alert_count"].sum()),
    "ops_daily": {"raw_mean": float(ops.raw.mean()), "raw_median": float(ops.raw.median()),
                  "meta_mean": float(ops.meta.mean()), "esc_mean": float(ops.escalate.mean()),
                  "esc_median": float(ops.escalate.median()), "esc_max": float(ops.escalate.max())},
    "silhouette": {"sample_size": len(sil_in), "is_calculable": sil.is_calculable,
                   "reason": sil.uncalculable_reason, "observed": sil.observed_silhouette,
                   "null_mean": sil.random_mean, "null_std": sil.random_std,
                   "null_min": sil.random_min, "null_max": sil.random_max,
                   "percentile": sil.observed_percentile, "z": sil.z_score,
                   "p": sil.empirical_p_value, "n_perm": sil.n_valid_permutations,
                   "null_scores": sil.null_scores},
    "feature_drift": drift,
    "top_groups_escalated": df[df.action == "ESCALATE"].rule_group_primary.value_counts().head(10).to_dict(),
    "top_agents_escalated": df[df.action == "ESCALATE"].agent_name.value_counts().head(10).to_dict(),
}
json.dump(summary, open(OUT / "new_validation_summary.json", "w"), indent=2, default=str)
print(json.dumps({k: v for k, v in summary.items() if k not in ("feature_drift",)}, indent=1, default=str)[:4000])
print("DONE")

"""Gambar Lampiran 2 (visualisasi pendukung Bab IV).

Hanya membaca berkas hasil eksekusi yang sudah tersimpan di repo:
  hasil-run-20261001/        (run old_main dan validasi temporal)
  hasil-komparasi-20261029/  (K1 vs K2 pada INSTIKI dan AIT-ADS)
Tidak ada model yang dilatih ulang dan tidak ada data mentah yang dibaca.

Jalankan dari folder mana saja:  python docs/thesis/lampiran-visualisasi/make_figs.py
Keluaran: fig/L2_*.png dan sumber_gambar.json (berkas sumber + angka kunci tiap gambar).
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
THESIS = HERE.parent
RUN = THESIS / "hasil-run-20261001"
KOMP = THESIS / "hasil-komparasi-20261029"
OUT = HERE / "fig"
OUT.mkdir(exist_ok=True)

# Gaya disamakan dengan gambar Bab IV: serif, grid tipis, desimal koma.
plt.rcParams.update({
    "font.family": "DejaVu Serif", "font.size": 7.5, "axes.titlesize": 7.5,
    "axes.labelsize": 7.5, "xtick.labelsize": 7, "ytick.labelsize": 7,
    "legend.fontsize": 7, "axes.edgecolor": "#474747", "axes.linewidth": 0.6,
    "xtick.color": "#474747", "ytick.color": "#474747", "axes.labelcolor": "#191919",
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": "#e7e7e7", "grid.linewidth": 0.5,
    "axes.axisbelow": True, "legend.frameon": False, "savefig.dpi": 300,
})
W = 4.05  # inci, sama dengan lebar teks halaman A5 (10,3 cm)
BLUE, ORANGE, AQUA, YELLOW, RED, GRAY = "#257de0", "#f47230", "#00b894", "#f2a600", "#dc3c3d", "#9c9c9c"
FEATS = ["max_severity", "mitre_tactic_count", "critical_mitre_tactic_present",
         "alert_count_log", "rule_diversity_shannon", "severity_dispersion", "agent_criticality"]
FEAT_LABEL = {"max_severity": "F1 max_severity", "mitre_tactic_count": "F2 mitre_tactic_count",
              "critical_mitre_tactic_present": "F3 critical_mitre_tactic_present",
              "alert_count_log": "F4 alert_count_log", "rule_diversity_shannon": "F5 rule_diversity_shannon",
              "severity_dispersion": "F6 severity_dispersion", "agent_criticality": "F7 agent_criticality"}


def idn(x, d=0):
    s = f"{x:,.{d}f}"
    return s.replace(",", "_").replace(".", ",").replace("_", ".")


def auto(v, _=None):
    t = idn(v, 2)
    return t.rstrip("0").rstrip(",") if "," in t else t


def fmt(d=0):
    return FuncFormatter(lambda v, _: idn(v, d))


SRC = {}


def save(fig, name, sources, facts):
    fig.savefig(OUT / f"{name}.png", bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)
    SRC[name] = {"sumber": sources, "angka_kunci": facts}


test = pd.read_csv(RUN / "meta_alerts_scored.csv")
val = pd.read_csv(RUN / "new_meta_alerts_scored.csv")
summ_val = json.load(open(RUN / "new_validation_summary.json", encoding="utf-8"))
theta = float(test.threshold_used.iloc[0])

# L2.1 Alert mentah dan meta-alert per agen (partisi test) -------------------
g = test.groupby("agent_name").agg(raw=("alert_count", "sum"), meta=("meta_id", "count"))
g["arr"] = (1 - g.meta / g.raw) * 100
g = g.sort_values("raw")
fig, ax = plt.subplots(figsize=(W, 2.6))
y = np.arange(len(g))
ax.barh(y + 0.19, g.raw, height=0.36, color=GRAY, label="Alert mentah")
ax.barh(y - 0.19, g.meta, height=0.36, color=BLUE, label="Meta-alert")
ax.set_xscale("log"); ax.set_xlim(80, 2e6)
ax.set_yticks(y, g.index); ax.grid(axis="y", visible=False)
ax.xaxis.set_major_formatter(fmt())
for yi, (r, a) in enumerate(zip(g.raw, g.arr)):
    ax.text(r * 1.25, yi + 0.19, f"ARR {idn(a, 2)}%", va="center", fontsize=6.5, color="#191919")
ax.set_xlabel("Jumlah (skala log)")
ax.legend(loc="lower right")
save(fig, "L2_01_agen_test", ["hasil-run-20261001/meta_alerts_scored.csv"],
     {k: {"alert": int(v.raw), "meta": int(v.meta), "arr": round(v.arr, 2)} for k, v in g.iterrows()})

# L2.2 ARR per rule group, 12 terbesar (partisi test) -------------------------
r = test.groupby("rule_group_primary").agg(raw=("alert_count", "sum"), meta=("meta_id", "count"))
r["arr"] = (1 - r.meta / r.raw) * 100
r = r.sort_values("raw", ascending=False).head(12).sort_values("arr")
fig, ax = plt.subplots(figsize=(W, 2.7))
ax.barh(r.index, r.arr, color=BLUE, height=0.6)
ax.set_xlim(0, 110); ax.grid(axis="y", visible=False)
ax.set_xticks(range(0, 101, 20))
for yi, (a, n) in enumerate(zip(r.arr, r.raw)):
    ax.text(a + 1.5, yi, f"{idn(a, 2)}%", va="center", fontsize=6.3)
ax.set_xlabel("ARR (%)")
save(fig, "L2_02_rulegroup_test", ["hasil-run-20261001/meta_alerts_scored.csv"],
     {k: {"alert": int(v.raw), "meta": int(v.meta), "arr": round(v.arr, 2)} for k, v in r.iterrows()})

# L2.3 Sebaran ukuran meta-alert (CCDF) -------------------------------------
fig, ax = plt.subplots(figsize=(W, 2.4))
facts = {}
for df, lab, col in [(test, "Partisi test", BLUE), (val, "Dataset validasi", ORANGE)]:
    s = np.sort(df.alert_count.values)
    ccdf = 1 - np.arange(len(s)) / len(s)
    ax.step(s, ccdf * 100, where="post", color=col, lw=1.4, label=lab)
    facts[lab] = {"n_meta": int(len(s)), "tunggal_pct": round((s == 1).mean() * 100, 2),
                  "median": float(np.median(s)), "maks": int(s.max())}
ax.set_xscale("log"); ax.set_yscale("log")
ax.xaxis.set_major_formatter(fmt()); ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: idn(v, 2 if v < 1 else 0)))
ax.set_xlabel("Ukuran meta-alert (jumlah alert, skala log)")
ax.set_ylabel("Meta-alert dengan ukuran ≥ x (%)")
ax.legend(loc="lower left")
save(fig, "L2_03_ukuran_meta", ["hasil-run-20261001/meta_alerts_scored.csv",
                                 "hasil-run-20261001/new_meta_alerts_scored.csv"], facts)

# L2.4 Sebaran tujuh fitur per kelompok keputusan (partisi test) ----------
order = ["NOISE", "NOISE_HIGH", "SUSPICIOUS", "CRITICAL"]
cols = [GRAY, BLUE, YELLOW, RED]
fig, axes = plt.subplots(4, 2, figsize=(W, 5.4))
facts = {}
for ax, f in zip(axes.flat, FEATS):
    data = [test.loc[test.decision == d, f].values for d in order]
    if f == "critical_mitre_tactic_present":
        vals = [x.mean() * 100 for x in data]
        ax.bar(range(4), vals, color=cols, width=0.6)
        for i, v in enumerate(vals):
            ax.text(i, v + 2, idn(v, 1) + "%", ha="center", fontsize=6)
        ax.set_ylim(0, 115); ax.set_ylabel("Bernilai 1 (%)", fontsize=6.5)
    else:
        bp = ax.boxplot(data, positions=range(4), widths=0.55, patch_artist=True,
                        medianprops=dict(color="#191919", lw=0.9),
                        flierprops=dict(marker="o", ms=1.5, mfc="#666666", mec="none", alpha=0.4),
                        whiskerprops=dict(lw=0.6), capprops=dict(lw=0.6), boxprops=dict(lw=0.6))
        for p, c in zip(bp["boxes"], cols):
            p.set_facecolor(c); p.set_alpha(0.85)
        ax.yaxis.set_major_formatter(FuncFormatter(auto))
    ax.set_title(FEAT_LABEL[f], fontsize=6.8)
    ax.set_xticks(range(4), ["NOISE", "N_HIGH", "SUSP.", "CRIT."], fontsize=6)
    ax.grid(axis="x", visible=False)
    facts[f] = {d: round(float(np.median(x)), 4) for d, x in zip(order, data)}
ax = axes.flat[-1]; ax.axis("off")
n = test.decision.value_counts()
ax.text(0.02, 0.5, "Jumlah meta-alert:\n" + "\n".join(f"{d}: {idn(n.get(d, 0))}" for d in order),
        va="center", fontsize=6.5)
fig.tight_layout(h_pad=1.0, w_pad=0.8)
save(fig, "L2_04_fitur_keputusan_test", ["hasil-run-20261001/meta_alerts_scored.csv"],
     {"median_per_kelompok": facts, "n": {d: int(n.get(d, 0)) for d in order}})

# L2.5 Skor anomali per agen (partisi test) --------------------------------
ag = test.groupby("agent_name").anomaly_score.median().sort_values().index.tolist()
fig, ax = plt.subplots(figsize=(W, 2.7))
rng = np.random.default_rng(42)
facts = {}
for i, a in enumerate(ag):
    d = test[test.agent_name == a]
    yj = i + rng.uniform(-0.28, 0.28, len(d))
    esc = d.escalate.astype(str).str.lower().eq("true").values
    ax.scatter(d.anomaly_score[~esc], yj[~esc], s=1.2, color=BLUE, alpha=0.25, lw=0)
    ax.scatter(d.anomaly_score[esc], yj[esc], s=9, color=RED, lw=0.4, edgecolor="white", zorder=3)
    ax.plot([d.anomaly_score.median()] * 2, [i - 0.33, i + 0.33], color="#191919", lw=1)
    facts[a] = {"n": int(len(d)), "median": round(float(d.anomaly_score.median()), 4), "eskalasi": int(esc.sum())}
ax.axvline(theta, color="#191919", lw=0.8, ls="--")
ax.text(theta, len(ag) - 0.35, f"θ = {idn(theta, 4)}", fontsize=6.5, ha="center", va="bottom")
ax.set_yticks(range(len(ag)), ag); ax.grid(axis="y", visible=False)
ax.set_xlim(0, 1.0); ax.xaxis.set_major_formatter(fmt(1))
ax.set_xlabel("Skor anomali terkalibrasi")
ax.scatter([], [], s=9, color=RED, label="Dieskalasi"); ax.scatter([], [], s=6, color=BLUE, label="Tidak dieskalasi")
ax.plot([], [], color="#191919", lw=1, label="Median agen")
ax.set_ylim(-0.6, len(ag) - 0.05)
ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=3, fontsize=6.3, handletextpad=0.3)
save(fig, "L2_05_skor_agen_test", ["hasil-run-20261001/meta_alerts_scored.csv"],
     {"theta": round(theta, 4), "per_agen": facts})

# L2.6 Meta-alert harian per aksi (partisi test) ----------------------------
t = test.copy()
t["day"] = pd.to_datetime(t.start_time, utc=True, format="ISO8601").dt.floor("D")
days = pd.date_range(t.day.min(), t.day.max(), freq="D")
cnt = t.groupby(["day", "action"]).size().unstack(fill_value=0).reindex(days, fill_value=0)
fig, (a1, a2) = plt.subplots(2, 1, figsize=(W, 2.9), sharex=True, gridspec_kw={"height_ratios": [2.3, 1]})
a1.plot(cnt.index, cnt.get("SUPPRESS", 0), color=GRAY, lw=1.1, label="SUPPRESS")
a1.plot(cnt.index, cnt.get("DAILY_DIGEST", 0), color=BLUE, lw=1.1, label="DAILY_DIGEST")
a1.set_ylabel("Meta-alert per hari"); a1.legend(loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2)
a1.yaxis.set_major_formatter(fmt())
esc = cnt.get("ESCALATE", pd.Series(0, index=days))
a2.bar(esc.index, esc.values, color=RED, width=0.8)
a2.set_ylabel("ESCALATE"); a2.set_ylim(0, max(esc.max() + 1, 3))
a2.yaxis.set_major_locator(matplotlib.ticker.MaxNLocator(integer=True))
import matplotlib.dates as mdates
a2.xaxis.set_major_formatter(mdates.DateFormatter("%d/%m"))
a2.set_xlabel("Tanggal (2026, UTC)")
fig.tight_layout(h_pad=0.4)
save(fig, "L2_06_harian_aksi_test", ["hasil-run-20261001/meta_alerts_scored.csv"],
     {"hari": int(len(days)), "rata_suppress": round(float(cnt.get("SUPPRESS", 0).mean()), 1),
      "rata_digest": round(float(cnt.get("DAILY_DIGEST", 0).mean()), 1),
      "total_escalate": int(esc.sum()), "hari_dengan_escalate": int((esc > 0).sum())})

# L2.7 Sebaran fitur partisi test vs dataset validasi (ECDF) -------------
ks = {d["feature"]: d["ks_stat"] for d in summ_val["feature_drift"]}
fig, axes = plt.subplots(4, 2, figsize=(W, 5.6))
for ax, f in zip(axes.flat, FEATS):
    for df, col, lab in [(test, BLUE, "Partisi test"), (val, ORANGE, "Dataset validasi")]:
        s = np.sort(df[f].values)
        ax.step(s, np.arange(1, len(s) + 1) / len(s), where="post", color=col, lw=1.1, label=lab)
    ax.set_title(f"{FEAT_LABEL[f]}  (KS {idn(ks[f], 3)})", fontsize=6.5)
    ax.set_ylim(0, 1.02); ax.yaxis.set_major_formatter(fmt(1)); ax.xaxis.set_major_formatter(
        FuncFormatter(auto))
ax = axes.flat[-1]; ax.axis("off")
h, l = axes.flat[0].get_legend_handles_labels()
ax.legend(h, l, loc="center", fontsize=6.8)
fig.supylabel("Proporsi kumulatif", fontsize=7)
fig.tight_layout(h_pad=1.2, w_pad=0.8)
save(fig, "L2_07_drift_fitur", ["hasil-run-20261001/meta_alerts_scored.csv",
                                 "hasil-run-20261001/new_meta_alerts_scored.csv",
                                 "hasil-run-20261001/new_validation_summary.json (feature_drift)"],
     {"ks_stat": {k: round(v, 3) for k, v in ks.items()}})

# L2.8 Eskalasi dan digest per agen (dataset validasi) -----------------------
gv = val.groupby("agent_name").agg(raw=("alert_count", "sum"),
                                   esc=("action", lambda s: (s == "ESCALATE").sum()),
                                   dig=("action", lambda s: (s == "DAILY_DIGEST").sum()))
gv = gv.sort_values("raw")
fig, ax = plt.subplots(figsize=(W, 2.8))
y = np.arange(len(gv))
ax.barh(y + 0.19, gv.dig, height=0.36, color=BLUE, label="DAILY_DIGEST")
ax.barh(y - 0.19, gv.esc, height=0.36, color=RED, label="ESCALATE")
for yi, (dv, ev) in enumerate(zip(gv.dig, gv.esc)):
    ax.text(dv + 25, yi + 0.19, idn(dv), va="center", fontsize=6)
    ax.text(ev + 25, yi - 0.19, idn(ev), va="center", fontsize=6)
ax.set_yticks(y, gv.index); ax.grid(axis="y", visible=False)
ax.set_xlim(0, 2600); ax.xaxis.set_major_formatter(fmt())
ax.set_xlabel("Jumlah meta-alert")
ax.legend(loc="lower right")
save(fig, "L2_08_agen_validasi", ["hasil-run-20261001/new_meta_alerts_scored.csv"],
     {k: {"alert": int(v.raw), "eskalasi": int(v.esc), "digest": int(v.dig)} for k, v in gv.iterrows()})

# L2.9 Komposisi keputusan K1 vs K2 (data INSTIKI) ---------------------------
ins = json.load(open(KOMP / "instiki_results.json", encoding="utf-8"))
fig, axes = plt.subplots(1, 2, figsize=(W, 2.3), sharey=True)
facts = {}
for ax, part, title in [(axes[0], "test", "Partisi test"), (axes[1], "new", "Dataset validasi")]:
    x = np.arange(4)
    for k, off, col in [("K1", -0.19, BLUE), ("K2", 0.19, ORANGE)]:
        dec = ins["combos"][k][part]["decisions"]
        v = [dec.get(d, 0) for d in order]
        ax.bar(x + off, [max(i, 0.8) for i in v], width=0.36, color=col, label=k)
        for xi, vi in zip(x, v):
            ax.text(xi + off, max(vi, 0.8) * 1.15, idn(vi), ha="center", fontsize=5.3, rotation=90)
        facts[f"{k}_{part}"] = dict(zip(order, v))
    ax.set_yscale("log"); ax.set_ylim(0.7, 1e6)
    ax.set_xticks(x, ["NOISE", "N_HIGH", "SUSP.", "CRIT."], fontsize=6.3)
    ax.set_title(title); ax.grid(axis="x", visible=False)
axes[0].yaxis.set_major_formatter(fmt()); axes[0].set_ylabel("Meta-alert (skala log)")
h, l = axes[0].get_legend_handles_labels()
fig.legend(h, l, loc="upper center", bbox_to_anchor=(0.55, 1.07), ncol=2)
fig.tight_layout(w_pad=0.6)
save(fig, "L2_09_keputusan_k1k2", ["hasil-komparasi-20261029/instiki_results.json"], facts)

# L2.10 AIT-ADS: skor terbaik fase terhadap θ (K1) ----------------------------
ph = pd.read_csv(KOMP / "diag_ait_phases.csv")
scen = ["fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson"]
fig, ax = plt.subplots(figsize=(W, 2.9))
rng = np.random.default_rng(7)
for i, sname in enumerate(scen):
    d = ph[ph.scenario == sname]
    det = d.any_escalated.astype(str).str.lower().eq("true").values
    yj = i + rng.uniform(-0.22, 0.22, len(d))
    ax.scatter(d.best_minus_theta[det], yj[det], s=14, color=BLUE, lw=0.4, edgecolor="white", zorder=3)
    ax.scatter(d.best_minus_theta[~det], yj[~det], s=14, facecolor="white", edgecolor=RED, lw=0.8, zorder=3)
    ax.text(0.62, i, f"{int(det.sum())}/{len(d)}", va="center", fontsize=6.3)
ax.axvline(0, color="#191919", lw=0.8, ls="--")
ax.set_yticks(range(len(scen)), scen); ax.invert_yaxis(); ax.grid(axis="y", visible=False)
ax.set_xlim(-1.0, 0.72); ax.xaxis.set_major_formatter(fmt(1))
ax.set_xlabel("Skor meta-alert terbaik fase − θ skenario")
ax.scatter([], [], s=14, color=BLUE, label="Terdeteksi")
ax.scatter([], [], s=14, facecolor="white", edgecolor=RED, label="Terlewat")
ax.legend(loc="lower left", fontsize=6.3, handletextpad=0.2)
save(fig, "L2_10_ait_skor_fase", ["hasil-komparasi-20261029/diag_ait_phases.csv"],
     {"fase": int(len(ph)), "terdeteksi": int(ph.any_escalated.astype(str).str.lower().eq("true").sum()),
      "per_skenario": {s: int(ph[(ph.scenario == s)].any_escalated.astype(str).str.lower().eq("true").sum()) for s in scen}})

# L2.11 AIT-ADS: eskalasi per hari per skenario, K1 vs K2 --------------------
ev = json.load(open(KOMP / "ait_eval.json", encoding="utf-8"))
facts = {}
rows = []
for sname in scen:
    td = ev["scenarios"][sname]["test_days"]
    k1 = ev["combos"]["K1"]["per_scenario"][sname]["seed42"]["escalate"] / td
    k2 = ev["combos"]["K2"]["per_scenario"][sname]["seed42"]["escalate"] / td
    rows.append((sname, k1, k2)); facts[sname] = {"K1": round(k1, 2), "K2": round(k2, 2), "hari_uji": td}
fig, ax = plt.subplots(figsize=(W, 2.8))
y = np.arange(len(rows))
ax.barh(y - 0.19, [r[1] for r in rows], height=0.36, color=BLUE, label="K1 (RBTA)")
ax.barh(y + 0.19, [r[2] for r in rows], height=0.36, color=ORANGE, label="K2 (jendela tetap berkonteks)")
for yi, (_, a, b) in enumerate(rows):
    ax.text(a + 1, yi - 0.19, idn(a, 1), va="center", fontsize=6)
    ax.text(b + 1, yi + 0.19, idn(b, 1), va="center", fontsize=6)
ax.set_yticks(y, [r[0] for r in rows]); ax.invert_yaxis(); ax.grid(axis="y", visible=False)
ax.xaxis.set_major_formatter(fmt()); ax.set_xlabel("Meta-alert dieskalasi per hari uji")
ax.set_xlim(0, 78)
ax.legend(loc="lower center", bbox_to_anchor=(0.45, 1.0), ncol=2, fontsize=6.3)
save(fig, "L2_11_ait_eskalasi_hari", ["hasil-komparasi-20261029/ait_eval.json"], facts)

json.dump(SRC, open(HERE / "sumber_gambar.json", "w", encoding="utf-8"), indent=1, ensure_ascii=False)
print("selesai:", ", ".join(SRC))

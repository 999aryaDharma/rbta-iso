import json, sys
import numpy as np, pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates

O = "/home/claude/work/thesis_run/out/"
FIG = O + "fig/"
import os; os.makedirs(FIG, exist_ok=True)
BLUE, ORANGE, AQUA, INK, MUTED = "#2a78d6", "#eb6834", "#1baf7a", "#0b0b0b", "#52514e"
VAR = {"contextual_adaptive": ("RBTA (kontekstual-adaptif)", BLUE, "o", "-"),
       "contextual_fixed": ("Kontekstual-tetap", ORANGE, "s", "--"),
       "time_only_fixed": ("Fixed window (waktu saja)", AQUA, "^", ":")}
plt.rcParams.update({"font.family": "DejaVu Serif", "font.size": 10, "axes.edgecolor": MUTED,
                     "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
                     "grid.color": "#e6e5e0", "grid.linewidth": 0.6, "figure.dpi": 150,
                     "savefig.bbox": "tight", "legend.frameon": False})

def save(name):
    plt.savefig(FIG + name + ".png", dpi=200); plt.close()

which = sys.argv[1] if len(sys.argv) > 1 else "old"

if which == "old":
    S = json.load(open(O + "old_main/research_summary.json"))
    A, B = S["phase_a"], S["phase_b"]
    X = json.load(open(O + "old_extra.json"))

    # 1 daily volume
    d = pd.read_csv(O + "old_daily_counts.csv", index_col=0, parse_dates=True).iloc[:, 0]
    th = X["old_corpus"]["theta"]
    fig, ax = plt.subplots(figsize=(7.5, 3.2))
    ax.bar(d.index, d.values, width=1.0, color=BLUE, linewidth=0)
    ax.axhline(th, color=ORANGE, lw=1.4, ls="--")
    ax.text(d.index[5], th * 1.6, f"θ Tukey = {th:,.0f} alert/hari".replace(",", "."), color=INK, fontsize=9)
    ax.set_yscale("log"); ax.set_ylabel("Alert per hari (skala log)")
    ax.xaxis.set_major_formatter(matplotlib.dates.DateFormatter("%b %y")); ax.xaxis.set_major_locator(matplotlib.dates.MonthLocator(interval=2))
    ax.set_title("Volume alert harian dataset utama (10 Mei 2025 – 1 Apr 2026)", fontsize=10, loc="left")
    save("g4_1_volume_harian_lama")

    # 2 sensitivity
    sc = pd.DataFrame(A["sensitivity_curve"])
    fig, ax = plt.subplots(figsize=(6, 3.4))
    ax.plot(sc.delta_t_min, sc.arr, color=BLUE, lw=2, marker="o", ms=6)
    el = A["recommended_elbow_delta_t_minutes"]
    r = sc[sc.delta_t_min == el].iloc[0]
    ax.scatter([el], [r.arr], s=140, facecolors="none", edgecolors=ORANGE, lw=2, zorder=5)
    ax.annotate(f"elbow Δt = {el} menit\nARR = {r.arr:.2f}%".replace(".", ","), (el, r.arr), (el + 8, r.arr - 2.2),
                arrowprops=dict(arrowstyle="-", color=MUTED), fontsize=9)
    for _, rr in sc.iterrows():
        if rr.delta_t_min in (1, 60):
            ax.text(rr.delta_t_min, rr.arr + 0.35, f"{rr.arr:.2f}%".replace(".", ","), ha="center", fontsize=8, color=MUTED)
    ax.set_xlabel("Δt (menit), adaptasi dinonaktifkan"); ax.set_ylabel("ARR (%)")
    ax.set_xticks(sc.delta_t_min)
    save("g4_2_sensitivitas_dt")

    # 3 ablation: ARR only
    ab = pd.DataFrame(A["aggregation_ablation"]).set_index("variant").loc[["time_only_fixed", "contextual_fixed", "contextual_adaptive"]]
    fig, ax = plt.subplots(figsize=(5.2, 3.0))
    labels = ["Fixed window\n(waktu saja)", "Kontekstual-\ntetap", "RBTA\n(kontekstual-adaptif)"]; cols = [VAR[v][1] for v in ab.index]
    b = ax.bar(labels, ab["arr"], color=cols, width=0.55)
    for rect, v in zip(b, ab["arr"]):
        ax.text(rect.get_x() + rect.get_width() / 2, v + 0.3, f"{v:.2f}".replace(".", ","), ha="center", fontsize=9)
    ax.set_ylim(85, 100); ax.set_ylabel("ARR (%)"); ax.tick_params(axis="x", labelsize=8)
    save("g4_3_ablasi_agregasi")

    # 4 noise
    nz = pd.DataFrame(A["noise_robustness"])
    fig, axs = plt.subplots(1, 2, figsize=(8.4, 3.3))
    for v in ["contextual_adaptive", "contextual_fixed", "time_only_fixed"]:
        lab, c, m, ls = VAR[v]; s = nz[nz.variant == v]
        axs[0].plot(s.noise_rate * 100, s.arr, color=c, marker=m, ls=ls, lw=2, ms=6, label=lab)
        s2 = s[s.noise_rate > 0]
        axs[1].plot(s2.noise_rate * 100, s2.noise_absorption_rate, color=c, marker=m, ls=ls, lw=2, ms=6, label=lab)
    axs[0].set_xlabel("Tingkat injeksi noise (%)"); axs[0].set_ylabel("ARR (%)")
    axs[1].set_xlabel("Tingkat injeksi noise (%)"); axs[1].set_ylabel("Noise absorption (%)")
    axs[0].legend(fontsize=8, loc="lower left")
    save("g4_4_ketahanan_noise")

    # 5 runtime
    cx = pd.DataFrame(A["complexity_subsets"])
    x, y = cx.n_alerts.values, cx.execution_time_ms.values
    k, b0 = np.polyfit(x, y, 1)
    fig, axs = plt.subplots(1, 2, figsize=(8.4, 3.3))
    axs[0].errorbar(x / 1000, y, yerr=[y - cx.execution_q1_ms, cx.execution_q3_ms - y], fmt="o", color=BLUE, ms=6, capsize=3)
    xx = np.linspace(0, x.max(), 50)
    axs[0].plot(xx / 1000, k * xx + b0, color=ORANGE, lw=1.5, ls="--")
    axs[0].text(0.05, 0.85, f"R² = {A['runtime_r_squared']:.4f}".replace(".", ","), transform=axs[0].transAxes)
    axs[0].set_xlabel("Jumlah alert (ribu)"); axs[0].set_ylabel("Waktu eksekusi median (ms)")
    axs[1].plot(x / 1000, cx.throughput_alerts_per_ms, color=BLUE, marker="o", lw=2, ms=6)
    axs[1].set_ylim(0, cx.throughput_alerts_per_ms.max() * 1.25)
    axs[1].set_xlabel("Jumlah alert (ribu)"); axs[1].set_ylabel("Throughput (alert/ms)")
    save("g4_5_kompleksitas_runtime")

    # 6 score distribution
    df = pd.read_csv(O + "old_main/meta_alerts_scored.csv")
    thr = df.threshold_used.iloc[0]
    fig, ax = plt.subplots(figsize=(6.5, 3.3))
    ax.hist(df.anomaly_score, bins=50, color=BLUE, edgecolor="white", linewidth=0.5)
    ax.axvline(thr, color=ORANGE, lw=1.6, ls="--")
    ax.text(thr - 0.01, ax.get_ylim()[1] * 0.85, f"θ = {thr:.4f}".replace(".", ","), ha="right", fontsize=9)
    ax.set_yscale("log"); ax.set_xlabel("anomaly_score (terkalibrasi)"); ax.set_ylabel("Jumlah meta-alert (log)")
    save("g4_6_distribusi_skor_test")

    # 7 silhouette null
    sys.path.insert(0, "/home/claude/work")
    null = json.load(open(O + "old_silhouette_null.json"))
    fig, ax = plt.subplots(figsize=(6.5, 3.2))
    ax.hist(null, bins=15, color="#86b6ef", edgecolor="white")
    ax.axvline(B["observed_silhouette"], color=ORANGE, lw=2)
    ax.text(B["observed_silhouette"] - 0.01, ax.get_ylim()[1] * 0.8,
            f"teramati = {B['observed_silhouette']:.4f}\nz = {B['z_score']:.2f}".replace(".", ","), ha="right", fontsize=9)
    ax.set_xlabel("Silhouette Score"); ax.set_ylabel("Frekuensi (100 permutasi)")
    save("g4_7_silhouette_permutasi")

else:
    N = json.load(open(O + "new_validation_summary.json"))
    ops = pd.read_csv(O + "new_daily_ops.csv", index_col=0, parse_dates=True)
    ops = ops[ops.index >= "2026-05-29"]
    fig, axs = plt.subplots(2, 1, figsize=(7.5, 4.6), sharex=True)
    axs[0].bar(ops.index, ops.raw, width=1, color=BLUE); axs[0].set_ylabel("Alert mentah/hari")
    axs[1].bar(ops.index, ops.escalate, width=1, color=ORANGE); axs[1].set_ylabel("Meta-alert\nESCALATE/hari")
    axs[0].set_title("Data validasi: beban harian sebelum vs sesudah pipeline", fontsize=10, loc="left")
    axs[0].yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, p: f"{v/1000:.0f} rb"))
    fig.autofmt_xdate()
    save("g4_8_beban_harian_validasi")

    dr = pd.DataFrame(N["feature_drift"])
    fig, ax = plt.subplots(figsize=(6.5, 3.2))
    ax.barh(dr.feature, dr.ks_stat, color=BLUE, height=0.55)
    for i, v in enumerate(dr.ks_stat):
        ax.text(v + 0.01, i, f"{v:.3f}".replace(".", ","), va="center", fontsize=8)
    ax.set_xlabel("Statistik KS (test lama vs validasi baru)"); ax.invert_yaxis(); ax.set_xlim(0, max(1, dr.ks_stat.max() + 0.1))
    save("g4_9_drift_fitur")

    s = N["silhouette"]
    fig, ax = plt.subplots(figsize=(6.5, 3.2))
    ax.hist(s["null_scores"], bins=15, color="#86b6ef", edgecolor="white")
    ax.axvline(s["observed"], color=ORANGE, lw=2)
    ax.text(s["observed"] - 0.01, ax.get_ylim()[1] * 0.8, f"teramati = {s['observed']:.4f}\nz = {s['z']:.2f}".replace(".", ","), ha="right", fontsize=9)
    ax.set_xlabel("Silhouette Score"); ax.set_ylabel("Frekuensi (100 permutasi)")
    save("g4_10_silhouette_validasi")
print("ok")

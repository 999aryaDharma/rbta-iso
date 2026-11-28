import json, pickle, numpy as np, pandas as pd, matplotlib
matplotlib.use("Agg"); import matplotlib.pyplot as plt
BLUE, ORANGE, AQUA, INK, MUTED = "#2a78d6", "#eb6834", "#1baf7a", "#0b0b0b", "#52514e"
PURPLE="#7a5bd6"
plt.rcParams.update({"font.family": "DejaVu Serif", "font.size": 10, "axes.edgecolor": MUTED,"axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED,"axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,"grid.color": "#e6e5e0", "grid.linewidth": 0.6, "figure.dpi": 150,"savefig.bbox": "tight", "legend.frameon": False})
F="/home/claude/work/fig/"
# ablation 4 bars
labels=["Fixed window\n(waktu saja)","Kontekstual-\ntetap","Session\nstatis","RBTA\n(adaptif)"]; v=[97.20,92.83,94.25,94.41]
fig,ax=plt.subplots(figsize=(5.6,3.0)); b=ax.bar(labels,v,color=[AQUA,ORANGE,PURPLE,BLUE],width=0.55)
for r,x in zip(b,v): ax.text(r.get_x()+r.get_width()/2,x+0.3,f"{x:.2f}".replace(".",","),ha="center",fontsize=9)
ax.set_ylim(85,100); ax.set_ylabel("ARR (%)"); ax.tick_params(axis="x",labelsize=8); plt.savefig(F+"g4_3_ablasi_agregasi.png",dpi=200); plt.close()
# seed stability
V=pickle.load(open("votes100.pkl","rb")); VT=V["VT"]; cnt=VT.sum(1)
D=pickle.load(open("feat_dfs.pkl","rb")); ids=D["test"].meta_id.values
s=pd.read_csv("/home/claude/work/thesis_run/hasil-run-20261001/meta_alerts_scored.csv").sort_values("anomaly_score",ascending=False)
base=s[s.escalate.astype(str).str.lower()=="true"].meta_id.tolist()
freq=VT[:50].mean(0); fm={i:f for i,f in zip(ids,freq)}
fig,axs=plt.subplots(1,2,figsize=(8.6,3.3))
cs=np.sort(cnt); axs[0].bar(range(1,101),cs+0.5,color=BLUE,width=1.0); axs[0].set_yscale("log"); axs[0].axhline(22.5,color=ORANGE,ls="--",lw=1.4); axs[0].text(3,30,"seed 42: 22",color=INK,fontsize=9)
axs[0].set_xlabel("Seed (diurutkan menurut jumlah eskalasi)"); axs[0].set_ylabel("Jumlah eskalasi (skala log)")
fr=[fm[i]*100 for i in base]; cols=[BLUE if f>=50 else "#9cc3f0" for f in fr]
axs[1].bar(range(1,23),fr,color=cols); axs[1].axhline(50,color=ORANGE,ls="--",lw=1.4)
axs[1].set_xlabel("Peringkat meta-alert eskalasi (seed 42)"); axs[1].set_ylabel("Frekuensi eskalasi (%)\npada 50 seed"); axs[1].set_xticks([1,5,10,15,20,22])
plt.savefig(F+"g4_15_stabilitas_seed.png",dpi=200); plt.close()
print([round(x) for x in fr])

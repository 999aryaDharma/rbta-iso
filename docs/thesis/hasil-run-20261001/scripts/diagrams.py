"""Bab III diagrams (Graphviz), redrawn to match the final implementation. Black & white, print-friendly."""
import subprocess

OUT = "/home/claude/work/thesis_run/out/fig/"
HEAD = 'graph [fontname="Liberation Serif", fontsize=11, nodesep=0.25, ranksep=0.28, dpi=300]; node [fontname="Liberation Serif", fontsize=11, shape=box, style=rounded, margin="0.12,0.06"]; edge [fontname="Liberation Serif", fontsize=10, arrowsize=0.6];'


def render(name, body):
    src = "digraph G {" + HEAD + body + "}"
    subprocess.run(["dot", "-Tpng", "-o", OUT + name], input=src.encode(), check=True)


render("g3_1_alur_penelitian.png", """
s [label="Mulai", shape=ellipse, style=solid];
a [label="Identifikasi Masalah dan\\nPengumpulan Data"];
b [label="Pra-pemrosesan Data\\n(kanonikalisasi, split kronologis)"];
c [label="Perancangan Model dan Algoritma\\n(RBTA, tujuh fitur, Isolation Forest)"];
d [label="Implementasi Sistem\\n(pipeline Python end-to-end)"];
e [label="Pengujian dan Evaluasi Hasil"];
f [label="Penulisan Laporan"];
z [label="Selesai", shape=ellipse, style=solid];
s->a->b->c->d->e->f->z;
""")

render("g3_2_gambaran_umum.png", """
in [label="Alert Wazuh\\n(ekspor Wazuh Indexer JSONL / CSV historis)"];
subgraph cluster_core { label="Inti penelitian"; labeljust=l; style=dashed; fontname="Liberation Serif"; fontsize=10;
 k [label="1. Kanonikalisasi\\nUTC, rule_group_primary, kekritisan aset 1–4, tolak ID ganda"];
 sp [label="2. Split kronologis 60/20/20\\n(reference / calibration / test)"];
 r [label="3. RBTA\\nkunci (agent_id, rule_group_primary), Elastic Time-Window per agen,\\ndurasi bucket maksimum 60 menit  →  meta-alert"];
 m [label="4. Tujuh fitur + RobustScaler + Isolation Forest\\n(skor anomali terkalibrasi)"];
 d [label="5. Ambang Tukey (θ = Q3 + 1,5 × IQR)\\nFalse Positive Gate + Decision Matrix empat kuadran"];
 k->sp->r->m->d; }
in->k;
c1 [label="CRITICAL"]; c2 [label="SUSPICIOUS"]; c3 [label="NOISE_HIGH"]; c4 [label="NOISE /\\nCONTEXTUAL_ANOMALY"];
d->c1; d->c2; d->c3; d->c4;
esc [label="ESCALATE\\n(notifikasi ke analis)", style="rounded,bold"];
dig [label="DAILY_DIGEST\\n(rangkuman harian)"]; sup [label="SUPPRESS\\n(diarsipkan)"];
c1->esc; c2->esc; c3->dig; c4->sup;
{rank=same; c1; c2; c3; c4;}
""")

render("g3_4_proses_rbta.png", """
s [label="Mulai", shape=ellipse, style=solid];
a [label="Ambil alert berikutnya menurut waktu kejadian\\n(penyangga min-heap untuk alert terlambat)"];
b [label="Perbarui keadaan ETW agen:\\n100 event pertama memakai Δt dasar (pemanasan);\\nsesudahnya Δt = Δt dasar × (EMA_gap / baseline_gap),\\ndijepit 0,5–1,5 × Δt dasar"];
c [label="Cari bucket aktif berkunci\\n(agent_id, rule_group_primary)"];
q1 [label="Bucket\\nada?", shape=diamond, style=solid];
q2 [label="gap ≤ Δt agen\\ndan durasi ≤ 60 menit?", shape=diamond, style=solid];
g [label="Gabungkan alert ke bucket\\n(jumlah, severity, taktik MITRE, rule_id)"];
t [label="Tutup bucket lama\\n→ keluarkan meta-alert"];
n [label="Buka bucket baru\\ndari alert ini"];
q3 [label="Masih ada\\nalert?", shape=diamond, style=solid];
fz [label="Finalisasi: tutup semua bucket aktif\\n→ kumpulan meta-alert"];
z [label="Selesai", shape=ellipse, style=solid];
s->a->b->c->q1;
q1->q2 [label=" Ya"]; q1->n [label=" Tidak"];
q2->g [label=" Ya"]; q2->t [label=" Tidak"];
t->n; g->q3; n->q3;
q3->a [label=" Ya", constraint=false]; q3->fz [label=" Tidak"]; fz->z;
""")

render("g3_5_alur_if.png", """
s [label="Meta-alert (partisi test / data baru)", shape=ellipse, style=solid];
f [label="Ekstraksi tujuh fitur → RobustScaler beku"];
subgraph cluster_if { label="Isolation Forest beku (200 pohon, ψ = 256)"; labeljust=l; style=dashed; fontname="Liberation Serif"; fontsize=10;
 h [label="Rata-rata panjang jalur E[h(x)]\\npada seluruh iTree"];
 r [label="Skor mentah s(x) = 2^(−E[h(x)] / c(n))"]; h->r; }
c [label="Kalibrasi min-max (dari partisi calibration)\\n→ anomaly_score"];
q [label="anomaly_score ≥ θ ?", shape=diamond, style=solid];
gate [label="max_severity < 7, alert_count < 5,\\nmitre_tactic_count = 0 ?", shape=diamond, style=solid];
s1 [label="max_severity ≥ 7 ?", shape=diamond, style=solid];
s2 [label="max_severity ≥ 7 ?", shape=diamond, style=solid];
ca [label="CONTEXTUAL_ANOMALY\\n→ SUPPRESS"];
cr [label="CRITICAL → ESCALATE", style="rounded,bold"]; su [label="SUSPICIOUS → ESCALATE", style="rounded,bold"];
nh [label="NOISE_HIGH → DAILY_DIGEST"]; no [label="NOISE → SUPPRESS"];
s->f->h; r->c->q;
q->gate [label=" Ya"]; q->s1 [label=" Tidak"];
gate->ca [label=" Ya"]; gate->s2 [label=" Tidak"];
s2->cr [label=" Ya"]; s2->su [label=" Tidak"];
s1->nh [label=" Ya"]; s1->no [label=" Tidak"];
""")
print("ok")

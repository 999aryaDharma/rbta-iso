import pandas as pd, json, numpy as np
from scipy.stats import spearmanr
out={}
df=pd.read_csv('out/old_main/meta_alerts_scored.csv')
F=['max_severity','mitre_tactic_count','critical_mitre_tactic_present','alert_count_log','rule_diversity_shannon','severity_dispersion','agent_criticality']
out['decision_feature_means']=df.groupby('decision')[F+['anomaly_score','alert_count']].mean().round(4).to_dict(orient='index')
out['feature_describe']=df[F].describe().round(4).to_dict()
out['singleton_pct']=float((df.alert_count==1).mean()*100)
out['zero_shannon_pct']=float((df.rule_diversity_shannon==0).mean()*100)
out['zero_disp_pct']=float((df.severity_dispersion==0).mean()*100)
out['score_describe']=df.anomaly_score.describe().to_dict()
out['spearman_score_sev']=float(spearmanr(df.anomaly_score,df.max_severity)[0])
out['spearman_score_count']=float(spearmanr(df.anomaly_score,df.alert_count)[0])
e=df[df.action=='ESCALATE']
out['escalated']=e[['agent_name','rule_group_primary','start_time','end_time','alert_count','max_severity','mitre_tactic_count','critical_mitre_tactic_present','anomaly_score','decision']].sort_values('anomaly_score',ascending=False).to_dict(orient='records')
out['top10_noise_high_groups']=df[df.decision=='NOISE_HIGH'].rule_group_primary.value_counts().head(8).to_dict()
# corpus characterization from CSV
c=pd.read_csv("/mnt/user-data/uploads/rbta + iso/.test-tmp/claude/old.csv.gz",usecols=['timestamp_utc','agent_name','rule_group_primary','rule_level','mitre_tactic'],dtype=str,keep_default_na=False)
c['ts']=pd.to_datetime(c.timestamp_utc,utc=True,format='mixed')
c['lvl']=c.rule_level.astype(int)
d=c.set_index('ts').resample('D').size()
h=c.set_index('ts').resample('h').size()
q1,q3=d.quantile(.25),d.quantile(.75)
out['old_corpus']={'n':len(c),'start':str(c.ts.min()),'end':str(c.ts.max()),'days':len(d),'agents':c.agent_name.value_counts().to_dict(),
 'groups_n':int(c.rule_group_primary.nunique()),'mitre_n':int((c.mitre_tactic!='').sum()),
 'level_bins':{'0-3':int((c.lvl<=3).sum()),'4-6':int(c.lvl.between(4,6).sum()),'7-9':int(c.lvl.between(7,9).sum()),'10-11':int(c.lvl.between(10,11).sum()),'>=12':int((c.lvl>=12).sum())},
 'daily_mean':float(d.mean()),'daily_median':float(d.median()),'q1':float(q1),'q3':float(q3),'theta':float(q3+1.5*(q3-q1)),
 'days_above':int((d>q3+1.5*(q3-q1)).sum()),'hour_median':float(h.median()),'hour_std':float(h.std()),'hour_max':int(h.max()),'hour_max_at':str(h.idxmax()),
 'top10_days':{str(k.date()):int(v) for k,v in d.sort_values(ascending=False).head(10).items()}}
d.to_csv('out/old_daily_counts.csv')
json.dump(out,open('out/old_extra.json','w'),indent=2,default=str)
print(json.dumps(out,indent=1,default=str)[:6000])

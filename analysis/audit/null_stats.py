"""Null (clean-network) behaviour of the branch statistics and the fused Z."""
import glob, os, sys, json
import numpy as np, pandas as pd
sys.path.insert(0, '/home/claude/manet-beacon-trust')
from analysis.calibrate import Calibration
from analysis.features import WindowSpec, build_evidence, load_beacon_rx, load_behaviour
from analysis.trust import TrustParams, compute_direct

camp = sys.argv[1]  # e.g. raw/results/seeds30
cal = Calibration.from_json(sys.argv[2])
tp = TrustParams()
rows = []
for brx in sorted(glob.glob(os.path.join(camp, 'runs', 'none-seed*', '*-run1-beacon_rx.csv'))):
    seed = int(brx.split('none-seed')[1].split('/')[0])
    ev = build_evidence(load_beacon_rx(brx), load_behaviour(brx.replace('beacon_rx', 'behaviour')), WindowSpec(10.0, 5.0))
    d = compute_direct(ev, cal, tp)
    # unclipped standardised deviations, before the one-sided clip
    zl_raw = (d.residual_mean - cal.residual_center) / cal.residual_scale
    pc = d.get('peer_fwd_center'); ps = d.get('peer_fwd_scale'); pn = d.get('peer_n')
    center = np.where(np.isfinite(pc) & (pn >= tp.min_peers), pc, cal.fwd_center)
    scale = np.where(np.isfinite(pc) & (pn >= tp.min_peers), np.maximum(np.nan_to_num(ps), cal.fwd_scale * .5), cal.fwd_scale)
    zb_raw = (center - d.fwd_ratio) / scale
    d = d.assign(seed=seed, zl_raw=zl_raw, zb_raw=zb_raw)
    rows.append(d[['seed', 'time_s', 'observer', 'target', 'z_localization', 'z_behaviour', 'zl_raw', 'zb_raw',
                   'z_combined', 'loc_available', 'beh_available', 'direct_trust', 'w_behaviour', 'w_localization']])
df = pd.concat(rows)
df = df[np.isfinite(df.direct_trust)]
both = df[df.loc_available & df.beh_available]
out = {}
out['n_obs_windows'] = len(df); out['n_both'] = len(both)
out['corr_raw_both'] = float(np.corrcoef(both.zb_raw, both.zl_raw)[0, 1])
out['corr_clipped_both'] = float(np.corrcoef(both.z_behaviour, both.z_localization)[0, 1])
# per-seed correlation spread
pcs = both.groupby('seed').apply(lambda g: np.corrcoef(g.zb_raw, g.zl_raw)[0, 1] if len(g) > 10 else np.nan).dropna()
out['corr_raw_seed_q'] = [float(x) for x in np.percentile(pcs, [5, 50, 95])]
Z = df.z_combined.to_numpy()
out['Z_mean'] = float(Z.mean()); out['Z_sd'] = float(Z.std())
out['P_Z_ge_1354'] = float(np.mean(Z >= 1.354)); out['P_Z_ge_0845'] = float(np.mean(Z >= 0.845)); out['P_Z_ge_2146'] = float(np.mean(Z >= 2.146))
out['frac_zero'] = float(np.mean(Z == 0))
out['raw_zb_mean_sd'] = [float(both.zb_raw.mean()), float(both.zb_raw.std())]
out['raw_zl_mean_sd'] = [float(both.zl_raw.mean()), float(both.zl_raw.std())]
print(json.dumps(out, indent=1))
df.to_csv(sys.argv[3], index=False)

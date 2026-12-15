#!/usr/bin/env python3
"""Expérience « famille inédite » : la famille retirée de l'entraînement ressort-elle en unknown ?

    python scripts/mesurer_inconnu.py --validation v4 --pred predictions.csv --famille lateral_movement --out inconnu.json
"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("--validation", type=Path, required=True)
ap.add_argument("--pred", type=Path, required=True)
ap.add_argument("--famille", required=True)
ap.add_argument("--out", type=Path, required=True)
a = ap.parse_args()
lab = pd.read_parquet(a.validation / "etiquettes.parquet").drop_duplicates("event_id")
lab["fam"] = lab.family.astype("string").str.strip().str.lower().str.replace(r"[\s\-]+", "_", regex=True)
lab.loc[lab.fam.isin(["lateral"]), "fam"] = "lateral_movement"
lab.loc[lab.fam.isin(["normal"]) | lab.fam.isna(), "fam"] = "benign"
p = pd.read_csv(a.pred, dtype={"event_id": str})
df = lab.drop(columns="family").merge(p, on="event_id", how="inner")
df = df.sort_values(["jour", "priority"], ascending=[True, False])
df["top"] = df.groupby("jour").cumcount() < 250
cible = df[df.fam == a.famille]
ben = df[df.fam == "benign"]
y = np.r_[np.ones(len(cible)), np.zeros(len(ben))]
s = np.r_[cible.score.to_numpy(), ben.score.to_numpy()]
order = np.lexsort((y, -s)); ys = y[order]; tp = np.cumsum(ys)
ap_ = float((tp[ys == 1] / (np.flatnonzero(ys == 1) + 1)).sum() / max(ys.sum(), 1))
camps = cible.groupby("campaign_id").top.any()
res = {"famille_retiree": a.famille, "evenements": int(len(cible)),
       "part_classee_unknown": round(float((cible.family == "unknown").mean()), 4),
       "part_classee_attaque_connue": round(float((~cible.family.isin(["benign", "unknown"])).mean()), 4),
       "ap_contre_benin": round(ap_, 4),
       "campagnes": int(len(camps)), "campagnes_dans_250": int(camps.sum()),
       "faux_unknown_sur_benin": int((ben.family == "unknown").sum()),
       "part_benin_unknown": round(float((ben.family == "unknown").mean()), 6)}
a.out.write_text(json.dumps(res, indent=2, ensure_ascii=False))
print(json.dumps(res, indent=2, ensure_ascii=False))

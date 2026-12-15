#!/usr/bin/env python3
"""Découpage ALÉATOIRE témoin (pour mesurer l'écart temporel/aléatoire, section « Pas de fuite »).

Même proportion que la validation temporelle (4 jours sur 21 ≈ 19 %), tirée par event_id
(les doublons restent du même côté), sur les 21 jours. Sorties au format de KIT/valider.py.
    python scripts/preparer_aleatoire.py --data Dataset --out travail/aleatoire
"""
import argparse
from pathlib import Path

import pandas as pd

LABELS = ["label", "family", "campaign_id"]
ap = argparse.ArgumentParser()
ap.add_argument("--data", type=Path, required=True)
ap.add_argument("--out", type=Path, required=True)
ap.add_argument("--part", type=float, default=4 / 21)
a = ap.parse_args()
(a.out / "train").mkdir(parents=True, exist_ok=True)
entrees, etiq = [], []
for f in sorted((a.data / "train").glob("train_*.parquet")):
    d = pd.read_parquet(f)
    h = pd.util.hash_pandas_object(d["event_id"].astype(str), index=False) % 10000
    val = h < a.part * 10000
    d[~val].to_parquet(a.out / "train" / f.name, index=False)
    v = d[val]
    etiq.append(v[["event_id", *LABELS]].assign(jour=f.stem.replace("train_", "")))
    entrees.append(v.drop(columns=LABELS))
pd.concat(entrees, ignore_index=True).to_parquet(a.out / "entree.parquet", index=False)
pd.concat(etiq, ignore_index=True).to_parquet(a.out / "etiquettes.parquet", index=False)
print("ok", a.out)

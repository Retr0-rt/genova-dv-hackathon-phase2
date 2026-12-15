#!/usr/bin/env python3
"""Recrée model.joblib à partir de <data>/train/*.parquet (ou d'un dossier de Parquet).

    python train.py --data <dossier contenant train/>

Lecture jour par jour : nettoyage commun -> étiquettes harmonisées -> variables calculées
sur le jour seul (même fenêtre qu'en prédiction) -> toutes les attaques + un échantillon
du légitime (poids inverses). Graine fixe 42.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

os.environ.setdefault("PYTHONHASHSEED", "42")

import joblib
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from sentinelle.clean import clean, clean_family, read_parquet  # noqa: E402
from sentinelle.features import CATEGORICAL, build_features  # noqa: E402
from sentinelle.models import ATTACKS, PARAMS, SEED, fit_detector, fit_novelty  # noqa: E402

BENIGN_KEEP = 0.15
FAMILY_TARGET = 20000      # poids de famille : min(20, FAMILY_TARGET / effectif)
NOVELTY_CAP = 50000        # bénins par source pour l'IsolationForest, idem pour sa référence


def train_files(data: Path) -> list[Path]:
    folder = data / "train" if (data / "train").is_dir() else data
    files = sorted(folder.glob("*.parquet"))
    if not files:
        sys.exit(f"aucun fichier Parquet dans {folder}")
    return files


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--exclure-famille", default=None, help="expérience « famille inédite » : retire une famille")
    ap.add_argument("--out", type=Path, default=HERE / "model.joblib")
    args = ap.parse_args()
    t0 = time.time()
    files = train_files(args.data)
    rng = np.random.default_rng(SEED)

    # Passe 1 : vocabulaire des routes / gabarits + taux de défauts journaliers (référence D1).
    vocab_counts = {"endpoint": {}, "query_template": {}}
    taux = []
    for f in files:
        ev, st = clean(read_parquet(f))
        for c in vocab_counts:
            for k, v in ev[c].value_counts().items():
                vocab_counts[c][k] = vocab_counts[c].get(k, 0) + int(v)
        n, nh = max(st["evenements_uniques"], 1), max(st["evenements_http"], 1)
        taux.append({"jour": f.stem, "doublons": st["doublons_supprimes"] / max(st["lignes_lues"], 1),
                     "dates": st["horodatages_irrecuperables"] / n, "ip": st["ip_invalides"] / n,
                     "octets": st["octets_invalides"] / nh})
    vocab = {c: {k: i for i, (k, _) in enumerate(sorted(d.items(), key=lambda x: (-x[1], x[0]))[:60])}
             for c, d in vocab_counts.items()}
    print(f"passe 1 : {len(files)} fichiers, {time.time() - t0:.0f} s", flush=True)

    # Passe 2 : variables + échantillonnage.
    Xs, ys, ws, novX = [], [], [], []
    stats_lab = {"conflits_ecartes": 0, "attaques": 0, "benins_gardes": 0}
    for f in files:
        ev, _ = clean(read_parquet(f))
        ev = clean_family(ev)
        X = build_features(ev, vocab)
        fam = ev["fam"].to_numpy()
        if args.exclure_famille:
            fam = np.where(fam == args.exclure_famille, "exclu", fam)
        att = np.isin(fam, ATTACKS)
        ben = fam == "benign"
        r = rng.random(len(ev))
        keep_b = ben & (r < BENIGN_KEEP)
        keep = att | keep_b
        Xs.append(X[keep])
        ys.append(fam[keep])
        ws.append(np.where(att[keep], 1.0, 1.0 / BENIGN_KEEP))
        novX.append(X[ben & (r >= BENIGN_KEEP) & (r < BENIGN_KEEP + 0.03)])
        stats_lab["conflits_ecartes"] += int((fam == "conflit").sum())
        stats_lab["attaques"] += int(att.sum())
        stats_lab["benins_gardes"] += int(keep_b.sum())
        print(f"  {f.stem}: {len(ev):,} événements, {int(att.sum()):,} attaques", flush=True)
    X = pd.concat(Xs, ignore_index=True)
    y = np.concatenate(ys)
    w = np.concatenate(ws)
    del Xs, ys, ws
    for fam in ATTACKS:
        m = y == fam
        if m.any():
            w[m] *= min(20.0, max(1.0, FAMILY_TARGET / m.sum()))
    print(f"apprentissage sur {len(X):,} lignes ({stats_lab}), {time.time() - t0:.0f} s", flush=True)

    detector = fit_detector(X, y, w)
    print(f"détecteur appris, {time.time() - t0:.0f} s", flush=True)

    # Références légitimes : quantiles par source (explications) et nouveauté.
    B = pd.concat(novX, ignore_index=True)
    src_b = B["source"].to_numpy()
    half = rng.random(len(B)) < 0.5
    fit_rows, ref_rows = [], []
    for s in np.unique(src_b):
        idx_f = np.flatnonzero((src_b == s) & half)[:NOVELTY_CAP]
        idx_r = np.flatnonzero((src_b == s) & ~half)[:NOVELTY_CAP]
        fit_rows.append(idx_f)
        ref_rows.append(idx_r)
    fi, ri = np.concatenate(fit_rows), np.concatenate(ref_rows)
    novelty = fit_novelty(B.iloc[fi], B.iloc[ri], src_b[fi], src_b[ri])
    refs = {}
    for c in X.columns:
        q = {"tous": tuple(float(v) for v in B[c].astype("float64").quantile([0.05, 0.5, 0.95]).fillna(0))}
        for s in np.unique(src_b):
            v = B.loc[src_b == s, c].astype("float64").quantile([0.05, 0.5, 0.95])
            q[int(s)] = tuple(float(x) for x in v.fillna(q["tous"][1]))
        refs[c] = q
    t = pd.DataFrame(taux)
    model = {
        "detector": detector, "novelty": novelty, "columns": list(X.columns), "categorical": CATEGORICAL,
        "vocab": vocab, "refs": refs, "params": PARAMS,
        "qualite_reference": {k: {"p50": float(t[k].median()), "p95": float(t[k].quantile(0.95)),
                                  "max": float(t[k].max())} for k in ("doublons", "dates", "ip", "octets")},
        "entrainement": {"fichiers": [f.stem for f in files], "famille_exclue": args.exclure_famille,
                         **stats_lab, "duree_s": round(time.time() - t0, 1)},
    }
    joblib.dump(model, args.out, compress=3)
    print(json.dumps(model["entrainement"], ensure_ascii=False))
    print(f"Modèle écrit : {args.out} ({time.time() - t0:.0f} s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

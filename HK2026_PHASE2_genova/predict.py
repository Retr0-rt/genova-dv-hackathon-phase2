#!/usr/bin/env python3
"""Contrat d'exécution Phase 2 — équipe genova.

    python predict.py --input <events.parquet> --output <predictions.csv> \
                      --explain <alertes.jsonl> --quality <qualite.json>

Hors ligne, CPU, artefacts lus à côté de ce fichier. Les doublons sont fusionnés : chaque
event_id distinct de l'entrée apparaît exactement une fois dans predictions.csv.
"""

from __future__ import annotations

import argparse
import json
import math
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

from sentinelle.clean import clean, read_parquet  # noqa: E402
from sentinelle.explain import ACTIONS, explain  # noqa: E402
from sentinelle.features import build_features  # noqa: E402
from sentinelle.models import decide_family, score_all  # noqa: E402
from sentinelle.ranking import daily_top, priorities  # noqa: E402

SEUIL_QUARANTAINE = 0.05  # 5 % d'un défaut : les variables de groupe ne sont plus fiables


def load_events(path: Path) -> pd.DataFrame:
    files = sorted(path.glob("*.parquet")) if path.is_dir() else [path]
    return pd.concat([read_parquet(f) for f in files], ignore_index=True)


def ecrire_qualite(stats: dict, model: dict, path: Path) -> None:
    ref = model["qualite_reference"]
    n = max(stats["evenements_uniques"], 1)
    taux = {"doublons": stats["doublons_supprimes"] / max(stats["lignes_lues"], 1),
            "dates": stats["horodatages_irrecuperables"] / n, "ip": stats["ip_invalides"] / n,
            "octets": stats["octets_invalides"] / max(stats["evenements_http"], 1)}
    noms = {"doublons": "doublons", "dates": "dates irrécupérables", "ip": "adresses IP invalides",
            "octets": "tailles de réponse HTTP invalides"}
    seuils = {k: max(2 * ref[k]["p95"], 0.01) for k in taux}
    pire = max(taux, key=lambda k: taux[k] / seuils[k])
    # collecteur le plus dégradé
    coll, coll_taux = None, 0.0
    for c, d in stats["par_collecteur"].items():
        ev = max(d.get("evenements", d["lignes"]), 1)
        t = max(d["horodatages_irrecuperables"], d["ip_invalides"]) / ev
        if t > coll_taux:
            coll, coll_taux = c, t
    if n == 0 or max(taux.values()) >= SEUIL_QUARANTAINE:
        dec = "quarantaine"
        motif = (f"{100 * taux[pire]:.2f} % de {noms[pire]} (seuil de quarantaine : {100 * SEUIL_QUARANTAINE:.0f} %) ; "
                 f"collecteur le plus touché : {coll} ({100 * coll_taux:.2f} %). Faire corriger le collecteur.")
    elif any(taux[k] > seuils[k] for k in taux):
        dec = "exploiter_avec_reserve"
        motif = (f"{100 * taux[pire]:.2f} % de {noms[pire]}, au-dessus du seuil {100 * seuils[pire]:.2f} % "
                 f"(2 × le 95e percentile des jours d'entraînement) ; collecteur le plus touché : {coll}.")
    else:
        dec = "exploiter"
        motif = (f"Défauts dans les normes : {100 * taux['dates']:.2f} % de dates perdues, {100 * taux['ip']:.2f} % d'IP "
                 f"invalides, {100 * taux['octets']:.2f} % de tailles HTTP invalides (seuils : "
                 f"{100 * seuils['dates']:.2f} / {100 * seuils['ip']:.2f} / {100 * seuils['octets']:.2f} %) ; "
                 f"{stats['doublons_supprimes']} doublons fusionnés.")
    out = dict(stats)
    out["taux"] = {k: round(v, 6) for k, v in taux.items()}
    out["seuils"] = {k: round(v, 6) for k, v in seuils.items()}
    out["decision"] = dec
    out["motif"] = motif
    path.write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")


def iso_utc(t: pd.Timestamp) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--explain", type=Path)
    ap.add_argument("--quality", type=Path)
    ap.add_argument("--model", type=Path, default=HERE / "model.joblib")
    args = ap.parse_args()
    t0 = time.time()
    model = joblib.load(args.model)
    ev, stats = clean(load_events(args.input))
    X = build_features(ev, model["vocab"])
    r = score_all(model, X)
    family = decide_family(r)
    score = np.nan_to_num(r["score"], nan=0.0, posinf=1.0, neginf=0.0)
    prio, groupes = priorities(ev, score, family)
    prio = np.nan_to_num(prio, nan=0.0)
    pd.DataFrame({"event_id": ev["event_id"].astype(str), "score": np.round(score, 6),
                  "family": family, "priority": np.round(prio, 8)}).to_csv(args.output, index=False)
    print(f"predictions : {len(ev):,} événements, {time.time() - t0:.0f} s", file=sys.stderr)

    if args.explain:
        top = daily_top(ev, prio)
        fact = explain(model, X, top, score[top]) if len(top) else []
        with args.explain.open("w", encoding="utf-8") as f:
            for i, idx in enumerate(top):
                fam = str(family[idx])
                action, phrase = ACTIONS.get(fam, ACTIONS["unknown"])
                facteurs = fact[i]
                premier = facteurs[0]["phrase"] if facteurs else ""
                f.write(json.dumps({
                    "event_id": str(ev.at[idx, "event_id"]),
                    "timestamp": iso_utc(ev.at[idx, "ts"]),
                    "score": round(float(score[idx]), 6),
                    "priority": round(float(prio[idx]), 8),
                    "family": fam,
                    "groupe_estime": str(groupes[idx]).split("|", 1)[1],
                    "facteurs": facteurs,
                    "action_proposee": action,
                    "pourquoi": f"{phrase} Principal signal : {premier}.",
                    "nouveaute_percentile": round(float(r["N"][idx]), 4),
                }, ensure_ascii=False) + "\n")
        print(f"alertes : {len(top)}, {time.time() - t0:.0f} s", file=sys.stderr)

    if args.quality:
        ecrire_qualite(stats, model, args.quality)
    print(f"terminé en {time.time() - t0:.0f} s", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

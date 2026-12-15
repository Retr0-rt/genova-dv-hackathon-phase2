#!/usr/bin/env python3
"""Assemble rapport_validation.json à partir des mesures RÉELLES (jamais de valeur inventée).

    python scripts/construire_rapport.py --mesures validation_a/mesures.json \
        [--mesures-b validation_b/mesures.json] [--aleatoire aleatoire/mesures.json] \
        [--inconnu inconnu.json] [--temps-train temps_final.txt] [--temps-predict public/temps_predict.txt] \
        [--qualite public/qualite.json] --out rapport_validation.json

Les fichiers --mesures* sont ceux écrits par `KIT/valider.py mesurer --json`. Les fichiers de
temps sont ceux de GNU time -v. Une mesure absente est écrite `null` : D4 la traite comme
non mesurée et refuse l'avis favorable.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


def gnu_time(path: Path | None) -> tuple[float | None, float | None]:
    if not path or not path.exists():
        return None, None
    txt = path.read_text()
    m = re.search(r"Elapsed \(wall clock\) time.*?: (?:(\d+):)?(\d+):([\d.]+)", txt)
    sec = None
    if m:
        h, mi, s = m.groups()
        sec = round((int(h) if h else 0) * 3600 + int(mi) * 60 + float(s), 1)
    r = re.search(r"Maximum resident set size \(kbytes\): (\d+)", txt)
    return sec, (round(int(r.group(1)) / 1024, 1) if r else None)


def load(p: Path | None) -> dict | None:
    return json.loads(p.read_text()) if p and p.exists() else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mesures", type=Path, required=True)
    ap.add_argument("--mesures-b", type=Path)
    ap.add_argument("--aleatoire", type=Path)
    ap.add_argument("--inconnu", type=Path)
    ap.add_argument("--temps-train", type=Path)
    ap.add_argument("--temps-predict", type=Path)
    ap.add_argument("--qualite", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    m = load(a.mesures)
    mb, ma = load(a.mesures_b), load(a.aleatoire)
    tt, mem_t = gnu_time(a.temps_train)
    tp, mem_p = gnu_time(a.temps_predict)
    mems = [x for x in (mem_t, mem_p) if x is not None]
    rapport = {
        "periode_validation": m["periode_validation"],
        "ap_par_famille": m["ap_par_famille"],
        "map_familles_connues": m["map_familles_connues"],
        "rappel_campagnes_budget": m["rappel_campagnes_budget"],
        "rappel_campagnes_par_famille": m.get("rappel_campagnes_par_famille"),
        "f1_familles": m["f1_familles"],
        "f1_macro": m.get("f1_macro"),
        "ecart_temporel_aleatoire": {"temporel": m["map_familles_connues"],
                                     "aleatoire": ma["map_familles_connues"] if ma else None},
        "temps_train_s": tt,
        "temps_predict_s": tp,
        "memoire_max_mo": max(mems) if mems else None,
        "memoire_detail_mo": {"train": mem_t, "predict": mem_p, "methode": "GNU time -v, Maximum resident set size / 1024"},
        "reproductibilite_ecart_map": (round(abs(m["map_familles_connues"] - mb["map_familles_connues"]), 4)
                                       if mb else None),
        "famille_inedite_simulee": load(a.inconnu),
        "seuils_decision": {
            "D1": {"reserve": "taux > 2 × 95e percentile des jours d'entraînement (min 1 %)", "quarantaine": 0.05},
            "D2": {"ap_famille_min": 0.5, "map_min": 0.3, "derive_part_alertes": "hors [÷3 ; ×3] de la validation"},
            "D3": {"budget_quotidien": 250, "priorite": "score / (1 + rang dans le groupe estimé)",
                   "unknown_en_premier": True},
            "D4": {"temps_predict_s_max": 900, "temps_train_s_max": 2700, "memoire_mo_max": 8192,
                   "reproductibilite_max": 0.02, "ecart_aleatoire_temporel_max": 0.15},
        },
    }
    q = load(a.qualite)
    if q:
        rapport["qualite_test_public"] = {k: q.get(k) for k in ("lignes_lues", "evenements_uniques", "doublons_supprimes",
                                                                 "horodatages_irrecuperables", "ip_invalides",
                                                                 "octets_invalides", "decision")}
    a.out.write_text(json.dumps(rapport, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")
    print(f"écrit : {a.out}")


if __name__ == "__main__":
    main()

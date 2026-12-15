"""Priorité : répartir les 250 alertes quotidiennes entre incidents DIFFÉRENTS.

Groupe estimé = (jour UTC, famille prédite, entité pertinente pour cette famille). Dans un groupe,
les événements sont rangés par score ; priority = score / (1 + rang)^ALPHA. Le premier événement
de chaque groupe garde son score, les suivants reculent : 250 copies d'une même attaque
ne peuvent plus masquer les autres. campaign_id n'est jamais utilisé.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

ALPHA = 1.0
DAILY_BUDGET = 250
ENTITY = {
    "brute_force": "dst_host", "credential_stuffing": "src_ip", "web_scan": "src_ip", "sqli": "src_ip",
    "ddos": "dst_host", "exfiltration": "user", "lateral_movement": "src_ip", "unknown": "src_ip",
    "benign": "src_ip",
}


def priorities(ev: pd.DataFrame, score: np.ndarray, family: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    df = pd.DataFrame({"day": ev["day"].astype("string").fillna("sans_date"), "fam": family, "score": score})
    ent = pd.Series(pd.NA, index=ev.index, dtype="string")
    for f, col in ENTITY.items():
        m = family == f
        if m.any():
            ent[m] = ev.loc[m, col].astype("string")
    # entité absente (IP invalide, anonyme) : groupe propre à l'événement
    ent = ent.fillna("seul_" + pd.Series(np.arange(len(ev)), index=ev.index).astype(str))
    if "ddos" in set(family):  # une saturation se regroupe aussi par heure
        m = family == "ddos"
        ent[m] = ent[m] + "|" + ev.loc[m, "ts"].dt.floor("h").astype("string").fillna("")
    df["grp"] = df["day"] + "|" + df["fam"] + "|" + ent
    df["rang"] = df.groupby("grp")["score"].rank(method="first", ascending=False) - 1
    prio = score / np.power(1.0 + df["rang"].to_numpy(), ALPHA)
    return prio, df["grp"].to_numpy()


def daily_top(ev: pd.DataFrame, priority: np.ndarray) -> np.ndarray:
    """Indices des min(250, effectif) plus fortes priorités de chaque jour UTC récupérable."""
    df = pd.DataFrame({"day": ev["day"], "p": priority, "eid": ev["event_id"].to_numpy()})
    df = df[df["day"].notna()].sort_values(["day", "p", "eid"], ascending=[True, False, True])
    return df.groupby("day").head(DAILY_BUDGET).index.to_numpy()

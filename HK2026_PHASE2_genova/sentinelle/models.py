"""Modèles : (A+B) un HistGradientBoosting multiclasse (benign + 7 familles) et
(C) un IsolationForest par source, appris sur le trafic légitime, pour la nouveauté.

score = max(A, LAMBDA × nouveauté)   avec A = 1 − P(benign)
family = unknown si nouveauté forte et aucune famille connue ne ressemble assez,
         sinon famille la plus probable si A ≥ seuil, sinon benign.
Le score n'est pas une probabilité calibrée : c'est un ordre de suspicion.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest

from .clean import FAMILIES
from .features import CATEGORICAL

SEED = 42
ATTACKS = FAMILIES[1:]
# Variables de comportement de groupe utilisées pour la nouveauté (pas d'identité, pas d'UA).
NOVELTY_COLS = [
    "ip_j_evenements", "ip_j_routes", "ip_j_taux_4xx", "ip_j_404", "ip_j_taux_5xx", "ip_j_comptes",
    "ip_j_echecs_ssh", "ip_j_serveurs_ssh", "ip_j_comptes_ssh", "ip_j_echecs_login", "ip_j_comptes_login",
    "ip_j_octets_log", "ip_j_ratio_special_moy", "ip_j_serveurs", "ip_h_evenements", "ip_5m_evenements",
    "u_j_ips", "u_j_octets_log", "u_j_fiches_clients", "u_j_exports", "u_j_lignes_sql_log", "u_j_serveurs_ssh",
    "srv_j_echecs_ssh", "srv_j_ips_echec_ssh", "octets_log", "duree_ms", "lignes_sql_log", "ip_interne",
]
PARAMS = {
    "hgb": {"max_iter": 150, "learning_rate": 0.1, "max_leaf_nodes": 31, "l2_regularization": 1.0,
            "early_stopping": False, "random_state": SEED},
    "iforest": {"n_estimators": 100, "max_samples": 256, "random_state": SEED},
    "lambda_nouveaute": 0.9,
    "seuil_nouveaute": 0.995,     # percentile de la référence légitime au-delà duquel on parle de nouveauté
    "seuil_attaque": 0.5,         # A au-dessus duquel une famille connue est attribuée
    "seuil_ressemblance": 0.6,    # K en dessous duquel une anomalie forte devient « unknown »
}


def fit_detector(X: pd.DataFrame, y: np.ndarray, w: np.ndarray) -> HistGradientBoostingClassifier:
    cat = [c in CATEGORICAL for c in X.columns]
    m = HistGradientBoostingClassifier(categorical_features=cat, **PARAMS["hgb"])
    m.fit(X, y, sample_weight=w / w.mean())
    return m


def fit_novelty(Xb: pd.DataFrame, ref: pd.DataFrame, src_b: np.ndarray, src_ref: np.ndarray) -> dict:
    """Un IsolationForest par source, appris sur du légitime ; percentile calculé sur une autre
    tranche de légitime (référence indépendante de l'ajustement)."""
    out = {}
    for s in np.unique(src_b):
        fit_rows = Xb[src_b == s]
        med = fit_rows[NOVELTY_COLS].median().fillna(0)
        f = IsolationForest(**PARAMS["iforest"]).fit(fit_rows[NOVELTY_COLS].fillna(med).to_numpy("float32"))
        r = ref[src_ref == s][NOVELTY_COLS].fillna(med).to_numpy("float32")
        ref_scores = np.sort(-f.score_samples(r)) if len(r) else np.array([0.0])
        out[int(s)] = {"forest": f, "median": med, "ref": ref_scores.astype("float32")}
    return out


def novelty(model: dict, X: pd.DataFrame) -> np.ndarray:
    """Percentile d'anomalie (0..1) par rapport au légitime de la même source."""
    pct = np.zeros(len(X), dtype="float64")
    src = X["source"].to_numpy()
    for s, m in model["novelty"].items():
        idx = np.flatnonzero(src == s)
        if not len(idx):
            continue
        z = -m["forest"].score_samples(X.iloc[idx][NOVELTY_COLS].fillna(m["median"]).to_numpy("float32"))
        pct[idx] = np.searchsorted(m["ref"], z, side="right") / len(m["ref"])
    return pct


def score_all(model: dict, X: pd.DataFrame) -> dict:
    p = model["detector"].predict_proba(X[model["columns"]])
    classes = list(model["detector"].classes_)
    ib = classes.index("benign")
    A = 1.0 - p[:, ib]
    att = np.delete(p, ib, axis=1)
    att_names = [c for c in classes if c != "benign"]
    K = att.max(axis=1) / np.maximum(att.sum(axis=1), 1e-12)
    fam = np.array(att_names)[att.argmax(axis=1)]
    N = novelty(model, X)
    s0 = PARAMS["seuil_nouveaute"]
    nov = np.clip((N - s0) / (1.0 - s0), 0.0, 1.0)
    score = np.maximum(A, PARAMS["lambda_nouveaute"] * nov)
    return {"A": A, "K": K, "fam": fam, "N": N, "nov": nov, "score": score}


def decide_family(r: dict) -> np.ndarray:
    fam = np.where(r["A"] >= PARAMS["seuil_attaque"], r["fam"], "benign").astype(object)
    unknown = (r["nov"] >= 0.5) & ((r["A"] < PARAMS["seuil_attaque"]) | (r["K"] < PARAMS["seuil_ressemblance"]))
    fam[unknown] = "unknown"
    return fam

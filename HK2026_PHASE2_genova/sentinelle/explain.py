"""Explications : 3 facteurs par alerte, par sensibilité locale.

Pour chaque alerte retenue, chaque variable est remplacée à son tour par sa valeur médiane
légitime (même source) et le score combiné complet est recalculé. Les 3 variables dont le
remplacement fait le plus baisser le score sont les 3 facteurs. C'est une approximation
locale, pas une décomposition exacte. « habituel » = intervalle 5e–95e percentile du trafic
légitime d'entraînement de la même source. Aucune donnée d'un tiers n'est citée.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from .models import score_all

LIBELLES = {
    "statut": "code HTTP renvoyé", "route": "route demandée (code)", "gabarit_sql": "gabarit SQL (code)",
    "classe_ua": "type de logiciel client", "methode": "méthode HTTP (code)", "source": "type de journal",
    "methode_auth": "méthode d'authentification SSH", "resultat_auth": "résultat SSH (0 succès, 1 échec, 2 compte inconnu)",
    "op_sql": "opération SQL (code)", "type_serveur": "type de serveur visé",
    "octets_log": "octets renvoyés par cette requête", "duree_ms": "durée de traitement (ms)",
    "longueur_param": "longueur des paramètres", "ratio_special": "part de caractères spéciaux dans les paramètres",
    "lignes_sql_log": "lignes renvoyées par cette requête SQL", "erreur_sql": "erreur SQL (1 = oui)",
    "ip_interne": "adresse interne (1 = oui)", "anonyme": "utilisateur anonyme (1 = oui)", "heure_utc": "heure UTC",
    "ip_j_evenements": "événements depuis cette adresse ce jour", "ip_j_routes": "routes distinctes demandées par cette adresse ce jour",
    "ip_j_taux_4xx": "part d'erreurs 4xx de cette adresse ce jour", "ip_j_404": "réponses 404 pour cette adresse ce jour",
    "ip_j_taux_5xx": "part d'erreurs 5xx de cette adresse ce jour", "ip_j_comptes": "comptes distincts utilisés par cette adresse ce jour",
    "ip_j_echecs_ssh": "échecs SSH depuis cette adresse ce jour", "ip_j_serveurs_ssh": "serveurs SSH distincts contactés par cette adresse ce jour",
    "ip_j_comptes_ssh": "comptes SSH distincts essayés par cette adresse ce jour", "ip_j_echecs_login": "échecs de connexion web depuis cette adresse ce jour",
    "ip_j_comptes_login": "comptes distincts essayés sur la page de connexion par cette adresse ce jour",
    "ip_j_octets_log": "octets reçus par cette adresse ce jour", "ip_j_ratio_special_moy": "part moyenne de caractères spéciaux envoyés par cette adresse ce jour",
    "ip_j_heures_actives": "heures d'activité de cette adresse ce jour", "ip_j_ua_distincts": "logiciels clients distincts déclarés par cette adresse ce jour",
    "ip_j_serveurs": "serveurs distincts contactés par cette adresse ce jour", "ip_h_evenements": "événements depuis cette adresse dans l'heure",
    "ip_h_echecs_login": "échecs de connexion web depuis cette adresse dans l'heure", "ip_h_echecs_ssh": "échecs SSH depuis cette adresse dans l'heure",
    "ip_5m_evenements": "événements depuis cette adresse en 5 minutes", "p24_j_ips": "adresses actives dans le même réseau /24 ce jour",
    "p24_j_echecs_login": "échecs de connexion web depuis le même réseau /24 ce jour", "p24_j_echecs_ssh": "échecs SSH depuis le même réseau /24 ce jour",
    "u_j_evenements": "événements de ce compte ce jour", "u_j_ips": "adresses distinctes utilisées par ce compte ce jour",
    "u_j_octets_log": "octets téléchargés par ce compte ce jour", "u_j_fiches_clients": "consultations de fiches clients par ce compte ce jour",
    "u_j_exports": "exports demandés par ce compte ce jour", "u_j_lignes_sql_log": "lignes SQL lues par ce compte ce jour",
    "u_j_serveurs_ssh": "serveurs SSH distincts atteints par ce compte ce jour", "u_j_echecs_login": "échecs de connexion web de ce compte ce jour",
    "u_j_ips_login": "adresses distinctes tentant de se connecter à ce compte ce jour", "u_j_part_fiches_clients": "part des requêtes de ce compte sur les fiches clients",
    "srv_j_echecs_ssh": "échecs SSH subis par ce serveur ce jour", "srv_j_ips_echec_ssh": "adresses distinctes en échec SSH sur ce serveur ce jour",
    "srv_j_comptes_echec_ssh": "comptes distincts en échec SSH sur ce serveur ce jour", "srv_5m_evenements": "requêtes reçues par ce serveur en 5 minutes",
    "srv_5m_ips": "adresses distinctes vers ce serveur en 5 minutes", "srv_5m_vs_heure": "charge de ce serveur en 5 min rapportée à sa moyenne de l'heure",
    "route_5m_evenements": "requêtes sur cette route en 5 minutes", "route_5m_ips": "adresses distinctes sur cette route en 5 minutes",
    "route_5m_taux_5xx": "part d'erreurs 5xx sur cette route en 5 minutes", "route_5m_vs_jour": "charge de cette route en 5 min rapportée à sa moyenne du jour",
}

ACTIONS = {
    "brute_force": ("bloquer_ip", "Essais de mots de passe SSH en série : proposer le blocage des adresses en cause et vérifier les comptes visés."),
    "credential_stuffing": ("reinitialiser_comptes", "Identifiants essayés en masse sur la page de connexion : proposer la réinitialisation des comptes ciblés et une limitation de débit."),
    "web_scan": ("bloquer_ip", "Recherche de pages cachées ou vulnérables : proposer le blocage de l'adresse après vérification qu'il ne s'agit pas d'un scan autorisé."),
    "sqli": ("bloquer_ip", "Paramètres de recherche chargés de caractères spéciaux et erreurs : tentative d'injection SQL probable, proposer le blocage et la revue de la route."),
    "ddos": ("limiter_debit", "Afflux de requêtes depuis de nombreuses adresses : proposer une limitation de débit, après avoir écarté une campagne marketing."),
    "exfiltration": ("verifier_compte", "Volume de données clients inhabituel pour ce compte : vérifier avec son propriétaire et suspendre l'accès si non justifié."),
    "lateral_movement": ("isoler_machine", "Machine interne se connectant à de nombreux serveurs : proposer son isolement et une investigation."),
    "unknown": ("escalader", "Comportement fortement inhabituel ne ressemblant à aucune attaque connue : escalader pour investigation."),
    "benign": ("surveiller", "Score élevé sans famille d'attaque confirmée : surveiller, aucune action immédiate."),
}


def _show(name: str, v: float) -> str:
    if v is None or not np.isfinite(v):
        return "absent"
    if name.endswith("_log"):
        v = float(np.expm1(v))
    if abs(v - round(v)) < 1e-9 or abs(v) >= 100:
        return f"{int(round(v)):,}".replace(",", " ")
    return f"{v:.3g}"


def explain(model: dict, X: pd.DataFrame, rows: np.ndarray, base_score: np.ndarray) -> list[list[dict]]:
    cols = model["columns"]
    refs = model["refs"]
    sub = X.iloc[rows].reset_index(drop=True)
    src = sub["source"].to_numpy()
    n = len(sub)
    drops = np.zeros((n, len(cols)))
    for j, c in enumerate(cols):
        mod = sub.copy()
        med = np.array([refs[c].get(int(s), refs[c]["tous"])[1] for s in src], dtype="float64")
        mod[c] = med.astype(mod[c].dtype if mod[c].dtype.kind == "f" else "float64")
        if c in model["categorical"]:
            mod[c] = np.round(med).astype(sub[c].dtype)
        drops[:, j] = base_score - score_all(model, mod)["score"]
    out = []
    for i in range(n):
        order = np.argsort(-drops[i])
        facteurs = []
        for j in order:
            c = cols[j]
            v = sub.at[i, c]
            if pd.isna(v):
                continue
            lo, mid, hi = refs[c].get(int(src[i]), refs[c]["tous"])
            vs, hab = _show(c, float(v)), f"{_show(c, lo)} à {_show(c, hi)}"
            facteurs.append({"variable": c, "valeur": float(v) if not c.endswith("_log") else float(np.expm1(v)),
                             "habituel": hab, "effet_sur_score": round(float(drops[i, j]), 4),
                             "phrase": f"{LIBELLES.get(c, c)} : {vs} (habituel : {hab})"})
            if len(facteurs) == 3:
                break
        out.append(facteurs)
    return out

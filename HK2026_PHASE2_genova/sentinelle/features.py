"""Variables : par événement + agrégats par GROUPE (IP, /24, utilisateur, serveur, route)
sur des fenêtres UTC fixes (5 min, 1 h, 1 jour), identiques à l'entraînement et à la prédiction.

Aucune variable n'utilise label, family, campaign_id, event_id, session_id ni l'ordre des lignes :
IP, utilisateur et serveur ne servent que de clés temporaires de comptage, dans le fichier reçu.
Une IP invalide ou un utilisateur anonyme n'est jamais regroupé avec les autres : il compte seul.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

SCANNER_UA = r"nikto|zgrab|nmap|gobuster|sqlmap|masscan|nuclei|dirb|wpscan|acunetix|nessus|openvas|wfuzz|ffuf"
SCRIPT_UA = r"python|curl|go-http|okhttp|wget|java/|libwww|httpclient|axios|node-fetch|scrapy"
UA_CLASSES = {"absent": 0, "navigateur": 1, "application": 2, "script": 3, "scanner": 4, "autre": 5}
SOURCES = {"http": 0, "ssh": 1, "db": 2}
METHODS = {"GET": 0, "POST": 1, "PUT": 2, "DELETE": 3, "HEAD": 4, "PATCH": 5, "OPTIONS": 6}
DB_OPS = {"SELECT": 0, "INSERT": 1, "UPDATE": 2, "DELETE": 3}
AUTH_RESULTS = {"success": 0, "failure": 1, "invalid_user": 2}
AUTH_METHODS = {"publickey": 0, "password": 1}
DST_KINDS = {"web": 0, "db": 1, "srv": 2, "bastion": 3}
TOP_K = 60
NAT_DAY = pd.Timestamp("2000-01-01")


def ua_class(ua: pd.Series) -> pd.Series:
    out = pd.Series(UA_CLASSES["autre"], index=ua.index, dtype="int8")
    out[ua.isna()] = UA_CLASSES["absent"]
    out[ua.str.startswith("mozilla", na=False)] = UA_CLASSES["navigateur"]
    out[ua.str.contains(r"shopapp", na=False)] = UA_CLASSES["application"]
    out[ua.str.contains(SCRIPT_UA, na=False)] = UA_CLASSES["script"]
    out[ua.str.contains(SCANNER_UA, na=False)] = UA_CLASSES["scanner"]
    return out


def fit_vocab(ev: pd.DataFrame) -> dict:
    """Vocabulaire des routes et gabarits SQL, appris sur l'entraînement seulement."""
    return {c: {v: i for i, v in enumerate(ev[c].dropna().value_counts().head(TOP_K).index)}
            for c in ("endpoint", "query_template")}


def _codes(s: pd.Series) -> np.ndarray:
    """Codes entiers ; valeur manquante -> code unique par ligne (jamais regroupée)."""
    codes, _ = pd.factorize(s, use_na_sentinel=True)
    codes = codes.astype("int64")
    miss = codes < 0
    codes[miss] = -(np.arange(miss.sum(), dtype="int64") + 1)
    return codes


class Grouper:
    """Calculs groupés vectorisés sur des clés entières (fenêtre de temps × entité)."""

    def __init__(self, n: int) -> None:
        self.n = n

    @staticmethod
    def key(*arrays: np.ndarray) -> np.ndarray:
        k = np.zeros(len(arrays[0]), dtype="int64")
        for a in arrays:
            _, inv = np.unique(np.stack([k, a.astype("int64")], axis=1), axis=0, return_inverse=True)
            k = inv.ravel().astype("int64")
        return k

    def count(self, key: np.ndarray, mask: np.ndarray | None = None) -> np.ndarray:
        w = np.ones(self.n) if mask is None else mask.astype("float64")
        tot = np.bincount(key, weights=w)
        return tot[key]

    def sum(self, key: np.ndarray, values: np.ndarray, mask: np.ndarray | None = None) -> np.ndarray:
        v = np.nan_to_num(values.astype("float64"))
        if mask is not None:
            v = v * mask
        return np.bincount(key, weights=v)[key]

    def nunique(self, key: np.ndarray, values: np.ndarray, mask: np.ndarray | None = None) -> np.ndarray:
        m = np.ones(self.n, dtype=bool) if mask is None else mask.astype(bool)
        pairs = pd.DataFrame({"k": key[m], "v": values[m]}).drop_duplicates()
        cnt = np.bincount(pairs["k"].to_numpy(), minlength=key.max() + 1)
        return cnt[key].astype("float64")


def build_features(ev: pd.DataFrame, vocab: dict) -> pd.DataFrame:
    n = len(ev)
    g = Grouper(n)
    X = pd.DataFrame(index=ev.index)

    # ---------------------------------------------------------------- par événement
    src = ev["source"].map(SOURCES).fillna(-1).astype("int8").to_numpy()
    X["source"] = src
    X["methode"] = ev["method"].map(METHODS).fillna(-1).astype("int8")
    status = ev["status"].to_numpy(dtype="float64")
    X["statut"] = status
    X["route"] = ev["endpoint"].map(vocab["endpoint"]).fillna(len(vocab["endpoint"])).astype("int16")
    X["route"] = X["route"].where(ev["endpoint"].notna(), -1)
    X["gabarit_sql"] = ev["query_template"].map(vocab["query_template"]).fillna(len(vocab["query_template"])).astype("int16")
    X["gabarit_sql"] = X["gabarit_sql"].where(ev["query_template"].notna(), -1)
    X["classe_ua"] = ua_class(ev["user_agent"])
    X["methode_auth"] = ev["auth_method"].map(AUTH_METHODS).fillna(-1).astype("int8")
    X["resultat_auth"] = ev["auth_result"].map(AUTH_RESULTS).fillna(-1).astype("int8")
    X["op_sql"] = ev["db_op"].map(DB_OPS).fillna(-1).astype("int8")
    X["type_serveur"] = ev["dst_kind"].map(DST_KINDS).fillna(-1).astype("int8")
    X["octets_log"] = np.log1p(ev["bytes_out"])
    X["duree_ms"] = ev["duration_ms"]
    X["longueur_param"] = ev["param_len"]
    X["ratio_special"] = ev["param_special_ratio"]
    X["lignes_sql_log"] = np.log1p(ev["rows_returned"])
    X["erreur_sql"] = ev["db_error"]
    ip = ev["src_ip"]
    internal = ip.str.startswith("10.", na=False).to_numpy()
    X["ip_interne"] = internal.astype("int8")
    X["anonyme"] = ev["user"].isna().astype("int8")
    X["heure_utc"] = (ev["ts"].dt.hour + ev["ts"].dt.minute / 60).astype("float32")

    # ---------------------------------------------------------------- indicateurs pour les agrégats
    ssh = src == SOURCES["ssh"]
    http = src == SOURCES["http"]
    db = src == SOURCES["db"]
    res = ev["auth_result"]
    ssh_fail = ssh & res.isin(["failure", "invalid_user"]).to_numpy()
    login = http & ev["endpoint"].isin(["/api/auth/login", "/login", "/api/login"]).to_numpy()
    login_fail = login & np.isin(status, [401, 403])
    e4 = (status >= 400) & (status < 500)
    e404 = status == 404
    e5 = status >= 500
    cust = (ev["endpoint"].str.startswith("/api/customers", na=False) |
            ev["query_template"].isin(["get_customer", "search_customers"])).to_numpy()
    export = (ev["endpoint"].str.contains("export", na=False) |
              ev["query_template"].str.contains("export", na=False)).to_numpy()
    bytes_ = ev["bytes_out"].to_numpy(dtype="float64")
    rows = ev["rows_returned"].to_numpy(dtype="float64")
    special = ev["param_special_ratio"].to_numpy(dtype="float64")
    has_special = ~np.isnan(special)

    ts = ev["ts"]
    day = _codes(ev["day"].fillna(NAT_DAY))
    hour = _codes(ts.dt.floor("h").fillna(NAT_DAY))
    m5 = _codes(ts.dt.floor("5min").fillna(NAT_DAY))
    ipc = _codes(ip)
    p24 = _codes(ip.str.replace(r"\.\d+$", "", regex=True))
    usr = _codes(ev["user"])
    host = _codes(ev["dst_host"])
    ep = _codes(ev["endpoint"])
    uac = _codes(ev["user_agent"])

    # ---------------------------------------------------------------- IP source, journée
    k = g.key(day, ipc)
    n_ip = g.count(k)
    X["ip_j_evenements"] = n_ip
    X["ip_j_routes"] = g.nunique(k, ep, http)
    X["ip_j_taux_4xx"] = g.count(k, e4) / n_ip
    X["ip_j_404"] = g.count(k, e404)
    X["ip_j_taux_5xx"] = g.count(k, e5) / n_ip
    X["ip_j_comptes"] = g.nunique(k, usr, ev["user"].notna().to_numpy())
    X["ip_j_echecs_ssh"] = g.count(k, ssh_fail)
    X["ip_j_serveurs_ssh"] = g.nunique(k, host, ssh)
    X["ip_j_comptes_ssh"] = g.nunique(k, usr, ssh & ev["user"].notna().to_numpy())
    X["ip_j_echecs_login"] = g.count(k, login_fail)
    X["ip_j_comptes_login"] = g.nunique(k, usr, login & ev["user"].notna().to_numpy())
    X["ip_j_octets_log"] = np.log1p(g.sum(k, bytes_))
    X["ip_j_ratio_special_moy"] = g.sum(k, special, has_special) / np.maximum(g.count(k, has_special), 1)
    X["ip_j_heures_actives"] = g.nunique(k, hour)
    X["ip_j_ua_distincts"] = g.nunique(k, uac, http)
    X["ip_j_serveurs"] = g.nunique(k, host)

    # ---------------------------------------------------------------- IP source, heure et 5 min
    kh = g.key(hour, ipc)
    X["ip_h_evenements"] = g.count(kh)
    X["ip_h_echecs_login"] = g.count(kh, login_fail)
    X["ip_h_echecs_ssh"] = g.count(kh, ssh_fail)
    X["ip_5m_evenements"] = g.count(g.key(m5, ipc))

    # ---------------------------------------------------------------- réseau /24, journée
    kp = g.key(day, p24)
    X["p24_j_ips"] = g.nunique(kp, ipc)
    X["p24_j_echecs_login"] = g.count(kp, login_fail)
    X["p24_j_echecs_ssh"] = g.count(kp, ssh_fail)

    # ---------------------------------------------------------------- utilisateur, journée
    ku = g.key(day, usr)
    n_u = g.count(ku)
    X["u_j_evenements"] = n_u
    X["u_j_ips"] = g.nunique(ku, ipc)
    X["u_j_octets_log"] = np.log1p(g.sum(ku, bytes_))
    X["u_j_fiches_clients"] = g.count(ku, cust)
    X["u_j_exports"] = g.count(ku, export)
    X["u_j_lignes_sql_log"] = np.log1p(g.sum(ku, rows, db))
    X["u_j_serveurs_ssh"] = g.nunique(ku, host, ssh)
    X["u_j_echecs_login"] = g.count(ku, login_fail)
    X["u_j_ips_login"] = g.nunique(ku, ipc, login)
    X["u_j_part_fiches_clients"] = X["u_j_fiches_clients"] / n_u

    # ---------------------------------------------------------------- serveur visé
    kd = g.key(day, host)
    X["srv_j_echecs_ssh"] = g.count(kd, ssh_fail)
    X["srv_j_ips_echec_ssh"] = g.nunique(kd, ipc, ssh_fail)
    X["srv_j_comptes_echec_ssh"] = g.nunique(kd, usr, ssh_fail)
    kd5 = g.key(m5, host)
    X["srv_5m_evenements"] = g.count(kd5)
    X["srv_5m_ips"] = g.nunique(kd5, ipc)
    kdh = g.key(hour, host)
    X["srv_5m_vs_heure"] = X["srv_5m_evenements"] / (g.count(kdh) / 12.0)

    # ---------------------------------------------------------------- route, 5 min (saturation)
    ke5 = g.key(m5, ep)
    X["route_5m_evenements"] = g.count(ke5)
    X["route_5m_ips"] = g.nunique(ke5, ipc)
    X["route_5m_taux_5xx"] = g.count(ke5, e5) / X["route_5m_evenements"]
    ked = g.key(day, ep)
    X["route_5m_vs_jour"] = X["route_5m_evenements"] / (g.count(ked) / 288.0)
    for c in ("route_5m_evenements", "route_5m_ips", "route_5m_taux_5xx", "route_5m_vs_jour", "ip_j_routes"):
        X.loc[~http, c] = np.nan  # sans objet hors HTTP

    for c in X.columns:
        if X[c].dtype == "float64":
            X[c] = X[c].astype("float32")
    return X


CATEGORICAL = ["source", "methode", "route", "gabarit_sql", "classe_ua", "methode_auth", "resultat_auth",
               "op_sql", "type_serveur"]

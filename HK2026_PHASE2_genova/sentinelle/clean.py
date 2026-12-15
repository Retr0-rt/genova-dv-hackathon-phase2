"""Nettoyage unique, partagé à l'identique par train.py et predict.py.

Chaque défaut mesuré dans les données (voir MODEL_CARD.md, section 0) est corrigé,
marqué manquant ou gardé, et compté pour qualite.json.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

OLD_SCHEMA = {"client_ip": "src_ip", "host": "dst_host", "ua": "user_agent"}
LABEL_COLS = ["label", "family", "campaign_id"]
TEXT_COLS = ["event_id", "timestamp", "collector", "source_type", "src_ip", "dst_host", "user", "session_id",
             "method", "endpoint", "status", "bytes_out", "user_agent", "auth_method", "auth_result", "db_op",
             "query_template", "db_error"]
NUM_COLS = ["duration_ms", "param_len", "param_special_ratio", "rows_returned"]
EMPTY = {"", "-", "n/a", "na", "nan", "none", "null", "unknown"}
UINT32_MAX = 4294967295

FAMILY_MAP = {
    "benign": "benign", "normal": "benign",
    "ddos": "ddos", "d_dos": "ddos",
    "credential_stuffing": "credential_stuffing", "cred_stuffing": "credential_stuffing",
    "web_scan": "web_scan", "webscan": "web_scan",
    "sqli": "sqli", "sql_injection": "sqli",
    "exfiltration": "exfiltration", "exfil": "exfiltration", "data_exfiltration": "exfiltration",
    "brute_force": "brute_force", "bruteforce": "brute_force",
    "lateral_movement": "lateral_movement", "lateral": "lateral_movement",
}
FAMILIES = ["benign", "brute_force", "credential_stuffing", "web_scan", "sqli", "ddos", "exfiltration",
            "lateral_movement"]


# --------------------------------------------------------------------------- lecture
def read_parquet(path: Path) -> pd.DataFrame:
    """Un fichier Parquet, schéma ancien ou nouveau, ramené au schéma courant (texte brut)."""
    df = pd.read_parquet(path)
    df = df.rename(columns={k: v for k, v in OLD_SCHEMA.items() if k in df.columns and v not in df.columns})
    if "collector" not in df.columns:
        df["collector"] = pd.NA  # reconstruit plus bas, après lecture des formats de date
        df.attrs["schema"] = "ancien"
    else:
        df.attrs["schema"] = "courant"
    for c in TEXT_COLS:
        if c not in df.columns:
            df[c] = pd.NA
        df[c] = df[c].astype("string")
    for c in NUM_COLS:
        if c not in df.columns:
            df[c] = np.nan
        df[c] = pd.to_numeric(df[c], errors="coerce").astype("float64")
    keep = TEXT_COLS + NUM_COLS + [c for c in LABEL_COLS if c in df.columns]
    return df[keep]


# --------------------------------------------------------------------------- dates
def _last_sunday(year: int, month: int) -> pd.Timestamp:
    d = pd.Timestamp(year=year, month=month, day=31 if month in (3, 10) else 30)
    return d - pd.Timedelta(days=(d.weekday() + 1) % 7)


def paris_local_to_utc(local: pd.Series) -> pd.Series:
    """Heure locale Europe/Paris -> UTC, règle UE codée explicitement (pas de dépendance à tzdata).

    CET (UTC+1) ; CEST (UTC+2) du dernier dimanche de mars 02:00 locale au dernier dimanche
    d'octobre 03:00 locale. Heure inexistante (saut de printemps) : traitée en CET (= décalage
    vers l'avant). Heure ambiguë (automne) : première occurrence (CEST).
    """
    out = pd.Series(pd.NaT, index=local.index, dtype="datetime64[ns]")
    ok = local.notna()
    if not ok.any():
        return out
    years = local[ok].dt.year.unique()
    offset = pd.Series(1, index=local.index, dtype="int64")
    for y in years:
        start = _last_sunday(int(y), 3) + pd.Timedelta(hours=3)   # 03:00 locale = premier instant CEST
        end = _last_sunday(int(y), 10) + pd.Timedelta(hours=3)    # 03:00 locale CEST -> 02:00 CET
        m = ok & (local.dt.year == y) & (local >= start) & (local < end)
        offset[m] = 2
    out[ok] = local[ok] - pd.to_timedelta(offset[ok], unit="h")
    return out


def parse_timestamps(raw: pd.Series) -> tuple[pd.Series, pd.Series]:
    """Retourne (instant UTC naïf ou NaT, format détecté)."""
    s = raw.astype("string").str.strip()
    fmt = pd.Series("illisible", index=s.index, dtype="object")
    ts = pd.Series(pd.NaT, index=s.index, dtype="datetime64[ns]")

    m = s.str.fullmatch(r"\d{12,13}", na=False)
    fmt[m] = "epoch_ms"
    ts[m] = pd.to_datetime(pd.to_numeric(s[m]), unit="ms", errors="coerce")

    m = s.str.fullmatch(r"\d{10}", na=False)
    fmt[m] = "epoch_s"
    ts[m] = pd.to_datetime(pd.to_numeric(s[m]), unit="s", errors="coerce")

    m = s.str.fullmatch(r"\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}", na=False)
    fmt[m] = "jj/mm/aaaa_paris"
    ts[m] = paris_local_to_utc(pd.to_datetime(s[m], format="%d/%m/%Y %H:%M:%S", errors="coerce"))

    m = s.str.match(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}", na=False)
    if m.any():
        iso = s[m]
        has_tz = iso.str.contains(r"(?:Z|[+-]\d{2}:?\d{2})$", regex=True, na=False)
        fmt[m & has_tz.reindex(s.index, fill_value=False)] = "iso_utc"
        fmt[m & ~has_tz.reindex(s.index, fill_value=False)] = "iso_sans_fuseau"
        parsed = pd.to_datetime(iso, utc=True, format="ISO8601", errors="coerce")
        ts[m] = parsed.dt.tz_localize(None)

    ts[ts.dt.year < 2026] = pd.NaT  # « 0000-00-00 », dates antérieures à 2026 : irrécupérables
    ts[ts.dt.year > 2030] = pd.NaT
    return ts, fmt


# --------------------------------------------------------------------------- champs
def _blank(s: pd.Series) -> pd.Series:
    s = s.astype("string").str.strip()
    return s.mask(s.str.lower().isin(EMPTY))


def clean_ip(raw: pd.Series) -> pd.Series:
    s = raw.astype("string").str.strip().str.lower()
    s = s.str.replace(r"^::ffff:", "", regex=True).str.replace(r":\d{1,5}$", "", regex=True)  # préfixe IPv6, port
    parts = s.str.extract(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
    nums = parts.apply(pd.to_numeric, errors="coerce")
    valid = nums.notna().all(axis=1) & (nums <= 255).all(axis=1)
    out = pd.Series(pd.NA, index=s.index, dtype="string")
    v = nums[valid].astype("int64").astype(str)
    out[valid] = v[0] + "." + v[1] + "." + v[2] + "." + v[3]
    return out


def clean_bytes(raw: pd.Series) -> pd.Series:
    """'15 320', '15,320', '2.4 kB' (base 1024), '295 B'. Sentinelles (<0, >= 2^32-1) -> NaN."""
    s = raw.astype("string").str.strip()
    unit = s.str.extract(r"^([\d.,]+)\s*([kKmMgG]?i?[bB])$")
    mult = unit[1].str.lower().str[0].map({"b": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3})
    with_unit = pd.to_numeric(unit[0].str.replace(",", ".", regex=False), errors="coerce") * mult.astype("float64")
    plain = pd.to_numeric(s.str.replace(r"[\s,_]", "", regex=True), errors="coerce")
    v = with_unit.where(unit[1].notna(), plain).astype("float64")
    return v.mask((v < 0) | (v >= UINT32_MAX))


def _status(raw: pd.Series) -> pd.Series:
    return pd.to_numeric(raw.astype("string").str.extract(r"^\s*(\d{3})")[0], errors="coerce")


def _norm(raw: pd.Series) -> pd.Series:
    return _blank(raw).str.lower().str.replace(r"[\s\-]+", "_", regex=True)


SOURCE_MAP = {"http": "http", "https": "http", "web": "http", "ssh": "ssh", "sshd": "ssh",
              "db": "db", "pg": "db", "postgres": "db", "postgresql": "db", "sql": "db"}
AUTH_METHOD_MAP = {"publickey": "publickey", "pubkey": "publickey", "key": "publickey", "public_key": "publickey",
                   "password": "password", "pwd": "password", "pass": "password"}
AUTH_RESULT_MAP = {"success": "success", "accepted": "success", "ok": "success",
                   "failure": "failure", "failed": "failure", "fail": "failure",
                   "invalid_user": "invalid_user", "invaliduser": "invalid_user"}
DB_ERROR_MAP = {"0": 0.0, "false": 0.0, "no": 0.0, "f": 0.0, "n": 0.0,
                "1": 1.0, "true": 1.0, "yes": 1.0, "t": 1.0, "y": 1.0}


def normalize_fields(df: pd.DataFrame) -> pd.DataFrame:
    out = pd.DataFrame(index=df.index)
    out["event_id"] = df["event_id"].astype("string").str.strip()
    out["collector_raw"] = _blank(df["collector"]).str.lower()
    out["source"] = _norm(df["source_type"]).map(SOURCE_MAP).astype("string")
    out["src_ip"] = clean_ip(df["src_ip"])
    host = _blank(df["dst_host"]).str.lower().str.split(".").str[0]
    out["dst_host"] = host
    out["dst_kind"] = host.str.extract(r"^([a-z]+)")[0]
    user = _blank(df["user"]).str.lower()
    user = user.mask(user.isin(["anonymous", "anon", "guest"]))
    out["user"] = user
    out["method"] = _blank(df["method"]).str.upper()
    ep = _blank(df["endpoint"]).str.lower().str.replace("%7b", "{", regex=False).str.replace("%7d", "}", regex=False)
    ep = ep.str.replace(r"(?<=.)/+$", "", regex=True)
    out["endpoint"] = ep
    out["status"] = _status(df["status"])
    out["bytes_out"] = clean_bytes(df["bytes_out"])
    out["user_agent"] = _blank(df["user_agent"]).str.lower()
    out["auth_method"] = _norm(df["auth_method"]).map(AUTH_METHOD_MAP).astype("string")
    out["auth_result"] = _norm(df["auth_result"]).str.replace("_", "", regex=False).map(
        {k.replace("_", ""): v for k, v in AUTH_RESULT_MAP.items()}).astype("string")
    out["db_op"] = _blank(df["db_op"]).str.upper()
    out["query_template"] = _blank(df["query_template"]).str.lower()
    out["db_error"] = _blank(df["db_error"]).str.lower().map(DB_ERROR_MAP).astype("float64")
    for c in NUM_COLS:
        v = df[c].astype("float64")
        out[c] = v.mask(v < 0)  # sentinelle -1
    return out


# --------------------------------------------------------------------------- pipeline
def clean(raw: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Nettoie un lot brut. Retourne (un événement par event_id, statistiques qualité)."""
    lignes = int(len(raw))
    raw = raw[raw["event_id"].notna()].copy()
    ts, fmt = parse_timestamps(raw["timestamp"])
    ev = normalize_fields(raw)
    ev["ts"] = ts
    ev["is_dmy"] = (fmt == "jj/mm/aaaa_paris").astype("int8")
    for c in LABEL_COLS:
        if c in raw.columns:
            ev[c] = raw[c]
    ev["_ts_raw"] = raw["timestamp"].astype("string").fillna("")

    # Fusion des doublons : coalescence champ par champ, ordre stable indépendant de l'entrée.
    dup = ev["event_id"].duplicated(keep=False)
    n_conflits = 0
    if dup.any():
        d = ev[dup].sort_values(["event_id", "_ts_raw"], kind="mergesort")
        g = d.groupby("event_id", sort=False)
        merged = g.first()  # première valeur non nulle de chaque colonne
        merged["is_dmy"] = g["is_dmy"].max()
        n_conflits = int((d["ts"].dt.floor("s").groupby(d["event_id"]).nunique() > 1).sum())
        ev = pd.concat([ev[~dup], merged.reset_index()], ignore_index=True)
    ev = ev.drop(columns="_ts_raw")

    # Collecteur absent (schéma ancien) : reconstruit à partir du format et de la source.
    miss = ev["collector_raw"].isna()
    if miss.any():
        guess = ev["source"].map({"http": "vector-web", "ssh": "vector-ssh", "db": "pg-audit"}).astype("string")
        guess = guess.mask(ev["is_dmy"] == 1, "legacy-syslog")
        ev.loc[miss, "collector_raw"] = guess[miss].fillna("inconnu")
    ev = ev.rename(columns={"collector_raw": "collector"})

    # Unités dépendant du collecteur / de la source (mesurées, voir MODEL_CARD).
    db = ev["source"] == "db"
    ev.loc[db, "duration_ms"] = ev.loc[db, "duration_ms"] * 1000.0          # pg-audit écrit des secondes
    leg = ev["collector"] == "legacy-syslog"
    ev.loc[leg, "param_special_ratio"] = ev.loc[leg, "param_special_ratio"] / 100.0  # legacy écrit des %

    ev["day"] = ev["ts"].dt.floor("D")
    stats = quality_stats(ev, lignes, raw, n_conflits)
    return ev.reset_index(drop=True), stats


def quality_stats(ev: pd.DataFrame, lignes: int, raw: pd.DataFrame, n_conflits: int) -> dict:
    http = ev["source"] == "http"
    bad_ts = ev["ts"].isna()
    bad_ip = ev["src_ip"].isna()
    bad_bytes = http & ev["bytes_out"].isna()
    raw_coll = raw["collector"].astype("string").str.strip().str.lower()
    stats = {
        "lignes_lues": lignes,
        "evenements_uniques": int(len(ev)),
        "doublons_supprimes": int(lignes - len(ev)),
        "horodatages_irrecuperables": int(bad_ts.sum()),
        "ip_invalides": int(bad_ip.sum()),
        "octets_invalides": int(bad_bytes.sum()),
        "evenements_http": int(http.sum()),
        "doublons_dates_divergentes": n_conflits,
        "dates_heure_locale_converties": int(ev["is_dmy"].sum()),
    }
    par = {}
    for col, g in ev.groupby("collector", dropna=False):
        name = str(col)
        h = g["source"] == "http"
        par[name] = {
            "lignes": int((raw_coll == name).sum()) if raw_coll.notna().any() else int(len(g)),
            "evenements": int(len(g)),
            "horodatages_irrecuperables": int(g["ts"].isna().sum()),
            "ip_invalides": int(g["src_ip"].isna().sum()),
            "octets_invalides": int((h & g["bytes_out"].isna()).sum()),
        }
    stats["par_collecteur"] = par
    days = ev["day"].dropna()
    stats["par_jour"] = {str(k.date()): int(v) for k, v in days.value_counts().sort_index().items()}
    return stats


def clean_family(ev: pd.DataFrame) -> pd.DataFrame:
    """Étiquettes du train : graphies -> 8 classes ; contradictions marquées (y = -1, écartées)."""
    fam = ev["family"].astype("string").str.strip().str.lower().str.replace(r"[\s\-]+", "_", regex=True)
    fam = fam.map(FAMILY_MAP).fillna("benign")
    lab = pd.to_numeric(ev["label"], errors="coerce").fillna(0).astype(int)
    contradiction = ((lab == 1) & (fam == "benign")) | ((lab == 0) & (fam != "benign"))
    ev["fam"] = fam.where(~contradiction, "conflit")
    return ev

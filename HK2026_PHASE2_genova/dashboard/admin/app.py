#!/usr/bin/env python3
"""Console d'administration « Sentinelle » — MODÈLE DE DÉPART (bibliothèque standard Python uniquement).

    HK_RESULTATS=<dossier> HK_SOUMISSION=<votre soumission> python dashboard/admin/app.py
    puis http://127.0.0.1:8080

Lit dans HK_RESULTATS : predictions.csv, alertes.jsonl, qualite.json (sorties de predict.py) ;
dans HK_SOUMISSION : rapport_validation.json ;
écrit chaque décision dans HK_DECISIONS (JSON Lines : une ligne ajoutée par décision, jamais modifiée).

Quatre tableaux de décision (SUJET.md) :
  D1 Qualité des journaux   — peut-on exploiter les journaux reçus ?
  D2 Santé du modèle        — peut-on se fier aux scores aujourd'hui ?
  D3 Alertes à traiter      — que fait l'analyste maintenant ?
  D4 Mise en production     — peut-on déployer cette version ?
Les règles et seuils ci-dessous sont des EXEMPLES : remplacez-les par les vôtres et
justifiez-les (MODEL_CARD.md). Gardez : la question, 3 indicateurs au moins avec leur
valeur habituelle, la décision proposée, le pourquoi en une phrase, et l'enregistrement.
"""

from __future__ import annotations

import csv
import html
import json
import os
import threading
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

RESULTATS = Path(os.environ.get("HK_RESULTATS", "resultats"))
SOUMISSION = Path(os.environ.get("HK_SOUMISSION", Path(__file__).resolve().parents[2]))
DECISIONS = Path(os.environ.get("HK_DECISIONS", "decisions.jsonl"))
PORT = int(os.environ.get("HK_PORT", "8080"))
PAGE = 50
CHOIX = {"valider": "Valider (vraie attaque)", "rejeter": "Rejeter (faux positif)", "escalader": "Escalader"}
CHOIX_TABLEAU = {"accepter": "Accepter la proposition", "refuser": "Refuser la proposition"}
LOCK = threading.Lock()
COULEUR = {"vert": "#1b7f3b", "orange": "#b26a00", "rouge": "#b3261e", "gris": "#666"}


def lire_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def lire_jsonl(path: Path) -> list[dict]:
    rows: list[dict] = []
    try:
        with path.open(encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        pass
    return rows


class Donnees:
    """Chargées une fois (et sur /recharger) : predictions.csv peut compter des millions de lignes."""

    def __init__(self) -> None:
        self.recharger()

    def recharger(self) -> None:
        self.qualite = lire_json(RESULTATS / "qualite.json")
        self.validation = lire_json(SOUMISSION / "rapport_validation.json") or {}
        self.alertes = lire_jsonl(RESULTATS / "alertes.jsonl")
        self.familles: Counter[str] = Counter()
        self.evenements = 0
        try:
            with (RESULTATS / "predictions.csv").open(encoding="utf-8", newline="") as f:
                for row in csv.DictReader(f):
                    self.evenements += 1
                    if row.get("family", "benign") != "benign":
                        self.familles[row["family"]] += 1
        except OSError:
            pass


def decisions() -> list[dict]:
    return lire_jsonl(DECISIONS)


def enregistrer(entree: dict) -> None:
    entree["quand_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with LOCK:
        DECISIONS.parent.mkdir(parents=True, exist_ok=True)
        with DECISIONS.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entree, ensure_ascii=False) + "\n")


# ---------------------------------------------------------------------------
# Règles de décision (EXEMPLES à remplacer)
# ---------------------------------------------------------------------------

def pct(a: float, b: float) -> str:
    return f"{100 * a / b:.2f} %" if b else "—"


def d1_qualite(q: dict | None) -> dict:
    t = {"id": "D1", "titre": "Qualité des journaux", "question": "Peut-on exploiter les journaux reçus ?"}
    if not q:
        return t | {"decision": "Inconnu : qualite.json absent", "couleur": "gris", "indicateurs": [], "pourquoi": ""}
    taux, seuils = q.get("taux") or {}, q.get("seuils") or {}
    dec_code = q.get("decision", "?")
    libelle = {"exploiter": ("Exploiter", "vert"),
               "exploiter_avec_reserve": ("Exploiter avec réserve (champs et collecteurs signalés)", "orange"),
               "quarantaine": ("Mettre en quarantaine et faire corriger le collecteur en cause", "rouge")}
    dec, c = libelle.get(dec_code, (f"Inconnu : {dec_code}", "gris"))

    def ligne(nom: str, cle: str, compte: str) -> tuple:
        return (nom, f"{q.get(compte, 0):,} ({100 * taux.get(cle, 0):.2f} %)",
                f"seuil de réserve : {100 * seuils.get(cle, 0):.2f} % · quarantaine : 5 %")
    pire_coll = max((q.get("par_collecteur") or {}).items(),
                    key=lambda kv: (kv[1].get("ip_invalides", 0) + kv[1].get("horodatages_irrecuperables", 0))
                    / max(kv[1].get("evenements", kv[1].get("lignes", 1)), 1), default=("—", {}))
    ind = [
        ("Lignes lues / événements distincts", f"{q.get('lignes_lues', 0):,} / {q.get('evenements_uniques', 0):,}", "—"),
        ligne("Doublons fusionnés", "doublons", "doublons_supprimes"),
        ligne("Horodatages irrécupérables", "dates", "horodatages_irrecuperables"),
        ligne("IP invalides (après correction)", "ip", "ip_invalides"),
        ligne("Tailles HTTP invalides (part du HTTP)", "octets", "octets_invalides"),
        ("Dates en heure de Paris converties en UTC", f"{q.get('dates_heure_locale_converties', 0):,}", "collecteur legacy-syslog"),
        ("Collecteur le plus dégradé", str(pire_coll[0]), "—"),
    ]
    return t | {"decision": dec, "couleur": c, "indicateurs": ind, "pourquoi": q.get("motif", "")}


def d2_modele(v: dict, d: Donnees) -> dict:
    t = {"id": "D2", "titre": "Santé du modèle", "question": "Peut-on se fier aux scores aujourd'hui ?"}
    s = (v.get("seuils_decision") or {}).get("D2", {})
    seuil_ap, seuil_rouge = s.get("ap_famille_min", 0.5), s.get("map_min", 0.3)
    ap = {f: a for f, a in (v.get("ap_par_famille") or {}).items() if isinstance(a, (int, float))}
    faibles = sorted(f for f, a in ap.items() if a < seuil_ap)
    moyenne = sum(ap.values()) / len(ap) if ap else 0.0
    part = sum(d.familles.values()) / d.evenements if d.evenements else 0.0
    part_val = v.get("part_attaques_validation")
    derive = isinstance(part_val, (int, float)) and part_val > 0 and not (part_val / 3 <= part <= part_val * 3)
    if not ap:
        dec, c = "Inconnu : rapport_validation.json absent ou incomplet", "gris"
    elif moyenne < seuil_rouge:
        dec, c = "Ne pas utiliser seul : revenir aux règles manuelles", "rouge"
    elif faibles or derive:
        motif = ", ".join(faibles) if faibles else "dérive de la part d'alertes"
        dec, c = f"En service sous surveillance ({motif})", "orange"
    else:
        dec, c = "En service", "vert"
    ind = [
        ("Précision moyenne (validation temporelle)", f"{moyenne:.3f}", f"rouge sous {seuil_rouge}"),
        ("Familles sous le seuil", ", ".join(faibles) or "aucune", f"seuil : {seuil_ap} par famille"),
        ("Part d'événements classés « attaque » aujourd'hui", f"{100 * part:.2f} %",
         f"validation : {100 * part_val:.2f} % (×3 toléré)" if isinstance(part_val, (int, float)) else "—"),
        ("Événements « unknown » aujourd'hui", f"{d.familles.get('unknown', 0):,}", "—"),
        ("Répartition par famille", ", ".join(f"{k} {n:,}" for k, n in d.familles.most_common()) or "—", "—"),
    ]
    pourquoi = (f"Précision moyenne {moyenne:.3f} en validation ; familles sous {seuil_ap} : {', '.join(faibles) or 'aucune'} ; "
                f"{100 * part:.2f} % d'événements classés attaque aujourd'hui.")
    return t | {"decision": dec, "couleur": c, "indicateurs": ind, "pourquoi": pourquoi}


def d3_alertes(d: Donnees, journal: list[dict]) -> dict:
    t = {"id": "D3", "titre": "Alertes à traiter", "question": "Que fait l'analyste maintenant ?"}
    traitees = {e.get("event_id") for e in journal}
    en_attente = [a for a in d.alertes if a.get("event_id") not in traitees]
    inconnues = [a for a in en_attente if a.get("family") == "unknown"]
    actions = Counter(a.get("action_proposee") or "—" for a in en_attente)
    if inconnues:
        dec, c = f"Examiner d'abord les {len(inconnues)} alertes « inconnu »", "rouge"
    elif en_attente:
        dec, c = f"Traiter les {len(en_attente)} alertes en attente, par priorité", "orange"
    else:
        dec, c = "Rien en attente", "vert"
    ind = [
        ("Alertes du budget", f"{len(d.alertes):,}", f"au plus 250 par jour"),
        ("En attente de décision", f"{len(en_attente):,}", "—"),
        ("Famille inconnue", f"{len(inconnues):,}", "—"),
        ("Actions proposées", ", ".join(f"{k} {n}" for k, n in actions.most_common(5)) or "—", "—"),
    ]
    return t | {"decision": dec, "couleur": c, "indicateurs": ind,
                "pourquoi": "Une attaque inconnue n'a pas de procédure : elle passe avant les autres."}


def d4_production(v: dict) -> dict:
    t = {"id": "D4", "titre": "Mise en production", "question": "Peut-on déployer cette version ?"}
    tp, tt, mem = v.get("temps_predict_s"), v.get("temps_train_s"), v.get("memoire_max_mo")
    repro = v.get("reproductibilite_ecart_map")
    eta = v.get("ecart_temporel_aleatoire") or {}
    num = lambda x: isinstance(x, (int, float))
    ecart = (eta.get("aleatoire") - eta.get("temporel")) if num(eta.get("aleatoire")) and num(eta.get("temporel")) else None
    conds = {
        "prédiction < 900 s": num(tp) and tp < 900,
        "entraînement < 2 700 s": num(tt) and tt < 2700,
        "mémoire < 8 192 Mo": num(mem) and mem < 8192,
        "réentraînement à ± 0,02": num(repro) and abs(repro) <= 0.02,
        "écart aléatoire − temporel ≤ 0,15": ecart is not None and ecart <= 0.15,
    }
    bloquants = [k for k in list(conds)[:3] if not conds[k]]
    manque = [k for k, ok in conds.items() if not ok]
    if bloquants:
        dec, c = "Ne pas déployer", "rouge"
    elif manque:
        dec, c = "Déployer avec réserves", "orange"
    else:
        dec, c = "Déployer", "vert"
    ind = [("Temps de prédiction (s)", str(tp), "limite : 900"), ("Temps d'entraînement (s)", str(tt), "limite : 2 700"),
           ("Mémoire maximale (Mo)", str(mem), "limite : 8 192"), ("Écart de mAP entre deux entraînements", str(repro), "limite : 0,02"),
           ("mAP temporel / aléatoire", " / ".join(f"{x:.3f}" if num(x) else "non mesuré" for x in (eta.get("temporel"), eta.get("aleatoire"))), "écart ≤ 0,15 (sinon fuite probable)")]
    return t | {"decision": dec, "couleur": c, "indicateurs": ind,
                "pourquoi": ("Conditions non remplies ou non mesurées : " + ", ".join(manque)) if manque
                else "Toutes les limites officielles et contrôles de fuite sont respectés (valeurs mesurées)."}


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------

STYLE = """body{font-family:system-ui,sans-serif;margin:0;background:#f5f6f8;color:#1d1d1f}
nav{background:#1d2b44;padding:10px 20px}nav a{color:#fff;margin-right:18px;text-decoration:none}
main{padding:20px;max-width:1200px;margin:auto}.grille{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.carte{background:#fff;border-radius:8px;padding:16px;box-shadow:0 1px 3px #0002}
.dec{color:#fff;padding:8px 12px;border-radius:6px;font-weight:600;margin:8px 0}
table{border-collapse:collapse;width:100%;background:#fff}td,th{border-bottom:1px solid #ddd;padding:6px;text-align:left;vertical-align:top;font-size:14px}
input,select{font:inherit;padding:3px}small{color:#555}"""


def e(x: object) -> str:
    return html.escape(str(x), quote=True)


def gabarit(titre: str, corps: str) -> bytes:
    return (f"<!doctype html><html lang=fr><meta charset=utf-8><title>{e(titre)}</title><style>{STYLE}</style>"
            f"<nav><a href=/>Tableaux de décision</a><a href=/alertes>Alertes</a><a href=/journal>Journal</a>"
            f"<a href=/recharger>Recharger les données</a></nav><main><h1>{e(titre)}</h1>{corps}</main></html>").encode()


def carte(t: dict) -> str:
    lignes = "".join(f"<tr><td>{e(a)}</td><td><b>{e(b)}</b></td><td><small>{e(c)}</small></td></tr>" for a, b, c in t["indicateurs"])
    choix = "".join(f"<option value={k}>{e(v)}</option>" for k, v in CHOIX_TABLEAU.items())
    return (f"<div class=carte><h2>{e(t['id'])} · {e(t['titre'])}</h2><p><i>{e(t['question'])}</i></p>"
            f"<table>{lignes}</table><div class=dec style='background:{COULEUR[t['couleur']]}'>Décision proposée : {e(t['decision'])}</div>"
            f"<p>{e(t['pourquoi'])}</p><form method=post action=/decision><input type=hidden name=event_id value={e(t['id'])}>"
            f"<input type=hidden name=proposition value='{e(t['decision'])}'><select name=decision>{choix}</select> "
            f"<input name=motif placeholder=motif required> <input name=auteur placeholder=auteur required size=10> "
            f"<button>Enregistrer</button></form></div>")


class Handler(BaseHTTPRequestHandler):
    donnees: Donnees

    def envoyer(self, corps: bytes, code: int = 200, ctype: str = "text/html; charset=utf-8") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def do_GET(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        d = self.donnees
        if url.path == "/":
            journal = decisions()
            cartes = [d1_qualite(d.qualite), d2_modele(d.validation, d), d3_alertes(d, journal), d4_production(d.validation)]
            self.envoyer(gabarit("Sentinelle — tableaux de décision", "<div class=grille>" + "".join(map(carte, cartes)) + "</div>"))
        elif url.path == "/alertes":
            brut = (parse_qs(url.query).get("page") or ["0"])[0]
            page = int(brut) if brut.isdigit() else 0
            traitees = {x.get("event_id") for x in decisions()}
            attente = [a for a in d.alertes if a.get("event_id") not in traitees]
            choix = "".join(f"<option value={k}>{e(v)}</option>" for k, v in CHOIX.items())
            lignes = []
            for a in attente[page * PAGE:(page + 1) * PAGE]:
                fact = "<br>".join(e(f.get("phrase", f)) for f in a.get("facteurs") or [])
                lignes.append(
                    f"<tr><td>{e(a.get('timestamp'))}</td><td>{e(a.get('family'))}</td><td>{e(round(float(a.get('score', 0)), 3))}</td>"
                    f"<td>{fact or '<small>aucun facteur</small>'}</td><td>{e(a.get('action_proposee'))}<br><small>{e(a.get('pourquoi'))}</small></td>"
                    f"<td><form method=post action=/decision><input type=hidden name=event_id value='{e(a.get('event_id'))}'>"
                    f"<input type=hidden name=proposition value='{e(a.get('action_proposee'))}'><select name=decision>{choix}</select><br>"
                    f"<input name=motif placeholder=motif required><br><input name=auteur placeholder=auteur required size=10> "
                    f"<button>OK</button></form></td></tr>")
            nav = f"<p>{len(attente):,} alertes en attente · page {page + 1} · <a href='/alertes?page={page + 1}'>suivante</a></p>"
            self.envoyer(gabarit("Alertes à traiter", nav + "<table><tr><th>Quand (UTC)</th><th>Famille</th><th>Score</th>"
                                 "<th>Pourquoi (3 facteurs)</th><th>Action proposée</th><th>Décision</th></tr>" + "".join(lignes) + "</table>"))
        elif url.path == "/journal":
            lignes = "".join(f"<tr><td>{e(x.get('quand_utc'))}</td><td>{e(x.get('event_id'))}</td><td>{e(x.get('decision'))}</td>"
                             f"<td>{e(x.get('proposition'))}</td><td>{e(x.get('motif'))}</td><td>{e(x.get('auteur'))}</td></tr>"
                             for x in reversed(decisions()))
            self.envoyer(gabarit("Journal des décisions", "<table><tr><th>Quand (UTC)</th><th>Objet</th><th>Décision</th>"
                                 "<th>Proposition</th><th>Motif</th><th>Auteur</th></tr>" + lignes + "</table>"))
        elif url.path == "/recharger":
            d.recharger()
            self.send_response(303)
            self.send_header("Location", "/")
            self.end_headers()
        elif url.path == "/sante":
            self.envoyer(json.dumps({"ok": True, "evenements": d.evenements, "alertes": len(d.alertes)}).encode(),
                         ctype="application/json")
        else:
            self.envoyer(gabarit("Introuvable", "<p>Page inconnue.</p>"), 404)

    def do_POST(self) -> None:  # noqa: N802
        if urlparse(self.path).path != "/decision":
            self.envoyer(gabarit("Introuvable", ""), 404)
            return
        taille = min(int(self.headers.get("Content-Length", 0)), 10_000)
        champs = {k: v[0].strip()[:500] for k, v in parse_qs(self.rfile.read(taille).decode("utf-8", "replace")).items()}
        valides = set(CHOIX) | set(CHOIX_TABLEAU)
        if champs.get("decision") not in valides or not champs.get("motif") or not champs.get("auteur") or not champs.get("event_id"):
            self.envoyer(gabarit("Décision refusée", "<p>Décision, motif et auteur sont obligatoires.</p>"), 400)
            return
        enregistrer({k: champs.get(k) for k in ("event_id", "decision", "proposition", "motif", "auteur")})
        self.send_response(303)
        self.send_header("Location", "/alertes" if champs["event_id"] not in {"D1", "D2", "D3", "D4"} else "/")
        self.end_headers()


def main() -> None:
    Handler.donnees = Donnees()
    print(f"Console sur http://0.0.0.0:{PORT} — résultats : {RESULTATS} — journal : {DECISIONS}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()

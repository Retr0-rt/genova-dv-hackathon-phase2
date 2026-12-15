# Équipe « genova » — Phase 2 Sentinelle

## 1. Rejouer notre travail

```bash
python -m pip install -r requirements.txt            # versions exactes du kit, aucune dépendance ajoutée
python train.py --data <dossier Dataset>             # recrée model.joblib (durée mesurée : voir rapport_validation.json)
python predict.py --input <fichier.parquet> --output predictions.csv \
    --explain alertes.jsonl --quality qualite.json   # durée mesurée sur test_public : voir rapport_validation.json
```

Mesures de validation (outils du kit, sans modification) :

```bash
python KIT/valider.py preparer --data Dataset --out travail/v4          # apprendre 2→18, valider 19→22
python train.py --data travail/v4 --out travail/model_v4.joblib
python predict.py --model travail/model_v4.joblib --input travail/v4/entree.parquet --output travail/v4/pred.csv \
    --explain travail/v4/al.jsonl --quality travail/v4/q.json
python KIT/valider.py mesurer --validation travail/v4 --pred travail/v4/pred.csv --json travail/v4/mesures.json
python scripts/preparer_aleatoire.py --data Dataset --out travail/aleatoire            # témoin aléatoire
python train.py --data travail/v4 --exclure-famille lateral_movement --out travail/m_inc.joblib  # famille inédite
python scripts/mesurer_inconnu.py --validation travail/v4 --pred <pred.csv> --famille lateral_movement --out inconnu.json
python scripts/construire_rapport.py --mesures … --out rapport_validation.json
```

## 2. Console d'administration et Grafana

Depuis la racine de la soumission, avec le dossier contenant `predictions.csv`, `alertes.jsonl` et `qualite.json` :

```bash
HK_RESULTATS="$PWD/resultats" docker compose -f dashboard/docker-compose.yml up -d --pull never
```

- Console : http://127.0.0.1:8080 — tableaux D1 à D4 (question, indicateurs avec seuil, décision proposée en
  couleur, pourquoi chiffré), file des alertes D3 avec les 3 facteurs et l'action proposée, journal des décisions
  (ajout seul : date UTC, auteur, motif).
- Grafana : http://127.0.0.1:3000 — une rangée par tableau, décision en tête de rangée, alertes par heure.
- Images : uniquement celles de la Phase 1 (`hk2026/python:3.12.11-slim`, `hk2026/timescaledb:2.18.2-pg16`, `hk2026/grafana:12.1.0`).
- Autres résultats : `docker compose -f dashboard/docker-compose.yml down -v`, changer `HK_RESULTATS`, relancer.

## 3. Organisation du dossier

| Fichier | Rôle |
|---|---|
| `predict.py` | contrat : nettoyage, variables, score, famille, priorité, alertes expliquées, rapport qualité |
| `train.py` | recrée `model.joblib` (graine 42), jour par jour |
| `sentinelle/clean.py` | nettoyage unique partagé (dates, fuseau de Paris, IP, unités, doublons, catégories, étiquettes) |
| `sentinelle/features.py` | variables par événement et par groupe (IP, /24, compte, serveur, route ; 5 min / 1 h / jour) |
| `sentinelle/models.py` | HistGradientBoosting multiclasse + IsolationForest par source, décision de famille |
| `sentinelle/ranking.py` | priorité diversifiée entre incidents, 250 alertes par jour |
| `sentinelle/explain.py` | 3 facteurs par sensibilité locale, actions proposées |
| `scripts/` | préparation du témoin aléatoire, mesure « famille inédite », assemblage du rapport |
| `rapport_validation.json` | mesures réelles de notre validation |
| `MODEL_CARD.md` | fiche modèle |
| `dashboard/` | console + Grafana |
| `presentation/` | diapositives (12 au plus) |

## 4. Outils d'assistance utilisés

| Outil | Pour quoi faire | Ce que nous avons vérifié nous-mêmes |
|---|---|---|
| Claude (Anthropic), assistant de code | exploration des données, écriture du code de nettoyage, des variables, du modèle et des scripts de mesure, première rédaction de la documentation | chaque défaut mesuré sur les données, les chiffres de validation relancés avec `KIT/valider.py`, les sorties contrôlées avec `KIT/check_submission.py` |
| Astra (plan de réalisation) | plan de travail de l'équipe (GENOVA_PHASE2_AGENT.md) | chaque étape exécutée et mesurée par nous ; écarts au plan signalés |
| Code repris | gabarits du kit (`dashboard_template`, `submission_template`) | règles de décision remplacées par les nôtres |

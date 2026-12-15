# Console d'administration et Grafana — modèle de départ

Ce dossier **fonctionne tel quel** avec la baseline : copiez-le dans votre soumission sous le nom `dashboard/`, puis remplacez les règles d'exemple par les vôtres (SUJET.md, « Les tableaux de décision » et partie 4).

| Élément | Rôle | Fichier |
|---|---|---|
| console d'administration | les 4 tableaux de décision D1–D4, la file des alertes, l'enregistrement des décisions (auteur, motif, date UTC) | `admin/app.py` (bibliothèque standard Python, aucune dépendance) |
| base PostgreSQL | reçoit `predictions.csv`, `alertes.jsonl`, `qualite.json` et `rapport_validation.json` au premier démarrage | `db/init/01-charger.sh` |
| Grafana | une rangée par tableau de décision, la décision proposée en tête de rangée | `grafana/dashboards/sentinelle.json` |

Images utilisées : **uniquement** celles du dossier d'images de la Phase 1 (`hk2026/python:3.12.11-slim`, `hk2026/timescaledb:2.18.2-pg16`, `hk2026/grafana:12.1.0`). Le jury les a déjà ; son réseau est coupé.

## Lancer (depuis la racine de votre soumission)

```bash
mkdir -p resultats
python predict.py --input ../Dataset/test_public.parquet --output resultats/predictions.csv \
                  --explain resultats/alertes.jsonl --quality resultats/qualite.json
HK_RESULTATS="$PWD/resultats" docker compose -f dashboard/docker-compose.yml up -d --pull never
```

PowerShell :

```powershell
New-Item -ItemType Directory -Force resultats
python predict.py --input ..\Dataset\test_public.parquet --output resultats\predictions.csv --explain resultats\alertes.jsonl --quality resultats\qualite.json
$env:HK_RESULTATS = "$PWD\resultats"; docker compose -f dashboard/docker-compose.yml up -d --pull never
```

Console : <http://127.0.0.1:8080> · Grafana : <http://127.0.0.1:3000> (lecture sans compte).

Pour charger d'autres résultats : `docker compose -f dashboard/docker-compose.yml down -v`, puis relancer `up` (la base est chargée au premier démarrage seulement). Sans Docker, la console seule : `HK_RESULTATS=resultats python dashboard/admin/app.py`.

## Ce que fait le jury

Il exécute votre `predict.py` sur ses données cachées, puis lance **cette même commande** avec `HK_RESULTATS` pointant vers ses propres sorties. Vos tableaux doivent donc se construire **uniquement** à partir de ces fichiers et de votre `rapport_validation.json` : rien de calculé à l'avance, rien en dur.

## Ce que vous pouvez changer

Tout, y compris la technologie (une autre bibliothèque Python livrée en roues dans `wheels/`, une autre source de données Grafana), **à condition de garder** : la commande de lancement ci-dessus, les ports 8080 et 3000 sur `127.0.0.1`, les images de la Phase 1, le démarrage en moins de 3 minutes, et l'enregistrement de chaque décision dans un journal qu'on ne peut que compléter.

Fins de ligne : `db/init/01-charger.sh` doit rester en LF (le fichier `.gitattributes` s'en charge avec Git).

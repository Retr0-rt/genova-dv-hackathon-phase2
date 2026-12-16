<div align="center">

# GENOVA · Sentinelle

**Machines recognize the patterns. People decide.**

🏆 **Winning team — HK2026 Dataverse 5.0**

![Python](https://img.shields.io/badge/Python-3.12-075BDF)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.8-075BDF)
![CPU only](https://img.shields.io/badge/runs-offline%20%C2%B7%20CPU%20only-10264B)
![mAP](https://img.shields.io/badge/mAP-0.415%20%E2%86%92%200.732-D52240)

<img src="docs/images/slide-opening.png" width="820" alt="Opening slide: past a certain point, ability stops deciding">

</div>

---

## The problem

A public service produces **327,000 security events a day** (web requests, SSH sign-ins, database activity). That data must stay **secure** against attackers, **private** for the people behind it, and **operational** for the service. An analyst can review about **250 alerts a day**: 0.08 % of the stream.

<p align="center"><img src="docs/images/slide-problem.png" width="820" alt="The problem: secure, private, operational, and two ways to defend it"></p>

We solved it in two phases:

| | Approach | What it does |
|---|---|---|
| **Phase 1** | Programs check, humans hunt | Signed ingestion, proof of work, replay protection, Merkle proofs, chain of custody, WORM archives, per-subject encryption and crypto-erasure. Proves a log is **authentic**, but cannot tell whether it **describes an attack**. |
| **Phase 2 — this repo** | AI recognizes, humans decide | A model reads the behavior hidden in millions of authentic logs and ranks the 250 alerts that deserve a human's attention, each with **three reasons** and a **proposed action**. The analyst makes the final call. |

## How Sentinelle works

```
raw, dirty logs ──► one cleaning pipeline ──► 62 behavioral features ──► two signals ──► ranking ──► 250 explained alerts / day
 (3 sources,         (6 date formats, Paris      (per IP, /24, user,       HistGradient-     score ÷ (1 + rank      + data-quality report
  2 schemas)          local time → UTC, IPs,      server, route over        Boosting +        in incident group)     + console & Grafana
                      units, duplicates)          5 min / 1 h / 1 day)      IsolationForest
```

- **Cleaning** — one function shared by training and prediction: old and new schemas, six timestamp formats (including Paris local time with the daylight-saving switch), IPs written with leading zeros, ports or `::ffff:`, byte sizes as `2.4 kB`, sentinels `-1` / `4294967295`, duplicate pairs merged field by field, 36 spellings of 8 attack families.
- **Features** — behavior of groups, not isolated events: distinct SSH servers reached by one account, failures suffered by one server, accounts targeted from one /24 network… computed only inside the file received.
- **Models** — a multiclass HistGradientBoosting (benign + 7 known families) and one IsolationForest per source to flag the **unknown**. `suspicion = max(1 − P(benign), λ × novelty)`.
- **Ranking** — the first alert of an incident keeps its score, repeats move down the queue, so different campaigns all reach the analyst.
- **Explanations** — local sensitivity: each feature is replaced by its typical benign value and the score is recomputed; the three biggest drops become plain-language reasons.

## Results

Temporal validation with the organizers' official tool (train March 2–18, validate March 19–22):

| | Official baseline | **Sentinelle** |
|---|---:|---:|
| Mean average precision | 0.415 | **0.732** |
| Known campaigns reaching the daily top 250 | 32 % | **100 %** |
| Macro F1 | 0.587 | **0.949** |

<p align="center"><img src="docs/images/slide-results.png" width="820" alt="Average precision per attack family, baseline vs Sentinelle"></p>

| Constraint | Measured | Limit |
|---|---:|---:|
| Training (21 days) | 598 s | 2,700 s |
| Prediction (1.5 M raw rows) | 175 s | 900 s |
| Peak memory | 3,232 MB | 8,192 MB |
| Reproducibility gap (two clean retrains) | 0.000 | 0.020 |

**Honest limits.** Exfiltration (AP 0.42) and lateral movement (0.63) remain the hardest families: legitimate admins also reach many servers, employees also export data. A family never seen in training is poorly detected (1 campaign out of 7 in our simulation). That is why Sentinelle **proposes** and never **acts**: every restriction needs a human decision. Details in the [model card](HK2026_PHASE2_genova/MODEL_CARD.md).

## The analyst's console and Grafana

Four boards, each answering one question and ending with a proposed decision:

| Board | Question | Example decision |
|---|---|---|
| **D1 · Data quality** | Can we use today's logs? | *Exploiter* |
| **D2 · Model health** | Can we trust the scores today? | *Under surveillance* (exfiltration) |
| **D3 · Alerts** | What does the analyst do now? | *Examine the unknown alerts first* |
| **D4 · Production** | Can we deploy this version? | *Deploy* |

<p align="center"><img src="docs/images/grafana-d1-d2.png" width="820" alt="Grafana boards D1 and D2"></p>
<p align="center"><img src="docs/images/grafana-d3.png" width="820" alt="Grafana board D3: alerts to process"></p>
<p align="center"><img src="docs/images/console-alerts.png" width="820" alt="Console: alerts with three reasons and a proposed action"></p>
<p align="center"><img src="docs/images/console-decision.png" width="820" alt="Console: the analyst records a decision with a reason"></p>

Every decision is written to an append-only journal: UTC time, author, reason, proposed action, final decision.

## Run it

Python 3.12, CPU only, fully offline. The competition dataset is not distributed with this repository.

```bash
cd HK2026_PHASE2_genova
python -m pip install -r requirements.txt

# score a day (or up to four) of raw logs with the trained model
python predict.py --input logs.parquet --output predictions.csv \
                  --explain alertes.jsonl --quality qualite.json

# retrain from the 21 training days
python train.py --data <Dataset folder>

# console (port 8080) + Grafana (port 3000) on those results
HK_RESULTATS="$PWD/resultats" docker compose -f dashboard/docker-compose.yml up -d --pull never
```

Full commands, validation protocol and file layout (in French): [`HK2026_PHASE2_genova/README.md`](HK2026_PHASE2_genova/README.md).

## Repository

```
HK2026_PHASE2_genova/
├── predict.py, train.py          entry points
├── sentinelle/                   clean · features · models · ranking · explain
├── model.joblib                  final model (trained on 21 days)
├── rapport_validation.json       every measured number above
├── MODEL_CARD.md                 data, method, validation, limits, ethics
├── dashboard/                    analyst console + Grafana + TimescaleDB
├── scripts/                      random-split control, unseen-family test, report builder
└── presentation/                 the pitch deck (PDF)
```

## Team GENOVA

| | Background | Wanted |
|---|---|---|
| **Abdelhamid Irkha** | Intelligent Networks and Cybersecurity Engineering | Security |
| **Mohamed Daibbar** | Software and Data Engineering | A service that works |
| **Cherif Madani** | Information Systems Governance and Management | Privacy |

Built with AI assistants (declared in the [submission README](HK2026_PHASE2_genova/README.md#4-outils-dassistance-utilisés)); every number was measured and checked by the team.

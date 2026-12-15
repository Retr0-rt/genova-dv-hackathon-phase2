# Fiche modèle — équipe « genova » · Sentinelle

> Chaque chiffre provient d'un fichier produit par notre code (`rapport_validation.json`, `qualite.json`,
> sorties de `KIT/valider.py`).

## 0. Nettoyage des données

Une seule fonction `sentinelle/clean.py:clean`, appelée à l'identique par `train.py` et `predict.py`.

| Défaut trouvé | Collecteurs | Lignes (test_public) | Traitement et raison |
|---|---|---:|---|
| Doublons (`event_id` répété, toujours par paires) | tous | 36 861 | **fusion par coalescence** champ par champ (une copie a parfois `user_agent` vide ou une autre écriture de date) ; ordre de fusion stable, indépendant de l'ordre d'entrée |
| 6 formats de date (ISO `Z`, ISO `+00:00`, epoch ms, `JJ/MM/AAAA`, ISO sans fuseau) | tous | — | parseur par motif |
| Heure locale | legacy-syslog | 195 675 converties | `JJ/MM/AAAA` = **Europe/Paris** : UTC+1 vérifié sur ≈ 5 000 paires de doublons legacy↔epoch, 25 jours, 0 exception ; règle UE codée (CEST à partir du 29/03/2026 01:00 UTC), sans dépendance à tzdata |
| Dates irrécupérables (`''`, `NULL`, `N/A`, `0000-00-00`, `1970-01-01`) | tous | 4 458 | marquées manquantes ; l'événement est noté mais exclu du classement quotidien |
| IP : zéros de tête, `::ffff:`, `:port`, espaces | surtout legacy | corrigées | ramenées à l'IPv4 canonique |
| IP impossibles (`-`, `unknown`, vide, octet > 255) | tous | 5 236 restantes | manquantes ; jamais regroupées entre elles |
| `bytes_out` : `15 320`, `15,320`, `2.4 kB` / `295 B` (base 1024), sentinelles −1 et 4 294 967 295, `NaN` | web, legacy | 12 634 invalides | convertis ; sentinelles = manquant |
| `duration_ms` en **secondes** | pg-audit (db) | toutes | ×1000 (médiane 0,0027 contre 37,7 ms ailleurs) |
| `param_special_ratio` en **%** | legacy-syslog | toutes | ÷100 (médiane 2,3 contre 0,024) |
| Sentinelles −1 (`duration_ms`, `param_len`, `rows_returned`) | — | 7 330 | manquantes |
| Catégories (`HTTP`/` http`/`pg`/`sshd`…, `200 OK`/`200.0`, `pubkey`/`pwd`, `Accepted`/`Invalid user`, `0/false/no`, `.prod.shop.internal`, `%7Bid%7D`, `U_` majuscule, anonymes) | tous | — | dictionnaires de synonymes explicites |

- Schéma ancien (2→8 mars) : `client_ip→src_ip`, `host→dst_host`, `ua→user_agent` ; collecteur reconstruit (`JJ/MM/AAAA` ⇒ legacy-syslog, sinon selon la source).
- Étiquettes : 36 graphies de `family` → 8 classes par dictionnaire. Contradictions `label`/`family` (2 993 en 2→18 mars) **écartées de l'apprentissage**, pas réétiquetées. `campaign_id` vide ne suffit pas à invalider une cible.

## 1. Ce que fait le modèle

`score` = suspicion (plus grand = plus suspect, ordre et non probabilité calibrée) ; `family` = famille connue,
`benign` ou `unknown` ; `priority` = ordre de présentation à l'analyste. Usage : trier le travail d'un analyste.
**Ne doit pas** déclencher d'action automatique contre une personne ou une adresse : toute action passe par D3.

## 2. Variables utilisées (62, liste exacte : `model.joblib["columns"]`)

| Groupe | Variables | Pourquoi |
|---|---|---|
| Événement | source, méthode, statut, route (60 plus fréquentes), gabarit SQL, type de client, résultat/méthode SSH, octets, durée, longueur et ratio spécial des paramètres, lignes SQL, erreur SQL, IP interne, anonyme, heure | contenu de la requête (sqli, web_scan) |
| IP × jour / heure / 5 min | événements, routes distinctes, taux 4xx/5xx, 404, comptes, échecs SSH, serveurs SSH, échecs login, octets, ratio spécial moyen, heures actives | brute_force, web_scan, credential_stuffing, lateral_movement |
| Réseau /24 × jour | IP actives, échecs login / SSH | attaques distribuées sur plusieurs adresses |
| Utilisateur × jour | événements, IP, octets, fiches clients, exports, lignes SQL, serveurs SSH, échecs login | exfiltration (volume d'un compte), lateral_movement |
| Serveur × jour / 5 min | échecs SSH subis, IP et comptes en échec, charge, IP distinctes | brute_force lent et distribué, ddos |
| Route × 5 min | charge, IP distinctes, taux 5xx, charge rapportée au jour | ddos |

Minimisation : IP, utilisateur et serveur ne servent que de **clés de comptage dans le fichier reçu** ; aucune
identité n'est stockée dans le modèle (seulement des quantiles agrégés du trafic légitime).

## 3. Validation

- Fenêtre finale : apprendre 2→18 mars, valider 19→22 (outil officiel `KIT/valider.py`, étiquettes bruitées).
- Fenêtre de développement : apprendre 2→14, valider 15→18 : mAP **0,809**, campagnes vues 1,00, F1 macro 0,937 (familles les plus faibles sur cette fenêtre : ddos 0,701, sqli 0,768).
- Reproductibilité : deux `train.py` dans deux dossiers neufs, même fenêtre → mAP 0,7318 et 0,7318, **écart 0,000**.

| Famille | AP baseline | **AP genova** | Campagnes vues (250/j) | F1 |
|---|---:|---:|---:|---:|
| brute_force | 0,817 | **0,935** | 1,00 | 0,990 |
| credential_stuffing | 0,178 | **0,750** | 1,00 | 0,965 |
| web_scan | 0,901 | **0,906** | 1,00 | 0,974 |
| sqli | 0,736 | **0,765** | 1,00 | 0,920 |
| ddos | 0,183 | **0,723** | 1,00 | 0,875 |
| exfiltration | 0,085 | **0,415** | 1,00 | 0,965 |
| lateral_movement | 0,004 | **0,628** | 1,00 | 0,950 |
| **moyenne** | 0,415 | **0,732** | **1,00** (baseline 0,32) | **0,949** |

- **Deux familles les plus faibles** : `exfiltration` (un employé légitime lit aussi des fiches clients ; seule
  l'intensité diffère, et les exports de fin de mois sont un piège légitime) et `lateral_movement` (14 à 49
  événements par campagne, mélangés à l'administration interne légitime).
- Comparaison : baseline du kit (variables par événement seulement) ci-dessus ; l'écart vient des agrégats de groupe.

## 4. Pas de fuite

1. **Étiquettes** : `label`, `family`, `campaign_id` ne sont lues que par `clean_family` pour former `y` ; la matrice vient de `build_features`, qui ne les reçoit pas.
2. **Historique** : aucun historique appris ; tout agrégat est calculé dans le fichier reçu.
3. **Fenêtres** : agrégats par jour / heure / 5 min UTC, identiques à l'entraînement (jour par jour) et en prédiction (1 à 4 jours).
4. **Validation** : temporelle. Écart mesuré : temporel **0,732** / aléatoire **0,364**. Le tirage aléatoire (19 % des événements de chaque jour, par `event_id`) disperse les groupes : nos agrégats par IP/compte/jour perdent leur sens. L'aléatoire n'est donc pas « trop beau », ce qui écarte une fuite par mémorisation de campagnes ; il confirme que la performance vient du contexte de groupe.
5. **Identifiants** : `event_id` sert uniquement de clé de sortie ; `session_id` n'est pas lu ; aucune variable ne dépend de l'ordre des lignes (comptes par groupes).

## 5. Priorité, explications et inconnu

- `priority = score / (1 + rang dans le groupe estimé)`, groupe = (jour, famille prédite, entité : serveur pour brute_force, compte pour exfiltration, serveur×heure pour ddos, IP sinon). Effet mesuré : campagnes vues 0,32 → 1,00.
- Explications : sensibilité locale — chaque variable remplacée par sa médiane légitime (même source), score complet recalculé ; les 3 plus fortes baisses sont les facteurs. Un effet nul est affiché tel quel (`effet_sur_score`), jamais inventé.
- `unknown` : IsolationForest par source (HTTP/SSH/DB) sur 28 agrégats de comportement, appris sur le légitime ; percentile sur une référence légitime indépendante. `unknown` si nouveauté forte et ressemblance aux familles connues insuffisante.
- Famille retirée de l'entraînement (lateral_movement, 156 événements, 7 campagnes en 19→22) : **seulement 1,3 % classés `unknown`, 1 campagne sur 7 dans les 250 alertes, AP 0,001** ; 0,13 % du trafic légitime classé `unknown` à tort. **Limite principale du système** : un mouvement latéral lent ressemble, événement par événement, à de l'administration SSH légitime ; la nouveauté par IsolationForest ne le sépare pas.

## 6. Tableaux de décision

| Tableau | Décision proposée si… | Seuils et raison |
|---|---|---|
| D1 | réserve si un taux de défaut > 2 × 95e percentile des 21 jours d'entraînement (min 1 %) ; quarantaine ≥ 5 % | au-delà, les agrégats de groupe deviennent faux |
| D2 | sous surveillance si une famille a AP < 0,5 ou si la part d'attaques du jour sort de [÷3 ; ×3] ; « ne pas utiliser seul » si mAP < 0,3 | 0,3 ≈ baseline à variables isolées |
| D3 | `unknown` traités en premier ; action proposée par famille (bloquer_ip, reinitialiser_comptes, limiter_debit, verifier_compte, isoler_machine, escalader) ; décision humaine obligatoire | aucune action automatique |
| D4 | ne pas déployer si une limite officielle est dépassée ou non mesurée ; réserves si reproductibilité > 0,02 ou écart aléatoire−temporel > 0,15 | limites du sujet |

## 7. Ressources et limites

- Mesures (rapport_validation.json, GNU time, 4 cœurs) : entraînement 21 jours **598 s** ; prédiction test_public (1 515 633 lignes) **175 s** ; mémoire max **3 232 Mo**.
- Limites : étiquettes de validation bruitées ; agrégats « journée entière » (pas du temps réel) ; un attaquant très lent sous les seuils d'un jour reste difficile ; risque de faux soupçon sur des employés (exfiltration) — d'où décision humaine et pseudonymes uniquement.
- Outils d'assistance : voir README.md.

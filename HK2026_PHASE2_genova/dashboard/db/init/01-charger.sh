#!/bin/sh
# Charge les sorties de predict.py (dossier HK_RESULTATS, monté sur /resultats) et
# rapport_validation.json (racine de la soumission, montée sur /soumission) dans PostgreSQL,
# pour Grafana. Exécuté UNE fois, au premier démarrage de la base (volume db-data vide).
# Fins de ligne : LF obligatoires (voir .gitattributes).
set -eu
P="psql -v ON_ERROR_STOP=1 --username $POSTGRES_USER --dbname $POSTGRES_DB"

$P <<'SQL'
CREATE TABLE predictions (event_id text, score double precision, family text, priority double precision);
CREATE TABLE alertes_brutes (doc jsonb);
CREATE TABLE qualite (doc jsonb);
CREATE TABLE validation (doc jsonb);
CREATE FUNCTION ts_sur(t text) RETURNS timestamptz LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN RETURN t::timestamptz; EXCEPTION WHEN others THEN RETURN NULL; END $$;
CREATE FUNCTION num_sur(j jsonb) RETURNS double precision LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN jsonb_typeof(j) = 'number' THEN (j #>> '{}')::double precision END $$;
CREATE VIEW alertes AS
SELECT doc->>'event_id' AS event_id,
       ts_sur(doc->>'timestamp') AS ts,
       coalesce(doc->>'family', doc->>'famille') AS famille,
       num_sur(doc->'score') AS score,
       doc->>'action_proposee' AS action,
       doc->>'pourquoi' AS pourquoi,
       (SELECT string_agg(f->>'phrase', ' · ')
          FROM jsonb_array_elements(CASE WHEN jsonb_typeof(doc->'facteurs') = 'array' THEN doc->'facteurs' ELSE '[]'::jsonb END) f
       ) AS facteurs
FROM alertes_brutes;
SQL

if [ -f /resultats/predictions.csv ]; then
  cols=$(head -n 1 /resultats/predictions.csv | tr -d '\r"')
  $P -c "\\copy predictions($cols) FROM '/resultats/predictions.csv' WITH (FORMAT csv, HEADER true)"
  $P -c "UPDATE predictions SET priority = score WHERE priority IS NULL"
  $P -c "CREATE INDEX ON predictions (family)"
fi

if [ -f /resultats/alertes.jsonl ]; then
  grep -v '^[[:space:]]*$' /resultats/alertes.jsonl | tr -d '\r' > /tmp/alertes.jsonl || true
  $P -c "\\copy alertes_brutes(doc) FROM '/tmp/alertes.jsonl' WITH (FORMAT csv, QUOTE E'\\x01', DELIMITER E'\\x02')"
fi

charger_json() {  # $1 = fichier, $2 = table
  if [ -f "$1" ]; then
    printf "INSERT INTO %s VALUES (:'doc'::jsonb);\n" "$2" | $P -v doc="$(cat "$1")"
  fi
}
charger_json /resultats/qualite.json qualite
charger_json /soumission/rapport_validation.json validation

touch "$PGDATA/.hk_charge"
echo "Sentinelle : données chargées."

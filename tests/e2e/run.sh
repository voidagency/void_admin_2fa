#!/usr/bin/env bash
# Tests de bout en bout de void_admin_2fa contre un site où le module est actif.
#
#   E2E_BASE_URL=https://site.ddev.site E2E_DRUSH="ddev drush" tests/e2e/run.sh [options de playwright test]
#
# Crée les comptes de test (mots de passe tirés au sort par le site, lus sur
# la sortie de drush, passés à Playwright par l'environnement du seul
# processus ; jamais en argument d'une commande, affichés ni écrits), lit les
# seuils de flood du site, vide les compteurs des comptes de test, lance
# Playwright, puis supprime les comptes et le rôle de test.
#
# Variables :
#   E2E_BASE_URL     adresse du site (obligatoire)
#   E2E_DRUSH        commande drush du site (obligatoire), ex. "ddev drush",
#                    "vendor/bin/drush --uri=https://site"
#   E2E_PATH_PREFIX  préfixe de langue des chemins, ex. /fr (défaut : aucun)
#   E2E_OUTPUT_DIR   captures (défaut : tests/e2e/test-results)
#   E2E_REPORT_DIR   rapport HTML (défaut : tests/e2e/playwright-report)
#   E2E_KEEP=1       garder les comptes de test après la suite
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
: "${E2E_BASE_URL:?E2E_BASE_URL manquant}"
: "${E2E_DRUSH:?E2E_DRUSH manquant}"
read -r -a drush <<<"$E2E_DRUSH"

# Dossier d'appel : « ddev drush » dépend du dossier courant, et la suite
# change de dossier (cd "$here") avant Playwright et le nettoyage.
origin="$PWD"
run_drush() { (cd "$origin" && "${drush[@]}" "$@" </dev/null); }

run_drush pm:list --status=enabled --field=name | grep -qx void_admin_2fa \
  || { echo "void_admin_2fa n'est pas actif sur ce site" >&2; exit 1; }

suffix="$(openssl rand -hex 3)"
role="e2e2fa_manager_$suffix"
# Compte:rôle (bash 3 compatible : pas de tableau associatif).
accounts="ADMIN:administrator EXISTING:webmaster RESET:webmaster FRONT: FLOODPW:webmaster FLOODCODE:webmaster"
names=()

# Vide les compteurs de flood des comptes de test (identifiant : uid, ou
# uid-IP selon les réglages).
clear_flood() {
  local list
  list="$(printf '"%s",' ${names[@]+"${names[@]}"} "e2e2fa_new_$suffix")"
  run_drush php:eval "foreach ([${list%,}] as \$n) { if (\$a = user_load_by_name(\$n)) { \Drupal::database()->delete('flood')->condition('identifier', [\$a->id()], 'IN')->execute(); \Drupal::database()->delete('flood')->condition('identifier', \$a->id() . '-%', 'LIKE')->execute(); } }" >/dev/null 2>&1 || true
}

cleanup() {
  clear_flood
  [[ "${E2E_KEEP:-}" == 1 ]] && return
  for name in ${names[@]+"${names[@]}"} "e2e2fa_new_$suffix"; do
    run_drush user:cancel --delete-content "$name" -y >/dev/null 2>&1 || true
  done
  run_drush role:delete "$role" -y >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Rôle des opérations de l'administrateur de test (créer des comptes,
# remettre à zéro, délivrer un lien de récupération).
run_drush role:create "$role" "$role" >/dev/null
run_drush role:perm:add "$role" 'administer users,administer tfa for other users,access user profiles' >/dev/null

for entry in $accounts; do
  key="${entry%%:*}"
  user_role="${entry#*:}"
  name="e2e2fa_$(tr '[:upper:]' '[:lower:]' <<<"$key")_$suffix"
  run_drush user:create "$name" --mail="$name@example.com" >/dev/null
  # Mot de passe tiré au sort par le site et lu sur la sortie de drush : il
  # ne passe jamais en argument d'une commande (visible par ps, historique).
  pass="$(run_drush php:eval "\$a = user_load_by_name('$name'); \$p = \\Drupal::service('password_generator')->generate(24); \$a->setPassword(\$p)->save(); echo \$p;" | tail -n 1)"
  [[ -n "$pass" ]] || { echo "mot de passe de $name non défini" >&2; exit 1; }
  if [[ -n "$user_role" ]]; then run_drush user:role:add "$user_role" "$name" >/dev/null; fi
  if [[ "$key" == ADMIN ]]; then run_drush user:role:add "$role" "$name" >/dev/null; fi
  export "E2E_${key}_NAME=$name" "E2E_${key}_PASS=$pass"
  names+=("$name")
done
export E2E_NEW_NAME="e2e2fa_new_$suffix" E2E_NEW_PASS="$(openssl rand -base64 18)"

# Seuils du site, et compteurs de flood des comptes de test vidés.
export E2E_USER_LIMIT="$(run_drush config:get user.flood user_limit --format=string 2>/dev/null || echo 5)"
export E2E_TFA_THRESHOLD="$(run_drush config:get tfa.settings tfa_flood_threshold --include-overridden-values --format=string 2>/dev/null || echo 6)"
clear_flood

cd "$here"
if [[ ! -x node_modules/.bin/playwright ]]; then
  npm ci --no-audit --no-fund >/dev/null 2>&1 || npm install --no-audit --no-fund >/dev/null
fi
npx playwright install chromium >/dev/null

E2E_BASE_URL="$E2E_BASE_URL" npx playwright test "$@"

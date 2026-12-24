# void_admin_2fa

Double authentification (TOTP) obligatoire pour les rôles du back-office d'un
site Drupal vactory. Paquet Composer `voidagency/void_admin_2fa`, installé par
site, sans changement du profil `vactory_starter_kit`.

Il s'appuie sur [tfa](https://www.drupal.org/project/tfa) 1.x (stable) et
impose ses réglages ; il ferme les connexions qui contournent tfa.

## Ce que fait le module

| Point | Comportement |
|---|---|
| Réglages tfa | Imposés (override de `tfa.settings`) : activé, rôles requis, TOTP + codes de secours, pas de navigateur de confiance, profil de chiffrement du module. Le formulaire de tfa n'a plus d'effet ; la case « activé » ne peut plus être décochée (tfa effacerait le second facteur de tous les comptes). |
| Permissions | `admin tfa settings` et `disable own tfa` retirées de tous les rôles (à chaque enregistrement d'un rôle). `setup own tfa` donnée aux rôles requis. |
| Premier enrôlement | L'utilisateur se connecte et configure lui-même son application ; la 2FA est active dès le premier code TOTP valide. Avant cela, grâce limitée (3 connexions, 7 jours après la première) : le travail courant reste ouvert, les accès sensibles répondent 403 (voir « Accès refusés pendant la grâce »), l'adresse e-mail du compte ne peut pas être changée par son titulaire. |
| Remise à zéro | Après une remise à zéro d'un compte déjà enrôlé (formulaire tfa, `drush tfa:reset-user`), aucune grâce : toute connexion est refusée, seul un lien de récupération ouvre une session, limitée à l'enrôlement. Un compte jamais enrôlé garde sa grâce de premier enrôlement, sans nouvelle période. |
| Récupération | Un administrateur (`administer users`, jamais sur son propre compte) ou Drush délivre un lien à usage unique, valable 24 h, qu'il remet lui-même au titulaire. Le lien n'ouvre que l'enrôlement. |
| Codes de secours | Avertissement au-dessus des codes et case « J'ai enregistré mes codes de secours » obligatoire ; sur la page 2FA du compte, nombre de codes restants, avertissement à 0 ou 1, lien pour en générer de nouveaux. |
| Journal | Canal `void_admin_2fa` : enrôlement, remise à zéro, connexions de grâce, récupération délivrée, utilisée, invalide ou expirée, avec compte, auteur, heure et IP. Aucun mail. À la connexion, le titulaire voit la date de son enrôlement et de la dernière récupération. |
| Connexions hors tfa | Toute connexion d'un compte 2FA qui ne passe pas par le formulaire de tfa (ou son lien de connexion unique) est fermée : formulaire du cœur affiché par l'espace privé, lien `vactory_login_token`, SSO, Face ID… Retour vers `/tfa/login`. |
| JSON | `/user/login?_format=json` : 403 (tfa), quelle que soit l'écriture de `_format` (`?.format`, `?%2Eformat`, `?+_format`, `?_%66ormat` : PHP les ramène à `_format`). `/user/password?_format=json` : même réponse vide qu'à l'ordinaire, mais aucun mail pour un compte 2FA. |
| OAuth | Pas de jeton pour un compte 2FA par les grants `password`, `apikey`, `faceid` ni par `/oauth/one-time-token`. `authorization_code`, `refresh_token`, `client_credentials` restent ouverts. Les bearer externes (`X-Auth-Provider: keycloak`, `facebook`, `google`) et la clé d'API (`apikey`) n'authentifient pas un compte 2FA. |
| Lien de réinitialisation | Projets découplés (`BASE_FRONTEND_URL`) : un compte 2FA reçoit le lien du cœur (`/user/reset/…`, pris en charge par tfa), pas celui du front. |
| Page d'aide | `/securite/double-authentification` (publique, fr/ar/en), liée depuis la connexion et l'enrôlement : toute application TOTP convient, Microsoft et Google Authenticator en exemples (liens officiels des stores). |
| Thème | Pages tfa et page d'aide dans le thème d'administration, même pour un anonyme. |

## Installation sur un site

Un seul module pour tout le parc, livré en paquet Composer à versions
taguées : ne pas le copier ni le modifier par projet. Tout ce qui varie d'un
site à l'autre se règle dans `settings.php`.

1. **Composer** (dépôt du projet), version exacte, jamais une branche :

   ```sh
   composer require voidagency/void_admin_2fa:1.0.0-beta1
   ```

   Le paquet est publié sur Packagist : aucun dépôt à déclarer dans
   `repositories`.

   tfa, key, encrypt et real_aes viennent avec. Le module s'installe dans
   `modules/contrib/void_admin_2fa` (chemin attendu par ses traductions fr/ar).
   Montée de version : changer la version exacte puis
   `composer update voidagency/void_admin_2fa`.

2. **Clé de chiffrement**, une par site **et** par environnement (préprod,
   prod), jamais dans le dépôt ni dans la config :

   ```sh
   openssl rand -base64 32
   ```

   La placer dans la variable d'environnement `TFA_ENCRYPTION_KEY` du serveur
   web / PHP-FPM **et** de Drush (cron, `drush uli`) : variable du service
   (Easypanel, `environment:` Docker), `env[TFA_ENCRYPTION_KEY]` du pool
   PHP-FPM sur cPanel, ou `.env` chargé par le projet. Option fichier, hors
   de la racine web :

   ```php
   $settings['void_admin_2fa']['key_file'] = '/chemin/hors/webroot/tfa.key';
   ```

   Changer la clé rend illisibles les secrets enregistrés : chaque compte doit
   être réinitialisé (`drush tfa:reset-user --name=…`) et s'enrôler à nouveau.

3. **`settings.php`** (tout est facultatif) :

   ```php
   $settings['void_admin_2fa'] = [
     // Rôles du site soumis en plus de la liste par défaut (voir « Choisir
     // les rôles soumis »).
     'required_roles' => ['seo_manager'],
     // Remplace la liste par défaut (administrator, master,
     // super_administrator, webmaster) ; administrator reste toujours soumis.
     // 'required_roles_override' => ['administrator', 'webmaster'],
     // Comptes de service sans accès au back-office (clé d'API du live
     // edit…), par nom ou uid. Un compte listé qui a un accès back-office
     // reste soumis (avertissement au journal et au rapport d'état).
     'exempt_accounts' => ['api_live_edit'],
     // Premier enrôlement : 3 connexions au plus, 7 jours au plus après la
     // première.
     'grace_logins' => 3,
     'grace_days' => 7,
     // Durée de validité d'un lien de récupération, en heures.
     'recovery_link_hours' => 24,
     // Routes de connexion SSO dont le fournisseur vérifie déjà un second
     // facteur : décision par site, vide par défaut.
     'trusted_login_routes' => [],
     // Contact affiché sur la page d'aide et au titulaire.
     'support_contact' => 'support@exemple.ma',
   ];
   ```

4. **Activer** : `drush en void_admin_2fa`.

5. **Vérifications** :
   - rapport d'état (`/admin/reports/status`) : « Two-factor authentication
     key : Available », rôles et comptes exemptés attendus, pas
     d'avertissement d'exemption ;
   - `drush ev "var_dump(\Drupal::config('tfa.settings')->get('enabled'));"`
     affiche `true` ;
   - connexion d'un compte administrateur : renvoi vers l'enrôlement,
     QR code scanné, code accepté ; codes de secours générés, case cochée ;
   - pendant la grâce : `/admin/people` répond 403, le travail courant passe ;
   - déconnexion puis connexion : le code est demandé ;
   - `/securite/double-authentification` s'affiche sans être connecté ;
   - compte front (OAuth du front, espace privé) : connexion inchangée ;
   - compte de service exempté : jeton `apikey` toujours délivré.

## Choisir les rôles soumis

Cible par défaut : les rôles du back-office livrés par le profil.
`administrator` et `webmaster` sont les rôles des équipes ; `master` et
`super_administrator` (livrés par vactory_user) ont les permissions les plus
larges : laissés hors liste, ils seraient le moyen le plus simple de
contourner la 2FA. `administrator` reste soumis même si un site l'omet.
Les simples utilisateurs authentifiés restent hors périmètre :
`authenticated` et `anonymous` dans la liste n'ont aucun effet
(avertissement au journal et au rapport d'état).

Examen des rôles d'un projet :

1. Rapport d'état, ligne « Two-factor authentication: roles to review » : les
   rôles non soumis qui ont une permission restreinte (`restrict access:
   TRUE`) ou d'administration (`administer users`, `access administration
   pages`…), ou le drapeau administrateur. Aucun rôle n'est ajouté
   automatiquement.
2. Pour chaque rôle listé, `/admin/people/permissions/{role}` : un rôle qui
   gère des comptes, la configuration, des modules, des thèmes ou des
   contenus sensibles va dans `required_roles`.
3. Un rôle livré qui n'est pas un rôle de back-office sur ce site sort de la
   liste par `required_roles_override`.
4. Le compte 1 est toujours soumis, même sans rôle et même s'il est listé
   dans `exempt_accounts`.

## Accès refusés pendant la grâce

Tant que la 2FA n'est pas active, répond 403 toute route :

- qui exige une permission déclarée `restrict access: TRUE` (cœur et contrib :
  `administer users`, `administer permissions`, `administer site
  configuration`, `administer modules`, `administer themes`, `administer
  software updates`, `administer tfa for other users`…) ;
- dont le chemin commence par `/admin/people`, `/admin/modules`,
  `/admin/config`, `/admin/appearance`, `/user/{user}/edit`,
  `/user/{user}/cancel` ;
- dont le nom commence par `entity.user.` (sauf la page du compte),
  `entity.user_role.`, `user.admin_`, `user.role_`, `system.modules_`,
  `system.theme`, `config.`.

Restent ouverts : le travail courant permis par les autres permissions,
l'enrôlement (`tfa.*` sauf la désactivation), l'aide, la déconnexion, et le
formulaire du compte après un lien de connexion unique (choix du mot de
passe).

## Téléphone perdu

1. **Code de secours** : se connecter avec un code de secours à la place du
   code de l'application, puis reconfigurer l'application et générer de
   nouveaux codes.
2. **Sans code de secours** : un administrateur vérifie l'identité de la
   personne, puis :
   - remet à zéro son second facteur (onglet 2FA du compte,
     « administer tfa for other users », ou
     `drush tfa:reset-user --name=identifiant`) ;
   - délivre un lien de récupération : opération « 2FA recovery link » du
     compte (`/user/{uid}/security/tfa/recovery-link`) ou
     `drush void-admin-2fa:recovery-link identifiant --uri=https://site` ;
   - remet le lien lui-même à la personne (aucun mail). Le lien sert une
     fois, 24 h, et n'ouvre que l'enrôlement ; tout est journalisé.

Personne ne peut désactiver son propre second facteur ni se délivrer un lien
de récupération.

## Limites connues

- Un `$config['tfa.settings']` dans `settings.php` passe avant le module.
- Les jetons OAuth émis avant l'installation restent valides jusqu'à leur
  expiration (refresh compris).
- Un compte sans rôle soumis n'est pas concerné, même s'il a des
  permissions d'administration : l'obligation suit les rôles (voir le
  rapport d'état, « roles to review »).
- Risque résiduel du premier enrôlement : sans mail ni validation par un
  administrateur, quiconque connaît le mot de passe d'un compte pas encore
  enrôlé peut enrôler sa propre application pendant la grâce. Limité par la
  grâce courte, l'absence d'accès sensible et le verrou de l'adresse
  e-mail ; à surveiller dans le journal (connexions de grâce, enrôlements).
- `drush tfa:reset-user` tourne dans le conteneur de Drush : la remise à
  zéro est journalisée par le module à la tentative suivante du compte,
  sans auteur (l'auteur figure dans le journal de tfa).

## Tests

Kernel et Unit dans `tests/` (groupe `void_admin_2fa`). Les tests OAuth et
flood utilisent les modules du profil (`vactory_api_key_auth`,
`vactory_oauth_apikey`, `vactory_flood_control`, classes de
`vactory_decoupled`). Parcours navigateur (Playwright) : `tests/e2e/README.md`.

## Flood

- Mots de passe : flood du cœur (`user.flood`, réglé par flood_control),
  inchangé par le module. `vactory_flood_control` réagit aux blocages du cœur
  (compte ou IP) et envoie un mail à l'adresse de ses réglages.
- Codes TOTP : flood de tfa (`tfa.failed_validation`), 6 codes faux en
  5 minutes par défaut, compté par compte (`tfa_flood_uid_only: 1`), quelle
  que soit l'IP. Il bloque l'étape du code, pas le mot de passe ; compteur
  séparé ; `vactory_flood_control` n'y réagit pas. Déblocage : fin de la
  fenêtre, ou page de flood_control.

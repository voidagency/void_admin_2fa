# void_admin_2fa

Double authentification TOTP obligatoire pour des rôles choisis, sur la base
du module [TFA](https://www.drupal.org/project/tfa) 1.x.

Le module impose les réglages de TFA (activé, rôles soumis, application TOTP
et codes de secours, pas de navigateur de confiance) et ferme les connexions
qui ne passent pas par le second facteur.

## Fonctionnalités

- **Rôles soumis** : rôles d'administration courants par défaut
  (`administrator`, `master`, `super_administrator`, `webmaster`),
  configurables par site. Le compte 1 est toujours soumis.
- **Réglages imposés** : surcharge de `tfa.settings` ; le formulaire de TFA
  n'a plus d'effet sur ces valeurs. Les permissions `admin tfa settings` et
  `disable own tfa` ne sont données à aucun rôle ; personne ne désactive son
  propre second facteur.
- **Flood des codes** : 5 codes faux par heure et par compte, quelle que soit
  l'adresse IP (`tfa_flood_threshold: 5`, `tfa_flood_window: 3600`,
  `tfa_flood_uid_only: 1`, imposés). Codes TOTP et codes de secours
  partagent le même compteur ; un code juste le remet à zéro. Le compte reste
  bloqué à l'étape du code (le mot de passe passe toujours) jusqu'à la fin de
  la fenêtre, ou jusqu'au déblocage par un administrateur (module
  flood_control, ou vidage de l'événement `tfa.failed_validation`).
- **Premier enrôlement** : l'utilisateur configure lui-même son application.
  Avant cela, une période de grâce courte (nombre de connexions et durée
  réglables) laisse le travail courant ouvert et refuse les accès sensibles
  (voir plus bas). L'adresse e-mail du compte ne peut pas être changée par son
  titulaire pendant cette période.
- **Remise à zéro** : un compte déjà enrôlé puis remis à zéro n'a pas de
  nouvelle période de grâce ; il retrouve l'accès par un lien de récupération.
- **Récupération** : un administrateur (`administer users`, jamais pour son
  propre compte) ou Drush délivre un lien à usage unique et de courte durée,
  qui n'ouvre que l'enrôlement. Le lien est remis par l'administrateur ; le
  module n'envoie pas de mail.
- **Codes de secours** : avertissement au-dessus des codes, case de
  confirmation obligatoire, nombre de codes restants sur la page de
  double authentification du compte.
- **Connexions** : seules les connexions passées par TFA (formulaire de
  connexion et de code, lien de connexion unique) sont gardées pour un compte
  soumis ; les autres sont fermées, sans laisser de session. La connexion
  JSON et l'envoi du mail de mot de passe JSON ne servent pas les comptes
  soumis. Seuls le cookie de session et les jetons OAuth2 du site
  authentifient un compte soumis (pas HTTP Basic, ni clé d'API).
- **Sessions** : la connexion marque la session : code de l'application,
  grâce (mot de passe seul) ou récupération (enrôlement seul). Une session
  d'un compte soumis sans cette marque est fermée (session ouverte avant que
  le compte soit soumis, avant cette version, ou rouverte par un cookie
  « se souvenir de moi »). Une session de grâce ou de récupération est
  fermée quand le compte configure son application ailleurs ; celle où il la
  configure passe au niveau « code », avec un nouvel identifiant de session.
  À l'enrôlement, à la remise à zéro et à l'utilisation d'un lien de
  récupération, les autres sessions du compte sont supprimées.
- **Journal** : canal `void_admin_2fa` (enrôlement, remise à zéro, connexions
  de grâce, récupération délivrée, utilisée, invalide ou expirée), avec le
  compte, l'auteur, l'heure et l'adresse IP. Le titulaire voit à sa connexion
  la date de son enrôlement et de sa dernière récupération.
- **Page d'aide** publique `/securite/double-authentification` (anglais,
  français, arabe) : toute application compatible TOTP convient ; Microsoft
  Authenticator et Google Authenticator en exemples.
- **Thème** : pages de TFA, page d'aide et page du lien de récupération dans
  le thème d'administration.

### Intégrations optionnelles

- **simple_oauth** : pas de jeton pour un compte soumis par le grant
  `password` (simple_oauth_password_grant, ou simple_oauth 5.x), ni par les
  grants `apikey` et `faceid` s'ils existent. `authorization_code`,
  `refresh_token` et `client_credentials` restent ouverts.
- **Jeton à usage unique** : une route de jeton à usage unique fournie par
  un autre module (nom de route connu du module) ne délivre pas de jeton à
  un compte soumis.
- **Clé d'API et fournisseurs externes** : un fournisseur d'authentification
  `api_key_auth`, ou un jeton externe annoncé par l'en-tête
  `X-Auth-Provider` (`keycloak`, `facebook`, `google`), n'authentifie pas un
  compte soumis.
- **Front-end découplé** : avec `BASE_FRONTEND_URL` dans `settings.php`, un
  compte soumis reçoit le lien de réinitialisation du cœur (pris en charge
  par TFA) au lieu d'un lien vers le front-end.
- **symfony_mailer** : même traitement du mail de réinitialisation.
- **persistent_login** (« se souvenir de moi ») : une session d'un compte
  soumis rouverte par le cookie de Persistent Login est fermée, comme une
  connexion qui ne passe pas par TFA (le formulaire du code n'a pas de case
  « se souvenir de moi ») ; elle ne compte pas de connexion de grâce. Les
  jetons du compte sont supprimés à l'enrôlement, à la remise à zéro et à
  l'utilisation d'un lien de récupération.

## Installation

```sh
composer require voidagency/void_admin_2fa:1.0.0-beta1
```

TFA, Key, Encrypt et Real AES sont installés avec le module. Fixer une
version exacte et monter de version par `composer update
voidagency/void_admin_2fa`.

### Clé de chiffrement

Une clé par site et par environnement, jamais dans le dépôt ni dans la
configuration :

```sh
openssl rand -base64 32
```

La placer dans la variable d'environnement `TFA_ENCRYPTION_KEY` du serveur
web, de PHP-FPM et de Drush (cron, commandes). Option fichier, hors de la
racine web :

```php
$settings['void_admin_2fa']['key_file'] = '/chemin/hors/webroot/tfa.key';
```

Sans clé valide, aucun compte soumis ne peut se connecter et le rapport
d'état le signale. Changer de clé rend illisibles les secrets enregistrés :
chaque compte doit alors être remis à zéro et s'enrôler à nouveau.

Activer ensuite le module : `drush en void_admin_2fa`.

## Configuration

Tout passe par `settings.php` ; tous les réglages sont facultatifs.

```php
$settings['void_admin_2fa'] = [
  // Rôles soumis en plus de la liste par défaut.
  'required_roles' => ['seo_manager'],
  // Remplace la liste par défaut ; administrator reste toujours soumis.
  // 'required_roles_override' => ['administrator', 'webmaster'],
  // Comptes de service sans accès au back-office, par nom ou uid.
  'exempt_accounts' => ['api_client'],
  // Période de grâce du premier enrôlement : nombre de connexions, et jours
  // après la première (0 : pas de limite de durée, seul le nombre compte).
  'grace_logins' => 3,
  'grace_days' => 7,
  // Validité d'un lien de récupération, en heures.
  'recovery_link_hours' => 24,
  // Routes de connexion dont le fournisseur vérifie déjà un second facteur.
  'trusted_login_routes' => [],
  // Contact affiché sur la page d'aide et au titulaire.
  'support_contact' => 'support@example.com',
];
```

### Choisir les rôles soumis

`authenticated` et `anonymous` n'ont aucun effet dans ces listes : les
simples utilisateurs authentifiés restent hors périmètre. Pour examiner les
rôles d'un site :

1. Rapport d'état, ligne « Two-factor authentication: roles to review » :
   rôles non soumis qui ont une permission restreinte (`restrict access`),
   une permission d'administration ou le drapeau administrateur. Aucun rôle
   n'est ajouté automatiquement.
2. Pour chaque rôle listé, lire ses permissions : un rôle qui gère des
   comptes, la configuration, les modules, les thèmes ou des contenus
   sensibles va dans `required_roles`.
3. Un rôle de la liste par défaut qui n'est pas un rôle d'administration sur
   le site sort par `required_roles_override`.

### Comptes exemptés

`exempt_accounts` sort de l'obligation un compte de service qui a un rôle
soumis (par exemple un rôle d'API listé dans `required_roles`) sans accès au
back-office. Un compte listé qui a un rôle à drapeau administrateur ou une
permission d'administration (`BACK_OFFICE_PERMISSIONS`) reste soumis, avec
un avertissement au journal et au rapport d'état. Le compte 1 n'est jamais
exempté.

### Accès refusés pendant la grâce

Tant que la double authentification n'est pas active, répond 403 toute
route :

- qui exige une permission déclarée `restrict access: TRUE` ;
- dont le chemin commence par `/admin/people`, `/admin/modules`,
  `/admin/config`, `/admin/appearance`, `/user/{user}/edit`,
  `/user/{user}/cancel` ;
- dont le nom commence par `entity.user.` (sauf la page du compte),
  `entity.user_role.`, `user.admin_`, `user.role_`, `system.modules_`,
  `system.theme`, `config.`, `jsonapi.user--`, `jsonapi.user_role--`,
  `rest.entity.user.`, `rest.entity.user_role.` ;
- qui vérifie un accès sur un compte ou un rôle (`_entity_access`,
  `_entity_create_access`), sauf la page du compte ;
- de TFA pour un autre compte, les réglages de TFA et la remise à zéro d'un
  second facteur.

La page 403 dit pourquoi (le rôle exige la double authentification) et donne
le lien de configuration du compte et celui de la page d'aide ; une requête
JSON ou AJAX reçoit un simple 403.

Restent ouverts le travail courant permis par les autres permissions,
l'enrôlement, l'aide et la déconnexion.

## Traductions

Le module livre ses traductions française et arabe
(`translations/void_admin_2fa.fr.po`, `translations/void_admin_2fa.ar.po`) :
toutes ses chaînes, les chaînes de TFA affichées pendant la connexion,
l'enrôlement, les codes de secours et la remise à zéro (TFA n'en livre pas),
ainsi que la configuration de TFA traduite par locale (mails d'activation et
de désactivation, texte d'aide). Les textes sources sont en anglais : aucun
fichier anglais n'est livré.

Avec le module locale, l'import est automatique, sans serveur de traduction :

- à l'installation du module sur un site qui a déjà le français ou l'arabe ;
- à l'ajout d'une de ces langues (interface ou `drush language:add`).

Les fichiers sont trouvés quel que soit le dossier du module. Après une mise
à jour du module, `drush locale:check` puis `drush locale:update` importent
les chaînes nouvelles ; une traduction modifiée sur le site (personnalisée)
est conservée.

## Téléphone perdu

1. Se connecter avec un code de secours, puis reconfigurer l'application et
   générer de nouveaux codes.
2. Sans code de secours, un administrateur vérifie l'identité de la
   personne, remet à zéro son second facteur (onglet de double
   authentification du compte, ou `drush tfa:reset-user --name=…`), puis
   délivre un lien de récupération : opération « 2FA recovery link » du
   compte, ou `drush void-admin-2fa:recovery-link <name> --uri=https://…`.
   Il remet lui-même le lien à la personne.

## Vérifications après installation

- Rapport d'état : clé disponible, rôles et comptes exemptés attendus.
- Connexion d'un compte soumis : renvoi vers l'enrôlement, code accepté,
  codes de secours générés.
- Déconnexion puis connexion : le code est demandé.
- `/securite/double-authentification` s'affiche sans être connecté.
- Connexion d'un compte non soumis : inchangée.

## Limites connues

- L'obligation suit les rôles : un compte sans rôle soumis n'est pas
  concerné, même avec des permissions d'administration (voir le rapport
  d'état).
- Le premier enrôlement n'est pas confirmé par un canal indépendant.
- Les jetons OAuth (simple_oauth) des comptes soumis sont révoqués à
  l'installation et par la mise à jour ; un compte qui devient soumis plus
  tard garde ses jetons jusqu'à leur expiration.
- Une surcharge `$config['tfa.settings']` dans `settings.php` passe avant le
  module.
- Une remise à zéro faite par `drush tfa:reset-user` est journalisée par le
  module à la tentative de connexion suivante, sans auteur (l'auteur figure
  dans le journal de TFA) ; les autres sessions du compte sont supprimées à
  ce moment-là.
- Pendant la configuration, TFA garde le secret TOTP et les codes de secours
  dans le cache de formulaire (6 heures) : comportement de TFA.
- Le comptage des connexions de grâce n'est pas verrouillé : deux connexions
  simultanées peuvent n'en compter qu'une.
- Le flood des codes est celui de TFA (événement `tfa.failed_validation`),
  distinct du flood des mots de passe du cœur : un blocage des codes ne
  déclenche pas les événements de blocage du cœur. Une surcharge
  `$config['tfa.settings']` dans `settings.php` change aussi ses seuils.

## Prérequis

Drupal `^10.3 || ^11.2`, PHP 8.1 ou plus. Drush 12.5 ou plus pour la
commande de récupération.

## Tests

- Kernel et Unit : `tests/src/Kernel`, `tests/src/Unit` (groupe
  `void_admin_2fa`). Les intégrations optionnelles sont simulées par le
  module de test `void_admin_2fa_test`.
- Functional : `tests/src/Functional`, requêtes HTTP réelles avec sessions
  et cookies (en CLI, les tests Kernel n'enregistrent aucune session). Il
  faut un serveur web sur le site de test et la même clé pour le serveur et
  phpunit, par exemple :

  ```sh
  export TFA_ENCRYPTION_KEY=$(openssl rand -base64 32)
  php -S 127.0.0.1:8888 .ht.router.php &
  SIMPLETEST_BASE_URL=http://127.0.0.1:8888 SIMPLETEST_DB=sqlite://localhost/tmp/t.sqlite \
    vendor/bin/phpunit -c core/phpunit.xml.dist modules/contrib/void_admin_2fa/tests/src/Functional
  ```
- Navigateur (Playwright) : `tests/e2e/README.md`.

<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa;

use Drupal\Core\Site\Settings;

/**
 * Reads $settings['void_admin_2fa'] from settings.php.
 *
 * Static on purpose: the config override uses it, and the override must not
 * depend on services that read configuration.
 *
 * Keys, all optional:
 * - required_roles: role IDs of the project added to DEFAULT_REQUIRED_ROLES.
 * - exempt_accounts: user names or IDs of service accounts without access
 *   to the back-office (API key of the live edit, imports...). A listed
 *   account that has a back-office access is not exempt: warning in the log
 *   and in the status report.
 * - grace_logins: logins allowed before enrolment (default 3, 0 for none).
 * - grace_days: days allowed before enrolment, from the first of these
 *   logins (default 7). Past either limit, the account must enrol.
 * - trusted_login_routes: route names whose logins skip the login guard
 *   (an SSO that already checks a second factor), decided per project.
 * - key_file: absolute path of a file holding the base64 key, instead of the
 *   TFA_ENCRYPTION_KEY environment variable.
 * - support_contact: who to contact after losing the phone (shown on the help
 *   page), for example an e-mail address of the project team.
 */
final class TwoFactorSettings {

  /**
   * Back-office roles of the vactory profile.
   */
  public const DEFAULT_REQUIRED_ROLES = [
    'administrator',
    'master',
    'super_administrator',
    'webmaster',
  ];

  /**
   * ID of the key and of the encryption profile shipped by the module.
   */
  public const KEY_ID = 'void_admin_2fa';

  /**
   * Environment variable read by the shipped key.
   */
  public const ENV_VARIABLE = 'TFA_ENCRYPTION_KEY';

  /**
   * Validation plugins allowed: TOTP application and recovery codes.
   */
  public const VALIDATION_PLUGINS = [
    'tfa_totp' => 'tfa_totp',
    'tfa_recovery_code' => 'tfa_recovery_code',
  ];

  /**
   * Permissions nobody gets: the settings and the second factor stay on.
   */
  public const FORBIDDEN_PERMISSIONS = ['admin tfa settings', 'disable own tfa'];

  /**
   * Returns the raw settings array.
   */
  public static function all(): array {
    $settings = Settings::get('void_admin_2fa', []);
    return is_array($settings) ? $settings : [];
  }

  /**
   * Default number of logins allowed before enrolment.
   */
  public const DEFAULT_GRACE_LOGINS = 3;

  /**
   * Default number of days allowed before enrolment.
   */
  public const DEFAULT_GRACE_DAYS = 7;

  /**
   * Role IDs that must use a second factor.
   *
   * @return string[]
   *   Role IDs.
   */
  public static function requiredRoles(): array {
    return array_values(array_unique(array_merge(self::DEFAULT_REQUIRED_ROLES, self::stringList('required_roles'))));
  }

  /**
   * Service accounts listed as exempt: user names and IDs, as strings.
   *
   * @return string[]
   *   Names or numeric IDs.
   */
  public static function exemptAccounts(): array {
    $values = self::all()['exempt_accounts'] ?? [];
    if (!is_array($values)) {
      return [];
    }
    $accounts = [];
    foreach ($values as $value) {
      if ((is_string($value) && $value !== '') || (is_int($value) && $value > 0)) {
        $accounts[] = (string) $value;
      }
    }
    return $accounts;
  }

  /**
   * Logins allowed before enrolment (tfa validation_skip).
   */
  public static function graceLogins(): int {
    return self::positiveInt('grace_logins', self::DEFAULT_GRACE_LOGINS);
  }

  /**
   * Days allowed before enrolment, from the first grace login.
   */
  public static function graceDays(): int {
    return self::positiveInt('grace_days', self::DEFAULT_GRACE_DAYS);
  }

  /**
   * Route names whose logins skip the login guard.
   *
   * @return string[]
   *   Route names.
   */
  public static function trustedLoginRoutes(): array {
    return self::stringList('trusted_login_routes');
  }

  /**
   * Path of the key file, or NULL for the environment variable.
   */
  public static function keyFile(): ?string {
    $file = self::all()['key_file'] ?? NULL;
    return is_string($file) && $file !== '' ? $file : NULL;
  }

  /**
   * Contact shown on the help page, or NULL.
   */
  public static function supportContact(): ?string {
    $contact = self::all()['support_contact'] ?? NULL;
    return is_string($contact) && $contact !== '' ? $contact : NULL;
  }

  /**
   * Returns a non-negative integer setting, or its default.
   */
  private static function positiveInt(string $key, int $default): int {
    $value = self::all()[$key] ?? $default;
    return is_numeric($value) && (int) $value >= 0 ? (int) $value : $default;
  }

  /**
   * Returns a list of non-empty strings from a settings key.
   */
  private static function stringList(string $key): array {
    $values = self::all()[$key] ?? [];
    if (!is_array($values)) {
      return [];
    }
    return array_values(array_filter($values, static fn ($value) => is_string($value) && $value !== ''));
  }

}

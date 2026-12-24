<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa;

use Drupal\Core\Extension\Requirement\RequirementSeverity;
use Drupal\Core\StringTranslation\TranslatableMarkup;

/**
 * Status report lines: the key, the roles.
 *
 * Shared by hook_requirements() (Drupal 10) and the hooks of Drupal 11.3+.
 */
final class Requirements {

  /**
   * Builds the requirements of a phase: install or runtime.
   */
  public static function build(string $phase): array {
    $problem = $phase === 'runtime'
      ? \Drupal::service('void_admin_2fa.policy')->keyProblem()
      : self::installKeyProblem();
    $requirements['void_admin_2fa_key'] = [
      'title' => new TranslatableMarkup('Two-factor authentication key'),
      'value' => $problem ? new TranslatableMarkup('Missing or invalid') : new TranslatableMarkup('Available'),
      'severity' => self::severity($problem ? ($phase === 'install' ? 'warning' : 'error') : 'ok'),
    ];
    if ($problem) {
      $requirements['void_admin_2fa_key']['description'] = new TranslatableMarkup("@problem Generate a key with <code>openssl rand -base64 32</code> and set it in the <code>@var</code> environment variable of the web server, PHP-FPM and Drush (or in the file named by <code>\$settings['void_admin_2fa']['key_file']</code>). See the README of the module.", [
        '@problem' => $problem === TwoFactorPolicy::KEY_SIZE
          ? new TranslatableMarkup('The key is not 32 bytes (256 bits) once base64-decoded.')
          : new TranslatableMarkup('No key: administration accounts cannot log in.'),
        '@var' => TwoFactorSettings::ENV_VARIABLE,
      ]);
    }
    if ($phase === 'runtime') {
      $requirements['void_admin_2fa_roles'] = [
        'title' => new TranslatableMarkup('Two-factor authentication roles'),
        'value' => implode(', ', TwoFactorSettings::requiredRoles()),
        'description' => new TranslatableMarkup('Exempt service accounts: @exempt. Before enrolment: @logins logins within @days days.', [
          '@exempt' => implode(', ', TwoFactorSettings::exemptAccounts()) ?: '-',
          '@logins' => TwoFactorSettings::graceLogins(),
          '@days' => TwoFactorSettings::graceDays(),
        ]),
        'severity' => self::severity('info'),
      ];
      $policy = \Drupal::service('void_admin_2fa.policy');
      $policy->warnLockedRoles();
      $ignored = TwoFactorSettings::ignoredLockedRoles();
      if ($ignored) {
        $requirements['void_admin_2fa_locked_roles'] = [
          'title' => new TranslatableMarkup('Two-factor authentication: ignored roles'),
          'value' => implode(', ', $ignored),
          'description' => new TranslatableMarkup('These roles are listed in the settings but have no effect: plain authenticated users stay out of two-factor authentication.'),
          'severity' => self::severity('warning'),
        ];
      }
      $review = $policy->rolesToReview(\Drupal::service('void_admin_2fa.sensitive_routes')->restrictedPermissions());
      if ($review) {
        $requirements['void_admin_2fa_review_roles'] = [
          'title' => new TranslatableMarkup('Two-factor authentication: roles to review'),
          'value' => implode(', ', array_keys($review)),
          'description' => new TranslatableMarkup('Not subject to two-factor authentication, but with a restricted or administration permission. Add them to required_roles if they are back-office roles.'),
          'severity' => self::severity('info'),
        ];
      }
      $wrong = $policy->wronglyExemptAccounts();
      if ($wrong) {
        $requirements['void_admin_2fa_exempt'] = [
          'title' => new TranslatableMarkup('Two-factor authentication exemptions'),
          'value' => implode(', ', $wrong),
          'description' => new TranslatableMarkup('These accounts are listed in exempt_accounts but have a back-office access: they stay subject to two-factor authentication. Only service accounts without back-office access can be exempt.'),
          'severity' => self::severity('warning'),
        ];
      }
    }
    return $requirements;
  }

  /**
   * Key problem before install: the key config does not exist yet.
   */
  public static function installKeyProblem(): ?string {
    $file = TwoFactorSettings::keyFile();
    $value = $file ? (is_readable($file) ? file_get_contents($file) : FALSE) : getenv(TwoFactorSettings::ENV_VARIABLE);
    if (!is_string($value) || trim($value) === '') {
      return TwoFactorPolicy::KEY_MISSING;
    }
    return strlen((string) base64_decode(trim($value), TRUE)) === 32 ? NULL : TwoFactorPolicy::KEY_SIZE;
  }

  /**
   * Severity: the enum of Drupal 11.2+, the integer before.
   */
  private static function severity(string $level): mixed {
    if (enum_exists(RequirementSeverity::class)) {
      return match ($level) {
        'error' => RequirementSeverity::Error,
        'warning' => RequirementSeverity::Warning,
        'info' => RequirementSeverity::Info,
        default => RequirementSeverity::OK,
      };
    }
    return match ($level) {
      'error' => 2,
      'warning' => 1,
      'info' => -1,
      default => 0,
    };
  }

}

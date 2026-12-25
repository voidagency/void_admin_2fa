<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Config;

use Drupal\Core\Cache\CacheableMetadata;
use Drupal\Core\Config\ConfigFactoryOverrideInterface;
use Drupal\Core\Config\StorageInterface;
use Drupal\void_admin_2fa\TwoFactorSettings;

/**
 * Imposes the TFA settings of the project: they cannot be switched off.
 *
 * Overrides are merged into the stored values, so a list can be extended
 * here but not emptied: ConfigEnforcementSubscriber keeps the stored lists
 * (login plugins, validation plugins) to the expected values.
 */
final class TfaSettingsOverride implements ConfigFactoryOverrideInterface {

  /**
   * {@inheritdoc}
   */
  public function loadOverrides($names): array {
    $overrides = [];
    if (in_array('tfa.settings', $names, TRUE)) {
      $overrides['tfa.settings'] = static::tfaSettings();
    }
    $key_name = 'key.key.' . TwoFactorSettings::KEY_ID;
    if (in_array($key_name, $names, TRUE) && ($file = TwoFactorSettings::keyFile())) {
      $overrides[$key_name] = [
        'key_provider' => 'file',
        'key_provider_settings' => [
          'file_location' => $file,
          'base64_encoded' => TRUE,
          'strip_line_breaks' => TRUE,
        ],
      ];
    }
    return $overrides;
  }

  /**
   * The imposed values of tfa.settings.
   */
  public static function tfaSettings(): array {
    $roles = TwoFactorSettings::requiredRoles();
    return [
      'enabled' => TRUE,
      'required_roles' => array_combine($roles, $roles),
      'allowed_validation_plugins' => TwoFactorSettings::VALIDATION_PLUGINS,
      'default_validation_plugin' => 'tfa_totp',
      'validation_skip' => TwoFactorSettings::graceLogins(),
      'users_without_tfa_redirect' => TRUE,
      'reset_pass_skip_enabled' => FALSE,
      'encryption' => TwoFactorSettings::KEY_ID,
      // Wrong codes (TOTP and recovery codes, one counter): 5 per hour and
      // per account, whatever the IP.
      'tfa_flood_threshold' => 5,
      'tfa_flood_window' => 3600,
      'tfa_flood_uid_only' => 1,
    ];
  }

  /**
   * {@inheritdoc}
   */
  public function getCacheSuffix(): string {
    return 'void_admin_2fa';
  }

  /**
   * {@inheritdoc}
   */
  public function createConfigObject($name, $collection = StorageInterface::DEFAULT_COLLECTION) {
    return NULL;
  }

  /**
   * {@inheritdoc}
   */
  public function getCacheableMetadata($name): CacheableMetadata {
    return new CacheableMetadata();
  }

}

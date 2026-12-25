<?php

/**
 * @file
 * Post update functions of void_admin_2fa.
 */

use Drupal\void_admin_2fa\Config\TfaSettingsOverride;

/**
 * Stores the code flood limit: 5 wrong codes per hour and per account.
 *
 * The config override already imposes it; stored too, so the exported
 * configuration and drush cget show the values in force.
 */
function void_admin_2fa_post_update_code_flood_limit(): void {
  $imposed = TfaSettingsOverride::tfaSettings();
  $config = \Drupal::configFactory()->getEditable('tfa.settings');
  foreach (['tfa_flood_threshold', 'tfa_flood_window', 'tfa_flood_uid_only'] as $key) {
    $config->set($key, $imposed[$key]);
  }
  $config->save();
}

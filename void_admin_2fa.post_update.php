<?php

/**
 * @file
 * Post update functions of void_admin_2fa.
 */

use Drupal\Core\Config\FileStorage;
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

/**
 * Gives back to tfa.settings the help text of tfa, translated by locale.
 *
 * Former versions stored a French text for every language.
 */
function void_admin_2fa_post_update_tfa_help_text(): void {
  $config = \Drupal::configFactory()->getEditable('tfa.settings');
  if (!str_starts_with((string) $config->get('help_text'), 'Aide : /securite/double-authentification.')) {
    return;
  }
  $default = (new FileStorage(\Drupal::service('extension.list.module')->getPath('tfa') . '/config/install'))->read('tfa.settings');
  $config->set('help_text', $default['help_text'] ?? 'Contact support to reset your access')->save();
  if (\Drupal::moduleHandler()->moduleExists('locale')) {
    \Drupal::service('locale.config_manager')->updateConfigTranslations(['tfa.settings']);
  }
}

/**
 * Records the enrolments made before the module was installed.
 *
 * A reset of such an account gives no grace, as for any account that has
 * enrolled once.
 */
function void_admin_2fa_post_update_existing_enrolments(): void {
  \Drupal::service('void_admin_2fa.enrolment')->markExistingEnrolments();
}

/**
 * Revokes the OAuth tokens of the accounts that require 2FA.
 *
 * Tokens issued before the requirement (simple_oauth access and refresh
 * tokens) stop working; tokens of the other accounts are kept.
 */
function void_admin_2fa_post_update_revoke_oauth_tokens(): void {
  \Drupal::service('void_admin_2fa.policy')->revokeOauthTokens();
}

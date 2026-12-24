<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Form;

use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\Link;
use Drupal\Core\Url;
use Drupal\tfa\Form\EntryForm;
use Drupal\tfa\Form\TfaLoginForm;
use Drupal\user\UserInterface;

/**
 * Form callbacks added to the tfa forms.
 */
final class TfaFormCallbacks {

  /**
   * Alters the tfa login form and code form.
   *
   * The core login form also has the ID user_login_form (shown by the
   * private space on the path of user.login): only the tfa form object is
   * marked.
   */
  public static function alterLoginForm(array &$form, FormStateInterface $form_state): void {
    $object = $form_state->getFormObject();
    if (!$object instanceof TfaLoginForm && !$object instanceof EntryForm) {
      return;
    }
    $form['#validate'][] = [self::class, 'validateKey'];
    $form['#submit'] = $form['#submit'] ?? ['::submitForm'];
    array_unshift($form['#submit'], [self::class, 'markTfaLogin']);
    $form['void_admin_2fa_help'] = self::helpLink(-100);
  }

  /**
   * Marks the login as made through tfa.
   */
  public static function markTfaLogin(array &$form, FormStateInterface $form_state): void {
    \Drupal::service('void_admin_2fa.login_guard')->markTfaLogin();
  }

  /**
   * Refuses the login of a 2FA account when the second factor cannot work.
   *
   * Without its key, tfa cannot read or store a TOTP secret: no login at
   * all for a 2FA account (never a login without the code).
   */
  public static function validateKey(array &$form, FormStateInterface $form_state): void {
    $account = self::account($form_state);
    if (!$account) {
      return;
    }
    /** @var \Drupal\void_admin_2fa\TwoFactorPolicy $policy */
    $policy = \Drupal::service('void_admin_2fa.policy');
    if (!$policy->isRequired($account)) {
      return;
    }
    if ($policy->keyProblem()) {
      $form_state->setErrorByName('', t('Two-factor authentication is not available: its encryption key is missing. Administration accounts cannot log in until the technical team restores it.'));
      return;
    }
    if ($policy->isGraceExpired($account)) {
      $form_state->setErrorByName('', t('The time allowed to set up two-factor authentication is over. Ask an administrator to reset your access.'));
      return;
    }
    if ($policy->isEnrolled($account->id()) && !$policy->canReadSecret($account->id())) {
      $form_state->setErrorByName('', t('Two-factor authentication is not available: the encryption key has changed since your application was set up. Contact the technical team.'));
    }
  }

  /**
   * Returns the account that is logging in.
   */
  private static function account(FormStateInterface $form_state): ?UserInterface {
    $uid = $form_state->get('uid');
    if (!$uid) {
      $uid = \Drupal::routeMatch()->getParameter('uid');
    }
    if (!$uid || !is_scalar($uid)) {
      return NULL;
    }
    $account = \Drupal::entityTypeManager()->getStorage('user')->load($uid);
    return $account instanceof UserInterface ? $account : NULL;
  }

  /**
   * Link to the help page, as a form element.
   */
  public static function helpLink(int $weight = 100): array {
    return [
      '#type' => 'container',
      '#weight' => $weight,
      '#attributes' => ['class' => ['void-admin-2fa-help-link']],
      'link' => Link::fromTextAndUrl(t('Help: how to set up and use two-factor authentication'), Url::fromRoute('void_admin_2fa.help'))->toRenderable(),
    ];
  }

  /**
   * Keeps "enabled" checked, whatever was submitted.
   */
  public static function keepEnabled(array &$form, FormStateInterface $form_state): void {
    $form_state->setValue('tfa_enabled', 1);
  }

  /**
   * Adds a notice to the tfa settings form.
   */
  public static function alterSettingsForm(array &$form, FormStateInterface $form_state): void {
    // Unchecking "enabled" makes tfa delete the second factor of every
    // account on submit (SettingsForm::submitForm()).
    if (isset($form['tfa_enabled'])) {
      $form['tfa_enabled']['#disabled'] = TRUE;
      $form['tfa_enabled']['#default_value'] = TRUE;
    }
    array_unshift($form['#validate'], [self::class, 'keepEnabled']);
    $form['void_admin_2fa_notice'] = [
      '#type' => 'container',
      '#weight' => -1000,
      '#attributes' => ['class' => ['messages', 'messages--warning']],
      'text' => [
        '#markup' => t("These settings are imposed by the void_admin_2fa module: enabled, required roles, validation plugins (TOTP and recovery codes), logins before enrolment, no trusted browser, encryption profile. Changing them here has no effect; use \$settings['void_admin_2fa'] in settings.php."),
      ],
    ];
  }

}

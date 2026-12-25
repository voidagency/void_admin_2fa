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
   * The core login form also has the ID user_login_form (another module may
   * show it on the path of user.login): only the tfa form object is marked.
   */
  public static function alterLoginForm(array &$form, FormStateInterface $form_state): void {
    $object = $form_state->getFormObject();
    if (!$object instanceof TfaLoginForm && !$object instanceof EntryForm) {
      return;
    }
    $form['#validate'][] = [self::class, 'validateKey'];
    $form['#submit'] = $form['#submit'] ?? ['::submitForm'];
    array_unshift($form['#submit'], [self::class, $object instanceof EntryForm ? 'markCodeLogin' : 'markTfaLogin']);
    $form['void_admin_2fa_help'] = self::helpLink(-100);
  }

  /**
   * Marks the login as made through tfa.
   */
  public static function markTfaLogin(array &$form, FormStateInterface $form_state): void {
    \Drupal::service('void_admin_2fa.login_guard')->markTfaLogin();
  }

  /**
   * Marks the login as made through the code form of tfa.
   */
  public static function markCodeLogin(array &$form, FormStateInterface $form_state): void {
    \Drupal::service('void_admin_2fa.login_guard')->markCodeLogin();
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
    /** @var \Drupal\void_admin_2fa\EventSubscriber\LoginGuard $guard */
    $guard = \Drupal::service('void_admin_2fa.login_guard');
    if ($policy->keyProblem()) {
      $form_state->setErrorByName('', $guard->refusalMessage('key'));
      return;
    }
    if (!$policy->isTfaEnrolled($account->id())) {
      // Grace of the first enrolment, none after a reset.
      $refusal = \Drupal::service('void_admin_2fa.enrolment')->loginRefusal($account);
      if ($refusal) {
        $form_state->setErrorByName('', $guard->refusalMessage($refusal));
      }
      return;
    }
    if (!$policy->canReadSecret($account->id())) {
      $form_state->setErrorByName('', t('Two-factor authentication is not available: the encryption key has changed since your application was set up. Contact the technical team.'));
    }
  }

  /**
   * Recovery codes shown by tfa: notice above, checkbox before saving.
   */
  public static function alterRecoveryCodes(array &$form): void {
    if (!isset($form['recovery_codes_output'])) {
      return;
    }
    $form['void_admin_2fa_codes_notice'] = [
      '#type' => 'container',
      '#weight' => -50,
      '#attributes' => ['class' => ['messages', 'messages--warning', 'void-admin-2fa-codes-notice']],
      'text' => ['#markup' => t('Save these codes now, in a password manager or on paper kept in a safe place. Each code works once. Without them, if you lose your phone, only an administrator can give you access again.')],
    ];
    $form['recovery_codes_output']['#weight'] = -40;
    // New codes (save button): saving them must be confirmed.
    if (isset($form['actions']['save'])) {
      $form['void_admin_2fa_codes_saved'] = [
        '#type' => 'checkbox',
        '#title' => t('I have saved my recovery codes'),
        '#required' => TRUE,
        '#weight' => 90,
      ];
      $form['actions']['#weight'] = 100;
    }
  }

  /**
   * Account page of tfa: recovery codes left, link to new ones.
   */
  public static function alterOverview(array &$form, FormStateInterface $form_state): void {
    $account = $form_state->getBuildInfo()['args'][0] ?? NULL;
    if (!$account instanceof UserInterface || !\Drupal::service('void_admin_2fa.policy')->isTfaEnrolled($account->id())) {
      return;
    }
    $codes = \Drupal::service('user.data')->get('tfa', (int) $account->id(), 'tfa_recovery_code');
    $count = is_array($codes) ? count($codes) : 0;
    $text = match (TRUE) {
      $count === 0 => t('You have no recovery code left. Generate new ones now: without them, if you lose your phone, only an administrator can give you access again.'),
      $count === 1 => t('Only one recovery code left. Generate new ones now.'),
      default => t('@count recovery codes left.', ['@count' => $count]),
    };
    $form['void_admin_2fa_codes'] = [
      '#type' => 'container',
      '#weight' => -90,
      '#attributes' => [
        'class' => [
          'messages',
          $count <= 1 ? 'messages--warning' : 'messages--status',
          'void-admin-2fa-codes-left',
        ],
      ],
      'text' => ['#markup' => '<p>' . $text . '</p>'],
      'link' => Link::fromTextAndUrl(
        t('Generate new recovery codes (the current ones will stop working)'),
        Url::fromRoute('tfa.plugin.reset', [
          'user' => $account->id(),
          'method' => 'tfa_recovery_code',
          'reset' => 1,
        ]),
      )->toRenderable(),
    ];
  }

  /**
   * Records the enrolment once the TOTP setup is saved.
   *
   * The setup asks for the password and a code of the new application: the
   * session of the owner is marked as opened with that code, with a new
   * session ID (the other sessions of the account are deleted).
   */
  public static function recordSetup(array &$form, FormStateInterface $form_state): void {
    $account = $form_state->getValue('account');
    if (!$account instanceof UserInterface) {
      return;
    }
    \Drupal::service('void_admin_2fa.enrolment')->recordEnrolment($account, \Drupal::currentUser());
    if ((int) \Drupal::currentUser()->id() === (int) $account->id()) {
      \Drupal::service('void_admin_2fa.verified_session')->upgradeAfterSetup($account);
    }
  }

  /**
   * Logs a reset made with the tfa disable form.
   */
  public static function recordReset(array &$form, FormStateInterface $form_state): void {
    $account = $form_state->getStorage()['account'] ?? NULL;
    if ($account instanceof UserInterface) {
      \Drupal::service('void_admin_2fa.enrolment')->recordReset($account, \Drupal::currentUser());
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

<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Mail;

use Drupal\Component\Render\FormattableMarkup;
use Drupal\Component\Render\PlainTextOutput;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Language\LanguageManagerInterface;
use Drupal\Core\Site\Settings;
use Drupal\Core\Utility\Token;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\TwoFactorPolicy;

/**
 * Gives back the core reset link to 2FA accounts in decoupled projects.
 *
 * With BASE_FRONTEND_URL set, vactory_decoupled rebuilds the password reset
 * mail with a link to the front (/account/reset-password), which logs in
 * through /oauth/one-time-token: no second factor, and refused to 2FA
 * accounts by this module. A 2FA account gets the core link instead
 * (user.reset.login, taken over by tfa, which asks for the code).
 *
 * vactory_decoupled builds the link in a token callback, which runs after
 * hook_tokens_alter(): the mail is rebuilt in hook_mail_alter() and
 * hook_mailer_build(), after vactory_decoupled (module weight).
 */
class CoreResetMail {

  public function __construct(
    protected Token $token,
    protected ConfigFactoryInterface $configFactory,
    protected LanguageManagerInterface $languageManager,
    protected TwoFactorPolicy $policy,
    protected ?object $oneTimeAuthentication = NULL,
  ) {}

  /**
   * Whether the reset mail of this account must be rebuilt.
   */
  public function applies(string $message_id, mixed $account): bool {
    return $message_id === 'user_password_reset'
      && $account instanceof UserInterface
      && !empty(Settings::get('BASE_FRONTEND_URL'))
      && $this->policy->isRequired($account);
  }

  /**
   * Builds the subject and body of core's reset mail.
   *
   * @return array{0: string, 1: \Drupal\Component\Render\FormattableMarkup}
   *   Subject and body.
   */
  public function build(UserInterface $account, string $langcode): array {
    $language = $this->languageManager->getLanguage($langcode);
    $original = $this->languageManager->getConfigOverrideLanguage();
    if ($language) {
      $this->languageManager->setConfigOverrideLanguage($language);
    }
    $mail_config = $this->configFactory->get('user.mail');
    $options = [
      'langcode' => $langcode,
      // Drupal 11.4+ service; user_mail_tokens() before.
      'callback' => $this->oneTimeAuthentication ? [$this->oneTimeAuthentication, 'tokens'] : 'user_mail_tokens',
      'clear' => TRUE,
    ];
    $variables = ['user' => $account];
    $subject = PlainTextOutput::renderFromHtml($this->token->replace((string) $mail_config->get('password_reset.subject'), $variables, $options));
    $body = new FormattableMarkup($this->token->replace((string) $mail_config->get('password_reset.body'), $variables, $options), []);
    $this->languageManager->setConfigOverrideLanguage($original);
    return [$subject, $body];
  }

  /**
   * Rebuilds a message of hook_mail_alter() when needed.
   */
  public function alterMessage(array &$message): void {
    $account = $message['params']['account'] ?? NULL;
    if ($this->applies((string) ($message['id'] ?? ''), $account)) {
      [$message['subject'], $body] = $this->build($account, (string) $message['langcode']);
      $message['body'] = [$body];
    }
  }

  /**
   * Rebuilds an e-mail of hook_mailer_build() (symfony_mailer) when needed.
   *
   * @param \Drupal\symfony_mailer\EmailInterface $email
   *   The e-mail; not typed: symfony_mailer is optional.
   */
  public function alterEmail($email): void {
    $legacy = $email->getParams()['legacy_message'] ?? [];
    $account = $legacy['params']['account'] ?? NULL;
    if ($legacy && $this->applies((string) ($legacy['id'] ?? ''), $account)) {
      [$subject, $body] = $this->build($account, (string) $legacy['langcode']);
      $email->setSubject($subject);
      $email->setBody($body);
    }
  }

}

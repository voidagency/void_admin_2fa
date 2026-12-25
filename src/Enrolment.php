<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Component\Utility\Crypt;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\Site\Settings;
use Drupal\Core\Url;
use Drupal\persistent_login\TokenManager;
use Drupal\user\UserDataInterface;
use Drupal\user\UserInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Enrolment state of a 2FA account: grace, "already enrolled", recovery.
 *
 * Kept in user.data under "void_admin_2fa", which the tfa resets (account
 * form, drush tfa:reset-user, disabling tfa) do not delete: they only delete
 * the "tfa" data.
 *
 * - The second factor is active once tfa holds a TOTP secret (first valid
 *   code of the setup).
 * - enrolled_once: set at the first enrolment. A reset account carrying it
 *   has no grace: only a recovery link opens a session, for enrolment only.
 * - grace: first enrolment only, counted here, so a tfa reset gives no new
 *   period.
 *
 * No mail: every event is logged (channel void_admin_2fa) with the account,
 * the author, the time and the IP address.
 *
 * With Persistent Login, the "remember me" tokens of the account are deleted
 * at enrolment, at a reset and when a recovery link is used.
 */
class Enrolment {

  /**
   * Refusal reasons of a login before an active second factor.
   */
  public const REFUSED_RESET = 'reset';
  public const REFUSED_LOGINS = 'logins';
  public const REFUSED_EXPIRED = 'expired';

  public function __construct(
    protected UserDataInterface $userData,
    protected TwoFactorPolicy $policy,
    protected TimeInterface $time,
    protected RequestStack $requestStack,
    protected LoggerInterface $logger,
    protected ?TokenManager $persistentLoginTokens = NULL,
  ) {}

  /**
   * Whether the second factor of the account is active.
   */
  public function isActive(int|string $uid): bool {
    return $this->policy->isTfaEnrolled($uid);
  }

  /**
   * Whether the account has enrolled once.
   */
  public function hasEnrolledBefore(int|string $uid): bool {
    return (bool) $this->get($uid, 'enrolled_once');
  }

  /**
   * Whether the account is in a session opened by a recovery link.
   */
  public function isRecoverySession(int|string $uid): bool {
    return (bool) $this->get($uid, 'recovery_session');
  }

  /**
   * Records a new enrolment (a TOTP secret not seen yet).
   *
   * Called after the tfa setup, at login and on requests of 2FA accounts:
   * cheap when nothing changed.
   */
  public function recordEnrolment(UserInterface $account, ?AccountInterface $author = NULL): void {
    $seed = $this->userData->get('tfa', (int) $account->id(), 'tfa_totp_seed');
    $created = is_array($seed) ? (int) ($seed['created'] ?? 0) : 0;
    if (!$this->isActive($account->id()) || (int) $this->get($account->id(), 'seed') === $created) {
      return;
    }
    $uid = $account->id();
    $now = $this->time->getRequestTime();
    $first = !$this->hasEnrolledBefore($uid);
    if ($first) {
      $this->set($uid, 'enrolled_once', $now);
    }
    $this->set($uid, 'seed', $created);
    $this->set($uid, 'last_enrolled', $now);
    $this->userData->delete('void_admin_2fa', (int) $uid, 'recovery_session');
    $this->clearPersistentLogins($account);
    $this->log('notice', $first ? 'First enrolment of @name' : 'New enrolment of @name', $account, $author ?? $account);
  }

  /**
   * Why a login of a 2FA account without active second factor is refused.
   *
   * @return string|null
   *   One of the REFUSED_* constants, or NULL when the grace allows it.
   */
  public function loginRefusal(UserInterface $account): ?string {
    $this->detectReset($account);
    if ($this->hasEnrolledBefore($account->id())) {
      return self::REFUSED_RESET;
    }
    if ($this->grace($account->id())['count'] >= TwoFactorSettings::graceLogins()) {
      return self::REFUSED_LOGINS;
    }
    return $this->isGraceExpired($account->id()) ? self::REFUSED_EXPIRED : NULL;
  }

  /**
   * Whether the grace period (days) is over.
   *
   * Exactly at the limit the grace still runs (strict comparison).
   */
  public function isGraceExpired(int|string $uid): bool {
    $days = TwoFactorSettings::graceDays();
    $grace = $this->grace($uid);
    return $days > 0 && $grace['count'] > 0
      && $this->time->getRequestTime() - $grace['start'] > $days * 86400;
  }

  /**
   * Counts a grace login; the first one starts the period.
   */
  public function recordGraceLogin(UserInterface $account): void {
    $grace = $this->grace($account->id());
    if ($grace['count'] === 0) {
      // No grace login yet: an old date left without count is replaced.
      $grace['start'] = $this->time->getRequestTime();
    }
    $grace['count']++;
    $this->set($account->id(), 'grace', $grace);
    $this->log('notice', 'Grace login @count of @name (no second factor yet)', $account, $account, ['@count' => $grace['count']]);
  }

  /**
   * Grace state: start (timestamp) and count.
   */
  protected function grace(int|string $uid): array {
    $grace = $this->get($uid, 'grace');
    $count = is_array($grace) ? (int) ($grace['count'] ?? 0) : 0;
    return [
      'start' => $count > 0 ? (int) ($grace['start'] ?? 0) : 0,
      'count' => $count,
    ];
  }

  /**
   * Issues a recovery link: one use, short lifetime, enrolment only.
   *
   * The link is handed over by the administrator: no mail.
   *
   * @param \Drupal\user\UserInterface $account
   *   The account that lost its second factor.
   * @param \Drupal\Core\Session\AccountInterface|null $author
   *   The administrator, or NULL for Drush.
   *
   * @return string
   *   The absolute URL of the link.
   */
  public function issueRecovery(UserInterface $account, ?AccountInterface $author): string {
    if ($author && (int) $author->id() === (int) $account->id()) {
      throw new \InvalidArgumentException('A recovery link cannot be issued for your own account.');
    }
    if (!$this->policy->isRequired($account)) {
      throw new \InvalidArgumentException('This account does not use two-factor authentication.');
    }
    if ($this->policy->isTfaEnrolled($account->id())) {
      throw new \InvalidArgumentException('This account still has a TOTP application: reset its second factor first.');
    }
    if (is_array($this->get($account->id(), 'recovery'))) {
      $this->log('notice', 'Unused recovery link of @name replaced', $account, $author);
    }
    $token = Crypt::randomBytesBase64(32);
    $expires = $this->time->getRequestTime() + TwoFactorSettings::recoveryLinkLifetime();
    $this->set($account->id(), 'recovery', [
      'hash' => $this->hash($token),
      'expires' => $expires,
      'author' => $this->authorName($author),
    ]);
    $this->log('warning', 'Recovery link for @name issued, valid until @expires', $account, $author, ['@expires' => date('c', $expires)]);
    return Url::fromRoute('void_admin_2fa.recovery', ['user' => $account->id(), 'token' => $token], ['absolute' => TRUE])->toString();
  }

  /**
   * Checks a recovery link.
   *
   * @return string|null
   *   NULL when valid, else "invalid" or "expired".
   */
  public function checkRecoveryToken(UserInterface $account, string $token): ?string {
    $recovery = $this->get($account->id(), 'recovery');
    if (!is_array($recovery) || !hash_equals((string) $recovery['hash'], $this->hash($token))) {
      $this->log('warning', 'Invalid or used recovery link presented for @name', $account, NULL);
      return 'invalid';
    }
    if ($this->policy->isTfaEnrolled($account->id())) {
      return 'invalid';
    }
    if ($this->time->getRequestTime() > (int) $recovery['expires']) {
      $this->log('warning', 'Expired recovery link presented for @name (issued by @issuer)', $account, NULL, ['@issuer' => $recovery['author']]);
      return 'expired';
    }
    return NULL;
  }

  /**
   * Uses a valid recovery link: it cannot be used again.
   */
  public function useRecovery(UserInterface $account): void {
    $recovery = $this->get($account->id(), 'recovery');
    $this->userData->delete('void_admin_2fa', (int) $account->id(), 'recovery');
    $now = $this->time->getRequestTime();
    $this->set($account->id(), 'recovery_session', $now);
    $this->set($account->id(), 'last_recovery', $now);
    $this->clearPersistentLogins($account);
    $this->log('warning', 'Recovery link of @name used (issued by @issuer)', $account, $account, ['@issuer' => is_array($recovery) ? $recovery['author'] : '?']);
  }

  /**
   * Logs a reset of the second factor made with the tfa form.
   */
  public function recordReset(UserInterface $account, ?AccountInterface $author): void {
    if ($this->isActive($account->id())) {
      return;
    }
    $this->clearPersistentLogins($account);
    if ($this->get($account->id(), 'seed') !== NULL) {
      $this->userData->delete('void_admin_2fa', (int) $account->id(), 'seed');
      $this->log('warning', 'Second factor of @name reset', $account, $author);
    }
  }

  /**
   * Logs a reset made elsewhere (drush tfa:reset-user), once, when seen.
   *
   * Drush runs the tfa command in its own container: the reset is noticed
   * at the next login attempt or request of the account; the author is not
   * known (see the Drush log of tfa).
   */
  public function detectReset(UserInterface $account): void {
    if ($this->get($account->id(), 'seed') !== NULL && !$this->isActive($account->id())) {
      $this->userData->delete('void_admin_2fa', (int) $account->id(), 'seed');
      $this->clearPersistentLogins($account);
      $this->logger->warning('Second factor of @name (uid @uid) found reset (drush tfa:reset-user or other tool), noticed at @time from @ip.', [
        '@name' => $account->getAccountName(),
        '@uid' => $account->id(),
        '@time' => date('c', $this->time->getRequestTime()),
        '@ip' => $this->requestStack->getCurrentRequest()?->getClientIp() ?? 'cli',
      ]);
    }
  }

  /**
   * Deletes the Persistent Login tokens of the account, if installed.
   */
  protected function clearPersistentLogins(UserInterface $account): void {
    $this->persistentLoginTokens?->clearUsersTokens($account);
  }

  /**
   * Dates shown to the owner at login: enrolment and last recovery.
   *
   * @return array{enrolled: int|null, recovery: int|null}
   *   Timestamps.
   */
  public function history(int|string $uid): array {
    $enrolled = $this->get($uid, 'last_enrolled');
    $recovery = $this->get($uid, 'last_recovery');
    return [
      'enrolled' => is_numeric($enrolled) ? (int) $enrolled : NULL,
      'recovery' => is_numeric($recovery) ? (int) $recovery : NULL,
    ];
  }

  /**
   * Logs an event with the account, the author, the time and the IP.
   */
  protected function log(string $level, string $message, UserInterface $account, ?AccountInterface $author, array $context = []): void {
    $this->logger->log($level, $message . ' (uid @uid), by @author, at @time, from @ip.', $context + [
      '@name' => $account->getAccountName(),
      '@uid' => $account->id(),
      '@author' => $this->authorName($author),
      '@time' => date('c', $this->time->getRequestTime()),
      '@ip' => $this->requestStack->getCurrentRequest()?->getClientIp() ?? 'cli',
    ]);
  }

  /**
   * Name of the author of an action.
   */
  protected function authorName(?AccountInterface $author): string {
    if (!$author) {
      return PHP_SAPI === 'cli' ? 'drush' : 'anonymous';
    }
    return $author->getAccountName() . ' (uid ' . $author->id() . ')';
  }

  /**
   * Keyed hash of a token: only the hash is stored.
   */
  protected function hash(string $token): string {
    return Crypt::hmacBase64($token, Settings::getHashSalt() . 'void_admin_2fa');
  }

  /**
   * Reads a value of the module.
   */
  protected function get(int|string $uid, string $name): mixed {
    return $this->userData->get('void_admin_2fa', (int) $uid, $name);
  }

  /**
   * Writes a value of the module.
   */
  protected function set(int|string $uid, string $name, mixed $value): void {
    $this->userData->set('void_admin_2fa', (int) $uid, $name, $value);
  }

}

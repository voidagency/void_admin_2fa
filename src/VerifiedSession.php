<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa;

use Drupal\Core\Session\AccountInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\SessionInterface;

/**
 * What the browser session of a 2FA account has proved at login.
 *
 * The session carries a mark set by the login itself, never derived from the
 * state of the account:
 * - code: login through the code of tfa (or a trusted login route), for the
 *   TOTP application the account had then;
 * - grace: password only, during the grace of the first enrolment;
 * - enrolment: recovery link, for the enrolment only.
 *
 * A session of a 2FA account without the mark (opened before this version,
 * before the account became subject, or by a login that did not go through
 * the module, such as a "remember me" cookie) is not verified.
 */
class VerifiedSession {

  /**
   * Session key of the mark.
   */
  public const KEY = 'void_admin_2fa';

  /**
   * Levels of the mark.
   */
  public const CODE = 'code';
  public const GRACE = 'grace';
  public const ENROLMENT = 'enrolment';

  /**
   * What the session may do.
   */
  public const FULL = 'full';
  public const LIMITED = 'limited';
  public const ENROLMENT_ONLY = 'enrolment_only';
  public const NOT_VERIFIED = 'not_verified';

  public function __construct(
    protected RequestStack $requestStack,
    protected Enrolment $enrolment,
  ) {}

  /**
   * Marks the session of the current request for the account.
   *
   * The session ID is renewed unless the login has just done it.
   */
  public function grant(AccountInterface $account, string $level, bool $migrate = FALSE): void {
    $session = $this->session();
    if (!$session) {
      return;
    }
    if ($migrate) {
      $session->migrate();
    }
    $session->set(self::KEY, [
      'uid' => (int) $account->id(),
      'level' => $level,
      'seed' => $level === self::CODE ? $this->enrolment->seedCreated($account->id()) : 0,
    ]);
  }

  /**
   * Marks the session as opened with the code of a new application.
   *
   * Called after the TOTP setup of the owner, which checks the password and
   * a code of the new application. Only a session already marked for the
   * account, whose mark does not hold this application yet, is upgraded: the
   * request was accepted with that mark, so the application was set up
   * during this request.
   */
  public function upgradeAfterSetup(AccountInterface $account): void {
    $mark = $this->session()?->get(self::KEY);
    $uid = (int) $account->id();
    if (!is_array($mark) || (int) ($mark['uid'] ?? 0) !== $uid || !$this->enrolment->isActive($uid)) {
      return;
    }
    if (($mark['level'] ?? NULL) === self::CODE && (int) ($mark['seed'] ?? 0) === $this->enrolment->seedCreated($uid)) {
      return;
    }
    $this->grant($account, self::CODE, TRUE);
  }

  /**
   * Whether the account of the request comes from its session.
   *
   * Cookie sessions and sessions restored by another provider write the
   * account in the session; HTTP authentication (OAuth2 bearer) does not.
   */
  public function isSessionAccount(AccountInterface $account): bool {
    $session = $this->session();
    return $session && $account->isAuthenticated() && (int) $session->get('uid') === (int) $account->id();
  }

  /**
   * What the session of the account may do.
   */
  public function state(AccountInterface $account): string {
    $mark = $this->session()?->get(self::KEY);
    $uid = (int) $account->id();
    if (!is_array($mark) || (int) ($mark['uid'] ?? 0) !== $uid) {
      return self::NOT_VERIFIED;
    }
    $active = $this->enrolment->isActive($uid);
    return match ($mark['level'] ?? NULL) {
      self::CODE => $this->codeState($uid, $active, (int) ($mark['seed'] ?? 0)),
      self::GRACE => $active ? self::NOT_VERIFIED : $this->graceState($uid),
      self::ENROLMENT => $active ? self::NOT_VERIFIED : self::ENROLMENT_ONLY,
      default => self::NOT_VERIFIED,
    };
  }

  /**
   * Session opened with the code of an application.
   *
   * Reset since: enrolment only. Another application since: not verified.
   */
  protected function codeState(int $uid, bool $active, int $seed): string {
    if (!$active) {
      return self::ENROLMENT_ONLY;
    }
    return $seed === $this->enrolment->seedCreated($uid) ? self::FULL : self::NOT_VERIFIED;
  }

  /**
   * Password-only session of the grace.
   */
  protected function graceState(int $uid): string {
    return $this->enrolment->hasEnrolledBefore($uid) || $this->enrolment->isGraceExpired($uid)
      ? self::ENROLMENT_ONLY
      : self::LIMITED;
  }

  /**
   * Level of the mark of the session for the account, if any.
   */
  public function level(AccountInterface $account): ?string {
    $mark = $this->session()?->get(self::KEY);
    return is_array($mark) && (int) ($mark['uid'] ?? 0) === (int) $account->id() ? ($mark['level'] ?? NULL) : NULL;
  }

  /**
   * Session of the current request.
   */
  protected function session(): ?SessionInterface {
    $request = $this->requestStack->getCurrentRequest();
    return $request instanceof Request && $request->hasSession() ? $request->getSession() : NULL;
  }

}

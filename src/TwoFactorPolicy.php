<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa;

use Drupal\Component\Plugin\PluginManagerInterface;
use Drupal\Core\Database\DatabaseExceptionWrapper;
use Drupal\Core\Entity\EntityStorageInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\key\KeyRepositoryInterface;
use Drupal\user\UserDataInterface;
use Psr\Log\LoggerInterface;

/**
 * Who must use a second factor, and whether they can.
 */
class TwoFactorPolicy {

  /**
   * Key problem: no value (variable or file missing, or empty).
   */
  public const KEY_MISSING = 'missing';

  /**
   * Key problem: the value is not 32 bytes once decoded.
   */
  public const KEY_SIZE = 'size';

  /**
   * Permissions that open the back-office: an exempt account has none.
   */
  public const BACK_OFFICE_PERMISSIONS = [
    'access administration pages',
    'access content overview',
    'access toolbar',
    'view the administration theme',
    'administer site configuration',
    'administer users',
    'administer permissions',
    'administer nodes',
    'access user profiles',
  ];

  /**
   * Accounts already reported as wrongly exempt during this request.
   *
   * @var bool[]
   */
  protected array $warned = [];

  /**
   * Key status of the request, computed once.
   *
   * @var string|false|null
   *   NULL when not computed, FALSE when the key is usable.
   */
  protected string|false|null $keyProblem = NULL;

  public function __construct(
    protected UserDataInterface $userData,
    protected KeyRepositoryInterface $keyRepository,
    protected PluginManagerInterface $validationManager,
    protected EntityTypeManagerInterface $entityTypeManager,
    protected LoggerInterface $logger,
  ) {}

  /**
   * Whether the account must use a second factor.
   *
   * User 1 and the accounts of a required role do. An account of a required
   * role listed in exempt_accounts (a service account) does not, as long as
   * it has no back-office access (administrator role flag or one of
   * BACK_OFFICE_PERMISSIONS): otherwise it stays subject to 2FA and a
   * warning is logged.
   */
  public function isRequired(AccountInterface $account): bool {
    if ($account->isAnonymous()) {
      return FALSE;
    }
    if ($this->isListedExempt($account)) {
      if (!$this->hasBackOfficeAccess($account)) {
        return FALSE;
      }
      $this->warnWronglyExempt($account);
    }
    return (int) $account->id() === 1
      || (bool) array_intersect(TwoFactorSettings::requiredRoles(), $account->getRoles(TRUE));
  }

  /**
   * Roles of the site that may need 2FA.
   *
   * Not subject, but with a restricted or administration permission, or the
   * administrator flag (status report, for review; none is added).
   *
   * @return string[]
   *   Role labels keyed by role ID.
   */
  public function rolesToReview(array $restricted_permissions): array {
    $sensitive = array_merge($restricted_permissions, self::BACK_OFFICE_PERMISSIONS);
    $roles = [];
    foreach ($this->entityTypeManager->getStorage('user_role')->loadMultiple() as $rid => $role) {
      if (in_array($rid, TwoFactorSettings::LOCKED_ROLES, TRUE) || in_array($rid, TwoFactorSettings::requiredRoles(), TRUE)) {
        continue;
      }
      if ($role->isAdmin() || array_intersect($role->getPermissions(), $sensitive)) {
        $roles[$rid] = (string) $role->label();
      }
    }
    return $roles;
  }

  /**
   * Logs once that locked roles listed in the settings have no effect.
   */
  public function warnLockedRoles(): void {
    $ignored = TwoFactorSettings::ignoredLockedRoles();
    if ($ignored && empty($this->warned['locked'])) {
      $this->warned['locked'] = TRUE;
      $this->logger->warning('Roles @roles listed in $settings[\'void_admin_2fa\'] have no effect: plain authenticated users stay out of two-factor authentication.', ['@roles' => implode(', ', $ignored)]);
    }
  }

  /**
   * Whether the account is listed in exempt_accounts (name or ID).
   */
  public function isListedExempt(AccountInterface $account): bool {
    $listed = TwoFactorSettings::exemptAccounts();
    return $listed && (in_array((string) $account->id(), $listed, TRUE) || in_array((string) $account->getAccountName(), $listed, TRUE));
  }

  /**
   * Whether the account can reach the back-office.
   */
  public function hasBackOfficeAccess(AccountInterface $account): bool {
    if ((int) $account->id() === 1) {
      return TRUE;
    }
    // A role with the administrator flag has every permission.
    foreach ($this->entityTypeManager->getStorage('user_role')->loadMultiple($account->getRoles(TRUE)) as $role) {
      if ($role->isAdmin()) {
        return TRUE;
      }
    }
    foreach (self::BACK_OFFICE_PERMISSIONS as $permission) {
      if ($account->hasPermission($permission)) {
        return TRUE;
      }
    }
    return FALSE;
  }

  /**
   * Listed exempt accounts that have a back-office access (status report).
   *
   * @return string[]
   *   Account names.
   */
  public function wronglyExemptAccounts(): array {
    $listed = TwoFactorSettings::exemptAccounts();
    if (!$listed) {
      return [];
    }
    $storage = $this->entityTypeManager->getStorage('user');
    $ids = array_filter($listed, 'ctype_digit');
    $accounts = ($ids ? $storage->loadMultiple($ids) : []) + $storage->loadByProperties(['name' => array_values(array_diff($listed, $ids))]);
    $names = [];
    foreach ($accounts as $account) {
      if ($this->hasBackOfficeAccess($account)) {
        $names[] = $account->getAccountName();
      }
    }
    sort($names);
    return array_values(array_unique($names));
  }

  /**
   * Logs once per request that a listed account is not exempt.
   */
  protected function warnWronglyExempt(AccountInterface $account): void {
    $uid = (int) $account->id();
    if (empty($this->warned[$uid])) {
      $this->warned[$uid] = TRUE;
      $this->logger->warning('@name is listed in exempt_accounts but has a back-office access: it stays subject to two-factor authentication. Exempt accounts must be service accounts without back-office access.', ['@name' => $account->getAccountName()]);
    }
  }

  /**
   * Revokes the OAuth tokens (simple_oauth) of the 2FA accounts.
   *
   * Access and refresh tokens issued before the requirement stop working;
   * tokens of the other accounts (integrations, service accounts) are kept.
   * Nothing to do without simple_oauth.
   *
   * @return int
   *   Number of tokens deleted.
   */
  public function revokeOauthTokens(): int {
    if (!$this->entityTypeManager->hasDefinition('oauth2_token')) {
      return 0;
    }
    $storage = $this->entityTypeManager->getStorage('oauth2_token');
    try {
      $ids = $this->subjectTokenIds($storage);
    }
    catch (DatabaseExceptionWrapper $e) {
      // Table of the tokens not created yet (simple_oauth being installed).
      $this->logger->warning('OAuth tokens not checked: @message', ['@message' => $e->getMessage()]);
      return 0;
    }
    if ($ids) {
      $storage->delete($storage->loadMultiple($ids));
      $this->logger->notice('@count OAuth tokens of accounts that require two-factor authentication revoked.', ['@count' => count($ids)]);
    }
    return count($ids);
  }

  /**
   * IDs of the OAuth tokens of the 2FA accounts.
   *
   * @return int[]
   *   Token IDs.
   */
  protected function subjectTokenIds(EntityStorageInterface $storage): array {
    $uids = [];
    foreach ($storage->getAggregateQuery()->accessCheck(FALSE)->groupBy('auth_user_id')->execute() as $row) {
      if (!empty($row['auth_user_id'])) {
        $uids[] = (int) $row['auth_user_id'];
      }
    }
    $subject = [];
    foreach ($uids ? $this->entityTypeManager->getStorage('user')->loadMultiple($uids) : [] as $account) {
      if ($this->isRequired($account)) {
        $subject[] = (int) $account->id();
      }
    }
    return $subject ? array_values($storage->getQuery()->accessCheck(FALSE)->condition('auth_user_id', $subject, 'IN')->execute()) : [];
  }

  /**
   * Whether the account has a TOTP application set up in tfa.
   *
   * Not enough for an active second factor: see Enrolment::isActive().
   */
  public function isTfaEnrolled(int|string $uid): bool {
    $settings = $this->userData->get('tfa', (int) $uid, 'tfa_user_settings');
    if (!is_array($settings) || empty($settings['status']) || empty($settings['data']['plugins']['tfa_totp'])) {
      return FALSE;
    }
    return !empty($this->userData->get('tfa', (int) $uid, 'tfa_totp_seed'));
  }

  /**
   * Whether the stored TOTP secret of an enrolled account can be decrypted.
   *
   * FALSE when the key was changed since enrolment: tfa would throw.
   */
  public function canReadSecret(int|string $uid): bool {
    try {
      return (bool) $this->validationManager->createInstance('tfa_totp', ['uid' => (int) $uid])->ready();
    }
    catch (\Throwable) {
      return FALSE;
    }
  }

  /**
   * Returns the key problem, or NULL when the key is usable.
   *
   * Never returns or logs the key value.
   */
  public function keyProblem(): ?string {
    if ($this->keyProblem === NULL) {
      $this->keyProblem = $this->computeKeyProblem() ?? FALSE;
    }
    return $this->keyProblem ?: NULL;
  }

  /**
   * Forgets the key status (tests, and long-running processes).
   */
  public function resetKeyStatus(): void {
    $this->keyProblem = NULL;
  }

  /**
   * Checks the key without keeping its value.
   */
  protected function computeKeyProblem(): ?string {
    $key = $this->keyRepository->getKey(TwoFactorSettings::KEY_ID);
    if (!$key) {
      return self::KEY_MISSING;
    }
    try {
      $value = $key->getKeyValue(TRUE);
    }
    catch (\Throwable) {
      return self::KEY_MISSING;
    }
    if (!is_string($value) || $value === '') {
      return self::KEY_MISSING;
    }
    return strlen($value) === 32 ? NULL : self::KEY_SIZE;
  }

}

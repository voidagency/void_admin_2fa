<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Functional;

use Drupal\Core\Session\AccountInterface;
use Drupal\Tests\BrowserTestBase;
use Drupal\user\Entity\Role;
use Drupal\user\UserInterface;
use Otp\GoogleAuthenticator;
use Otp\Otp;
use ParagonIE\ConstantTime\Encoding;

/**
 * Real HTTP requests to the test site, with its sessions and cookies.
 *
 * The site reads the key from the TFA_ENCRYPTION_KEY environment variable:
 * the web server and the test process must share it (see the README of the
 * tests). Kernel tests run in CLI, where sessions are never saved: what a
 * session keeps between requests is checked here.
 */
abstract class TwoFactorBrowserTestBase extends BrowserTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'tfa',
    'key',
    'encrypt',
    'real_aes',
    'void_admin_2fa',
    'void_admin_2fa_test',
  ];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * Password of the test accounts.
   */
  protected string $password = 'Pa55-word-for-tests';

  /**
   * Back-office account (role administrator).
   */
  protected UserInterface $admin;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    Role::create(['id' => 'administrator', 'label' => 'Administrator'])
      ->grantPermission('administer users')
      ->grantPermission('access administration pages')
      ->grantPermission('access user profiles')
      ->save();
    $this->admin = $this->createAccount('boss', ['administrator']);
  }

  /**
   * Creates an active account with the test password.
   */
  protected function createAccount(string $name, array $roles = []): UserInterface {
    $account = $this->container->get('entity_type.manager')->getStorage('user')->create([
      'name' => $name,
      'mail' => $name . '@example.com',
      'pass' => $this->password,
      'status' => 1,
      'roles' => $roles,
    ]);
    $account->save();
    return $account;
  }

  /**
   * Stores a TOTP application as the tfa setup does, out of any session.
   *
   * @return string
   *   The base32 seed.
   */
  protected function enrol(UserInterface $account): string {
    $seed = (new GoogleAuthenticator())->generateRandom();
    \Drupal::service('plugin.manager.tfa.validation')->createInstance('tfa_totp', ['uid' => $account->id()])->storeSeed($seed);
    \Drupal::service('user.data')->set('tfa', $account->id(), 'tfa_user_settings', [
      'saved' => time(),
      'status' => 1,
      'data' => ['plugins' => ['tfa_totp' => 'tfa_totp'], 'sms' => FALSE],
      'validation_skipped' => 0,
    ]);
    return $seed;
  }

  /**
   * Enrols from another browser: stored, then seen by the module.
   */
  protected function enrolElsewhere(UserInterface $account): string {
    $seed = $this->enrol($account);
    \Drupal::service('void_admin_2fa.enrolment')->recordEnrolment($account, $account);
    return $seed;
  }

  /**
   * Current TOTP code of a seed.
   */
  protected function totp(string $seed): string {
    return (new Otp())->totp(Encoding::base32DecodeUpper($seed), (int) floor(time() / 30));
  }

  /**
   * Password on the login form (tfa).
   */
  protected function loginPassword(string $name, array $extra = []): void {
    $this->drupalGet('user/login');
    $this->submitForm(['name' => $name, 'pass' => $this->password] + $extra, 'Log in');
  }

  /**
   * Password, then the code of the application.
   */
  protected function loginWithCode(string $name, string $seed): void {
    $this->loginPassword($name);
    $this->assertStringContainsString('/tfa/', $this->getUrl(), 'Code form.');
    $this->submitForm(['code' => $this->totp($seed)], 'Verify');
  }

  /**
   * Account of the browser session, 0 when anonymous.
   */
  protected function browserUid(): int {
    $this->drupalGet('void-admin-2fa-test/page');
    if ($this->getSession()->getStatusCode() !== 200) {
      return 0;
    }
    return (int) (json_decode($this->getSession()->getPage()->getContent(), TRUE)['uid'] ?? 0);
  }

  /**
   * Status code of a page (redirects followed).
   */
  protected function statusOf(string $path, array $options = []): int {
    $this->drupalGet($path, $options);
    return $this->getSession()->getStatusCode();
  }

  /**
   * Path of the current page, without query.
   */
  protected function currentPath(): string {
    return (string) parse_url($this->getUrl(), PHP_URL_PATH);
  }

  /**
   * Rows of the sessions table of an account.
   */
  protected function sessionRows(UserInterface $account): int {
    return (int) \Drupal::database()->query('SELECT COUNT(*) FROM {sessions} WHERE [uid] = :uid', [':uid' => $account->id()])->fetchField();
  }

  /**
   * Starts a new browser: no cookie.
   */
  protected function newBrowser(): void {
    $this->getSession()->restart();
  }

  /**
   * Fresh copy of an account.
   */
  protected function reload(AccountInterface $account): UserInterface {
    return \Drupal::entityTypeManager()->getStorage('user')->loadUnchanged($account->id());
  }

}

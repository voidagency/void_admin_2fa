<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\Core\Test\AssertMailTrait;
use Drupal\user\Entity\Role;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Logins of 2FA accounts go through tfa, and only through tfa.
 *
 * Requests go through the HTTP kernel. Sessions: the kernel test shares one
 * session store between requests and has no cookie, so the current account
 * after a request is read from the current_user service.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class LoginFlowTest extends TwoFactorKernelTestBase {

  use AssertMailTrait;

  /**
   * Query strings that PHP reads as _format=json.
   */
  public static function jsonFormats(): array {
    return [
      'plain' => ['?_format=json'],
      'dot' => ['?.format=json'],
      'encoded dot' => ['?%2Eformat=json'],
      'plus' => ['?+_format=json'],
      'encoded letter' => ['?_%66ormat=json'],
    ];
  }

  /**
   * JSON login of a 2FA account: 403, whatever the spelling of _format.
   */
  #[DataProvider('jsonFormats')]
  public function testJsonLoginRefused(string $query): void {
    $response = $this->postJson('/user/login' . $query, ['name' => 'admin', 'pass' => $this->password]);
    $this->assertSame(403, $response->getStatusCode(), (string) $response->getContent());
    $this->assertSame(0, $this->currentUid());

    // Characterization: a front account still logs in.
    $response = $this->postJson('/user/login' . $query, ['name' => 'front', 'pass' => $this->password]);
    $this->assertSame(200, $response->getStatusCode(), (string) $response->getContent());
    $this->assertSame((int) $this->front->id(), $this->currentUid());
  }

  /**
   * JSON password reset of a 2FA account: same empty 200, no mail.
   */
  #[DataProvider('jsonFormats')]
  public function testJsonPasswordResetRefused(string $query): void {
    $response = $this->postJson('/user/password' . $query, ['name' => 'admin']);
    $this->assertSame(200, $response->getStatusCode());
    $this->assertSame('', (string) $response->getContent());
    $response = $this->postJson('/user/password' . $query, ['mail' => 'admin@example.com']);
    $this->assertSame(200, $response->getStatusCode());
    $this->assertSame([], $this->getMails(), 'No reset mail for the 2FA account.');

    // Characterization: a front account still gets its mail.
    $response = $this->postJson('/user/password' . $query, ['name' => 'front']);
    $this->assertSame(200, $response->getStatusCode());
    $this->assertCount(1, $this->getMails(['id' => 'user_password_reset']));
    $this->assertSame('front@example.com', $this->getMails()[0]['to']);
  }

  /**
   * The core login form on another route logs a 2FA account out.
   */
  public function testCoreLoginFormRefused(): void {
    $response = $this->submitLogin('/void-admin-2fa-test/core-login', 'admin');
    $this->assertSame(0, $this->currentUid(), 'Logged out at once.');
    $this->assertSame(302, $response->getStatusCode());
    $this->assertStringEndsWith('/tfa/login', $response->headers->get('Location'));

    // Characterization: a front account logs in with the same form.
    $this->submitLogin('/void-admin-2fa-test/core-login', 'front');
    $this->assertSame((int) $this->front->id(), $this->currentUid());
  }

  /**
   * Exempt service account: the core form logs it in.
   */
  public function testCoreLoginFormExempt(): void {
    $this->submitLogin('/void-admin-2fa-test/core-login', 'technical');
    $this->assertSame((int) $this->technical->id(), $this->currentUid());
  }

  /**
   * A route listed in trusted_login_routes keeps its logins.
   */
  public function testTrustedLoginRoute(): void {
    $this->setSetting('void_admin_2fa', ['trusted_login_routes' => ['void_admin_2fa_test.core_login']]);
    $this->submitLogin('/void-admin-2fa-test/core-login', 'admin');
    $this->assertSame((int) $this->admin->id(), $this->currentUid());
  }

  /**
   * A listed account with a back-office role stays subject to 2FA.
   */
  public function testWronglyExemptAccount(): void {
    $this->setSetting('void_admin_2fa', ['exempt_accounts' => ['technical', 'listed_admin']]);
    $logger = $this->captureLogs();
    // A back-office access: a role with an administration permission.
    Role::load('administrator')->grantPermission('access administration pages')->save();
    $this->createAccount('listed_admin', ['administrator']);

    $this->submitLogin('/void-admin-2fa-test/core-login', 'listed_admin');
    $this->assertSame(0, $this->currentUid(), 'Not exempt: the core form login is closed.');
    $this->assertNotEmpty(preg_grep('/^listed_admin is listed in exempt_accounts but has a back-office access/', $logger->messages));

    $requirements = $this->container->get('module_handler')->invoke('void_admin_2fa', 'requirements', ['runtime']);
    $this->assertSame('listed_admin', (string) $requirements['void_admin_2fa_exempt']['value']);

    // The service account, without back-office access, is exempt.
    $this->assertFalse($this->container->get('void_admin_2fa.policy')->isRequired($this->technical));
  }

  /**
   * Enrolled: password then code, and the guard keeps that login.
   */
  public function testCodeLoginThroughTfa(): void {
    $seed = $this->enrol($this->admin);
    $response = $this->submitLogin('/user/login', 'admin');
    $this->assertSame(0, $this->currentUid(), 'Not logged in before the code.');
    $location = (string) $response->headers->get('Location');
    $this->assertMatchesRegularExpression('#/tfa/' . $this->admin->id() . '/[^/?]+$#', $location);

    // Second step submitted in-process: sessions are not saved in CLI, so
    // the HTTP kernel loses the tfa context between two requests. The route
    // is the real one (the guard checks it), the code check is tfa's.
    $this->submitEntryForm($this->admin, '000000');
    $this->assertSame(0, $this->currentUid(), 'Wrong code: no login.');
    $this->submitEntryForm($this->admin, $this->totp($seed));
    $this->assertSame((int) $this->admin->id(), $this->currentUid(), 'The tfa login is kept by the guard.');
  }

  /**
   * Key changed since the enrolment: the login stops at the password step.
   */
  public function testKeyChangedSinceEnrolment(): void {
    $this->enrol($this->admin);
    static::setRandomKey();
    $this->container->get('void_admin_2fa.policy')->resetKeyStatus();
    $response = $this->submitLogin('/user/login', 'admin');
    $this->assertSame(0, $this->currentUid());
    $this->assertStringContainsString('the encryption key has changed since your application was set up', (string) $response->getContent());
  }

  /**
   * Without key: no login for a 2FA account, with a clear message.
   */
  public function testMissingKey(): void {
    $this->removeKey();
    $response = $this->submitLogin('/user/login', 'admin');
    $this->assertSame(0, $this->currentUid());
    $this->assertStringContainsString('encryption key is missing', (string) $response->getContent());

    // Any other login of the account is closed too.
    $this->submitLogin('/void-admin-2fa-test/core-login', 'admin');
    $this->assertSame(0, $this->currentUid());

    // Characterization: front accounts are not concerned.
    $this->submitLogin('/user/login', 'front');
    $this->assertSame((int) $this->front->id(), $this->currentUid());

    $requirements = $this->container->get('module_handler')->invoke('void_admin_2fa', 'requirements', ['runtime']);
    $this->assertStringContainsString('openssl rand -base64 32', (string) $requirements['void_admin_2fa_key']['description']);
  }

}

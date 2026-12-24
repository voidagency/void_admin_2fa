<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\Core\Form\FormState;
use Drupal\Core\Session\AnonymousUserSession;
use Drupal\Core\Test\AssertMailTrait;
use Drupal\tfa\Form\EntryForm;
use Drupal\Core\Logger\RfcLoggerTrait;
use Drupal\user\OneTimeAuthentication;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;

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
   * Query strings that PHP turns into _format=json.
   *
   * The nginx rule on "?_format=json" misses the last four: PHP turns "."
   * and " " in parameter names into "_" and decodes the name first.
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
   * The core login form on another route (private space) logs a 2FA out.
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
   * Not enrolled: 3 logins through tfa, each sent to the enrolment page.
   */
  public function testGraceLogins(): void {
    for ($login = 1; $login <= 3; $login++) {
      $response = $this->submitLogin('/user/login', 'admin');
      $this->assertSame((int) $this->admin->id(), $this->currentUid(), "Grace login $login is kept.");
      $this->assertStringEndsWith('/user/' . $this->admin->id() . '/security/tfa', $response->headers->get('Location'));
      $this->logout();
    }
    // The 4th: enrolment required (tfa counts, validation_skip = 3).
    $this->submitLogin('/user/login', 'admin');
    $this->assertSame(0, $this->currentUid(), '4th login refused.');
  }

  /**
   * Grace period: 7 days from the first grace login, even with logins left.
   */
  public function testGraceDays(): void {
    $this->submitLogin('/user/login', 'admin');
    $this->assertSame((int) $this->admin->id(), $this->currentUid());
    $user_data = $this->container->get('user.data');
    $start = $user_data->get('void_admin_2fa', $this->admin->id(), 'grace_start');
    $this->assertIsNumeric($start, 'Grace start recorded at the first login.');
    $this->logout();

    // One-time login link while in grace: logged in, sent to the password
    // form (the TOTP setup asks for the current password).
    $response = $this->request('GET', $this->oneTimeLoginPath($this->admin));
    $this->assertSame((int) $this->admin->id(), $this->currentUid(), 'One-time login link in grace.');
    $this->assertStringContainsString('/user/' . $this->admin->id() . '/edit?pass-reset-token=', (string) $response->headers->get('Location'));
    $this->logout();

    // Day 6: still allowed (third login).
    $user_data->set('void_admin_2fa', $this->admin->id(), 'grace_start', $start - 6 * 86400);
    $this->submitLogin('/user/login', 'admin');
    $this->assertSame((int) $this->admin->id(), $this->currentUid(), 'Day 6.');
    $this->logout();

    // Day 7 passed: refused, one grace login left.
    $user_data->set('void_admin_2fa', $this->admin->id(), 'grace_start', $start - 7 * 86400 - 60);
    $response = $this->submitLogin('/user/login', 'admin');
    $this->assertSame(0, $this->currentUid(), 'Day 7 passed.');
    $this->assertStringContainsString('time allowed to set up two-factor authentication is over', (string) $response->getContent());
    // Same with a one-time login link (tfa controller, then the guard).
    $this->request('GET', $this->oneTimeLoginPath($this->admin));
    $this->assertSame(0, $this->currentUid(), 'Day 7 passed, one-time login link.');

    // A reset by an administrator (tfa data deleted) gives a new period.
    $user_data->delete('tfa', $this->admin->id());
    $this->submitLogin('/user/login', 'admin');
    $this->assertSame((int) $this->admin->id(), $this->currentUid(), 'After a reset.');
    $this->assertGreaterThanOrEqual($start, $user_data->get('void_admin_2fa', $this->admin->id(), 'grace_start'));
  }

  /**
   * An enrolled account is not concerned by the grace period.
   */
  public function testGraceEnrolled(): void {
    $this->container->get('user.data')->set('void_admin_2fa', $this->admin->id(), 'grace_start', time() - 30 * 86400);
    $seed = $this->enrol($this->admin);
    $this->assertFalse($this->container->get('void_admin_2fa.policy')->isGraceExpired($this->admin));
    $this->submitLogin('/user/login', 'admin');
    $this->submitEntryForm($this->totp($seed));
    $this->assertSame((int) $this->admin->id(), $this->currentUid());
    $this->assertNull($this->container->get('user.data')->get('void_admin_2fa', $this->admin->id(), 'grace_start'), 'Cleared once enrolled.');
  }

  /**
   * A listed account with a back-office role stays subject to 2FA.
   */
  public function testWronglyExemptAccount(): void {
    $this->setSetting('void_admin_2fa', ['exempt_accounts' => ['technical', 'listed_admin']]);
    $logger = new class() implements LoggerInterface {
      use RfcLoggerTrait;

      /**
       * Messages logged.
       *
       * @var string[]
       */
      public array $messages = [];

      /**
       * {@inheritdoc}
       */
      public function log($level, string|\Stringable $message, array $context = []): void {
        $this->messages[] = strtr((string) $message, $context);
      }

    };
    $this->container->get('logger.factory')->addLogger($logger);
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
   * Path of user.reset.login for the account (drush uli, reset mail).
   */
  protected function oneTimeLoginPath(UserInterface $account): string {
    // Fresh copy: the hash covers the last login time.
    $storage = $this->container->get('entity_type.manager')->getStorage('user');
    $storage->resetCache([$account->id()]);
    $account = $storage->load($account->id());
    $timestamp = \Drupal::time()->getRequestTime();
    $hash = $this->container->has(OneTimeAuthentication::class)
      ? $this->container->get(OneTimeAuthentication::class)->generateHmac($account, $timestamp)
      : user_pass_rehash($account, $timestamp);
    return '/user/reset/' . $account->id() . "/$timestamp/$hash/login";
  }

  /**
   * Ends the session of the current account.
   */
  protected function logout(): void {
    $this->container->get('current_user')->setAccount(new AnonymousUserSession());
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
    $this->submitEntryForm('000000');
    $this->assertSame(0, $this->currentUid(), 'Wrong code: no login.');
    $this->submitEntryForm($this->totp($seed));
    $this->assertSame((int) $this->admin->id(), $this->currentUid(), 'The tfa login is kept by the guard.');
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

  /**
   * Submits the tfa code form of the admin account on its route.
   */
  protected function submitEntryForm(string $code): void {
    $uid = (int) $this->admin->id();
    $request = Request::create('/tfa/' . $uid . '/hash', 'POST');
    $request->setSession($this->container->get('session'));
    $request->attributes->add($this->container->get('router.no_access_checks')->matchRequest($request));
    $this->container->get('request_stack')->push($request);
    $form_state = (new FormState())->setValues(['code' => $code]);
    $form_state->addBuildInfo('args', [$uid, 'hash']);
    $this->container->get('form_builder')->submitForm(EntryForm::class, $form_state);
    $this->container->get('request_stack')->pop();
  }

  /**
   * Submits a login form.
   */
  protected function submitLogin(string $path, string $name) {
    return $this->request('POST', $path, [
      'name' => $name,
      'pass' => $this->password,
      'form_id' => 'user_login_form',
      'op' => 'Log in',
    ]);
  }

}

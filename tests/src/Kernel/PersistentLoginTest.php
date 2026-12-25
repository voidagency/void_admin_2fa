<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\Core\Form\FormState;
use Drupal\Core\Url;
use Drupal\tfa\Form\TfaDisableForm;
use Drupal\user\Entity\Role;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\Form\TfaFormCallbacks;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;

/**
 * Sessions restored by Persistent Login ("remember me").
 *
 * The token is created by the real login form ("remember me" checked) or
 * stands for a token left from before; the session is restored by the
 * authentication provider of Persistent Login, through the HTTP kernel, with
 * only its cookie (no session cookie: the browser was closed).
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class PersistentLoginTest extends TwoFactorKernelTestBase {

  /**
   * Session of the last request that came back with the cookie only.
   */
  protected ?Session $restoredSession = NULL;

  /**
   * {@inheritdoc}
   */
  protected function beforeModuleInstall(): void {
    $this->container->get('module_installer')->install(['persistent_login']);
    $this->container = \Drupal::getContainer();
  }

  /**
   * Grace: a restored session is refused and counts no grace login.
   */
  public function testGraceSessionNotRestored(): void {
    $this->loginRemembered('admin');
    $this->assertSame((int) $this->admin->id(), $this->currentUid(), 'Grace login.');
    $this->assertSame(1, $this->graceCount());
    $this->assertCount(1, $this->tokens($this->admin), 'Token created by the login form.');

    $response = $this->restoreFromCookie();
    $this->assertSame(0, $this->currentUid(), 'Restored session refused.');
    $this->assertSame(302, $response->getStatusCode());
    $this->assertStringEndsWith(Url::fromRoute('tfa.login')->toString(), (string) $response->headers->get('Location'));
    $this->assertSame(1, $this->graceCount(), 'No grace login counted.');
    $this->assertCount(0, $this->tokens($this->admin), 'Refused token deleted.');
    $this->assertArrayNotHasKey($this->cookieName(), $this->cookies, 'Cookie cleared.');
    $this->assertNoSessionLeft();
  }

  /**
   * The tokens of the account are deleted when its enrolment completes.
   */
  public function testEnrolmentClearsTokens(): void {
    $this->loginRemembered('admin');
    $this->assertCount(1, $this->tokens($this->admin));

    // TOTP setup saved by the owner, in the session of the grace login.
    $this->enrol($this->admin);
    $form = [];
    TfaFormCallbacks::recordSetup($form, (new FormState())->setValue('account', $this->admin));
    $this->assertCount(0, $this->tokens($this->admin), 'Tokens deleted at enrolment.');

    $this->restoreFromCookie();
    $this->assertSame(0, $this->currentUid(), 'The cookie no longer opens a session.');
  }

  /**
   * After a reset by an administrator, an old token opens no session.
   */
  public function testResetClearsTokens(): void {
    // Token obtained during the grace, then enrolment at a login on another
    // browser.
    $this->loginRemembered('admin');
    $cookie = $this->cookies[$this->cookieName()] ?? NULL;
    $this->assertNotNull($cookie);
    $seed = $this->enrol($this->admin);
    $this->logout();
    $this->cookies = [];
    $this->loginWithCode($this->admin, $seed);
    $this->assertSame((int) $this->admin->id(), $this->currentUid());
    $this->logout();

    // A token left from before (earlier versions kept them).
    $this->createToken($this->admin);
    $this->resetByTfaForm($this->admin);
    $this->assertCount(0, $this->tokens($this->admin), 'Tokens deleted at reset.');

    $this->cookies = [$this->cookieName() => $cookie];
    $this->restoreFromCookie();
    $this->assertSame(0, $this->currentUid(), 'The old cookie no longer opens a session.');
  }

  /**
   * The tokens of the account are deleted when a recovery link is used.
   */
  public function testRecoveryClearsTokens(): void {
    Role::load('administrator')->grantPermission('administer users')->save();
    $issuer = $this->createAccount('admin2', ['administrator']);
    $this->enrol($issuer);
    $seed = $this->enrol($this->admin);
    $this->loginWithCode($this->admin, $seed);
    $this->logout();
    $this->tfaResetByDrush($this->admin);
    $this->createToken($this->admin);

    $path = parse_url($this->container->get('void_admin_2fa.enrolment')->issueRecovery($this->admin, $issuer), PHP_URL_PATH);
    $this->request('POST', $path, [
      'form_id' => 'void_admin_2fa_recovery_login',
      'op' => 'Set up two-factor authentication',
    ]);
    $this->assertSame((int) $this->admin->id(), $this->currentUid(), 'Logged in by the link.');
    $this->assertCount(0, $this->tokens($this->admin), 'Tokens deleted when the link is used.');
  }

  /**
   * An enrolled account: a token left from before opens no session.
   */
  public function testEnrolledSessionNotRestored(): void {
    $seed = $this->enrol($this->admin);
    $this->loginWithCode($this->admin, $seed);
    $this->logout();
    $this->cookies = [$this->cookieName() => $this->createToken($this->admin)];

    $this->restoreFromCookie();
    $this->assertSame(0, $this->currentUid(), 'Restored session refused.');
    $this->assertCount(0, $this->tokens($this->admin), 'Refused token deleted.');
    $this->assertNoSessionLeft();
  }

  /**
   * An account without two-factor authentication keeps "remember me".
   */
  public function testOtherAccountsRestored(): void {
    $this->loginRemembered('front');
    $this->assertSame((int) $this->front->id(), $this->currentUid());

    $response = $this->restoreFromCookie();
    $this->assertSame((int) $this->front->id(), $this->currentUid(), 'Session restored.');
    $this->assertSame(200, $response->getStatusCode());
    $this->assertCount(1, $this->tokens($this->front));
  }

  /**
   * Logs in with the login form, "remember me" checked.
   */
  protected function loginRemembered(string $name): void {
    $this->request('POST', '/user/login', [
      'name' => $name,
      'pass' => $this->password,
      'persistent_login' => 1,
      'form_id' => 'user_login_form',
      'op' => 'Log in',
    ]);
  }

  /**
   * Comes back with the Persistent Login cookie only, as after a restart.
   */
  protected function restoreFromCookie() {
    $name = $this->cookieName();
    $this->assertArrayHasKey($name, $this->cookies, 'Persistent Login cookie kept.');
    $this->cookies = [$name => $this->cookies[$name]];
    $this->logout();
    // A session not started yet: the browser sends no session cookie.
    $this->restoredSession = new Session(new MockArraySessionStorage());
    return $this->request('GET', '/void-admin-2fa-test/page', session: $this->restoredSession);
  }

  /**
   * The refused request leaves no account in the session.
   *
   * Persistent Login writes the account into a session that is not started
   * yet (the browser sent no session cookie): ending the PHP session does not
   * remove it, and the session would be saved at the end of the request with
   * the account, as a logged-in session for the next requests.
   */
  protected function assertNoSessionLeft(): void {
    $this->assertEmpty($this->restoredSession->get('uid'), 'No account in the session.');
  }

  /**
   * Name of the Persistent Login cookie for the test requests.
   */
  protected function cookieName(): string {
    return $this->container->get('persistent_login.cookie_helper')->getCookieName(Request::create('/'));
  }

  /**
   * Creates a token for the account and returns its cookie value.
   */
  protected function createToken(UserInterface $account): string {
    return (string) $this->container->get('persistent_login.token_manager')->createNewTokenForUser($account->id());
  }

  /**
   * Valid tokens of the account.
   */
  protected function tokens(UserInterface $account): array {
    return $this->container->get('persistent_login.token_manager')->getTokensForUser($account);
  }

  /**
   * Grace logins counted for the admin account.
   */
  protected function graceCount(): int {
    return (int) ($this->container->get('user.data')->get('void_admin_2fa', $this->admin->id(), 'grace')['count'] ?? 0);
  }

  /**
   * Resets the second factor with the tfa disable form of an administrator.
   *
   * In-process, as in GraceTest: its CSRF token needs a session.
   */
  protected function resetByTfaForm(UserInterface $account): void {
    Role::load('administrator')->grantPermission('administer tfa for other users')->save();
    $other = $this->createAccount('admin3', ['administrator']);
    $this->enrol($other);
    $this->container->get('current_user')->setAccount($other);
    $request = Request::create('/user/' . $account->id() . '/security/tfa/disable', 'POST');
    $request->setSession($this->container->get('session'));
    $request->attributes->add($this->container->get('router.no_access_checks')->matchRequest($request));
    $this->container->get('request_stack')->push($request);
    $form_state = (new FormState())->setValues(['current_pass' => $this->password, 'op' => 'Disable']);
    $form_state->addBuildInfo('args', [$account]);
    $this->container->get('form_builder')->submitForm(TfaDisableForm::class, $form_state);
    $this->container->get('request_stack')->pop();
    $this->assertSame([], array_map('strval', $form_state->getErrors()));
    $this->assertFalse($this->container->get('void_admin_2fa.policy')->isTfaEnrolled($account->id()));
    $this->logout();
  }

}

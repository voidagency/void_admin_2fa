<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\user\Entity\Role;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * What a 2FA account can reach before its second factor is active.
 *
 * The account is set on current_user before each request: sessions are not
 * saved in CLI (no cookie), and the authentication then keeps that account.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class EnrollmentTest extends TwoFactorKernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    Role::load('administrator')
      ->grantPermission('void admin 2fa test everyday')
      ->grantPermission('void admin 2fa test restricted')
      ->grantPermission('administer users')
      ->grantPermission('administer permissions')
      ->grantPermission('administer modules')
      ->grantPermission('administer site configuration')
      ->grantPermission('administer themes')
      ->grantPermission('access administration pages')
      ->save();
  }

  /**
   * Sensitive routes refused during the grace.
   */
  public static function sensitivePaths(): array {
    return [
      'restricted permission' => ['/void-admin-2fa-test/restricted'],
      'accounts' => ['/admin/people'],
      'permissions' => ['/admin/people/permissions'],
      'roles' => ['/admin/people/roles'],
      'modules' => ['/admin/modules'],
      'configuration' => ['/admin/config'],
      'themes' => ['/admin/appearance'],
      'own account form' => ['/user/{uid}/edit'],
    ];
  }

  /**
   * Grace: sensitive route 403.
   */
  #[DataProvider('sensitivePaths')]
  public function testSensitiveRouteInGrace(string $path): void {
    $path = str_replace('{uid}', (string) $this->admin->id(), $path);
    $this->assertSame(403, $this->requestAs($this->admin, 'GET', $path)->getStatusCode(), $path);
    // Once enrolled: no longer refused by the module.
    $this->enrol($this->admin);
    $this->assertNotSame(403, $this->requestAs($this->admin, 'GET', $path)->getStatusCode(), $path . ' after enrolment');
  }

  /**
   * Grace: the 403 page says why and links to the setup and the help page.
   *
   * In the page itself, not only in a status message: a theme without a
   * messages region would show a bare 403.
   */
  public function testSensitiveRouteExplainsRefusal(): void {
    $uid = $this->admin->id();
    $response = $this->requestAs($this->admin, 'GET', '/admin/people');
    $content = (string) $response->getContent();
    $this->assertSame(403, $response->getStatusCode());
    $this->assertStringContainsString('<title>Two-factor authentication required', $content);
    $this->assertStringContainsString('Your role requires two-factor authentication. This page stays closed until you set it up.', $content);
    $this->assertStringContainsString('href="/user/' . $uid . '/security/tfa"', $content);
    $this->assertStringContainsString('href="/securite/double-authentification"', $content);
    // Shown once: no status message repeating it.
    $this->assertStringNotContainsString('This page needs an active two-factor authentication', $content);

    // Not HTML: plain 403, no page.
    $response = $this->requestAs($this->admin, 'GET', '/admin/people', [], ['X-Requested-With' => 'XMLHttpRequest']);
    $this->assertSame(403, $response->getStatusCode());
    $this->assertStringNotContainsString('This page stays closed', (string) $response->getContent());
  }

  /**
   * Grace: everyday work, enrolment, help and logout stay open.
   */
  public function testOpenRoutesInGrace(): void {
    $uid = $this->admin->id();
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', '/void-admin-2fa-test/everyday')->getStatusCode(), 'Everyday work.');
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', "/user/$uid/security/tfa")->getStatusCode(), 'Enrolment page.');
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', "/user/$uid/security/tfa/tfa_totp")->getStatusCode(), 'TOTP setup.');
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', '/securite/double-authentification')->getStatusCode(), 'Help page.');
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', '/user/logout/confirm')->getStatusCode(), 'Logout.');
    // The token kept in the session by tfa is checked: see the Functional
    // SessionTest for the one-time link.
    $this->assertSame(403, $this->requestAs($this->admin, 'GET', "/user/$uid/edit?pass-reset-token=x")->getStatusCode(), 'Any password reset token: closed.');
  }

  /**
   * After a reset of an enrolled account: enrolment only.
   */
  public function testEnrolmentOnlyAfterReset(): void {
    $seed = $this->enrol($this->admin);
    $this->loginWithCode($this->admin, $seed);
    $this->tfaResetByDrush($this->admin);
    $uid = $this->admin->id();

    $response = $this->requestAs($this->admin, 'GET', '/void-admin-2fa-test/everyday');
    $this->assertSame(302, $response->getStatusCode(), 'Everyday work redirected.');
    $this->assertStringEndsWith("/user/$uid/security/tfa", (string) $response->headers->get('Location'));
    $this->assertSame(403, $this->requestAs($this->admin, 'GET', '/void-admin-2fa-test/everyday?_format=json')->getStatusCode(), 'JSON: 403.');
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', "/user/$uid/security/tfa")->getStatusCode());
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', '/securite/double-authentification')->getStatusCode());
  }

  /**
   * Grace over in a session still open: enrolment only.
   */
  public function testGraceOverInSession(): void {
    $this->submitLogin('/user/login', 'admin');
    $this->setClock(7 * 86400 + 1);
    $this->assertSame(302, $this->requestAs($this->admin, 'GET', '/void-admin-2fa-test/everyday')->getStatusCode());
  }

  /**
   * Front, enrolled and exempt accounts are not limited.
   */
  public function testNotLimited(): void {
    $this->enrol($this->admin);
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', '/void-admin-2fa-test/restricted')->getStatusCode());
    $this->assertSame(200, $this->requestAs($this->front, 'GET', '/void-admin-2fa-test/page')->getStatusCode());
    $this->assertSame(200, $this->requestAs($this->technical, 'GET', '/void-admin-2fa-test/page')->getStatusCode());
  }

  /**
   * Own second factor: cannot be turned off; another admin can reset it.
   */
  public function testDisable(): void {
    $this->enrol($this->admin);
    $uid = $this->admin->id();
    $this->assertSame(403, $this->requestAs($this->admin, 'GET', "/user/$uid/security/tfa/disable")->getStatusCode());

    Role::load('administrator')->grantPermission('administer tfa for other users')->save();
    $other = $this->createAccount('admin2', ['administrator']);
    $this->enrol($other);
    $this->assertSame(200, $this->requestAs($other, 'GET', "/user/$uid/security/tfa/disable")->getStatusCode(), 'Reset by another administrator.');
    $this->assertSame(403, $this->requestAs($other, 'GET', '/user/' . $other->id() . '/security/tfa/disable')->getStatusCode());

    // An administrator role (is_admin) has every permission, "disable own
    // tfa" included: only the route requirement of the module refuses.
    Role::create(['id' => 'super_administrator', 'label' => 'Super', 'is_admin' => TRUE])->save();
    $super = $this->createAccount('super', ['super_administrator']);
    $this->enrol($super);
    $this->assertSame(403, $this->requestAs($super, 'GET', '/user/' . $super->id() . '/security/tfa/disable')->getStatusCode());
  }

  /**
   * Before an active second factor, the own e-mail address cannot change.
   */
  public function testMailLockedInGrace(): void {
    $this->container->get('current_user')->setAccount($this->admin);
    $this->admin->setEmail('thief@example.com')->save();
    $this->assertSame('admin@example.com', $this->container->get('entity_type.manager')->getStorage('user')->loadUnchanged($this->admin->id())->getEmail());
    $this->enrol($this->admin);
    $this->admin->setEmail('new@example.com')->save();
    $this->assertSame('new@example.com', $this->container->get('entity_type.manager')->getStorage('user')->loadUnchanged($this->admin->id())->getEmail());
  }

  /**
   * Sends a request as the account.
   */
  protected function requestAs(UserInterface $account, string $method, string $uri, array $parameters = [], array $headers = []) {
    $this->container->get('current_user')->setAccount($account);
    return $this->request($method, $uri, $parameters, $headers);
  }

}

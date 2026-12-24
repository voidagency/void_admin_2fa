<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\user\Entity\Role;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * A 2FA account without TOTP can only enrol; nobody turns off their own 2FA.
 *
 * The account is set on current_user before each request: sessions are not
 * saved in CLI (no cookie), and the authentication then keeps that account.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class EnrollmentTest extends TwoFactorKernelTestBase {

  /**
   * Not enrolled: sent to the enrolment page.
   */
  public function testRedirectToEnrolment(): void {
    $response = $this->requestAs($this->admin, 'GET', '/void-admin-2fa-test/page');
    $this->assertSame(302, $response->getStatusCode());
    $this->assertStringEndsWith('/user/' . $this->admin->id() . '/security/tfa', (string) $response->headers->get('Location'));

    // JSON request of the same session: refused, not redirected.
    $response = $this->requestAs($this->admin, 'GET', '/void-admin-2fa-test/page?_format=json');
    $this->assertSame(403, $response->getStatusCode());
  }

  /**
   * Routes left open before enrolment.
   */
  public function testAllowedRoutes(): void {
    $uid = $this->admin->id();
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', "/user/$uid/security/tfa")->getStatusCode(), 'Enrolment page.');
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', "/user/$uid/security/tfa/tfa_totp")->getStatusCode(), 'TOTP setup.');
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', '/securite/double-authentification')->getStatusCode(), 'Help page.');
    $response = $this->requestAs($this->admin, 'GET', '/user/logout');
    $this->assertStringEndsWith('/user/logout/confirm', (string) $response->headers->get('Location'), 'Logout, core redirect.');
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', '/user/logout/confirm')->getStatusCode(), 'Logout confirmation.');
    // Own edit form only with the token of a one-time login link.
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', "/user/$uid/edit?pass-reset-token=x")->getStatusCode());
    $this->assertSame(302, $this->requestAs($this->admin, 'GET', "/user/$uid/edit")->getStatusCode());
  }

  /**
   * Enrolled, front and exempt accounts are not redirected.
   */
  public function testNoRedirect(): void {
    $this->enrol($this->admin);
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', '/void-admin-2fa-test/page')->getStatusCode());
    // Characterization: front and exempt accounts unchanged.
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

    Role::load('administrator')->grantPermission('administer tfa for other users')->grantPermission('administer users')->save();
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
   * Sends a request as the account.
   */
  protected function requestAs(UserInterface $account, string $method, string $uri) {
    $this->container->get('current_user')->setAccount($account);
    return $this->request($method, $uri);
  }

}

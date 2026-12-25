<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\user\Entity\Role;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Grace: tfa pages of other accounts and tfa settings.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class GraceAccessTest extends TwoFactorKernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    Role::load('administrator')
      ->grantPermission('administer users')
      ->grantPermission('access administration pages')
      ->save();
  }

  /**
   * Grace: the tfa pages of another account and the tfa settings are closed.
   */
  public function testTfaPagesOfOthersInGrace(): void {
    Role::load('administrator')->grantPermission('administer tfa for other users')->save();
    $other = $this->createAccount('other', ['administrator']);
    $this->enrol($other);
    $uid = $this->admin->id();
    $this->assertSame(403, $this->requestAs($this->admin, 'GET', '/user/' . $other->id() . '/security/tfa/disable')->getStatusCode(), 'Reset of another account.');
    $this->assertSame(403, $this->requestAs($this->admin, 'GET', '/user/' . $other->id() . '/security/tfa/tfa_totp')->getStatusCode(), 'Setup of another account.');
    $this->assertSame(403, $this->requestAs($this->admin, 'GET', '/user/' . $other->id() . '/security/tfa')->getStatusCode(), 'Page of another account.');
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', "/user/$uid/security/tfa/tfa_totp")->getStatusCode(), 'Own setup.');

    Role::create(['id' => 'super_administrator', 'label' => 'Super', 'is_admin' => TRUE])->save();
    $super = $this->createAccount('super', ['super_administrator']);
    $this->assertSame(403, $this->requestAs($super, 'GET', '/admin/config/people/tfa')->getStatusCode(), 'tfa settings.');

    // Enrolled: the reset of another account opens.
    $this->enrol($this->admin);
    $this->assertSame(200, $this->requestAs($this->admin, 'GET', '/user/' . $other->id() . '/security/tfa/disable')->getStatusCode());
  }

  /**
   * Sends a request as the account.
   */
  protected function requestAs(UserInterface $account, string $method, string $uri) {
    $this->container->get('current_user')->setAccount($account);
    return $this->request($method, $uri);
  }

}

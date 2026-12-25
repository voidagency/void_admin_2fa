<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\Core\Test\AssertMailTrait;
use Drupal\user\Entity\Role;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Authentication providers and JSON requests of 2FA accounts.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class AuthenticationProvidersTest extends TwoFactorKernelTestBase {

  use AssertMailTrait;

  /**
   * {@inheritdoc}
   */
  protected function beforeModuleInstall(): void {
    $this->container->get('module_installer')->install(['basic_auth']);
    $this->container = \Drupal::getContainer();
  }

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
   * HTTP Basic does not authenticate a 2FA account.
   */
  public function testBasicAuth(): void {
    $this->enrol($this->admin);
    $response = $this->request('GET', '/void-admin-2fa-test/basic', [], [
      'PHP_AUTH_USER' => 'admin',
      'PHP_AUTH_PW' => $this->password,
    ]);
    $this->assertSame(403, $response->getStatusCode(), '2FA account.');
    $this->logout();
    $response = $this->request('GET', '/void-admin-2fa-test/basic', [], [
      'PHP_AUTH_USER' => 'front',
      'PHP_AUTH_PW' => $this->password,
    ]);
    $this->assertSame(200, $response->getStatusCode(), 'Front account.');
  }

  /**
   * JSON password reset: a JSON body read as core reads it.
   */
  public function testJsonPasswordResetBody(): void {
    $body = '{"name":"admin"}';
    parse_str($body, $post);
    $this->request('POST', '/user/password?_format=json', $post, ['Content-Type' => 'application/x-www-form-urlencoded'], $body);
    $this->assertSame([], $this->getMails(['id' => 'user_password_reset']), 'No mail to the 2FA account.');
    $body = '{"name":"front"}';
    parse_str($body, $post);
    $this->request('POST', '/user/password?_format=json', $post, ['Content-Type' => 'application/x-www-form-urlencoded'], $body);
    $this->assertCount(1, $this->getMails(['id' => 'user_password_reset']), 'Front account: mail sent.');
  }

}

<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\user\Entity\Role;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\Routing\Route;

/**
 * Grace: accounts and roles served by an API are closed as their pages.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class ApiRoutesGraceTest extends TwoFactorKernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system',
    'user',
    'serialization',
    'file',
    'field',
    'jsonapi',
    'key',
    'encrypt',
    'real_aes',
    'tfa',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    Role::load('administrator')->grantPermission('administer users')->grantPermission('access user profiles')->save();
    $this->container->get('router.builder')->rebuild();
  }

  /**
   * JSON:API list of accounts: closed during the grace, open once enrolled.
   */
  public function testJsonApiUsers(): void {
    $this->container->get('current_user')->setAccount($this->admin);
    $this->assertSame(403, $this->request('GET', '/jsonapi/user/user', [], ['Accept' => 'application/vnd.api+json'])->getStatusCode(), 'Grace.');
    $this->enrol($this->admin);
    $this->container->get('current_user')->setAccount($this->admin);
    $this->assertSame(200, $this->request('GET', '/jsonapi/user/user', [], ['Accept' => 'application/vnd.api+json'])->getStatusCode(), 'Enrolled.');
  }

  /**
   * Routes checking an access on an account or a role entity.
   */
  public function testEntityAccessRoutes(): void {
    $routes = $this->container->get('void_admin_2fa.sensitive_routes');
    $this->assertTrue($routes->isSensitive('some.route', new Route('/x', [], ['_entity_access' => 'user.update'])));
    $this->assertTrue($routes->isSensitive('some.route', new Route('/x', [], ['_entity_create_access' => 'user_role'])));
    $this->assertTrue($routes->isSensitive('rest.entity.user.GET', new Route('/x')));
    $this->assertFalse($routes->isSensitive('some.route', new Route('/x', [], ['_entity_access' => 'node.view'])));
    $this->assertFalse($routes->isSensitive('entity.user.canonical', new Route('/user/{user}', [], ['_entity_access' => 'user.view'])), 'Own account page.');
  }

}

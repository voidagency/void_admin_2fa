<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\user\Entity\Role;
use Drupal\void_admin_2fa\TwoFactorSettings;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Exempt service accounts.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class ExemptAccountsTest extends TwoFactorKernelTestBase {

  /**
   * Exempt service accounts: a required role without back-office access.
   */
  public function testExemptServiceAccount(): void {
    $this->setSetting('void_admin_2fa', [
      'exempt_accounts' => ['technical', 'listed_admin'],
      'required_roles' => ['api_client'],
    ]);
    $policy = $this->container->get('void_admin_2fa.policy');
    $this->assertFalse($policy->isRequired($this->technical), 'Listed, required role, no back-office access: exempt.');
    $unlisted = $this->createAccount('unlisted', ['api_client']);
    $this->assertTrue($policy->isRequired($unlisted), 'Same role, not listed: subject.');

    Role::load('api_client')->grantPermission('access administration pages')->save();
    $logger = $this->captureLogs();
    $technical = $this->container->get('entity_type.manager')->getStorage('user')->loadUnchanged($this->technical->id());
    $this->assertTrue($policy->isRequired($technical), 'Listed with a back-office access: subject.');
    $this->assertNotEmpty($logger->grep('/^technical is listed in exempt_accounts but has a back-office access/'));
    Role::load('administrator')->grantPermission('administer users')->save();
    $listed_admin = $this->createAccount('listed_admin', ['administrator']);
    $this->assertTrue($policy->isRequired($listed_admin), 'Listed administrator: subject.');
    $this->assertContains('api_client', TwoFactorSettings::requiredRoles());
  }

}

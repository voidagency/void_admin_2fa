<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Accounts enrolled in tfa before the module was installed.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class ExistingEnrolmentsTest extends TwoFactorKernelTestBase {

  /**
   * Enrolments made before the module: a reset gives no grace.
   */
  public function testExistingEnrolments(): void {
    $this->enrol($this->admin);
    require_once dirname(__DIR__, 3) . '/void_admin_2fa.post_update.php';
    void_admin_2fa_post_update_existing_enrolments();
    $this->assertTrue($this->container->get('void_admin_2fa.enrolment')->hasEnrolledBefore($this->admin->id()), 'Recorded by the update.');
    $this->tfaResetByDrush($this->admin);
    $response = $this->submitLogin('/user/login', 'admin');
    $this->assertSame(0, $this->currentUid(), 'Reset: no grace.');
    $this->assertStringContainsString('Ask an administrator for a recovery link', (string) $response->getContent());
  }

}

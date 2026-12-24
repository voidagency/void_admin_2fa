<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\Core\Test\AssertMailTrait;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Decoupled projects: 2FA accounts get the core reset link, not the front's.
 *
 * The test module rewrites the link as vactory_decoupled does when
 * BASE_FRONTEND_URL is set; void_admin_2fa runs after it (module weight).
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class ResetMailTest extends TwoFactorKernelTestBase {

  use AssertMailTrait;

  /**
   * Reset mails with BASE_FRONTEND_URL.
   */
  public function testResetLink(): void {
    $this->setSetting('BASE_FRONTEND_URL', 'https://front.example.com');
    _user_mail_notify('password_reset', $this->admin);
    _user_mail_notify('password_reset', $this->front);
    $mails = $this->getMails(['id' => 'user_password_reset']);
    $this->assertCount(2, $mails);
    $this->assertStringContainsString('/user/reset/' . $this->admin->id() . '/', (string) $mails[0]['body']);
    $this->assertStringNotContainsString('front.example.com', (string) $mails[0]['body']);
    // Characterization: front account keeps the front link.
    $this->assertStringContainsString('https://front.example.com/fr/account/reset-password?uid=' . $this->front->id(), (string) $mails[1]['body']);
  }

  /**
   * Without BASE_FRONTEND_URL, nothing is rebuilt.
   */
  public function testNoFrontend(): void {
    _user_mail_notify('password_reset', $this->admin);
    $this->assertStringContainsString('/user/reset/' . $this->admin->id() . '/', (string) $this->getMails()[0]['body']);
  }

}

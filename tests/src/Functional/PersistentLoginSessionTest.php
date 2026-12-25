<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Functional;

use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * A session restored by Persistent Login, with real cookies.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class PersistentLoginSessionTest extends TwoFactorBrowserTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'tfa',
    'key',
    'encrypt',
    'real_aes',
    'persistent_login',
    'void_admin_2fa',
    'void_admin_2fa_test',
  ];

  /**
   * Grace: the restored session is refused and nothing is left.
   */
  public function testGraceSessionNotRestored(): void {
    $this->loginPassword('boss', ['persistent_login' => 1]);
    $this->assertSame((int) $this->admin->id(), $this->browserUid());
    $cookies = array_filter($this->getSession()->getDriver()->getClient()->getCookieJar()->all(), static fn ($cookie) => str_starts_with($cookie->getName(), 'PL'));
    $this->assertCount(1, $cookies, 'Persistent Login cookie.');
    $cookie = reset($cookies);

    // Browser restarted: only the Persistent Login cookie is left.
    $this->newBrowser();
    $this->drupalGet('<front>');
    $this->getSession()->setCookie($cookie->getName(), $cookie->getValue());
    $this->assertSame(0, $this->browserUid(), 'Restored session refused.');
    $this->assertSame(0, $this->browserUid(), 'Next request: anonymous.');
    $this->assertSame(1, \Drupal::service('user.data')->get('void_admin_2fa', $this->admin->id(), 'grace')['count'], 'No grace login counted.');
    $this->assertSame([], \Drupal::service('persistent_login.token_manager')->getTokensForUser($this->reload($this->admin)), 'Token deleted.');
  }

}

<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\user\Event\UserEvents;
use Drupal\void_admin_2fa_test\EventSubscriber\FloodEventRecorder;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Flood controls around the second factor.
 *
 * - Passwords: flood of core (user.flood), with its block events, the ones
 *   flood notification modules listen to.
 * - TOTP codes: flood of tfa (tfa.failed_validation), separate.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class FloodTest extends TwoFactorKernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected function beforeModuleInstall(): void {
    $this->config('user.flood')->set('user_limit', 3)->set('ip_limit', 50)->save();
  }

  /**
   * Wrong passwords: core blocks at its threshold, the 2FA changes nothing.
   *
   * Core dispatches its block event, for flood notification modules.
   */
  public function testPasswordFlood(): void {
    for ($i = 0; $i < 3; $i++) {
      $this->submitWrongPassword('admin');
    }
    $response = $this->submitLogin('/user/login', 'admin');
    $this->assertSame(0, $this->currentUid(), 'Blocked, right password or not.');
    $this->assertStringContainsString('There have been more than 3 failed login attempts for this account', (string) $response->getContent());

    $events = $this->container->get('state')->get(FloodEventRecorder::STATE, []);
    $this->assertContains(UserEvents::FLOOD_BLOCKED_USER . ':user.failed_login_user', $events);

    // Characterization: a front account has the same flood.
    for ($i = 0; $i < 3; $i++) {
      $this->submitWrongPassword('front');
    }
    $this->submitLogin('/user/login', 'front');
    $this->assertSame(0, $this->currentUid());
  }

  /**
   * Wrong TOTP codes: tfa blocks the code step of the account (all IPs).
   *
   * Not the password step, not the IP; separate counter; no block event of
   * core, so flood notification modules do not see it.
   */
  public function testCodeFlood(): void {
    $seed = $this->enrol($this->admin);
    $tfa = $this->container->get('config.factory')->get('tfa.settings');
    $this->assertSame(6, $tfa->get('tfa_flood_threshold'));
    $this->assertSame(300, $tfa->get('tfa_flood_window'));
    $this->assertSame(1, $tfa->get('tfa_flood_uid_only'), 'Counted per account, whatever the IP.');

    for ($i = 0; $i < 6; $i++) {
      $this->submitEntryForm($this->admin, '000000');
    }
    $flood = $this->container->get('flood');
    $this->assertFalse($flood->isAllowed('tfa.failed_validation', 6, 300, (string) $this->admin->id()), 'Counted on the account alone.');
    $this->assertTrue($flood->isAllowed('tfa.failed_validation', 6, 300, $this->admin->id() . '-127.0.0.1'), 'Not on account and IP.');
    $this->assertTrue($flood->isAllowed('user.failed_login_user', 3, 3600, (string) $this->admin->id()), 'Password counter untouched.');
    $this->assertTrue($flood->isAllowed('user.failed_login_ip', 50, 3600), 'IP not blocked.');

    // The right code is refused now.
    $this->submitEntryForm($this->admin, $this->totp($seed));
    $this->assertSame(0, $this->currentUid(), 'Blocked after 6 wrong codes.');
    $this->assertSame([], $this->container->get('state')->get(FloodEventRecorder::STATE, []), 'No block event of core for codes.');

    // The password step still passes (separate counter): it leads to the
    // blocked code step.
    $response = $this->submitLogin('/user/login', 'admin');
    $this->assertMatchesRegularExpression('#/tfa/' . $this->admin->id() . '/#', (string) $response->headers->get('Location'));

    // Unblocking (flood_control page or window over): codes work again.
    $flood->clear('tfa.failed_validation', (string) $this->admin->id());
    $this->submitEntryForm($this->admin, $this->totp($seed));
    $this->assertSame((int) $this->admin->id(), $this->currentUid());
  }

  /**
   * Submits the login form with a wrong password.
   */
  protected function submitWrongPassword(string $name): void {
    $this->request('POST', '/user/login', [
      'name' => $name,
      'pass' => 'wrong',
      'form_id' => 'user_login_form',
      'op' => 'Log in',
    ]);
  }

}

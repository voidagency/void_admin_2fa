<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\Core\Test\AssertMailTrait;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Flood controls around the second factor.
 *
 * - Passwords: flood of core (user.flood, settings of flood_control), and
 *   vactory_flood_control, which reacts to the blocks of core.
 * - TOTP codes: flood of tfa (tfa.failed_validation), separate.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class FloodTest extends TwoFactorKernelTestBase {

  use AssertMailTrait;

  /**
   * {@inheritdoc}
   */
  protected ?string $installProfileName = 'vactory_starter_kit';

  /**
   * {@inheritdoc}
   */
  protected function beforeModuleInstall(): void {
    // The test module first: it completes the schema of
    // vactory_flood_control.settings (two keys missing in the profile).
    $this->container->get('module_installer')->install(['void_admin_2fa_test', 'flood_control', 'vactory_flood_control']);
    $this->container = \Drupal::getContainer();
    $this->config('user.flood')->set('user_limit', 3)->set('ip_limit', 50)->save();
  }

  /**
   * Wrong passwords: core blocks at its threshold, the 2FA changes nothing.
   *
   * Vactory_flood_control reacts to that block: it mails the address of its
   * settings (admin@void.fr by default), even on sites without mail.
   */
  public function testPasswordFlood(): void {
    for ($i = 0; $i < 3; $i++) {
      $this->submitWrongPassword('admin');
    }
    $response = $this->submitLogin('/user/login', 'admin');
    $this->assertSame(0, $this->currentUid(), 'Blocked, right password or not.');
    $this->assertStringContainsString('There have been more than 3 failed login attempts for this account', (string) $response->getContent());

    $mails = $this->getMails(['id' => 'vactory_flood_control_vactory_flood_control_mail']);
    // One mail per check of the blocked account (observed: 4 for one refused
    // login with D11.4 and flood_control 3.0.1).
    $this->assertGreaterThanOrEqual(1, count($mails), 'vactory_flood_control mails the block of the account.');
    $this->assertSame($this->config('vactory_flood_control.settings')->get('emails'), $mails[0]['to']);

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
   * Not the password step, not the IP; no event of core, so nothing from
   * vactory_flood_control; separate counter.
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
    $this->assertSame([], $this->getMails(), 'No mail: vactory_flood_control does not react to code failures.');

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

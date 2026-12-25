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
 * - TOTP and recovery codes: flood of tfa (tfa.failed_validation), one
 *   counter for both, separate from the password one; imposed by the module
 *   at 5 wrong codes per hour and per account.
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
    // Imposed by the module (tfa defaults: 6 codes in 300 s).
    $this->assertSame(5, $tfa->get('tfa_flood_threshold'));
    $this->assertSame(3600, $tfa->get('tfa_flood_window'));
    $this->assertSame(1, $tfa->get('tfa_flood_uid_only'), 'Counted per account, whatever the IP.');

    for ($i = 0; $i < 4; $i++) {
      $this->submitEntryForm($this->admin, '000000');
    }
    $flood = $this->container->get('flood');
    $this->assertTrue($flood->isAllowed('tfa.failed_validation', 5, 3600, (string) $this->admin->id()), '4 wrong codes: not blocked yet.');
    $this->submitEntryForm($this->admin, '000000');
    $this->assertFalse($flood->isAllowed('tfa.failed_validation', 5, 3600, (string) $this->admin->id()), 'Counted on the account alone.');
    $this->assertTrue($flood->isAllowed('tfa.failed_validation', 5, 3600, $this->admin->id() . '-127.0.0.1'), 'Not on account and IP.');
    $this->assertTrue($flood->isAllowed('user.failed_login_user', 3, 3600, (string) $this->admin->id()), 'Password counter untouched.');
    $this->assertTrue($flood->isAllowed('user.failed_login_ip', 50, 3600), 'IP not blocked.');

    // The right code is refused now.
    $this->submitEntryForm($this->admin, $this->totp($seed));
    $this->assertSame(0, $this->currentUid(), 'Blocked after 5 wrong codes.');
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
   * Recovery codes share the counter of the TOTP codes.
   *
   * The code form of tfa checks both (?plugin=tfa_recovery_code for the
   * recovery codes), with the same flood event and identifier.
   */
  public function testRecoveryCodeFlood(): void {
    $this->enrol($this->admin);
    $uid = (int) $this->admin->id();
    $user_data = $this->container->get('user.data');
    $settings = $user_data->get('tfa', $uid, 'tfa_user_settings');
    $settings['data']['plugins']['tfa_recovery_code'] = 'tfa_recovery_code';
    $user_data->set('tfa', $uid, 'tfa_user_settings', $settings);
    $this->container->get('plugin.manager.tfa.validation')
      ->createInstance('tfa_recovery_code', ['uid' => $uid])
      ->storeCodes(['111111111', '222222222']);

    // 3 wrong TOTP codes, 2 wrong recovery codes: 5, blocked.
    for ($i = 0; $i < 3; $i++) {
      $this->submitEntryForm($this->admin, '000000');
    }
    $flood = $this->container->get('flood');
    $this->submitEntryForm($this->admin, '999999999', 'tfa_recovery_code');
    $this->assertTrue($flood->isAllowed('tfa.failed_validation', 5, 3600, (string) $uid), '4 wrong codes of both kinds.');
    $this->submitEntryForm($this->admin, '999999999', 'tfa_recovery_code');
    $this->assertFalse($flood->isAllowed('tfa.failed_validation', 5, 3600, (string) $uid), 'Wrong recovery codes counted with the TOTP ones.');

    // A right recovery code is refused now, and not used up.
    $this->submitEntryForm($this->admin, '111111111', 'tfa_recovery_code');
    $this->assertSame(0, $this->currentUid(), 'Recovery code refused once blocked.');
    $flood->clear('tfa.failed_validation', (string) $uid);
    $this->submitEntryForm($this->admin, '111111111', 'tfa_recovery_code');
    $this->assertSame($uid, $this->currentUid(), 'Same recovery code accepted after unblocking.');
  }

  /**
   * The code flood settings are imposed; settings.php still wins.
   */
  public function testCodeFloodSettingsImposed(): void {
    $factory = $this->container->get('config.factory');
    // Stored values of a site installed before: tfa defaults.
    $factory->getEditable('tfa.settings')
      ->set('tfa_flood_threshold', 6)
      ->set('tfa_flood_window', 300)
      ->set('tfa_flood_uid_only', 0)
      ->save();
    $config = $this->effectiveTfaSettings();
    $this->assertSame(5, $config->get('tfa_flood_threshold'), 'Effective, whatever is stored.');
    $this->assertSame(3600, $config->get('tfa_flood_window'));
    $this->assertSame(1, $config->get('tfa_flood_uid_only'));

    // The update stores them too (config export, drush cget without
    // overrides).
    $this->container->get('module_handler')->loadInclude('void_admin_2fa', 'php', 'void_admin_2fa.post_update');
    void_admin_2fa_post_update_code_flood_limit();
    $raw = $factory->getEditable('tfa.settings')->getRawData();
    $this->assertSame([5, 3600, 1], [$raw['tfa_flood_threshold'], $raw['tfa_flood_window'], $raw['tfa_flood_uid_only']], 'Stored by the update.');
    $this->assertContains('void_admin_2fa_post_update_code_flood_limit', $this->container->get('update.post_update_registry')->getUpdateFunctions('void_admin_2fa'));

    // $config['tfa.settings'] in settings.php passes before the module.
    $GLOBALS['config']['tfa.settings']['tfa_flood_threshold'] = 10;
    $this->assertSame(10, $this->effectiveTfaSettings()->get('tfa_flood_threshold'));
    unset($GLOBALS['config']['tfa.settings']);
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

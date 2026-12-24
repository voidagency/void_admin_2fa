<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Unit;

use Drupal\Core\Site\Settings;
use Drupal\Tests\UnitTestCase;
use Drupal\void_admin_2fa\Config\TfaSettingsOverride;
use Drupal\void_admin_2fa\TwoFactorSettings;
use PHPUnit\Framework\Attributes\CoversClass;

/**
 * Reading of $settings['void_admin_2fa'].
 *
 * @group void_admin_2fa
 */
#[CoversClass(TwoFactorSettings::class)]
#[CoversClass(TfaSettingsOverride::class)]
class TwoFactorSettingsTest extends UnitTestCase {

  /**
   * Sets the module settings.
   */
  protected function settings(mixed $value): void {
    new Settings(['void_admin_2fa' => $value]);
  }

  /**
   * Defaults without settings.
   */
  public function testDefaults(): void {
    new Settings([]);
    $this->assertSame(TwoFactorSettings::DEFAULT_REQUIRED_ROLES, TwoFactorSettings::requiredRoles());
    $this->assertSame([], TwoFactorSettings::exemptAccounts());
    $this->assertSame(3, TwoFactorSettings::graceLogins());
    $this->assertSame(7, TwoFactorSettings::graceDays());
    $this->assertSame([], TwoFactorSettings::trustedLoginRoutes());
    $this->assertNull(TwoFactorSettings::keyFile());
    $this->assertNull(TwoFactorSettings::supportContact());
  }

  /**
   * Project roles added, exempt roles removed, bad values ignored.
   */
  public function testRoles(): void {
    $this->settings([
      'required_roles' => ['seo', '', 12, 'administrator'],
      'exempt_accounts' => ['api_live_edit', 42, '', -1, 1.5],
    ]);
    $this->assertSame(['administrator', 'master', 'super_administrator', 'webmaster', 'seo'], TwoFactorSettings::requiredRoles());
    $this->assertSame(['api_live_edit', '42'], TwoFactorSettings::exemptAccounts());
    $this->settings('not an array');
    $this->assertSame(TwoFactorSettings::DEFAULT_REQUIRED_ROLES, TwoFactorSettings::requiredRoles());
  }

  /**
   * Grace logins and days: non-negative integers, default otherwise.
   */
  public function testGrace(): void {
    foreach ([[0, 0], ['5', 5], [-1, 3], ['x', 3]] as [$value, $expected]) {
      $this->settings(['grace_logins' => $value, 'grace_days' => $value]);
      $this->assertSame($expected, TwoFactorSettings::graceLogins(), var_export($value, TRUE));
      $this->assertSame($expected === 3 ? 7 : $expected, TwoFactorSettings::graceDays(), var_export($value, TRUE));
    }
  }

  /**
   * Overrides of tfa.settings, and of the key with a key file.
   */
  public function testOverrides(): void {
    $this->settings(['key_file' => '/secure/tfa.key']);
    $overrides = (new TfaSettingsOverride())->loadOverrides(['tfa.settings', 'key.key.void_admin_2fa', 'system.site']);
    $this->assertTrue($overrides['tfa.settings']['enabled']);
    $this->assertSame('void_admin_2fa', $overrides['tfa.settings']['encryption']);
    $this->assertSame('file', $overrides['key.key.void_admin_2fa']['key_provider']);
    $this->assertSame('/secure/tfa.key', $overrides['key.key.void_admin_2fa']['key_provider_settings']['file_location']);
    $this->assertArrayNotHasKey('system.site', $overrides);

    $this->settings([]);
    $overrides = (new TfaSettingsOverride())->loadOverrides(['key.key.void_admin_2fa']);
    $this->assertSame([], $overrides, 'Environment variable by default: no key override.');
  }

}

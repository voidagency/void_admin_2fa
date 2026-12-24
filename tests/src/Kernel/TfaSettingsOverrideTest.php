<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\Core\Form\FormState;
use Drupal\tfa\Form\SettingsForm;
use Drupal\user\Entity\Role;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * The tfa settings are imposed and cannot be switched off.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class TfaSettingsOverrideTest extends TwoFactorKernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected array $moduleSettings = [
    'required_roles' => ['project_editor'],
    'grace_logins' => 2,
  ];

  /**
   * Effective values, whatever is stored.
   */
  public function testEffectiveValues(): void {
    $config = $this->effectiveTfaSettings();
    $this->assertTrue($config->get('enabled'));
    $this->assertSame('tfa_totp', $config->get('default_validation_plugin'));
    $this->assertSame(['tfa_totp' => 'tfa_totp', 'tfa_recovery_code' => 'tfa_recovery_code'], $config->get('allowed_validation_plugins'));
    $this->assertSame([], $config->get('login_plugins'));
    $this->assertSame(2, $config->get('validation_skip'), 'grace_logins of the site.');
    $this->assertTrue($config->get('users_without_tfa_redirect'));
    $this->assertFalse($config->get('reset_pass_skip_enabled'));
    $this->assertSame('void_admin_2fa', $config->get('encryption'));
    $roles = array_values($config->get('required_roles'));
    sort($roles);
    // Defaults plus the project role.
    $this->assertSame(['administrator', 'master', 'project_editor', 'super_administrator', 'webmaster'], $roles);
  }

  /**
   * Saving other values changes nothing that matters.
   */
  public function testStoredChangesHaveNoEffect(): void {
    $this->container->get('config.factory')->getEditable('tfa.settings')
      ->set('enabled', FALSE)
      ->set('required_roles', [])
      ->set('validation_skip', 10)
      ->set('default_validation_plugin', '')
      ->set('reset_pass_skip_enabled', TRUE)
      ->set('login_plugins', ['tfa_trusted_browser' => 'tfa_trusted_browser'])
      ->set('allowed_validation_plugins', ['tfa_hotp' => 'tfa_hotp'])
      ->save();
    $config = $this->container->get('config.factory')->get('tfa.settings');
    $this->assertTrue($config->get('enabled'));
    $this->assertContains('administrator', $config->get('required_roles'));
    $this->assertSame(2, $config->get('validation_skip'));
    $this->assertSame('tfa_totp', $config->get('default_validation_plugin'));
    $this->assertFalse($config->get('reset_pass_skip_enabled'));
    // Lists: the stored value is corrected on save.
    $raw = $this->container->get('config.factory')->getEditable('tfa.settings')->getRawData();
    $this->assertSame([], $raw['login_plugins']);
    $this->assertSame(['tfa_totp' => 'tfa_totp', 'tfa_recovery_code' => 'tfa_recovery_code'], $raw['allowed_validation_plugins']);
    $this->assertSame([], $config->get('login_plugins'));
  }

  /**
   * The settings form of tfa, submitted by user 1, changes nothing.
   */
  public function testSettingsFormHasNoEffect(): void {
    $this->enrol($this->admin);
    $this->setCurrentUser($this->container->get('entity_type.manager')->getStorage('user')->load(1));
    $form_state = (new FormState())->setValues([
      'tfa_enabled' => NULL,
      'tfa_required_roles' => [],
      'tfa_validate' => 'tfa_totp',
      'tfa_allowed_validation_plugins' => ['tfa_totp' => 'tfa_totp', 'tfa_hotp' => 'tfa_hotp'],
      'tfa_login' => ['tfa_trusted_browser' => 'tfa_trusted_browser'],
      'validation_skip' => 5,
      'encryption_profile' => 'void_admin_2fa',
    ]);
    $this->container->get('form_builder')->submitForm(SettingsForm::class, $form_state);
    $this->assertSame([], array_map('strval', $form_state->getErrors()));
    // The form did save (login plugins stored, then corrected), "enabled"
    // stayed checked: tfa did not delete the second factor of every account.
    $this->assertTrue((bool) $this->container->get('config.factory')->getEditable('tfa.settings')->get('enabled'));
    $this->assertTrue($this->container->get('void_admin_2fa.policy')->isTfaEnrolled($this->admin->id()));
    $config = $this->container->get('config.factory')->get('tfa.settings');
    $this->assertTrue($config->get('enabled'));
    $this->assertContains('administrator', $config->get('required_roles'));
    $this->assertSame([], $config->get('login_plugins'));
    $this->assertSame(2, $config->get('validation_skip'));
    $this->assertArrayNotHasKey('tfa_hotp', $config->get('allowed_validation_plugins'));
  }

  /**
   * Nobody gets the forbidden permissions; required roles may set up tfa.
   */
  public function testPermissions(): void {
    $role = Role::load('administrator');
    $role->grantPermission('admin tfa settings')->grantPermission('disable own tfa')->save();
    $role = Role::load('administrator');
    $this->assertFalse($role->hasPermission('admin tfa settings'));
    $this->assertFalse($role->hasPermission('disable own tfa'));
    $this->assertTrue($role->hasPermission('setup own tfa'));
    $this->assertFalse(Role::load('editor_front')->hasPermission('setup own tfa'), 'Front role unchanged.');
  }

}

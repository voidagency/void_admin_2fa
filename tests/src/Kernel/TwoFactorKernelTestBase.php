<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\KernelTests\KernelTestBase;
use Drupal\Tests\user\Traits\UserCreationTrait;
use Drupal\Tests\void_admin_2fa\Traits\TwoFactorTestTrait;

/**
 * Installs void_admin_2fa (hook_install included) with a key and accounts.
 */
abstract class TwoFactorKernelTestBase extends KernelTestBase {

  use TwoFactorTestTrait;
  use UserCreationTrait {
    createUser as drupalCreateUser;
    createRole as drupalCreateRole;
  }

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system',
    'user',
    'serialization',
    'key',
    'encrypt',
    'real_aes',
    'tfa',
  ];

  /**
   * Install profile whose modules the test enables, if any.
   */
  protected ?string $installProfileName = NULL;

  /**
   * Settings of the module for the test ($settings['void_admin_2fa']).
   */
  protected array $moduleSettings = ['exempt_accounts' => ['technical']];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    static::setRandomKey();
    parent::setUp();
    if ($this->installProfileName) {
      $this->setInstallProfile($this->installProfileName);
      $this->container->get('extension.list.module')->reset();
    }
    $this->setSetting('void_admin_2fa', $this->moduleSettings);
    $this->installEntitySchema('user');
    $this->installSchema('user', ['users_data']);
    $this->installConfig(['system', 'user', 'tfa', 'key', 'encrypt']);
    $this->beforeModuleInstall();
    $this->container->get('module_installer')->install(['void_admin_2fa', 'void_admin_2fa_test']);
    $this->container = \Drupal::getContainer();
    $this->createAccounts();
  }

  /**
   * Prepares what the module install needs (schemas, config of a test).
   */
  protected function beforeModuleInstall(): void {}

}

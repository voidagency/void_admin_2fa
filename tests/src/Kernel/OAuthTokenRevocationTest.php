<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\consumers\Entity\Consumer;
use Drupal\simple_oauth\Entity\Oauth2Token;
use Drupal\user\Entity\Role;
use Drupal\user\Entity\User;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * OAuth tokens issued before the requirement: revoked for 2FA accounts.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class OAuthTokenRevocationTest extends TwoFactorKernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system',
    'user',
    'serialization',
    'file',
    'image',
    'options',
    'consumers',
    'simple_oauth',
    'key',
    'encrypt',
    'real_aes',
    'tfa',
  ];

  /**
   * Account of an administration role, with tokens before the install.
   */
  protected UserInterface $legacyAdmin;

  /**
   * Integration account without a required role, with tokens.
   */
  protected UserInterface $integration;

  /**
   * {@inheritdoc}
   */
  protected function beforeModuleInstall(): void {
    $this->installEntitySchema('file');
    $this->installEntitySchema('consumer');
    $this->installEntitySchema('oauth2_token');
    $this->installConfig(['simple_oauth']);
    Role::create(['id' => 'administrator', 'label' => 'administrator'])->save();
    Role::create(['id' => 'api_client', 'label' => 'api_client'])->save();
    $this->legacyAdmin = $this->createLegacyAccount('legacy_admin', ['administrator']);
    $this->integration = $this->createLegacyAccount('integration', ['api_client']);
    foreach ([$this->legacyAdmin, $this->integration] as $account) {
      $this->createToken($account, 'access_token');
      $this->createToken($account, 'refresh_token');
    }
  }

  /**
   * Install: tokens of 2FA accounts revoked, others kept.
   */
  public function testRevokedAtInstall(): void {
    $this->assertSame(0, $this->tokenCount($this->legacyAdmin), '2FA account: access and refresh tokens revoked.');
    $this->assertSame(2, $this->tokenCount($this->integration), 'Integration account: tokens kept.');
  }

  /**
   * Update of a site already running the module.
   */
  public function testRevokedByUpdate(): void {
    $this->createToken($this->admin, 'access_token');
    $this->createToken($this->front, 'access_token');
    require_once dirname(__DIR__, 3) . '/void_admin_2fa.post_update.php';
    void_admin_2fa_post_update_revoke_oauth_tokens();
    $this->assertSame(0, $this->tokenCount($this->admin), '2FA account.');
    $this->assertSame(1, $this->tokenCount($this->front), 'Front account.');
    $this->assertSame(2, $this->tokenCount($this->integration), 'Integration account.');
  }

  /**
   * Creates an account before the module is installed.
   */
  protected function createLegacyAccount(string $name, array $roles): UserInterface {
    $account = User::create([
      'name' => $name,
      'mail' => $name . '@example.com',
      'pass' => $this->password,
      'status' => 1,
      'roles' => $roles,
    ]);
    $account->save();
    return $account;
  }

  /**
   * Stores a token of the account, as simple_oauth does.
   */
  protected function createToken(UserInterface $account, string $bundle): void {
    $consumer = Consumer::loadMultiple() ? current(Consumer::loadMultiple()) : NULL;
    if (!$consumer) {
      $consumer = Consumer::create(['client_id' => 'front', 'label' => 'Front']);
      $consumer->save();
    }
    Oauth2Token::create([
      'bundle' => $bundle,
      'auth_user_id' => $account->id(),
      'client' => $consumer->id(),
      'value' => $bundle . '-' . $account->id() . '-' . random_int(0, PHP_INT_MAX),
      'expire' => time() + 3600,
      'status' => TRUE,
    ])->save();
  }

  /**
   * Tokens stored for the account.
   */
  protected function tokenCount(UserInterface $account): int {
    return (int) $this->container->get('entity_type.manager')->getStorage('oauth2_token')->getQuery()
      ->accessCheck(FALSE)
      ->condition('auth_user_id', $account->id())
      ->count()
      ->execute();
  }

}

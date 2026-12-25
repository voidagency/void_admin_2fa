<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\user\Entity\Role;
use Drupal\user\Entity\User;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Roles subject to 2FA, user 1 and exemptions.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class RolesTest extends TwoFactorKernelTestBase {

  /**
   * Default roles; authenticated users without role are out of scope.
   */
  public function testDefaultRoles(): void {
    foreach (['master', 'super_administrator', 'seo'] as $rid) {
      Role::create(['id' => $rid, 'label' => $rid])->save();
    }
    $this->assertRequired(TRUE, $this->admin);
    $this->assertRequired(TRUE, $this->createAccount('web', ['webmaster']));
    $this->assertRequired(TRUE, $this->createAccount('mast', ['master']));
    $this->assertRequired(TRUE, $this->createAccount('super', ['super_administrator']));
    $this->assertRequired(FALSE, $this->createAccount('seo_user', ['seo']), 'Project role not listed.');
    $this->assertRequired(FALSE, $this->front);
    $this->assertRequired(FALSE, $this->createAccount('plain', []), 'Authenticated, no role.');
  }

  /**
   * A project role added by required_roles is subject.
   */
  public function testProjectRole(): void {
    Role::create(['id' => 'seo', 'label' => 'SEO'])->save();
    $this->setSetting('void_admin_2fa', ['required_roles' => ['seo']]);
    $this->assertRequired(TRUE, $this->createAccount('seo_user', ['seo']));
  }

  /**
   * The override removes a shipped role, never administrator.
   */
  public function testOverride(): void {
    Role::create(['id' => 'master', 'label' => 'Master'])->save();
    $this->setSetting('void_admin_2fa', ['required_roles_override' => ['webmaster']]);
    $this->assertRequired(FALSE, $this->createAccount('mast', ['master']), 'Shipped role removed.');
    $this->assertRequired(TRUE, $this->createAccount('web', ['webmaster']));
    $this->assertRequired(TRUE, $this->admin, 'administrator stays subject.');
    $this->assertSame('administrator', $this->effectiveTfaSettings()->get('required_roles')['administrator']);
    $this->assertArrayNotHasKey('master', $this->effectiveTfaSettings()->get('required_roles'));
  }

  /**
   * Authenticated and anonymous in the settings: no effect, warnings.
   */
  public function testLockedRoles(): void {
    $this->setSetting('void_admin_2fa', ['required_roles' => ['authenticated', 'anonymous']]);
    $logger = $this->captureLogs();
    $this->assertRequired(FALSE, $this->createAccount('plain', []));
    $this->assertRequired(FALSE, $this->front);
    $this->assertNotContains('authenticated', $this->effectiveTfaSettings()->get('required_roles'));
    $this->container->get('module_handler')->invoke('void_admin_2fa', 'rebuild');
    $this->assertNotEmpty($logger->grep('/^Roles authenticated, anonymous listed in .* have no effect/'));
    $requirements = $this->requirements();
    $this->assertSame('authenticated, anonymous', (string) $requirements['void_admin_2fa_locked_roles']['value']);
  }

  /**
   * User 1: always subject, even without role and even if listed exempt.
   */
  public function testUserOne(): void {
    $root = User::load(1);
    $this->assertSame([], $root->getRoles(TRUE), 'No role.');
    $this->assertRequired(TRUE, $root);

    $this->setSetting('void_admin_2fa', ['exempt_accounts' => ['root']]);
    $logger = $this->captureLogs();
    $this->assertRequired(TRUE, $root, 'Listed exempt: still subject.');
    $this->assertNotEmpty($logger->grep('/^root is listed in exempt_accounts but has a back-office access/'));
    $this->assertContains('root', $this->container->get('void_admin_2fa.policy')->wronglyExemptAccounts());
    $this->submitLogin('/void-admin-2fa-test/core-login', 'root');
    $this->assertSame(0, $this->currentUid(), 'Core form login of user 1 closed.');
  }

  /**
   * Exempt by name or by uid, without back-office access; then a BO role.
   */
  public function testExemptions(): void {
    $by_uid = $this->createAccount('api_import', ['api_client']);
    $this->setSetting('void_admin_2fa', ['exempt_accounts' => ['technical', (int) $by_uid->id()]]);
    $policy = $this->container->get('void_admin_2fa.policy');
    foreach ([$this->technical, $by_uid] as $account) {
      $this->assertTrue($policy->isListedExempt($account));
      $this->assertRequired(FALSE, $account);
      $this->submitLogin('/void-admin-2fa-test/core-login', $account->getAccountName());
      $this->assertSame((int) $account->id(), $this->currentUid(), $account->getAccountName() . ' logs in.');
      $this->logout();
    }

    // The service account gets a back-office role: subject again, warning.
    $logger = $this->captureLogs();
    Role::load('webmaster')->grantPermission('access administration pages')->save();
    $this->technical->addRole('webmaster');
    $this->technical->save();
    $this->assertRequired(TRUE, $this->technical);
    $this->assertNotEmpty($logger->grep('/^technical is listed in exempt_accounts but has a back-office access/'));
    $this->submitLogin('/void-admin-2fa-test/core-login', 'technical');
    $this->assertSame(0, $this->currentUid());
    $this->assertSame('technical', (string) $this->requirements()['void_admin_2fa_exempt']['value']);
  }

  /**
   * Status report: roles with sensitive permissions not subject.
   */
  public function testRolesToReview(): void {
    Role::create(['id' => 'editor_plus', 'label' => 'Editor plus'])->grantPermission('administer users')->save();
    Role::create(['id' => 'is_admin_role', 'label' => 'Admin flag', 'is_admin' => TRUE])->save();
    $value = (string) $this->requirements()['void_admin_2fa_review_roles']['value'];
    $this->assertStringContainsString('editor_plus', $value);
    $this->assertStringContainsString('is_admin_role', $value);
    $this->assertStringNotContainsString('editor_front', $value);
    $this->assertStringNotContainsString('administrator', $value, 'Subject roles are not listed.');
  }

  /**
   * Asserts whether the account is subject.
   */
  protected function assertRequired(bool $expected, $account, string $message = ''): void {
    $this->assertSame($expected, $this->container->get('void_admin_2fa.policy')->isRequired($account), $message ?: $account->getAccountName());
  }

  /**
   * Runtime requirements of the module.
   */
  protected function requirements(): array {
    return $this->container->get('module_handler')->invoke('void_admin_2fa', 'requirements', ['runtime']);
  }

}

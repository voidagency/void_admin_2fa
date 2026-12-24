<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\Core\Form\FormState;
use Drupal\void_admin_2fa\Form\TfaFormCallbacks;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Recovery codes: notice and checkbox on the codes, count on the account.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class RecoveryCodesTest extends TwoFactorKernelTestBase {

  /**
   * New codes: notice above them, required checkbox before saving.
   *
   * The codes are the second step of the tfa setup form (after the
   * password): the step is built here with the tfa plugin and the alter of
   * the module, then rendered.
   */
  public function testCodesForm(): void {
    $this->enrol($this->admin);
    $this->container->get('current_user')->setAccount($this->admin);
    $plugin = $this->container->get('plugin.manager.tfa.setup')->createInstance('tfa_recovery_code_setup', ['uid' => $this->admin->id()]);
    $form = $plugin->getSetupForm([], new FormState(), 1);
    TfaFormCallbacks::alterRecoveryCodes($form);
    $this->assertTrue($form['void_admin_2fa_codes_saved']['#required']);
    $html = (string) $this->container->get('renderer')->renderInIsolation($form);
    $this->assertStringContainsString('Save these codes now, in a password manager or on paper kept in a safe place.', $html);
    $this->assertStringContainsString('only an administrator can give you access again', $html);
    $this->assertStringContainsString('I have saved my recovery codes', $html);
    $this->assertLessThan(strpos($html, 'Recovery Codes'), strpos($html, 'Save these codes now'), 'Notice above the codes.');

    // Codes shown again later (no save button): notice, no checkbox.
    $form = $plugin->getSetupForm([], new FormState(), 0);
    TfaFormCallbacks::alterRecoveryCodes($form);
    $this->assertArrayHasKey('void_admin_2fa_codes_notice', $form);
    $this->assertArrayNotHasKey('void_admin_2fa_codes_saved', $form);
  }

  /**
   * Account page: codes left, warning at 0 and 1, link to new codes.
   */
  public function testCodesLeft(): void {
    $this->enrol($this->admin);
    $this->container->get('current_user')->setAccount($this->admin);
    $path = '/user/' . $this->admin->id() . '/security/tfa';
    $plugin = $this->container->get('plugin.manager.tfa.validation')->createInstance('tfa_recovery_code', ['uid' => $this->admin->id()]);

    $content = (string) $this->request('GET', $path)->getContent();
    $this->assertStringContainsString('You have no recovery code left.', $content);
    $this->assertStringContainsString('messages--warning void-admin-2fa-codes-left', $content);
    $this->assertStringContainsString('href="/user/' . $this->admin->id() . '/security/tfa/tfa_recovery_code/1"', $content);

    $plugin->storeCodes(['111111111']);
    $content = (string) $this->request('GET', $path)->getContent();
    $this->assertStringContainsString('Only one recovery code left.', $content);
    $this->assertStringContainsString('messages--warning void-admin-2fa-codes-left', $content);

    $plugin->storeCodes(['111111111', '222222222', '333333333']);
    $content = (string) $this->request('GET', $path)->getContent();
    $this->assertStringContainsString('3 recovery codes left.', $content);
    $this->assertStringContainsString('messages--status void-admin-2fa-codes-left', $content);
  }

}

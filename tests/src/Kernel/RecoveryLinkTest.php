<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\user\Entity\Role;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\Form\RecoveryLoginForm;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Recovery links: conditions, single use, same answer, flood.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class RecoveryLinkTest extends TwoFactorKernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    Role::load('administrator')
      ->grantPermission('administer users')
      ->grantPermission('access administration pages')
      ->save();
  }

  /**
   * A recovery link needs an active account still subject, without app.
   */
  public function testRecoveryLinkConditions(): void {
    $issuer = $this->issuer();
    $enrolment = $this->container->get('void_admin_2fa.enrolment');

    // Demoted after the link was issued.
    $path = $this->recoveryPath($this->admin, $issuer);
    $this->admin->removeRole('administrator');
    $this->admin->addRole('editor_front');
    $this->admin->save();
    $this->submitRecovery($path);
    $this->assertSame(0, $this->currentUid(), 'No longer subject.');

    // Blocked after the link was issued.
    $blocked = $this->createAccount('blocked', ['administrator']);
    $path = $this->recoveryPath($blocked, $issuer);
    $blocked->block()->save();
    $this->submitRecovery($path);
    $this->assertSame(0, $this->currentUid(), 'Blocked.');

    // Application set up since (not seen by the module yet).
    $enrolled = $this->createAccount('enrolled', ['administrator']);
    $token = basename($this->recoveryPath($enrolled, $issuer));
    $this->enrol($enrolled);
    $this->assertSame('invalid', $enrolment->checkRecoveryToken($enrolled, $token), 'Enrolled.');

    // Revoked at the enrolment.
    $revoked = $this->createAccount('revoked', ['administrator']);
    $token = basename($this->recoveryPath($revoked, $issuer));
    $this->enrol($revoked);
    $enrolment->recordEnrolment($revoked);
    $this->container->get('user.data')->delete('tfa', (int) $revoked->id());
    $this->assertSame('invalid', $enrolment->checkRecoveryToken($revoked, $token), 'Revoked at enrolment.');
  }

  /**
   * Issued only for a 2FA account other than the author's.
   */
  public function testIssueRecoveryConditions(): void {
    $enrolment = $this->container->get('void_admin_2fa.enrolment');
    $cases = [
      [$this->admin, $this->admin, 'own account'],
      [$this->front, NULL, 'not subject'],
    ];
    foreach ($cases as [$account, $author, $case]) {
      try {
        $enrolment->issueRecovery($account, $author);
        $this->fail($case);
      }
      catch (\InvalidArgumentException) {
        $this->addToAssertionCount(1);
      }
    }
  }

  /**
   * Recovery route: same answer for any account, wrong links limited.
   */
  public function testRecoveryRouteFlood(): void {
    $logger = $this->captureLogs();
    $this->assertSame(200, $this->request('GET', '/securite/double-authentification/recuperation/99999/x')->getStatusCode(), 'Unknown account: same page.');
    $unknown = (string) $this->submitRecovery('/securite/double-authentification/recuperation/99999/x')->getContent();
    $this->assertStringContainsString('not valid or was already used', $unknown);
    for ($i = 1; $i < RecoveryLoginForm::FLOOD_THRESHOLD; $i++) {
      $this->submitRecovery('/securite/double-authentification/recuperation/' . $this->admin->id() . '/guess' . $i);
    }
    $response = (string) $this->submitRecovery('/securite/double-authentification/recuperation/' . $this->admin->id() . '/guess');
    $this->assertStringContainsString('Too many invalid recovery links', $response);
    $this->assertCount(RecoveryLoginForm::FLOOD_THRESHOLD - 1, $logger->grep('/^Invalid or used recovery link presented for admin/'), 'Logged until the limit.');

    // Logged in: refused.
    $this->container->get('current_user')->setAccount($this->front);
    $this->assertSame(403, $this->request('GET', '/securite/double-authentification/recuperation/' . $this->admin->id() . '/x')->getStatusCode());
  }

  /**
   * Issues a link for the account.
   */
  protected function recoveryPath(UserInterface $account, UserInterface $issuer): string {
    return (string) parse_url($this->container->get('void_admin_2fa.enrolment')->issueRecovery($account, $issuer), PHP_URL_PATH);
  }

  /**
   * Enrolled administrator who issues the links.
   */
  protected function issuer(): UserInterface {
    $issuer = $this->createAccount('issuer', ['administrator']);
    $this->enrol($issuer);
    return $issuer;
  }

  /**
   * Submits the recovery form as an anonymous visitor.
   */
  protected function submitRecovery(string $path) {
    $this->logout();
    return $this->request('POST', $path, [
      'form_id' => 'void_admin_2fa_recovery_login',
      'op' => 'Set up two-factor authentication',
    ]);
  }

}

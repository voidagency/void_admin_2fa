<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\user\Entity\Role;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Controlled recovery after a reset: one-use link, enrolment only, logged.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class RecoveryTest extends TwoFactorKernelTestBase {

  /**
   * Administrator who issues the links.
   *
   * @var \Drupal\user\UserInterface
   */
  protected $issuer;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    Role::load('administrator')->grantPermission('administer users')->save();
    $this->issuer = $this->createAccount('admin2', ['administrator']);
    $this->enrol($this->issuer);
    // Admin enrolled, logged in once, then reset (lost phone).
    $seed = $this->enrol($this->admin);
    $this->loginWithCode($this->admin, $seed);
    $this->logout();
    $this->tfaResetByDrush($this->admin);
  }

  /**
   * The link opens enrolment only, once; the use is logged.
   */
  public function testRecoveryLink(): void {
    $logger = $this->captureLogs();
    $url = $this->container->get('void_admin_2fa.enrolment')->issueRecovery($this->admin, $this->issuer);
    $this->assertNotEmpty($logger->grep('/^Recovery link for admin issued, valid until .+ \(uid \d+\), by admin2 \(uid \d+\), at .+, from .+\.$/'));
    $path = parse_url($url, PHP_URL_PATH);

    $this->assertSame(200, $this->request('GET', $path)->getStatusCode(), 'Form shown to the anonymous owner.');
    $this->assertSame(0, $this->currentUid(), 'Opening the link does not use it.');
    $response = $this->submitRecovery($path);
    $this->assertSame((int) $this->admin->id(), $this->currentUid(), 'Logged in by the link.');
    $this->assertStringEndsWith('/user/' . $this->admin->id() . '/security/tfa', (string) $response->headers->get('Location'));
    $this->assertNotEmpty($logger->grep('/^Recovery link of admin used \(issued by admin2 \(uid \d+\)\)/'));

    // Enrolment only in that session.
    $response = $this->request('GET', '/void-admin-2fa-test/page');
    $this->assertSame(302, $response->getStatusCode());
    $this->assertStringEndsWith('/user/' . $this->admin->id() . '/security/tfa', (string) $response->headers->get('Location'));

    // Second use: refused.
    $this->logout();
    $response = $this->submitRecovery($path);
    $this->assertSame(0, $this->currentUid());
    $this->assertStringContainsString('not valid or was already used', (string) $response->getContent());
    $this->assertNotEmpty($logger->grep('/^Invalid or used recovery link presented for admin/'));

    // A new enrolment ends the recovery session and is logged.
    $seed = $this->enrol($this->admin);
    $this->loginWithCode($this->admin, $seed);
    $this->assertSame((int) $this->admin->id(), $this->currentUid());
    $this->assertNotEmpty($logger->grep('/^New enrolment of admin/'));
    $this->assertSame(200, $this->request('GET', '/void-admin-2fa-test/page')->getStatusCode());
    // The owner sees the dates of the enrolment and of the recovery.
    $messages = array_map('strval', $this->container->get('messenger')->messagesByType('status'));
    $this->assertNotEmpty(preg_grep('/^Two-factor authentication set up on /', $messages));
    $this->assertNotEmpty(preg_grep('/^Last recovery link used on /', $messages));
  }

  /**
   * An expired link is refused and logged.
   */
  public function testExpiredLink(): void {
    $logger = $this->captureLogs();
    $path = parse_url($this->container->get('void_admin_2fa.enrolment')->issueRecovery($this->admin, $this->issuer), PHP_URL_PATH);
    $this->setClock(24 * 3600 + 1);
    $response = $this->submitRecovery($path);
    $this->assertSame(0, $this->currentUid());
    $this->assertStringContainsString('This recovery link has expired', (string) $response->getContent());
    $this->assertNotEmpty($logger->grep('/^Expired recovery link presented for admin \(issued by admin2/'));
  }

  /**
   * Issued from the administration, never for your own account.
   */
  public function testIssueForm(): void {
    $this->container->get('current_user')->setAccount($this->issuer);
    $this->assertSame(200, $this->request('GET', '/user/' . $this->admin->id() . '/security/tfa/recovery-link')->getStatusCode());
    $this->assertSame(403, $this->request('GET', '/user/' . $this->issuer->id() . '/security/tfa/recovery-link')->getStatusCode(), 'Own account.');
    $this->container->get('current_user')->setAccount($this->front);
    $this->assertSame(403, $this->request('GET', '/user/' . $this->admin->id() . '/security/tfa/recovery-link')->getStatusCode(), 'Without "administer users".');

    $enrolment = $this->container->get('void_admin_2fa.enrolment');
    try {
      $enrolment->issueRecovery($this->issuer, $this->issuer);
      $this->fail('Own account.');
    }
    catch (\InvalidArgumentException) {
    }
    try {
      $enrolment->issueRecovery($this->issuer, NULL);
      $this->fail('Account that still has its TOTP application.');
    }
    catch (\InvalidArgumentException) {
    }
  }

  /**
   * Submits the recovery form as an anonymous visitor.
   */
  protected function submitRecovery(string $path) {
    return $this->request('POST', $path, [
      'form_id' => 'void_admin_2fa_recovery_login',
      'op' => 'Set up two-factor authentication',
    ]);
  }

}

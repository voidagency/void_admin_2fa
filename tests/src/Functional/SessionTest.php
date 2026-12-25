<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Functional;

use Drupal\void_admin_2fa_test\EventSubscriber\EarlyLogin;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * What a browser session of a 2FA account keeps between requests.
 *
 * A session reaches the back-office only after a login through the code of
 * tfa; a password-only session of the grace and a recovery session stay
 * limited, and end when the account gets its second factor elsewhere.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class SessionTest extends TwoFactorBrowserTestBase {

  /**
   * Code login: full session, kept on the next requests.
   */
  public function testCodeLoginFullSession(): void {
    $seed = $this->enrolElsewhere($this->admin);
    $this->loginWithCode('boss', $seed);
    $this->assertSame((int) $this->admin->id(), $this->browserUid());
    $this->assertSame(200, $this->statusOf('admin/people'));
    $this->assertSame(200, $this->statusOf('admin/people'), 'Still open on the next request.');
  }

  /**
   * Reset account, one-time login link of core: refused, no session left.
   */
  public function testRefusedOneTimeLinkLeavesNoSession(): void {
    $this->enrolElsewhere($this->admin);
    \Drupal::service('user.data')->delete('tfa', (int) $this->admin->id());
    $account = $this->reload($this->admin);
    $timestamp = time();
    $this->drupalGet('user/reset/' . $account->id() . "/$timestamp/" . user_pass_rehash($account, $timestamp) . '/login');
    $this->assertStringContainsString('/tfa/login', $this->getUrl(), 'Refused.');
    $this->assertSame(0, $this->browserUid(), 'Next request: anonymous.');
    $this->assertSame(403, $this->statusOf('admin/people'));
    $this->assertSame(403, $this->statusOf('user/' . $account->id() . '/edit', ['query' => ['pass-reset-token' => 'x']]));
  }

  /**
   * Enrolled account, core login form on another route: no session left.
   */
  public function testRefusedCoreFormLeavesNoSession(): void {
    $this->enrolElsewhere($this->admin);
    $this->drupalGet('void-admin-2fa-test/core-login');
    $this->submitForm(['name' => 'boss', 'pass' => $this->password], 'Log in');
    $this->assertStringContainsString('/tfa/login', $this->getUrl(), 'Refused.');
    $this->assertSame(0, $this->browserUid(), 'Next request: anonymous.');
    $this->assertSame(403, $this->statusOf('admin/people'));
  }

  /**
   * User 1 reset after an enrolment, JSON login: no session left.
   */
  public function testRefusedJsonLoginLeavesNoSession(): void {
    $root = $this->reload($this->rootUser);
    $this->enrolElsewhere($root);
    \Drupal::service('user.data')->delete('tfa', 1);
    $this->drupalGet('<front>');
    $client = $this->getSession()->getDriver()->getClient();
    $client->request('POST', $this->buildUrl('user/login', ['query' => ['_format' => 'json']]), [], [], ['CONTENT_TYPE' => 'application/json'], json_encode([
      'name' => $this->rootUser->getAccountName(),
      'pass' => $this->rootUser->passRaw,
    ]));
    $this->assertSame(403, $client->getInternalResponse()->getStatusCode(), 'Refused.');
    $this->assertSame(0, $this->browserUid(), 'Next request: anonymous.');
    $this->assertSame(403, $this->statusOf('user/1/security/tfa/tfa_totp'));
  }

  /**
   * A password-only session of the grace ends when the owner enrols elsewhere.
   */
  public function testGraceSessionEndsAtEnrolmentElsewhere(): void {
    $this->loginPassword('boss');
    $this->assertSame((int) $this->admin->id(), $this->browserUid(), 'Grace login.');
    $this->assertSame(403, $this->statusOf('admin/people'));
    $this->enrolElsewhere($this->admin);
    $this->assertSame(0, $this->browserUid(), 'Session closed.');
    $this->assertSame(403, $this->statusOf('admin/people'));
    $this->assertSame(0, $this->sessionRows($this->admin), 'Sessions of the account deleted.');
  }

  /**
   * A recovery session ends when the owner enrols with another link.
   */
  public function testRecoverySessionEndsAtEnrolmentWithAnotherLink(): void {
    $enrolment = \Drupal::service('void_admin_2fa.enrolment');
    $this->enrolElsewhere($this->admin);
    \Drupal::service('user.data')->delete('tfa', (int) $this->admin->id());
    $this->drupalGet(parse_url($enrolment->issueRecovery($this->admin, NULL), PHP_URL_PATH));
    $this->submitForm([], 'Set up two-factor authentication');
    $this->assertStringEndsWith('/user/' . $this->admin->id() . '/security/tfa', $this->currentPath());
    $this->drupalGet('void-admin-2fa-test/page');
    $this->assertStringEndsWith('/user/' . $this->admin->id() . '/security/tfa', $this->currentPath(), 'Enrolment only.');

    // The owner uses a second link in another browser and enrols there.
    $this->assertNotEmpty($enrolment->issueRecovery($this->admin, NULL));
    $enrolment->useRecovery($this->admin);
    $this->enrolElsewhere($this->admin);

    $this->assertSame(0, $this->browserUid(), 'First recovery session closed.');
    $this->assertSame(403, $this->statusOf('admin/people'));
  }

  /**
   * A session opened before the account became subject is closed.
   */
  public function testSessionOpenedBeforeRequirement(): void {
    $editor = $this->createAccount('editor');
    $this->loginPassword('editor');
    $this->assertSame((int) $editor->id(), $this->browserUid());
    $editor->addRole('administrator');
    $editor->save();
    $this->assertSame(0, $this->browserUid(), 'Session closed once subject.');
    $this->loginPassword('editor');
    $this->assertSame(1, \Drupal::service('user.data')->get('void_admin_2fa', $editor->id(), 'grace')['count'] ?? NULL, 'The new login starts the grace.');
  }

  /**
   * Enrolment in the session of the grace: full session afterwards.
   */
  public function testEnrolmentInSession(): void {
    $this->loginPassword('boss');
    $uid = $this->admin->id();
    $old = $this->getSession()->getCookie($this->getSessionName());
    $this->drupalGet("user/$uid/security/tfa/tfa_totp");
    $this->submitForm(['current_pass' => $this->password], 'Confirm');
    $seed = (string) $this->getSession()->getPage()->findField('seed')->getValue();
    $this->assertNotSame('', $seed);
    $this->submitForm(['code' => $this->totp($seed)], 'Verify and save');
    $this->assertTrue(\Drupal::service('void_admin_2fa.policy')->isTfaEnrolled($uid), 'Enrolled.');
    $this->assertNotSame($old, $this->getSession()->getCookie($this->getSessionName()), 'New session ID.');
    $this->assertSame(200, $this->statusOf('admin/people'), 'Full session.');
  }

  /**
   * The password form after a one-time link needs the token of the session.
   */
  public function testPassResetToken(): void {
    $uid = $this->admin->id();
    $this->loginPassword('boss');
    $this->assertSame(403, $this->statusOf("user/$uid/edit", ['query' => ['pass-reset-token' => 'x']]), 'Any token: closed.');
    $this->drupalLogout();

    // One-time link during the grace: tfa keeps the token in the session.
    $account = $this->reload($this->admin);
    $timestamp = time();
    $this->drupalGet("user/reset/$uid/$timestamp/" . user_pass_rehash($account, $timestamp) . '/login');
    $this->assertStringContainsString("/user/$uid/edit?pass-reset-token=", $this->getUrl());
    $this->assertSame(200, $this->getSession()->getStatusCode(), 'Token of the session: open.');
    $this->assertSame(403, $this->statusOf("user/$uid/edit", ['query' => ['pass-reset-token' => 'x']]), 'Another token: closed.');
  }

  /**
   * A login before routing, in a web request, is not taken for Drush.
   */
  public function testLoginBeforeRouting(): void {
    $this->enrolElsewhere($this->admin);
    \Drupal::state()->set(EarlyLogin::STATE, 'boss');
    $this->drupalGet('<front>');
    $this->assertSame(0, $this->browserUid(), 'Refused: no session left.');
    $this->assertSame(403, $this->statusOf('admin/people'));
  }

  /**
   * Recovery link of an account that never enrolled: enrolment only.
   */
  public function testRecoverySessionOfNeverEnrolledAccount(): void {
    // Grace over without enrolment.
    \Drupal::service('user.data')->set('void_admin_2fa', $this->admin->id(), 'grace', ['start' => time(), 'count' => 3]);
    $this->drupalGet(parse_url(\Drupal::service('void_admin_2fa.enrolment')->issueRecovery($this->admin, NULL), PHP_URL_PATH));
    $this->submitForm([], 'Set up two-factor authentication');
    $this->assertSame((int) $this->admin->id(), (int) \Drupal::database()->query('SELECT [uid] FROM {sessions} WHERE [uid] = :uid', [':uid' => $this->admin->id()])->fetchField(), 'Logged in by the link.');
    $this->drupalGet('void-admin-2fa-test/page');
    $this->assertStringEndsWith('/user/' . $this->admin->id() . '/security/tfa', $this->currentPath(), 'Enrolment only.');
  }

}

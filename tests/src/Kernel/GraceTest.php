<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\Core\Form\FormState;
use Drupal\tfa\Form\TfaDisableForm;
use Drupal\user\Entity\Role;
use Drupal\void_admin_2fa_test\TestTime;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;

/**
 * Grace of the first enrolment (3 logins, 7 days) and no grace after reset.
 *
 * Simulated clock (TestTime of the test module), frozen: the boundaries are
 * checked to the second. Real logins through the tfa login form and the
 * one-time login link.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class GraceTest extends TwoFactorKernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->container->get('state')->set(TestTime::BASE, time());
  }

  /**
   * Absent since the activation: first grace login at day 30.
   */
  public function testGraceAfterLongAbsence(): void {
    $this->setClock(30 * 86400);
    $this->assertGraceLogin(1);
    $grace = $this->container->get('user.data')->get('void_admin_2fa', $this->admin->id(), 'grace');
    $this->assertSame($this->now(), $grace['start'], 'The period starts at day 30.');
    $this->assertGraceLogin(2);
    $this->assertGraceLogin(3);
    $response = $this->submitLogin('/user/login', 'admin');
    $this->assertSame(0, $this->currentUid(), '4th login refused.');
    $this->assertStringContainsString('time allowed to set up two-factor authentication is over', (string) $response->getContent());

    // Day 30 + 7 days + 1 second: refused.
    $this->setClock(37 * 86400 + 1);
    $this->submitLogin('/user/login', 'admin');
    $this->assertSame(0, $this->currentUid());
  }

  /**
   * Exactly 7 x 24 h after the first grace login: allowed; 1 s later: no.
   */
  public function testGraceBoundary(): void {
    $this->assertGraceLogin(1);
    $this->setClock(7 * 86400);
    $this->assertGraceLogin(2);
    $this->setClock(7 * 86400 + 1);
    $response = $this->submitLogin('/user/login', 'admin');
    $this->assertSame(0, $this->currentUid(), '7 days + 1 s, one login left.');
    $this->assertStringContainsString('time allowed to set up two-factor authentication is over', (string) $response->getContent());
    // Same with the one-time login link of core (tfa controller, guard).
    $this->request('GET', $this->oneTimeLoginPath($this->admin));
    $this->assertSame(0, $this->currentUid(), 'One-time login link.');
  }

  /**
   * An old date left without grace login (tfa counter at 0) does not block.
   *
   * The only test that writes the state directly: such a date cannot come
   * from a login of this version.
   */
  public function testStaleGraceDate(): void {
    $user_data = $this->container->get('user.data');
    $user_data->set('void_admin_2fa', $this->admin->id(), 'grace', ['start' => $this->now() - 90 * 86400]);
    $this->assertNull($user_data->get('tfa', $this->admin->id(), 'tfa_user_settings'), 'tfa counter at 0.');
    $this->assertGraceLogin(1);
    $this->assertSame($this->now(), $user_data->get('void_admin_2fa', $this->admin->id(), 'grace')['start'], 'Replaced.');
  }

  /**
   * One-time login link during the grace: logged in, sent to the password.
   */
  public function testOneTimeLinkInGrace(): void {
    $response = $this->request('GET', $this->oneTimeLoginPath($this->admin));
    $this->assertSame((int) $this->admin->id(), $this->currentUid());
    $this->assertStringContainsString('/user/' . $this->admin->id() . '/edit?pass-reset-token=', (string) $response->headers->get('Location'));
  }

  /**
   * Never enrolled, then reset by tfa: same grace, no new period.
   */
  public function testNeverEnrolledReset(): void {
    $this->assertGraceLogin(1);
    $this->tfaResetByDrush($this->admin);
    // The grace goes on: logins 2 and 3, not 3 more.
    $this->assertGraceLogin(2);
    $this->assertGraceLogin(3);
    $this->tfaResetByDrush($this->admin);
    $this->submitLogin('/user/login', 'admin');
    $this->assertSame(0, $this->currentUid(), 'Exhausted grace: no new period after a reset.');
  }

  /**
   * Enrolled then reset (drush tfa:reset-user): no grace, by any path.
   */
  public function testResetAfterEnrolment(): void {
    $seed = $this->enrol($this->admin);
    $this->loginWithCode($this->admin, $seed);
    $this->assertSame((int) $this->admin->id(), $this->currentUid());
    $this->assertNotNull($this->container->get('user.data')->get('void_admin_2fa', $this->admin->id(), 'enrolled_once'), 'Enrolment recorded at login.');
    $this->logout();
    $logger = $this->captureLogs();

    $this->tfaResetByDrush($this->admin);
    $this->assertFalse($this->container->get('void_admin_2fa.policy')->isTfaEnrolled($this->admin->id()), 'tfa data deleted.');
    $this->assertTrue($this->container->get('void_admin_2fa.enrolment')->hasEnrolledBefore($this->admin->id()), 'The mark survives the tfa reset.');

    $response = $this->submitLogin('/user/login', 'admin');
    $this->assertSame(0, $this->currentUid(), 'Password: refused.');
    $this->assertStringContainsString('Ask an administrator for a recovery link', (string) $response->getContent());
    $this->assertNotEmpty($logger->grep('/^Second factor of admin \(uid \d+\) found reset/'), 'Reset logged when noticed.');

    $this->request('GET', $this->oneTimeLoginPath($this->admin));
    $this->assertSame(0, $this->currentUid(), 'One-time login link of core: refused.');

    $response = $this->postJson('/user/login?_format=json', ['name' => 'admin', 'pass' => $this->password]);
    $this->assertSame(403, $response->getStatusCode(), 'JSON login: refused.');
  }

  /**
   * The mark survives the reset by the tfa form of an administrator.
   */
  public function testResetByTfaForm(): void {
    $seed = $this->enrol($this->admin);
    $this->loginWithCode($this->admin, $seed);
    $logger = $this->captureLogs();
    Role::load('administrator')->grantPermission('administer tfa for other users')->save();
    $other = $this->createAccount('admin2', ['administrator']);
    $this->enrol($other);
    // The disable form of tfa, submitted by admin2 on its route. In-process:
    // its CSRF token needs a session, not saved in CLI.
    $this->container->get('current_user')->setAccount($other);
    $request = Request::create('/user/' . $this->admin->id() . '/security/tfa/disable', 'POST');
    $request->setSession($this->container->get('session'));
    $request->attributes->add($this->container->get('router.no_access_checks')->matchRequest($request));
    $this->container->get('request_stack')->push($request);
    $form_state = (new FormState())->setValues(['current_pass' => $this->password, 'op' => 'Disable']);
    $form_state->addBuildInfo('args', [$this->admin]);
    $this->container->get('form_builder')->submitForm(TfaDisableForm::class, $form_state);
    $this->container->get('request_stack')->pop();
    $this->assertSame([], array_map('strval', $form_state->getErrors()));
    $this->assertFalse($this->container->get('void_admin_2fa.policy')->isTfaEnrolled($this->admin->id()));
    $this->assertTrue($this->container->get('void_admin_2fa.enrolment')->hasEnrolledBefore($this->admin->id()));
    $this->assertNotEmpty($logger->grep('/^Second factor of admin reset \(uid \d+\), by admin2 \(uid \d+\), at .+, from [^ ]+\.$/'));
  }

  /**
   * An enrolled account is not concerned, even long after the grace.
   */
  public function testEnrolledNotConcerned(): void {
    $this->assertGraceLogin(1);
    $seed = $this->enrol($this->admin);
    $this->setClock(60 * 86400);
    $this->loginWithCode($this->admin, $seed);
    $this->assertSame((int) $this->admin->id(), $this->currentUid());
  }

  /**
   * Logs in through the tfa form and checks the login is kept.
   */
  protected function assertGraceLogin(int $count): void {
    $response = $this->submitLogin('/user/login', 'admin');
    $this->assertSame((int) $this->admin->id(), $this->currentUid(), "Grace login $count.");
    $this->assertStringEndsWith('/user/' . $this->admin->id() . '/security/tfa', (string) $response->headers->get('Location'));
    $this->assertSame($count, $this->container->get('user.data')->get('void_admin_2fa', $this->admin->id(), 'grace')['count']);
    $this->logout();
  }

}

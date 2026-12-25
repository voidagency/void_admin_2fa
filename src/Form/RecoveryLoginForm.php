<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Form;

use Drupal\Core\Entity\EntityStorageInterface;
use Drupal\Core\Flood\FloodInterface;
use Drupal\Core\Form\FormBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\Enrolment;
use Drupal\void_admin_2fa\EventSubscriber\LoginGuard;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

/**
 * Recovery link: one use, opens a session restricted to enrolment.
 *
 * A form, not a plain link: a link checker or a preview that opens the URL
 * does not use it up. Same page and same answer whether the account exists
 * or not; wrong links are limited per IP address (flood).
 */
class RecoveryLoginForm extends FormBase {

  /**
   * The enrolment service.
   */
  protected Enrolment $enrolment;

  /**
   * The login guard.
   */
  protected LoginGuard $guard;

  /**
   * The user storage.
   */
  protected EntityStorageInterface $userStorage;

  /**
   * The lock service.
   */
  protected LockBackendInterface $lock;

  /**
   * The flood service.
   */
  protected FloodInterface $flood;

  /**
   * Wrong links allowed per IP address and per hour.
   */
  public const FLOOD_THRESHOLD = 10;

  /**
   * Flood event name.
   */
  public const FLOOD_EVENT = 'void_admin_2fa.recovery_link';

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): static {
    $instance = parent::create($container);
    $instance->enrolment = $container->get('void_admin_2fa.enrolment');
    $instance->guard = $container->get('void_admin_2fa.login_guard');
    $instance->flood = $container->get('flood');
    $instance->lock = $container->get('lock');
    $instance->userStorage = $container->get('entity_type.manager')->getStorage('user');
    return $instance;
  }

  /**
   * {@inheritdoc}
   */
  public function getFormId(): string {
    return 'void_admin_2fa_recovery_login';
  }

  /**
   * {@inheritdoc}
   */
  public function buildForm(array $form, FormStateInterface $form_state, string|int $user = '', string $token = ''): array {
    if ($this->currentUser()->isAuthenticated()) {
      throw new AccessDeniedHttpException();
    }
    $form_state->set('uid', (string) $user)->set('token', $token);
    $form['intro'] = [
      '#markup' => '<p>' . $this->t('This one-use link opens the setup of your two-factor authentication. You will need your password and your phone.') . '</p>',
    ];
    $form['actions'] = ['#type' => 'actions'];
    $form['actions']['submit'] = [
      '#type' => 'submit',
      '#value' => $this->t('Set up two-factor authentication'),
    ];
    $form['help'] = TfaFormCallbacks::helpLink();
    return $form;
  }

  /**
   * {@inheritdoc}
   */
  public function validateForm(array &$form, FormStateInterface $form_state): void {
    if (!$this->flood->isAllowed(self::FLOOD_EVENT, self::FLOOD_THRESHOLD, 3600)) {
      $form_state->setErrorByName('', $this->t('Too many invalid recovery links from your network. Try again later.'));
      return;
    }
    $uid = (string) $form_state->get('uid');
    $account = ctype_digit($uid) ? $this->userStorage->load($uid) : NULL;
    $problem = $account instanceof UserInterface ? $this->enrolment->checkRecoveryToken($account, (string) $form_state->get('token')) : 'invalid';
    if ($problem) {
      $this->flood->register(self::FLOOD_EVENT, 3600);
    }
    else {
      $form_state->set('account', $account);
    }
    if ($problem === 'expired') {
      $form_state->setErrorByName('', $this->t('This recovery link has expired. Ask an administrator for a new one.'));
    }
    elseif ($problem) {
      $form_state->setErrorByName('', $this->t('This recovery link is not valid or was already used. Ask an administrator for a new one.'));
    }
  }

  /**
   * {@inheritdoc}
   */
  public function submitForm(array &$form, FormStateInterface $form_state): void {
    /** @var \Drupal\user\UserInterface $account */
    $account = $form_state->get('account');
    // One use, even for two submissions at the same time: checked again
    // under a lock before it is used up.
    $lock = 'void_admin_2fa.recovery.' . $account->id();
    if (!$this->lock->acquire($lock) || $this->enrolment->checkRecoveryToken($account, (string) $form_state->get('token'))) {
      $this->messenger()->addError($this->t('This recovery link is not valid or was already used. Ask an administrator for a new one.'));
      return;
    }
    $this->enrolment->useRecovery($account);
    $this->lock->release($lock);
    $this->guard->markRecoveryLogin();
    user_login_finalize($account);
    $form_state->setRedirect('tfa.overview', ['user' => $account->id()]);
  }

}

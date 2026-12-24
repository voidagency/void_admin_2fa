<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Form;

use Drupal\Core\Form\FormBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\Enrolment;
use Drupal\void_admin_2fa\EventSubscriber\LoginGuard;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

/**
 * Recovery link: one use, opens a session restricted to enrolment.
 *
 * A form, not a plain link: a link checker or a preview that opens the URL
 * does not use it up.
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
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): static {
    $instance = parent::create($container);
    $instance->enrolment = $container->get('void_admin_2fa.enrolment');
    $instance->guard = $container->get('void_admin_2fa.login_guard');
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
  public function buildForm(array $form, FormStateInterface $form_state, ?UserInterface $user = NULL, string $token = ''): array {
    if (!$user || $this->currentUser()->isAuthenticated()) {
      throw new AccessDeniedHttpException();
    }
    $form_state->set('account', $user)->set('token', $token);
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
    $problem = $this->enrolment->checkRecoveryToken($form_state->get('account'), (string) $form_state->get('token'));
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
    $this->enrolment->useRecovery($account);
    $this->guard->markRecoveryLogin();
    user_login_finalize($account);
    $form_state->setRedirect('tfa.overview', ['user' => $account->id()]);
  }

}

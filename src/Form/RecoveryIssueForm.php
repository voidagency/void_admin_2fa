<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Form;

use Drupal\Core\Form\ConfirmFormBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\Core\Url;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\Enrolment;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * An administrator issues a recovery link, to hand over to the owner.
 *
 * Route: "administer users", refused on your own account.
 */
class RecoveryIssueForm extends ConfirmFormBase {

  /**
   * The enrolment service.
   */
  protected Enrolment $enrolment;

  /**
   * The account.
   */
  protected ?UserInterface $account = NULL;

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): static {
    $instance = parent::create($container);
    $instance->enrolment = $container->get('void_admin_2fa.enrolment');
    return $instance;
  }

  /**
   * {@inheritdoc}
   */
  public function getFormId(): string {
    return 'void_admin_2fa_recovery_issue';
  }

  /**
   * {@inheritdoc}
   */
  public function buildForm(array $form, FormStateInterface $form_state, ?UserInterface $user = NULL): array {
    $this->account = $user;
    return parent::buildForm($form, $form_state);
  }

  /**
   * {@inheritdoc}
   */
  public function getQuestion(): TranslatableMarkup {
    return $this->t('Issue a recovery link for %name?', ['%name' => $this->account?->getAccountName()]);
  }

  /**
   * {@inheritdoc}
   */
  public function getDescription(): TranslatableMarkup {
    return $this->t('Check the identity of the owner first. The link can be used once, for a limited time, and only opens the setup of the second factor. Hand it over yourself: it is not sent by mail.');
  }

  /**
   * {@inheritdoc}
   */
  public function getCancelUrl(): Url {
    return Url::fromRoute('entity.user.edit_form', ['user' => $this->account?->id()]);
  }

  /**
   * {@inheritdoc}
   */
  public function submitForm(array &$form, FormStateInterface $form_state): void {
    try {
      $url = $this->enrolment->issueRecovery($this->account, $this->currentUser());
      $this->messenger()->addWarning($this->t('Recovery link, to hand over to the owner: @url', ['@url' => $url]));
    }
    catch (\InvalidArgumentException $e) {
      $this->messenger()->addError($e->getMessage());
    }
    $form_state->setRedirectUrl($this->getCancelUrl());
  }

}

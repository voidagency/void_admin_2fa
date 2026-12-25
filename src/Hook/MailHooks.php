<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Hook;

use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Hook\Order\Order;
use Drupal\void_admin_2fa\Mail\CoreResetMail;

/**
 * Mail hooks, after the other modules (Drupal 11.2+).
 *
 * Module weight no longer orders hooks in Drupal 11: the order is explicit.
 */
class MailHooks {

  public function __construct(protected CoreResetMail $resetMail) {}

  /**
   * Implements hook_mail_alter().
   */
  #[Hook('mail_alter', order: Order::Last)]
  public function mailAlter(array &$message): void {
    $this->resetMail->alterMessage($message);
  }

  /**
   * Implements hook_mailer_build().
   */
  #[Hook('mailer_build', order: Order::Last)]
  public function mailerBuild($email): void {
    $this->resetMail->alterEmail($email);
  }

}

<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa_test\EventSubscriber;

use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\State\StateInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Logs an account in before routing, as some modules do.
 *
 * Active when the state names the account; one request only.
 */
class EarlyLogin implements EventSubscriberInterface {

  /**
   * State key: name of the account to log in.
   */
  public const STATE = 'void_admin_2fa_test.early_login';

  public function __construct(
    protected StateInterface $state,
    protected EntityTypeManagerInterface $entityTypeManager,
  ) {}

  /**
   * Logs the account in, before the route is known.
   */
  public function onRequest(RequestEvent $event): void {
    $name = $this->state->get(self::STATE);
    if (!$event->isMainRequest() || !$name) {
      return;
    }
    $this->state->delete(self::STATE);
    $accounts = $this->entityTypeManager->getStorage('user')->loadByProperties(['name' => $name]);
    if ($accounts) {
      user_login_finalize(reset($accounts));
    }
  }

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    // After the authentication (300), before the routing (32).
    return [KernelEvents::REQUEST => ['onRequest', 200]];
  }

}

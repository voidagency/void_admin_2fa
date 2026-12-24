<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Routing;

use Drupal\Core\Routing\RouteSubscriberBase;
use Drupal\Core\Routing\RoutingEvents;
use Symfony\Component\Routing\RouteCollection;

/**
 * Nobody turns off their own second factor.
 *
 * Another account (an administrator with "administer tfa for other users")
 * can still reset it after a lost phone, like drush tfa:reset-user.
 */
class RouteSubscriber extends RouteSubscriberBase {

  /**
   * {@inheritdoc}
   */
  protected function alterRoutes(RouteCollection $collection): void {
    $collection->get('tfa.disable')?->setRequirement('_void_admin_2fa_not_own_account', 'TRUE');
  }

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    // After tfa (PHP_INT_MIN would be later still; the requirement is only
    // added, so the order with tfa does not matter).
    return [RoutingEvents::ALTER => ['onAlterRoutes', -1000]];
  }

}

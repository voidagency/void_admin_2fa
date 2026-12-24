<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Access;

use Drupal\Core\Access\AccessResult;
use Drupal\Core\Access\AccessResultInterface;
use Drupal\Core\Routing\Access\AccessInterface;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\user\UserInterface;

/**
 * Forbids a route whose {user} parameter is the current account.
 */
class NotOwnAccountAccessCheck implements AccessInterface {

  /**
   * Checks access.
   */
  public function access(RouteMatchInterface $route_match, AccountInterface $account): AccessResultInterface {
    $user = $route_match->getParameter('user');
    $uid = $user instanceof UserInterface ? (int) $user->id() : (int) $user;
    // Route requirements are combined with AND: allowed when not forbidden.
    $result = $uid === (int) $account->id()
      ? AccessResult::forbidden('Two-factor authentication cannot be turned off on your own account.')
      : AccessResult::allowed();
    return $result->cachePerUser();
  }

}

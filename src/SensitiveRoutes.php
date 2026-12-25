<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa;

use Drupal\user\PermissionHandlerInterface;
use Symfony\Component\Routing\Route;

/**
 * Routes refused to a 2FA account before its second factor is active.
 *
 * A route is sensitive when:
 * - it requires a permission declared with "restrict access: TRUE" (core and
 *   contrib permission metadata), or
 * - it administers accounts, roles, permissions, modules, configuration or
 *   themes (route names and path prefixes below), or
 * - it serves accounts or roles through an API (JSON:API, REST) or checks
 *   an access on an account or a role entity (except the own account page).
 */
class SensitiveRoutes {

  /**
   * Path prefixes of the administration of accounts, modules, config, themes.
   */
  public const PATH_PREFIXES = [
    '/admin/people',
    '/admin/modules',
    '/admin/config',
    '/admin/appearance',
    '/user/{user}/edit',
    '/user/{user}/cancel',
  ];

  /**
   * Route name prefixes of the same administration.
   */
  public const ROUTE_PREFIXES = [
    'entity.user.',
    'entity.user_role.',
    'user.admin_',
    'user.role_',
    'system.modules_',
    'system.theme',
    'config.',
    'jsonapi.user--',
    'jsonapi.user_role--',
    'rest.entity.user.',
    'rest.entity.user_role.',
  ];

  /**
   * Entity types whose access requirements make a route sensitive.
   */
  public const ENTITY_TYPES = ['user', 'user_role'];

  /**
   * Routes open in spite of the prefixes above (own pages of the module).
   */
  public const OPEN_ROUTES = [
    'entity.user.canonical',
  ];

  /**
   * Restricted permission names, computed once.
   *
   * @var string[]|null
   */
  protected ?array $restricted = NULL;

  public function __construct(protected PermissionHandlerInterface $permissionHandler) {}

  /**
   * Whether the route is sensitive.
   */
  public function isSensitive(string $route_name, Route $route): bool {
    if (in_array($route_name, self::OPEN_ROUTES, TRUE)) {
      return FALSE;
    }
    foreach (self::ROUTE_PREFIXES as $prefix) {
      if (str_starts_with($route_name, $prefix)) {
        return TRUE;
      }
    }
    foreach (self::PATH_PREFIXES as $prefix) {
      if (str_starts_with($route->getPath(), $prefix)) {
        return TRUE;
      }
    }
    return $this->checksEntityAccess($route)
      || (bool) array_intersect($this->routePermissions($route), $this->restrictedPermissions());
  }

  /**
   * Whether the route checks an access on an account or a role entity.
   *
   * _entity_access: "user.update"; _entity_create_access: "user".
   */
  protected function checksEntityAccess(Route $route): bool {
    foreach (['_entity_access', '_entity_create_access'] as $requirement) {
      $value = $route->getRequirement($requirement);
      if ($value !== NULL && in_array(explode('.', explode(':', $value)[0])[0], self::ENTITY_TYPES, TRUE)) {
        return TRUE;
      }
    }
    return FALSE;
  }

  /**
   * Permissions named in the _permission requirement ("," and "+").
   *
   * @return string[]
   *   Permission names.
   */
  protected function routePermissions(Route $route): array {
    $requirement = $route->getRequirement('_permission');
    return $requirement === NULL ? [] : array_map('trim', preg_split('/[,+]/', $requirement));
  }

  /**
   * Permissions declared with "restrict access: TRUE".
   *
   * @return string[]
   *   Permission names.
   */
  public function restrictedPermissions(): array {
    if ($this->restricted === NULL) {
      $this->restricted = array_keys(array_filter($this->permissionHandler->getPermissions(), static fn (array $permission) => !empty($permission['restrict access'])));
    }
    return $this->restricted;
  }

}

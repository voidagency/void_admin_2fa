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
 *   themes (route names and path prefixes below).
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
  ];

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
    return (bool) array_intersect($this->routePermissions($route), $this->restrictedPermissions());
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

<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Theme;

use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\Theme\ThemeNegotiatorInterface;

/**
 * Shows the 2FA pages in the administration theme.
 *
 * The tfa pages, the help page and the recovery link page. The login and
 * code forms and the recovery link page are shown to anonymous visitors,
 * who do not get the administration theme; the front theme of decoupled
 * projects only shows the front in an iframe to them.
 */
class AdminThemeNegotiator implements ThemeNegotiatorInterface {

  /**
   * Routes of the module shown in the administration theme.
   */
  public const ROUTES = ['void_admin_2fa.help', 'void_admin_2fa.recovery'];

  public function __construct(protected ConfigFactoryInterface $configFactory) {}

  /**
   * {@inheritdoc}
   */
  public function applies(RouteMatchInterface $route_match): bool {
    $route_name = (string) $route_match->getRouteName();
    return (str_starts_with($route_name, 'tfa.') || in_array($route_name, self::ROUTES, TRUE))
      && $this->adminTheme() !== '';
  }

  /**
   * {@inheritdoc}
   */
  public function determineActiveTheme(RouteMatchInterface $route_match): ?string {
    return $this->adminTheme();
  }

  /**
   * The administration theme, or an empty string.
   */
  protected function adminTheme(): string {
    return (string) $this->configFactory->get('system.theme')->get('admin');
  }

}

<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Theme;

use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\Theme\ThemeNegotiatorInterface;

/**
 * Shows the tfa pages and the help page in the administration theme.
 *
 * The login and code forms are shown to anonymous visitors, who do not get
 * the administration theme; the front theme of decoupled projects only shows
 * the front in an iframe to them.
 */
class AdminThemeNegotiator implements ThemeNegotiatorInterface {

  public function __construct(protected ConfigFactoryInterface $configFactory) {}

  /**
   * {@inheritdoc}
   */
  public function applies(RouteMatchInterface $route_match): bool {
    $route_name = (string) $route_match->getRouteName();
    return (str_starts_with($route_name, 'tfa.') || $route_name === 'void_admin_2fa.help')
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

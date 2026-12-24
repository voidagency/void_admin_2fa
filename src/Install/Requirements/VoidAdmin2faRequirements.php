<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Install\Requirements;

use Drupal\Core\Extension\InstallRequirementsInterface;

/**
 * Install requirements (Drupal 11.3+; hook_requirements() before).
 */
class VoidAdmin2faRequirements implements InstallRequirementsInterface {

  /**
   * {@inheritdoc}
   */
  public static function getRequirements(): array {
    // Other classes of the module may not be loadable before install.
    \Drupal::moduleHandler()->loadInclude('void_admin_2fa', 'install');
    return function_exists('_void_admin_2fa_install_requirements') ? _void_admin_2fa_install_requirements() : [];
  }

}

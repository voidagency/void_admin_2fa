<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Install\Requirements;

use Drupal\Core\Extension\InstallRequirementsInterface;
use Drupal\void_admin_2fa\Requirements;

/**
 * Install requirements (Drupal 11.3+; hook_requirements() before).
 */
class VoidAdmin2faRequirements implements InstallRequirementsInterface {

  /**
   * {@inheritdoc}
   */
  public static function getRequirements(): array {
    return Requirements::build('install');
  }

}

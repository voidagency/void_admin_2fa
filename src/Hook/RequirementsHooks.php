<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Hook;

use Drupal\Core\Hook\Attribute\Hook;
use Drupal\void_admin_2fa\Requirements;

/**
 * Status report (Drupal 11.3+; hook_requirements() before).
 */
class RequirementsHooks {

  /**
   * Implements hook_runtime_requirements().
   */
  #[Hook('runtime_requirements')]
  public function runtime(): array {
    return Requirements::build('runtime');
  }

}

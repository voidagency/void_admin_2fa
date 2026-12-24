<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa_test\Controller;

use Drupal\Core\Controller\ControllerBase;
use Symfony\Component\HttpFoundation\JsonResponse;

/**
 * Test controller.
 */
class TestController extends ControllerBase {

  /**
   * Returns the current account ID.
   */
  public function whoami(): JsonResponse {
    return new JsonResponse(['uid' => (int) $this->currentUser()->id()]);
  }

}

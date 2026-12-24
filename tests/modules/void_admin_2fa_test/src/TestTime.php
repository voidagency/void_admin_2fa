<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa_test;

use Drupal\Component\Datetime\Time;

/**
 * Clock of the tests: real time plus the offset kept in state.
 */
class TestTime extends Time {

  /**
   * State key of the offset, in seconds.
   */
  public const STATE = 'void_admin_2fa_test.time_offset';

  /**
   * {@inheritdoc}
   */
  public function getRequestTime(): int {
    return parent::getRequestTime() + $this->offset();
  }

  /**
   * {@inheritdoc}
   */
  public function getCurrentTime(): int {
    return parent::getCurrentTime() + $this->offset();
  }

  /**
   * The offset set by the test.
   */
  protected function offset(): int {
    return (int) \Drupal::state()->get(self::STATE, 0);
  }

}

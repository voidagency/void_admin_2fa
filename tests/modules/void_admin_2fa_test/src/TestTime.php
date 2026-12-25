<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa_test;

use Drupal\Component\Datetime\Time;

/**
 * Clock of the tests: real time plus the offset kept in state.
 *
 * With a base in state, the clock is frozen at base plus offset: a test that
 * checks a boundary to the second does not depend on the real seconds
 * elapsed between two requests.
 */
class TestTime extends Time {

  /**
   * State key of the offset, in seconds.
   */
  public const STATE = 'void_admin_2fa_test.time_offset';

  /**
   * State key of the frozen base time, if any.
   */
  public const BASE = 'void_admin_2fa_test.time_base';

  /**
   * {@inheritdoc}
   */
  public function getRequestTime(): int {
    return ($this->base() ?? parent::getRequestTime()) + $this->offset();
  }

  /**
   * {@inheritdoc}
   */
  public function getCurrentTime(): int {
    return ($this->base() ?? parent::getCurrentTime()) + $this->offset();
  }

  /**
   * The frozen base time set by the test, if any.
   */
  protected function base(): ?int {
    $base = \Drupal::state()->get(self::BASE);
    return $base === NULL ? NULL : (int) $base;
  }

  /**
   * The offset set by the test.
   */
  protected function offset(): int {
    return (int) \Drupal::state()->get(self::STATE, 0);
  }

}

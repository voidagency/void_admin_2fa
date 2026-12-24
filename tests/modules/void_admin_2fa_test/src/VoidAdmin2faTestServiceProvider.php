<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa_test;

use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\Core\DependencyInjection\ServiceProviderBase;

/**
 * Replaces the clock with TestTime.
 */
class VoidAdmin2faTestServiceProvider extends ServiceProviderBase {

  /**
   * {@inheritdoc}
   */
  public function alter(ContainerBuilder $container): void {
    $container->getDefinition('datetime.time')->setClass(TestTime::class);
  }

}

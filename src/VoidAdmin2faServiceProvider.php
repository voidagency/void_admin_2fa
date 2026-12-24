<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa;

use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\Core\DependencyInjection\ServiceProviderBase;
use Drupal\void_admin_2fa\OAuth\AccessTokenRepositoryDecorator;
use Drupal\void_admin_2fa\OAuth\UserRepositoryDecorator;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Decorates the simple_oauth repositories, when simple_oauth is there.
 */
class VoidAdmin2faServiceProvider extends ServiceProviderBase {

  /**
   * User repository of the password grant: simple_oauth 6, then 5.2.
   */
  public const USER_REPOSITORIES = [
    'simple_oauth_password_grant.repositories.user',
    'simple_oauth.repositories.user',
  ];

  /**
   * {@inheritdoc}
   */
  public function alter(ContainerBuilder $container): void {
    foreach (self::USER_REPOSITORIES as $service_id) {
      if ($container->hasDefinition($service_id)) {
        $container->register('void_admin_2fa.oauth_user_repository', UserRepositoryDecorator::class)
          ->setDecoratedService($service_id)
          ->setArguments([
            new Reference('void_admin_2fa.oauth_user_repository.inner'),
            new Reference('void_admin_2fa.policy'),
            new Reference('entity_type.manager'),
          ]);
        break;
      }
    }
    if ($container->hasDefinition('simple_oauth.repositories.access_token')) {
      $container->register('void_admin_2fa.oauth_access_token_repository', AccessTokenRepositoryDecorator::class)
        ->setDecoratedService('simple_oauth.repositories.access_token')
        ->setArguments([
          new Reference('void_admin_2fa.oauth_access_token_repository.inner'),
          new Reference('void_admin_2fa.policy'),
          new Reference('entity_type.manager'),
          new Reference('request_stack'),
          new Reference('current_route_match'),
        ]);
    }
  }

}

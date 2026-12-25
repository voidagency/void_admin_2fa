<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa_test\Plugin\Oauth2Grant;

use Drupal\Core\Plugin\ContainerFactoryPluginInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\consumers\Entity\ConsumerInterface;
use Drupal\simple_oauth\Attribute\Oauth2Grant;
use Drupal\simple_oauth\Plugin\Oauth2GrantBase;
use Drupal\void_admin_2fa_test\OAuth\TestApikeyGrant;
use League\OAuth2\Server\Grant\GrantTypeInterface;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Grant plugin "apikey" of the tests.
 */
#[Oauth2Grant(id: 'apikey', label: new TranslatableMarkup('API key (test)'))]
class TestApikey extends Oauth2GrantBase implements ContainerFactoryPluginInterface {

  /**
   * The container.
   */
  protected ContainerInterface $container;

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container, array $configuration, $plugin_id, $plugin_definition) {
    $instance = new static($configuration, $plugin_id, $plugin_definition);
    $instance->container = $container;
    return $instance;
  }

  /**
   * {@inheritdoc}
   */
  public function getGrantType(ConsumerInterface $client): GrantTypeInterface {
    $grant = new TestApikeyGrant(
      $this->container->get('simple_oauth_password_grant.repositories.user'),
      $this->container->get('simple_oauth.repositories.refresh_token'),
      $this->container->get('state'),
    );
    $grant->setRefreshTokenTTL(new \DateInterval('PT3600S'));
    return $grant;
  }

}

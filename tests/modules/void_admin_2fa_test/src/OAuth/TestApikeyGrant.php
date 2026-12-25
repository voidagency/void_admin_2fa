<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa_test\OAuth;

use Drupal\Core\State\StateInterface;
use Drupal\simple_oauth\Entities\UserEntity;
use Drupal\void_admin_2fa_test\Authentication\TestApiKeyAuth;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Grant "apikey" of the tests: an API key instead of a password.
 */
class TestApikeyGrant extends PasswordGrant {

  public function __construct(
    UserRepositoryInterface $userRepository,
    RefreshTokenRepositoryInterface $refreshTokenRepository,
    protected StateInterface $state,
  ) {
    parent::__construct($userRepository, $refreshTokenRepository);
  }

  /**
   * {@inheritdoc}
   */
  protected function validateUser(ServerRequestInterface $request, ClientEntityInterface $client): UserEntityInterface {
    $key = (string) $this->getRequestParameter('apikey', $request);
    $uid = $this->state->get(TestApiKeyAuth::STATE, [])[$key] ?? NULL;
    if (!$uid) {
      throw OAuthServerException::invalidCredentials();
    }
    $user = new UserEntity();
    $user->setIdentifier((string) $uid);
    return $user;
  }

  /**
   * {@inheritdoc}
   */
  public function getIdentifier(): string {
    return 'apikey';
  }

}

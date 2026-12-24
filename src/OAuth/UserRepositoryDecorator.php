<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\OAuth;

use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\TwoFactorPolicy;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;

/**
 * Password grant: no token for a 2FA account.
 *
 * Decorates the user repository of the password grant
 * (simple_oauth_password_grant.repositories.user with simple_oauth 6,
 * simple_oauth.repositories.user with 5.2). The password is checked first,
 * so a wrong password still gets the usual invalid_grant.
 */
class UserRepositoryDecorator implements UserRepositoryInterface {

  use RefusalTrait;

  public function __construct(
    protected UserRepositoryInterface $inner,
    protected TwoFactorPolicy $policy,
    protected EntityTypeManagerInterface $entityTypeManager,
  ) {}

  /**
   * {@inheritdoc}
   *
   * Parameters left untyped: league/oauth2-server 8 (simple_oauth 5.2) does
   * not type them, version 9 does.
   */
  // phpcs:ignore Drupal.Commenting.FunctionComment.TypeHintMissing
  public function getUserEntityByUserCredentials($username, $password, $grantType, ClientEntityInterface $clientEntity): ?UserEntityInterface {
    $user = $this->inner->getUserEntityByUserCredentials($username, $password, $grantType, $clientEntity);
    if ($user) {
      $account = $this->entityTypeManager->getStorage('user')->load($user->getIdentifier());
      if ($account instanceof UserInterface && $this->policy->isRequired($account)) {
        throw $this->refusal();
      }
    }
    return $user;
  }

  /**
   * Forwards other calls (methods added by a replaced class).
   */
  public function __call(string $method, array $arguments): mixed {
    return $this->inner->{$method}(...$arguments);
  }

}

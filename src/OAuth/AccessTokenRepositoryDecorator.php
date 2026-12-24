<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\OAuth;

use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\TwoFactorPolicy;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Safety net: no access token for a 2FA account from a grant without 2FA.
 *
 * Every grant asks this repository for the new token. Refused for a 2FA
 * account: the grants that only need a password or a device secret
 * (password, faceid, apikey) and the one-time token route. Left open:
 * authorization_code (the account logged in on the site, through tfa),
 * refresh_token and client_credentials.
 */
class AccessTokenRepositoryDecorator implements AccessTokenRepositoryInterface {

  use RefusalTrait;

  /**
   * Grants refused to a 2FA account.
   */
  public const REFUSED_GRANTS = ['password', 'faceid', 'apikey'];

  /**
   * Routes whose tokens are refused to a 2FA account.
   */
  public const REFUSED_ROUTES = ['vactory_decoupled.one_time_token'];

  public function __construct(
    protected AccessTokenRepositoryInterface $inner,
    protected TwoFactorPolicy $policy,
    protected EntityTypeManagerInterface $entityTypeManager,
    protected RequestStack $requestStack,
    protected RouteMatchInterface $routeMatch,
  ) {}

  /**
   * {@inheritdoc}
   */
  // phpcs:ignore Drupal.Commenting.FunctionComment.TypeHintMissing
  public function getNewToken(ClientEntityInterface $clientEntity, array $scopes, $userIdentifier = NULL): AccessTokenEntityInterface {
    if ($userIdentifier !== NULL && $userIdentifier !== '' && $this->isRefusedFlow()) {
      $account = $this->entityTypeManager->getStorage('user')->load($userIdentifier);
      if ($account instanceof UserInterface && $this->policy->isRequired($account)) {
        throw $this->refusal();
      }
    }
    return $this->inner->getNewToken($clientEntity, $scopes, $userIdentifier);
  }

  /**
   * Whether the current request uses a grant or route refused to 2FA.
   */
  protected function isRefusedFlow(): bool {
    if (in_array($this->routeMatch->getRouteName(), self::REFUSED_ROUTES, TRUE)) {
      return TRUE;
    }
    $request = $this->requestStack->getCurrentRequest();
    $grant = $request?->request->get('grant_type') ?? $request?->query->get('grant_type');
    return in_array($grant, self::REFUSED_GRANTS, TRUE);
  }

  /**
   * {@inheritdoc}
   */
  public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void {
    $this->inner->persistNewAccessToken($accessTokenEntity);
  }

  /**
   * {@inheritdoc}
   */
  // phpcs:ignore Drupal.Commenting.FunctionComment.TypeHintMissing
  public function revokeAccessToken($tokenId): void {
    $this->inner->revokeAccessToken($tokenId);
  }

  /**
   * {@inheritdoc}
   */
  // phpcs:ignore Drupal.Commenting.FunctionComment.TypeHintMissing
  public function isAccessTokenRevoked($tokenId): bool {
    return $this->inner->isAccessTokenRevoked($tokenId);
  }

  /**
   * Forwards other calls (methods of the simple_oauth class).
   */
  public function __call(string $method, array $arguments): mixed {
    return $this->inner->{$method}(...$arguments);
  }

}

<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa_test\Controller;

use Drupal\Core\DependencyInjection\ContainerInjectionInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;

/**
 * One-time token route of the tests: a token for the uid of the body.
 *
 * Stands for a module that turns a one-time login link into an OAuth token,
 * on the route name void_admin_2fa watches.
 */
class OneTimeTokenController implements ContainerInjectionInterface {

  public function __construct(
    protected ClientRepositoryInterface $clients,
    protected AccessTokenRepositoryInterface $accessTokens,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container) {
    return new static(
      $container->get('simple_oauth.repositories.client'),
      $container->get('simple_oauth.repositories.access_token'),
    );
  }

  /**
   * Issues an access token through the simple_oauth repository.
   */
  public function token(Request $request): JsonResponse {
    $client = $this->clients->getClientEntity((string) $request->request->get('client_id'));
    $token = $this->accessTokens->getNewToken($client, [], (string) $request->request->get('uid'));
    $token->setIdentifier(bin2hex(random_bytes(20)));
    $token->setExpiryDateTime(new \DateTimeImmutable('+5 minutes'));
    $this->accessTokens->persistNewAccessToken($token);
    return new JsonResponse(['access_token' => $token->getIdentifier()]);
  }

}

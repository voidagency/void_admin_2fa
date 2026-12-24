<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Unit;

use Drupal\Core\Authentication\AuthenticationCollectorInterface;
use Drupal\Core\Authentication\AuthenticationProviderInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Tests\UnitTestCase;
use Drupal\void_admin_2fa\EventSubscriber\ApiAccessSubscriber;
use Drupal\void_admin_2fa\TwoFactorPolicy;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\HttpKernelInterface;

/**
 * Bearer tokens of external providers and API keys: no 2FA account.
 *
 * The bearer provider of vactory_decoupled (keycloak, facebook, google)
 * needs the remote providers: the decision is tested here, the real
 * providers in the ddev phase.
 *
 * @group void_admin_2fa
 */
#[CoversClass(ApiAccessSubscriber::class)]
class ApiAccessSubscriberTest extends UnitTestCase {

  /**
   * Cases: provider that applies, X-Auth-Provider, 2FA required, refused.
   */
  public static function cases(): array {
    return [
      'keycloak bearer, 2FA' => ['oauth2', 'keycloak', TRUE, TRUE],
      'google bearer, 2FA' => ['oauth2', 'Google', TRUE, TRUE],
      'facebook bearer, 2FA' => ['oauth2', 'facebook', TRUE, TRUE],
      'site bearer, 2FA (authorization_code)' => ['oauth2', NULL, TRUE, FALSE],
      'unknown provider header, 2FA' => ['oauth2', 'other', TRUE, FALSE],
      'api key, 2FA' => ['api_key_auth', NULL, TRUE, TRUE],
      'session cookie, 2FA' => ['cookie', NULL, TRUE, FALSE],
      'keycloak bearer, exempt or front' => ['oauth2', 'keycloak', FALSE, FALSE],
      'api key, exempt or front' => ['api_key_auth', NULL, FALSE, FALSE],
    ];
  }

  /**
   * Refused or not.
   */
  #[DataProvider('cases')]
  public function testDecision(string $provider_id, ?string $header, bool $required, bool $refused): void {
    $account = $this->createMock(AccountInterface::class);
    $account->method('isAnonymous')->willReturn(FALSE);
    $account->method('getAccountName')->willReturn('someone');
    $policy = $this->createMock(TwoFactorPolicy::class);
    $policy->method('isRequired')->willReturn($required);
    $provider = $this->createMock(AuthenticationProviderInterface::class);
    $provider->method('applies')->willReturn(TRUE);
    $collector = $this->createMock(AuthenticationCollectorInterface::class);
    $collector->method('getSortedProviders')->willReturn([$provider_id => $provider]);
    $subscriber = new ApiAccessSubscriber($policy, $account, $collector, $this->createMock(EntityTypeManagerInterface::class), $this->createMock(LoggerInterface::class));

    $request = Request::create('/jsonapi/node/page');
    $request->attributes->set('_route', 'jsonapi.node--page.collection');
    if ($header !== NULL) {
      $request->headers->set('X-Auth-Provider', $header);
    }
    $event = new RequestEvent($this->createMock(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
    if ($refused) {
      $this->expectException(AccessDeniedHttpException::class);
    }
    $subscriber->onRequest($event);
    $this->assertNull($event->getResponse());
  }

}

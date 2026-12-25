<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\EventSubscriber;

use Drupal\Core\Authentication\AuthenticationCollectorInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\TwoFactorPolicy;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Keeps 2FA accounts away from the logins that have no second factor.
 *
 * - Only the session cookie and OAuth2 tokens of the site (simple_oauth,
 *   whose grants without a second factor are closed to these accounts)
 *   authenticate a 2FA account; any other authentication provider (HTTP
 *   Basic, API key header...) and bearer tokens of external providers
 *   (X-Auth-Provider: keycloak, facebook, google) do not.
 * - a one-time token route (route vactory_decoupled.one_time_token, when a
 *   module provides it) gives no token to a 2FA
 *   account.
 * - /user/password?_format=json sends no reset mail to a 2FA account: same
 *   empty 200 response as core, so the account status does not leak. The
 *   body is read as core reads it: JSON, whatever the content type.
 *
 * Accounts with an exempt role (technical accounts) are left alone.
 */
class ApiAccessSubscriber implements EventSubscriberInterface {

  /**
   * External identity providers announced by the X-Auth-Provider header.
   */
  public const EXTERNAL_PROVIDERS = ['keycloak', 'facebook', 'google'];

  /**
   * Authentication providers allowed for a 2FA account.
   */
  public const ALLOWED_PROVIDERS = ['cookie', 'oauth2'];

  /**
   * Provider that authenticates the current request, noted before.
   */
  protected ?string $provider = NULL;

  public function __construct(
    protected TwoFactorPolicy $policy,
    protected AccountInterface $currentUser,
    protected AuthenticationCollectorInterface $authCollector,
    protected EntityTypeManagerInterface $entityTypeManager,
    protected LoggerInterface $logger,
  ) {}

  /**
   * Notes the provider that will authenticate the request.
   *
   * Same rule as the authentication manager: the first provider that
   * applies. Noted before the authentication: once a session is restored,
   * the provider that restored it may no longer apply.
   */
  public function onBeforeAuthentication(RequestEvent $event): void {
    if (!$event->isMainRequest()) {
      return;
    }
    $this->provider = NULL;
    foreach ($this->authCollector->getSortedProviders() as $provider_id => $provider) {
      if ($provider->applies($event->getRequest())) {
        $this->provider = (string) $provider_id;
        return;
      }
    }
  }

  /**
   * Checks the request once routed.
   */
  public function onRequest(RequestEvent $event): void {
    if (!$event->isMainRequest()) {
      return;
    }
    $request = $event->getRequest();
    $route_name = (string) $request->attributes->get('_route');
    if ($route_name === 'user.pass.http') {
      $this->checkPasswordReset($event);
      return;
    }
    if ($route_name === 'vactory_decoupled.one_time_token') {
      $this->checkOneTimeToken($event);
      return;
    }
    $this->checkAuthentication($request);
  }

  /**
   * Refuses a provider other than the session and the OAuth2 of the site.
   *
   * No provider: the account was not set by an authentication provider of
   * this request (command line, tests).
   */
  protected function checkAuthentication(Request $request): void {
    if ($this->currentUser->isAnonymous() || $this->provider === NULL || !$this->policy->isRequired($this->currentUser)) {
      return;
    }
    $provider = $this->provider;
    $external = strtolower((string) $request->headers->get('X-Auth-Provider'));
    if (!in_array($provider, self::ALLOWED_PROVIDERS, TRUE) || ($provider === 'oauth2' && in_array($external, self::EXTERNAL_PROVIDERS, TRUE))) {
      $this->logger->warning('Request of @name refused: @provider does not authenticate an account that requires two-factor authentication.', [
        '@name' => $this->currentUser->getAccountName(),
        '@provider' => $provider === 'oauth2' ? $external : $provider,
      ]);
      throw new AccessDeniedHttpException('This account requires two-factor authentication.');
    }
  }

  /**
   * Gives no one-time token to a 2FA account.
   */
  protected function checkOneTimeToken(RequestEvent $event): void {
    $body = $this->body($event->getRequest());
    $uid = $body['uid'] ?? NULL;
    if (!is_scalar($uid) || !ctype_digit((string) $uid)) {
      return;
    }
    $account = $this->entityTypeManager->getStorage('user')->load((int) $uid);
    if ($account instanceof UserInterface && $this->policy->isRequired($account)) {
      $this->logger->warning('One-time token refused to @name: two-factor authentication is required.', ['@name' => $account->getAccountName()]);
      $event->setResponse(new JsonResponse([
        'error' => 'access_denied',
        'error_description' => 'This account requires two-factor authentication: log in on the administration site.',
        'message' => 'This account requires two-factor authentication: log in on the administration site.',
      ], 403));
    }
  }

  /**
   * Sends no password reset mail to a 2FA account through the JSON route.
   */
  protected function checkPasswordReset(RequestEvent $event): void {
    // Core decodes the raw body as JSON, whatever the content type.
    $body = $this->jsonBody($event->getRequest());
    $account = NULL;
    foreach (['name', 'mail'] as $property) {
      if (isset($body[$property]) && is_string($body[$property])) {
        $accounts = $this->entityTypeManager->getStorage('user')->loadByProperties([$property => trim($body[$property])]);
        $account = reset($accounts) ?: NULL;
        break;
      }
    }
    if ($account instanceof UserInterface && $this->policy->isRequired($account)) {
      $this->logger->notice('Password reset by the JSON route refused to @name: two-factor authentication is required; use the password form of the administration site.', ['@name' => $account->getAccountName()]);
      $event->setResponse(new Response());
    }
  }

  /**
   * Returns the decoded body: JSON, else form fields.
   */
  protected function body(Request $request): array {
    return $this->jsonBody($request) ?: $request->request->all();
  }

  /**
   * Returns the raw body decoded as JSON.
   */
  protected function jsonBody(Request $request): array {
    $decoded = json_decode((string) $request->getContent(), TRUE);
    return is_array($decoded) ? $decoded : [];
  }

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    // Just before the authentication (300); then routed (32) and
    // authenticated, before EnrollmentSubscriber.
    return [
      KernelEvents::REQUEST => [
        ['onBeforeAuthentication', 301],
        ['onRequest', 30],
      ],
    ];
  }

}

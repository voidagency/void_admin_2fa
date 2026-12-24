<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\EventSubscriber;

use Drupal\Core\Messenger\MessengerInterface;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\Url;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\TwoFactorPolicy;
use Drupal\void_admin_2fa\TwoFactorSettings;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Closes a session of a 2FA account opened outside the tfa login.
 *
 * Every login calls user_login_finalize() then hook_user_login(). A login of
 * a 2FA account is kept only when it went through tfa: its login or code
 * form (marked by a submit handler, whatever the route that shows them) or
 * its one-time login controller. Any other login (the core form shown by the
 * private space, login token links, SSO, Face ID...) is closed at once.
 */
class LoginGuard implements EventSubscriberInterface {

  use StringTranslationTrait;

  /**
   * Whether the tfa login form or code form is being submitted.
   */
  protected bool $tfaLogin = FALSE;

  /**
   * Whether a login was refused during this request.
   */
  protected bool $refused = FALSE;

  public function __construct(
    protected TwoFactorPolicy $policy,
    protected RouteMatchInterface $routeMatch,
    protected MessengerInterface $messenger,
    protected LoggerInterface $logger,
  ) {}

  /**
   * Marks the current login as made by the tfa forms.
   */
  public function markTfaLogin(): void {
    $this->tfaLogin = TRUE;
  }

  /**
   * Whether a login was refused during this request.
   */
  public function isRefused(): bool {
    return $this->refused;
  }

  /**
   * Reacts to hook_user_login().
   */
  public function onUserLogin(UserInterface $account): void {
    if (!$this->policy->isRequired($account)) {
      return;
    }
    $route_name = $this->routeMatch->getRouteName();
    // Drush and cron: no route, nobody at a browser.
    if ($route_name === NULL) {
      return;
    }
    if ($this->policy->keyProblem()) {
      $this->refuse($account, 'key');
      return;
    }
    if (!$this->tfaLogin && !$this->isTfaController() && !in_array($route_name, TwoFactorSettings::trustedLoginRoutes(), TRUE)) {
      $this->refuse($account, (string) $route_name);
      return;
    }
    // Recorded first: tfa has already counted this login, the first one
    // since a reset starts a new grace period.
    $this->policy->recordLogin($account);
    if ($this->policy->isGraceExpired($account)) {
      $this->refuse($account, 'grace period over');
    }
  }

  /**
   * Whether the current route is served by a tfa controller.
   *
   * The one-time login link (user.reset.login, drush uli) is taken over by
   * tfa, which asks for the code before it logs in.
   */
  protected function isTfaController(): bool {
    $controller = $this->routeMatch->getRouteObject()?->getDefault('_controller');
    return is_string($controller) && str_starts_with(ltrim($controller, '\\'), 'Drupal\\tfa\\');
  }

  /**
   * Logs out the account that has just logged in.
   */
  protected function refuse(UserInterface $account, string $reason): void {
    $this->logger->warning('Login of @name refused: two-factor authentication is required and the login did not go through it (@reason).', [
      '@name' => $account->getAccountName(),
      '@reason' => $reason,
    ]);
    $this->refused = TRUE;
    user_logout();
  }

  /**
   * Starts each main request with a clean state.
   */
  public function onRequest(RequestEvent $event): void {
    if ($event->isMainRequest()) {
      $this->tfaLogin = FALSE;
      $this->refused = FALSE;
    }
  }

  /**
   * Replaces the response of a request whose login was refused.
   */
  public function onResponse(ResponseEvent $event): void {
    if (!$this->refused || !$event->isMainRequest()) {
      return;
    }
    $message = $this->policy->keyProblem()
      ? $this->t('Two-factor authentication is not available: its encryption key is missing. Administration accounts cannot log in until the technical team restores it.')
      : $this->t('This account requires two-factor authentication. Log in with the form below.');
    if ($event->getRequest()->getRequestFormat() !== 'html') {
      $event->setResponse(new JsonResponse(['message' => (string) $message], 403));
      return;
    }
    $this->messenger->addError($message);
    $event->setResponse(new RedirectResponse(Url::fromRoute('tfa.login')->toString()));
  }

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    // Before the response is cached or the session saved.
    return [
      KernelEvents::REQUEST => ['onRequest', 1000],
      KernelEvents::RESPONSE => ['onResponse', 100],
    ];
  }

}

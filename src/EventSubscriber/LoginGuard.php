<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\EventSubscriber;

use Drupal\Core\Authentication\AuthenticationCollectorInterface;
use Drupal\Core\Datetime\DateFormatterInterface;
use Drupal\Core\Messenger\MessengerInterface;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\Core\Url;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\Enrolment;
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
 * its one-time login controller. Any other login (the core form on another
 * route, login token links, SSO, Face ID...) is closed at once.
 *
 * Some authentication providers open a session without
 * user_login_finalize(): Persistent Login ("remember me") restores the
 * session from its cookie. Such a session of a 2FA account is closed the
 * same way: the code form of tfa has no "remember me", so a token held by a
 * 2FA account was not created by a login through tfa (grace, account that
 * got its role later, token left from before).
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

  /**
   * Whether the login comes from a valid recovery link.
   */
  protected bool $recoveryLogin = FALSE;

  /**
   * Reason of the refusal, for the message.
   */
  protected string $reason = '';

  /**
   * Authentication provider that restores a session from its own cookie.
   */
  public const RESTORING_PROVIDERS = ['persistent_login'];

  /**
   * Provider that authenticates the current request, when it restores one.
   */
  protected ?string $restoringProvider = NULL;

  public function __construct(
    protected TwoFactorPolicy $policy,
    protected Enrolment $enrolment,
    protected DateFormatterInterface $dateFormatter,
    protected RouteMatchInterface $routeMatch,
    protected MessengerInterface $messenger,
    protected LoggerInterface $logger,
    protected AuthenticationCollectorInterface $authCollector,
    protected AccountInterface $currentUser,
  ) {}

  /**
   * Marks the current login as made by the tfa forms.
   */
  public function markTfaLogin(): void {
    $this->tfaLogin = TRUE;
  }

  /**
   * Marks the current login as made by a valid recovery link.
   */
  public function markRecoveryLogin(): void {
    $this->recoveryLogin = TRUE;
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
    if ($this->recoveryLogin) {
      return;
    }
    if (!$this->tfaLogin && !$this->isTfaController() && !in_array($route_name, TwoFactorSettings::trustedLoginRoutes(), TRUE)) {
      $this->refuse($account, (string) $route_name);
      return;
    }
    if ($this->enrolment->isActive($account->id())) {
      $this->enrolment->recordEnrolment($account);
      $this->showHistory($account);
      return;
    }
    $refusal = $this->enrolment->loginRefusal($account);
    if ($refusal) {
      $this->refuse($account, $refusal);
      return;
    }
    $this->enrolment->recordGraceLogin($account);
  }

  /**
   * Shows the owner the date of the enrolment and of the last recovery.
   */
  protected function showHistory(UserInterface $account): void {
    $history = $this->enrolment->history($account->id());
    if ($history['enrolled']) {
      $this->messenger->addStatus($this->t('Two-factor authentication set up on @date.', ['@date' => $this->dateFormatter->format($history['enrolled'], 'medium')]));
    }
    if ($history['recovery']) {
      $this->messenger->addStatus($this->t('Last recovery link used on @date. If it was not you, contact @contact.', [
        '@date' => $this->dateFormatter->format($history['recovery'], 'medium'),
        '@contact' => TwoFactorSettings::supportContact() ?? $this->t('the administrator of the site'),
      ]));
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
  protected function refuse(AccountInterface $account, string $reason): void {
    $this->logger->warning('Login of @name refused: two-factor authentication is required and the login did not go through it (@reason).', [
      '@name' => $account->getAccountName(),
      '@reason' => $reason,
    ]);
    $this->refused = TRUE;
    $this->reason = $reason;
    user_logout();
  }

  /**
   * Starts each main request with a clean state.
   */
  public function onRequest(RequestEvent $event): void {
    if ($event->isMainRequest()) {
      $this->tfaLogin = FALSE;
      $this->recoveryLogin = FALSE;
      $this->refused = FALSE;
      $this->reason = '';
      $this->restoringProvider = NULL;
    }
  }

  /**
   * Notes whether a provider will restore a session, before authentication.
   *
   * Same rule as the authentication manager: the first provider that
   * applies. Checked before: once the session is restored, Persistent Login
   * no longer applies.
   */
  public function onBeforeAuthentication(RequestEvent $event): void {
    if (!$event->isMainRequest()) {
      return;
    }
    foreach ($this->authCollector->getSortedProviders() as $provider_id => $provider) {
      if ($provider->applies($event->getRequest())) {
        $this->restoringProvider = in_array($provider_id, self::RESTORING_PROVIDERS, TRUE) ? (string) $provider_id : NULL;
        return;
      }
    }
  }

  /**
   * Closes a session of a 2FA account restored by such a provider.
   */
  public function onAuthenticated(RequestEvent $event): void {
    if ($this->restoringProvider === NULL || !$event->isMainRequest()) {
      return;
    }
    if (!$this->policy->isRequired($this->currentUser)) {
      return;
    }
    $this->refuse($this->currentUser, $this->restoringProvider);
    // The provider wrote the account into a session not started yet (no
    // session cookie came with the request): user_logout() cannot end it,
    // and it would be saved with the account at the end of the request.
    $request = $event->getRequest();
    if ($request->hasSession()) {
      $request->getSession()->clear();
    }
  }

  /**
   * Replaces the response of a request whose login was refused.
   */
  public function onResponse(ResponseEvent $event): void {
    if (!$this->refused || !$event->isMainRequest()) {
      return;
    }
    $message = $this->refusalMessage($this->policy->keyProblem() ? 'key' : $this->reason);
    if ($event->getRequest()->getRequestFormat() !== 'html') {
      $event->setResponse(new JsonResponse(['message' => (string) $message], 403));
      return;
    }
    $this->messenger->addError($message);
    $event->setResponse(new RedirectResponse(Url::fromRoute('tfa.login')->toString()));
  }

  /**
   * Message shown for a refusal reason.
   */
  public function refusalMessage(string $reason): TranslatableMarkup {
    return match ($reason) {
      'key' => $this->t('Two-factor authentication is not available: its encryption key is missing. Administration accounts cannot log in until the technical team restores it.'),
      Enrolment::REFUSED_RESET => $this->t('Your two-factor authentication was reset. Ask an administrator for a recovery link to set it up again.'),
      Enrolment::REFUSED_LOGINS, Enrolment::REFUSED_EXPIRED => $this->t('The time allowed to set up two-factor authentication is over. Ask an administrator for a recovery link.'),
      default => $this->t('This account requires two-factor authentication. Log in with the form below.'),
    };
  }

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    // Around the authentication (AuthenticationSubscriber, 300). Response:
    // before the response is cached or the session saved.
    return [
      KernelEvents::REQUEST => [
        ['onRequest', 1000],
        ['onBeforeAuthentication', 301],
        ['onAuthenticated', 299],
      ],
      KernelEvents::RESPONSE => ['onResponse', 100],
    ];
  }

}

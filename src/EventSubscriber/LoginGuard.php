<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\EventSubscriber;

use Drupal\Core\Datetime\DateFormatterInterface;
use Drupal\Core\Extension\ModuleHandlerInterface;
use Drupal\Core\Messenger\MessengerInterface;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\Session\AccountProxyInterface;
use Drupal\Core\Session\AnonymousUserSession;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\Core\Url;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\Enrolment;
use Drupal\void_admin_2fa\TwoFactorPolicy;
use Drupal\void_admin_2fa\TwoFactorSettings;
use Drupal\void_admin_2fa\VerifiedSession;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Logins and sessions of 2FA accounts.
 *
 * Every login calls user_login_finalize() then hook_user_login(). A login of
 * a 2FA account is kept only when it went through tfa: its login form (grace
 * of the first enrolment), its code form (marked by submit handlers,
 * whatever the route that shows them), its one-time login controller, or a
 * recovery link. The session is then marked (VerifiedSession). Any other
 * login (the core form on another route, login token links, SSO...) is
 * closed at once.
 *
 * On every request, a session of a 2FA account without a valid mark is
 * closed: sessions restored without user_login_finalize() (Persistent Login),
 * opened before the account became subject or before this version, or
 * opened with the password alone or a recovery link once the account has an
 * application set up elsewhere.
 *
 * Closing a session also clears its data: a session started during the
 * request (no session cookie came with it) cannot be destroyed, and would be
 * saved with the account at the end of the request.
 */
class LoginGuard implements EventSubscriberInterface {

  use StringTranslationTrait;

  /**
   * Whether the tfa login form or code form is being submitted.
   */
  protected bool $tfaLogin = FALSE;

  /**
   * Whether the code form of tfa is being submitted.
   */
  protected bool $codeLogin = FALSE;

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

  public function __construct(
    protected TwoFactorPolicy $policy,
    protected Enrolment $enrolment,
    protected DateFormatterInterface $dateFormatter,
    protected RouteMatchInterface $routeMatch,
    protected MessengerInterface $messenger,
    protected LoggerInterface $logger,
    protected AccountProxyInterface $currentUser,
    protected VerifiedSession $verifiedSession,
    protected RequestStack $requestStack,
    protected ModuleHandlerInterface $moduleHandler,
  ) {}

  /**
   * Marks the current login as made by the tfa forms.
   */
  public function markTfaLogin(): void {
    $this->tfaLogin = TRUE;
  }

  /**
   * Marks the current login as made by the code form of tfa.
   */
  public function markCodeLogin(): void {
    $this->tfaLogin = TRUE;
    $this->codeLogin = TRUE;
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
    // Drush and cron: command line, nobody at a browser.
    if ($route_name === NULL && PHP_SAPI === 'cli') {
      return;
    }
    if ($this->policy->keyProblem()) {
      $this->refuse($account, 'key');
      return;
    }
    if ($this->recoveryLogin) {
      $this->verifiedSession->grant($account, VerifiedSession::ENROLMENT);
      return;
    }
    $trusted = in_array($route_name, TwoFactorSettings::trustedLoginRoutes(), TRUE);
    if (!$this->tfaLogin && !$this->isTfaController() && !$trusted) {
      $this->refuse($account, (string) $route_name);
      return;
    }
    if ($this->enrolment->isActive($account->id())) {
      $this->acceptActive($account, $trusted);
      return;
    }
    $refusal = $this->enrolment->loginRefusal($account);
    if ($refusal) {
      $this->refuse($account, $refusal);
      return;
    }
    $this->enrolment->recordGraceLogin($account);
    $this->verifiedSession->grant($account, VerifiedSession::GRACE);
  }

  /**
   * Login of an account with an active second factor: only with its code.
   */
  protected function acceptActive(UserInterface $account, bool $trusted): void {
    if (!$this->codeLogin && !$trusted) {
      $this->refuse($account, 'no code');
      return;
    }
    $this->enrolment->recordEnrolment($account);
    $this->verifiedSession->grant($account, VerifiedSession::CODE);
    $this->showHistory($account);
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
   * Closes the session of the account and notes the refusal.
   */
  protected function refuse(AccountInterface $account, string $reason): void {
    $this->logger->warning('Login of @name refused: two-factor authentication is required and the login did not go through it (@reason).', [
      '@name' => $account->getAccountName(),
      '@reason' => $reason,
    ]);
    $this->refused = TRUE;
    $this->reason = $reason;
    $this->closeSession();
  }

  /**
   * Logs out the current account and clears the session data.
   *
   * A started session is destroyed by user_logout(); a session started
   * during this request cannot be destroyed by PHP: the account is removed
   * from its data.
   */
  protected function closeSession(): void {
    $request = $this->requestStack->getCurrentRequest();
    $session = $request && $request->hasSession() ? $request->getSession() : NULL;
    if ($session && $session->isStarted()) {
      user_logout();
    }
    elseif ($this->currentUser->isAuthenticated()) {
      $this->logger->info('Session closed for @name.', ['@name' => $this->currentUser->getAccountName()]);
      $this->moduleHandler->invokeAll('user_logout', [$this->currentUser]);
      $this->currentUser->setAccount(new AnonymousUserSession());
    }
    $session?->clear();
  }

  /**
   * Starts each main request with a clean state.
   */
  public function onRequest(RequestEvent $event): void {
    if ($event->isMainRequest()) {
      $this->tfaLogin = FALSE;
      $this->codeLogin = FALSE;
      $this->recoveryLogin = FALSE;
      $this->refused = FALSE;
      $this->reason = '';
    }
  }

  /**
   * Closes a session of a 2FA account that is not verified.
   */
  public function onAuthenticated(RequestEvent $event): void {
    if (!$event->isMainRequest() || !$this->verifiedSession->isSessionAccount($this->currentUser) || !$this->policy->isRequired($this->currentUser)) {
      return;
    }
    if ($this->verifiedSession->state($this->currentUser) === VerifiedSession::NOT_VERIFIED) {
      $this->refuse($this->currentUser, 'session not verified');
    }
  }

  /**
   * Replaces the response of a request whose login was refused.
   *
   * The session is cleared again: a controller may have written to it after
   * the refusal (tfa stores a password reset token after the login).
   */
  public function onResponse(ResponseEvent $event): void {
    if (!$this->refused || !$event->isMainRequest()) {
      return;
    }
    $request = $event->getRequest();
    if ($request->hasSession()) {
      $request->getSession()->clear();
    }
    $message = $this->refusalMessage($this->policy->keyProblem() ? 'key' : $this->reason);
    if ($request->getRequestFormat() !== 'html') {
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
    // Just after the authentication (AuthenticationSubscriber, 300).
    // Response: before the response is cached or the session saved.
    return [
      KernelEvents::REQUEST => [
        ['onRequest', 1000],
        ['onAuthenticated', 299],
      ],
      KernelEvents::RESPONSE => ['onResponse', 100],
    ];
  }

}

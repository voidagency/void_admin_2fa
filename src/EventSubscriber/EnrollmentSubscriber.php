<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\EventSubscriber;

use Drupal\Core\Messenger\MessengerInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\Url;
use Drupal\void_admin_2fa\TwoFactorPolicy;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Sends a 2FA account without TOTP application to the enrolment page.
 *
 * Tfa only counts logins without a second factor (validation_skip); here the
 * session opened by such a login can do nothing but enrol, log out or read
 * the help page.
 */
class EnrollmentSubscriber implements EventSubscriberInterface {

  use StringTranslationTrait;

  /**
   * Routes left open to an account that has not enrolled yet.
   */
  public const ALLOWED_ROUTES = [
    'user.logout',
    'user.logout.confirm',
    'void_admin_2fa.help',
    'system.css_asset',
    'system.js_asset',
    'system.403',
    'system.404',
    'system.4xx',
    'system.401',
    'system.timezone',
    'image.style_public',
    'image.style_private',
  ];

  public function __construct(
    protected TwoFactorPolicy $policy,
    protected AccountInterface $currentUser,
    protected MessengerInterface $messenger,
  ) {}

  /**
   * Redirects the request of an account that must enrol.
   */
  public function onRequest(RequestEvent $event): void {
    if (!$event->isMainRequest() || $this->currentUser->isAnonymous()) {
      return;
    }
    $request = $event->getRequest();
    $route_name = (string) $request->attributes->get('_route');
    if ($route_name === '' || $this->isAllowed($route_name, $request)) {
      return;
    }
    $uid = (int) $this->currentUser->id();
    if (!$this->policy->isRequired($this->currentUser) || $this->policy->isEnrolled($uid)) {
      return;
    }
    $message = $this->t('Your account requires two-factor authentication. Set up an authenticator application to continue.');
    if ($request->getRequestFormat() !== 'html' || $request->isXmlHttpRequest()) {
      throw new AccessDeniedHttpException((string) $message);
    }
    $this->messenger->addWarning($message);
    $url = Url::fromRoute('tfa.overview', ['user' => $uid])->toString();
    $event->setResponse(new RedirectResponse($url));
  }

  /**
   * Whether the route stays open before enrolment.
   */
  protected function isAllowed(string $route_name, Request $request): bool {
    if (str_starts_with($route_name, 'tfa.')) {
      // Disabling is no enrolment step.
      return $route_name !== 'tfa.disable';
    }
    if (in_array($route_name, self::ALLOWED_ROUTES, TRUE)) {
      return TRUE;
    }
    // After a one-time login link, tfa sends the account to its edit form to
    // choose a password: the TOTP setup asks for the current password.
    if ($route_name === 'entity.user.edit_form' && $request->query->has('pass-reset-token')) {
      $user = $request->attributes->get('user');
      return $user && (int) (is_object($user) ? $user->id() : $user) === (int) $this->currentUser->id();
    }
    return FALSE;
  }

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    // After routing and its access check (32), after ApiAccessSubscriber
    // (30): an API key request of a 2FA account is refused, not redirected.
    return [KernelEvents::REQUEST => ['onRequest', 29]];
  }

}

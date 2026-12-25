<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\EventSubscriber;

use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Link;
use Drupal\Core\Messenger\MessengerInterface;
use Drupal\Core\Render\MainContent\MainContentRendererInterface;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\Url;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\Enrolment;
use Drupal\void_admin_2fa\Form\TfaFormCallbacks;
use Drupal\void_admin_2fa\SensitiveRoutes;
use Drupal\void_admin_2fa\TwoFactorPolicy;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Limits a 2FA account whose second factor is not active.
 *
 * - First enrolment, grace running: everyday work stays open, sensitive
 *   routes (SensitiveRoutes) answer 403, with a page that says why and links
 *   to the setup.
 * - Grace over, session of a recovery link, or account reset after an
 *   enrolment: enrolment only (plus help and logout); other pages redirect
 *   to the enrolment page.
 */
class EnrollmentSubscriber implements EventSubscriberInterface {

  use StringTranslationTrait;

  /**
   * Routes always open to an account without active second factor.
   */
  public const ALLOWED_ROUTES = [
    'user.logout',
    'user.logout.confirm',
    'void_admin_2fa.help',
    'void_admin_2fa.recovery',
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
    protected Enrolment $enrolment,
    protected SensitiveRoutes $sensitiveRoutes,
    protected AccountInterface $currentUser,
    protected EntityTypeManagerInterface $entityTypeManager,
    protected MessengerInterface $messenger,
    protected MainContentRendererInterface $htmlRenderer,
    protected RouteMatchInterface $routeMatch,
  ) {}

  /**
   * Checks the request of an account without active second factor.
   */
  public function onRequest(RequestEvent $event): void {
    if (!$event->isMainRequest() || $this->currentUser->isAnonymous()) {
      return;
    }
    $request = $event->getRequest();
    $route_name = (string) $request->attributes->get('_route');
    $uid = (int) $this->currentUser->id();
    if ($route_name === '' || $this->isAllowed($route_name, $request) || !$this->policy->isRequired($this->currentUser)) {
      return;
    }
    $account = $this->entityTypeManager->getStorage('user')->load($uid);
    if ($this->enrolment->isActive($uid)) {
      if ($account instanceof UserInterface) {
        $this->enrolment->recordEnrolment($account);
      }
      return;
    }
    if ($account instanceof UserInterface) {
      $this->enrolment->detectReset($account);
    }
    if ($this->isEnrolmentOnly($uid)) {
      $this->sendToEnrolment($event, $uid);
      return;
    }
    $route = $request->attributes->get('_route_object');
    if ($route && $this->sensitiveRoutes->isSensitive($route_name, $route)) {
      $this->refuseSensitive($event, $uid);
    }
  }

  /**
   * Refuses a sensitive route: 403 page that says why (plain 403 otherwise).
   *
   * The reason is in the page itself, not in a status message: a theme
   * without a messages region would show a bare 403.
   */
  protected function refuseSensitive(RequestEvent $event, int $uid): void {
    $request = $event->getRequest();
    if ($request->getRequestFormat() !== 'html' || $request->isXmlHttpRequest()) {
      throw new AccessDeniedHttpException('Two-factor authentication not active yet.');
    }
    $build = [
      '#title' => $this->t('Two-factor authentication required'),
      'reason' => [
        '#markup' => '<p>' . $this->t('Your role requires two-factor authentication. This page stays closed until you set it up.') . '</p>',
      ],
      'setup' => [
        '#type' => 'container',
        'link' => Link::fromTextAndUrl(
          $this->t('Set up two-factor authentication'),
          Url::fromRoute('tfa.overview', ['user' => $uid]),
        )->toRenderable(),
      ],
      'help' => TfaFormCallbacks::helpLink(),
      '#cache' => ['max-age' => 0],
    ];
    $response = $this->htmlRenderer->renderResponse($build, $request, $this->routeMatch);
    $response->setStatusCode(403);
    $event->setResponse($response);
  }

  /**
   * Whether the session may only enrol.
   */
  protected function isEnrolmentOnly(int $uid): bool {
    return $this->enrolment->hasEnrolledBefore($uid)
      || $this->enrolment->isRecoverySession($uid)
      || $this->enrolment->isGraceExpired($uid);
  }

  /**
   * Redirects to the enrolment page (403 for JSON and AJAX).
   */
  protected function sendToEnrolment(RequestEvent $event, int $uid): void {
    $message = $this->t('Your account requires two-factor authentication. Set up an authenticator application to continue.');
    $request = $event->getRequest();
    if ($request->getRequestFormat() !== 'html' || $request->isXmlHttpRequest()) {
      throw new AccessDeniedHttpException('Two-factor authentication required.');
    }
    $this->messenger->addWarning($message);
    $event->setResponse(new RedirectResponse(Url::fromRoute('tfa.overview', ['user' => $uid])->toString()));
  }

  /**
   * Whether the route stays open before an active second factor.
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

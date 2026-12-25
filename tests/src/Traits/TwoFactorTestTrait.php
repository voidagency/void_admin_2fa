<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Traits;

use Drupal\Component\Serialization\Json;
use Drupal\Core\Config\ImmutableConfig;
use Drupal\Core\Form\FormState;
use Drupal\Core\Logger\RfcLoggerTrait;
use Drupal\Core\Session\AnonymousUserSession;
use Drupal\tfa\Commands\TfaTokenManagement;
use Drupal\tfa\Form\EntryForm;
use Drupal\user\Entity\Role;
use Drupal\user\OneTimeAuthentication;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\TwoFactorSettings;
use Drupal\void_admin_2fa_test\TestTime;
use Drush\Drush;
use Otp\GoogleAuthenticator;
use Otp\Otp;
use ParagonIE\ConstantTime\Encoding;
use Psr\Log\LoggerInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\SessionInterface;

/**
 * Accounts, key and HTTP helpers of the void_admin_2fa tests.
 */
trait TwoFactorTestTrait {

  /**
   * Password of every test account.
   */
  protected string $password = 'Pa55-word-for-tests';

  /**
   * Back-office account (role administrator).
   */
  protected UserInterface $admin;

  /**
   * Front account without role.
   */
  protected UserInterface $front;

  /**
   * Service account listed in exempt_accounts, without back-office access.
   */
  protected UserInterface $technical;

  /**
   * Sets a random 256-bit key in the environment variable.
   */
  protected static function setRandomKey(): void {
    putenv(TwoFactorSettings::ENV_VARIABLE . '=' . base64_encode(random_bytes(32)));
  }

  /**
   * Removes the key from the environment.
   */
  protected function removeKey(): void {
    putenv(TwoFactorSettings::ENV_VARIABLE);
    unset($_ENV[TwoFactorSettings::ENV_VARIABLE]);
    $this->container->get('void_admin_2fa.policy')->resetKeyStatus();
    $this->container->get('entity.memory_cache')->deleteAll();
  }

  /**
   * Creates the roles and the three accounts.
   */
  protected function createAccounts(): void {
    foreach (['administrator', 'webmaster', 'api_client', 'editor_front'] as $rid) {
      if (!Role::load($rid)) {
        Role::create(['id' => $rid, 'label' => $rid])->save();
      }
    }
    // User 1 bypasses access checks: created and left aside.
    $this->createAccount('root', []);
    $this->admin = $this->createAccount('admin', ['administrator']);
    $this->front = $this->createAccount('front', ['editor_front']);
    $this->technical = $this->createAccount('technical', ['api_client']);
  }

  /**
   * Creates an active account with the test password.
   */
  protected function createAccount(string $name, array $roles): UserInterface {
    $storage = $this->container->get('entity_type.manager')->getStorage('user');
    $account = $storage->create([
      'name' => $name,
      'mail' => $name . '@example.com',
      'pass' => $this->password,
      'status' => 1,
      'roles' => $roles,
    ]);
    $account->save();
    return $account;
  }

  /**
   * Enrols the account with a known TOTP seed, as the tfa setup does.
   *
   * @return string
   *   The base32 seed.
   */
  protected function enrol(UserInterface $account): string {
    $seed = (new GoogleAuthenticator())->generateRandom();
    /** @var \Drupal\tfa\Plugin\TfaValidation\TfaTotpValidation $plugin */
    $plugin = $this->container->get('plugin.manager.tfa.validation')->createInstance('tfa_totp', ['uid' => $account->id()]);
    $plugin->storeSeed($seed);
    $this->container->get('user.data')->set('tfa', $account->id(), 'tfa_user_settings', [
      'saved' => time(),
      'status' => 1,
      'data' => ['plugins' => ['tfa_totp' => 'tfa_totp'], 'sms' => FALSE],
      'validation_skipped' => 0,
    ]);
    return $seed;
  }

  /**
   * Current TOTP code of a seed.
   */
  protected function totp(string $seed): string {
    // At the time of the test clock: tfa checks the code with it.
    return (new Otp())->totp(Encoding::base32DecodeUpper($seed), (int) floor($this->now() / 30));
  }

  /**
   * Cookies kept between requests, as a browser does.
   *
   * @var string[]
   */
  protected array $cookies = [];

  /**
   * Sends a request through the HTTP kernel, with the kept cookies.
   *
   * $session: the session of the request, to read it afterwards (by default
   * the kernel gives each request a new in-memory session).
   */
  protected function request(string $method, string $uri, array $parameters = [], array $headers = [], ?string $content = NULL, ?SessionInterface $session = NULL): Response {
    // Each PHP-FPM request starts without form errors; the test process
    // keeps the static flag of the previous request.
    (new \ReflectionProperty(FormState::class, 'anyErrors'))->setValue(NULL, FALSE);
    // Same for the theme negotiated by the previous request.
    $this->container->get('theme.manager')->resetActiveTheme();
    $request = Request::create($uri, $method, $parameters, $this->cookies, [], [], $content);
    foreach ($headers as $name => $value) {
      $request->headers->set($name, $value);
    }
    if ($session) {
      $request->setSession($session);
    }
    $response = $this->container->get('http_kernel')->handle($request);
    $this->container->get('http_kernel')->terminate($request, $response);
    foreach ($response->headers->getCookies() as $cookie) {
      if ($cookie->isCleared()) {
        unset($this->cookies[$cookie->getName()]);
      }
      else {
        $this->cookies[$cookie->getName()] = (string) $cookie->getValue();
      }
    }
    return $response;
  }

  /**
   * Sends a JSON POST.
   */
  protected function postJson(string $uri, array $data): Response {
    return $this->request('POST', $uri, [], ['Content-Type' => 'application/json'], Json::encode($data));
  }

  /**
   * Current account ID.
   */
  protected function currentUid(): int {
    return (int) $this->container->get('current_user')->id();
  }

  /**
   * Moves the test clock (TestTime) to an offset from now, in seconds.
   */
  protected function setClock(int $offset): void {
    $this->container->get('state')->set(TestTime::STATE, $offset);
  }

  /**
   * Current time of the test clock.
   */
  protected function now(): int {
    return $this->container->get('datetime.time')->getRequestTime();
  }

  /**
   * Submits a login form.
   */
  protected function submitLogin(string $path, string $name): Response {
    return $this->request('POST', $path, [
      'name' => $name,
      'pass' => $this->password,
      'form_id' => 'user_login_form',
      'op' => 'Log in',
    ]);
  }

  /**
   * Submits the tfa code form of an account on its route.
   *
   * In-process: sessions are not saved in CLI, so the HTTP kernel loses the
   * tfa context between the password and the code. The route is the real
   * one (the guard checks it), the code check is tfa's. $plugin chooses
   * another validation plugin of the account, as the links of the form do
   * (?plugin=tfa_recovery_code).
   */
  protected function submitEntryForm(UserInterface $account, string $code, string $plugin = ''): void {
    $uid = (int) $account->id();
    $request = Request::create('/tfa/' . $uid . '/hash' . ($plugin ? '?plugin=' . $plugin : ''), 'POST');
    $request->setSession($this->container->get('session'));
    $request->attributes->add($this->container->get('router.no_access_checks')->matchRequest($request));
    $this->container->get('request_stack')->push($request);
    $form_state = (new FormState())->setValues(['code' => $code]);
    $form_state->addBuildInfo('args', [$uid, 'hash']);
    (new \ReflectionProperty(FormState::class, 'anyErrors'))->setValue(NULL, FALSE);
    $this->container->get('form_builder')->submitForm(EntryForm::class, $form_state);
    $this->container->get('request_stack')->pop();
  }

  /**
   * Logs in an enrolled account: password, then its TOTP code.
   */
  protected function loginWithCode(UserInterface $account, string $seed): void {
    $this->submitLogin('/user/login', $account->getAccountName());
    $this->submitEntryForm($account, $this->totp($seed));
  }

  /**
   * Path of user.reset.login for the account (drush uli, reset mail).
   */
  protected function oneTimeLoginPath(UserInterface $account): string {
    // Fresh copy: the hash covers the last login time.
    $storage = $this->container->get('entity_type.manager')->getStorage('user');
    $storage->resetCache([$account->id()]);
    $account = $storage->load($account->id());
    $timestamp = $this->now();
    $hash = $this->container->has(OneTimeAuthentication::class)
      ? $this->container->get(OneTimeAuthentication::class)->generateHmac($account, $timestamp)
      : user_pass_rehash($account, $timestamp);
    return '/user/reset/' . $account->id() . "/$timestamp/$hash/login";
  }

  /**
   * Ends the session of the current account.
   */
  protected function logout(): void {
    $this->container->get('current_user')->setAccount(new AnonymousUserSession());
  }

  /**
   * Resets the second factor with the tfa Drush service (drush tfa:reset-user).
   */
  protected function tfaResetByDrush(UserInterface $account): void {
    if (!function_exists('dt')) {
      // dt() of Drush, used by the tfa service.
      require_once dirname((new \ReflectionClass(Drush::class))->getFileName(), 2) . '/includes/output.inc';
    }
    $io = $this->createMock(SymfonyStyle::class);
    $io->method('confirm')->willReturn(TRUE);
    $service = new TfaTokenManagement(
      $this->container->get('plugin.manager.mail'),
      $this->container->get('user.data'),
      $this->container->get('entity_type.manager'),
      $this->container->get('logger.channel.tfa'),
    );
    $service->resetUserTfaData(['name' => $account->getAccountName(), 'uid' => NULL, 'mail' => NULL], $io);
  }

  /**
   * Collects the messages logged from now on.
   */
  protected function captureLogs(): object {
    $logger = new class() implements LoggerInterface {
      use RfcLoggerTrait;

      /**
       * Messages logged, placeholders replaced.
       *
       * @var string[]
       */
      public array $messages = [];

      /**
       * {@inheritdoc}
       */
      public function log($level, string|\Stringable $message, array $context = []): void {
        $placeholders = [];
        foreach ($context as $key => $value) {
          if (is_scalar($value) && in_array($key[0] ?? '', ['@', '%', ':'], TRUE)) {
            $placeholders[$key] = $value;
          }
        }
        $this->messages[] = strtr((string) $message, $placeholders);
      }

      /**
       * Messages matching a regular expression.
       */
      public function grep(string $pattern): array {
        return array_values(preg_grep($pattern, $this->messages));
      }

    };
    $this->container->get('logger.factory')->addLogger($logger);
    return $logger;
  }

  /**
   * The tfa settings as tfa reads them (overrides applied, cache reset).
   */
  protected function effectiveTfaSettings(): ImmutableConfig {
    $factory = $this->container->get('config.factory');
    $factory->reset('tfa.settings');
    return $factory->get('tfa.settings');
  }

}

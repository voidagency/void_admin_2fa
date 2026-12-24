<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Traits;

use Drupal\Component\Serialization\Json;
use Drupal\Core\Form\FormState;
use Drupal\user\Entity\Role;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\TwoFactorSettings;
use Otp\GoogleAuthenticator;
use Otp\Otp;
use ParagonIE\ConstantTime\Encoding;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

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
    return (new Otp())->totp(Encoding::base32DecodeUpper($seed));
  }

  /**
   * Cookies kept between requests, as a browser does.
   *
   * @var string[]
   */
  protected array $cookies = [];

  /**
   * Sends a request through the HTTP kernel, with the kept cookies.
   */
  protected function request(string $method, string $uri, array $parameters = [], array $headers = [], ?string $content = NULL): Response {
    // Each PHP-FPM request starts without form errors; the test process
    // keeps the static flag of the previous request.
    (new \ReflectionProperty(FormState::class, 'anyErrors'))->setValue(NULL, FALSE);
    // Same for the theme negotiated by the previous request.
    $this->container->get('theme.manager')->resetActiveTheme();
    $request = Request::create($uri, $method, $parameters, $this->cookies, [], [], $content);
    foreach ($headers as $name => $value) {
      $request->headers->set($name, $value);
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

}

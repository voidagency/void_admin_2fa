<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\Component\Serialization\Json;
use Drupal\Tests\simple_oauth\Functional\SimpleOauthTestTrait;
use Drupal\consumers\Entity\Consumer;
use Drupal\simple_oauth\Entity\Oauth2Scope;
use Drupal\simple_oauth\Oauth2ScopeInterface;
use Drupal\user\OneTimeAuthentication;
use Drupal\vactory_api_key_auth\Entity\ApiKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;

/**
 * No OAuth token without second factor for a 2FA account.
 *
 * Real routes: /oauth/token (password and apikey grants of the profile),
 * /oauth/one-time-token (controller of vactory_decoupled, routed by the test
 * module), and a route that accepts the API key header.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class OAuthTokenTest extends TwoFactorKernelTestBase {

  use SimpleOauthTestTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system',
    'user',
    'serialization',
    'file',
    'image',
    'options',
    'consumers',
    'simple_oauth',
    'simple_oauth_password_grant',
    'vactory_api_key_auth',
    'vactory_oauth_apikey',
    'key',
    'encrypt',
    'real_aes',
    'tfa',
  ];

  /**
   * {@inheritdoc}
   */
  protected ?string $installProfileName = 'vactory_starter_kit';

  /**
   * Client secret of the test consumer.
   */
  protected string $clientSecret = 'client-secret-for-tests';

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->setSetting('simple_oauth.key_permissions_check', FALSE);
    $this->installEntitySchema('file');
    $this->installEntitySchema('consumer');
    $this->installEntitySchema('oauth2_token');
    $this->installConfig(['simple_oauth', 'simple_oauth_password_grant']);

    // A real directory: the one-time token controller calls realpath(). The
    // keys are the public test keys of simple_oauth, overwritten each run.
    $directory = sys_get_temp_dir() . '/void_admin_2fa_test_keys';
    if (!is_dir($directory)) {
      mkdir($directory, 0700);
    }
    file_put_contents($directory . '/public.key', $this->publicKey);
    file_put_contents($directory . '/private.key', $this->privateKey);
    chmod($directory . '/public.key', 0600);
    chmod($directory . '/private.key', 0600);
    $this->config('simple_oauth.settings')
      ->set('public_key', $directory . '/public.key')
      ->set('private_key', $directory . '/private.key')
      ->save();

    $grants = ['password', 'apikey', 'refresh_token'];
    $scope = Oauth2Scope::create([
      'name' => 'authenticated',
      'description' => 'Authenticated',
      // No "apikey" here: the profile ships no scope schema for that grant.
      'grant_types' => array_fill_keys(['password', 'refresh_token'], [
        'status' => TRUE,
        'description' => 'Authenticated',
      ]),
      'umbrella' => FALSE,
      'granularity_id' => Oauth2ScopeInterface::GRANULARITY_ROLE,
      'granularity_configuration' => ['role' => 'authenticated'],
    ]);
    $scope->save();
    Consumer::create([
      'client_id' => 'front',
      'label' => 'Front',
      'is_default' => TRUE,
      'grant_types' => $grants,
      'scopes' => [$scope->id()],
      'secret' => $this->clientSecret,
      'confidential' => TRUE,
    ])->save();
  }

  /**
   * Password grant: refused to a 2FA account, given to a front account.
   */
  public function testPasswordGrant(): void {
    $response = $this->token(['grant_type' => 'password', 'username' => 'admin', 'password' => $this->password]);
    $this->assertSame(403, $response->getStatusCode(), (string) $response->getContent());
    $this->assertSame('access_denied', Json::decode((string) $response->getContent())['error']);

    // A wrong password still gets the usual answer.
    $response = $this->token(['grant_type' => 'password', 'username' => 'admin', 'password' => 'wrong']);
    $this->assertSame(400, $response->getStatusCode());
    $this->assertSame('invalid_grant', Json::decode((string) $response->getContent())['error']);

    // Characterization: front account and exempt technical account.
    $response = $this->token(['grant_type' => 'password', 'username' => 'front', 'password' => $this->password]);
    $this->assertSame(200, $response->getStatusCode(), (string) $response->getContent());
    $this->assertNotEmpty(Json::decode((string) $response->getContent())['access_token']);
    $response = $this->token(['grant_type' => 'password', 'username' => 'technical', 'password' => $this->password]);
    $this->assertSame(200, $response->getStatusCode(), (string) $response->getContent());
  }

  /**
   * API key grant: refused to a 2FA account, given to an exempt account.
   *
   * Fm6ss-site: the live edit uses the key of a technical account.
   */
  public function testApikeyGrant(): void {
    $admin_key = $this->createApiKey('admin_key', (int) $this->admin->id());
    $technical_key = $this->createApiKey('technical_key', (int) $this->technical->id());

    $response = $this->token(['grant_type' => 'apikey', 'apikey' => $admin_key]);
    $this->assertSame(403, $response->getStatusCode(), (string) $response->getContent());
    $this->assertSame('access_denied', Json::decode((string) $response->getContent())['error']);

    $response = $this->token(['grant_type' => 'apikey', 'apikey' => $technical_key]);
    $this->assertSame(200, $response->getStatusCode(), (string) $response->getContent());
    $this->assertNotEmpty(Json::decode((string) $response->getContent())['access_token']);
  }

  /**
   * API key header: does not authenticate a 2FA account; exempt account ok.
   */
  public function testApiKeyHeader(): void {
    $admin_key = $this->createApiKey('admin_key', (int) $this->admin->id());
    $technical_key = $this->createApiKey('technical_key', (int) $this->technical->id());

    $response = $this->request('GET', '/void-admin-2fa-test/api-key', [], ['apikey' => $admin_key]);
    $this->assertContains($response->getStatusCode(), [401, 403], (string) $response->getContent());
    $this->assertStringNotContainsString('{"uid":' . $this->admin->id() . '}', (string) $response->getContent());

    $response = $this->request('GET', '/void-admin-2fa-test/api-key', [], ['apikey' => $technical_key]);
    $this->assertSame(200, $response->getStatusCode(), (string) $response->getContent());
    $this->assertSame((int) $this->technical->id(), Json::decode((string) $response->getContent())['uid']);
  }

  /**
   * One-time token of vactory_decoupled: refused to a 2FA account.
   */
  public function testOneTimeToken(): void {
    $this->registerProfileNamespaces();
    foreach ([$this->admin, $this->front] as $account) {
      $timestamp = \Drupal::time()->getRequestTime();
      $responses[$account->getAccountName()] = $this->request('POST', '/oauth/one-time-token?_format=json', [
        'client_id' => 'front',
        'client_secret' => $this->clientSecret,
        'uid' => $account->id(),
        'timestamp' => $timestamp,
        'hash' => $this->container->has(OneTimeAuthentication::class)
          ? $this->container->get(OneTimeAuthentication::class)->generateHmac($account, $timestamp)
          : user_pass_rehash($account, $timestamp),
      ]);
    }
    $this->assertSame(403, $responses['admin']->getStatusCode(), (string) $responses['admin']->getContent());
    $this->assertSame('access_denied', Json::decode((string) $responses['admin']->getContent())['error']);
    // Characterization: the front account gets its token.
    $this->assertSame(200, $responses['front']->getStatusCode(), (string) $responses['front']->getContent());
    $this->assertNotEmpty(Json::decode((string) $responses['front']->getContent())['access_token']);
  }

  /**
   * Safety net on every grant: faceid refused, authorization_code left.
   */
  public function testAccessTokenSafetyNet(): void {
    $repository = $this->container->get('simple_oauth.repositories.access_token');
    $client = $this->container->get('simple_oauth.repositories.client')->getClientEntity('front');
    $grants = [
      'faceid' => TRUE,
      'password' => TRUE,
      'apikey' => TRUE,
      'authorization_code' => FALSE,
      'refresh_token' => FALSE,
      'client_credentials' => FALSE,
    ];
    foreach ($grants as $grant => $refused) {
      $request = Request::create('/oauth/token', 'POST', ['grant_type' => $grant]);
      $this->container->get('request_stack')->push($request);
      try {
        $token = $repository->getNewToken($client, [], (string) $this->admin->id());
        $this->assertFalse($refused, "$grant must be refused.");
        $this->assertSame((string) $this->admin->id(), (string) $token->getUserIdentifier());
      }
      catch (OAuthServerException $e) {
        $this->assertTrue($refused, "$grant must not be refused.");
        $this->assertSame(403, $e->getHttpStatusCode());
      }
      // Characterization: a front account is never refused.
      $token = $repository->getNewToken($client, [], (string) $this->front->id());
      $this->assertSame((string) $this->front->id(), (string) $token->getUserIdentifier());
      $this->container->get('request_stack')->pop();
    }
  }

  /**
   * Requests a token.
   */
  protected function token(array $parameters) {
    return $this->request('POST', '/oauth/token', $parameters + [
      'client_id' => 'front',
      'client_secret' => $this->clientSecret,
    ]);
  }

  /**
   * Creates an API key of an account, returns the key sent by clients.
   */
  protected function createApiKey(string $id, int $uid): string {
    $key = bin2hex(random_bytes(16));
    ApiKey::create(['id' => $id, 'label' => $id, 'key' => $key, 'user_uuid' => $uid])->save();
    return $key;
  }

  /**
   * Makes the classes of vactory_decoupled (not installed here) loadable.
   */
  protected function registerProfileNamespaces(): void {
    $profile = $this->root . '/profiles/contrib/vactory_starter_kit/modules';
    if (!is_dir($profile . '/vactory_decoupled/src')) {
      $this->markTestSkipped('vactory_starter_kit profile not found.');
    }
    $loader = $this->container->get('class_loader');
    $loader->addPsr4('Drupal\\vactory_decoupled\\', $profile . '/vactory_decoupled/src');
    if (is_dir($profile . '/vactory_core/src')) {
      $loader->addPsr4('Drupal\\vactory_core\\', $profile . '/vactory_core/src');
    }
  }

}

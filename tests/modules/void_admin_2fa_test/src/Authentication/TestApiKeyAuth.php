<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa_test\Authentication;

use Drupal\Core\Authentication\AuthenticationProviderInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\State\StateInterface;
use Symfony\Component\HttpFoundation\Request;

/**
 * API key provider of the tests: "apikey" header, keys kept in state.
 *
 * Same provider ID as the API key modules void_admin_2fa knows.
 */
class TestApiKeyAuth implements AuthenticationProviderInterface {

  /**
   * State key: API keys, keyed by key, user IDs as values.
   */
  public const STATE = 'void_admin_2fa_test.api_keys';

  public function __construct(
    protected StateInterface $state,
    protected EntityTypeManagerInterface $entityTypeManager,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function applies(Request $request) {
    return $request->headers->has('apikey');
  }

  /**
   * {@inheritdoc}
   */
  public function authenticate(Request $request) {
    $uid = $this->state->get(self::STATE, [])[(string) $request->headers->get('apikey')] ?? NULL;
    return $uid ? $this->entityTypeManager->getStorage('user')->load($uid) : NULL;
  }

}

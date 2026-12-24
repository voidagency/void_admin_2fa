<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\OAuth;

use League\OAuth2\Server\Exception\OAuthServerException;

/**
 * The OAuth error returned to a 2FA account.
 */
trait RefusalTrait {

  /**
   * Builds the refusal: access_denied, HTTP 403.
   */
  protected function refusal(): OAuthServerException {
    return new OAuthServerException(
      'This account requires two-factor authentication: log in on the administration site.',
      9,
      'access_denied',
      403,
    );
  }

}

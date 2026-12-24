<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Controller;

use Drupal\Core\Controller\ControllerBase;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\Core\Url;
use Drupal\void_admin_2fa\TwoFactorSettings;

/**
 * Public help page: how to set up and use the second factor.
 */
class HelpController extends ControllerBase {

  /**
   * Store pages of the recommended applications.
   */
  public const APPS = [
    'microsoft' => [
      'name' => 'Microsoft Authenticator',
      'android' => 'https://play.google.com/store/apps/details?id=com.azure.authenticator',
      'ios' => 'https://apps.apple.com/app/microsoft-authenticator/id983156458',
    ],
    'google' => [
      'name' => 'Google Authenticator',
      'android' => 'https://play.google.com/store/apps/details?id=com.google.android.apps.authenticator2',
      'ios' => 'https://apps.apple.com/app/google-authenticator/id388497605',
    ],
  ];

  /**
   * Page title.
   */
  public function title(): TranslatableMarkup {
    return $this->t('Two-factor authentication');
  }

  /**
   * Builds the help page.
   */
  public function page(): array {
    $account = $this->currentUser();
    $setup_url = $account->isAuthenticated()
      ? Url::fromRoute('tfa.overview', ['user' => $account->id()])->toString()
      : Url::fromRoute('user.login')->toString();
    return [
      '#theme' => 'void_admin_2fa_help',
      '#apps' => self::APPS,
      '#setup_url' => $setup_url,
      '#contact' => TwoFactorSettings::supportContact(),
      '#cache' => [
        'contexts' => ['languages:language_interface', 'user.roles:authenticated', 'user'],
      ],
    ];
  }

}

<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\Core\Routing\RouteMatch;
use Drupal\language\Entity\ConfigurableLanguage;
use Drupal\locale\Gettext;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Public help page in fr, ar (RTL) and en, in the administration theme.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class HelpPageTest extends TwoFactorKernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system',
    'user',
    'serialization',
    'file',
    'language',
    'locale',
    'key',
    'encrypt',
    'real_aes',
    'tfa',
  ];

  /**
   * {@inheritdoc}
   */
  protected function beforeModuleInstall(): void {
    $this->installSchema('locale', ['locales_source', 'locales_target', 'locales_location', 'locale_file']);
    $this->installConfig(['language', 'locale']);
  }

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    foreach (['fr', 'ar'] as $langcode) {
      ConfigurableLanguage::createFromLangcode($langcode)->save();
      // The .po file shipped by the module, as locale imports it.
      $file = (object) [
        'uri' => $this->container->get('extension.list.module')->getPath('void_admin_2fa') . "/translations/void_admin_2fa.$langcode.po",
        'langcode' => $langcode,
      ];
      Gettext::fileToDatabase($file, ['customized' => LOCALE_NOT_CUSTOMIZED]);
    }
    $this->config('language.types')
      ->set('negotiation.language_interface.enabled', ['language-url' => 0, 'language-selected' => 1])
      ->save();
    $this->config('language.negotiation')
      ->set('url.prefixes', ['en' => '', 'fr' => 'fr', 'ar' => 'ar'])
      ->save();
    $this->container->get('kernel')->rebuildContainer();
    $this->container = \Drupal::getContainer();

    $this->container->get('theme_installer')->install(['stark', 'claro']);
    $this->config('system.theme')->set('default', 'stark')->set('admin', 'claro')->save();
  }

  /**
   * Anonymous visitors read the page in the three languages.
   */
  public function testLanguages(): void {
    $expected = [
      '' => ['lang="en" dir="ltr"', 'Any TOTP-compatible application works'],
      '/fr' => ['lang="fr" dir="ltr"', 'Toute application compatible TOTP fonctionne'],
      '/ar' => ['lang="ar" dir="rtl"', 'يعمل أي تطبيق متوافق مع TOTP'],
    ];
    foreach ($expected as $prefix => [$html, $text]) {
      $response = $this->request('GET', $prefix . '/securite/double-authentification');
      $content = (string) $response->getContent();
      $this->assertSame(200, $response->getStatusCode(), $prefix);
      $this->assertStringContainsString($html, $content, $prefix);
      $this->assertStringContainsString($text, $content, $prefix);
      foreach ([
        'https://play.google.com/store/apps/details?id=com.azure.authenticator',
        'https://apps.apple.com/app/microsoft-authenticator/id983156458',
        'https://play.google.com/store/apps/details?id=com.google.android.apps.authenticator2',
        'https://apps.apple.com/app/google-authenticator/id388497605',
      ] as $store) {
        $this->assertStringContainsString('<a href="' . $store . '" rel="noopener noreferrer" target="_blank">', $content);
      }
    }
  }

  /**
   * The support contact of the project is shown.
   */
  public function testContact(): void {
    $this->setSetting('void_admin_2fa', ['support_contact' => 'support@example.com']);
    $content = (string) $this->request('GET', '/fr/securite/double-authentification')->getContent();
    $this->assertStringContainsString('contactez support@example.com', $content);
  }

  /**
   * The tfa login page links to the help page.
   */
  public function testLoginPage(): void {
    $content = (string) $this->request('GET', '/tfa/login')->getContent();
    $this->assertStringContainsString('href="/securite/double-authentification"', $content);
  }

  /**
   * The negotiation gives the administration theme to the 2FA pages.
   *
   * The tfa pages, the help page and the recovery link page: all shown to
   * visitors before their second factor works.
   *
   * Checked on the negotiation service: in a kernel test the theme of a
   * request is negotiated with the route of the test (the bottom of the
   * request stack), not the route of the request.
   */
  public function testAdministrationTheme(): void {
    $negotiator = $this->container->get('theme.negotiator');
    $provider = $this->container->get('router.route_provider');
    foreach (['tfa.login', 'tfa.entry', 'tfa.overview', 'void_admin_2fa.help', 'void_admin_2fa.recovery'] as $route_name) {
      $route_match = new RouteMatch($route_name, $provider->getRouteByName($route_name));
      $this->assertSame('claro', $negotiator->determineActiveTheme($route_match), $route_name);
    }
    // Characterization: other pages keep their theme.
    $route_match = new RouteMatch('void_admin_2fa_test.page', $provider->getRouteByName('void_admin_2fa_test.page'));
    $this->assertNotSame('claro', $negotiator->determineActiveTheme($route_match));
  }

}

<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\Component\Gettext\PoItem;
use Drupal\Core\Form\FormState;
use Drupal\language\Entity\ConfigurableLanguage;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * The shipped translations are imported by locale, like any project.
 *
 * - Module installed on a site that has fr and ar: imported at install.
 * - Language added later: imported with the other projects.
 *
 * Wherever the module is installed (modules/contrib, modules/custom...).
 * Local files only: no translation server is queried.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class TranslationImportTest extends TwoFactorKernelTestBase {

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
    $this->config('locale.settings')
      ->set('translation.use_source', LOCALE_TRANSLATION_USE_SOURCE_LOCAL)
      ->save();
    if ($this->name() === 'testImportAtModuleInstall') {
      foreach (['fr', 'ar'] as $langcode) {
        ConfigurableLanguage::createFromLangcode($langcode)->save();
      }
      // Only the batch of the module install is checked.
      $batch = &batch_get();
      $batch = [];
    }
  }

  /**
   * Languages present before the module: imported at its install.
   */
  public function testImportAtModuleInstall(): void {
    $this->runBatch();
    $this->assertTranslated('fr');
    $this->assertTranslated('ar');
  }

  /**
   * Language added after the module: imported with it.
   */
  public function testImportWhenLanguageAdded(): void {
    foreach (['fr', 'ar'] as $langcode) {
      ConfigurableLanguage::createFromLangcode($langcode)->save();
      // The submit handler of the language add form (UI; drush language:add
      // builds the same batches).
      $form_state = (new FormState())->setValue('predefined_langcode', $langcode);
      $form = [];
      locale_form_language_admin_add_form_alter_submit($form, $form_state);
      $this->runBatch();
    }
    $this->assertTranslated('fr');
    $this->assertTranslated('ar');
  }

  /**
   * The French help text of former versions goes back to tfa's, translated.
   */
  public function testHelpTextPostUpdate(): void {
    $this->assertSame('Contact support to reset your access', $this->config('tfa.settings')->get('help_text'), 'Install keeps the text of tfa.');
    $this->config('tfa.settings')->set('help_text', 'Aide : /securite/double-authentification. Appareil perdu : code de secours, ou contactez un administrateur.')->save();
    ConfigurableLanguage::createFromLangcode('fr')->save();
    $form_state = (new FormState())->setValue('predefined_langcode', 'fr');
    $form = [];
    locale_form_language_admin_add_form_alter_submit($form, $form_state);
    $this->runBatch();

    $this->container->get('module_handler')->loadInclude('void_admin_2fa', 'php', 'void_admin_2fa.post_update');
    void_admin_2fa_post_update_tfa_help_text();
    $this->assertSame('Contact support to reset your access', $this->config('tfa.settings')->get('help_text'));
    $override = $this->container->get('language_manager')->getLanguageConfigOverride('fr', 'tfa.settings');
    $this->assertSame("Contactez l'assistance pour rétablir votre accès", $override->get('help_text'));
  }

  /**
   * Strings of the module, of tfa, and tfa configuration are translated.
   */
  protected function assertTranslated(string $langcode): void {
    $expected = [
      'fr' => [
        'Two-factor authentication required' => 'Double authentification requise',
        'Application verification code' => "Code de vérification de l'application",
      ],
      'ar' => [
        'Two-factor authentication required' => 'المصادقة الثنائية مطلوبة',
        'Application verification code' => 'رمز التحقق من التطبيق',
      ],
    ][$langcode];
    $storage = $this->container->get('locale.storage');
    foreach ($expected as $source => $translation) {
      $this->assertSame($translation, $storage->findTranslation(['source' => $source, 'language' => $langcode])?->getString(), "$langcode: $source");
    }
    // Plural forms (ar: 6).
    $source = 'One setup step remaining.' . PoItem::DELIMITER . '@count TFA setup steps remain.';
    $plural = $storage->findTranslation(['source' => $source, 'language' => $langcode]);
    $this->assertNotNull($plural, "$langcode plural");
    $this->assertCount($langcode === 'ar' ? 6 : 2, explode(PoItem::DELIMITER, $plural->getString()));
    // Configuration of tfa: the mails and the help text, through the
    // configuration translation of locale.
    $override = $this->container->get('language_manager')->getLanguageConfigOverride($langcode, 'tfa.settings');
    $this->assertSame($langcode === 'fr' ? "Contactez l'assistance pour rétablir votre accès" : 'تواصل مع الدعم لإعادة تعيين وصولك', $override->get('help_text'));
    $this->assertStringContainsString('[site:name]', (string) $override->get('mail.tfa_enabled_configuration.subject'));
    $this->assertNotSame('Your [site:name] account now has two-factor authentication', $override->get('mail.tfa_enabled_configuration.subject'));
  }

  /**
   * Runs the batches set so far, as the form submission would.
   */
  protected function runBatch(): void {
    $batch = &batch_get();
    if (!$batch) {
      return;
    }
    $batch['progressive'] = FALSE;
    batch_process();
  }

}

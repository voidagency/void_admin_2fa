<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Kernel;

use Drupal\KernelTests\KernelTestBase;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * The translation pattern of the .info.yml finds the shipped .po files.
 *
 * Locale imports the module translations from the local path given by
 * 'interface translation server pattern'. A pattern that names no shipped
 * file leaves the module untranslated on every site, without any error.
 *
 * @group void_admin_2fa
 */
#[RunTestsInSeparateProcesses]
class TranslationFilesTest extends KernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['system'];

  /**
   * Each shipped .po file is the one the pattern names for its language.
   */
  public function testPatternFindsShippedFiles(): void {
    $list = $this->container->get('extension.list.module');
    // Read as discovered on disk, the way locale lists projects.
    $info = $list->get('void_admin_2fa')->info;
    $project = $info['interface translation project'];
    $pattern = $info['interface translation server pattern'];
    $this->assertSame('void_admin_2fa', $project);

    // The pattern is relative to the Drupal root, for a module installed by
    // composer in modules/contrib; map it to where this copy really lives.
    $prefix = 'modules/contrib/' . $project . '/';
    $this->assertStringStartsWith($prefix, str_replace('%project', $project, $pattern));
    $path = $list->getPath('void_admin_2fa');

    $shipped = glob($this->root . '/' . $path . '/translations/*.po');
    $this->assertNotEmpty($shipped);
    foreach (['fr', 'ar'] as $langcode) {
      $file = str_replace(['%project', '%language'], [$project, $langcode], $pattern);
      $file = $path . '/' . substr($file, strlen($prefix));
      $this->assertFileExists($this->root . '/' . $file, "Pattern for $langcode");
    }
  }

}

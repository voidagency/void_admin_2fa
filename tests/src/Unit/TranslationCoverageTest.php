<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Unit;

use Drupal\Component\Gettext\PoItem;
use Drupal\Component\Gettext\PoStreamReader;
use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;

/**
 * Every translatable string of the module is translated in fr and ar.
 *
 * Strings are read from the code: t(), $this->t(), TranslatableMarkup,
 * formatPlural, PluralTranslatableMarkup, @Translation, Twig |t and
 * {% trans %}, route titles and the module description. The fr and ar files
 * carry the same strings (the tfa strings of the flow included), with the
 * plural forms of their language.
 *
 * @group void_admin_2fa
 */
#[Group('void_admin_2fa')]
class TranslationCoverageTest extends UnitTestCase {

  /**
   * Plural forms by language.
   */
  protected const PLURALS = ['fr' => 2, 'ar' => 6];

  /**
   * Root of the module.
   */
  protected static function moduleRoot(): string {
    return dirname(__DIR__, 3);
  }

  /**
   * Languages shipped by the module.
   */
  public static function languages(): array {
    return ['fr' => ['fr'], 'ar' => ['ar']];
  }

  /**
   * Each string of the code has a translation.
   */
  #[DataProvider('languages')]
  public function testEveryStringTranslated(string $langcode): void {
    $translations = $this->readPo($langcode);
    $missing = [];
    foreach ($this->sourceStrings() as $source) {
      $translation = $translations[$source] ?? NULL;
      if ($translation === NULL || in_array('', (array) $translation, TRUE)) {
        $missing[] = $source;
      }
    }
    $this->assertSame([], $missing, "Strings without $langcode translation.");
  }

  /**
   * Same strings in every language, with the right plural forms.
   */
  public function testSameStringsInEveryLanguage(): void {
    $fr = $this->readPo('fr');
    $ar = $this->readPo('ar');
    $this->assertSame([], array_values(array_diff(array_keys($fr), array_keys($ar))), 'In fr, not in ar.');
    $this->assertSame([], array_values(array_diff(array_keys($ar), array_keys($fr))), 'In ar, not in fr.');
    foreach (['fr' => $fr, 'ar' => $ar] as $langcode => $translations) {
      foreach ($translations as $source => $translation) {
        if (is_array($translation)) {
          $this->assertCount(self::PLURALS[$langcode], $translation, "$langcode plural forms: $source");
        }
      }
    }
  }

  /**
   * Reads a shipped .po file.
   *
   * @return array
   *   Translations keyed by source (singular for plurals): a string, or the
   *   plural forms.
   */
  protected function readPo(string $langcode): array {
    $reader = new PoStreamReader();
    $reader->setURI(self::moduleRoot() . "/translations/void_admin_2fa.$langcode.po");
    $reader->open();
    $translations = [];
    while ($item = $reader->readItem()) {
      assert($item instanceof PoItem);
      $source = $item->getSource();
      $translation = $item->getTranslation();
      $translations[is_array($source) ? $source[0] : $source] = $translation;
    }
    return $translations;
  }

  /**
   * Translatable strings of the code (singular for plurals).
   *
   * @return string[]
   *   The source strings.
   */
  protected function sourceStrings(): array {
    $root = self::moduleRoot();
    $strings = [];
    $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root . '/src'));
    $php = [$root . '/void_admin_2fa.module', $root . '/void_admin_2fa.install'];
    foreach ($files as $file) {
      if ($file->getExtension() === 'php') {
        $php[] = $file->getPathname();
      }
    }
    foreach ($php as $path) {
      $strings = array_merge($strings, $this->phpStrings((string) file_get_contents($path)));
    }
    foreach (glob($root . '/templates/*.twig') as $path) {
      $strings = array_merge($strings, $this->twigStrings((string) file_get_contents($path)));
    }
    preg_match_all("/^\s*_title:\s*'(.*)'\s*$/m", (string) file_get_contents($root . '/void_admin_2fa.routing.yml'), $matches);
    $strings = array_merge($strings, str_replace("''", "'", $matches[1]));
    preg_match("/^description:\s*'(.*)'\s*$/m", (string) file_get_contents($root . '/void_admin_2fa.info.yml'), $matches);
    $strings[] = str_replace("''", "'", $matches[1]);
    $this->assertNotEmpty($strings);
    return array_values(array_unique($strings));
  }

  /**
   * Strings of a PHP file: translation calls with a literal string.
   */
  protected function phpStrings(string $code): array {
    $ignored = [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT];
    $tokens = array_values(array_filter(token_get_all($code), fn($token) => !is_array($token) || !in_array($token[0], $ignored, TRUE)));
    $strings = [];
    foreach ($tokens as $i => $token) {
      if (!is_array($token) || $token[0] !== T_STRING || ($tokens[$i + 1] ?? NULL) !== '(') {
        continue;
      }
      $position = match ($token[1]) {
        't', 'TranslatableMarkup' => $i + 2,
        'formatPlural', 'PluralTranslatableMarkup' => $this->afterFirstArgument($tokens, $i + 2),
        default => NULL,
      };
      $literal = $position === NULL ? NULL : ($tokens[$position] ?? NULL);
      if (is_array($literal) && $literal[0] === T_CONSTANT_ENCAPSED_STRING) {
        $strings[] = $this->literal($literal[1]);
      }
    }
    preg_match_all('/@Translation\(\s*"((?:[^"\\\\]|\\\\.)*)"/', $code, $matches);
    return array_merge($strings, array_map('stripcslashes', $matches[1]));
  }

  /**
   * Position of the token after the first argument of a call.
   */
  protected function afterFirstArgument(array $tokens, int $position): ?int {
    $depth = 0;
    for ($count = count($tokens); $position < $count; $position++) {
      $token = $tokens[$position];
      $depth += in_array($token, ['(', '['], TRUE) ? 1 : (in_array($token, [')', ']'], TRUE) ? -1 : 0);
      if ($token === ',' && $depth === 0) {
        return $position + 1;
      }
    }
    return NULL;
  }

  /**
   * Value of a PHP string literal.
   */
  protected function literal(string $literal): string {
    $quote = $literal[0];
    $body = substr($literal, 1, -1);
    return $quote === "'"
      ? strtr($body, ["\\'" => "'", '\\\\' => '\\'])
      : stripcslashes(str_replace('\\$', '$', $body));
  }

  /**
   * Strings of a Twig template: |t filters and trans tags.
   */
  protected function twigStrings(string $template): array {
    preg_match_all("/'((?:[^'\\\\]|\\\\.)*)'\s*\|\s*t\b/", $template, $matches);
    $strings = array_map('stripslashes', $matches[1]);
    preg_match_all('/\{%\s*trans\s*%\}(.*?)\{%\s*endtrans\s*%\}/s', $template, $matches);
    foreach ($matches[1] as $body) {
      // Twig variables become @placeholders, as Drupal's trans tag does.
      $body = preg_replace('/\{\{\s*(\w+)\s*\}\}/', '@$1', $body);
      $strings[] = trim(preg_replace('/\s+/', ' ', $body));
    }
    return $strings;
  }

}

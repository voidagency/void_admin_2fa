<?php

declare(strict_types=1);

namespace Drupal\Tests\void_admin_2fa\Unit;

use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\Group;

/**
 * Passwords of tests/e2e/run.sh never appear on a command line.
 *
 * Arguments of a process are readable by other users of the machine (ps) and
 * may stay in a shell history. run.sh is run with stand-ins for drush, npm
 * and npx that record their arguments and what Playwright receives.
 *
 * @group void_admin_2fa
 */
#[Group('void_admin_2fa')]
class E2eRunScriptTest extends UnitTestCase {

  /**
   * Temporary directory of the stand-ins and their records.
   */
  protected string $dir;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    foreach (['bash', 'openssl'] as $command) {
      if (!trim((string) shell_exec('command -v ' . $command))) {
        $this->markTestSkipped("$command is not available.");
      }
    }
    $this->dir = sys_get_temp_dir() . '/void_admin_2fa_e2e_' . bin2hex(random_bytes(4));
    mkdir($this->dir . '/bin', 0700, TRUE);
    // Drush: records each call; the site chooses the password and prints
    // it, the way php:eval echoes it.
    $this->stub('drush', <<<'SH'
      printf '%s\n' "$*" >> "$STUB_DIR/drush.log"
      case "$1" in
        pm:list) echo void_admin_2fa ;;
        # Overridden values of tfa.settings: the module imposes them; an
        # unknown option fails, as with drush.
        config:get) case "$*" in
          *--include-overridden-values*) exit 1 ;;
          *tfa.settings*--include-overridden*) echo 7 ;;
          *) echo 4 ;;
        esac ;;
        php:eval) case "$2" in *password_generator*) echo "site-chosen-password" ;; esac ;;
      esac
      SH);
    $this->stub('npm', 'exit 0');
    // Playwright: records the passwords it receives.
    $this->stub('npx', <<<'SH'
      [ "$2" = test ] && env | grep -E '^E2E_(.*_PASS|TFA_THRESHOLD|USER_LIMIT)=' | sort > "$STUB_DIR/playwright.env"
      exit 0
      SH);
  }

  /**
   * {@inheritdoc}
   */
  protected function tearDown(): void {
    if (isset($this->dir)) {
      foreach (glob($this->dir . '/{,bin/}*', GLOB_BRACE) as $file) {
        if (is_file($file)) {
          unlink($file);
        }
      }
      rmdir($this->dir . '/bin');
      rmdir($this->dir);
    }
    parent::tearDown();
  }

  /**
   * Accounts get a password that no command line carries.
   */
  public function testPasswordsNotInArguments(): void {
    $env = $this->runScript();
    $calls = file_get_contents($this->dir . '/drush.log');
    $this->assertStringNotContainsString('--password', $calls);
    $passwords = array_filter($env, fn($name) => str_ends_with($name, '_PASS'), ARRAY_FILTER_USE_KEY);
    foreach ($passwords as $name => $value) {
      $this->assertNotSame('', $value, $name);
      $this->assertStringNotContainsString($value, $calls, "$name in the arguments of drush.");
    }
    // Accounts created by run.sh: the password the site chose. The new
    // account is created by the test, through the browser.
    $this->assertSame('site-chosen-password', $passwords['E2E_EXISTING_PASS']);
    $this->assertSame('site-chosen-password', $passwords['E2E_ADMIN_PASS']);
    $this->assertArrayHasKey('E2E_NEW_PASS', $passwords);
    $this->assertNotSame('site-chosen-password', $passwords['E2E_NEW_PASS']);
  }

  /**
   * Flood thresholds are read from the site, overrides included.
   */
  public function testThresholdsReadFromSite(): void {
    $env = $this->runScript();
    $this->assertSame('4', $env['E2E_USER_LIMIT']);
    $this->assertSame('7', $env['E2E_TFA_THRESHOLD'], 'Value in force (config override of the module), not the fallback.');
  }

  /**
   * Runs run.sh with the stand-ins.
   *
   * @return string[]
   *   Variables E2E_* received by Playwright, by name.
   */
  protected function runScript(): array {
    $script = dirname(__DIR__, 2) . '/e2e/run.sh';
    $command = 'cd ' . escapeshellarg($this->dir) . ' && env'
      . ' PATH=' . escapeshellarg($this->dir . '/bin:' . getenv('PATH'))
      . ' STUB_DIR=' . escapeshellarg($this->dir)
      . ' E2E_BASE_URL=http://localhost E2E_DRUSH=drush E2E_KEEP=1'
      . ' bash ' . escapeshellarg($script) . ' 2>&1';
    exec($command, $output, $status);
    $this->assertSame(0, $status, implode("\n", $output));
    $env = [];
    foreach (file($this->dir . '/playwright.env', FILE_IGNORE_NEW_LINES) as $line) {
      [$name, $value] = explode('=', $line, 2);
      $env[$name] = $value;
    }
    return $env;
  }

  /**
   * Writes an executable stand-in.
   */
  protected function stub(string $name, string $body): void {
    $file = $this->dir . '/bin/' . $name;
    file_put_contents($file, "#!/usr/bin/env bash\n$body\n");
    chmod($file, 0700);
  }

}

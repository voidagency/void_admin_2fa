<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\EventSubscriber;

use Drupal\Core\Config\ConfigCrudEvent;
use Drupal\Core\Config\ConfigEvents;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\void_admin_2fa\TwoFactorSettings;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

/**
 * Keeps the stored lists of tfa.settings to the expected values.
 *
 * The config override cannot empty a list (overrides are merged), so a
 * trusted browser plugin saved by the settings form, a Features revert or
 * drush cset would stay active. Each save of tfa.settings is corrected here.
 */
class ConfigEnforcementSubscriber implements EventSubscriberInterface {

  public function __construct(
    protected ConfigFactoryInterface $configFactory,
    protected LoggerInterface $logger,
  ) {}

  /**
   * The stored values that must not differ.
   */
  public static function enforcedValues(): array {
    return [
      // Kept empty: the config override gives the full list, so a role
      // removed by required_roles_override is really removed.
      'required_roles' => [],
      'login_plugins' => [],
      'send_plugins' => [],
      'allowed_validation_plugins' => TwoFactorSettings::VALIDATION_PLUGINS,
    ];
  }

  /**
   * Corrects tfa.settings once saved.
   */
  public function onSave(ConfigCrudEvent $event): void {
    $config = $event->getConfig();
    if ($config->getName() !== 'tfa.settings') {
      return;
    }
    $raw = $config->getRawData();
    $changed = [];
    foreach (static::enforcedValues() as $key => $value) {
      if (($raw[$key] ?? NULL) != $value) {
        $changed[$key] = $value;
      }
    }
    if (!$changed) {
      return;
    }
    $editable = $this->configFactory->getEditable('tfa.settings');
    foreach ($changed as $key => $value) {
      $editable->set($key, $value);
    }
    // Saved again: the next event finds nothing to change.
    $editable->save();
    $this->logger->warning('tfa.settings corrected: @keys are imposed by void_admin_2fa.', ['@keys' => implode(', ', array_keys($changed))]);
  }

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    return [ConfigEvents::SAVE => ['onSave']];
  }

}

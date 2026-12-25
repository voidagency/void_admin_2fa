<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa_test\EventSubscriber;

use Drupal\Core\State\StateInterface;
use Drupal\user\Event\UserEvents;
use Drupal\user\Event\UserFloodEvent;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

/**
 * Records the flood events of core, as a notification module would see them.
 */
class FloodEventRecorder implements EventSubscriberInterface {

  /**
   * State key of the recorded events.
   */
  public const STATE = 'void_admin_2fa_test.flood_events';

  public function __construct(protected StateInterface $state) {}

  /**
   * Records an event.
   */
  public function record(UserFloodEvent $event, string $name): void {
    $events = $this->state->get(self::STATE, []);
    $events[] = $name . ':' . $event->getName();
    $this->state->set(self::STATE, $events);
  }

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    return [
      UserEvents::FLOOD_BLOCKED_USER => ['record'],
      UserEvents::FLOOD_BLOCKED_IP => ['record'],
    ];
  }

}

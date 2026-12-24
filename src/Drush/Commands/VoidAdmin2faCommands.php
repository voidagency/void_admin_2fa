<?php

declare(strict_types=1);

namespace Drupal\void_admin_2fa\Drush\Commands;

use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\user\UserInterface;
use Drupal\void_admin_2fa\Enrolment;
use Drush\Attributes as CLI;
use Drush\Commands\DrushCommands;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Drush commands of void_admin_2fa.
 */
final class VoidAdmin2faCommands extends DrushCommands {

  public function __construct(
    private readonly Enrolment $enrolment,
    private readonly EntityTypeManagerInterface $entityTypeManager,
  ) {
    parent::__construct();
  }

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): self {
    return new self(
      $container->get('void_admin_2fa.enrolment'),
      $container->get('entity_type.manager'),
    );
  }

  /**
   * Issues a recovery link (one use, short lifetime, enrolment only).
   */
  #[CLI\Command(name: 'void-admin-2fa:recovery-link')]
  #[CLI\Argument(name: 'name', description: 'User name of the account that lost its second factor.')]
  #[CLI\Usage(name: 'drush void-admin-2fa:recovery-link jdoe --uri=https://example.com', description: 'Prints the link to hand over to jdoe, after checking their identity.')]
  public function recoveryLink(string $name): int {
    $accounts = $this->entityTypeManager->getStorage('user')->loadByProperties(['name' => $name]);
    $account = reset($accounts);
    if (!$account instanceof UserInterface) {
      $this->logger()->error(dt('No account named @name.', ['@name' => $name]));
      return self::EXIT_FAILURE;
    }
    try {
      $this->io()->writeln($this->enrolment->issueRecovery($account, NULL));
    }
    catch (\InvalidArgumentException $e) {
      $this->logger()->error($e->getMessage());
      return self::EXIT_FAILURE;
    }
    return self::EXIT_SUCCESS;
  }

}

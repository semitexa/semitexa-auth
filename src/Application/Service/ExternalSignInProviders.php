<?php

declare(strict_types=1);

namespace Semitexa\Auth\Application\Service;

use Psr\Container\ContainerInterface;
use Semitexa\Auth\Attribute\AsExternalSignInProvider;
use Semitexa\Auth\Domain\Contract\ExternalSignInProviderInterface;
use Semitexa\Core\Attribute\AsService;
use Semitexa\Core\Attribute\InjectAsReadonly;
use Semitexa\Core\Discovery\ClassDiscovery;
use Semitexa\Core\Log\FallbackErrorLogger;

/**
 * The adapters the installed packages declare with #[AsExternalSignInProvider]. This package has
 * none, so without one of them there is nothing to offer. One that cannot be built is said in the
 * log and left out: a sign-in page must not fail over a button.
 */
#[AsService]
class ExternalSignInProviders
{
    #[InjectAsReadonly]
    protected ClassDiscovery $classDiscovery;

    #[InjectAsReadonly]
    protected ContainerInterface $container;

    /** @return array<string, ExternalSignInProviderInterface> the configured ones by id, in the order of their names */
    public function configured(): array
    {
        $configured = $names = [];
        foreach ($this->installed() as $provider) {
            try {
                $id = $provider->id();
                if (preg_match('/^[a-z][a-z0-9-]{0,31}$/D', $id) !== 1 || isset($configured[$id])) {
                    throw new \LogicException(isset($configured[$id]) ? "another one is called '{$id}' too" : 'its id is not small letters, digits and hyphens, 32 at most');
                }
                if ($provider->isConfigured()) {
                    $names[$id] = $provider->name();
                    $configured[$id] = $provider;
                }
            } catch (\Throwable $e) {
                self::leftOut($provider::class, $e);
            }
        }
        uksort($configured, static fn (string $a, string $b): int => strcasecmp($names[$a], $names[$b]));

        return $configured;
    }

    /** @return list<ExternalSignInProviderInterface> */
    protected function installed(): array
    {
        $this->classDiscovery->initialize();
        $classes = $this->classDiscovery->findClassesWithAttribute(AsExternalSignInProvider::class);
        sort($classes);

        $installed = [];
        foreach ($classes as $class) {
            try {
                $provider = $this->container->get($class);
                $installed[] = $provider instanceof ExternalSignInProviderInterface
                    ? $provider
                    : throw new \LogicException('it does not implement ExternalSignInProviderInterface');
            } catch (\Throwable $e) {
                self::leftOut($class, $e);
            }
        }

        return $installed;
    }

    /** In our own words: an adapter's or the container's may quote a setting, the secret as well. */
    private static function leftOut(string $class, \Throwable $e): void
    {
        FallbackErrorLogger::log('A sign-in provider is left out', [
            'class' => $class,
            'error' => $e->getFile() === __FILE__ ? $e->getMessage() : $e::class . ' at ' . basename($e->getFile()) . ':' . $e->getLine(),
        ]);
    }
}

<?php

declare(strict_types=1);

namespace Semitexa\Auth\Attribute;

use Attribute;

/**
 * Marks an adapter to an outside service that people sign in with: a class that implements
 * ExternalSignInProviderInterface and is a service (#[AsService]), built through the container,
 * so it can read its package's settings and the HTTP client.
 */
#[Attribute(Attribute::TARGET_CLASS)]
final class AsExternalSignInProvider
{
}

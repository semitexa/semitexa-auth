<?php

declare(strict_types=1);

namespace Semitexa\Auth\Domain\Exception;

use Semitexa\Auth\Domain\Enum\ExternalSignInRefusal;

/** Nobody was identified. The message is for the log: it never holds a code, a token or an address. */
final class ExternalSignInException extends \RuntimeException
{
    public function __construct(public readonly ExternalSignInRefusal $why, string $message = '', ?\Throwable $previous = null)
    {
        parent::__construct($message !== '' ? $message : $why->value, 0, $previous);
    }
}

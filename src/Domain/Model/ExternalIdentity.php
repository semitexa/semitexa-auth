<?php

declare(strict_types=1);

namespace Semitexa\Auth\Domain\Model;

use Semitexa\Auth\Domain\Enum\ExternalSignInRefusal;
use Semitexa\Auth\Domain\Exception\ExternalSignInException;

/**
 * Who somebody is at an outside service. The person is ($issuer, $subject) and nothing else: an
 * address can be given up and become another person's, and so can a login name.
 *
 * It cannot be made of an address the service has not verified: anyone could type somebody else's
 * there and be them here.
 */
final readonly class ExternalIdentity
{
    /**
     * @param string $provider the adapter's id: 'gitlab'
     * @param string $issuer   the server that says so: 'https://gitlab.com', or one's own
     * @param string $subject  the person's own id there, which the service never gives to another
     * @param bool $emailVerified what the service says of $email: it must say so itself
     * @param string $name     what people see there, a name or a login; '' where there is none
     *
     * @throws ExternalSignInException the address is not verified, or the service named nobody
     */
    public function __construct(
        public string $provider,
        public string $issuer,
        public string $subject,
        public string $email,
        bool $emailVerified,
        public string $name = '',
    ) {
        if ($issuer === '' || $subject === '' || strlen($issuer) > 255 || strlen($subject) > 255) {
            throw new ExternalSignInException(ExternalSignInRefusal::ProviderFailed, "{$provider} named nobody.");
        }
        if (!$emailVerified || strlen($email) > 255 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            throw new ExternalSignInException(ExternalSignInRefusal::NoVerifiedEmail, "{$provider} has no verified address of this person.");
        }
    }
}

<?php

declare(strict_types=1);

namespace Semitexa\Auth\Domain\Enum;

/** Why nobody was identified. A page has a sentence for each; which check failed is for the log only. */
enum ExternalSignInRefusal: string
{
    /** The person changed their mind on the provider's page. */
    case Cancelled = 'cancelled';

    /** Begun too long ago, in another browser, or answered already: to be begun again. */
    case Expired = 'expired';

    /** The provider has verified no address of this person. */
    case NoVerifiedEmail = 'no-verified-email';

    /** The provider could not be asked, or its answer does not hold. */
    case ProviderFailed = 'provider-failed';

    /** No such provider here, or one without its settings. */
    case Unavailable = 'unavailable';
}

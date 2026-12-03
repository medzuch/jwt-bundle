<?php

declare(strict_types=1);

namespace Medzuch\JwtBundle\Security\Binding;

use Medzuch\Jwt\Exception\ClaimTypeException;
use Medzuch\Jwt\Exception\InvalidKeyException;
use Medzuch\Jwt\Jwt\ClaimsSet;
use Medzuch\Jwt\Key\CertificateThumbprint;
use Medzuch\JwtBundle\Security\RejectedTokenException;
use Medzuch\JwtBundle\Security\RejectionReason;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Holds a consumer's tokens to the client certificate of the request they
 * arrive on (RFC 8705 §3): a token whose `cnf.x5t#S256` names a certificate is
 * accepted only over a connection that presented that certificate.
 *
 * Invariants a reviewer of the wiring needs:
 *
 *  - A `cnf` that names no certificate (`jkt`, or only members the library
 *    does not model) is refused whatever `required` says. Accepting it would
 *    turn a sender-constrained token into a bearer token at the one consumer
 *    that noticed `cnf`.
 *  - A header proves possession only if the proxy overwrote it from the
 *    handshake. The checks here — the peer is a trusted proxy, the header came
 *    as one value — are defence in depth against PHP being reached directly,
 *    not that proof: `trusted_proxies` says who may set `X-Forwarded-For`, and
 *    PHP-FPM joins a repeated header into one string.
 *  - The server variable's name is a literal the configuration has already
 *    refused as `HTTP_*` or `REDIRECT_HTTP_*`: Symfony refuses `%env()%` on a
 *    node that both cannot be empty and is validated, so no other name
 *    reaches here.
 *  - A certificate that cannot be read is a missing one, never the library's
 *    `InvalidKeyException` — {@see RejectionReason::of()} files that under
 *    `keys_unavailable`, which pages somebody about the issuer.
 *
 * README "Certificate-bound tokens" has the configuration and the proxy side.
 *
 * @internal
 */
final class CertificateBinding
{
    public const SOURCE_HEADER = 'header';
    public const SOURCE_SERVER = 'server';

    public const FORMAT_PEM = 'pem';
    public const FORMAT_RFC9440 = 'rfc9440';

    /** Server variables PHP fills from request headers, which any client can send. */
    public const REQUEST_HEADER_VARIABLE = '/\A(?:REDIRECT_)*HTTP_/i';

    /**
     * @param self::SOURCE_*  $source   where the certificate arrives
     * @param non-empty-string $name     the header or server variable carrying it
     * @param self::FORMAT_*  $format   how it is encoded there
     * @param bool             $required whether a token without `cnf` is refused
     */
    public function __construct(
        private readonly RequestStack $requests,
        private readonly string $source,
        private readonly string $name,
        private readonly string $format = self::FORMAT_PEM,
        private readonly bool $required = true,
    ) {}

    /**
     * @throws RejectedTokenException
     * @throws ClaimTypeException     for a `cnf` that is not a confirmation at all
     */
    public function assertHeldBy(ClaimsSet $claims): void
    {
        $confirmation = $claims->confirmation();

        if (null === $confirmation) {
            if ($this->required) {
                throw new RejectedTokenException(RejectionReason::ClaimsRefused, 'Access token is not bound to a client certificate, and this consumer accepts only certificate-bound tokens.');
            }

            return;
        }

        $bound = $confirmation->x5tS256();

        if (null === $bound) {
            throw new RejectedTokenException(RejectionReason::ClaimsRefused, 'Access token is bound by "cnf" to something other than a client certificate, which this consumer does not check.');
        }

        if (!hash_equals($bound, $this->presentedThumbprint())) {
            throw new RejectedTokenException(RejectionReason::CertificateMismatch, 'Access token is bound to a different client certificate than the one presented.');
        }
    }

    /**
     * @throws RejectedTokenException
     */
    private function presentedThumbprint(): string
    {
        $request = $this->requests->getMainRequest();

        if (null === $request) {
            throw $this->missing('there is no request to read a client certificate from');
        }

        $value = $this->read($request);

        try {
            return self::FORMAT_RFC9440 === $this->format
                ? CertificateThumbprint::ofDer(self::decodeByteSequence($value))
                : CertificateThumbprint::ofPem($value);
        } catch (InvalidKeyException $e) {
            throw $this->missing(sprintf('%s does not hold one client certificate', $this->describe()), $e);
        }
    }

    /**
     * @throws RejectedTokenException
     */
    private function read(Request $request): string
    {
        if (self::SOURCE_SERVER === $this->source) {
            $value = $request->server->get($this->name);
        } else {
            if (!$request->isFromTrustedProxy()) {
                throw $this->missing(sprintf('the request did not come through a trusted proxy, so its %s is not believed', $this->describe()));
            }

            $values = $request->headers->all($this->name);

            if (count($values) > 1) {
                throw $this->missing(sprintf('%s arrived more than once', $this->describe()));
            }

            $value = $values[0] ?? null;
        }

        if (!is_string($value) || '' === trim($value)) {
            throw $this->missing(sprintf('%s is empty or absent', $this->describe()));
        }

        return $value;
    }

    /**
     * An RFC 8941 §3.3.5 byte sequence, which is how RFC 9440 §2.2 carries the
     * DER: standard base64 between colons.
     *
     * @throws InvalidKeyException
     */
    private static function decodeByteSequence(string $value): string
    {
        $value = trim($value, " \t");

        if (1 !== preg_match('/\A:([A-Za-z0-9+\/]+={0,2}):\z/', $value, $match)) {
            throw new InvalidKeyException('Value is not an RFC 8941 byte sequence');
        }

        $der = base64_decode($match[1], true);

        if (false === $der) {
            throw new InvalidKeyException('Byte sequence is not valid base64');
        }

        return $der;
    }

    private function describe(): string
    {
        return self::SOURCE_HEADER === $this->source
            ? sprintf('the "%s" header', $this->name)
            : sprintf('the "%s" server variable', $this->name);
    }

    private function missing(string $why, ?InvalidKeyException $previous = null): RejectedTokenException
    {
        return new RejectedTokenException(
            RejectionReason::CertificateMissing,
            sprintf('Access token is bound to a client certificate, and %s.', $why),
            $previous,
        );
    }
}

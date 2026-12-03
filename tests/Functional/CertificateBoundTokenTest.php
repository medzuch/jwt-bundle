<?php

declare(strict_types=1);

namespace Medzuch\JwtBundle\Tests\Functional;

use DateInterval;
use Medzuch\Jwt\Algorithm\Signing\Hs256;
use Medzuch\Jwt\Jwt\Confirmation;
use Medzuch\Jwt\Key\HmacKey;
use Medzuch\Jwt\Primitives\FrozenClock;
use Medzuch\Jwt\Profile\AccessTokenBuilder;
use Medzuch\Jwt\Profile\AccessTokenProfile;
use Medzuch\JwtBundle\Security\AccessTokenHandler;
use Medzuch\JwtBundle\Security\Binding\CertificateBinding;
use Medzuch\JwtBundle\Security\RejectedTokenException;
use Medzuch\JwtBundle\Security\RejectionReason;
use Medzuch\JwtBundle\Tests\Functional\App\RecordsVerification;
use Medzuch\JwtBundle\Tests\Functional\App\SecuredKernel;
use Medzuch\JwtBundle\Tests\Functional\App\TestKernel;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestDox;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\AccessToken\AccessTokenHandlerInterface;

/**
 * Certificate-bound access tokens (RFC 8705 §3, C16).
 *
 * The expected thumbprints are computed by OpenSSL from the certificate itself,
 * not by the library the bundle calls, so a test here cannot pass by agreeing
 * with the code under test about how a thumbprint is spelled.
 */
#[CoversClass(CertificateBinding::class)]
#[CoversClass(AccessTokenHandler::class)]
#[CoversClass(RejectionReason::class)]
final class CertificateBoundTokenTest extends WebTestCase
{
    use RestoresExceptionHandler;

    private const SECRET = 'a-shared-secret-of-at-least-32-bytes!';
    private const ISSUER = 'https://issuer.test';
    private const AUDIENCE = 'https://api.test';
    private const NOW = '2026-01-01T00:00:00+00:00';
    private const PROXY = '10.0.0.1';
    private const HEADER = 'X-SSL-Client-Cert';
    private const VARIABLE_ENV = 'JWT_TEST_CLIENT_CERT_VARIABLE';

    /** @var array<string, string> PEM by name, one key pair and one certificate each */
    private static array $certificates = [];

    /**
     * Trusted proxies are static on Request, so a test that sets them would
     * otherwise set them for every test after it. None of the kernels here
     * configures any.
     */
    protected function tearDown(): void
    {
        Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);
        putenv(self::VARIABLE_ENV);

        parent::tearDown();

        $this->restoreExceptionHandler();
    }

    /**
     * @param array<array-key, mixed> $options
     */
    protected static function createKernel(array $options = []): KernelInterface
    {
        $config = $options['medzuch_jwt'] ?? self::configuration();
        $config = is_array($config) ? $config : [];

        return true === ($options['secured'] ?? false) ? new SecuredKernel($config) : new TestKernel($config);
    }

    #[TestDox('a token bound to the certificate the request presented is accepted')]
    public function testMatchingCertificateIsAccepted(): void
    {
        self::bootKernel();
        self::presenting(server: ['SSL_CLIENT_CERT' => self::certificate('alice')]);

        $badge = self::handler()->getUserBadgeFrom(self::tokenBoundTo('alice'));

        self::assertSame('user-42', $badge->getUserIdentifier());
        self::assertSame([], self::listener()->rejected);
    }

    #[TestDox('a token bound to another certificate is refused as certificate_mismatch, on the event too')]
    public function testOtherCertificateIsRefused(): void
    {
        self::bootKernel();
        self::presenting(server: ['SSL_CLIENT_CERT' => self::certificate('mallory')]);

        self::assertSame(RejectionReason::CertificateMismatch, self::refusalReason(self::tokenBoundTo('alice')));
        self::assertCount(1, self::listener()->rejected);
        self::assertSame(RejectionReason::CertificateMismatch, self::listener()->rejected[0]->reason);
    }

    #[TestDox('a bound token on a request with no certificate is refused as certificate_missing')]
    public function testNoCertificateIsRefused(): void
    {
        self::bootKernel();
        self::presenting();

        self::assertSame(RejectionReason::CertificateMissing, self::refusalReason(self::tokenBoundTo('alice')));
    }

    #[TestDox('with no request in flight there is no certificate, which is what jwt:token:inspect meets')]
    public function testNoRequestAtAll(): void
    {
        self::bootKernel();

        $failure = self::refuse(self::tokenBoundTo('alice'));

        self::assertInstanceOf(RejectedTokenException::class, $failure);
        self::assertSame(RejectionReason::CertificateMissing, $failure->reason);
        self::assertStringContainsString('there is no request', $failure->getMessage());
    }

    #[TestDox('a certificate that cannot be read is missing, not keys_unavailable')]
    public function testUnreadableCertificateIsMissing(): void
    {
        self::bootKernel();
        self::presenting(server: ['SSL_CLIENT_CERT' => "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----"]);

        // The library throws InvalidKeyException for this, and the handler's
        // own mapping would file that beside an unreachable issuer.
        self::assertSame(RejectionReason::CertificateMissing, self::refusalReason(self::tokenBoundTo('alice')));
    }

    #[TestDox('a chain is refused rather than reduced to its first certificate')]
    public function testChainIsRefused(): void
    {
        self::bootKernel();
        self::presenting(server: ['SSL_CLIENT_CERT' => self::certificate('alice') . "\n" . self::certificate('issuing-ca')]);

        self::assertSame(RejectionReason::CertificateMissing, self::refusalReason(self::tokenBoundTo('alice')));
    }

    #[TestDox('an unbound token is refused by default')]
    public function testUnboundTokenIsRefusedByDefault(): void
    {
        self::bootKernel();
        self::presenting(server: ['SSL_CLIENT_CERT' => self::certificate('alice')]);

        $failure = self::refuse(self::token());

        self::assertInstanceOf(RejectedTokenException::class, $failure);
        self::assertSame(RejectionReason::ClaimsRefused, $failure->reason);
        self::assertStringContainsString('accepts only certificate-bound tokens', $failure->getMessage());
    }

    #[TestDox('required: false accepts an unbound token, certificate or not')]
    public function testUnboundTokenWhenNotRequired(): void
    {
        self::bootKernel(['medzuch_jwt' => self::configuration(['server' => 'SSL_CLIENT_CERT', 'required' => false])]);
        self::presenting();

        self::assertSame('user-42', self::handler()->getUserBadgeFrom(self::token())->getUserIdentifier());
    }

    #[TestDox('required: false still holds a bound token to its certificate')]
    public function testBoundTokenWhenNotRequired(): void
    {
        self::bootKernel(['medzuch_jwt' => self::configuration(['server' => 'SSL_CLIENT_CERT', 'required' => false])]);

        self::presenting();
        self::assertSame(RejectionReason::CertificateMissing, self::refusalReason(self::tokenBoundTo('alice')));

        self::presenting(server: ['SSL_CLIENT_CERT' => self::certificate('mallory')]);
        self::assertSame(RejectionReason::CertificateMismatch, self::refusalReason(self::tokenBoundTo('alice')));
    }

    /**
     * @param array<string, mixed> $mtls
     */
    #[DataProvider('eitherRequirement')]
    #[TestDox('a token bound to a DPoP key is refused, whatever "required" says ($_dataName)')]
    public function testTokenBoundToSomethingElse(array $mtls): void
    {
        self::bootKernel(['medzuch_jwt' => self::configuration($mtls)]);
        self::presenting(server: ['SSL_CLIENT_CERT' => self::certificate('alice')]);

        $token = self::token(static fn(AccessTokenBuilder $b): AccessTokenBuilder => $b->confirmedBy(Confirmation::jwkThumbprint(self::thumbprint('alice'))));

        self::assertSame(RejectionReason::ClaimsRefused, self::refusalReason($token));
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function eitherRequirement(): iterable
    {
        yield 'required' => [['server' => 'SSL_CLIENT_CERT']];
        yield 'not required' => [['server' => 'SSL_CLIENT_CERT', 'required' => false]];
    }

    #[TestDox('a cnf this consumer cannot read at all is claims_refused')]
    public function testMalformedConfirmation(): void
    {
        self::bootKernel();
        self::presenting(server: ['SSL_CLIENT_CERT' => self::certificate('alice')]);

        $token = self::token(static fn(AccessTokenBuilder $b): AccessTokenBuilder => $b->withClaim('cnf', ['x5t#S256' => 'not-a-thumbprint']));

        self::assertSame(RejectionReason::ClaimsRefused, self::refusalReason($token));
    }

    #[TestDox('nginx\'s percent-encoded PEM is read as the same certificate')]
    public function testPercentEncodedPem(): void
    {
        self::bootKernel();
        self::presenting(server: ['SSL_CLIENT_CERT' => rawurlencode(self::certificate('alice'))]);

        self::assertSame('user-42', self::handler()->getUserBadgeFrom(self::tokenBoundTo('alice'))->getUserIdentifier());
    }

    #[TestDox('a header from a trusted proxy is believed')]
    public function testHeaderFromTrustedProxy(): void
    {
        self::bootKernel(['medzuch_jwt' => self::configuration(['header' => self::HEADER])]);
        Request::setTrustedProxies([self::PROXY], Request::HEADER_X_FORWARDED_FOR);
        self::presenting(remote: self::PROXY, headers: [self::HEADER => rawurlencode(self::certificate('alice'))]);

        self::assertSame('user-42', self::handler()->getUserBadgeFrom(self::tokenBoundTo('alice'))->getUserIdentifier());
    }

    #[TestDox('the same header straight from a client is not believed')]
    public function testHeaderFromAnywhereElse(): void
    {
        self::bootKernel(['medzuch_jwt' => self::configuration(['header' => self::HEADER])]);
        Request::setTrustedProxies([self::PROXY], Request::HEADER_X_FORWARDED_FOR);

        // The certificate is the right one. What is wrong is who said so.
        self::presenting(remote: '192.0.2.7', headers: [self::HEADER => self::certificate('alice')]);

        $failure = self::refuse(self::tokenBoundTo('alice'));

        self::assertInstanceOf(RejectedTokenException::class, $failure);
        self::assertSame(RejectionReason::CertificateMissing, $failure->reason);
        self::assertStringContainsString('not come through a trusted proxy', $failure->getMessage());
    }

    #[TestDox('a header that arrived twice is not believed, even from a trusted proxy')]
    public function testHeaderTwice(): void
    {
        self::bootKernel(['medzuch_jwt' => self::configuration(['header' => self::HEADER])]);
        Request::setTrustedProxies([self::PROXY], Request::HEADER_X_FORWARDED_FOR);

        // A proxy that appends leaves the client's copy first, which is the
        // one a reader of the first value would believe.
        self::presenting(remote: self::PROXY, headers: [self::HEADER => [self::certificate('alice'), self::certificate('mallory')]]);

        self::assertSame(RejectionReason::CertificateMissing, self::refusalReason(self::tokenBoundTo('alice')));
    }

    #[TestDox('a header is read the way PHP delivers it, from its HTTP_* server variable')]
    public function testHeaderFromServerVariables(): void
    {
        self::bootKernel(['medzuch_jwt' => self::configuration(['header' => self::HEADER])]);
        Request::setTrustedProxies([self::PROXY], Request::HEADER_X_FORWARDED_FOR);

        self::presenting(server: ['HTTP_X_SSL_CLIENT_CERT' => rawurlencode(self::certificate('alice'))], remote: self::PROXY);
        self::assertSame('user-42', self::handler()->getUserBadgeFrom(self::tokenBoundTo('alice'))->getUserIdentifier());

        self::presenting(server: ['HTTP_X_SSL_CLIENT_CERT' => rawurlencode(self::certificate('alice'))], remote: '192.0.2.7');
        self::assertSame(RejectionReason::CertificateMissing, self::refusalReason(self::tokenBoundTo('alice')));
    }

    #[TestDox('a repeated header that PHP joined into one value is not one certificate')]
    public function testHeaderJoinedByComma(): void
    {
        self::bootKernel(['medzuch_jwt' => self::configuration(['header' => self::HEADER])]);
        Request::setTrustedProxies([self::PROXY], Request::HEADER_X_FORWARDED_FOR);

        // PHP-FPM keeps one string per header name, so the count check never
        // sees this pair. The PEM parser refusing a second block is what does.
        $joined = self::certificate('mallory') . ', ' . self::certificate('alice');
        self::presenting(server: ['HTTP_X_SSL_CLIENT_CERT' => $joined], remote: self::PROXY);

        $failure = self::refuse(self::tokenBoundTo('alice'));

        self::assertInstanceOf(RejectedTokenException::class, $failure);
        self::assertSame(RejectionReason::CertificateMissing, $failure->reason);
        self::assertStringContainsString('does not hold one client certificate', $failure->getMessage());
    }

    #[TestDox('a server variable from the environment is refused at build, since its name could not be checked')]
    public function testServerVariableFromEnvironment(): void
    {
        putenv(self::VARIABLE_ENV . '=REDIRECT_HTTP_X_SSL_CLIENT_CERT');

        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('cannot contain an environment variable');

        self::bootKernel(['medzuch_jwt' => self::configuration(['server' => '%env(' . self::VARIABLE_ENV . ')%'])]);
    }

    #[TestDox('RFC 9440\'s Client-Cert byte sequence is read as the DER it carries')]
    public function testRfc9440(): void
    {
        self::bootKernel(['medzuch_jwt' => self::configuration(['header' => 'Client-Cert', 'format' => 'rfc9440'])]);
        Request::setTrustedProxies([self::PROXY], Request::HEADER_X_FORWARDED_FOR);

        self::presenting(remote: self::PROXY, headers: ['Client-Cert' => ':' . base64_encode(self::der('alice')) . ':']);
        self::assertSame('user-42', self::handler()->getUserBadgeFrom(self::tokenBoundTo('alice'))->getUserIdentifier());

        // The PEM a different proxy would send is not a byte sequence.
        self::presenting(remote: self::PROXY, headers: ['Client-Cert' => self::certificate('alice')]);
        self::assertSame(RejectionReason::CertificateMissing, self::refusalReason(self::tokenBoundTo('alice')));
    }

    #[TestDox('a consumer without mtls accepts a bound token as it always has (DEC-10)')]
    public function testUnconfiguredConsumerIsUnchanged(): void
    {
        self::bootKernel(['medzuch_jwt' => self::configuration(null)]);

        self::assertSame('user-42', self::handler()->getUserBadgeFrom(self::tokenBoundTo('alice'))->getUserIdentifier());
    }

    #[TestDox('behind a dispatcher the consumer it routes to still holds the token to its certificate')]
    public function testBehindADispatcher(): void
    {
        $config = self::configuration();
        $config['dispatchers'] = ['tenants' => ['consumers' => ['api']]];

        self::bootKernel(['medzuch_jwt' => $config]);
        self::presenting(server: ['SSL_CLIENT_CERT' => self::certificate('mallory')]);

        $dispatcher = self::getContainer()->get('medzuch_jwt.dispatcher.tenants');
        self::assertInstanceOf(AccessTokenHandlerInterface::class, $dispatcher);

        try {
            $dispatcher->getUserBadgeFrom(self::tokenBoundTo('alice'));
            self::fail('the token should have been refused');
        } catch (RejectedTokenException $failure) {
            self::assertSame(RejectionReason::CertificateMismatch, $failure->reason);
        }
    }

    #[TestDox('through a real firewall: the right certificate is served, another one gets 401 invalid_token')]
    public function testThroughTheFirewall(): void
    {
        $client = self::createClient(['secured' => true, 'medzuch_jwt' => self::configuration()]);
        $token = self::tokenBoundTo('alice', subject: 'alice');

        $client->request('GET', '/api/whoami', server: [
            'HTTP_AUTHORIZATION' => 'Bearer ' . $token,
            'SSL_CLIENT_CERT' => self::certificate('alice'),
        ]);
        self::assertResponseIsSuccessful();

        $client->request('GET', '/api/whoami', server: [
            'HTTP_AUTHORIZATION' => 'Bearer ' . $token,
            'SSL_CLIENT_CERT' => self::certificate('mallory'),
        ]);

        $response = $client->getResponse();

        // RFC 8705 §3: a binding that does not hold is an invalid token.
        self::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        self::assertStringContainsString('error="invalid_token"', (string) $response->headers->get('WWW-Authenticate'));
    }

    /**
     * @param array<string, mixed> $mtls
     */
    #[DataProvider('unusableBlocks')]
    #[TestDox('an mtls block that names no single source is refused at build ($_dataName)')]
    public function testUnusableBlock(array $mtls, string $message): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage($message);

        self::bootKernel(['medzuch_jwt' => self::configuration($mtls)]);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function unusableBlocks(): iterable
    {
        yield 'neither' => [[], 'exactly one place'];
        yield 'both' => [['header' => self::HEADER, 'server' => 'SSL_CLIENT_CERT'], 'exactly one place'];
        yield 'header that is not a field name' => [['header' => 'X-Client Cert'], 'RFC 9110 §5.6.2 token'];
        yield 'server variable that is a request header' => [['server' => 'HTTP_X_SSL_CLIENT_CERT'], 'which any client can send'];
        yield 'server variable that is a redirected request header' => [['server' => 'REDIRECT_REDIRECT_HTTP_X_SSL_CLIENT_CERT'], 'which any client can send'];
        yield 'unknown format' => [['server' => 'SSL_CLIENT_CERT', 'format' => 'der'], 'format'];
    }

    /**
     * Pushes the request the handler will read its certificate from.
     *
     * @param array<string, string>                    $server
     * @param array<string, string|list<string>> $headers
     */
    private static function presenting(array $server = [], string $remote = '127.0.0.1', array $headers = []): void
    {
        $request = Request::create('https://api.test/reports', server: $server + ['REMOTE_ADDR' => $remote]);

        foreach ($headers as $name => $value) {
            $request->headers->set($name, $value);
        }

        $stack = self::getContainer()->get('request_stack');
        self::assertInstanceOf(RequestStack::class, $stack);

        do {
            $popped = $stack->pop();
        } while (null !== $popped);

        $stack->push($request);
    }

    private static function refusalReason(string $token): RejectionReason
    {
        $failure = self::refuse($token);

        self::assertInstanceOf(RejectedTokenException::class, $failure);

        return $failure->reason;
    }

    private static function refuse(string $token): AuthenticationException
    {
        try {
            self::handler()->getUserBadgeFrom($token);
        } catch (AuthenticationException $failure) {
            return $failure;
        }

        self::fail('the token should have been refused');
    }

    private static function handler(): AccessTokenHandler
    {
        $handler = self::getContainer()->get('medzuch_jwt.handler.api');
        self::assertInstanceOf(AccessTokenHandler::class, $handler);

        return $handler;
    }

    private static function listener(): RecordsVerification
    {
        $listener = self::getContainer()->get('test.verification_listener');
        self::assertInstanceOf(RecordsVerification::class, $listener);

        return $listener;
    }

    /**
     * @param array<string, mixed>|null $mtls null for a consumer with no block at all
     *
     * @return array<string, mixed>
     */
    private static function configuration(?array $mtls = ['server' => 'SSL_CLIENT_CERT']): array
    {
        $consumer = [
            'issuer' => self::ISSUER,
            'audience' => self::AUDIENCE,
            'keys' => ['default'],
            'allowed_algorithms' => ['HS256'],
        ];

        if (null !== $mtls) {
            $consumer['mtls'] = $mtls;
        }

        return [
            'clock' => 'test.frozen_clock',
            'keys' => ['default' => ['hmac' => self::SECRET]],
            'consumers' => ['api' => $consumer],
        ];
    }

    private static function tokenBoundTo(string $certificate, string $subject = 'user-42'): string
    {
        return self::token(
            static fn(AccessTokenBuilder $b): AccessTokenBuilder => $b->confirmedBy(Confirmation::certificateThumbprint(self::thumbprint($certificate))),
            $subject,
        );
    }

    /**
     * @param (callable(AccessTokenBuilder): AccessTokenBuilder)|null $shape
     */
    private static function token(?callable $shape = null, string $subject = 'user-42'): string
    {
        $profile = AccessTokenProfile::issuer(self::ISSUER, new Hs256(), HmacKey::fromBinary(self::SECRET, 'HS256'), FrozenClock::at(self::NOW));

        $builder = $profile->issue()
            ->subject($subject)
            ->audience(self::AUDIENCE)
            ->clientId('test-client')
            ->expiresIn(new DateInterval('PT1H'));

        return (string) (null === $shape ? $builder : $shape($builder))->build();
    }

    /** RFC 8705 §3.1, computed by OpenSSL rather than by the library. */
    private static function thumbprint(string $name): string
    {
        $digest = openssl_x509_fingerprint(self::certificate($name), 'sha256', true);
        self::assertIsString($digest);

        return rtrim(strtr(base64_encode($digest), '+/', '-_'), '=');
    }

    private static function der(string $name): string
    {
        $body = preg_replace('/-----(BEGIN|END) CERTIFICATE-----|\s+/', '', self::certificate($name));
        self::assertIsString($body);

        $der = base64_decode($body, true);
        self::assertIsString($der);

        return $der;
    }

    /**
     * A self-signed certificate, which RFC 8705 §2.2 allows a client to bind
     * a token to: the binding needs the certificate, not a chain above it.
     */
    private static function certificate(string $name): string
    {
        if (isset(self::$certificates[$name])) {
            return self::$certificates[$name];
        }

        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        self::assertNotFalse($key);

        $csr = openssl_csr_new(['commonName' => $name], $key, ['digest_alg' => 'sha256']);
        self::assertNotFalse($csr);
        self::assertNotTrue($csr);

        $certificate = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha256']);
        self::assertNotFalse($certificate);
        self::assertTrue(openssl_x509_export($certificate, $pem));
        self::assertIsString($pem);

        return self::$certificates[$name] = $pem;
    }
}

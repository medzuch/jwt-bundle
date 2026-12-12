<?php

declare(strict_types=1);

namespace Medzuch\JwtBundle\Tests\Functional;

use LogicException;
use Medzuch\Jwt\Exception\InvalidKeyException;
use Medzuch\Jwt\Jwt\Confirmation;
use Medzuch\JwtBundle\Command\CreateTokenCommand;
use Medzuch\JwtBundle\Event\JwtIssuingEvent;
use Medzuch\JwtBundle\Issuer\AccessTokenIssuer;
use Medzuch\JwtBundle\Issuer\ReservedClaims;
use Medzuch\JwtBundle\Issuer\TokenIssuance;
use Medzuch\JwtBundle\Security\AccessTokenHandler;
use Medzuch\JwtBundle\Security\RejectedTokenException;
use Medzuch\JwtBundle\Security\RejectionReason;
use Medzuch\JwtBundle\Test\TestTokenFactory;
use Medzuch\JwtBundle\Tests\Functional\App\RecordsIssuance;
use Medzuch\JwtBundle\Tests\Functional\App\SecuredKernel;
use Medzuch\JwtBundle\Tests\Functional\App\TenantClaims;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestDox;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;

/**
 * The issuing half of certificate-bound tokens (I10): `issue()` writes the
 * binding, and a consumer with `mtls` (C16) holds the token to it.
 *
 * Each binding is checked twice: against OpenSSL's thumbprint of the
 * certificate, and by the consumer that has to accept it.
 */
#[CoversClass(AccessTokenIssuer::class)]
#[CoversClass(TokenIssuance::class)]
#[CoversClass(ReservedClaims::class)]
#[CoversClass(JwtIssuingEvent::class)]
#[CoversClass(CreateTokenCommand::class)]
#[CoversClass(TestTokenFactory::class)]
final class CertificateBoundIssuanceTest extends KernelTestCase
{
    use GeneratesClientCertificates;
    use RestoresExceptionHandler;

    private const SECRET = 'a-shared-secret-of-at-least-32-bytes!';
    private const ISSUER = 'https://issuer.test';
    private const AUDIENCE = 'https://api.test';

    /** @var list<string> */
    private array $files = [];

    protected function tearDown(): void
    {
        foreach ($this->files as $file) {
            @unlink($file);
        }

        parent::tearDown();

        $this->restoreExceptionHandler();
    }

    /**
     * @param array<array-key, mixed> $options
     */
    protected static function createKernel(array $options = []): KernelInterface
    {
        $config = $options['medzuch_jwt'] ?? self::configuration();

        return new SecuredKernel(is_array($config) ? $config : [], issuanceHooks: true);
    }

    #[TestDox('issue() with a confirmation writes the certificate\'s thumbprint as cnf.x5t#S256')]
    public function testIssueBindsTheToken(): void
    {
        self::bootKernel();

        $token = self::issuer()->issue('user-7', confirmation: self::bindingTo('alice'));

        self::assertSame(['x5t#S256' => self::thumbprint('alice')], self::payload($token->value)['cnf'] ?? null);
    }

    #[TestDox('the bound token is accepted over the certificate it names, and refused over another')]
    public function testConsumerHoldsTheTokenToIt(): void
    {
        self::bootKernel();

        $token = self::issuer()->issue('user-7', confirmation: self::bindingTo('alice'))->value;

        self::presenting('alice');
        self::assertStringContainsString('user-7', self::handler()->getUserBadgeFrom($token)->getUserIdentifier());

        self::presenting('mallory');
        self::assertSame(RejectionReason::CertificateMismatch, self::refusalReason($token));
    }

    #[TestDox('a confirmation and a cnf claim in the same call are refused: a token is bound once')]
    public function testBindingTwiceIsRefused(): void
    {
        self::bootKernel();

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('pass the confirmation argument or a "cnf" claim, not both');

        self::issuer()->issue('user-7', claims: ['cnf' => ['jkt' => 'x']], confirmation: self::bindingTo('alice'));
    }

    #[TestDox('a confirmation replaces a cnf from configuration, as any argument of issue() does')]
    public function testConfirmationOverridesConfiguration(): void
    {
        self::bootKernel(['medzuch_jwt' => self::configuration(['cnf' => ['x5t#S256' => self::thumbprint('mallory')]])]);

        $token = self::issuer()->issue('user-7', confirmation: self::bindingTo('alice'));

        self::assertSame(['x5t#S256' => self::thumbprint('alice')], self::payload($token->value)['cnf'] ?? null);
    }

    #[TestDox('hooks see the binding: the provider on the issuance, the listeners in the claims')]
    public function testHooksSeeTheBinding(): void
    {
        self::bootKernel();

        $binding = self::bindingTo('alice');
        self::issuer()->issue('user-7', confirmation: $binding);

        self::assertSame($binding, self::provider()->seen?->confirmation);
        self::assertSame(['x5t#S256' => self::thumbprint('alice')], self::listener()->sawIssuing['cnf'] ?? null);
        self::assertSame(['x5t#S256' => self::thumbprint('alice')], self::listener()->issued?->claims['cnf'] ?? null);
    }

    #[TestDox('a provider cannot rebind a token the caller bound')]
    public function testProviderCannotRebind(): void
    {
        self::bootKernel();
        self::provider()->extra = ['cnf' => ['x5t#S256' => self::thumbprint('mallory')]];

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('Claim provider "' . TenantClaims::class . '" cannot set the reserved claim "cnf"');

        self::issuer()->issue('user-7', confirmation: self::bindingTo('alice'));
    }

    #[TestDox('a listener cannot remove the binding, which would make the token a bearer token')]
    public function testListenerCannotUnbind(): void
    {
        self::bootKernel();
        self::listener()->remove = ['cnf'];

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('A listener on JwtIssuingEvent cannot remove the reserved claim "cnf"');

        self::issuer()->issue('user-7', confirmation: self::bindingTo('alice'));
    }

    #[TestDox('a listener cannot rebind a bound token either')]
    public function testListenerCannotRebind(): void
    {
        self::bootKernel();
        self::listener()->adjust = ['cnf' => ['x5t#S256' => self::thumbprint('mallory')]];

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('A listener on JwtIssuingEvent cannot set the reserved claim "cnf"');

        self::issuer()->issue('user-7', confirmation: self::bindingTo('alice'));
    }

    /**
     * The 1.4 rule on purpose: only a binding passed to issue() is closed to
     * hooks. Closing a configured one too would break a listener that strips
     * `cnf` today, and belongs in a release that says so.
     */
    #[TestDox('a listener may still strip a configured cnf when issue() was given no confirmation')]
    public function testListenerMayStripAConfiguredCnf(): void
    {
        self::bootKernel(['medzuch_jwt' => self::configuration(['cnf' => ['x5t#S256' => self::thumbprint('alice')]])]);
        self::listener()->remove = ['cnf'];

        $token = self::issuer()->issue('user-7');
        self::assertArrayNotHasKey('cnf', self::payload($token->value));

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('A listener on JwtIssuingEvent cannot remove the reserved claim "cnf"');

        self::issuer()->issue('user-7', confirmation: self::bindingTo('alice'));
    }

    #[TestDox('without a confirmation, cnf stays open to hooks, as it was before I10')]
    public function testUnboundTokenLeavesCnfToHooks(): void
    {
        self::bootKernel();
        self::provider()->extra = ['cnf' => ['x5t#S256' => self::thumbprint('alice')]];

        $token = self::issuer()->issue('user-7');

        self::assertNull(self::provider()->seen?->confirmation);
        self::assertSame(['x5t#S256' => self::thumbprint('alice')], self::payload($token->value)['cnf'] ?? null);
    }

    #[TestDox('jwt:token:create --certificate mints a bound token')]
    public function testCommandBindsTheToken(): void
    {
        $tester = self::create(['--certificate' => $this->file(self::certificate('alice'))]);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode(), $tester->getDisplay());
        self::assertStringContainsString('x5t#S256 ' . self::thumbprint('alice'), $tester->getDisplay());

        $raw = self::create(['--certificate' => $this->file(self::certificate('alice')), '--raw' => true]);
        self::assertSame(['x5t#S256' => self::thumbprint('alice')], self::payload(trim($raw->getDisplay()))['cnf'] ?? null);
    }

    #[TestDox('jwt:token:create refuses a --certificate it cannot use ($_dataName)')]
    #[DataProvider('unusableCertificates')]
    public function testCommandRefusesACertificate(string $contents, string $message): void
    {
        $path = '' === $contents ? '/nonexistent/client.pem' : $this->file($contents);

        $tester = self::create(['--certificate' => $path]);

        self::assertSame(Command::INVALID, $tester->getStatusCode());
        self::assertStringContainsString($message, preg_replace('/\s+/', ' ', $tester->getDisplay()) ?? '');
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function unusableCertificates(): iterable
    {
        yield 'missing file' => ['', 'is not a readable file'];
        yield 'not a certificate' => ['-----BEGIN PRIVATE KEY-----', 'does not hold one'];
    }

    #[TestDox('jwt:token:create says nothing about a binding it did not make')]
    public function testCommandWithoutCertificateClaimsNothing(): void
    {
        $tester = self::create([]);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode(), $tester->getDisplay());
        self::assertStringNotContainsString('Bound to', $tester->getDisplay());
    }

    #[TestDox('jwt:token:create refuses a blank --certificate rather than minting unbound')]
    public function testCommandRefusesABlankCertificate(): void
    {
        $tester = self::create(['--certificate' => '']);

        self::assertSame(Command::INVALID, $tester->getStatusCode());
        self::assertStringContainsString('--certificate names a PEM file, and is not empty', $tester->getDisplay());
    }

    #[TestDox('jwt:token:create refuses --certificate together with --claim cnf')]
    public function testCommandRefusesTwoBindings(): void
    {
        $tester = self::create(['--certificate' => $this->file(self::certificate('alice')), '--claim' => ['cnf=x']]);

        self::assertSame(Command::INVALID, $tester->getStatusCode());
        self::assertStringContainsString('cannot be given with --claim cnf', preg_replace('/\s+/', ' ', $tester->getDisplay()) ?? '');
    }

    #[TestDox('TestTokenFactory::boundToCertificate() mints what an mtls consumer accepts')]
    public function testFactoryBindsTheToken(): void
    {
        self::bootKernel();

        $factory = TestTokenFactory::hmac(self::ISSUER, self::AUDIENCE, self::SECRET)->boundToCertificate(self::certificate('alice'));
        $token = $factory->token('user-7', claims: ['tenant' => 'acme']);

        self::assertSame(['x5t#S256' => self::thumbprint('alice')], self::payload($token)['cnf'] ?? null);

        self::presenting('alice');
        self::assertStringContainsString('user-7', self::handler()->getUserBadgeFrom($token)->getUserIdentifier());

        self::presenting('mallory');
        self::assertSame(RejectionReason::CertificateMismatch, self::refusalReason($token));
    }

    #[TestDox('TestTokenFactory: a cnf in $claims replaces the factory\'s binding, so a test can mint a bad one')]
    public function testFactoryClaimsOverrideTheBinding(): void
    {
        $token = TestTokenFactory::hmac(self::ISSUER, self::AUDIENCE, self::SECRET)
            ->boundToCertificate(self::certificate('alice'))
            ->token('user-7', claims: ['cnf' => ['jkt' => 'not-a-thumbprint']]);

        self::assertSame(['jkt' => 'not-a-thumbprint'], self::payload($token)['cnf'] ?? null);
    }

    #[TestDox('TestTokenFactory::boundToCertificate() refuses what is not one certificate')]
    public function testFactoryRefusesAChain(): void
    {
        $this->expectException(InvalidKeyException::class);

        TestTokenFactory::hmac(self::ISSUER, self::AUDIENCE, self::SECRET)
            ->boundToCertificate(self::certificate('alice') . self::certificate('mallory'));
    }

    private static function bindingTo(string $name): Confirmation
    {
        return Confirmation::certificateThumbprint(self::thumbprint($name));
    }

    private function file(string $contents): string
    {
        $path = tempnam(sys_get_temp_dir(), 'jwt-cert-');
        self::assertIsString($path);
        file_put_contents($path, $contents);

        return $this->files[] = $path;
    }

    /**
     * @param array<string, mixed> $options
     */
    private static function create(array $options): CommandTester
    {
        self::ensureKernelShutdown();
        $kernel = self::bootKernel();

        $application = new Application($kernel);
        $application->setAutoExit(false);

        $tester = new CommandTester($application->find('jwt:token:create'));
        $tester->execute(['subject' => 'user-7'] + $options);

        return $tester;
    }

    private static function presenting(string $certificate): void
    {
        $stack = self::getContainer()->get('request_stack');
        self::assertInstanceOf(RequestStack::class, $stack);

        do {
            $popped = $stack->pop();
        } while (null !== $popped);

        $stack->push(Request::create('https://api.test/reports', server: ['SSL_CLIENT_CERT' => self::certificate($certificate)]));
    }

    private static function refusalReason(string $token): RejectionReason
    {
        try {
            self::handler()->getUserBadgeFrom($token);
        } catch (AuthenticationException $failure) {
            self::assertInstanceOf(RejectedTokenException::class, $failure);

            return $failure->reason;
        }

        self::fail('the token should have been refused');
    }

    /**
     * @return array<string, mixed>
     */
    private static function payload(string $token): array
    {
        $segments = explode('.', $token);
        self::assertCount(3, $segments);

        $json = base64_decode(strtr($segments[1], '-_', '+/'), true);
        self::assertIsString($json);

        $claims = json_decode($json, true, flags: \JSON_THROW_ON_ERROR);
        self::assertIsArray($claims);

        /** @var array<string, mixed> $claims */
        return $claims;
    }

    private static function issuer(): AccessTokenIssuer
    {
        $issuer = self::getContainer()->get('medzuch_jwt.issuer.default');
        self::assertInstanceOf(AccessTokenIssuer::class, $issuer);

        return $issuer;
    }

    private static function handler(): AccessTokenHandler
    {
        $handler = self::getContainer()->get('medzuch_jwt.handler.api');
        self::assertInstanceOf(AccessTokenHandler::class, $handler);

        return $handler;
    }

    private static function provider(): TenantClaims
    {
        $provider = self::getContainer()->get('test.claims.tenant');
        self::assertInstanceOf(TenantClaims::class, $provider);

        return $provider;
    }

    private static function listener(): RecordsIssuance
    {
        $listener = self::getContainer()->get('test.issuance_listener');
        self::assertInstanceOf(RecordsIssuance::class, $listener);

        return $listener;
    }

    /**
     * @param array<string, mixed> $issuerClaims the issuer's static `claims`
     *
     * @return array<string, mixed>
     */
    private static function configuration(array $issuerClaims = []): array
    {
        return [
            'keys' => ['default' => ['hmac' => self::SECRET]],
            'issuers' => ['default' => [
                'issuer' => self::ISSUER,
                'key' => 'default',
                'client_id' => 'test-client',
                'audience' => self::AUDIENCE,
                'claims' => $issuerClaims,
            ]],
            'consumers' => ['api' => [
                'issuer' => self::ISSUER,
                'audience' => self::AUDIENCE,
                'keys' => ['default'],
                'allowed_algorithms' => ['HS256'],
                'user' => ['mode' => 'custom', 'factory' => 'test.user_factory'],
                'mtls' => ['server' => 'SSL_CLIENT_CERT'],
            ]],
        ];
    }
}

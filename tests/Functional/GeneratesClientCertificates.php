<?php

declare(strict_types=1);

namespace Medzuch\JwtBundle\Tests\Functional;

/**
 * Client certificates for the RFC 8705 tests, generated per run and cached per
 * name within a class.
 *
 * The thumbprint is OpenSSL's, not the library's, so a test cannot pass by
 * agreeing with the code under test about how a thumbprint is spelled.
 */
trait GeneratesClientCertificates
{
    /** @var array<string, string> PEM by name, one key pair and one certificate each */
    private static array $certificates = [];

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

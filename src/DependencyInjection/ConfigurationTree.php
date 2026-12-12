<?php

declare(strict_types=1);

namespace Medzuch\JwtBundle\DependencyInjection;

use Medzuch\Jwt\Diagnostics\LogLevels;
use Medzuch\Jwt\Jwt\ValidatorBuilder;
use Medzuch\JwtBundle\Algorithm\ContentEncryptionAlgorithms;
use Medzuch\JwtBundle\Algorithm\KeyManagementAlgorithms;
use Medzuch\JwtBundle\Algorithm\SigningAlgorithms;
use Medzuch\JwtBundle\Issuer\ReservedClaims;
use Medzuch\JwtBundle\Security\Binding\CertificateBinding;
use Medzuch\JwtBundle\Security\Http\Challenge;
use Medzuch\JwtBundle\Security\Verification\NestedTokenVerifier;
use Symfony\Component\Config\Definition\Builder\ArrayNodeDefinition;
use Symfony\Component\Config\Definition\Builder\NodeBuilder;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;

/**
 * The `medzuch_jwt` configuration tree.
 *
 * Every node's `info()` is what `config:dump-reference` prints, so this class
 * doubles as the reference an application reads from its own console. That is
 * why those strings stay tutorial where the rest of `src/` does not.
 *
 * @internal
 */
final class ConfigurationTree
{
    public static function define(DefinitionConfigurator $definition): void
    {
        $root = $definition->rootNode();

        // Narrowed rather than assumed: `rootNode()` declares NodeDefinition on
        // every supported major and only Symfony 8 annotates a conditional
        // return type on top of it. DEC-2 keeps `treatPhpDocTypesAsCertain` off
        // for this line.
        \assert($root instanceof ArrayNodeDefinition);

        $children = $root->children();

        self::configureGlobals($children);
        self::configureKeys($children);
        self::configureJweKeys($children);
        self::configureRemoteJwks($children);
        self::configureIssuers($children);
        self::configureConsumers($children);
        self::configureDispatchers($children);
        self::configureTokenExtractors($children);
        self::configureIdTokens($children);
        self::configureIdTokenIssuers($children);
        self::configureSecurityEvents($children);
        self::configureJwks($children);
        self::configureMetadata($children);
    }

    /**
     * The diagnostics this bundle can emit, as a configuration option, the
     * constructor argument it sets on {@see LogLevels}, what it covers, and
     * the level somebody plausibly wants — which is not the same one for every
     * category: raising an accepted token to `info` is auditing, raising a
     * refusal to `warning` is alerting.
     *
     * All seven the library emits. The last two arrived with C12: until a
     * consumer could be given a `jwe` block there was nothing to decrypt, and
     * an option for a category nothing emits is a level that never applies to
     * anything.
     */
    public const LOG_LEVELS = [
        'accepted' => ['accepted', 'A token that passed every check. `debug` by default, because on a busy API this is one line per request.', 'info'],
        'verification_failed' => ['verificationFailed', 'Signature, algorithm allowlist, or key resolution while verifying — an integrity problem rather than a policy one. `warning` by default.', 'error'],
        'claim_rejected' => ['claimRejected', 'A properly signed token whose claims are refused: expired, not yet valid, wrong issuer or audience, a missing required claim, a profile rule. `notice` by default, because this is the ordinary cost of short lifetimes.', 'info'],
        'key_resolution' => ['keyResolution', 'A remote JWK Set fetched, served from cache, or refreshed. `debug` by default.', 'info'],
        'key_resolution_failed' => ['keyResolutionFailed', 'A remote JWK Set that could not be fetched or parsed — an outage on one side or the other. `warning` by default.', 'critical'],
        'decrypted' => ['decrypted', 'An encrypted token whose outer JWE decrypted and authenticated, before anything inside it was read. `debug` by default; read only where a consumer configures `jwe`.', 'info'],
        'decryption_failed' => ['decryptionFailed', 'An encrypted token that would not decrypt: the wrong key, or ciphertext that has been altered since it was written. `warning` by default, and the one category here that is never the ordinary cost of anything.', 'critical'],
    ];

    /** Named because the registration compares against it to catch a prefix nothing would read. */
    public const DEFAULT_DENYLIST_PREFIX = 'medzuch_jwt.revoked.';

    private static function configureGlobals(NodeBuilder $children): void
    {
        $children->scalarNode('clock')
            ->defaultNull()
            ->info('Service id of a PSR-20 clock. Null uses the library\'s SystemClock.')
            ->example('app.frozen_clock')
            ->validate()
                ->ifTrue(static fn(mixed $value): bool => null !== $value && (!\is_string($value) || '' === trim($value)))
                ->thenInvalid('medzuch_jwt.clock must be a non-empty service id, got %s')
            ->end();

        $levels = $children->arrayNode('log_levels')
            ->addDefaultsIfNotSet()
            ->info('The PSR-3 level each kind of diagnostic is emitted at. The library decides the level; your logger decides whether to record it — so this is how a resource server stops paying for a line per accepted token, or starts alerting on refusals. Unset, each keeps the library\'s default. Read only where a `logger` is configured.')
            ->children();

        foreach (self::LOG_LEVELS as $option => [, $info, $example]) {
            $levels->scalarNode($option)
                ->defaultNull()
                ->info($info)
                ->example($example)
                ->validate()
                    ->ifTrue(static fn(mixed $value): bool => null !== $value && !in_array($value, LogLevels::all(), true))
                    ->thenInvalid('medzuch_jwt.log_levels.' . $option . ' must be one of the eight PSR-3 levels (' . implode(', ', LogLevels::all()) . '). Got %s')
                ->end()
                ->end();
        }

        $levels->end();

        $children->scalarNode('logger')
            ->defaultNull()
            ->info('Service id of a PSR-3 logger. Null disables logging entirely.')
            ->example('monolog.logger.jwt')
            ->validate()
                ->ifTrue(static fn(mixed $value): bool => null !== $value && (!\is_string($value) || '' === trim($value)))
                ->thenInvalid('medzuch_jwt.logger must be a non-empty service id, got %s')
            ->end();
    }

    private static function configureKeys(NodeBuilder $children): void
    {
        $key = $children->arrayNode('keys')
            ->info('Named keys, referenced by name from consumers, issuers, ID token registrations, security event streams and the published JWK Set.')
            ->useAttributeAsKey('name')
            ->arrayPrototype()
            ->children();

        self::declareKeySource(
            $key,
            'hmac',
            'Shared secret, at least 32/48/64 bytes for HS256/384/512 (RFC 8725 §3.5). Use an env reference; %env(base64:NAME)% decodes a base64 secret. The length cannot be checked at build: the secret stays an env reference so it never reaches a container parameter, so a short one fails when the key is first used.',
            '%env(JWT_SECRET)%',
        );

        self::declareKeySource(
            $key,
            'pem_private',
            'Signing key: a path to a PEM file, or the PEM itself. Told apart by the armour, so a value beginning with -----BEGIN is read as the key rather than as a filename.',
            '%kernel.project_dir%/config/jwt/private.pem',
        );

        self::declareKeySource(
            $key,
            'pem_public',
            'Verification key, same two spellings. A consumer needs this half; the private one cannot stand in for it.',
            '%kernel.project_dir%/config/jwt/public.pem',
        );

        self::declareKeySource(
            $key,
            'jwk_private',
            'Signing key as a JWK: a path to a JSON file, or the JSON itself. The only source for EdDSA, which has no PEM representation. What the document states — "alg", "kid", "use" — has to agree with what is configured here.',
            '%kernel.project_dir%/config/jwt/private.jwk.json',
        );

        self::declareKeySource(
            $key,
            'jwk_public',
            'Verification key as a JWK, same two spellings. A document carrying "d" is refused: that is the private half, and the JWKS endpoint would publish it.',
            '%kernel.project_dir%/config/jwt/public.jwk.json',
        );

        self::declareKeySource(
            $key,
            'pem_passphrase',
            'Passphrase for an encrypted private PEM. Use an env reference.',
            '%env(JWT_KEY_PASSPHRASE)%',
        );

        $key->enumNode('algorithm')
            ->values(SigningAlgorithms::names())
            ->defaultValue('HS256')
            ->info('The algorithm this key is bound to. A key verifies nothing else, and the algorithm decides what material the key must be.')
            ->end();

        $key->scalarNode('kid')
            ->defaultNull()
            ->info('Key id published in the token header. Required once two keys share an algorithm.')
            ->validate()
                ->ifTrue(static fn(mixed $value): bool => '' === $value)
                ->thenInvalid('A key\'s "kid" cannot be the empty string; omit it instead.')
            ->end()
            ->end();
    }

    /**
     * The keys an encrypted token is read with (C12).
     *
     * A registry of its own rather than a sixth source under `keys`, because a
     * key that decrypts and a key that verifies a signature are two keys. RFC
     * 7517 §4.2 asks that one key serve one purpose, `keys` binds every entry
     * to an algorithm from a registry with no JWE names in it, and the JWK Set
     * publisher would have to learn to skip whatever it found here.
     *
     * Every scheme this release accepts takes a shared secret, so `secret` is
     * the only source. What the secret has to *be* comes from `algorithm`, and
     * the two spellings are not interchangeable: a wrapping key is bound to
     * the `alg` that wraps with it, while a `dir` key is the Content
     * Encryption Key itself and is bound to the `enc` it is a key for.
     */
    private static function configureJweKeys(NodeBuilder $children): void
    {
        $key = $children->arrayNode('jwe_keys')
            ->info('Named keys for encrypted tokens, referenced by name from a "jwe" block on a consumer, which decrypts with them, or on an issuer, which encrypts with them. Separate from `keys`: those sign and verify, these encrypt and decrypt, and one key should not do both (RFC 7517 §4.2).')
            ->useAttributeAsKey('name')
            ->arrayPrototype()
            ->children();

        $key->scalarNode('secret')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('Shared secret, as raw bytes. Its length is fixed by "algorithm" — 16/24/32 bytes for the A128/A192/A256 names, and 32/48/64 for the CBC-HS family, which carries a MAC half (RFC 7518 §5.2.2.1). Use an env reference; a secret is bytes rather than text, so %env(base64:NAME)% is the spelling that survives one. The length cannot be checked while the container is built — the secret is still an env reference then — so a wrong one fails when the key is first built, which `jwt:config:check` is where to do deliberately.')
            ->example('%env(base64:JWT_JWE_SECRET)%')
            ->end();

        $key->enumNode('algorithm')
            ->values(self::jweKeyAlgorithms())
            ->isRequired()
            ->info('What this key is made of. For key wrapping, the `alg` it wraps with (A128KW…A256GCMKW). For "dir", the key is the Content Encryption Key rather than something that wraps one, so name the `enc` it is a key for (A128GCM…A256CBC-HS512) — "dir" itself is not a value here, because no key is made of it.')
            ->example('A256KW')
            ->end();

        $key->scalarNode('kid')
            ->defaultNull()
            ->info('Key id in the token\'s outer header: written there by an issuer sealing with this key, and what a consumer selects on. Required as soon as two of a consumer\'s keys share an algorithm — and for "dir" always, because a resolver falling back to the header\'s `alg` would be looking for a key bound to "dir", which no key is.')
            ->validate()
                ->ifTrue(static fn(mixed $value): bool => '' === $value)
                ->thenInvalid('A key\'s "kid" cannot be the empty string; omit it instead.')
            ->end()
            ->end();
    }

    /**
     * What a `jwe_keys` entry may be bound to: everything that wraps a key,
     * and everything that encrypts content. Not `dir`, which names how the two
     * sides agree on a key rather than any key material of its own.
     *
     * @return list<string>
     */
    private static function jweKeyAlgorithms(): array
    {
        return [
            ...array_values(array_diff(KeyManagementAlgorithms::names(), [KeyManagementAlgorithms::DIRECT])),
            ...ContentEncryptionAlgorithms::names(),
        ];
    }

    /**
     * A key set the bundle does not hold: an issuer publishes it, the
     * application fetches it. Named at the top level rather than spelled out
     * inside a consumer, because two consumers of the same identity provider
     * are the ordinary case and they should share one cache entry and one
     * refresh window, not race each other for them.
     */
    private static function configureRemoteJwks(NodeBuilder $children): void
    {
        $set = $children->arrayNode('remote_jwks')
            ->info('Named remote JWK Sets, referenced by name from anything that verifies: consumers, ID token registrations and security event consumers.')
            ->useAttributeAsKey('name')
            ->arrayPrototype()
            ->children();

        // Not `isRequired()` on either: the set needs exactly one of them, and
        // a tree that demanded `uri` could never accept `discovery`. The guard
        // makes the choice at container build, where it can say which two
        // options are in conflict rather than which one node is missing.
        // Blankness is checked in ConfigurationGuard rather than here, unlike
        // every other optional string in this tree. Both of these are the kind
        // of value an application assembles from the environment, and a
        // `validate()` closure runs during ValidateEnvPlaceholdersPass against
        // a dummy empty string — so the check would refuse `%env(...)%`, which
        // is the recommended way to write them.
        $set->scalarNode('uri')
            ->defaultNull()
            ->info('The issuer\'s `jwks_uri`. HTTPS only: fetching verification keys over a channel an attacker can rewrite defeats the point (RFC 8725 §3.10). Never taken from a token\'s `jku`. Give this or "discovery", not both.')
            ->example('https://idp.example.com/.well-known/jwks.json')
            ->end();

        $set->scalarNode('discovery')
            ->defaultNull()
            ->info('The issuer identifier, for reading `jwks_uri` from its `/.well-known/openid-configuration` instead of hard-coding it (K7). HTTPS only, and the document has to name this same issuer back (OIDC Discovery §4.3). Use it when the provider may move the endpoint; use "uri" when it may not.')
            ->example('https://idp.example.com')
            ->end();

        $set->scalarNode('http_client')
            ->defaultValue('psr18.http_client')
            ->cannotBeEmpty()
            ->info('Service id of a PSR-18 client. Symfony registers `psr18.http_client` once `psr/http-client` is installed and `framework.http_client` is enabled. Connection and response timeouts belong to the client: this bundle cannot impose a socket timeout on one it does not own. So does redirect policy — a client that follows a cross-origin redirect changes which host answered, which no check here can see.')
            ->end();

        self::declareOptionalName(
            $set,
            'request_factory',
            'Service id of a PSR-17 request factory. Null uses the client, which is right for Symfony\'s `psr18.http_client` — it is a factory as well — and wrong for a client that is not.',
            'nyholm.psr7.psr17_factory',
        );

        self::declareOptionalName($set, 'cache_pool', 'Service id of a PSR-6 cache pool, wrapped for the PSR-16 interface the resolver takes. This is the Symfony-shaped answer: `cache.app` is a pool.', 'cache.app');
        self::declareOptionalName($set, 'cache', 'Service id of a PSR-16 cache, used as it is. For an application that already has one; otherwise use "cache_pool".', 'app.jwks_cache');

        // The library refuses zero for all three, and it is right to: a
        // lifetime of zero is a fetch per token, and a refresh window of zero
        // is the amplifier the window exists to prevent. `min(1)` says so here
        // rather than letting a configuration the tree accepted fail inside a
        // service factory.
        $set->integerNode('cache_ttl')
            ->defaultValue(300)
            ->min(1)
            ->info('Seconds a fetched document is cached — the key set, and the discovery document that names it when "discovery" is used. The common path never touches the network. Zero is refused: it would fetch the set for every token.')
            ->end();

        $set->integerNode('min_refresh')
            ->defaultValue(60)
            ->min(1)
            ->info('Shortest interval between refetches when a token names a `kid` the cached set does not have. Without it, a stream of tokens bearing unknown kids is an amplifier pointed at the issuer.')
            ->end();

        $set->integerNode('max_body_bytes')
            ->defaultValue(256 * 1024)
            ->min(1)
            ->info('Responses larger than this are refused before parsing, so a hostile or broken endpoint cannot exhaust memory.')
            ->end();
    }

    /**
     * An optional reference to something named elsewhere — a service id, or a
     * name from another section.
     *
     * `cannotBeEmpty()` is not what these want: null is their default and
     * their way of saying "not configured", and `cannotBeEmpty()` refuses it
     * when written out, so `remote_jwks: ~` would fail with a message about
     * emptiness rather than being the no-op it reads as. What is refused is a
     * blank string, which is a name nobody meant to write.
     */
    private static function declareOptionalName(NodeBuilder $node, string $name, string $info, string $example): void
    {
        $node->scalarNode($name)
            ->defaultNull()
            ->info($info)
            ->example($example)
            ->validate()
                ->ifTrue(static fn(mixed $value): bool => is_string($value) && '' === trim($value))
                ->thenInvalid('medzuch_jwt.' . $name . ' cannot be blank; omit it instead. Got %s')
            ->end()
            ->end();
    }

    /**
     * Named token extractors, for the firewall to reference by service id.
     *
     * Only the cookie one lives here: Symfony ships extractors for the
     * `Authorization` header, the query string and a form-encoded body, and a
     * fourth spelling of those would be a name to learn for no gain. What it
     * does not ship is the one a browser needs, which is why this exists.
     */
    private static function configureTokenExtractors(NodeBuilder $children): void
    {
        $extractor = $children->arrayNode('token_extractors')
            ->info('Named token extractors. Reference them from a firewall\'s `access_token.token_extractors`, beside Symfony\'s own security.access_token_extractor.header, .query_string and .request_body.')
            ->useAttributeAsKey('name')
            ->arrayPrototype()
            ->children();

        $extractor->scalarNode('cookie')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('Name of the cookie carrying the token. A `__Host-` prefix is worth having: it makes the browser refuse the cookie unless it is Secure, path-wide and unscoped to a domain, which stops a subdomain from setting one.')
            ->example('__Host-jwt')
            ->validate()
                // A name outside the RFC 6265 §4.1.1 token set is one no
                // browser will ever send under, so the extractor would sit
                // there matching nothing — a build error says that now instead
                // of leaving an authentication that never fires.
                ->ifTrue(static fn(mixed $value): bool => is_string($value) && 1 !== preg_match('/^[!#$%&\'*+\-.^_`|~0-9A-Za-z]+$/', $value))
                // The character list is escaped for sprintf, which thenInvalid()
                // runs the message through: a bare %& is a format specifier.
                ->thenInvalid('A cookie name must be an RFC 6265 §4.1.1 token: letters, digits and !#$%%&\'*+-.^_`|~, with no spaces or separators. A name outside that set is never sent by a browser. Got %s')
            ->end()
            ->end();

        $extractor->booleanNode('same_site_only')
            ->defaultFalse()
            ->info('Ignore the cookie when the browser reports the request as cross-site (`Sec-Fetch-Site`). Defence in depth against CSRF, not a defence: a request without the header — an API client, an older browser — is not judged, so state-changing routes still need their own protection.')
            ->end();
    }

    /**
     * An OIDC relying-party registration: which provider, which client, and
     * what to verify their ID tokens with.
     *
     * Separate from `consumers` rather than a mode of it, because the two
     * produce different things. A consumer is wired into a firewall; an ID
     * token is not a bearer credential and gets no handler, so putting them in
     * one section would make the wrong wiring a one-word change.
     */
    private static function configureIdTokens(NodeBuilder $children): void
    {
        $idToken = $children->arrayNode('id_tokens')
            ->info('Named OIDC relying-party registrations. Each verifies ID tokens from one provider, for one client.')
            ->useAttributeAsKey('name')
            ->arrayPrototype()
            ->children();

        $idToken->scalarNode('issuer')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('The only `iss` accepted, exactly as the provider publishes it.')
            ->example('https://idp.example.com')
            ->end();

        $idToken->scalarNode('client_id')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('This application\'s client id at the provider. It is the audience an ID token must name, and the `azp` it must name when it names more than one (OIDC Core §3.1.3.7).')
            ->example('%env(OIDC_CLIENT_ID)%')
            ->end();

        $keys = $idToken->arrayNode('keys');
        $keys->info('Names from the `keys` section. Optional only when "remote_jwks" is given; with both, these are tried first.');
        $keys->scalarPrototype()->cannotBeEmpty()->end();
        self::rejectMaps($keys, 'id_tokens.*.keys');

        self::declareOptionalName(
            $idToken,
            'remote_jwks',
            'Name from the `remote_jwks` section. The ordinary way to verify a provider\'s ID tokens: they rotate their keys on their own schedule.',
            'partner_idp',
        );

        $algorithms = $idToken->arrayNode('allowed_algorithms');
        $algorithms->info('JOSE `alg` values accepted. Anything else is refused before a signature is checked.');
        $algorithms->enumPrototype()->values(SigningAlgorithms::names())->end();
        $algorithms->isRequired();
        $algorithms->requiresAtLeastOneElement();
        self::rejectMaps($algorithms, 'id_tokens.*.allowed_algorithms');

        $idToken->integerNode('leeway')
            ->defaultValue(0)
            ->min(0)
            ->max(ValidatorBuilder::LEEWAY_CEILING_SECONDS)
            ->info('Clock-skew tolerance in seconds for exp/nbf/iat. The ceiling is the library\'s.')
            ->end();
    }

    /**
     * The other end of the OIDC pair (I6): an application acting as the
     * provider, minting the ID tokens `id_tokens` verifies elsewhere.
     *
     * A section of its own rather than a block inside `id_tokens`, because
     * that one is a relying-party registration — somebody else's provider,
     * somebody else's keys — and the two would read as modes of one thing.
     * Restructuring `id_tokens` into issuers and consumers, as
     * `security_events` is shaped, is what this would otherwise have been; it
     * is not available, because `id_tokens.<name>` is configuration an
     * application has already written and moving it would break it.
     *
     * `client_id` is not required here. A provider mints for whichever relying
     * party asked, so the audience belongs to the request; naming one is for
     * the application that serves a single client and should not repeat it at
     * every call.
     */
    private static function configureIdTokenIssuers(NodeBuilder $children): void
    {
        $issuer = $children->arrayNode('id_token_issuers')
            ->info('Named OIDC provider identities: this application minting ID tokens for relying parties. The mirror of `id_tokens`, which verifies somebody else\'s. Each signs with one key, as one `iss`.')
            ->useAttributeAsKey('name')
            ->arrayPrototype()
            ->children();

        $issuer->scalarNode('issuer')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('The `iss` every ID token from here carries, and what a relying party pins. The same identifier this application publishes as `metadata.issuer` where it publishes one (RFC 8414).')
            ->example('%env(APP_URL)%')
            ->end();

        $issuer->scalarNode('key')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('Name from the `keys` section, whose private half signs. Relying parties fetch the public half, so this is normally an asymmetric key published under `jwks` — a shared secret would have to be given to every client, and then every client could mint identities.')
            ->example('signing')
            ->end();

        $issuer->integerNode('ttl')
            ->defaultValue(300)
            ->min(1)
            ->info('Lifetime in seconds. Shorter than an access token\'s by default: an ID token is read once, at the end of the flow that produced it, and is not a credential to be presented afterwards (OIDC Core §2).')
            ->end();

        self::declareOptionalName(
            $issuer,
            'client_id',
            'Default `aud`: the relying party an ID token is for. Optional, and null is the ordinary answer for a provider serving several clients — `issue()` takes the client id per token, and only falls back to this. Naming one is for the application with a single relying party.',
            '%env(OIDC_CLIENT_ID)%',
        );
    }

    /**
     * Both halves of RFC 8417 Security Event Tokens (C8, I7): the streams this
     * application transmits, and the transmitters it accepts deliveries from.
     *
     * Nested under one key rather than spelled flat beside `issuers` and
     * `consumers`, because a SET is a different thing from an access token and
     * the sections would read as modes of the same one. `set_` as a prefix was
     * the alternative and is worse here: this tree already uses "set" for a JWK
     * Set, so `set_issuers` would name the wrong noun in the file where
     * `remote_jwks` names the right one.
     *
     * Neither side takes a TTL. RFC 8417 §4.1.4 makes `exp` not meaningful for
     * a SET — an event is a statement about the past, not a credential with a
     * lifetime — and the library's builder offers no setter for it. What that
     * costs a receiver is replay detection on `jti`, which the README explains
     * rather than this tree pretending to configure.
     */
    private static function configureSecurityEvents(NodeBuilder $children): void
    {
        $events = $children->arrayNode('security_events')
            ->info('RFC 8417 Security Event Tokens: `issuers` transmits them, `consumers` receives them. Neither is a bearer credential, so neither is wired into a firewall.')
            ->addDefaultsIfNotSet()
            ->children();

        self::configureSecurityEventIssuers($events);
        self::configureSecurityEventConsumers($events);
    }

    private static function configureSecurityEventIssuers(NodeBuilder $events): void
    {
        $issuer = $events->arrayNode('issuers')
            ->info('Named event streams this application transmits. Each signs with one key, as one issuer.')
            ->useAttributeAsKey('name')
            ->arrayPrototype()
            ->children();

        $issuer->scalarNode('issuer')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('The `iss` every SET from this stream carries. Receivers pin it, so it is the identifier they were told to expect.')
            ->example('https://idp.example.com')
            ->end();

        $issuer->scalarNode('key')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('Name from the `keys` section, whose private half signs. A key with only a public half is refused at container build.')
            ->example('signing')
            ->end();

        $audience = $issuer->arrayNode('audience');
        $audience->info('The `aud` every SET from this stream names — the receivers subscribed to it. Optional: RFC 8417 §2.2 only RECOMMENDS the claim, and a caller can name it per SET instead.');
        $audience->beforeNormalization()->ifString()->then(static fn(string $value): array => [$value])->end();
        $audience->scalarPrototype()->cannotBeEmpty()->end();
        self::rejectMaps($audience, 'security_events.issuers.*.audience');
    }

    private static function configureSecurityEventConsumers(NodeBuilder $events): void
    {
        $consumer = $events->arrayNode('consumers')
            ->info('Named transmitters this application accepts SETs from. Each verifies deliveries from one issuer.')
            ->useAttributeAsKey('name')
            ->arrayPrototype()
            ->children();

        $consumer->scalarNode('issuer')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('The only `iss` accepted, exactly as the transmitter publishes it.')
            ->example('https://idp.example.com')
            ->end();

        $keys = $consumer->arrayNode('keys');
        $keys->info('Names from the `keys` section. Optional only when "remote_jwks" is given; with both, these are tried first.');
        $keys->scalarPrototype()->cannotBeEmpty()->end();
        self::rejectMaps($keys, 'security_events.consumers.*.keys');

        self::declareOptionalName(
            $consumer,
            'remote_jwks',
            'Name from the `remote_jwks` section. The ordinary way to verify a transmitter\'s SETs: they rotate their keys on their own schedule.',
            'partner_idp',
        );

        $algorithms = $consumer->arrayNode('allowed_algorithms');
        $algorithms->info('JOSE `alg` values accepted. Anything else is refused before a signature is checked.');
        $algorithms->enumPrototype()->values(SigningAlgorithms::names())->end();
        $algorithms->isRequired();
        $algorithms->requiresAtLeastOneElement();
        self::rejectMaps($algorithms, 'security_events.consumers.*.allowed_algorithms');

        // Blankness is checked in ConfigurationGuard rather than by a
        // `validate()` closure here, for the reason `remote_jwks` records: the
        // closure runs during ValidateEnvPlaceholdersPass against a dummy empty
        // string, so it would refuse `%env(APP_URL)%` — which is how the README
        // tells an application to write this.
        $consumer->scalarNode('audience')
            ->defaultNull()
            ->info('The `aud` a SET must name to be for this receiver. Null accepts whatever it names, which is right for a stream with one subscriber and wrong for a transmitter feeding several.')
            ->example('https://rp.example.com')
            ->end();

        $consumer->integerNode('leeway')
            ->defaultValue(0)
            ->min(0)
            ->max(ValidatorBuilder::LEEWAY_CEILING_SECONDS)
            ->info('Clock-skew tolerance in seconds for nbf/iat. There is no exp on a SET (RFC 8417 §4.1.4), so this forgives a transmitter whose clock runs ahead, and nothing else.')
            ->end();
    }

    private static function configureIssuers(NodeBuilder $children): void
    {
        $issuer = $children->arrayNode('issuers')
            ->info('Named issuers. Each mints tokens with exactly one key.')
            ->useAttributeAsKey('name')
            ->arrayPrototype()
            ->children();

        $issuer->scalarNode('issuer')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('Value of the `iss` claim, and what a consumer must expect.')
            ->end();

        $issuer->scalarNode('key')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('Name from the `keys` section. Its algorithm is the signing algorithm — a key is bound to one, so restating it here could only disagree.')
            ->end();

        $issuer->scalarNode('client_id')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('Value of the `client_id` claim, required by RFC 9068 §2.2.')
            ->end();

        $issuer->integerNode('ttl')
            ->defaultValue(900)
            ->min(1)
            ->info('Token lifetime in seconds. Short is the point: a bearer token cannot be recalled.')
            ->end();

        $audience = $issuer->arrayNode('audience');
        $audience->info('Value of the `aud` claim.');
        $audience->beforeNormalization()->castToArray()->end();
        $audience->scalarPrototype()->cannotBeEmpty()->end();
        $audience->isRequired();
        $audience->requiresAtLeastOneElement();
        self::rejectMaps($audience, 'issuers.*.audience');

        $claims = $issuer->arrayNode('claims');
        $claims->info('Static claims added to every token. A caller can override one; the profile\'s own claims cannot be overridden by either.');
        $claims->normalizeKeys(false);
        $claims->useAttributeAsKey('name');
        $claims->variablePrototype()->end();
        // The library routes registered claims through typed setters and
        // refuses them here, so this configuration would build a green
        // container and throw on the first token minted.
        $claims->validate()
            ->ifTrue(static fn(mixed $value): bool => is_array($value) && [] !== array_intersect(array_keys($value), ReservedClaims::REGISTERED))
            ->thenInvalid(sprintf(
                'Static claims cannot include the registered claims %s — they are set from configuration (`issuer`, `audience`, `ttl`) or by the profile. Got %%s',
                '"' . implode('", "', ReservedClaims::REGISTERED) . '"',
            ))
            ->end();

        self::configureIssuerEncryption($issuer);
    }

    /**
     * Sealing what an issuer mints: sign, then encrypt (I8), the mirror of the
     * `jwe` block a consumer reads with.
     *
     * Singular where that one is plural, and for the reason the reading side is
     * plural: a receiver has to accept every algorithm and key its senders
     * might still be using, while a sender picks one of each. Rotation is
     * therefore the other side's list growing first and this one name changing
     * afterwards.
     *
     * As on a consumer, the block carries no defaults, so an issuer that says
     * nothing about encryption has no `jwe` key at all — which is what lets the
     * registration ask whether the block was written rather than whether
     * everything in it is still at some default.
     */
    private static function configureIssuerEncryption(NodeBuilder $issuer): void
    {
        $jwe = $issuer->arrayNode('jwe')
            ->info('Seal this issuer\'s tokens: sign first, then encrypt the result as a JWE (RFC 7519 §5.2 nested JWT, §11.2 for the order). What the caller gets back is the sealed token; its `jti` and lifetime are unchanged, because encryption is what the token travels in rather than part of what it says. The recipient needs the matching key — a consumer of this application\'s own is configured with `consumers.*.jwe`.')
            ->children();

        $jwe->scalarNode('key')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('Name from the `jwe_keys` section: the key the recipient will decrypt with. One key, not a list — a sender uses the key it was told to use.')
            ->end();

        $jwe->enumNode('key_management')
            ->values(KeyManagementAlgorithms::names())
            ->isRequired()
            ->info('JOSE `alg` written into the outer header: how the recipient gets the key the claims are encrypted with (RFC 7518 §4). "dir" uses the configured key as that key; the rest wrap a fresh one with it. Must be what the key is for — a wrapping key is bound to the `alg` it wraps with, and a "dir" key to the `enc` below.')
            ->example('A256KW')
            ->end();

        $jwe->enumNode('content_encryption')
            ->values(ContentEncryptionAlgorithms::names())
            ->isRequired()
            ->info('JOSE `enc` written into the outer header: how the claims themselves are encrypted (RFC 7518 §5). All six are authenticated encryption; pick one the recipient allows.')
            ->example('A256GCM')
            ->end();

        $replicated = $jwe->arrayNode('replicated_claims');
        $replicated->info('Claims copied into the outer header as well, where an intermediary has to read one without holding a key — `iss`, usually, so a gateway can route (RFC 7519 §5.3). The copy is read back out of the signed token, so it is the claim exactly; a receiver compares the two and must reject a token where they disagree. Nothing else about the token changes, and a name the token does not carry is not written. Empty is the default: a claim in the outer header is a claim nothing encrypted.');
        $replicated->scalarPrototype()->cannotBeEmpty()->end();
        $replicated->example(['iss']);
        self::rejectMaps($replicated, 'issuers.*.jwe.replicated_claims');
        $replicated->validate()
            ->ifTrue(static fn(mixed $value): bool => is_array($value) && [] !== array_intersect(array_filter($value, is_string(...)), NestedTokenVerifier::JOSE_HEADER_PARAMETERS))
            ->thenInvalid(sprintf(
                'A replicated claim cannot be named after a registered JOSE header parameter (%s): the outer header is where those mean something else, and a receiver skips them rather than comparing them to a claim. Got %%s',
                implode(', ', NestedTokenVerifier::JOSE_HEADER_PARAMETERS),
            ))
            ->end();

        $jwe->end();
    }

    /**
     * The protection space a 401 from this firewall names, wherever a firewall
     * can be pointed at something: a consumer, and a dispatcher standing in
     * front of several. One declaration because the validation is the whole
     * point of the node, and two copies of a rule about quoting are two rules.
     */
    private static function declareRealm(NodeBuilder $node, string $info): void
    {
        $node->scalarNode('realm')
            ->defaultNull()
            ->cannotBeEmpty()
            ->info($info)
            ->example('api')
            ->validate()
                // A quote would close the quoted-string it is interpolated
                // into and let the rest read as further auth-params; a control
                // character is not allowed in one at all (RFC 9110 §5.6.4), and
                // a newline costs the whole header — PHP refuses to emit a
                // header value carrying one, so the 401 goes out with nothing
                // saying how to authenticate. Escaped or stripped on the way
                // out as well, but a realm nobody can read is a configuration
                // mistake worth naming here.
                ->ifTrue(static fn(mixed $value): bool => is_string($value) && (false !== strpbrk($value, "\"\\") || 1 === preg_match(Challenge::CONTROL, $value)))
                ->thenInvalid('A realm cannot contain a quote, a backslash or a control character: it is interpolated into a quoted-string in WWW-Authenticate (RFC 9110 §5.6.4). Got %s')
            ->end()
            ->end();
    }

    /**
     * One firewall in front of several consumers, choosing between them by the
     * issuer the arriving token names (C11).
     *
     * The routing table is the consumers themselves: each already declares the
     * `iss` it expects, and repeating that value here would be a second place
     * to write it and a first place for the two to disagree. It also keeps the
     * table working where the issuer is an env reference, which a per-tenant
     * URL usually is — a key in a YAML map could not be one.
     *
     * What that shape cannot express is two consumers expecting the *same*
     * issuer behind one dispatcher, told apart by `aud` or by a `typ` of their
     * own. That is the correct refusal for routing on `iss` rather than a
     * missing feature: an application needing it writes its own handler, which
     * is one method.
     */
    private static function configureDispatchers(NodeBuilder $children): void
    {
        $dispatcher = $children->arrayNode('dispatchers')
            ->info('Named dispatchers: one firewall serving several issuers, where the token says which. Each names consumers configured above, and a token is handed to the one expecting the issuer it claims — then verified by that consumer from the beginning, its own `iss` check included. Reading an issuer before anything is verified is safe because choosing a judge grants nothing; being believed still takes that consumer\'s keys.')
            ->useAttributeAsKey('name')
            ->arrayPrototype()
            ->children();

        $consumers = $dispatcher->arrayNode('consumers');
        $consumers->info('Names from the `consumers` section. Their `issuer` values are the routing table and the whole allowlist: a token naming anything else is refused as `wrong_issuer` before a key is fetched, and there is no fallback consumer — one would be where everything unrecognised ends up, which is the opposite of a tenant boundary. An encrypted token routes on the `iss` replicated in its outer header (RFC 7519 §5.3), which is the case that section exists for.');
        $consumers->scalarPrototype()->cannotBeEmpty()->end();
        $consumers->isRequired();
        $consumers->requiresAtLeastOneElement();
        $consumers->example(['tenant_a', 'tenant_b']);
        self::rejectMaps($consumers, 'dispatchers.*.consumers');

        self::declareRealm($dispatcher, 'Protection space named in the `WWW-Authenticate` header of this dispatcher\'s entry point and scope denials (RFC 6750 §3). Null uses the dispatcher\'s name. The realm belongs here rather than to the consumers behind it: a challenge goes out when there is no valid token, which is before anything could say which tenant the caller meant. Symfony has its own `access_token.realm` for the header it sends itself; keep the two equal. A literal, not an env reference: the value is validated, which is what stops a quote or a newline from costing the header, and Symfony refuses to validate a placeholder.');

        $dispatcher->end();
    }

    private static function configureJwks(NodeBuilder $children): void
    {
        $jwks = $children->arrayNode('jwks')
            ->info('Public keys to publish as a JWK Set. The application routes to medzuch_jwt.jwks_controller itself; where the document lives is its decision.')
            ->addDefaultsIfNotSet();

        $jwksChildren = $jwks->children();

        $keys = $jwksChildren->arrayNode('keys');
        $keys->info('Names from the `keys` section. Only verification halves are published, and never a shared secret.');
        $keys->scalarPrototype()->cannotBeEmpty()->end();
        $keys->defaultValue([]);
        self::rejectMaps($keys, 'jwks.keys');

        $jwksChildren->integerNode('cache_max_age')
            ->defaultValue(300)
            ->min(0)
            ->info('Seconds a relying party may cache the document. The response carries an ETag, so zero means revalidate — a conditional request gets 304 — rather than refetch. A rotation needs neither: an accepted key stays accepted for as long as it is configured.')
            ->end();
    }

    /**
     * This application's own authorization-server metadata (K8, RFC 8414).
     *
     * Named `metadata` rather than `discovery` because `discovery` already
     * means the opposite in this tree: `remote_jwks.<name>.discovery` reads
     * somebody else's document, and this section publishes ours.
     *
     * Two members are filled in from configuration this bundle owns, and the
     * rest is `extra` handed through verbatim. That split is the §8 non-goal
     * showing through: `issuer` and `jwks_uri` are the only two members a JWT
     * bundle knows, and every other one — the endpoints, the grants, the
     * response types — belongs to an authorization server this package
     * deliberately is not.
     */
    private static function configureMetadata(NodeBuilder $children): void
    {
        $metadata = $children->arrayNode('metadata')
            ->info('This application\'s own RFC 8414 metadata document. The application routes to medzuch_jwt.metadata_controller itself, at whichever well-known path it means — the document differs by what it carries, not by how it is served.')
            ->addDefaultsIfNotSet()
            ->children();

        $metadata->scalarNode('issuer')
            ->defaultNull()
            ->info('The issuer identifier this document speaks for, which a reader checks the document against (RFC 8414 §2, OIDC Discovery §4.3). HTTPS only. Omit the whole section to publish nothing; blankness and scheme are checked at container build.')
            ->example('%env(APP_URL)%')
            ->end();

        $metadata->scalarNode('jwks_uri')
            ->defaultNull()
            ->info('Where this application serves its JWK Set — the route it points medzuch_jwt.jwks_controller at. HTTPS only. Optional per RFC 8414, and omitting it leaves a reader with an issuer whose keys it cannot find.')
            ->example('%env(APP_URL)%/.well-known/jwks.json')
            ->end();

        $extra = $metadata->arrayNode('extra');
        $extra->info('Every other member, verbatim: response_types_supported (which RFC 8414 §2 requires), the endpoints, the grant types — all of it describes an authorization server this bundle is not, so none of it is invented here. "issuer" and "jwks_uri" are refused, being the two above.');
        $extra->normalizeKeys(false);
        $extra->variablePrototype()->end();
        $extra->defaultValue([]);

        $metadata->integerNode('cache_max_age')
            ->defaultValue(300)
            ->min(0)
            ->info('Seconds a reader may cache the document. The response carries an ETag, so zero means revalidate rather than refetch.')
            ->end();
    }

    private static function configureConsumers(NodeBuilder $children): void
    {
        $consumer = $children->arrayNode('consumers')
            ->info('Named consumers. A firewall names one through token_handler.')
            ->useAttributeAsKey('name')
            ->arrayPrototype()
            ->children();

        $consumer->scalarNode('issuer')
            ->isRequired()
            ->cannotBeEmpty()
            ->info('The only `iss` this consumer accepts.')
            ->end();

        // Each node is held in a variable rather than chained: NodeDefinition
        // methods return the base type or a nullable parent, so a fluent chain
        // loses ArrayNodeDefinition after the first hop.
        $audience = $consumer->arrayNode('audience');
        $audience->info('Identifiers this resource server answers to. A token is accepted when its `aud` names any of them.');
        $audience->beforeNormalization()->castToArray()->end();
        $audience->scalarPrototype()->cannotBeEmpty()->end();
        $audience->isRequired();
        $audience->requiresAtLeastOneElement();
        self::rejectMaps($audience, 'consumers.*.audience');

        $consumer->enumNode('audience_policy')
            ->values(['any', 'exclusive'])
            ->defaultValue('any')
            ->info('How much of the token\'s `aud` has to be ours. "any" is RFC 7519 §4.1.3: the token is for us if it names us, whoever else it names too. "exclusive" also refuses a token addressed to anyone else, which is what RFC 9068 §3 asks of an access token — a token minted for several services only has to leak from the least careful one.')
            ->end();

        $keys = $consumer->arrayNode('keys');
        $keys->info('Names from the `keys` section. Verification tries the key the token names, or the one bound to its algorithm. Optional only when "remote_jwks" is given; with both, these are tried first and the network is never touched for a key already here.');
        $keys->scalarPrototype()->cannotBeEmpty()->end();
        self::rejectMaps($keys, 'consumers.*.keys');

        self::declareOptionalName(
            $consumer,
            'remote_jwks',
            'Name from the `remote_jwks` section: an issuer\'s published key set, fetched and cached rather than configured. Keys the issuer rotates to are picked up without a deploy.',
            'partner_idp',
        );

        $algorithms = $consumer->arrayNode('allowed_algorithms');
        $algorithms->info('JOSE `alg` values accepted. Anything else is refused before a signature is checked.');
        $algorithms->enumPrototype()->values(SigningAlgorithms::names())->end();
        $algorithms->isRequired();
        $algorithms->requiresAtLeastOneElement();
        self::rejectMaps($algorithms, 'consumers.*.allowed_algorithms');

        // Absent unless written: with no defaults set on it, a consumer that
        // says nothing about encryption has no `jwe` key at all, which is what
        // lets the registration ask whether the block is there rather than
        // whether every option inside it is still at its default.
        $jwe = $consumer->arrayNode('jwe')
            ->info('Read this consumer\'s tokens as encrypted ones: a JWE wrapping the signed JWT (RFC 7519 §5.2 nested JWT). Written, it changes what arrives rather than what is checked — the outer layer is decrypted, and what comes out is verified by everything above, unchanged. A bare signed token is then refused, which is the point: an attacker who could strip the encryption and be believed would have been handed the confidentiality of a plaintext token.')
            ->children();

        $jweKeys = $jwe->arrayNode('keys');
        $jweKeys->info('Names from the `jwe_keys` section. The key the token\'s outer header names decrypts it, so several here is how an encryption key is rotated — the same shape as `keys`, and the same order: accept the new one, then ask the sender to use it.');
        $jweKeys->scalarPrototype()->cannotBeEmpty()->end();
        $jweKeys->isRequired();
        $jweKeys->requiresAtLeastOneElement();
        self::rejectMaps($jweKeys, 'consumers.*.jwe.keys');

        $keyManagement = $jwe->arrayNode('allowed_key_management');
        $keyManagement->info('JOSE `alg` values accepted in the outer header: how the sender and this consumer agree on the key the claims are encrypted with (RFC 7518 §4). "dir" means the configured key is that key; the rest wrap a fresh one.');
        $keyManagement->enumPrototype()->values(KeyManagementAlgorithms::names())->end();
        $keyManagement->isRequired();
        $keyManagement->requiresAtLeastOneElement();
        $keyManagement->example(['A256KW']);
        self::rejectMaps($keyManagement, 'consumers.*.jwe.allowed_key_management');

        $contentEncryption = $jwe->arrayNode('allowed_content_encryption');
        $contentEncryption->info('JOSE `enc` values accepted in the outer header: how the claims themselves are encrypted (RFC 7518 §5). All six are authenticated encryption, so this list keeps nothing dangerous out — it is here because the header of an arriving token must not be what decides how that token is read (RFC 8725 §3.1).');
        $contentEncryption->enumPrototype()->values(ContentEncryptionAlgorithms::names())->end();
        $contentEncryption->isRequired();
        $contentEncryption->requiresAtLeastOneElement();
        $contentEncryption->example(['A256GCM']);
        self::rejectMaps($contentEncryption, 'consumers.*.jwe.allowed_content_encryption');

        $jwe->end();

        self::declareRealm($consumer, 'Protection space named in the `WWW-Authenticate` header of this consumer\'s entry point and scope denials (RFC 6750 §3). Null uses the consumer\'s name. Symfony has its own `access_token.realm` for the header it sends itself; keep the two equal. A literal, not an env reference: the value is validated, which is what stops a quote or a newline from costing the header, and Symfony refuses to validate a placeholder.');

        $consumer->integerNode('leeway')
            ->defaultValue(0)
            ->min(0)
            ->max(ValidatorBuilder::LEEWAY_CEILING_SECONDS)
            ->info('Clock-skew tolerance in seconds for exp/nbf/iat. The ceiling is the library\'s.')
            ->end();

        self::declareOptionalName(
            $consumer,
            'token_type',
            'The `typ` this consumer expects, for a token whose posture is this application\'s rather than a standard. Naming one verifies the token as a plain JWT with the rules below instead of through the RFC 9068 access-token profile: same keys, algorithms, issuer, audience, leeway and clock, and none of the profile\'s own required claims. Omit it — the default — for the RFC 9068 posture. RFC 7515 §4.1.9 puts the bare form on the wire, so give it without the "application/" prefix.',
            'vnd.acme.session+jwt',
        );

        $required = $consumer->arrayNode('required_claims');
        $required->info('Claims a token must carry, for a consumer that names a `token_type`. Only the presence is checked; what a value means is the application\'s. Left out, it is `["exp"]`: the library checks `exp`, `nbf` and `iat` where a token carries them and nowhere else, so a posture requiring none of them would accept a credential that never stops being valid. A list of your own replaces that — and one omitting `exp` needs `max_token_age` to bound the token instead.');
        $required->scalarPrototype()->cannotBeEmpty()->end();
        $required->defaultValue([]);
        $required->example(['exp', 'sub', 'session_id']);
        self::rejectMaps($required, 'consumers.*.required_claims');

        $consumer->integerNode('max_token_age')
            ->defaultNull()
            ->min(1)
            ->info('Refuse a token older than this many seconds, counted from `iat`, however long its `exp` says it lives. A ceiling of your own on an issuer\'s generosity: a leaked token stops working when this runs out rather than when they decided it should. Off unless set, and `leeway` widens it as it widens every other dated check.')
            ->example('300')
            ->end();

        $denylist = $consumer->arrayNode('denylist')
            ->addDefaultsIfNotSet()
            ->info('Where this consumer asks whether a token has been withdrawn since it was issued. Configured, it costs a lookup per request; unconfigured, nothing is asked and nothing is registered.')
            ->children();

        self::declareOptionalName(
            $denylist,
            'service',
            'Service id implementing TokenDenylistInterface. For a store of your own — the shipped one is a cache, and a cache flush forgets every revocation.',
            'app.token_denylist',
        );

        self::declareOptionalName(
            $denylist,
            'cache_pool',
            'Service id of a PSR-6 cache pool, wrapped for the PSR-16 interface the shipped denylist takes. `cache.app` is a pool.',
            'cache.app',
        );

        self::declareOptionalName(
            $denylist,
            'cache',
            'Service id of a PSR-16 cache, used as it is.',
            'app.simple_cache',
        );

        $denylist->scalarNode('prefix')
            ->defaultValue(self::DEFAULT_DENYLIST_PREFIX)
            ->cannotBeEmpty()
            ->info('Prefix for the cache keys, so revocations do not collide with the rest of the pool. The rest of the key is a hash of the `jti`. PSR-16 §6 reserves {}()/\@: in keys, so those are refused here rather than by the store on every request.')
            ->validate()
                ->ifTrue(static fn(mixed $value): bool => is_string($value) && strlen($value) > 32)
                ->thenInvalid('A denylist prefix over 32 characters can push the key past the 64 PSR-16 guarantees, once the hash of the jti is appended. Got %s')
            ->end()
            ->validate()
                // strpbrk over the reserved set rather than a character class:
                // the backslash in one is a question about two escaping layers,
                // and the pattern that reads as covering it does not.
                ->ifTrue(static fn(mixed $value): bool => is_string($value) && false !== strpbrk($value, '{}()/\\@:'))
                ->thenInvalid('A denylist prefix cannot contain {}()/\@:, which PSR-16 §6 reserves and Symfony\'s cache refuses. A store rejects such a key on every request that checks one, which is a 500 rather than a configuration error. Got %s')
            ->end()
            ->end();

        self::configureCertificateBinding($consumer);

        $user = $consumer->arrayNode('user')
            ->addDefaultsIfNotSet()
            ->children();

        $user->enumNode('mode')
            ->values(['provider', 'claims', 'custom'])
            ->defaultValue('provider')
            ->info('Where the user comes from. "provider" asks the firewall\'s user provider, which is right when a store is the authority. "claims" builds the user from the token, which is right when the issuer is — a resource server verifying a third party\'s tokens usually has nothing to look up. "custom" hands the claims to a service of yours.')
            ->end();

        $user->scalarNode('identity_claim')
            ->defaultValue('sub')
            ->cannotBeEmpty()
            ->info('Claim whose value identifies the user. In "provider" mode it is what the user provider is asked for; mode "custom" ignores it, because the factory names the user it builds.')
            ->end();

        self::declareOptionalName(
            $user,
            'factory',
            'Service id implementing JwtUserFactoryInterface. Required by mode "custom", and refused by the others, which have their own answer.',
            'app.jwt_user_factory',
        );

        $roles = $user->arrayNode('roles')
            ->addDefaultsIfNotSet()
            ->info('How the token\'s claims become roles. Only mode "claims" reads this: a user provider brings its own roles, and a custom factory decides for itself.')
            ->children();

        self::declareOptionalName(
            $roles,
            'claim',
            'Claim carrying what the token grants — "scope" (RFC 6749 §3.3), "roles", "groups" or whatever your issuer sends. A list or a delimited string; both are read.',
            'scope',
        );

        $roles->scalarNode('separator')
            ->defaultValue(' ')
            ->info('Delimiter, when the claim is a string. A space is what `scope` uses. Null treats a string claim as one whole value.')
            ->validate()
                ->ifTrue(static fn(mixed $value): bool => '' === $value)
                ->thenInvalid('A roles separator cannot be the empty string: splitting on nothing has no meaning. Use null to take the claim whole.')
            ->end()
            ->end();

        $roles->scalarNode('prefix')
            ->defaultValue('ROLE_')
            ->info('Prepended to each value, because Symfony\'s access rules speak in ROLE_*. Set it to an empty string if your issuer already sends them prefixed.')
            ->end();

        $defaults = $roles->arrayNode('defaults');
        $defaults->info('Roles every verified token gets, whatever it claims. Empty unless set: a baseline like ROLE_USER is granted only if you ask for it, and nothing invents one.');
        $defaults->scalarPrototype()->cannotBeEmpty()->end();
        $defaults->defaultValue([]);
        self::rejectMaps($defaults, 'consumers.*.user.roles.defaults');
    }

    /**
     * Absent unless written, like `jwe`: no defaults on the node itself, so a
     * consumer that says nothing about certificates has no `mtls` key and the
     * registration asks whether the block is there.
     */
    private static function configureCertificateBinding(NodeBuilder $consumer): void
    {
        $mtls = $consumer->arrayNode('mtls')
            ->info('Hold this consumer\'s tokens to the client certificate of the request they arrive on (RFC 8705 §3): a token whose `cnf.x5t#S256` names a certificate is accepted only over a connection that presented it. Name where the certificate arrives — `server` when TLS ends at the web server running PHP, `header` when a proxy forwards it — and exactly one of the two. A token whose `cnf` names no certificate, a DPoP key among them, is refused: this consumer would otherwise accept it as a bearer token.');

        $mtls->validate()
            ->ifTrue(static fn(mixed $value): bool => is_array($value) && (null === ($value['header'] ?? null)) === (null === ($value['server'] ?? null)))
            ->thenInvalid('medzuch_jwt.consumers.*.mtls names where the client certificate arrives, and exactly one place: "server" (e.g. SSL_CLIENT_CERT) when TLS ends at the web server running PHP, or "header" when a trusted proxy forwards it. Got %s')
            ->end();

        $children = $mtls->children();

        $children->scalarNode('header')
            ->defaultNull()
            ->cannotBeEmpty()
            ->info('Request header a TLS-terminating proxy writes the client certificate into. The proxy is the proof of possession: it must overwrite this header from the certificate its handshake verified, and drop it when none was presented. The bundle also ignores it unless the immediate peer is one of `framework.trusted_proxies` and it came as one value, which stops PHP being reached directly — not a trusted proxy that passes a client\'s copy through.')
            ->example('X-SSL-Client-Cert')
            ->validate()
                ->ifTrue(static fn(mixed $value): bool => is_string($value) && 1 !== preg_match('/\A[!#$%&\'*+\-.^_`|~0-9A-Za-z]+\z/', $value))
                ->thenInvalid('A header name is an RFC 9110 §5.6.2 token: letters, digits and !#$%%&\'*+-.^_`|~, nothing else. Got %s')
            ->end()
            ->end();

        $children->scalarNode('server')
            ->defaultNull()
            ->cannotBeEmpty()
            ->info('Server variable the web server running PHP puts the client certificate in: SSL_CLIENT_CERT under Apache mod_ssl, or whatever name an nginx `fastcgi_param` gives `$ssl_client_escaped_cert`. A literal, not an env reference: the name is validated, which is what keeps a client-sent HTTP_* header out, and Symfony refuses to validate a placeholder.')
            ->example('SSL_CLIENT_CERT')
            ->validate()
                ->ifTrue(static fn(mixed $value): bool => is_string($value) && 1 === preg_match(CertificateBinding::REQUEST_HEADER_VARIABLE, $value))
                ->thenInvalid('A server variable named HTTP_* (or REDIRECT_HTTP_*) is a request header PHP copied in, which any client can send. Name it under "header" instead, behind a proxy that overwrites it. Got %s')
            ->end()
            ->end();

        $children->enumNode('format')
            ->values([CertificateBinding::FORMAT_PEM, CertificateBinding::FORMAT_RFC9440])
            ->defaultValue(CertificateBinding::FORMAT_PEM)
            ->info('How the certificate is written there. "pem" is one PEM CERTIFICATE block, its line breaks kept, folded into spaces or percent-encoded as nginx\'s `$ssl_client_escaped_cert` does. "rfc9440" is the `Client-Cert` header field: the DER, base64-encoded between colons.')
            ->end();

        $children->booleanNode('required')
            ->defaultTrue()
            ->info('Refuse a token that carries no `cnf` at all. Turn it off only while the issuer is still minting unbound tokens: a bound token is held to its certificate either way, and an unbound one is then a bearer token here.')
            ->end();
    }

    /**
     * Key sources carry no default: an optional scalar without one is simply
     * absent from the normalised configuration, which {@see KeyEntries::of()}
     * fills in. A null default plus a hand-written emptiness check would read
     * more directly, but a `validate()` closure also runs against the sample
     * values Symfony substitutes for an `%env()%` reference — so it would
     * reject every environment-backed secret. `cannotBeEmpty()` knows about
     * placeholders and does not.
     */
    private static function declareKeySource(NodeBuilder $key, string $name, string $info, string $example): void
    {
        $key->scalarNode($name)
            ->cannotBeEmpty()
            ->info($info)
            ->example($example)
            ->end();
    }

    /**
     * A list-shaped node must not be given a YAML map. Symfony's prototyped
     * array nodes accept arbitrary keys, and the library refuses an associative
     * array — but it refuses it inside a lazily built service, which makes a
     * configuration mistake arrive as a 500 on the first request, phrased as a
     * problem with the token.
     */
    private static function rejectMaps(ArrayNodeDefinition $node, string $name): void
    {
        $node->validate()
            ->ifTrue(static fn(mixed $value): bool => is_array($value) && !array_is_list($value))
            ->thenInvalid(sprintf('medzuch_jwt.%s must be a sequence, not a map. Got %%s', $name))
            ->end();
    }
}

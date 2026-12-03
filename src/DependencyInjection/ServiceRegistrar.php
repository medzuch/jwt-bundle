<?php

declare(strict_types=1);

namespace Medzuch\JwtBundle\DependencyInjection;

use DateInterval;
use Medzuch\Jwt\Diagnostics\LogLevels;
use Medzuch\Jwt\Jwe\Decrypter;
use Medzuch\Jwt\Jwt\Validator;
use Medzuch\Jwt\Key\HmacKey;
use Medzuch\Jwt\Key\JwkSet;
use Medzuch\Jwt\Key\KeyUse;
use Medzuch\Jwt\Key\OctKey;
use Medzuch\Jwt\Key\Resolver\CompositeResolver;
use Medzuch\Jwt\Key\Resolver\RemoteJwksResolver;
use Medzuch\Jwt\Key\Resolver\StaticJwkSetResolver;
use Medzuch\Jwt\Profile\AccessTokenConsumer;
use Medzuch\Jwt\Profile\AccessTokenProfile;
use Medzuch\Jwt\Profile\IdTokenProfile;
use Medzuch\Jwt\Profile\SetConsumer;
use Medzuch\Jwt\Profile\SetProfile;
use Medzuch\JwtBundle\Algorithm\ContentEncryptionAlgorithms;
use Medzuch\JwtBundle\Algorithm\KeyManagementAlgorithms;
use Medzuch\JwtBundle\Algorithm\SigningAlgorithms;
use Medzuch\JwtBundle\DataCollector\JwtDataCollector;
use Medzuch\JwtBundle\Issuer\AccessTokenIssuer;
use Medzuch\JwtBundle\Issuer\TokenClaimProviderInterface;
use Medzuch\JwtBundle\Issuer\TokenEnvelope;
use Medzuch\JwtBundle\Jwks\JwksController;
use Medzuch\JwtBundle\Key\KeyLoader;
use Medzuch\JwtBundle\Oidc\DiscoveredJwksResolver;
use Medzuch\JwtBundle\Oidc\IdTokenIssuer;
use Medzuch\JwtBundle\Oidc\IdTokenVerifier;
use Medzuch\JwtBundle\Oidc\MetadataController;
use Medzuch\JwtBundle\Refresh\RefreshTokenGenerator;
use Medzuch\JwtBundle\Revocation\CacheTokenDenylist;
use Medzuch\JwtBundle\Revocation\TokenDenylistInterface;
use Medzuch\JwtBundle\Security\AccessTokenHandler;
use Medzuch\JwtBundle\Security\AccessTokenSuccessHandler;
use Medzuch\JwtBundle\Security\Authorization\ScopeExpressionProvider;
use Medzuch\JwtBundle\Security\Authorization\ScopeVoter;
use Medzuch\JwtBundle\Security\Binding\CertificateBinding;
use Medzuch\JwtBundle\Security\Extractor\CookieTokenExtractor;
use Medzuch\JwtBundle\Security\Http\BearerEntryPoint;
use Medzuch\JwtBundle\Security\Http\InsufficientScopeHandler;
use Medzuch\JwtBundle\Security\Identity\ClaimsUserResolver;
use Medzuch\JwtBundle\Security\Identity\CustomUserResolver;
use Medzuch\JwtBundle\Security\Identity\ProviderUserResolver;
use Medzuch\JwtBundle\Security\IssuerDispatchingHandler;
use Medzuch\JwtBundle\Security\User\ClaimRoles;
use Medzuch\JwtBundle\Security\User\JwtUserFactoryInterface;
use Medzuch\JwtBundle\Security\Verification\CustomTokenVerifier;
use Medzuch\JwtBundle\Security\Verification\CustomValidatorFactory;
use Medzuch\JwtBundle\Security\Verification\NestedTokenVerifier;
use Medzuch\JwtBundle\Security\Verification\ProfileTokenVerifier;
use Medzuch\JwtBundle\SecurityEvent\SecurityEventIssuer;
use Medzuch\JwtBundle\SecurityEvent\SecurityEventVerifier;
use Symfony\Component\Cache\Psr16Cache;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\DependencyInjection\Loader\Configurator\InlineServiceConfigurator;
use Symfony\Component\DependencyInjection\Loader\Configurator\ReferenceConfigurator;
use Symfony\Component\DependencyInjection\Loader\Configurator\ServicesConfigurator;
use Symfony\Component\ExpressionLanguage\ExpressionFunction;

use function Symfony\Component\DependencyInjection\Loader\Configurator\inline_service;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service_locator;
use function Symfony\Component\DependencyInjection\Loader\Configurator\tagged_iterator;

/**
 * Turns a validated `medzuch_jwt` tree into service definitions.
 *
 * Its own class rather than the bundle's body: this is where every feature adds
 * a registration, so this is where the merge conflicts are.
 *
 * Holds the {@see ConfiguredServices} bag the bundle also hands to
 * {@see CheckConfiguredServicesPass} — filled here while the extension runs,
 * read by the pass once every other extension has run.
 *
 * @internal
 */
final class ServiceRegistrar
{
    public function __construct(private readonly ConfiguredServices $configured) {}

    /**
     * The shape below is what {@see ConfigurationTree} guarantees; `$config`
     * arrives untyped because the bundle's `loadExtension()` signature, which
     * Symfony fixes, says `array`.
     *
     * @param array<array-key, mixed> $config
     */
    public function register(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        /** @var array{
         *     clock: string|null,
         *     logger: string|null,
         *     log_levels: array<string, string|null>,
         *     keys: array<string, array{hmac?: string, pem_private?: string, pem_public?: string, jwk_private?: string, jwk_public?: string, pem_passphrase?: string, algorithm: string, kid: string|null}>,
         *     jwe_keys: array<string, array{secret: string, algorithm: string, kid: string|null}>,
         *     issuers: array<string, array{issuer: string, key: string, client_id: string, ttl: int, audience: list<string>, claims: array<string, mixed>, jwe?: array{key: string, key_management: string, content_encryption: string, replicated_claims: list<string>}}>,
         *     jwks: array{keys: list<string>, cache_max_age: int},
         *     remote_jwks: array<string, array{uri: string|null, discovery: string|null, http_client: string, request_factory: string|null, cache_pool: string|null, cache: string|null, cache_ttl: int, min_refresh: int, max_body_bytes: int}>,
         *     consumers: array<string, array{issuer: string, audience: list<string>, audience_policy: string, keys: list<string>, remote_jwks: string|null, allowed_algorithms: list<string>, realm: string|null, leeway: int, token_type: string|null, required_claims: list<string>, max_token_age: int|null, denylist: array{service: string|null, cache_pool: string|null, cache: string|null, prefix: string}, user: array{mode: string, identity_claim: string, factory: string|null, roles: array{claim: string|null, separator: string|null, prefix: string, defaults: list<string>}}, jwe?: array{keys: list<string>, allowed_key_management: list<string>, allowed_content_encryption: list<string>}, mtls?: array{header: string|null, server: string|null, format: string, required: bool}}>,
         *     id_tokens: array<string, array{issuer: string, client_id: string, keys: list<string>, remote_jwks: string|null, allowed_algorithms: list<string>, leeway: int}>,
         *     id_token_issuers: array<string, array{issuer: string, key: string, ttl: int, client_id: string|null}>,
         *     dispatchers: array<string, array{consumers: list<string>, realm: string|null}>,
         *     token_extractors: array<string, array{cookie: string, same_site_only: bool}>,
         *     security_events: array{issuers: array<string, array{issuer: string, key: string, audience: list<string>}>, consumers: array<string, array{issuer: string, keys: list<string>, remote_jwks: string|null, allowed_algorithms: list<string>, audience: string|null, leeway: int}>},
         *     metadata: array{issuer: string|null, jwks_uri: string|null, extra: array<string, mixed>, cache_max_age: int},
         * } $config */
        // Relative to the *bundle*, not to this file: Symfony anchors the
        // configurator on `new ReflectionObject($bundle)->getFileName()`, so
        // the path is one level up from `src/MedzuchJwtBundle.php` wherever
        // the call is written.
        $container->import('../config/services.yaml');

        if (null !== $config['clock']) {
            // setAlias() drops the definition from services.php, so the
            // container holds exactly one medzuch_jwt.clock either way.
            $builder->setAlias('medzuch_jwt.clock', $config['clock']);
        }

        $this->configured->record(self::configuredServices($config));

        // Levels with nothing to log them are a setting nothing reads, the same
        // as a `factory` outside `user.mode: custom` or `required_claims`
        // without a `token_type`.
        if (null === $config['logger'] && self::hasLevels($config['log_levels'])) {
            throw new InvalidConfigurationException('medzuch_jwt.log_levels is set and medzuch_jwt.logger is not, so nothing would emit at those levels. Name a PSR-3 service under "logger", or drop the levels.');
        }

        $keys = KeyEntries::of($config['keys']);

        // Implementing the interface is the whole registration: a claim
        // provider is application code, and asking it to also remember a tag
        // would make a silent no-op the price of forgetting.
        $builder->registerForAutoconfiguration(TokenClaimProviderInterface::class)
            ->addTag('medzuch_jwt.token_claim_provider');

        $services = $container->services();
        $this->registerKeys($services, $keys);
        $this->registerJweKeys($services, $config['jwe_keys']);
        $this->registerRemoteJwks($services, $builder, $config['remote_jwks'], $config['logger'], $config['log_levels']);
        $this->registerIssuers($services, $keys, $config['issuers'], $config['jwe_keys']);
        $this->registerConsumers($services, $builder, $keys, $config['consumers'], $config['jwe_keys'], $config['remote_jwks'], $config['logger'], $config['log_levels']);
        $this->registerDispatchers($services, $config['dispatchers'], $config['consumers']);
        $this->registerTokenExtractors($services, $config['token_extractors']);
        $this->registerIdTokens($services, $builder, $keys, $config['id_tokens'], $config['remote_jwks'], $config['logger'], $config['log_levels']);
        $this->registerIdTokenIssuers($services, $builder, $keys, $config['id_token_issuers']);
        $this->registerSecurityEvents($services, $builder, $keys, $config['security_events'], $config['remote_jwks'], $config['logger'], $config['log_levels']);
        $this->registerMetadata($services, $builder, $config['metadata']);
        self::registerRefreshTokens($services);

        ConsoleCommands::register(
            $services,
            $config,
            $keys,
            $this->registerJwks($services, $keys, $config['jwks']),
        );
        $this->registerAuthorization($services);

        // Registered unconditionally and removed by the pass where no profiler
        // wants it: a data collector is one definition, and deciding here would
        // mean guessing at an extension that may not have run yet.
        $services->set('medzuch_jwt.data_collector', JwtDataCollector::class)
            ->tag('data_collector', [
                'id' => 'medzuch_jwt',
                'template' => '@MedzuchJwt/data_collector/jwt.html.twig',
                'priority' => 300,
            ]);
    }

    /**
     * Every service id the configuration names, keyed by the path that named
     * it, for {@see CheckConfiguredServicesPass} to check once every extension
     * has run.
     *
     * The defaults are in here too, and they are the entries that need the
     * hint: `psr18.http_client` and `cache.app` are ids this bundle chose, so
     * an application missing one has written nothing wrong. Only the first of
     * the two fires in practice — FrameworkBundle registers `cache.app`
     * unconditionally — and the entry stays anyway, because an id this bundle
     * chose is still one it should not assume.
     *
     * @param array{
     *     clock: string|null,
     *     logger: string|null,
     *     remote_jwks: array<string, array{http_client: string, request_factory: string|null, cache_pool: string|null, cache: string|null, ...}>,
     *     consumers: array<string, array{denylist: array{service: string|null, cache_pool: string|null, cache: string|null, ...}, user: array{factory: string|null, ...}, mtls?: array<string, mixed>, ...}>,
     *     ...
     * } $config
     *
     * @return array<string, array{id: string, hint: string|null}>
     */
    private static function configuredServices(array $config): array
    {
        $named = [];

        foreach (['clock', 'logger'] as $option) {
            if (null !== $config[$option]) {
                $named['medzuch_jwt.' . $option] = ['id' => $config[$option], 'hint' => null];
            }
        }

        foreach ($config['remote_jwks'] as $name => $set) {
            $path = sprintf('medzuch_jwt.remote_jwks.%s', $name);

            $named[$path . '.http_client'] = [
                'id' => $set['http_client'],
                'hint' => 'psr18.http_client' === $set['http_client']
                    ? 'the default. Install `psr/http-client` and enable `framework.http_client`, or name a PSR-18 client of your own'
                    : null,
            ];

            if (null !== $set['request_factory']) {
                $named[$path . '.request_factory'] = ['id' => $set['request_factory'], 'hint' => null];
            }

            if (null !== $set['cache']) {
                $named[$path . '.cache'] = ['id' => $set['cache'], 'hint' => null];

                continue;
            }

            $named[$path . '.cache_pool'] = [
                'id' => $set['cache_pool'] ?? 'cache.app',
                'hint' => null === $set['cache_pool']
                    ? 'the default. Enable `framework.cache`, or name a pool or a PSR-16 `cache` of your own'
                    : null,
            ];
        }

        foreach ($config['consumers'] as $name => $consumer) {
            $path = sprintf('medzuch_jwt.consumers.%s', $name);

            // No default among these three, unlike a remote set's cache: a
            // consumer that names none of them gets no denylist at all, so
            // there is no id this bundle chose on its behalf to check.
            foreach (['service', 'cache_pool', 'cache'] as $option) {
                if (null !== $consumer['denylist'][$option]) {
                    $named[$path . '.denylist.' . $option] = ['id' => $consumer['denylist'][$option], 'hint' => null];
                }
            }

            if (isset($consumer['mtls'])) {
                $named[$path . '.mtls'] = [
                    'id' => 'request_stack',
                    'hint' => 'the client certificate is read from the request in flight. FrameworkBundle registers the request stack',
                ];
            }

            if (null !== $consumer['user']['factory']) {
                $named[$path . '.user.factory'] = [
                    'id' => $consumer['user']['factory'],
                    'hint' => 'a service implementing ' . JwtUserFactoryInterface::class,
                ];
            }
        }

        return $named;
    }

    /**
     * The voter is registered unconditionally: it answers only `SCOPE_*`, and
     * an application with no scopes in its tokens simply never asks. Under the
     * default affirmative strategy its denial cannot override another voter's
     * grant, so there is nothing here to switch off — under `unanimous` or
     * `consensus` it votes like any other voter, which is what those strategies
     * are for.
     *
     * The expression function is another matter — `symfony/expression-language`
     * is optional, and a provider registered where Symfony has dropped the
     * expression language is a tag nobody collects. `willBeAvailable()` is the
     * same question SecurityBundle asks before removing it, rather than
     * `class_exists()`, which answers a narrower one.
     */
    private function registerAuthorization(ServicesConfigurator $services): void
    {
        $services->set('medzuch_jwt.scope_voter', ScopeVoter::class)
            ->tag('security.voter');

        if (!ContainerBuilder::willBeAvailable('symfony/expression-language', ExpressionFunction::class, ['medzuch/jwt-bundle'])) {
            return;
        }

        $services->set('medzuch_jwt.scope_expression_provider', ScopeExpressionProvider::class)
            ->tag('security.expression_language_provider');
    }

    /**
     * The opaque half of a session (I9).
     *
     * Registered unconditionally and with no configuration section, because
     * there is nothing to configure: the generator takes a clock and hands
     * back a token, and the store it belongs beside is an interface this
     * bundle deliberately does not implement (§8.1 of `docs/plan.md`). A
     * section here would suggest otherwise — that somewhere a `refresh_tokens`
     * key turns on persistence this package does not have.
     *
     * Aliased by class so an application injects `RefreshTokenGenerator` and
     * its own `RefreshTokenStoreInterface` side by side, neither of them a
     * container lookup by string.
     */
    private static function registerRefreshTokens(ServicesConfigurator $services): void
    {
        $services->set('medzuch_jwt.refresh_token_generator', RefreshTokenGenerator::class)
            ->args([service('medzuch_jwt.clock')])
            ->public();

        $services->alias(RefreshTokenGenerator::class, 'medzuch_jwt.refresh_token_generator');
    }

    /**
     * @param array<string, array{hmac: string|null, pem_private: string|null, pem_public: string|null, jwk_private: string|null, jwk_public: string|null, pem_passphrase: string|null, algorithm: string, kid: string|null}> $keys
     */
    private function registerKeys(ServicesConfigurator $services, array $keys): void
    {
        foreach ($keys as $name => $key) {
            ConfigurationGuard::assertKeyMaterialMatchesAlgorithm($name, $key);

            // Key material stays an env reference or a path all the way into
            // the factory argument, and the factory runs when the service is
            // built: resolved at compile time it would sit in the compiled
            // container and in `debug:container` output (K9).
            if (null !== $key['hmac']) {
                // A symmetric key is both halves at once, so signing and
                // verification resolve to the same object.
                $services->set('medzuch_jwt.key.' . $name, HmacKey::class)
                    ->factory([HmacKey::class, 'fromBinary'])
                    ->args([$key['hmac'], $key['algorithm'], $key['kid']]);

                // Both roles answer by name, so every call site reads the same
                // whether the key is symmetric or not.
                $services->alias('medzuch_jwt.key.' . $name . '.signing', 'medzuch_jwt.key.' . $name);
                $services->alias('medzuch_jwt.key.' . $name . '.verification', 'medzuch_jwt.key.' . $name);

                continue;
            }

            if (null !== $key['pem_private']) {
                $services->set('medzuch_jwt.key.' . $name, KeyLoader::signingKeyClass($key['algorithm']))
                    ->factory([KeyLoader::class, 'signingKey'])
                    ->args([$key['pem_private'], $key['algorithm'], $key['kid'], $key['pem_passphrase']]);

                $services->alias('medzuch_jwt.key.' . $name . '.signing', 'medzuch_jwt.key.' . $name);
            }

            if (null !== $key['jwk_private']) {
                $services->set('medzuch_jwt.key.' . $name, KeyLoader::signingKeyClass($key['algorithm']))
                    ->factory([KeyLoader::class, 'signingKeyFromJwk'])
                    ->args([$key['jwk_private'], $key['algorithm'], $key['kid']]);

                $services->alias('medzuch_jwt.key.' . $name . '.signing', 'medzuch_jwt.key.' . $name);
            }

            if (null !== $key['pem_public']) {
                $services->set('medzuch_jwt.key.' . $name . '.verification', KeyLoader::verificationKeyClass($key['algorithm']))
                    ->factory([KeyLoader::class, 'verificationKey'])
                    ->args([$key['pem_public'], $key['algorithm'], $key['kid']]);
            }

            if (null !== $key['jwk_public']) {
                $services->set('medzuch_jwt.key.' . $name . '.verification', KeyLoader::verificationKeyClass($key['algorithm']))
                    ->factory([KeyLoader::class, 'verificationKeyFromJwk'])
                    ->args([$key['jwk_public'], $key['algorithm'], $key['kid']]);
            }
        }
    }

    /**
     * One service per `jwe_keys` entry, built the way every other key is: the
     * secret stays an env reference until the factory runs, so it never lands
     * in the compiled container (K9).
     *
     * `use: enc` is stated rather than left out. Nothing publishes these — a
     * symmetric key is never published — but the library reads `use` when it
     * narrows a key to an algorithm, and a key that says what it is for is one
     * fewer thing to work out from a stack trace.
     *
     * The byte length is the one thing that cannot be checked here and matters
     * most: `A256KW` takes exactly 32 bytes, `A256CBC-HS512` exactly 64, and
     * the value is still `%env(...)%` while the container is built. The refusal
     * comes from {@see OctKey} when the service is first built, which is what
     * makes these rows worth having in `jwt:config:check`.
     *
     * @param array<string, array{secret: string, algorithm: string, kid: string|null}> $keys
     */
    private function registerJweKeys(ServicesConfigurator $services, array $keys): void
    {
        foreach ($keys as $name => $key) {
            ConfigurationGuard::assertJweKeyIsSelectable($name, $key);

            $services->set('medzuch_jwt.jwe_key.' . $name, OctKey::class)
                ->factory([OctKey::class, 'fromBinary'])
                ->args([$key['secret'], $key['algorithm'], $key['kid'], KeyUse::Enc]);
        }
    }

    /**
     * One resolver per named set, so consumers of the same issuer share a
     * cache entry and a refresh window instead of each keeping their own.
     *
     * Nothing is fetched while the container is built — the resolver is
     * constructed with a URI and fetches on the first token that needs a key
     * (K9's reasoning, extended: a build that reaches the network fails when
     * the network does, and bakes whatever it found into the compiled
     * container).
     *
     * @param array<string, array{uri: string|null, discovery: string|null, http_client: string, request_factory: string|null, cache_pool: string|null, cache: string|null, cache_ttl: int, min_refresh: int, max_body_bytes: int}> $sets
     * @param array<string, string|null> $logLevels
     */
    private function registerRemoteJwks(ServicesConfigurator $services, ContainerBuilder $builder, array $sets, ?string $logger, array $logLevels): void
    {
        foreach ($sets as $name => $set) {
            ConfigurationGuard::assertRemoteJwksIsUsable($name, $set, $builder);

            // One shape, two front doors. `DiscoveredJwksResolver` takes the
            // same arguments in the same order and builds the library's
            // resolver itself once the endpoint is known, so the only thing
            // that varies here is which class and which URL.
            $discovers = null !== $set['discovery'];

            $services->set('medzuch_jwt.remote_jwks.' . $name, $discovers ? DiscoveredJwksResolver::class : RemoteJwksResolver::class)
                ->args([
                    $discovers ? $set['discovery'] : $set['uri'],
                    service($set['http_client']),
                    // Symfony's PSR-18 client is a PSR-17 factory too, which is
                    // why the default is the client itself rather than a second
                    // service id every application would have to name.
                    service($set['request_factory'] ?? $set['http_client']),
                    self::cacheReference($set),
                    service('medzuch_jwt.clock'),
                    $set['cache_ttl'],
                    $set['min_refresh'],
                    $set['max_body_bytes'],
                    null === $logger ? null : service($logger),
                    self::logLevels($logLevels),
                ]);
        }
    }

    /**
     * @param array{uri: string|null, discovery: string|null, http_client: string, request_factory: string|null, cache_pool: string|null, cache: string|null, cache_ttl: int, min_refresh: int, max_body_bytes: int} $set
     */
    private static function cacheReference(array $set): mixed
    {
        if (null !== $set['cache']) {
            return service($set['cache']);
        }

        return inline_service(Psr16Cache::class)->args([service($set['cache_pool'] ?? 'cache.app')]);
    }

    /**
     * @param array<string, array{hmac: string|null, pem_private: string|null, pem_public: string|null, jwk_private: string|null, jwk_public: string|null, pem_passphrase: string|null, algorithm: string, kid: string|null}>                                                                    $keys
     * @param array<string, array{issuer: string, key: string, client_id: string, ttl: int, audience: list<string>, claims: array<string, mixed>, jwe?: array{key: string, key_management: string, content_encryption: string, replicated_claims: list<string>}}> $issuers
     * @param array<string, array{secret: string, algorithm: string, kid: string|null}>                                                           $jweKeys
     */
    private function registerIssuers(ServicesConfigurator $services, array $keys, array $issuers, array $jweKeys): void
    {
        foreach ($issuers as $name => $issuer) {
            ConfigurationGuard::assertCanSign(sprintf('Issuer "%s"', $name), $issuer['key'], $keys);

            $services->set('medzuch_jwt.issuer.' . $name . '.profile', AccessTokenProfile::class)
                ->factory([AccessTokenProfile::class, 'issuer'])
                ->args([
                    $issuer['issuer'],
                    inline_service(SigningAlgorithms::CLASSES[$keys[$issuer['key']]['algorithm']]),
                    service('medzuch_jwt.key.' . $issuer['key'] . '.signing'),
                    service('medzuch_jwt.clock'),
                ]);

            $services->set('medzuch_jwt.issuer.' . $name, AccessTokenIssuer::class)
                ->args([
                    service('medzuch_jwt.issuer.' . $name . '.profile'),
                    $name,
                    array_values($issuer['audience']),
                    $issuer['client_id'],
                    $issuer['ttl'],
                    $issuer['claims'],
                    tagged_iterator('medzuch_jwt.token_claim_provider'),
                    // Optional so the issuer stands on its own: outside a
                    // Symfony application — a unit test, a script — there is no
                    // dispatcher, and issuance is not the place to require one.
                    service('event_dispatcher')->nullOnInvalid(),
                    isset($issuer['jwe']) ? self::envelope(sprintf('Issuer "%s"', $name), $issuer['jwe'], $jweKeys) : null,
                ]);

            $services->set('medzuch_jwt.login.' . $name, AccessTokenSuccessHandler::class)
                ->args([service('medzuch_jwt.issuer.' . $name)]);
        }

        // Autowiring reaches the `default` issuer by type. Applications with
        // several issuers name the service they want; one issuer is the common
        // case and should not have to.
        if (isset($issuers['default'])) {
            $services->alias(AccessTokenIssuer::class, 'medzuch_jwt.issuer.default');
        }
    }

    /**
     * The envelope one issuer seals with (I8), inline because it is that
     * issuer's and nothing else can reach it — the same reason the decrypting
     * side builds its own.
     *
     * The algorithms arrive here as the names the configuration wrote and go in
     * as the library's objects, which is where an `alg` this bundle supports
     * and one it does not part company.
     *
     * @param array{key: string, key_management: string, content_encryption: string, replicated_claims: list<string>} $jwe
     * @param array<string, array{secret: string, algorithm: string, kid: string|null}>                               $jweKeys
     */
    private static function envelope(string $context, array $jwe, array $jweKeys): mixed
    {
        ConfigurationGuard::assertCanEncrypt($context, $jwe, $jweKeys);

        return inline_service(TokenEnvelope::class)->args([
            inline_service(KeyManagementAlgorithms::CLASSES[$jwe['key_management']]),
            inline_service(ContentEncryptionAlgorithms::CLASSES[$jwe['content_encryption']]),
            service('medzuch_jwt.jwe_key.' . $jwe['key']),
            $jwe['replicated_claims'],
        ]);
    }

    /**
     * @param array<string, array{hmac: string|null, pem_private: string|null, pem_public: string|null, jwk_private: string|null, jwk_public: string|null, pem_passphrase: string|null, algorithm: string, kid: string|null}> $keys
     * @param array{keys: list<string>, cache_max_age: int}                                                                                                              $jwks
     *
     * @return bool whether there is a set to serve, which is also the answer to
     *              whether there is one to dump — returned rather than asked
     *              again, so the command cannot be registered against a key set
     *              this method decided not to build
     */
    private function registerJwks(ServicesConfigurator $services, array $keys, array $jwks): bool
    {
        if ([] === $jwks['keys']) {
            return false;
        }

        foreach ($jwks['keys'] as $name) {
            if (!isset($keys[$name])) {
                throw new InvalidConfigurationException(sprintf(
                    'medzuch_jwt.jwks publishes key "%s", which is not defined under medzuch_jwt.keys.',
                    $name,
                ));
            }

            // The one refusal this endpoint exists to make. A symmetric key's
            // JWK carries `k`, so publishing it hands every reader the key that
            // signs — and it would be a fully valid JWK Set, served with a 200.
            if (null !== $keys[$name]['hmac']) {
                throw new InvalidConfigurationException(sprintf(
                    'medzuch_jwt.jwks would publish key "%s", which is a shared secret. Its JWK carries the secret itself, so publishing it gives away the key that signs.',
                    $name,
                ));
            }

            if (!KeyEntries::hasPublicHalf($keys[$name])) {
                throw new InvalidConfigurationException(sprintf(
                    'medzuch_jwt.jwks publishes key "%s", which has no public half to publish.',
                    $name,
                ));
            }
        }

        ConfigurationGuard::assertNamesAreUnique('medzuch_jwt.jwks', $jwks['keys']);
        ConfigurationGuard::assertKeysAreDistinguishable('medzuch_jwt.jwks', array_intersect_key($keys, array_flip($jwks['keys'])));

        $services->set('medzuch_jwt.jwks.key_set', JwkSet::class)
            ->factory([JwkSet::class, 'of'])
            ->args(array_map(static fn(string $key): mixed => service('medzuch_jwt.key.' . $key . '.verification'), array_values($jwks['keys'])));

        $services->set('medzuch_jwt.jwks_controller', JwksController::class)
            ->args([service('medzuch_jwt.jwks.key_set'), $jwks['cache_max_age']])
            // Public is what makes `controller: medzuch_jwt.jwks_controller`
            // resolvable. No `controller.service_arguments` tag: the action
            // takes a Request, which the standard resolver provides, and no
            // services at all.
            ->public();

        return true;
    }

    /**
     * @param array<string, array{hmac: string|null, pem_private: string|null, pem_public: string|null, jwk_private: string|null, jwk_public: string|null, pem_passphrase: string|null, algorithm: string, kid: string|null}>                                                                                              $keys
     * @param array<string, array{issuer: string, audience: list<string>, audience_policy: string, keys: list<string>, remote_jwks: string|null, allowed_algorithms: list<string>, realm: string|null, leeway: int, token_type: string|null, required_claims: list<string>, max_token_age: int|null, denylist: array{service: string|null, cache_pool: string|null, cache: string|null, prefix: string}, user: array{mode: string, identity_claim: string, factory: string|null, roles: array{claim: string|null, separator: string|null, prefix: string, defaults: list<string>}}, jwe?: array{keys: list<string>, allowed_key_management: list<string>, allowed_content_encryption: list<string>}, mtls?: array{header: string|null, server: string|null, format: string, required: bool}}> $consumers
     * @param array<string, array{secret: string, algorithm: string, kid: string|null}> $jweKeys
     * @param array<string, array{uri: string|null, discovery: string|null, http_client: string, request_factory: string|null, cache_pool: string|null, cache: string|null, cache_ttl: int, min_refresh: int, max_body_bytes: int}>      $sets
     * @param array<string, string|null> $logLevels
     */
    private function registerConsumers(ServicesConfigurator $services, ContainerBuilder $builder, array $keys, array $consumers, array $jweKeys, array $sets, ?string $logger, array $logLevels): void
    {
        foreach ($consumers as $name => $consumer) {
            ConfigurationGuard::assertCanVerify(sprintf('Consumer "%s"', $name), $consumer, $keys, $sets);

            self::registerLocalKeySet($services, 'medzuch_jwt.jwk_set.' . $name, $consumer);

            ConfigurationGuard::assertTokenTypeIsUsable($name, $consumer);

            $keySource = self::keySource($services, 'medzuch_jwt.jwk_set.' . $name, 'medzuch_jwt.resolver.' . $name, $consumer);
            $algorithms = array_map(static fn(string $alg): mixed => inline_service(SigningAlgorithms::CLASSES[$alg]), array_values($consumer['allowed_algorithms']));

            // `medzuch_jwt.verifier.<name>` is whatever the handler should
            // call, encryption included, so a consumer that decrypts moves the
            // one built here behind it under a suffix rather than making the
            // handler ask which of two ids it wants.
            $verifier = 'medzuch_jwt.verifier.' . $name . (isset($consumer['jwe']) ? '.signed' : '');
            $leeway = 0 === $consumer['leeway'] ? null : inline_service(DateInterval::class)->args([sprintf('PT%dS', $consumer['leeway'])]);

            if (null === $consumer['token_type']) {
                $services->set('medzuch_jwt.consumer.' . $name, AccessTokenConsumer::class)
                    ->factory([AccessTokenProfile::class, 'consumer'])
                    ->args([
                        $consumer['issuer'],
                        array_values($consumer['audience']),
                        $keySource,
                        $algorithms,
                        service('medzuch_jwt.clock'),
                        null === $logger ? null : service($logger),
                        self::logLevels($logLevels),
                        $leeway,
                    ]);

                $services->set($verifier, ProfileTokenVerifier::class)
                    ->args([service('medzuch_jwt.consumer.' . $name)]);
            } else {
                // The lower-level API, which `04-api-surface.md` calls the one
                // for custom flows and freezes as public. There is no fourth
                // profile to build this from: a `typ` only this application
                // knows has no posture to standardise, and the library's own
                // consumer constructors are `@internal`.
                $services->set('medzuch_jwt.consumer.' . $name, Validator::class)
                    ->factory([CustomValidatorFactory::class, 'forTokenType'])
                    ->args([
                        $consumer['token_type'],
                        $consumer['issuer'],
                        array_values($consumer['audience']),
                        $keySource,
                        $algorithms,
                        [] === $consumer['required_claims'] ? ConfigurationGuard::DEFAULT_REQUIRED_CLAIMS : array_values($consumer['required_claims']),
                        service('medzuch_jwt.clock'),
                        null === $logger ? null : service($logger),
                        self::logLevels($logLevels),
                        $leeway,
                    ]);

                $services->set($verifier, CustomTokenVerifier::class)
                    ->args([service('medzuch_jwt.consumer.' . $name)]);
            }

            if (isset($consumer['jwe'])) {
                self::registerDecryption($services, $name, $consumer['jwe'], $jweKeys, $verifier, $logger, $logLevels);
            }

            // The two answers RFC 6750 asks for that Symfony has none of: the
            // challenge for a request carrying no credentials, and the 403 that
            // names the scope which would have been enough. Both are the
            // application's to wire into its firewall, like every other service
            // here — a bundle that reached into `security.yaml` would be
            // deciding which firewall this consumer belongs to (DEC-1).
            $realm = $consumer['realm'] ?? $name;

            $services->set('medzuch_jwt.entry_point.' . $name, BearerEntryPoint::class)
                ->args([$realm]);

            $services->set('medzuch_jwt.access_denied.' . $name, InsufficientScopeHandler::class)
                ->args([$realm]);

            $services->set('medzuch_jwt.handler.' . $name, AccessTokenHandler::class)
                // Tagged so the profiler pass can find every handler without
                // knowing how consumers are named, and carrying the name it
                // would otherwise have to parse back out of the service id.
                ->tag('medzuch_jwt.token_handler', ['consumer' => $name])
                ->args([
                    service('medzuch_jwt.verifier.' . $name),
                    $name,
                    self::userResolver($name, $consumer['user']),
                    service('medzuch_jwt.clock'),
                    'exclusive' === $consumer['audience_policy'] ? array_values($consumer['audience']) : null,
                    $consumer['max_token_age'],
                    $consumer['leeway'],
                    self::registerDenylist($services, $builder, $name, $consumer['denylist'], $consumer['leeway']),
                    service('event_dispatcher')->nullOnInvalid(),
                    isset($consumer['mtls']) ? self::certificateBinding($consumer['mtls']) : null,
                ]);
        }
    }

    /**
     * @param array{header: string|null, server: string|null, format: string, required: bool} $mtls
     */
    private static function certificateBinding(array $mtls): InlineServiceConfigurator
    {
        return inline_service(CertificateBinding::class)->args([
            service('request_stack'),
            null === $mtls['header'] ? CertificateBinding::SOURCE_SERVER : CertificateBinding::SOURCE_HEADER,
            $mtls['header'] ?? $mtls['server'],
            $mtls['format'],
            $mtls['required'],
        ]);
    }

    /**
     * One firewall, several consumers, the token choosing (C11).
     *
     * Registered as `medzuch_jwt.dispatcher.<name>` rather than under the
     * handler prefix: a firewall names either, and an id that could be a
     * consumer or something that picks between consumers would answer two
     * questions with one name. Tagged like a handler all the same, because the
     * profiler traces what a firewall calls and this is what a firewall calls.
     *
     * The consumers arrive as a locator, so the request builds the one it
     * routed to. Their issuers arrive beside it as plain arguments — which is
     * what lets a `%env(...)%` per tenant work, since the container resolves
     * those on the way in and nothing here has to read one at build.
     *
     * @param array<string, array{consumers: list<string>, realm: string|null}> $dispatchers
     * @param array<string, array{issuer: string, ...}>     $consumers
     */
    private function registerDispatchers(ServicesConfigurator $services, array $dispatchers, array $consumers): void
    {
        foreach ($dispatchers as $name => $dispatcher) {
            ConfigurationGuard::assertCanDispatch($name, $dispatcher, $consumers);

            $routed = array_values($dispatcher['consumers']);

            // The firewall's two RFC 6750 answers belong to whatever it names,
            // and here that is this. A consumer's realm could not stand in for
            // it: a challenge goes out where there is no valid token, which is
            // before anything could say whose tenant the caller meant.
            $realm = $dispatcher['realm'] ?? $name;

            $services->set('medzuch_jwt.entry_point.' . $name, BearerEntryPoint::class)
                ->args([$realm]);

            $services->set('medzuch_jwt.access_denied.' . $name, InsufficientScopeHandler::class)
                ->args([$realm]);

            $services->set('medzuch_jwt.dispatcher.' . $name, IssuerDispatchingHandler::class)
                ->tag('medzuch_jwt.token_handler', ['consumer' => $name])
                ->args([
                    array_combine($routed, array_map(static fn(string $consumer): string => $consumers[$consumer]['issuer'], $routed)),
                    service_locator(array_combine(
                        $routed,
                        array_map(static fn(string $consumer): mixed => service('medzuch_jwt.handler.' . $consumer), $routed),
                    )),
                    $name,
                    service('event_dispatcher')->nullOnInvalid(),
                ]);
        }
    }

    /**
     * The outer layer of an encrypted consumer (C12): a decrypting verifier in
     * front of the one just built, answering to the id the handler asks for.
     *
     * A decorator rather than a branch inside the verifiers, because what the
     * consumer checks does not change — {@see NestedTokenVerifier} says why at
     * length. The key set is registered as its own service for the same reason
     * the verification set is: `debug:container` should be able to show which
     * keys a consumer decrypts with without anyone unpicking an inline chain.
     *
     * @param array{keys: list<string>, allowed_key_management: list<string>, allowed_content_encryption: list<string>} $jwe
     * @param array<string, array{secret: string, algorithm: string, kid: string|null}>                                 $keys
     * @param array<string, string|null>                                                                                $logLevels
     */
    private static function registerDecryption(ServicesConfigurator $services, string $name, array $jwe, array $keys, string $inner, ?string $logger, array $logLevels): void
    {
        ConfigurationGuard::assertCanDecrypt(sprintf('Consumer "%s"', $name), $jwe, $keys);

        $services->set('medzuch_jwt.jwe_key_set.' . $name, JwkSet::class)
            ->factory([JwkSet::class, 'of'])
            ->args(array_map(static fn(string $key): mixed => service('medzuch_jwt.jwe_key.' . $key), array_values($jwe['keys'])));

        $services->set('medzuch_jwt.verifier.' . $name, NestedTokenVerifier::class)
            ->args([
                service($inner),
                // The library's own decrypter, carrying the logger: the two
                // JWE categories in `log_levels` are emitted from in there,
                // and this is the only place in the bundle that builds one.
                inline_service(Decrypter::class)->args([
                    null === $logger ? null : service($logger),
                    self::logLevels($logLevels),
                ]),
                inline_service(StaticJwkSetResolver::class)->args([service('medzuch_jwt.jwe_key_set.' . $name)]),
                array_map(static fn(string $alg): mixed => inline_service(KeyManagementAlgorithms::CLASSES[$alg]), array_values($jwe['allowed_key_management'])),
                array_map(static fn(string $enc): mixed => inline_service(ContentEncryptionAlgorithms::CLASSES[$enc]), array_values($jwe['allowed_content_encryption'])),
            ]);
    }

    /**
     * @param array<string, array{hmac: string|null, pem_private: string|null, pem_public: string|null, jwk_private: string|null, jwk_public: string|null, pem_passphrase: string|null, algorithm: string, kid: string|null}>                                                                              $keys
     * @param array<string, array{issuer: string, client_id: string, keys: list<string>, remote_jwks: string|null, allowed_algorithms: list<string>, leeway: int}>                                                                                                                                         $registrations
     * @param array<string, array{uri: string|null, discovery: string|null, http_client: string, request_factory: string|null, cache_pool: string|null, cache: string|null, cache_ttl: int, min_refresh: int, max_body_bytes: int}>                                                                                                     $sets
     * @param array<string, string|null> $logLevels
     */
    private function registerIdTokens(ServicesConfigurator $services, ContainerBuilder $builder, array $keys, array $registrations, array $sets, ?string $logger, array $logLevels): void
    {
        foreach ($registrations as $name => $registration) {
            ConfigurationGuard::assertCanVerify(sprintf('ID token registration "%s"', $name), $registration, $keys, $sets);

            $id = 'medzuch_jwt.id_token.' . $name;
            self::registerLocalKeySet($services, $id . '.jwk_set', $registration);

            $services->set($id, IdTokenVerifier::class)
                ->args([
                    $registration['issuer'],
                    $registration['client_id'],
                    self::keySource($services, $id . '.jwk_set', $id . '.resolver', $registration),
                    array_map(static fn(string $alg): mixed => inline_service(SigningAlgorithms::CLASSES[$alg]), array_values($registration['allowed_algorithms'])),
                    service('medzuch_jwt.clock'),
                    null === $logger ? null : service($logger),
                    0 === $registration['leeway'] ? null : inline_service(DateInterval::class)->args([sprintf('PT%dS', $registration['leeway'])]),
                    self::logLevels($logLevels),
                ])
                // Public because the application calls it directly, from its
                // OIDC callback: there is no firewall to inject it into.
                ->public();

            // …and injectable by name, so a controller can ask for
            // `IdTokenVerifier $partner` and get the registration called
            // "partner" rather than a container lookup by string.
            $builder->registerAliasForArgument($id, IdTokenVerifier::class, $name);
        }
    }

    /**
     * This application as an OpenID Connect provider (I6).
     *
     * The same two services an access-token issuer gets — a profile bound to
     * one identity and one key, and the issuer in front of it — and public for
     * the reason {@see IdTokenVerifier} is: an ID token is minted from a
     * controller at the end of an authorization flow, and there is no firewall
     * to inject it into.
     *
     * @param array<string, array{hmac: string|null, pem_private: string|null, pem_public: string|null, jwk_private: string|null, jwk_public: string|null, pem_passphrase: string|null, algorithm: string, kid: string|null}> $keys
     * @param array<string, array{issuer: string, key: string, ttl: int, client_id: string|null}>                                                                                                                             $issuers
     */
    private function registerIdTokenIssuers(ServicesConfigurator $services, ContainerBuilder $builder, array $keys, array $issuers): void
    {
        foreach ($issuers as $name => $issuer) {
            ConfigurationGuard::assertCanSign(sprintf('ID token issuer "%s"', $name), $issuer['key'], $keys);

            $id = 'medzuch_jwt.id_token_issuer.' . $name;

            $services->set($id . '.profile', IdTokenProfile::class)
                ->factory([IdTokenProfile::class, 'issuer'])
                ->args([
                    $issuer['issuer'],
                    inline_service(SigningAlgorithms::CLASSES[$keys[$issuer['key']]['algorithm']]),
                    service('medzuch_jwt.key.' . $issuer['key'] . '.signing'),
                    service('medzuch_jwt.clock'),
                ]);

            $services->set($id, IdTokenIssuer::class)
                ->args([service($id . '.profile'), $issuer['ttl'], $issuer['client_id']])
                ->public();

            $builder->registerAliasForArgument($id, IdTokenIssuer::class, $name);
        }
    }

    /**
     * The document this application publishes about itself (K8).
     *
     * Assembled here rather than in the controller: nothing in it varies per
     * request, so a document built per call would be recomputed for every
     * conditional request it exists to answer cheaply.
     *
     * Registered only when an issuer is named. The section carries defaults so
     * the tree can describe it, and an application that configures none of it
     * should get no endpoint rather than one serving `{}`.
     *
     * @param array{issuer: string|null, jwks_uri: string|null, extra: array<string, mixed>, cache_max_age: int} $metadata
     */
    private function registerMetadata(ServicesConfigurator $services, ContainerBuilder $builder, array $metadata): void
    {
        if (null === $metadata['issuer']) {
            return;
        }

        ConfigurationGuard::assertMetadataIsPublishable($metadata, $builder);

        // `issuer` first, because a reader compares it against the identifier
        // it fetched the document for before reading anything else; the rest in
        // the order the application wrote it.
        $document = ['issuer' => $metadata['issuer']];

        if (null !== $metadata['jwks_uri']) {
            $document['jwks_uri'] = $metadata['jwks_uri'];
        }

        $services->set('medzuch_jwt.metadata_controller', MetadataController::class)
            ->args([$document + $metadata['extra'], $metadata['cache_max_age']])
            // Public for the same reason the JWK Set controller is: it is what
            // makes `controller: medzuch_jwt.metadata_controller` resolvable.
            ->public();
    }

    /**
     * Both halves of RFC 8417 (C8, I7). Neither is wired into a firewall: a SET
     * authenticates nobody, so both services are public and injectable by name,
     * the way {@see IdTokenVerifier} is, and an application calls them from the
     * controller behind its delivery endpoint.
     *
     * @param array<string, array{hmac: string|null, pem_private: string|null, pem_public: string|null, jwk_private: string|null, jwk_public: string|null, pem_passphrase: string|null, algorithm: string, kid: string|null}> $keys
     * @param array{issuers: array<string, array{issuer: string, key: string, audience: list<string>}>, consumers: array<string, array{issuer: string, keys: list<string>, remote_jwks: string|null, allowed_algorithms: list<string>, audience: string|null, leeway: int}>} $events
     * @param array<string, array{uri: string|null, discovery: string|null, http_client: string, request_factory: string|null, cache_pool: string|null, cache: string|null, cache_ttl: int, min_refresh: int, max_body_bytes: int}> $sets
     * @param array<string, string|null> $logLevels
     */
    private function registerSecurityEvents(ServicesConfigurator $services, ContainerBuilder $builder, array $keys, array $events, array $sets, ?string $logger, array $logLevels): void
    {
        foreach ($events['issuers'] as $name => $stream) {
            ConfigurationGuard::assertCanSign(sprintf('Security event stream "%s"', $name), $stream['key'], $keys);

            $id = 'medzuch_jwt.security_event_issuer.' . $name;

            $services->set($id . '.profile', SetProfile::class)
                ->factory([SetProfile::class, 'issuer'])
                ->args([
                    $stream['issuer'],
                    inline_service(SigningAlgorithms::CLASSES[$keys[$stream['key']]['algorithm']]),
                    service('medzuch_jwt.key.' . $stream['key'] . '.signing'),
                    service('medzuch_jwt.clock'),
                ]);

            $services->set($id, SecurityEventIssuer::class)
                ->args([service($id . '.profile'), array_values($stream['audience'])])
                ->public();

            $builder->registerAliasForArgument($id, SecurityEventIssuer::class, $name);
        }

        foreach ($events['consumers'] as $name => $receiver) {
            ConfigurationGuard::assertCanVerify(sprintf('Security event consumer "%s"', $name), $receiver, $keys, $sets);
            ConfigurationGuard::assertAudienceIsUsable(sprintf('Security event consumer "%s"', $name), $receiver['audience'], $builder);

            $id = 'medzuch_jwt.security_event_consumer.' . $name;
            self::registerLocalKeySet($services, $id . '.jwk_set', $receiver);

            // Built here rather than inside the verifier: nothing a SET is
            // checked against varies per request, unlike the ID token's nonce,
            // so there is no reason to rebuild the consumer for every delivery.
            $services->set($id . '.consumer', SetConsumer::class)
                ->factory([SetProfile::class, 'consumer'])
                ->args([
                    $receiver['issuer'],
                    self::keySource($services, $id . '.jwk_set', $id . '.resolver', $receiver),
                    array_map(static fn(string $alg): mixed => inline_service(SigningAlgorithms::CLASSES[$alg]), array_values($receiver['allowed_algorithms'])),
                    $receiver['audience'],
                    service('medzuch_jwt.clock'),
                    null === $logger ? null : service($logger),
                    self::logLevels($logLevels),
                    0 === $receiver['leeway'] ? null : inline_service(DateInterval::class)->args([sprintf('PT%dS', $receiver['leeway'])]),
                ]);

            $services->set($id, SecurityEventVerifier::class)
                ->args([service($id . '.consumer')])
                ->public();

            $builder->registerAliasForArgument($id, SecurityEventVerifier::class, $name);
        }
    }

    /**
     * @param array<string, array{cookie: string, same_site_only: bool}> $extractors
     */
    private function registerTokenExtractors(ServicesConfigurator $services, array $extractors): void
    {
        foreach ($extractors as $name => $extractor) {
            $services->set('medzuch_jwt.token_extractor.' . $name, CookieTokenExtractor::class)
                ->args([$extractor['cookie'], $extractor['same_site_only']]);
        }
    }

    /**
     * The denylist this consumer asks, or nothing at all.
     *
     * Nothing, rather than a null object that always answers "not revoked":
     * the check is one branch either way, and a service in the container would
     * say revocation is configured when it is not — `debug:container` would
     * show a denylist to an application that never asked for one (DEC-3 called
     * for a NullDenylist; this is the same default said with less).
     *
     * @param array{service: string|null, cache_pool: string|null, cache: string|null, prefix: string} $denylist
     */
    private static function registerDenylist(ServicesConfigurator $services, ContainerBuilder $builder, string $name, array $denylist, int $leeway): ?ReferenceConfigurator
    {
        $named = array_filter([
            'service' => $denylist['service'],
            'cache_pool' => $denylist['cache_pool'],
            'cache' => $denylist['cache'],
        ], static fn(?string $id): bool => null !== $id);

        if (count($named) > 1) {
            throw new InvalidConfigurationException(sprintf('Consumer "%s" gives its denylist %s. Give one: a service of your own, or a cache for the one this bundle ships.', $name, '"' . implode('" and "', array_keys($named)) . '"'));
        }

        if ([] === $named) {
            return null;
        }

        $id = 'medzuch_jwt.denylist.' . $name;

        // A named service, not an argument built in place: revocation is only
        // half a feature if nothing can revoke. The application needs to reach
        // this from a logout controller, so it is public and injectable by
        // argument name, exactly like the consumer it belongs to.
        if (null !== $denylist['service']) {
            // A prefix beside a service of your own is a setting nothing will
            // read: the prefix belongs to the cache implementation this bundle
            // ships, and yours keys its own store however it likes.
            if (ConfigurationTree::DEFAULT_DENYLIST_PREFIX !== $denylist['prefix']) {
                throw new InvalidConfigurationException(sprintf('Consumer "%s" sets a denylist "prefix" beside its own "service". The prefix belongs to the cache this bundle ships; a service of yours keys its store itself.', $name));
            }

            $services->alias($id, $denylist['service'])->public();
        } else {
            $services->set($id, CacheTokenDenylist::class)
                ->args([
                    null !== $denylist['cache']
                        ? service($denylist['cache'])
                        : inline_service(Psr16Cache::class)->args([service((string) $denylist['cache_pool'])]),
                    service('medzuch_jwt.clock'),
                    $denylist['prefix'],
                    $leeway,
                ])
                ->public();
        }

        $builder->registerAliasForArgument($id, TokenDenylistInterface::class, $name);

        return service($id);
    }

    /**
     * Which of the three answers to "who is this token about" this consumer
     * gives, as one collaborator rather than a handful of nullable arguments
     * the handler would have to interpret.
     *
     * @param array{mode: string, identity_claim: string, factory: string|null, roles: array{claim: string|null, separator: string|null, prefix: string, defaults: list<string>}} $user
     */
    private static function userResolver(string $name, array $user): InlineServiceConfigurator
    {
        ConfigurationGuard::assertUserModeIsCoherent($name, $user);

        return match ($user['mode']) {
            'claims' => inline_service(ClaimsUserResolver::class)->args([
                $user['identity_claim'],
                inline_service(ClaimRoles::class)->args([
                    $user['roles']['claim'],
                    $user['roles']['separator'],
                    $user['roles']['prefix'],
                    array_values($user['roles']['defaults']),
                ]),
            ]),
            'custom' => inline_service(CustomUserResolver::class)->args([service((string) $user['factory'])]),
            default => inline_service(ProviderUserResolver::class)->args([$user['identity_claim']]),
        };
    }

    /**
     * What the consumer verifies against: the local set, the remote one, or
     * both — and when both, the local one first, so a key already configured
     * is never a network round trip, and an issuer outage cannot stop tokens
     * signed with keys this application already holds (K6).
     *
     * A composite is only worth building when there is something to compose:
     * with one source the resolver is that source, and the set goes to the
     * profile as a set, which is what it does when no remote is configured at
     * all.
     *
     * @param array{keys: list<string>, remote_jwks: string|null, ...} $entry
     */
    private static function keySource(ServicesConfigurator $services, string $setId, string $resolverId, array $entry): mixed
    {
        if (null === $entry['remote_jwks']) {
            return service($setId);
        }

        $remote = service('medzuch_jwt.remote_jwks.' . $entry['remote_jwks']);

        if ([] === $entry['keys']) {
            return $remote;
        }

        $services->set($resolverId, CompositeResolver::class)
            ->args([
                inline_service(StaticJwkSetResolver::class)->args([service($setId)]),
                $remote,
            ]);

        return service($resolverId);
    }

    /**
     * The levels service, or null where every category was left alone.
     *
     * Named arguments rather than positional, so the two JWE categories this
     * bundle has no option for keep the library's defaults instead of being
     * restated here — a copy of somebody else's default is a copy that goes
     * stale. A fresh definition per call site, because a `Definition` handed to
     * two services is one object in two places.
     *
     * @param array<string, string|null> $levels
     */
    private static function logLevels(array $levels): ?InlineServiceConfigurator
    {
        if (!self::hasLevels($levels)) {
            return null;
        }

        $service = inline_service(LogLevels::class);

        foreach ($levels as $option => $level) {
            if (null !== $level) {
                $service = $service->arg('$' . ConfigurationTree::LOG_LEVELS[$option][0], $level);
            }
        }

        return $service;
    }

    /**
     * Whether any category was written at all.
     *
     * One rule in one place: the build-time refusal of levels without a logger
     * and the early return here have to agree, or {@see logLevels()} could
     * return a service on a configuration the refusal let past.
     *
     * @param array<string, string|null> $levels
     */
    private static function hasLevels(array $levels): bool
    {
        return [] !== array_filter($levels, static fn(?string $level): bool => null !== $level);
    }

    /**
     * The local half of a verification set, registered only when there is one:
     * an entry verifying against a remote set alone would otherwise leave a
     * service nothing references, showing up in `debug:container` as a key set
     * with no keys in it.
     *
     * @param array{keys: list<string>, ...}                                                                                                                                                                 $entry
     */
    private static function registerLocalKeySet(ServicesConfigurator $services, string $setId, array $entry): void
    {
        if ([] === $entry['keys']) {
            return;
        }

        $services->set($setId, JwkSet::class)
            ->factory([JwkSet::class, 'of'])
            ->args(array_map(static fn(string $key): mixed => service('medzuch_jwt.key.' . $key . '.verification'), array_values($entry['keys'])));
    }
}

<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Composer\InstalledVersions;
use Defuse\Crypto\Crypto;
use Defuse\Crypto\Key;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\CodeChallengeVerifiers\PlainVerifier;
use League\OAuth2\Server\CodeChallengeVerifiers\S256Verifier;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\DeviceCodeEntityInterface;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Entities\Traits\AccessTokenTrait;
use League\OAuth2\Server\Entities\Traits\AuthCodeTrait;
use League\OAuth2\Server\Entities\Traits\ClientTrait;
use League\OAuth2\Server\Entities\Traits\DeviceCodeTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\RefreshTokenTrait;
use League\OAuth2\Server\Entities\Traits\ScopeTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;
use League\OAuth2\Server\Entities\UserEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Grant\ImplicitGrant;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Middleware\AuthorizationServerMiddleware;
use League\OAuth2\Server\Middleware\ResourceServerMiddleware;
use League\OAuth2\Server\RedirectUriValidators\RedirectUriValidator;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\ResourceServer;

$root = dirname(__DIR__, 2);
$casesDir = $root . '/conformance/cases';
$fixturesDir = $root . '/conformance/fixtures';

if (!is_dir($fixturesDir)) {
    mkdir($fixturesDir, 0777, true);
}

$readJson = static function (string $path): array {
    return json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
};

$writeJson = static function (string $path, array $data): void {
    file_put_contents(
        $path,
        json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n"
    );
};

$keys = $readJson($casesDir . '/keys.json');
$defuseKey = Key::loadFromAsciiSafeString($keys['defuse_key_ascii']);
$defusePassword = $keys['defuse_password'];
$privateKey = new CryptKey($keys['rsa2048_private_pem'], null, false);
$encryptedPrivateKey = new CryptKey($keys['rsa2048_encrypted_private_pem'], $keys['rsa2048_passphrase'], false);
$publicKey = new CryptKey($keys['rsa2048_public_pem'], null, false);

// ---------------------------------------------------------------------------
// Synthetic Entities & In-Memory Repositories
// ---------------------------------------------------------------------------

final class TestScope implements ScopeEntityInterface
{
    use EntityTrait;
    use ScopeTrait;

    public function __construct(string $id)
    {
        $this->setIdentifier($id);
    }
}

final class TestUser implements UserEntityInterface
{
    use EntityTrait;

    public function __construct(string $id)
    {
        $this->setIdentifier($id);
    }
}

final class TestClient implements ClientEntityInterface
{
    use ClientTrait;
    use EntityTrait;

    /** @var string[]|null */
    private ?array $allowedGrants;

    /**
     * @param string|string[] $redirectUri
     * @param string[]|null $allowedGrants
     */
    public function __construct(
        string $id,
        string $name,
        string|array $redirectUri,
        bool $isConfidential,
        ?array $allowedGrants = null
    ) {
        $this->setIdentifier($id);
        $this->name = $name;
        $this->redirectUri = $redirectUri;
        $this->isConfidential = $isConfidential;
        $this->allowedGrants = $allowedGrants;
    }

    public function supportsGrantType(string $grantType): bool
    {
        if ($this->allowedGrants === null) {
            return true;
        }
        return in_array($grantType, $this->allowedGrants, true);
    }
}

final class TestAccessToken implements AccessTokenEntityInterface
{
    use AccessTokenTrait;
    use EntityTrait;
    use TokenEntityTrait;
}

final class TestAuthCode implements AuthCodeEntityInterface
{
    use AuthCodeTrait;
    use EntityTrait;
    use TokenEntityTrait;
}

final class TestRefreshToken implements RefreshTokenEntityInterface
{
    use EntityTrait;
    use RefreshTokenTrait;
}

final class TestDeviceCode implements DeviceCodeEntityInterface
{
    use DeviceCodeTrait;
    use EntityTrait;
    use TokenEntityTrait;
}

final class TestClientRepository implements ClientRepositoryInterface
{
    /** @var array<string, array{client: TestClient, secret: ?string}> */
    private array $clients;

    public function __construct()
    {
        $this->clients = [
            'client-confidential' => [
                'client' => new TestClient(
                    'client-confidential',
                    'Confidential App',
                    'https://app.example.test/callback',
                    true
                ),
                'secret' => 'secret-confidential',
            ],
            'client-public' => [
                'client' => new TestClient(
                    'client-public',
                    'Public App',
                    'https://app.example.test/callback',
                    false
                ),
                'secret' => null,
            ],
            'client-multi-redirect' => [
                'client' => new TestClient(
                    'client-multi-redirect',
                    'Multi Redirect App',
                    ['https://app.example.test/callback', 'https://app.example.test/alt'],
                    true
                ),
                'secret' => 'secret-multi',
            ],
            'client-cc-only' => [
                'client' => new TestClient(
                    'client-cc-only',
                    'Client Credentials Only',
                    'https://app.example.test/callback',
                    true,
                    ['client_credentials']
                ),
                'secret' => 'secret-cc-only',
            ],
            'client-other' => [
                'client' => new TestClient(
                    'client-other',
                    'Other App',
                    'https://other.example.test/callback',
                    true
                ),
                'secret' => 'secret-other',
            ],
        ];
    }

    public function getClientEntity(string $clientIdentifier): ?ClientEntityInterface
    {
        return $this->clients[$clientIdentifier]['client'] ?? null;
    }

    public function validateClient(string $clientIdentifier, ?string $clientSecret, ?string $grantType): bool
    {
        if (!isset($this->clients[$clientIdentifier])) {
            return false;
        }
        $entry = $this->clients[$clientIdentifier];
        if (!$entry['client']->isConfidential()) {
            return true;
        }
        return $entry['secret'] !== null && $clientSecret !== null && hash_equals($entry['secret'], $clientSecret);
    }
}

final class TestScopeRepository implements ScopeRepositoryInterface
{
    private const VALID = ['read', 'write', 'admin'];

    public function getScopeEntityByIdentifier(string $identifier): ?ScopeEntityInterface
    {
        if (!in_array($identifier, self::VALID, true)) {
            return null;
        }
        return new TestScope($identifier);
    }

    public function finalizeScopes(
        array $scopes,
        string $grantType,
        ClientEntityInterface $clientEntity,
        ?string $userIdentifier = null,
        ?string $authCodeId = null
    ): array {
        return $scopes;
    }
}

final class TestAccessTokenRepository implements AccessTokenRepositoryInterface
{
    /** @var array<string, bool> */
    public array $revoked = [];
    /** @var string[] */
    public array $persisted = [];

    public function getNewToken(
        ClientEntityInterface $clientEntity,
        array $scopes,
        ?string $userIdentifier = null
    ): AccessTokenEntityInterface {
        $token = new TestAccessToken();
        $token->setClient($clientEntity);
        foreach ($scopes as $scope) {
            $token->addScope($scope);
        }
        if ($userIdentifier !== null) {
            $token->setUserIdentifier($userIdentifier);
        }
        return $token;
    }

    public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void
    {
        $this->persisted[] = $accessTokenEntity->getIdentifier();
    }

    public function revokeAccessToken(string $tokenId): void
    {
        $this->revoked[$tokenId] = true;
    }

    public function isAccessTokenRevoked(string $tokenId): bool
    {
        return $this->revoked[$tokenId] ?? false;
    }
}

final class TestAuthCodeRepository implements AuthCodeRepositoryInterface
{
    /** @var array<string, bool> */
    public array $revoked = [];

    public function getNewAuthCode(): AuthCodeEntityInterface
    {
        return new TestAuthCode();
    }

    public function persistNewAuthCode(AuthCodeEntityInterface $authCodeEntity): void
    {
    }

    public function revokeAuthCode(string $codeId): void
    {
        $this->revoked[$codeId] = true;
    }

    public function isAuthCodeRevoked(string $codeId): bool
    {
        return $this->revoked[$codeId] ?? false;
    }
}

final class TestRefreshTokenRepository implements RefreshTokenRepositoryInterface
{
    /** @var array<string, bool> */
    public array $revoked = [];

    public function getNewRefreshToken(): ?RefreshTokenEntityInterface
    {
        return new TestRefreshToken();
    }

    public function persistNewRefreshToken(RefreshTokenEntityInterface $refreshTokenEntity): void
    {
    }

    public function revokeRefreshToken(string $tokenId): void
    {
        $this->revoked[$tokenId] = true;
    }

    public function isRefreshTokenRevoked(string $tokenId): bool
    {
        return $this->revoked[$tokenId] ?? false;
    }
}

final class TestUserRepository implements UserRepositoryInterface
{
    public function getUserEntityByUserCredentials(
        string $username,
        string $password,
        string $grantType,
        ClientEntityInterface $clientEntity
    ): ?UserEntityInterface {
        if ($username === 'jane@example.test' && $password === 'synthetic-user-password') {
            return new TestUser('user-42');
        }
        return null;
    }
}

final class TestDeviceCodeRepository implements DeviceCodeRepositoryInterface
{
    /** @var array<string, DeviceCodeEntityInterface> */
    public array $codes = [];
    /** @var array<string, bool> */
    public array $revoked = [];

    public function getNewDeviceCode(): DeviceCodeEntityInterface
    {
        return new TestDeviceCode();
    }

    public function persistDeviceCode(DeviceCodeEntityInterface $deviceCodeEntity): void
    {
        $this->codes[$deviceCodeEntity->getIdentifier()] = $deviceCodeEntity;
    }

    public function getDeviceCodeEntityByDeviceCode(string $deviceCodeEntity): ?DeviceCodeEntityInterface
    {
        return $this->codes[$deviceCodeEntity] ?? null;
    }

    public function revokeDeviceCode(string $codeId): void
    {
        $this->revoked[$codeId] = true;
    }

    public function isDeviceCodeRevoked(string $codeId): bool
    {
        return $this->revoked[$codeId] ?? false;
    }
}

// Helper to normalize headers (lowercase keys, single string values)
$normalizeHeaders = static function (array $headers): array {
    $out = [];
    foreach ($headers as $k => $vals) {
        $out[strtolower($k)] = implode(', ', $vals);
    }
    ksort($out);
    return $out;
};

// Helper to decode a JWT's header and payload deterministically
$decodeJwtParts = static function (string $jwt): array {
    $parts = explode('.', $jwt);
    $decode = static function (string $seg): array {
        $pad = strlen($seg) % 4;
        if ($pad > 0) {
            $seg .= str_repeat('=', 4 - $pad);
        }
        return json_decode((string) base64_decode(strtr($seg, '-_', '+/'), true), true, 512, JSON_THROW_ON_ERROR);
    };
    return [
        'segment_count' => count($parts),
        'header' => $decode($parts[0]),
        'claims' => $decode($parts[1]),
    ];
};

// ---------------------------------------------------------------------------
// 1. Crypto Fixtures (CryptKey + Defuse v2 Key/Password + Deterministic JWT)
// ---------------------------------------------------------------------------
$cryptoFixtures = [];

// Defuse key decrypt vector
$cryptoFixtures[] = [
    'id' => 'crypto-defuse-key-decrypt-vector',
    'key_ascii' => $keys['defuse_key_ascii'],
    'ciphertext' => $keys['vectors']['defuse_key_hello']['ciphertext'],
    'decrypted_plaintext' => Crypto::decrypt($keys['vectors']['defuse_key_hello']['ciphertext'], $defuseKey),
    'header_hex' => substr($keys['vectors']['defuse_key_hello']['ciphertext'], 0, 8),
];

// Defuse password decrypt vector
$cryptoFixtures[] = [
    'id' => 'crypto-defuse-password-decrypt-vector',
    'password' => $defusePassword,
    'ciphertext' => $keys['vectors']['defuse_password_hello']['ciphertext'],
    'decrypted_plaintext' => Crypto::decryptWithPassword($keys['vectors']['defuse_password_hello']['ciphertext'], $defusePassword),
    'header_hex' => substr($keys['vectors']['defuse_password_hello']['ciphertext'], 0, 8),
];

// Defuse key roundtrip structural check
$rtKey = Crypto::encrypt('{"roundtrip":true}', $defuseKey);
$cryptoFixtures[] = [
    'id' => 'crypto-defuse-key-roundtrip',
    'header_hex' => substr($rtKey, 0, 8),
    'hex_length' => strlen($rtKey),
    'decrypted' => Crypto::decrypt($rtKey, $defuseKey),
];

// Defuse tampered ciphertext fails
$tampered = $keys['vectors']['defuse_key_hello']['ciphertext'];
$tampered = substr($tampered, 0, -2) . (substr($tampered, -2) === '00' ? 'ff' : '00');
$tamperedFailed = false;
try {
    Crypto::decrypt($tampered, $defuseKey);
} catch (\Defuse\Crypto\Exception\WrongKeyOrModifiedCiphertextException) {
    $tamperedFailed = true;
}
$cryptoFixtures[] = [
    'id' => 'crypto-defuse-tampered-rejected',
    'rejected' => $tamperedFailed,
];

// CryptKey valid plain & encrypted PEM load + invalid rejected
$invalidCryptKeyRejected = false;
try {
    new CryptKey('not-a-valid-key', null, false);
} catch (LogicException) {
    $invalidCryptKeyRejected = true;
}
$cryptoFixtures[] = [
    'id' => 'crypto-cryptkey-load',
    'plain_private_loaded' => $privateKey->getKeyContents() === $keys['rsa2048_private_pem'],
    'encrypted_private_loaded' => $encryptedPrivateKey->getKeyContents() === $keys['rsa2048_encrypted_private_pem']
        && $encryptedPrivateKey->getPassPhrase() === $keys['rsa2048_passphrase'],
    'public_loaded' => $publicKey->getKeyContents() === $keys['rsa2048_public_pem'],
    'invalid_rejected' => $invalidCryptKeyRejected,
];

// Deterministic RS256 JWTs generated by lcobucci/jwt 5.7.0 (matching AccessTokenTrait::convertToJWT)
$jwtConfig = Configuration::forAsymmetricSigner(
    new Sha256(),
    InMemory::plainText($keys['rsa2048_private_pem']),
    InMemory::plainText($keys['rsa2048_public_pem'])
);
$jwtConfigEnc = Configuration::forAsymmetricSigner(
    new Sha256(),
    InMemory::plainText($keys['rsa2048_encrypted_private_pem'], $keys['rsa2048_passphrase']),
    InMemory::plainText($keys['rsa2048_public_pem'])
);
$jwtConfigOther = Configuration::forAsymmetricSigner(
    new Sha256(),
    InMemory::plainText($keys['rsa2048_other_private_pem']),
    InMemory::plainText($keys['rsa2048_other_public_pem'])
);

$iatPast = new DateTimeImmutable('@1767225600');    // 2026-01-01T00:00:00Z
$expFuture = new DateTimeImmutable('@4070908800');  // 2099-01-01T00:00:00Z
$expPast = new DateTimeImmutable('@1577836800');    // 2020-01-01T00:00:00Z
$nbfFuture = new DateTimeImmutable('@4070908800');  // 2099-01-01T00:00:00Z

$makeDeterministicJwt = static function (
    Configuration $cfg,
    string $aud,
    string $jti,
    DateTimeImmutable $iat,
    DateTimeImmutable $nbf,
    DateTimeImmutable $exp,
    string $sub,
    array $scopes
): string {
    return $cfg->builder()
        ->permittedFor($aud)
        ->identifiedBy($jti)
        ->issuedAt($iat)
        ->canOnlyBeUsedAfter($nbf)
        ->expiresAt($exp)
        ->relatedTo($sub)
        ->withClaim('scopes', $scopes)
        ->getToken($cfg->signer(), $cfg->signingKey())
        ->toString();
};

$jwtValidUser = $makeDeterministicJwt($jwtConfig, 'client-confidential', 'jti-user-001', $iatPast, $iatPast, $expFuture, 'user-42', ['read', 'write']);
$jwtValidClientOnly = $makeDeterministicJwt($jwtConfig, 'client-confidential', 'jti-client-001', $iatPast, $iatPast, $expFuture, 'client-confidential', ['read']);
$jwtValidEncKey = $makeDeterministicJwt($jwtConfigEnc, 'client-confidential', 'jti-enc-001', $iatPast, $iatPast, $expFuture, 'user-42', ['read']);
$jwtOtherKey = $makeDeterministicJwt($jwtConfigOther, 'client-confidential', 'jti-other-001', $iatPast, $iatPast, $expFuture, 'user-42', ['read']);
$jwtExpired = $makeDeterministicJwt($jwtConfig, 'client-confidential', 'jti-exp-001', new DateTimeImmutable('@1577833200'), new DateTimeImmutable('@1577833200'), $expPast, 'user-42', ['read']);
$jwtFutureNbf = $makeDeterministicJwt($jwtConfig, 'client-confidential', 'jti-nbf-001', $iatPast, $nbfFuture, new DateTimeImmutable('@4070912400'), 'user-42', ['read']);

$b64url = static fn (string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
$jwtAlgNone = $b64url('{"typ":"JWT","alg":"none"}') . '.' . $b64url(json_encode([
    'aud' => 'client-confidential',
    'jti' => 'jti-none-001',
    'iat' => 1767225600,
    'nbf' => 1767225600,
    'exp' => 4070908800,
    'sub' => 'user-42',
    'scopes' => ['admin'],
], JSON_UNESCAPED_SLASHES)) . '.';

$validParts = explode('.', $jwtValidUser);
$tamperedClaims = $b64url(json_encode([
    'aud' => 'client-confidential',
    'jti' => 'jti-user-001',
    'iat' => 1767225600,
    'nbf' => 1767225600,
    'exp' => 4070908800,
    'sub' => 'admin-1',
    'scopes' => ['admin'],
], JSON_UNESCAPED_SLASHES));
$jwtTampered = $validParts[0] . '.' . $tamperedClaims . '.' . $validParts[2];

$cryptoFixtures[] = [
    'id' => 'crypto-rs256-deterministic-jwt',
    'jwt' => $jwtValidUser,
    'decoded' => $decodeJwtParts($jwtValidUser),
];

$writeJson($fixturesDir . '/crypto.json', [
    'schema' => 1,
    'cases' => $cryptoFixtures,
]);

// ---------------------------------------------------------------------------
// 2. Validators Fixtures (RedirectUriValidator + PKCE S256 & plain)
// ---------------------------------------------------------------------------
$validatorCases = $readJson($casesDir . '/validators.json');
$validatorFixtures = [];

foreach ($validatorCases['redirect_uri_cases'] as $c) {
    $v = new RedirectUriValidator($c['allowed']);
    $validatorFixtures[] = [
        'id' => $c['id'],
        'kind' => 'redirect_uri',
        'allowed' => $c['allowed'],
        'candidate' => $c['candidate'],
        'valid' => $v->validateRedirectUri($c['candidate']),
    ];
}

$s256 = new S256Verifier();
$plain = new PlainVerifier();
foreach ($validatorCases['pkce_cases'] as $c) {
    $verifier = $c['method'] === 'S256' ? $s256 : $plain;
    $validatorFixtures[] = [
        'id' => $c['id'],
        'kind' => 'pkce',
        'method' => $c['method'],
        'verifier' => $c['verifier'],
        'challenge' => $c['challenge'],
        'valid' => $verifier->verifyCodeChallenge($c['verifier'], $c['challenge']),
    ];
}

$writeJson($fixturesDir . '/validators.json', [
    'schema' => 1,
    'cases' => $validatorFixtures,
]);

// ---------------------------------------------------------------------------
// 3. Errors & Responses Fixtures
// ---------------------------------------------------------------------------
$errCases = $readJson($casesDir . '/errors-and-responses.json');
$errFixtures = [];

foreach ($errCases['exception_cases'] as $c) {
    $factory = $c['factory'];
    $args = $c['args'] ?? [];
    if ($factory === 'invalidClient') {
        $req = new ServerRequest();
        if (($c['auth_header'] ?? null) !== null) {
            $req = $req->withHeader('Authorization', $c['auth_header']);
        }
        $ex = OAuthServerException::invalidClient($req);
    } else {
        /** @var OAuthServerException $ex */
        $ex = OAuthServerException::$factory(...$args);
    }

    $useFragment = (bool) ($c['use_fragment'] ?? false);
    $resp = $ex->generateHttpResponse(new Response(), $useFragment);
    $bodyStr = (string) $resp->getBody();

    $errFixtures[] = [
        'id' => $c['id'],
        'factory' => $factory,
        'error_type' => $ex->getErrorType(),
        'code' => $ex->getCode(),
        'http_status_method' => $ex->getHttpStatusCode(),
        'response_status' => $resp->getStatusCode(),
        'has_redirect' => $ex->hasRedirect(),
        'hint' => $ex->getHint(),
        'payload' => $ex->getPayload(),
        'headers' => $normalizeHeaders($resp->getHeaders()),
        'body_json' => $bodyStr !== '' ? json_decode($bodyStr, true, 512, JSON_THROW_ON_ERROR) : null,
    ];
}

$writeJson($fixturesDir . '/errors-and-responses.json', [
    'schema' => 1,
    'cases' => $errFixtures,
]);

// ---------------------------------------------------------------------------
// 4. Grants Fixtures (AuthorizationServer end-to-end)
// ---------------------------------------------------------------------------
$grantCases = $readJson($casesDir . '/grants.json');
$grantFixtures = [];

$buildServer = static function (array $opts = []) use ($privateKey, $defuseKey, $defusePassword): array {
    $clientRepo = new TestClientRepository();
    $accessTokenRepo = new TestAccessTokenRepository();
    $scopeRepo = new TestScopeRepository();
    $authCodeRepo = new TestAuthCodeRepository();
    $refreshTokenRepo = new TestRefreshTokenRepository();
    $userRepo = new TestUserRepository();
    $deviceCodeRepo = new TestDeviceCodeRepository();

    foreach (($opts['revoked_auth_codes'] ?? []) as $id) {
        $authCodeRepo->revokeAuthCode($id);
    }
    foreach (($opts['revoked_refresh_tokens'] ?? []) as $id) {
        $refreshTokenRepo->revokeRefreshToken($id);
    }

    $encKey = ($opts['encryption_mode'] ?? 'key') === 'password' ? $defusePassword : $defuseKey;
    $server = new AuthorizationServer(
        $clientRepo,
        $accessTokenRepo,
        $scopeRepo,
        $privateKey,
        $encKey
    );

    if (isset($opts['default_scope'])) {
        $server->setDefaultScope($opts['default_scope']);
    }
    if (isset($opts['revoke_refresh_tokens'])) {
        $server->revokeRefreshTokens((bool) $opts['revoke_refresh_tokens']);
    }

    $events = [];
    foreach ([
        RequestEvent::CLIENT_AUTHENTICATION_FAILED,
        RequestEvent::USER_AUTHENTICATION_FAILED,
        RequestEvent::REFRESH_TOKEN_CLIENT_FAILED,
        RequestEvent::ACCESS_TOKEN_ISSUED,
        RequestEvent::REFRESH_TOKEN_ISSUED,
    ] as $evName) {
        $server->getEmitter()->addListener($evName, static function (RequestEvent $e) use (&$events): void {
            $events[] = $e->getName();
        });
    }

    $authCodeGrant = new AuthCodeGrant($authCodeRepo, $refreshTokenRepo, new DateInterval('PT10M'));
    if (!empty($opts['disable_require_pkce_for_public'])) {
        $authCodeGrant->disableRequireCodeChallengeForPublicClients();
    }
    $server->enableGrantType($authCodeGrant, new DateInterval('PT1H'));

    $server->enableGrantType(new ClientCredentialsGrant(), new DateInterval('PT1H'));
    $server->enableGrantType(new RefreshTokenGrant($refreshTokenRepo), new DateInterval('PT1H'));
    $server->enableGrantType(new PasswordGrant($userRepo, $refreshTokenRepo), new DateInterval('PT1H'));

    $implicitGrant = new ImplicitGrant(
        new DateInterval('PT1H'),
        $opts['query_delimiter'] ?? '#'
    );
    $server->enableGrantType($implicitGrant, new DateInterval('PT1H'));

    $deviceGrant = new DeviceCodeGrant(
        $deviceCodeRepo,
        $refreshTokenRepo,
        new DateInterval('PT10M'),
        'https://auth.example.test/device',
        5
    );
    if (!empty($opts['include_interval'])) {
        $deviceGrant->setIntervalVisibility(true);
    }
    if (!empty($opts['include_verification_uri_complete'])) {
        $deviceGrant->setIncludeVerificationUriComplete(true);
    }
    $server->enableGrantType($deviceGrant, new DateInterval('PT1H'));

    return [
        'server' => $server,
        'events' => &$events,
        'access_tokens' => $accessTokenRepo,
        'auth_codes' => $authCodeRepo,
        'refresh_tokens' => $refreshTokenRepo,
        'device_codes' => $deviceCodeRepo,
        'clients' => $clientRepo,
        'scopes' => $scopeRepo,
    ];
};

// 4a. Authorize cases (AuthCode + Implicit)
foreach ($grantCases['authorize_cases'] as $c) {
    $ctx = $buildServer($c);
    /** @var AuthorizationServer $server */
    $server = $ctx['server'];
    $req = (new ServerRequest())->withQueryParams($c['query']);

    try {
        $authReq = $server->validateAuthorizationRequest($req);
        $authReq->setUser(new TestUser($c['user_id'] ?? 'user-42'));
        $authReq->setAuthorizationApproved((bool) ($c['approve'] ?? false));

        $resp = $server->completeAuthorizationRequest($authReq, new Response());
        $location = $resp->getHeaderLine('Location');
        $parsedUrl = parse_url($location);

        $entry = [
            'id' => $c['id'],
            'kind' => 'authorize',
            'status' => $resp->getStatusCode(),
            'location_base' => ($parsedUrl['scheme'] ?? '') . '://' . ($parsedUrl['host'] ?? '') . ($parsedUrl['path'] ?? ''),
            'grant_type_id' => $authReq->getGrantTypeId(),
            'events' => $ctx['events'],
        ];

        if (($parsedUrl['query'] ?? '') !== '') {
            parse_str($parsedUrl['query'], $qParams);
            $entry['query_keys'] = array_keys($qParams);
            if (isset($qParams['state'])) {
                $entry['state'] = $qParams['state'];
            }
            if (isset($qParams['code'])) {
                $decrypted = json_decode(Crypto::decrypt($qParams['code'], $defuseKey), true, 512, JSON_THROW_ON_ERROR);
                $entry['decrypted_code_fields'] = [
                    'client_id' => $decrypted['client_id'],
                    'redirect_uri' => $decrypted['redirect_uri'],
                    'scopes' => $decrypted['scopes'],
                    'user_id' => $decrypted['user_id'],
                    'code_challenge' => $decrypted['code_challenge'],
                    'code_challenge_method' => $decrypted['code_challenge_method'],
                    'has_auth_code_id' => !empty($decrypted['auth_code_id']),
                    'has_expire_time' => is_int($decrypted['expire_time']),
                ];
            }
            if (isset($qParams['access_token'])) {
                $jwtParts = $decodeJwtParts($qParams['access_token']);
                $entry['token_type'] = $qParams['token_type'];
                $entry['expires_in_approx'] = (int) round(((int) $qParams['expires_in']) / 60) * 60;
                $entry['jwt_claims_summary'] = [
                    'alg' => $jwtParts['header']['alg'],
                    'aud' => $jwtParts['claims']['aud'],
                    'sub' => $jwtParts['claims']['sub'],
                    'scopes' => $jwtParts['claims']['scopes'],
                    'ttl' => (int) round(($jwtParts['claims']['exp'] - $jwtParts['claims']['iat']) / 60) * 60,
                ];
            }
        }

        if (($parsedUrl['fragment'] ?? '') !== '') {
            parse_str($parsedUrl['fragment'], $fParams);
            $entry['fragment_keys'] = array_keys($fParams);
            if (isset($fParams['state'])) {
                $entry['state'] = $fParams['state'];
            }
            if (isset($fParams['access_token'])) {
                $jwtParts = $decodeJwtParts($fParams['access_token']);
                $entry['token_type'] = $fParams['token_type'];
                $entry['expires_in_approx'] = (int) round(((int) $fParams['expires_in']) / 60) * 60;
                $entry['jwt_claims_summary'] = [
                    'alg' => $jwtParts['header']['alg'],
                    'aud' => $jwtParts['claims']['aud'],
                    'sub' => $jwtParts['claims']['sub'],
                    'scopes' => $jwtParts['claims']['scopes'],
                    'ttl' => (int) round(($jwtParts['claims']['exp'] - $jwtParts['claims']['iat']) / 60) * 60,
                ];
            }
        }

        $grantFixtures[] = $entry;
    } catch (OAuthServerException $ex) {
        $useFragment = ($c['grant'] ?? '') === 'implicit' && ($c['query_delimiter'] ?? '#') === '#';
        $resp = $ex->generateHttpResponse(new Response(), $useFragment);
        $bodyStr = (string) $resp->getBody();
        $grantFixtures[] = [
            'id' => $c['id'],
            'kind' => 'authorize',
            'status' => $resp->getStatusCode(),
            'error_type' => $ex->getErrorType(),
            'has_redirect' => $ex->hasRedirect(),
            'location' => $resp->hasHeader('Location') ? $resp->getHeaderLine('Location') : null,
            'headers' => $normalizeHeaders($resp->getHeaders()),
            'body_json' => $bodyStr !== '' ? json_decode($bodyStr, true, 512, JSON_THROW_ON_ERROR) : null,
            'events' => $ctx['events'],
        ];
    }
}

// 4b. Token endpoint cases (ClientCredentials, AuthCode, RefreshToken, Password)
foreach ($grantCases['token_cases'] as $c) {
    $ctx = $buildServer($c);
    /** @var AuthorizationServer $server */
    $server = $ctx['server'];

    $body = $c['body'];
    if (isset($c['vector_key'])) {
        $mode = ($c['encryption_mode'] ?? 'key') === 'password' ? 'ciphertext_password' : 'ciphertext_key';
        $cipher = $keys['vectors'][$c['vector_key']][$mode];
        if (($body['grant_type'] ?? '') === 'authorization_code') {
            $body['code'] = $cipher;
        } elseif (($body['grant_type'] ?? '') === 'refresh_token') {
            $body['refresh_token'] = $cipher;
        }
    }

    $req = (new ServerRequest())->withMethod('POST')->withParsedBody($body);
    foreach (($c['headers'] ?? []) as $h => $v) {
        $req = $req->withHeader($h, $v);
    }

    try {
        $resp = $server->respondToAccessTokenRequest($req, new Response());
        $json = json_decode((string) $resp->getBody(), true, 512, JSON_THROW_ON_ERROR);
        $jwtParts = $decodeJwtParts($json['access_token']);

        $entry = [
            'id' => $c['id'],
            'kind' => 'token',
            'status' => $resp->getStatusCode(),
            'headers' => $normalizeHeaders($resp->getHeaders()),
            'token_type' => $json['token_type'],
            'expires_in_approx' => (int) round(((int) $json['expires_in']) / 60) * 60,
            'has_refresh_token' => isset($json['refresh_token']),
            'jwt_claims_summary' => [
                'alg' => $jwtParts['header']['alg'],
                'typ' => $jwtParts['header']['typ'],
                'aud' => $jwtParts['claims']['aud'],
                'sub' => $jwtParts['claims']['sub'],
                'scopes' => $jwtParts['claims']['scopes'],
                'ttl' => (int) round(($jwtParts['claims']['exp'] - $jwtParts['claims']['iat']) / 60) * 60,
            ],
            'events' => $ctx['events'],
            'revoked_auth_codes' => array_keys($ctx['auth_codes']->revoked),
            'revoked_access_tokens' => array_keys($ctx['access_tokens']->revoked),
            'revoked_refresh_tokens' => array_keys($ctx['refresh_tokens']->revoked),
        ];

        if (isset($json['refresh_token'])) {
            $encMode = $c['encryption_mode'] ?? 'key';
            $decRefresh = $encMode === 'password'
                ? Crypto::decryptWithPassword($json['refresh_token'], $defusePassword)
                : Crypto::decrypt($json['refresh_token'], $defuseKey);
            $rPayload = json_decode($decRefresh, true, 512, JSON_THROW_ON_ERROR);
            $entry['decrypted_refresh_fields'] = [
                'client_id' => $rPayload['client_id'],
                'scopes' => $rPayload['scopes'],
                'user_id' => $rPayload['user_id'],
                'has_refresh_token_id' => !empty($rPayload['refresh_token_id']),
                'has_access_token_id' => !empty($rPayload['access_token_id']),
                'has_expire_time' => is_int($rPayload['expire_time']),
            ];
        }

        $grantFixtures[] = $entry;
    } catch (OAuthServerException $ex) {
        $resp = $ex->generateHttpResponse(new Response());
        $grantFixtures[] = [
            'id' => $c['id'],
            'kind' => 'token',
            'status' => $resp->getStatusCode(),
            'error_type' => $ex->getErrorType(),
            'headers' => $normalizeHeaders($resp->getHeaders()),
            'body_json' => json_decode((string) $resp->getBody(), true, 512, JSON_THROW_ON_ERROR),
            'events' => $ctx['events'],
        ];
    }
}

// 4c. Device Code cases (RFC 8628)
foreach ($grantCases['device_code_cases'] as $c) {
    $ctx = $buildServer($c);
    /** @var AuthorizationServer $server */
    $server = $ctx['server'];

    if ($c['action'] === 'authorize') {
        $req = (new ServerRequest())->withMethod('POST')->withParsedBody($c['body']);
        try {
            $resp = $server->respondToDeviceAuthorizationRequest($req, new Response());
            $json = json_decode((string) $resp->getBody(), true, 512, JSON_THROW_ON_ERROR);
            $grantFixtures[] = [
                'id' => $c['id'],
                'kind' => 'device_authorize',
                'status' => $resp->getStatusCode(),
                'headers' => $normalizeHeaders($resp->getHeaders()),
                'keys' => array_keys($json),
                'verification_uri' => $json['verification_uri'],
                'user_code_length' => strlen($json['user_code']),
                'user_code_charset_valid' => preg_match('/^[BCDFGHJKLMNPQRSTVWXZ]{8}$/', $json['user_code']) === 1,
                'device_code_length' => strlen($json['device_code']),
                'expires_in_approx' => (int) round(((int) $json['expires_in']) / 60) * 60,
                'has_interval' => array_key_exists('interval', $json),
                'interval' => $json['interval'] ?? null,
                'has_verification_uri_complete' => array_key_exists('verification_uri_complete', $json),
                'verification_uri_complete_matches_pattern' => isset($json['verification_uri_complete'])
                    ? $json['verification_uri_complete'] === ($json['verification_uri'] . '?user_code=' . $json['user_code'])
                    : null,
            ];
        } catch (OAuthServerException $ex) {
            $resp = $ex->generateHttpResponse(new Response());
            $grantFixtures[] = [
                'id' => $c['id'],
                'kind' => 'device_authorize',
                'status' => $resp->getStatusCode(),
                'error_type' => $ex->getErrorType(),
                'headers' => $normalizeHeaders($resp->getHeaders()),
                'body_json' => json_decode((string) $resp->getBody(), true, 512, JSON_THROW_ON_ERROR),
            ];
        }
        continue;
    }

    // Device token polling setup
    $dc = new TestDeviceCode();
    $dc->setIdentifier($c['body']['device_code']);
    $dc->setUserCode('BCDFGHJK');
    $dc->setVerificationUri('https://auth.example.test/device');
    $dc->setInterval(5);
    $dc->addScope(new TestScope('read'));

    $state = $c['device_state'];
    $clientForDc = $state === 'approved_other_client'
        ? $ctx['clients']->getClientEntity('client-other')
        : $ctx['clients']->getClientEntity('client-public');
    $dc->setClient($clientForDc);

    if ($state === 'expired') {
        $dc->setExpiryDateTime(new DateTimeImmutable('@1577836800'));
    } else {
        $dc->setExpiryDateTime(new DateTimeImmutable('@4070908800'));
    }

    if ($state === 'polled_just_now') {
        $dc->setLastPolledAt(new DateTimeImmutable());
    } elseif ($state === 'revoked') {
        $ctx['device_codes']->revokeDeviceCode($dc->getIdentifier());
    } elseif ($state === 'denied') {
        $dc->setUserIdentifier('user-42');
        $dc->setUserApproved(false);
    } elseif ($state === 'approved' || $state === 'approved_other_client') {
        $dc->setUserIdentifier('user-42');
        $dc->setUserApproved(true);
    }

    $ctx['device_codes']->persistDeviceCode($dc);

    $req = (new ServerRequest())->withMethod('POST')->withParsedBody($c['body']);
    try {
        $resp = $server->respondToAccessTokenRequest($req, new Response());
        $json = json_decode((string) $resp->getBody(), true, 512, JSON_THROW_ON_ERROR);
        $jwtParts = $decodeJwtParts($json['access_token']);
        $grantFixtures[] = [
            'id' => $c['id'],
            'kind' => 'device_token',
            'status' => $resp->getStatusCode(),
            'headers' => $normalizeHeaders($resp->getHeaders()),
            'token_type' => $json['token_type'],
            'has_refresh_token' => isset($json['refresh_token']),
            'jwt_claims_summary' => [
                'alg' => $jwtParts['header']['alg'],
                'aud' => $jwtParts['claims']['aud'],
                'sub' => $jwtParts['claims']['sub'],
                'scopes' => $jwtParts['claims']['scopes'],
            ],
            'device_code_revoked' => $ctx['device_codes']->isDeviceCodeRevoked($dc->getIdentifier()),
            'events' => $ctx['events'],
        ];
    } catch (OAuthServerException $ex) {
        $resp = $ex->generateHttpResponse(new Response());
        $grantFixtures[] = [
            'id' => $c['id'],
            'kind' => 'device_token',
            'status' => $resp->getStatusCode(),
            'error_type' => $ex->getErrorType(),
            'headers' => $normalizeHeaders($resp->getHeaders()),
            'body_json' => json_decode((string) $resp->getBody(), true, 512, JSON_THROW_ON_ERROR),
            'events' => $ctx['events'],
        ];
    }
}

$writeJson($fixturesDir . '/grants.json', [
    'schema' => 1,
    'cases' => $grantFixtures,
]);

// ---------------------------------------------------------------------------
// 5. Resource Server & Middleware Fixtures
// ---------------------------------------------------------------------------
$resCases = $readJson($casesDir . '/resource-server.json');
$resFixtures = [];

$jwtMap = [
    'valid_user' => $jwtValidUser,
    'valid_client_only' => $jwtValidClientOnly,
    'valid_encrypted_key' => $jwtValidEncKey,
    'other_key' => $jwtOtherKey,
    'alg_none' => $jwtAlgNone,
    'tampered' => $jwtTampered,
    'expired' => $jwtExpired,
    'future_nbf' => $jwtFutureNbf,
    'malformed' => 'not.a.valid-jwt',
];

foreach ($resCases['resource_cases'] as $c) {
    $accessTokenRepo = new TestAccessTokenRepository();
    if (!empty($c['revoked'])) {
        $accessTokenRepo->revokeAccessToken('jti-user-001');
    }

    $resourceServer = new ResourceServer($accessTokenRepo, $publicKey);
    $req = new ServerRequest();
    $jwtKind = $c['jwt_kind'];
    $tokenUsed = null;

    if ($jwtKind === 'empty_bearer') {
        $req = $req->withHeader('Authorization', 'Bearer ');
    } elseif ($jwtKind !== 'none_header') {
        $tokenUsed = $jwtMap[$jwtKind];
        $prefix = $c['header_prefix'] ?? 'Bearer ';
        $req = $req->withHeader('Authorization', $prefix . $tokenUsed);
    }

    // Also exercise ResourceServerMiddleware
    $mw = new ResourceServerMiddleware($resourceServer);
    $mwNextCalled = false;
    $mwAttrs = null;
    $mwResp = $mw($req, new Response(), static function ($validatedReq, $resp) use (&$mwNextCalled, &$mwAttrs) {
        $mwNextCalled = true;
        $mwAttrs = [
            'oauth_access_token_id' => $validatedReq->getAttribute('oauth_access_token_id'),
            'oauth_client_id' => $validatedReq->getAttribute('oauth_client_id'),
            'oauth_user_id' => $validatedReq->getAttribute('oauth_user_id'),
            'oauth_scopes' => $validatedReq->getAttribute('oauth_scopes'),
        ];
        return $resp->withStatus(200);
    });

    try {
        $validated = $resourceServer->validateAuthenticatedRequest($req);
        $resFixtures[] = [
            'id' => $c['id'],
            'jwt' => $tokenUsed,
            'valid' => true,
            'attributes' => [
                'oauth_access_token_id' => $validated->getAttribute('oauth_access_token_id'),
                'oauth_client_id' => $validated->getAttribute('oauth_client_id'),
                'oauth_user_id' => $validated->getAttribute('oauth_user_id'),
                'oauth_scopes' => $validated->getAttribute('oauth_scopes'),
            ],
            'middleware_next_called' => $mwNextCalled,
            'middleware_status' => $mwResp->getStatusCode(),
            'middleware_attributes' => $mwAttrs,
        ];
    } catch (OAuthServerException $ex) {
        $resp = $ex->generateHttpResponse(new Response());
        $resFixtures[] = [
            'id' => $c['id'],
            'jwt' => $tokenUsed,
            'valid' => false,
            'status' => $resp->getStatusCode(),
            'error_type' => $ex->getErrorType(),
            'body_json' => json_decode((string) $resp->getBody(), true, 512, JSON_THROW_ON_ERROR),
            'middleware_next_called' => $mwNextCalled,
            'middleware_status' => $mwResp->getStatusCode(),
        ];
    }
}

// Also test AuthorizationServerMiddleware pass-through & error
$ctxMw = $buildServer([]);
$authMw = new AuthorizationServerMiddleware($ctxMw['server']);
$authMwNextCalled = false;
$authMwOkResp = $authMw(
    (new ServerRequest())->withMethod('POST')->withParsedBody([
        'grant_type' => 'client_credentials',
        'client_id' => 'client-confidential',
        'client_secret' => 'secret-confidential',
        'scope' => 'read',
    ]),
    new Response(),
    static function ($r, $resp) use (&$authMwNextCalled) {
        $authMwNextCalled = true;
        return $resp;
    }
);
$authMwErrNextCalled = false;
$authMwErrResp = $authMw(
    (new ServerRequest())->withMethod('POST')->withParsedBody(['grant_type' => 'unknown']),
    new Response(),
    static function ($r, $resp) use (&$authMwErrNextCalled) {
        $authMwErrNextCalled = true;
        return $resp;
    }
);
$resFixtures[] = [
    'id' => 'middleware-authorization-server',
    'ok_status' => $authMwOkResp->getStatusCode(),
    'ok_next_called' => $authMwNextCalled,
    'err_status' => $authMwErrResp->getStatusCode(),
    'err_next_called' => $authMwErrNextCalled,
    'err_body_json' => json_decode((string) $authMwErrResp->getBody(), true, 512, JSON_THROW_ON_ERROR),
];

$writeJson($fixturesDir . '/resource-server.json', [
    'schema' => 1,
    'cases' => $resFixtures,
]);

// ---------------------------------------------------------------------------
// Manifest (deterministic across PHP 8.5 patch releases)
// ---------------------------------------------------------------------------
$packages = [];
foreach ([
    'league/oauth2-server',
    'lcobucci/jwt',
    'defuse/php-encryption',
    'league/uri',
    'league/event',
    'laminas/laminas-diactoros',
] as $pkg) {
    if (InstalledVersions::isInstalled($pkg)) {
        $packages[$pkg] = InstalledVersions::getPrettyVersion($pkg);
    }
}
ksort($packages);

$files = [
    'crypto.json' => count($cryptoFixtures),
    'validators.json' => count($validatorFixtures),
    'errors-and-responses.json' => count($errFixtures),
    'grants.json' => count($grantFixtures),
    'resource-server.json' => count($resFixtures),
];

$manifest = [
    'format_version' => 1,
    'generator' => 'conformance/php/generate.php',
    'php_minor' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION,
    'packages' => $packages,
    'files' => $files,
    'total_cases' => array_sum($files),
];
$writeJson($fixturesDir . '/manifest.json', $manifest);

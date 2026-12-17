<?php

declare(strict_types=1);

use PfSense\Sinkhole\Domain\BypassConfiguration;
use PfSense\Sinkhole\Domain\BypassParser;
use PfSense\Sinkhole\Domain\BypassRuleConfiguration;
use PfSense\Sinkhole\Domain\DomainParser;
use PfSense\Sinkhole\Domain\IpParser;
use PfSense\Sinkhole\Domain\UnboundCustomOptions;
use PfSense\Sinkhole\Domain\ValidationException;
use PfSense\Sinkhole\Runtime\BypassListStore;
use PfSense\Sinkhole\Runtime\BypassUpdater;
use PfSense\Sinkhole\Runtime\Compiler;
use PfSense\Sinkhole\Runtime\DownloadClient;
use PfSense\Sinkhole\Runtime\GeoLite2;
use PfSense\Sinkhole\Runtime\IpListStore;
use PfSense\Sinkhole\Runtime\IpStatusStore;
use PfSense\Sinkhole\Runtime\IpUpdater;
use PfSense\Sinkhole\Runtime\PackagePaths;
use PfSense\Sinkhole\Runtime\PfSenseAdapter;
use PfSense\Sinkhole\Runtime\SavedListStore;
use PfSense\Sinkhole\Runtime\StateStore;
use PfSense\Sinkhole\Runtime\Updater;

set_include_path(__DIR__ . '/stubs' . PATH_SEPARATOR . get_include_path());

require_once(__DIR__ . '/TestSupport.php');
require_once(__DIR__ . '/stubs/config.inc');
require_once(__DIR__ . '/stubs/services.inc');
require_once(__DIR__ . '/../port/files/usr/local/pkg/sinkhole.inc');
require_once(__DIR__ . '/../port/files/usr/local/pkg/sinkhole/BypassParser.php');
require_once(__DIR__ . '/../port/files/usr/local/pkg/sinkhole/BypassUpdater.php');
require_once(__DIR__ . '/../port/files/usr/local/pkg/sinkhole/DomainParser.php');
require_once(__DIR__ . '/../port/files/usr/local/pkg/sinkhole/GeoLite2.php');
require_once(__DIR__ . '/../port/files/usr/local/pkg/sinkhole/IpListStore.php');
require_once(__DIR__ . '/../port/files/usr/local/pkg/sinkhole/IpParser.php');
require_once(__DIR__ . '/../port/files/usr/local/pkg/sinkhole/IpStatusStore.php');
require_once(__DIR__ . '/../port/files/usr/local/pkg/sinkhole/IpUpdater.php');
require_once(__DIR__ . '/../port/files/usr/local/pkg/sinkhole/Updater.php');

$sinkholeBypassTestCertificateLookupFailure = false;

if (!function_exists('lookup_cert')) {
    /**
     * Sinkhole Bypass Test - Look Up Certificate.
     *
     * Mirrors pfSense's wrapped certificate return shape.
     *
     * @param string $reference - Certificate reference.
     *
     * @return array{idx: int|null, item: array|null}
     *
     * @since 1.0.0
     */
    function lookup_cert(string $reference): array
    {
        global $sinkholeBypassTestCertificateLookupFailure;

        if ($sinkholeBypassTestCertificateLookupFailure) {
            throw new RuntimeException('Invented Bypass certificate lookup failure.');
        }

        $certificates = config_get_path('cert', []);

        foreach (is_array($certificates) ? $certificates : [] as $index => $certificate) {
            if (is_array($certificate) && ($certificate['refid'] ?? null) === $reference) {
                return ['idx' => $index, 'item' => $certificate];
            }
        }

        return ['idx' => null, 'item' => null];
    }
}

/**
 * Sinkhole Bypass Test - DNS Resolver Certificate.
 *
 * @return string
 *
 * @since 1.0.0
 */
function sinkholeBypassTestCertificate(): string
{
    return <<<'CERTIFICATE'
-----BEGIN CERTIFICATE-----
MIIDIjCCAgqgAwIBAgIUXChg2yf55fqc43hQd/5L6IwBSMcwDQYJKoZIhvcNAQEL
BQAwIDEeMBwGA1UEAwwVcmVzb2x2ZXIuZXhhbXBsZS50ZXN0MB4XDTI2MTEwOTAw
MjgxM1oXDTM2MTEwNjAwMjgxM1owIDEeMBwGA1UEAwwVcmVzb2x2ZXIuZXhhbXBs
ZS50ZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtWLrXJCx8m5X
bmHwroiy9rbouMRR5b235SFnrdgN1StuDvDV22FzA+ju7PQTFJjdqHAdtU2lX2db
t3URNs8XV/dj2ly5Poehe9V+8tXUOzGfK+4vXI8OZAnT+JmtElfVtvBdo7KvdWPk
KnH31gc5IY+L9u7tDC2IAyMAHn1qHyMUlLMT1lqXeF4HTH4gsUBsoOBgwTHLsyww
zzj5A1FF4kRT4UWKSbz3etzetvkfr7YpfBmife9AbacSv/GAuY7/HPbotbWQHz4f
RqiO+r6KsZg3nbVZozkEfz0F+nf0sMiXXm6UfBESRAtyIUl/XSoBTfJXSQjkJqFy
TBayLl6rIQIDAQABo1QwUjAdBgNVHQ4EFgQU2wvcwlxrEP3VmiTr1pA+KC47/0sw
DwYDVR0TAQH/BAUwAwEB/zAgBgNVHREEGTAXghVyZXNvbHZlci5leGFtcGxlLnRl
c3QwDQYJKoZIhvcNAQELBQADggEBAAI5PRUtcyIAyUVBfn+EcKQxJUA+l2orz1U0
4d07wnlr64wuJJ9l+G05XYmjrxgaSQPgdvjG3ptPqdiU1L9TzJPqrQk7ojkArxh+
KOajtHUMyTkTVhZU+2fmEvWBImDYXXv/X9wRzQ3lOR/qPtfozpOIepHRuxyu+Fb3
iRdjWOnADqYtT9s1DdWs8L8efxnHHaZ6TjvXcb6+t7OZlDks/LBE7gYRfa/wSM+J
JO6JvHsDIT+XhzX6dN8C4z4SHAzDPy+VnB6D5gPjMfGiuPPk10GjJwHl38gv7RoC
EnQWnJBHixuMAekomqeeMR38OLKqhSAflmiEs5LWmpviW2W06DU=
-----END CERTIFICATE-----
CERTIFICATE;
}

/** @since 1.0.0 */
final class SinkholeBypassFixtureDownloadClient implements DownloadClient
{
    /** @since 1.0.0 */
    public function __construct(private readonly array $responses)
    {
    }

    /** {@inheritDoc} @since 1.0.0 */
    public function download(
        string $url,
        string $destinationPath,
        int $maximumBytes,
        ?string $username = null,
        ?string $password = null,
    ): array {
        unset($username, $password);
        $contents = $this->responses[$url] ?? null;

        if (!is_string($contents) || strlen($contents) > $maximumBytes) {
            return [
                'success' => false,
                'bytes' => 0,
                'error' => 'Invented Bypass List transport failure.',
            ];
        }

        $bytes = file_put_contents($destinationPath, $contents);

        return is_int($bytes)
            ? ['success' => true, 'bytes' => $bytes, 'error' => null]
            : ['success' => false, 'bytes' => 0, 'error' => 'Invented fixture write failed.'];
    }

    /** {@inheritDoc} @since 1.3.3 */
    public function request(
        string $url,
        array $headers,
        string $userAgent,
        ?string $destinationPath = null,
        int $maximumBytes = 0,
        int $timeoutSeconds = 20,
    ): array {
        throw new RuntimeException('Release requests are not part of the Bypass tests.');
    }
}

/**
 * @since 1.0.0
 * @since 1.3.0
 */
function sinkholeBypassTestPaths(string $root): PackagePaths
{
    file_put_contents($root . '/sinkhole_unbound.py', "# invented module fixture\n");

    return new PackagePaths([
        'persistent_directory' => $root . '/persistent',
        'runtime_root_directory' => $root . '/runtime',
        'module_source_file' => $root . '/sinkhole_unbound.py',
        'update_lock_file' => $root . '/update.lock',
        'release_lock_file' => $root . '/release.lock',
        'runtime_lock_file' => $root . '/runtime.lock',
        'client_lock_file' => $root . '/client.lock',
        'alert_lock_file' => $root . '/alert.lock',
        'redirect_check_lock_file' => $root . '/redirect-check.lock',
        'redirect_check_state_file' => $root . '/redirect-check.json',
        'redirect_rule_error_file' => $root . '/rules.packages.sinkhole',
        'bypass_table_ipv4_file' => $root . '/sinkhole-bypass-v4.txt',
        'bypass_table_ipv6_file' => $root . '/sinkhole-bypass-v6.txt',
        'bypass_anchor_file' => $root . '/sinkhole-bypass-anchor.conf',
        'bypass_anchor_digest_file' => $root . '/sinkhole-bypass-anchor.sha256',
        'ip_table_ipv4_file' => $root . '/sinkhole-ip-v4.txt',
        'ip_table_ipv6_file' => $root . '/sinkhole-ip-v6.txt',
        'ip_anchor_file' => $root . '/sinkhole-ip-anchor.conf',
        'ip_anchor_digest_file' => $root . '/sinkhole-ip-anchor.sha256',
        'runtime_user' => '',
        'runtime_group' => '',
        'storage_user' => '',
        'storage_group' => '',
    ]);
}

/** @since 1.0.0 */
function sinkholeBypassTestStorage(
    array $lists = [],
    array $overrides = [],
): array {
    $storage = [
        'block_tls_quic' => '',
        'block_encrypted_dns' => '',
        'disable_firefox_doh' => '',
        'disable_private_relay' => '',
        'discovery' => BypassConfiguration::DISCOVERY_OFF,
        'block_tor' => '',
        'block_vpn' => '',
        'block_vpn_ports' => '',
        'lists' => ['item' => $lists],
    ];

    return array_replace($storage, $overrides);
}

/**
 * Sinkhole Bypass Test - Save DNS List.
 *
 * @param SavedListStore $store - Saved-list store.
 * @param string $identifier - Stable fixture identifier.
 * @param string $url - Configured fixture URL.
 *
 * @return void
 *
 * @since 1.0.0
 */
function sinkholeBypassTestSaveDnsList(
    SavedListStore $store,
    string $identifier,
    string $url,
): void {
    $contents = "S\tordinary.example.test\n";
    $temporaryPath = $store->createTemporaryFile('.dns-fixture-');
    file_put_contents($temporaryPath, $contents);
    $store->commitSuccessfulDownload($identifier, $temporaryPath, [
        'url' => $url,
        'fetched_at' => '2026-01-01T00:00:00+00:00',
        'entries' => 1,
        'sha256' => hash('sha256', $contents),
        'last_attempt' => '2026-01-01T00:00:00+00:00',
        'last_error' => null,
    ]);
}

/**
 * Sinkhole Bypass Test - Encrypted DNS Address Rules.
 *
 * Saves one invented Encrypted DNS list and one invented Tor list in Global,
 * applies the storage overrides, and returns the loaded context anchor text.
 *
 * @param string $root      - Temporary fixture root.
 * @param array  $overrides - Global Bypass storage overrides.
 *
 * @return string
 *
 * @since 1.4.0
 */
function sinkholeBypassTestEncryptedDnsRules(string $root, array $overrides = []): string
{
    global $sinkholeStubInterfaceAddresses;
    global $sinkholeStubInterfaces;
    global $sinkholeStubRealInterfaces;

    $lists = [
        str_repeat('c', 32) => [
            'descr' => 'Invented encrypted DNS list',
            'url' => 'https://example.test/encrypted-dns.txt',
            'kind' => BypassConfiguration::KIND_ENCRYPTED_DNS,
            'network' => '198.51.100.0/24',
        ],
        str_repeat('e', 32) => [
            'descr' => 'Invented Tor list',
            'url' => 'https://example.test/tor.txt',
            'kind' => BypassConfiguration::KIND_TOR,
            'network' => '203.0.113.0/24',
        ],
    ];
    $paths = sinkholeBypassTestPaths($root);
    $listRows = [];

    if (!is_dir($paths->bypassListDirectory)) {
        mkdir($paths->bypassListDirectory, 0700, true);
    }

    foreach ($lists as $identifier => $list) {
        file_put_contents($paths->bypassListFile($identifier), "I\t" . $list['network'] . "\n");
        file_put_contents(
            $paths->bypassMetadataFile($identifier),
            json_encode(['url' => $list['url']]) . PHP_EOL,
        );
        $listRows[] = [
            'id' => $identifier,
            'descr' => $list['descr'],
            'url' => $list['url'],
            'enabled' => 'on',
            'kind' => $list['kind'],
        ];
    }

    sinkholeStubReset([
        'aliases' => [
            'alias' => [
                [
                    'name' => 'IP4_CENTRALSTATION',
                    'type' => 'host',
                    'address' => '192.0.2.40',
                ],
                [
                    'name' => 'example_site',
                    'type' => 'host',
                    'address' => 'www.example.com',
                ],
            ],
        ],
        'installedpackages' => ['sinkhole' => [
            'redirect' => ['interfaces' => ['item' => ['lan']]],
            'bypass' => sinkholeBypassTestStorage($listRows, array_replace([
                'block_encrypted_dns' => 'on',
                'block_tor' => 'on',
            ], $overrides)),
        ]],
    ]);
    $sinkholeStubInterfaces = ['lan' => 'LAN'];
    $sinkholeStubInterfaceAddresses = ['lan' => ['ipv4' => '192.0.2.1']];
    $sinkholeStubRealInterfaces = ['lan' => 'igc0'];

    return (new PfSenseAdapter(
        $paths,
        new StateStore($paths->stateFile, $paths->statusFile),
    ))->bypassAnchorText();
}

sinkholeTestRun([
    'Bypass protection is off by default for fresh and upgraded configurations' => static function (): void {
        $root = sinkholeTestTemporaryDirectory();

        try {
            $fresh = BypassConfiguration::partition([], []);
            $upgraded = BypassConfiguration::partition([], ['lan']);

            foreach ([$fresh, $upgraded] as $configuration) {
                sinkholeTestAssertSame(false, $configuration['enabled'], 'No protection may enable implicitly.');
                sinkholeTestAssertSame(false, $configuration['dns_enabled'], 'No DNS answer may enable implicitly.');
                sinkholeTestAssertSame(false, $configuration['firewall_enabled'], 'No firewall rule may enable implicitly.');
                sinkholeTestAssertSame('off', $configuration['discovery'], 'DDR must default to Off.');
                sinkholeTestAssertSame([], $configuration['lists'], 'No Bypass List may be invented.');
            }

            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset(['installedpackages' => ['sinkhole' => [
                'redirect' => ['interfaces' => ['item' => ['lan']]],
            ]]]);
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            sinkholeTestAssertSame('', $adapter->bypassRuleText(), 'An upgrade must add no early anchor reference.');
            sinkholeTestAssertSame('', $adapter->bypassAnchorText(), 'An upgrade must add no Bypass rules.');
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Bypass storage round trips Global network and device contexts' => static function (): void {
        $sourceIdentifier = str_repeat('1', 32);
        $networkIdentifier = str_repeat('a', 32);
        $deviceIdentifier = str_repeat('d', 32);
        $networkContext = 'network:' . $networkIdentifier;
        $deviceContext = 'device:' . $deviceIdentifier;
        $source = BypassConfiguration::normalizeListRow(
            $sourceIdentifier,
            'Invented encrypted DNS source',
            'https://example.test/encrypted-dns.txt',
            true,
            BypassConfiguration::KIND_ENCRYPTED_DNS,
        );
        sinkholeStubReset(['installedpackages' => ['sinkhole' => [
            'redirect' => ['interfaces' => ['item' => ['lan']]],
            'bypass' => sinkholeBypassTestStorage([[
                'id' => $sourceIdentifier,
                'descr' => $source['name'],
                'url' => $source['url'],
                'enabled' => 'on',
                'kind' => $source['kind'],
            ]]),
        ]]]);
        $globalSubmission = BypassConfiguration::submitContext(
            'global',
            [
                'disable_firefox_doh' => 'on',
                // pfSense's Form_Checkbox posts "yes" by default; it must count as checked.
                'block_tor' => 'yes',
                'bypass_interfaces' => ['lan'],
            ],
            ['lan' => 'LAN'],
            [],
            [$sourceIdentifier => $source],
        );
        sinkholeTestAssertSame(
            [],
            $globalSubmission['errors'],
            'A valid Global submission must have no errors.',
        );
        BypassConfiguration::storeContext('global', $globalSubmission['settings']);
        sinkholeTestAssertSame(
            'on',
            config_get_path(BypassConfiguration::SECTION_PATH . '/disable_firefox_doh'),
            'Global fields must remain in the Global Bypass section.',
        );
        sinkholeTestAssertSame(
            'on',
            config_get_path(BypassConfiguration::SECTION_PATH . '/block_tor'),
            'A checkbox posted as pfSense\'s default "yes" must save as on.',
        );
        sinkholeTestAssertSame(
            [$sourceIdentifier],
            array_column(
                config_get_path(BypassConfiguration::SECTION_PATH . '/lists/item', []),
                'id',
            ),
            'Saving Global settings must preserve package-wide source definitions.',
        );
        sinkholeTestAssertSame(
            true,
            in_array('bypass_interfaces', BypassConfiguration::fieldsForContext('global'), true),
            'Only the Global field set must expose Apply to interfaces.',
        );
        sinkholeTestAssertSame(
            true,
            in_array('bypass_lists', BypassConfiguration::fieldsForContext($networkContext), true),
            'A network field set must expose its source selection.',
        );
        $submission = BypassConfiguration::submitContext(
            $networkContext,
            [
                'enabled' => 'on',
                'block_encrypted_dns' => 'on',
                'bypass_lists' => [$sourceIdentifier],
                'block_exempt_sources' => "192.0.2.50\n",
                'block_exempt_destinations' => '',
            ],
            [],
            [],
            [$sourceIdentifier => $source],
        );

        sinkholeTestAssertSame([], $submission['errors'], 'A valid context submission must have no errors.');
        BypassConfiguration::storeContext($networkContext, $submission['settings']);
        $emptyOverride = BypassConfiguration::submitContext(
            $deviceContext,
            ['enabled' => 'on'],
            [],
            [],
            [$sourceIdentifier => $source],
        );
        sinkholeTestAssertSame(
            [],
            $emptyOverride['errors'],
            'An enabled empty policy must be a valid most-specific override.',
        );
        BypassConfiguration::storeContext($deviceContext, $emptyOverride['settings']);
        $rows = config_get_path(BypassConfiguration::CONTEXTS_PATH, []);
        sinkholeTestAssertSame($networkContext, $rows[0]['context'], 'The stable context key must be stored.');
        sinkholeTestAssertSame('on', $rows[0]['enabled'], 'The context enable bit must be stored.');
        sinkholeTestAssertSame(
            [$sourceIdentifier],
            $rows[0]['lists']['item'],
            'The row must store source IDs rather than source definitions.',
        );
        $loaded = BypassConfiguration::forContext(
            config_get_path(BypassConfiguration::SECTION_PATH, []),
            $rows,
            $networkContext,
        );
        sinkholeTestAssertSame(true, $loaded['enabled'], 'The stored context must load enabled.');
        sinkholeTestAssertSame(
            [$sourceIdentifier],
            $loaded['selected_lists'],
            'The selected source must survive the storage round trip.',
        );
        sinkholeTestAssertSame(
            false,
            array_key_exists('lists', $loaded) || array_key_exists('interfaces', $loaded),
            'A network context must not expose package-wide source definitions or Apply to.',
        );
        $loadedEmptyOverride = BypassConfiguration::forContext(
            config_get_path(BypassConfiguration::SECTION_PATH, []),
            $rows,
            $deviceContext,
        );
        sinkholeTestAssertSame(
            true,
            $loadedEmptyOverride['enabled'],
            'An enabled empty policy must retain ownership instead of inheriting.',
        );
        sinkholeTestAssertSame(
            false,
            $loadedEmptyOverride['dns_enabled'] || $loadedEmptyOverride['firewall_enabled'],
            'The empty override must leave every Bypass action off.',
        );
        sinkholeTestAssertSame(
            ['global', $networkContext, $deviceContext],
            BypassConfiguration::contextKeys(),
            'The overview keys must include Global and the stored row.',
        );

        BypassConfiguration::removeContext($deviceContext);
        sinkholeTestAssertSame(
            [$networkContext],
            array_column(config_get_path(BypassConfiguration::CONTEXTS_PATH, []), 'context'),
            'Removing device settings must preserve the network row.',
        );
        BypassConfiguration::removeContext($networkContext);
        sinkholeTestAssertSame(
            [],
            config_get_path(BypassConfiguration::CONTEXTS_PATH, []),
            'Removing a context must remove only its Bypass row.',
        );
    },
    'Bypass context migration copies once honors Apply to and never overwrites' => static function (): void {
        global $sinkholeStubInterfaces;

        $root = sinkholeTestTemporaryDirectory();
        $sourceIdentifier = str_repeat('2', 32);
        $lanNetwork = str_repeat('a', 32);
        $optNetwork = str_repeat('b', 32);
        $lanDevice = str_repeat('c', 32);
        $multiDevice = str_repeat('d', 32);
        $offNetwork = str_repeat('e', 32);
        $offDevice = str_repeat('f', 32);
        $existingContext = 'network:' . $optNetwork;

        try {
            sinkholeStubReset(['installedpackages' => ['sinkhole' => [
                'redirect' => ['interfaces' => ['item' => ['lan']]],
                'bypass' => sinkholeBypassTestStorage([[
                    'id' => $sourceIdentifier,
                    'descr' => 'Invented migration source',
                    'url' => 'https://example.test/migration.txt',
                    'kind' => BypassConfiguration::KIND_ENCRYPTED_DNS,
                    'enabled' => 'on',
                ]], ['block_tls_quic' => 'on']),
                'networks' => ['item' => [
                    ['id' => $lanNetwork, 'interface' => 'lan'],
                    ['id' => $optNetwork, 'interface' => 'opt1'],
                    ['id' => $offNetwork, 'interface' => 'opt1'],
                ]],
                'devices' => ['item' => [
                    [
                        'id' => $lanDevice,
                        'identifiers' => ['item' => [[
                            'type' => 'static_mapping',
                            'value' => '00:11:22:33:44:55',
                            'interface' => 'lan',
                        ]]],
                    ],
                    [
                        'id' => $multiDevice,
                        'identifiers' => ['item' => [
                            ['type' => 'mac', 'value' => '00:11:22:33:44:66', 'interface' => 'opt1'],
                            ['type' => 'ip', 'value' => '192.0.2.60', 'interface' => 'lan'],
                        ]],
                    ],
                    [
                        'id' => $offDevice,
                        'identifiers' => ['item' => [[
                            'type' => 'static_mapping',
                            'value' => '00:11:22:33:44:77',
                            'interface' => 'opt1',
                        ]]],
                    ],
                ]],
                'bypass_contexts' => ['item' => [[
                    'context' => $existingContext,
                    'enabled' => '',
                    'discovery' => 'nodata',
                ]]],
            ]]]);
            $sinkholeStubInterfaces = ['lan' => 'LAN', 'opt1' => 'OPT1'];
            $paths = sinkholeBypassTestPaths($root);
            pfsensePackageSinkholeAdapter(new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            ));

            sinkholeTestAssertSame(
                true,
                pfsensePackageSinkholeMigrateBypassContexts(),
                'The first migration must update configuration.',
            );
            $rows = config_get_path(BypassConfiguration::CONTEXTS_PATH, []);
            $byContext = [];

            foreach ($rows as $row) {
                $byContext[$row['context']] = $row;
            }

            sinkholeTestAssertSame(
                'on',
                config_get_path(
                    BypassConfiguration::SECTION_PATH
                        . '/'
                        . BypassConfiguration::CONTEXT_MIGRATION_FLAG,
                ),
                'The migration version flag must be stored in the Global section.',
            );
            sinkholeTestAssertSame('on', $byContext['network:' . $lanNetwork]['enabled'], 'LAN must retain the old active policy.');
            sinkholeTestAssertSame('', $byContext['network:' . $offNetwork]['enabled'], 'A network outside Apply to must receive a disabled copy.');
            sinkholeTestAssertSame('', $byContext[$existingContext]['enabled'], 'An existing row must never be overwritten.');
            sinkholeTestAssertSame('nodata', $byContext[$existingContext]['discovery'], 'Existing row contents must remain exact.');
            sinkholeTestAssertSame('on', $byContext['device:' . $lanDevice]['enabled'], 'A LAN identifier must enable its copy.');
            sinkholeTestAssertSame('on', $byContext['device:' . $multiDevice]['enabled'], 'Any matching identifier interface must enable a device copy.');
            sinkholeTestAssertSame('', $byContext['device:' . $offDevice]['enabled'], 'A device outside Apply to must receive a disabled copy.');
            sinkholeTestAssertSame(
                [$sourceIdentifier],
                $byContext['network:' . $lanNetwork]['lists']['item'],
                'Migration must select the former package-wide sources by ID.',
            );
            $firstRows = $rows;
            config_set_path('installedpackages/sinkhole/bypass/block_tls_quic', '');
            sinkholeTestAssertSame(
                false,
                pfsensePackageSinkholeMigrateBypassContexts(),
                'The version flag must prevent a second migration.',
            );
            sinkholeTestAssertSame(
                $firstRows,
                config_get_path(BypassConfiguration::CONTEXTS_PATH, []),
                'A later Sync must not rewrite migrated rows.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Bypass context migration never activates malformed legacy settings' => static function (): void {
        global $sinkholeStubInterfaces;

        $root = sinkholeTestTemporaryDirectory();
        $networkIdentifier = str_repeat('9', 32);

        try {
            sinkholeStubReset(['installedpackages' => ['sinkhole' => [
                'redirect' => ['interfaces' => ['item' => ['lan']]],
                'bypass' => sinkholeBypassTestStorage([], [
                    'block_tls_quic' => 'invalid',
                    'block_vpn_ports' => 'on',
                ]),
                'networks' => ['item' => [[
                    'id' => $networkIdentifier,
                    'interface' => 'lan',
                ]]],
            ]]]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $paths = sinkholeBypassTestPaths($root);
            pfsensePackageSinkholeAdapter(new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            ));

            sinkholeTestAssertSame(
                true,
                pfsensePackageSinkholeMigrateBypassContexts(),
                'The malformed legacy configuration must still be marked migrated.',
            );
            $rows = config_get_path(BypassConfiguration::CONTEXTS_PATH, []);
            sinkholeTestAssertSame(
                '',
                $rows[0]['enabled'],
                'A malformed legacy policy must not become active through a normalized copy.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Global Bypass uses its own stored list selection' => static function (): void {
        $root = sinkholeTestTemporaryDirectory();
        $first = str_repeat('a', 32);
        $second = str_repeat('b', 32);
        $networkIdentifier = str_repeat('c', 32);
        $rows = [
            [
                'id' => $first,
                'descr' => 'Invented first source',
                'url' => 'https://example.test/first.txt',
                'kind' => BypassConfiguration::KIND_ENCRYPTED_DNS,
                'enabled' => 'on',
            ],
            [
                'id' => $second,
                'descr' => 'Invented second source',
                'url' => 'https://example.test/second.txt',
                'kind' => BypassConfiguration::KIND_ENCRYPTED_DNS,
                'enabled' => 'on',
            ],
        ];

        try {
            $legacy = BypassConfiguration::partition(
                sinkholeBypassTestStorage($rows, ['block_encrypted_dns' => 'on']),
                ['lan'],
            );
            sinkholeTestAssertSame(
                [$first, $second],
                $legacy['selected_lists'],
                'Before the migration flag exists, Global keeps every source.',
            );

            $explicit = BypassConfiguration::partition(
                sinkholeBypassTestStorage($rows, [
                    'block_encrypted_dns' => 'on',
                    BypassConfiguration::GLOBAL_LISTS_MIGRATION_FLAG => 'on',
                    'selected_lists' => ['item' => [$second, str_repeat('9', 32)]],
                ]),
                ['lan'],
            );
            sinkholeTestAssertSame(
                [$second],
                $explicit['selected_lists'],
                'A migrated Global section uses only its stored, existing selection.',
            );

            $empty = BypassConfiguration::partition(
                sinkholeBypassTestStorage($rows, [
                    'block_encrypted_dns' => 'on',
                    BypassConfiguration::GLOBAL_LISTS_MIGRATION_FLAG => 'on',
                    'selected_lists' => '',
                ]),
                ['lan'],
            );
            sinkholeTestAssertSame(
                [],
                $empty['selected_lists'],
                'An empty stored selection selects nothing for Global.',
            );

            $withContexts = BypassConfiguration::withContexts($explicit, [[
                'context' => 'network:' . $networkIdentifier,
                'enabled' => 'on',
                'block_encrypted_dns' => 'on',
                'lists' => ['item' => [$first, $second]],
            ]]);
            sinkholeTestAssertSame(
                false,
                BypassConfiguration::sourceUsedAnywhere(
                    BypassConfiguration::withContexts($explicit, []),
                    $first,
                    BypassConfiguration::KIND_ENCRYPTED_DNS,
                ),
                'A source Global does not select must not count as used by Global.',
            );
            sinkholeTestAssertSame(
                true,
                BypassConfiguration::sourceUsedAnywhere(
                    $withContexts,
                    $first,
                    BypassConfiguration::KIND_ENCRYPTED_DNS,
                ),
                'A source a network selects must still count as used.',
            );
            sinkholeTestAssertSame(
                [$first => 1, $second => 2],
                BypassConfiguration::listUsageCounts($withContexts),
                'Used By counts Global plus every context that selects each source.',
            );

            $submission = BypassConfiguration::submitContext(
                'global',
                [
                    'block_encrypted_dns' => 'yes',
                    'bypass_interfaces' => ['lan'],
                    'bypass_lists' => [$first],
                ],
                ['lan' => 'LAN'],
                [],
                $legacy['lists'],
            );
            sinkholeTestAssertSame([], $submission['errors'], 'A valid Global selection must have no errors.');
            sinkholeTestAssertSame(
                [$first],
                $submission['settings']['selected_lists'],
                'The Global form must store its own selection.',
            );
            sinkholeTestAssertSame(
                true,
                in_array('bypass_lists', BypassConfiguration::fieldsForContext('global'), true),
                'Global must expose its list selection.',
            );

            $missing = BypassConfiguration::submitContext(
                'global',
                ['bypass_lists' => [str_repeat('9', 32)]],
                ['lan' => 'LAN'],
                [],
                $legacy['lists'],
            );
            sinkholeTestAssertTrue(
                $missing['errors'] !== [],
                'A Global selection naming a missing source must be refused.',
            );

            $paths = sinkholeBypassTestPaths($root);
            mkdir($paths->bypassListDirectory, 0700, true);

            foreach ($rows as $row) {
                file_put_contents(
                    $paths->bypassListFile($row['id']),
                    "D\tS\t" . $row['id'] . ".example.test\n",
                );
                file_put_contents(
                    $paths->bypassMetadataFile($row['id']),
                    json_encode(['url' => $row['url']]) . PHP_EOL,
                );
            }

            $compiler = new Compiler(
                $paths,
                new SavedListStore($paths),
                new StateStore($paths->stateFile, $paths->statusFile),
                null,
                new BypassListStore($paths),
            );
            $compiler->compile([], [], configuredBypass: BypassConfiguration::withContexts($explicit, []));
            $manifest = json_decode(
                (string) file_get_contents($paths->runtimeDataDirectory . '/manifest.json'),
                true,
                16,
                JSON_THROW_ON_ERROR,
            );
            sinkholeTestAssertSame(
                [$second],
                $manifest['bypass']['global']['lists'],
                'The compiled Global policy must use only the stored selection.',
            );
            sinkholeTestAssertSame(
                [$second],
                array_keys($manifest['bypass']['lists']),
                'A source no context selects must not compile.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Bypass Global list migration selects every existing source once' => static function (): void {
        global $sinkholeStubInterfaces;

        $root = sinkholeTestTemporaryDirectory();
        $first = str_repeat('a', 32);
        $second = str_repeat('b', 32);
        $added = str_repeat('d', 32);
        $networkIdentifier = str_repeat('c', 32);
        $rows = [
            [
                'id' => $first,
                'descr' => 'Invented first source',
                'url' => 'https://example.test/first.txt',
                'kind' => BypassConfiguration::KIND_TOR,
                'enabled' => 'on',
            ],
            [
                'id' => $second,
                'descr' => 'Invented second source',
                'url' => 'https://example.test/second.txt',
                'kind' => BypassConfiguration::KIND_VPN,
                'enabled' => '',
            ],
            [
                'id' => 'invented-invalid',
                'descr' => '',
                'url' => 'not a url',
                'kind' => 'invented',
                'enabled' => 'on',
            ],
        ];

        try {
            sinkholeStubReset(['installedpackages' => ['sinkhole' => [
                'redirect' => ['interfaces' => ['item' => ['lan']]],
                'bypass' => sinkholeBypassTestStorage($rows),
                'bypass_contexts' => ['item' => [[
                    'context' => 'network:' . $networkIdentifier,
                    'enabled' => 'on',
                    'lists' => ['item' => [$first, $second]],
                ]]],
            ]]]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $paths = sinkholeBypassTestPaths($root);
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            pfsensePackageSinkholeAdapter($adapter);

            sinkholeTestAssertSame(
                true,
                pfsensePackageSinkholeMigrateBypassGlobalLists(),
                'The first migration must update configuration.',
            );
            sinkholeTestAssertSame(
                [$first, $second],
                config_get_path(BypassConfiguration::SECTION_PATH . '/selected_lists/item'),
                'Global must select every valid source that exists at upgrade.',
            );
            sinkholeTestAssertSame(
                'on',
                config_get_path(
                    BypassConfiguration::SECTION_PATH . '/' . BypassConfiguration::GLOBAL_LISTS_MIGRATION_FLAG,
                ),
                'The migration flag must be stored in the Global section.',
            );

            $section = config_get_path(BypassConfiguration::SECTION_PATH, []);
            $section['lists']['item'][] = [
                'id' => $added,
                'descr' => 'Invented later source',
                'url' => 'https://example.test/later.txt',
                'kind' => BypassConfiguration::KIND_TOR,
                'enabled' => 'on',
            ];
            config_set_path(BypassConfiguration::SECTION_PATH, $section);

            sinkholeTestAssertSame(
                false,
                pfsensePackageSinkholeMigrateBypassGlobalLists(),
                'The flag must prevent a second migration.',
            );

            $configuration = $adapter->getBypassConfiguration();
            sinkholeTestAssertSame(
                [$first, $second],
                $configuration['selected_lists'],
                'A source added after the upgrade must not be selected for Global.',
            );

            $lists = $configuration['lists'];
            unset($lists[$first]);
            $adapter->saveBypassConfiguration(
                pfsensePackageSinkholeBypassStorage(
                    $configuration,
                    $lists,
                    $configuration['invalid_lists'],
                ),
                [
                    'enabled' => false,
                    'interfaces' => ['lan'],
                    'exempt_sources' => [],
                    'exempt_destinations' => [],
                ],
            );
            $saved = $adapter->getBypassConfiguration();
            sinkholeTestAssertSame(
                [$second],
                $saved['selected_lists'],
                'Deleting a source must remove it from Global\'s selection.',
            );
            sinkholeTestAssertSame(
                [$second],
                config_get_path(BypassConfiguration::CONTEXTS_PATH)[0]['lists']['item'],
                'Deleting a source must remove it from every context selection.',
            );
            sinkholeTestAssertSame(
                [],
                $saved['contexts']['network:' . $networkIdentifier]['invalid_values'],
                'A pruned context selection must stay valid.',
            );
            sinkholeTestAssertSame(
                1,
                count($saved['invalid_lists']),
                'An invalid source row must be kept for repair.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Bypass context tables encode device network Global precedence without passes' => static function (): void {
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;

        $root = sinkholeTestTemporaryDirectory();
        $networkIdentifier = str_repeat('a', 32);
        $deviceIdentifier = str_repeat('d', 32);

        try {
            sinkholeStubReset(['installedpackages' => ['sinkhole' => [
                'redirect' => ['interfaces' => ['item' => ['lan']]],
                'bypass' => sinkholeBypassTestStorage([], ['block_tls_quic' => 'on']),
                'networks' => ['item' => [[
                    'id' => $networkIdentifier,
                    'interface' => 'lan',
                    'lists' => ['item' => []],
                    'allowed_domains' => ['item' => []],
                    'enabled' => 'on',
                ]]],
                'devices' => ['item' => [[
                    'id' => $deviceIdentifier,
                    'descr' => 'Invented device',
                    'identifiers' => ['item' => [[
                        'type' => 'ip',
                        'value' => '192.0.2.10',
                        'interface' => '',
                    ]]],
                    'lists' => ['item' => []],
                    'allowed_domains' => ['item' => []],
                    'enabled' => 'on',
                ]]],
                'bypass_contexts' => ['item' => [
                    [
                        'context' => 'network:' . $networkIdentifier,
                        'enabled' => 'on',
                        'block_tls_quic' => 'on',
                    ],
                    [
                        'context' => 'device:' . $deviceIdentifier,
                        'enabled' => 'on',
                        'block_tls_quic' => 'on',
                    ],
                ]],
            ]]]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $sinkholeStubInterfaceAddresses = ['lan' => [
                'ipv4' => '192.0.2.1',
                'ipv4_prefix' => 24,
            ]];
            $paths = sinkholeBypassTestPaths($root);
            mkdir(dirname($paths->runtimeClientMapFile), 0700, true);
            file_put_contents($paths->runtimeClientMapFile, json_encode([
                'schema_version' => 2,
                'networks' => [[
                    'id' => $networkIdentifier,
                    'cidrs' => ['192.0.2.0/24'],
                ]],
                'interfaces' => [[
                    'name' => 'lan',
                    'cidrs' => ['192.0.2.0/24'],
                ]],
                'devices' => ['192.0.2.10' => $deviceIdentifier],
            ], JSON_THROW_ON_ERROR));
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            $rules = $adapter->bypassAnchorText();
            $globalTable = BypassRuleConfiguration::contextTableName('global', 'ipv4');
            $networkTable = BypassRuleConfiguration::contextTableName(
                'network:' . $networkIdentifier,
                'ipv4',
            );
            $deviceTable = BypassRuleConfiguration::contextTableName(
                'device:' . $deviceIdentifier,
                'ipv4',
            );

            sinkholeTestAssertTrue(
                str_contains($rules, 'table <' . $globalTable . '>') === false,
                'Global must drop the subnet the network owns exactly, leaving no Global clients or rules here.',
            );
            sinkholeTestAssertContains(
                'table <' . $networkTable . '> { 192.0.2.0/24 !192.0.2.10 }',
                $rules,
                'The network must negate its owned device address.',
            );
            sinkholeTestAssertContains(
                'table <' . $deviceTable . '> { 192.0.2.10 }',
                $rules,
                'The device table must contain only resolved device addresses.',
            );
            sinkholeTestAssertSame(0, preg_match('/^\s*pass\b/m', $rules), 'Context precedence must add no pass rule.');
            sinkholeTestAssertSame(0, preg_match('/^block .* from any/m', $rules), 'Every Bypass block must use a context source table.');
            sinkholeTestAssertSame(
                2,
                preg_match_all('/^block .* from <sh_bc_[a-f0-9]{12}_4>/m', $rules),
                'The network and device rules must each reference their context table; Global has no clients left here.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Discovery custom options preserve admin bytes and repair managed blocks' => static function (): void {
        $block = '# Sinkhole: begin (managed by the Sinkhole package)' . "\n"
            . 'server:' . "\n"
            . 'local-zone: "_dns.resolver.arpa." transparent' . "\n"
            . '# Sinkhole: end';
        sinkholeTestAssertSame(
            $block,
            UnboundCustomOptions::reconcileDiscoveryZone('', true),
            'An empty custom-options value must receive only the managed block.',
        );
        $withoutTrailingLineEnding = 'server:' . "\n" . 'verbosity: 1';
        $added = UnboundCustomOptions::reconcileDiscoveryZone(
            $withoutTrailingLineEnding,
            true,
        );
        sinkholeTestAssertSame(
            $withoutTrailingLineEnding . "\n" . $block,
            $added,
            'The block must follow existing text that has no trailing line ending.',
        );
        sinkholeTestAssertSame(
            $added,
            UnboundCustomOptions::reconcileDiscoveryZone($added, true),
            'Adding an already-present block must be idempotent.',
        );
        sinkholeTestAssertSame(
            $withoutTrailingLineEnding,
            UnboundCustomOptions::reconcileDiscoveryZone($added, false),
            'Removing the block must restore every administrator-owned byte.',
        );
        sinkholeTestAssertSame(
            $withoutTrailingLineEnding,
            UnboundCustomOptions::reconcileDiscoveryZone(
                $withoutTrailingLineEnding,
                false,
            ),
            'Removing an absent block must leave custom options unchanged.',
        );
        sinkholeTestAssertSame(
            $added,
            UnboundCustomOptions::reconcileDiscoveryZone(
                $withoutTrailingLineEnding . "\n" . $block . "\n" . $block,
                true,
            ),
            'Duplicate managed blocks must collapse to one canonical block.',
        );
        $adminAfterHalfBlock = 'forward-zone:' . "\n" . 'name: "."';
        sinkholeTestAssertSame(
            $withoutTrailingLineEnding . "\n" . $adminAfterHalfBlock,
            UnboundCustomOptions::reconcileDiscoveryZone(
                $withoutTrailingLineEnding . "\n"
                    . UnboundCustomOptions::BEGIN_MARKER . "\n"
                    . UnboundCustomOptions::SERVER_LINE . "\n"
                    . UnboundCustomOptions::DISCOVERY_ZONE_LINE . "\n"
                    . $adminAfterHalfBlock,
                false,
            ),
            'A block without an end marker must remove only known Sinkhole lines.',
        );
        $crlfAdmin = "server:\r\nverbosity: 2\r\n";
        $crlfBlock = str_replace("\n", "\r\n", $block);
        $crlfAdded = UnboundCustomOptions::reconcileDiscoveryZone($crlfAdmin, true);
        sinkholeTestAssertSame(
            $crlfAdmin . "\r\n" . $crlfBlock,
            $crlfAdded,
            'CRLF custom options must keep CRLF in the managed block.',
        );
        sinkholeTestAssertSame(
            $crlfAdmin,
            UnboundCustomOptions::reconcileDiscoveryZone($crlfAdded, false),
            'Removing a CRLF block must restore the exact admin text.',
        );
        sinkholeTestAssertSame(
            true,
            UnboundCustomOptions::hasDiscoveryZone($crlfAdded),
            'Status detection must recognize the exact Discovery zone line.',
        );
    },
    'mixed Bypass Lists normalize domains addresses CIDRs junk and limits' => static function (): void {
        $root = sinkholeTestTemporaryDirectory();

        try {
            $input = $root . '/mixed.txt';
            $output = $root . '/normalized.txt';
            file_put_contents(
                $input,
                "# invented fixture\nalpha.example.test\n192.0.2.7\n"
                    . "198.51.100.0/24 # note\n2001:db8::1\n2001:db8:1::/48\n"
                    . "junk value\nbad@\n",
            );
            $parser = new BypassParser();
            $result = $parser->parseFile($input, $output);

            sinkholeTestAssertSame(5, $result['accepted'], 'Every valid mixed entry must be accepted.');
            sinkholeTestAssertSame(1, $result['domains'], 'The invented domain must be typed separately.');
            sinkholeTestAssertSame(4, $result['networks'], 'Addresses and CIDRs must be canonical networks.');
            sinkholeTestAssertSame(3, $result['skipped'], 'Comments and junk must be skipped safely.');
            sinkholeTestAssertSame(
                "D\tS\talpha.example.test\n"
                    . "I\t192.0.2.7/32\n"
                    . "I\t198.51.100.0/24\n"
                    . "I\t2001:db8::1/128\n"
                    . "I\t2001:db8:1::/48\n",
                file_get_contents($output),
                'The saved mixed copy must contain only canonical typed records.',
            );
            $limitThrew = false;

            try {
                $parser->parseFile($input, $root . '/limited.txt', 1);
            } catch (RuntimeException $exception) {
                $limitThrew = $exception->getMessage()
                    === 'The Bypass List entry limit was exceeded.';
            }

            sinkholeTestAssertSame(true, $limitThrew, 'The streaming entry limit must stop oversized input.');
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Bypass Lists reject broad and special-use networks' => static function (): void {
        $parser = new BypassParser();
        $rejected = [
            '1.0.0.0/7',
            '0.0.0.0/0',
            '0.0.0.0/8',
            '10.0.0.0/8',
            '100.64.0.0/10',
            '127.0.0.0/8',
            '169.254.0.0/16',
            '172.16.0.0/12',
            '192.168.0.0/16',
            '192.0.0.0/8',
            '224.0.0.0/4',
            '240.0.0.0/4',
            '255.255.255.255',
            '2000::/15',
            '::/0',
            '::',
            '::1',
            '::ffff:0:0/96',
            'fc00::/7',
            'fe80::/10',
            'ff00::/8',
        ];

        foreach ($rejected as $network) {
            sinkholeTestAssertSame(
                null,
                $parser->parseLine($network),
                'The Bypass parser must reject ' . $network . '.',
            );
        }

        sinkholeTestAssertSame(
            ['I', '192.0.2.0/24'],
            $parser->parseLine('192.0.2.0/24'),
            'A normal invented public /24 must remain eligible.',
        );
        sinkholeTestAssertSame(
            ['I', '8.0.0.0/8'],
            $parser->parseLine('8.0.0.0/8'),
            'The shared IPv4 /8 safety boundary must remain eligible.',
        );
        sinkholeTestAssertSame(
            ['I', '2001::/16'],
            $parser->parseLine('2001::/16'),
            'The shared IPv6 /16 safety boundary must remain eligible.',
        );
    },
    'Bypass firewall text is exact for both families and every protection' => static function (): void {
        $configuration = [
            'block_tls_quic' => true,
            'block_encrypted_dns' => true,
            'block_tor' => true,
            'block_vpn' => true,
            'block_vpn_ports' => true,
        ];
        $rules = BypassRuleConfiguration::anchorText(
            [[
                'interface' => 'lan',
                'real_interface' => 'igc0',
                'ipv4' => true,
                'ipv6' => true,
            ]],
            $configuration,
            '/var/db/sinkhole-bypass-v4.txt',
            '/var/db/sinkhole-bypass-v6.txt',
        );
        $expected = <<<'RULES'
# Sinkhole bypass protection
table <sinkhole_bypass_v4> persist file "/var/db/sinkhole-bypass-v4.txt"
table <sinkhole_bypass_v6> persist file "/var/db/sinkhole-bypass-v6.txt"
block return in quick on igc0 inet proto { tcp udp } from any to ! (self) port 853
block return in quick on igc0 inet from any to <sinkhole_bypass_v4>
block return in quick on igc0 inet proto { tcp udp } from any to ! (self) port 1194
block return in quick on igc0 inet proto udp from any to ! (self) port { 500 4500 51820 }
block return in quick on igc0 inet proto esp from any to ! (self)
block return in quick on igc0 inet6 proto { tcp udp } from any to ! (self) port 853
block return in quick on igc0 inet6 from any to <sinkhole_bypass_v6>
block return in quick on igc0 inet6 proto { tcp udp } from any to ! (self) port 1194
block return in quick on igc0 inet6 proto udp from any to ! (self) port { 500 4500 51820 }
block return in quick on igc0 inet6 proto esp from any to ! (self)
RULES;

        sinkholeTestAssertSame($expected . PHP_EOL, $rules, 'The exact Bypass rules must remain stable.');
        sinkholeTestAssertSame(
            0,
            preg_match('/^\s*pass\b/m', $rules),
            'No Bypass rule may pass firewall traffic.',
        );
        $ruleLines = preg_split('/\r\n|\r|\n/', trim($rules)) ?: [];

        foreach ($ruleLines as $ruleLine) {
            if (
                $ruleLine === ''
                || str_starts_with($ruleLine, '#')
                || str_starts_with($ruleLine, 'table ')
            ) {
                continue;
            }

            sinkholeTestAssertTrue(
                str_starts_with($ruleLine, 'block return in quick on '),
                'Every Bypass firewall rule must be an inbound quick block.',
            );
        }

        sinkholeTestAssertSame(
            '',
            BypassRuleConfiguration::anchorText([], $configuration, '/v4', '/v6'),
            'No selected interface must produce no rules.',
        );
    },
    'Bypass tables protect selected interface subnets and virtual IPs' => static function (): void {
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;

        $root = sinkholeTestTemporaryDirectory();

        try {
            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset([
                'virtualip' => ['vip' => [
                    ['mode' => 'carp', 'subnet' => '198.51.100.7'],
                    ['mode' => 'ipalias', 'subnet' => '2001:db8:2::7'],
                    ['mode' => 'proxyarp', 'subnet' => '203.0.113.9'],
                ]],
            ]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $sinkholeStubInterfaceAddresses = ['lan' => [
                'ipv4' => '192.0.2.1',
                'ipv4_prefix' => 24,
                'ipv6' => '2001:db8:1::1',
                'ipv6_prefix' => 64,
            ]];
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            $protected = $adapter->ipProtectedAddresses(['lan']);

            foreach (
                [
                    '192.0.2.0/24',
                    '2001:db8:1::/64',
                    '198.51.100.7',
                    '2001:db8:2::7',
                ] as $expected
            ) {
                sinkholeTestAssertSame(
                    true,
                    in_array($expected, $protected, true),
                    $expected . ' must be protected from Bypass tables.',
                );
            }

            sinkholeTestAssertSame(
                false,
                in_array('203.0.113.9', $protected, true),
                'A non-CARP and non-IP-alias virtual address must not be invented as protected.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'compiler emits effective Bypass names beside ordinary allowed domains' => static function (): void {
        $root = sinkholeTestTemporaryDirectory();
        $identifier = str_repeat('a', 32);
        $networkIdentifier = str_repeat('b', 32);
        $deviceIdentifier = str_repeat('c', 32);

        try {
            $paths = sinkholeBypassTestPaths($root);
            $stateStore = new StateStore($paths->stateFile, $paths->statusFile);
            $bypassStore = new BypassListStore($paths);
            mkdir($paths->bypassListDirectory, 0700, true);
            file_put_contents(
                $paths->bypassListFile($identifier),
                "D\tS\tprovider.example.test\nI\t192.0.2.0/24\n",
            );
            file_put_contents(
                $paths->bypassMetadataFile($identifier),
                '{"url": "https://example.test/provider.txt"}' . PHP_EOL,
            );
            $configuration = BypassConfiguration::partition(
                sinkholeBypassTestStorage([[
                    'id' => $identifier,
                    'descr' => 'Invented provider fixture',
                    'url' => 'https://example.test/provider.txt',
                    'kind' => BypassConfiguration::KIND_ENCRYPTED_DNS,
                    'enabled' => 'on',
                ]], ['block_encrypted_dns' => 'on']),
                ['lan'],
            );
            $configuration = BypassConfiguration::withContexts(
                $configuration,
                [
                    [
                        'context' => 'network:' . $networkIdentifier,
                        'enabled' => 'on',
                        'block_encrypted_dns' => 'on',
                        'lists' => ['item' => [$identifier]],
                    ],
                    [
                        'context' => 'device:' . $deviceIdentifier,
                        'enabled' => 'on',
                    ],
                ],
            );
            $compiler = new Compiler(
                $paths,
                new SavedListStore($paths),
                $stateStore,
                null,
                $bypassStore,
            );
            $compiler->compile(
                [],
                ['allowed.provider.example.test'],
                configuredBypass: $configuration,
            );
            $manifest = json_decode(
                (string) file_get_contents($paths->runtimeDataDirectory . '/manifest.json'),
                true,
                16,
                JSON_THROW_ON_ERROR,
            );

            sinkholeTestAssertSame(4, $manifest['schema_version'], 'Bypass name indexes require manifest schema 4.');
            sinkholeTestAssertSame(1, $manifest['bypass_domain_count'], 'One effective Bypass name must compile.');
            sinkholeTestAssertSame(
                substr(hash('sha256', 'provider.example.test', true), 0, 16) . "\x00\x00",
                file_get_contents($paths->runtimeDataDirectory . '/bypass.index'),
                'The Bypass index must hold the hashed name and its source-mask position.',
            );
            sinkholeTestAssertSame(
                [['', '0']],
                $manifest['bypass_index']['masks'],
                'The Bypass index mask table must keep source-bit columns.',
            );
            sinkholeTestAssertSame(
                "provider.example.test\t\t0\n",
                file_get_contents($paths->runtimeDataDirectory . '/bypass.tsv'),
                'The compiler must emit source membership separately from ordinary list bits.',
            );
            sinkholeTestAssertSame(
                [
                    'bit' => 0,
                    'kind' => BypassConfiguration::KIND_ENCRYPTED_DNS,
                ],
                $manifest['bypass']['lists'][$identifier],
                'The Bypass manifest must map each package source to its own bit.',
            );
            sinkholeTestAssertSame(
                [$identifier],
                $manifest['bypass']['networks'][$networkIdentifier]['lists'],
                'A network manifest policy must select its own package source IDs.',
            );
            sinkholeTestAssertSame(
                true,
                $manifest['bypass']['devices'][$deviceIdentifier]['enabled'],
                'An enabled empty device policy must compile as an inheritance override.',
            );
            sinkholeTestAssertSame(
                [],
                $manifest['bypass']['devices'][$deviceIdentifier]['lists'],
                'An empty device override must compile without inheriting Global sources.',
            );
            sinkholeTestAssertSame(
                "allowed.provider.example.test\n",
                file_get_contents($paths->runtimeDataDirectory . '/allow.txt'),
                'Allowed domains must remain available to outrank Bypass List names.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'compiler refuses a Bypass List copy saved from another URL' => static function (): void {
        $root = sinkholeTestTemporaryDirectory();
        $identifier = str_repeat('b', 32);

        try {
            $paths = sinkholeBypassTestPaths($root);
            $stateStore = new StateStore($paths->stateFile, $paths->statusFile);
            $bypassStore = new BypassListStore($paths);
            mkdir($paths->bypassListDirectory, 0700, true);
            file_put_contents(
                $paths->bypassListFile($identifier),
                "D\tS\tprevious-provider.example.test\n",
            );
            file_put_contents(
                $paths->bypassMetadataFile($identifier),
                '{"url": "https://example.test/previous-provider.txt"}' . PHP_EOL,
            );
            $configuration = BypassConfiguration::partition(
                sinkholeBypassTestStorage([[
                    'id' => $identifier,
                    'descr' => 'Invented edited provider fixture',
                    'url' => 'https://example.test/edited-provider.txt',
                    'kind' => BypassConfiguration::KIND_ENCRYPTED_DNS,
                    'enabled' => 'on',
                ]], ['block_encrypted_dns' => 'on']),
                ['lan'],
            );
            (new Compiler(
                $paths,
                new SavedListStore($paths),
                $stateStore,
                null,
                $bypassStore,
            ))->compile([], [], configuredBypass: $configuration);
            $manifest = json_decode(
                (string) file_get_contents($paths->runtimeDataDirectory . '/manifest.json'),
                true,
                16,
                JSON_THROW_ON_ERROR,
            );

            sinkholeTestAssertSame(0, $manifest['bypass_domain_count'], 'The previous-URL copy must not compile.');
            sinkholeTestAssertSame(
                true,
                $bypassStore->discardMismatchedCopy($identifier, 'https://example.test/edited-provider.txt'),
                'An update must discard the previous-URL copy.',
            );
            sinkholeTestAssertSame(false, $bypassStore->hasSavedCopy($identifier), 'The copy must be gone.');
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Bypass failures leave ordinary DNS compilation and IP updates running' => static function (): void {
        global $sinkholeStubCommandStatuses;
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;
        global $sinkholeStubRealInterfaces;

        $cases = [
            'unassigned interface' => [
                'redirect_interfaces' => [],
                'bypass' => sinkholeBypassTestStorage([], ['block_tls_quic' => 'on']),
                'fail_anchor' => false,
                'configuration_warning' => true,
                'update_warning' => true,
            ],
            'invalid Discovery runtime' => [
                'redirect_interfaces' => ['lan'],
                'bypass' => sinkholeBypassTestStorage([], ['discovery' => 'advertise']),
                'fail_anchor' => false,
                'configuration_warning' => true,
                'update_warning' => false,
            ],
            'anchor load failure' => [
                'redirect_interfaces' => ['lan'],
                'bypass' => sinkholeBypassTestStorage([], ['block_tls_quic' => 'on']),
                'fail_anchor' => true,
                'configuration_warning' => false,
                'update_warning' => true,
            ],
        ];

        foreach ($cases as $caseName => $case) {
            $root = sinkholeTestTemporaryDirectory();

            try {
                $paths = sinkholeBypassTestPaths($root);
                $dnsIdentifier = str_repeat(substr(hash('sha256', $caseName), 0, 1), 32);
                $dnsUrl = 'https://example.test/' . rawurlencode($caseName) . '-dns.txt';
                sinkholeStubReset([
                    'unbound' => [
                        'enable' => 'on',
                        'python' => 'on',
                        'python_script' => 'sinkhole',
                        'enablessl' => '',
                    ],
                    'installedpackages' => ['sinkhole' => [
                        'config' => [[
                            'enabled' => 'on',
                            'update_frequency' => 'daily',
                            'keep_settings' => 'on',
                        ]],
                        'lists' => ['item' => [[
                            'id' => $dnsIdentifier,
                            'descr' => 'Invented ordinary DNS List',
                            'url' => $dnsUrl,
                            'enabled' => 'on',
                            'global' => 'on',
                        ]]],
                        'redirect' => [
                            'interfaces' => ['item' => $case['redirect_interfaces']],
                        ],
                        'bypass' => $case['bypass'],
                        'ip' => [
                            'enabled' => 'on',
                            'interfaces' => ['item' => ['lan']],
                            'directions' => ['item' => ['outbound']],
                            'lists' => ['item' => []],
                            'countries' => ['item' => []],
                            'account_id' => '',
                            'license_key' => '',
                            'allowlist' => ['item' => []],
                        ],
                    ]],
                ]);
                $sinkholeStubInterfaces = ['lan' => 'LAN'];
                $sinkholeStubInterfaceAddresses = ['lan' => ['ipv4' => '192.0.2.1']];
                $sinkholeStubRealInterfaces = ['lan' => 'igc0'];

                if ($case['fail_anchor']) {
                    $sinkholeStubCommandStatuses[
                        "/sbin/pfctl -a 'sinkhole/bypass' -f '"
                        . $paths->bypassAnchorFile
                        . "'"
                    ] = 1;
                }

                $stateStore = new StateStore($paths->stateFile, $paths->statusFile);
                $adapter = new PfSenseAdapter($paths, $stateStore, 0);
                $savedStore = new SavedListStore($paths);
                sinkholeBypassTestSaveDnsList($savedStore, $dnsIdentifier, $dnsUrl);
                $bypassStore = new BypassListStore($paths);
                $compiler = new Compiler(
                    $paths,
                    $savedStore,
                    $stateStore,
                    null,
                    $bypassStore,
                );
                $downloadClient = new SinkholeBypassFixtureDownloadClient([]);
                $updater = new Updater(
                    $adapter,
                    $downloadClient,
                    new DomainParser(),
                    $savedStore,
                    $compiler,
                    $stateStore,
                    null,
                    new IpUpdater(
                        $adapter,
                        $downloadClient,
                        new IpParser(),
                        new IpListStore($paths),
                        $paths,
                        new GeoLite2(),
                        new IpStatusStore($paths->ipStatusFile),
                    ),
                    new BypassUpdater(
                        $adapter,
                        $downloadClient,
                        new BypassParser(),
                        $bypassStore,
                        $paths,
                        $compiler,
                    ),
                );
                $result = $updater->run(false, true);
                $bypassStatus = $stateStore->bypassStatus();
                $ipStatus = (new IpStatusStore($paths->ipStatusFile))->read();

                sinkholeTestAssertSame(
                    true,
                    $result['compiled'],
                    $caseName . ' must not stop ordinary DNS compilation.',
                );
                sinkholeTestAssertContains(
                    'ordinary.example.test',
                    (string) file_get_contents($paths->runtimeDataDirectory . '/domains.tsv'),
                    $caseName . ' must retain the ordinary DNS List in the generation.',
                );
                sinkholeTestAssertSame(
                    'completed',
                    $ipStatus['state'] ?? null,
                    $caseName . ' must not stop the independent IP updater.',
                );
                sinkholeTestAssertSame(
                    $case['configuration_warning'],
                    is_string($bypassStatus['configuration_warning']),
                    $caseName . ' must record the expected compiler warning state.',
                );
                sinkholeTestAssertSame(
                    $case['update_warning'],
                    is_string($bypassStatus['update_warning']),
                    $caseName . ' must record the expected updater warning state.',
                );
                sinkholeTestAssertSame(
                    false,
                    file_exists($paths->statusFile),
                    $caseName . ' warnings must not use runtime status storage.',
                );
            } finally {
                sinkholeTestRemoveTemporaryDirectory($root);
            }
        }
    },
    'Bypass updater parses mixed lists keeps last good data and replaces both tables' => static function (): void {
        global $sinkholeStubCommands;
        global $sinkholeStubDynamicNameservers;
        global $sinkholeStubGatewayRows;
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;
        global $sinkholeStubRealInterfaces;

        $root = sinkholeTestTemporaryDirectory();
        $identifier = str_repeat('b', 32);
        $unusedIdentifier = str_repeat('d', 32);
        $url = 'https://example.test/mixed-bypass.txt';

        try {
            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset(['installedpackages' => ['sinkhole' => [
                'redirect' => ['interfaces' => ['item' => ['lan']]],
                'bypass' => sinkholeBypassTestStorage([[
                    'id' => $identifier,
                    'descr' => 'Invented mixed Bypass List',
                    'url' => $url,
                    'kind' => BypassConfiguration::KIND_ENCRYPTED_DNS,
                    'enabled' => 'on',
                ], [
                    'id' => $unusedIdentifier,
                    'descr' => 'Invented unused Tor List',
                    'url' => 'https://example.test/unused-tor.txt',
                    'kind' => BypassConfiguration::KIND_TOR,
                    'enabled' => 'on',
                ]], ['block_encrypted_dns' => 'on']),
            ]]]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $sinkholeStubInterfaceAddresses = ['lan' => [
                'ipv4' => '203.0.113.1',
                'ipv6' => '2001:db8:ffff::1',
            ]];
            $sinkholeStubRealInterfaces = ['lan' => 'igc0'];
            $sinkholeStubDynamicNameservers = [
                '192.0.2.10',
                '',
                'dynamic',
            ];
            $sinkholeStubGatewayRows = [
                'WAN_DHCP' => ['gateway' => '192.0.2.9', 'disabled' => true],
                'WAN_DHCP6' => ['gateway' => 'fe80::2%igc0', 'dynamic' => true],
                'FAILOVER_INACTIVE' => ['gateway' => '192.0.2.11', 'inactive' => true],
                'PLACEHOLDER' => ['gateway' => 'dynamic'],
                'EMPTY' => ['gateway' => ''],
            ];
            $stateStore = new StateStore($paths->stateFile, $paths->statusFile);
            $store = new BypassListStore($paths);
            $adapter = new PfSenseAdapter($paths, $stateStore);
            $compiler = new Compiler(
                $paths,
                new SavedListStore($paths),
                $stateStore,
                null,
                $store,
            );
            $updater = new BypassUpdater(
                $adapter,
                new SinkholeBypassFixtureDownloadClient([
                    $url => "provider.example.test\n192.0.2.7\n192.0.2.9\n"
                        . "192.0.2.10\n192.0.2.11\n"
                        . "198.51.100.0/24\n203.0.113.1\n2001:db8::/64\n"
                        . "2001:db8:ffff::1\njunk value\n",
                ]),
                new BypassParser(),
                $store,
                $paths,
                $compiler,
            );
            $result = $updater->run();

            sinkholeTestAssertSame('completed', $result['status'], 'The invented mixed list must update.');
            sinkholeTestAssertSame(1, $result['attempted'], 'A list whose protection kind is off must not download.');
            sinkholeTestAssertSame(1, $result['updated'], 'One Bypass List must report success.');
            sinkholeTestAssertSame(
                false,
                file_exists($paths->bypassListFile($unusedIdentifier)),
                'An enabled list whose Tor protection is off must remain unused.',
            );
            sinkholeTestAssertSame(
                "D\tS\tprovider.example.test\n"
                    . "I\t192.0.2.7/32\n"
                    . "I\t192.0.2.9/32\n"
                    . "I\t192.0.2.10/32\n"
                    . "I\t192.0.2.11/32\n"
                    . "I\t198.51.100.0/24\n"
                    . "I\t203.0.113.1/32\n"
                    . "I\t2001:db8::/64\n"
                    . "I\t2001:db8:ffff::1/128\n",
                file_get_contents($paths->bypassListFile($identifier)),
                'The last-good copy must retain canonical mixed entries.',
            );
            sinkholeTestAssertSame(
                "192.0.2.7/32\n198.51.100.0/24\n",
                file_get_contents($paths->bypassTableIpv4File),
                'DHCP gateway and dynamic DNS hosts must stay out of the IPv4 table.',
            );
            sinkholeTestAssertSame(
                "2001:db8::/64\n",
                file_get_contents($paths->bypassTableIpv6File),
                'Only unprotected invented IPv6 networks must reach the IPv6 table.',
            );
            sinkholeTestAssertSame(
                false,
                str_contains(
                    (string) file_get_contents($paths->bypassTableIpv4File),
                    '203.0.113.1',
                ),
                'A Bypass table must exclude the firewall IPv4 address.',
            );
            sinkholeTestAssertSame(
                false,
                str_contains(
                    (string) file_get_contents($paths->bypassTableIpv6File),
                    '2001:db8:ffff::1',
                ),
                'A Bypass table must exclude the firewall IPv6 address.',
            );
            sinkholeTestAssertContains(
                "/sbin/pfctl -a 'sinkhole/bypass' -f '" . $paths->bypassAnchorFile . "'",
                implode("\n", $sinkholeStubCommands),
                'The independent Bypass anchor must load from its fixed file.',
            );
            sinkholeTestAssertSame(
                false,
                str_contains(
                    implode("\n", $sinkholeStubCommands),
                    "-t 'sinkhole_bypass_v4'",
                ),
                'Per-context destination tables must load with the anchor instead of a shared table.',
            );
            $savedCopy = file_get_contents($paths->bypassListFile($identifier));
            $failed = (new BypassUpdater(
                $adapter,
                new SinkholeBypassFixtureDownloadClient([]),
                new BypassParser(),
                $store,
                $paths,
                $compiler,
            ))->run();

            sinkholeTestAssertSame('warning', $failed['status'], 'A failed refresh with saved data must warn.');
            sinkholeTestAssertSame($savedCopy, file_get_contents($paths->bypassListFile($identifier)), 'A failed refresh must keep the last good copy.');
            sinkholeTestAssertContains(
                'Invented Bypass List transport failure.',
                (string) $store->metadata($identifier)['last_error'],
                'Per-list status must retain the latest failure.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Bypass saves rebuild or remove table files before loading the anchor' => static function (): void {
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;
        global $sinkholeStubRealInterfaces;

        $root = sinkholeTestTemporaryDirectory();
        $identifier = str_repeat('e', 32);
        $list = [
            'id' => $identifier,
            'descr' => 'Invented saved provider list',
            'url' => 'https://example.test/saved-provider.txt',
            'kind' => BypassConfiguration::KIND_ENCRYPTED_DNS,
            'enabled' => 'on',
        ];
        $redirect = [
            'enabled' => false,
            'interfaces' => ['lan'],
            'exempt_sources' => [],
            'exempt_destinations' => [],
        ];

        try {
            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset([]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $sinkholeStubInterfaceAddresses = ['lan' => ['ipv4' => '192.0.2.1']];
            $sinkholeStubRealInterfaces = ['lan' => 'igc0'];
            mkdir($paths->bypassListDirectory, 0700, true);
            file_put_contents(
                $paths->bypassListFile($identifier),
                "I\t198.51.100.0/24\n",
            );
            file_put_contents(
                $paths->bypassMetadataFile($identifier),
                json_encode(['url' => $list['url']]) . PHP_EOL,
            );
            file_put_contents($paths->bypassTableIpv4File, "203.0.113.0/24\n");
            file_put_contents($paths->bypassTableIpv6File, "2001:db8:ffff::/48\n");
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );

            $adapter->saveBypassConfiguration(
                sinkholeBypassTestStorage([$list], ['block_encrypted_dns' => 'on']),
                $redirect,
            );
            sinkholeTestAssertSame(
                "198.51.100.0/24\n",
                file_get_contents($paths->bypassTableIpv4File),
                'Saving must replace stale IPv4 table contents from effective lists.',
            );
            sinkholeTestAssertSame(
                '',
                file_get_contents($paths->bypassTableIpv6File),
                'Saving must replace stale IPv6 table contents even when none remain.',
            );

            $adapter->saveBypassConfiguration(
                sinkholeBypassTestStorage([$list]),
                $redirect,
            );
            sinkholeTestAssertSame(
                false,
                file_exists($paths->bypassTableIpv4File)
                    || file_exists($paths->bypassTableIpv6File),
                'Turning every list-backed kind off must delete both table files.',
            );

            $list['enabled'] = '';
            $adapter->saveBypassConfiguration(
                sinkholeBypassTestStorage([$list], ['block_encrypted_dns' => 'on']),
                $redirect,
            );
            sinkholeTestAssertSame(
                '',
                file_get_contents($paths->bypassTableIpv4File),
                'Disabling the last effective list must load an empty IPv4 table.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Discovery saves reconcile custom options and restart only for zone changes' => static function (): void {
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;
        global $sinkholeStubRealInterfaces;
        global $sinkholeStubUnboundConfigureCount;

        $root = sinkholeTestTemporaryDirectory();
        $adminOptions = 'server:' . "\n" . 'verbosity: 1';
        $redirect = [
            'enabled' => false,
            'interfaces' => ['lan'],
            'exempt_sources' => [],
            'exempt_destinations' => [],
        ];

        try {
            sinkholeStubReset([
                'unbound' => [
                    'enable' => 'on',
                    'python' => 'on',
                    'python_order' => 'pre_validator',
                    'python_script' => 'sinkhole',
                    'custom_options' => base64_encode($adminOptions),
                    'enablessl' => 'on',
                    'tlsport' => '853',
                    'sslcertref' => 'invented-resolver-certificate',
                ],
                'cert' => [[
                    'refid' => 'invented-resolver-certificate',
                    'crt' => base64_encode(sinkholeBypassTestCertificate()),
                ]],
                'installedpackages' => ['sinkhole' => [
                    'config' => [[
                        'enabled' => 'on',
                        'update_frequency' => 'daily',
                    ]],
                    'redirect' => ['interfaces' => ['item' => ['lan']]],
                    'bypass' => sinkholeBypassTestStorage(),
                ]],
                'system' => [],
            ]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $sinkholeStubInterfaceAddresses = ['lan' => ['ipv4' => '192.0.2.1']];
            $sinkholeStubRealInterfaces = ['lan' => 'igc0'];
            $paths = sinkholeBypassTestPaths($root);
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            $expectedOptions = UnboundCustomOptions::reconcileDiscoveryZone(
                $adminOptions,
                true,
            );

            $adapter->saveBypassConfiguration(
                sinkholeBypassTestStorage([], ['discovery' => 'nodata']),
                $redirect,
            );
            sinkholeTestAssertSame(
                $expectedOptions,
                base64_decode((string) config_get_path('unbound/custom_options'), true),
                'Turning Discovery on must append the managed custom-options block.',
            );
            sinkholeTestAssertSame(
                1,
                $sinkholeStubUnboundConfigureCount,
                'Turning Discovery on must restart Unbound exactly once.',
            );
            sinkholeTestAssertSame(
                true,
                $adapter->getBypassConfiguration()['discovery_zone_present'],
                'Bypass status must report the exact zone line as present.',
            );

            $adapter->saveBypassConfiguration(
                sinkholeBypassTestStorage([], ['discovery' => 'advertise']),
                $redirect,
            );
            sinkholeTestAssertSame(
                $expectedOptions,
                base64_decode((string) config_get_path('unbound/custom_options'), true),
                'Changing active Discovery modes must leave the block unchanged.',
            );
            sinkholeTestAssertSame(
                1,
                $sinkholeStubUnboundConfigureCount,
                'Changing active Discovery modes must not restart Unbound.',
            );

            $adapter->saveBypassConfiguration(
                sinkholeBypassTestStorage(),
                $redirect,
            );
            sinkholeTestAssertSame(
                $adminOptions,
                base64_decode((string) config_get_path('unbound/custom_options'), true),
                'Turning Discovery off must restore the administrator options exactly.',
            );
            sinkholeTestAssertSame(
                2,
                $sinkholeStubUnboundConfigureCount,
                'Turning Discovery off must restart Unbound exactly once.',
            );

            $adapter->saveBypassConfiguration(
                sinkholeBypassTestStorage(),
                $redirect,
            );
            sinkholeTestAssertSame(
                2,
                $sinkholeStubUnboundConfigureCount,
                'Saving an unchanged Discovery state must not restart Unbound.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Discovery zone is removed when selected Bypass interfaces disappear' => static function (): void {
        global $sinkholeStubInterfaces;
        global $sinkholeStubUnboundConfigureCount;
        global $sinkholeStubWrites;

        $root = sinkholeTestTemporaryDirectory();
        $adminOptions = 'verbosity: 2';

        try {
            sinkholeStubReset([
                'unbound' => [
                    'enable' => 'on',
                    'python' => 'on',
                    'python_order' => 'pre_validator',
                    'python_script' => 'sinkhole',
                    'custom_options' => base64_encode(
                        UnboundCustomOptions::reconcileDiscoveryZone(
                            $adminOptions,
                            true,
                        ),
                    ),
                ],
                'installedpackages' => ['sinkhole' => [
                    'config' => [[
                        'enabled' => 'on',
                        'update_frequency' => 'daily',
                    ]],
                    'redirect' => ['interfaces' => ['item' => ['lan']]],
                    'bypass' => sinkholeBypassTestStorage(
                        [],
                        ['discovery' => 'nodata'],
                    ),
                ]],
                'system' => [],
            ]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $paths = sinkholeBypassTestPaths($root);
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            $adapter->enableDnsResolverIntegration();
            $sinkholeStubUnboundConfigureCount = 0;
            $sinkholeStubWrites = [];

            config_set_path('installedpackages/sinkhole/redirect/interfaces/item', []);
            $adapter->enableDnsResolverIntegration();

            sinkholeTestAssertSame(
                $adminOptions,
                base64_decode((string) config_get_path('unbound/custom_options'), true),
                'Losing every selected interface must remove only the managed block.',
            );
            sinkholeTestAssertSame(
                1,
                $sinkholeStubUnboundConfigureCount,
                'Removing the zone for an empty interface selection must restart once.',
            );
            sinkholeTestAssertSame(
                1,
                count($sinkholeStubWrites),
                'Removing the zone for an empty interface selection must write once.',
            );

            config_set_path(
                'installedpackages/sinkhole/redirect/interfaces/item',
                ['lan'],
            );
            $adapter->enableDnsResolverIntegration();
            config_set_path('installedpackages/sinkhole/config/0/enabled', '');
            $adapter->enableDnsResolverIntegration();
            sinkholeTestAssertSame(
                $adminOptions,
                base64_decode((string) config_get_path('unbound/custom_options'), true),
                'Disabling the package must remove the managed block.',
            );
            sinkholeTestAssertSame(
                3,
                $sinkholeStubUnboundConfigureCount,
                'Re-adding for an interface and removing for package disablement must each restart once.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'The update cron ignores enabled Bypass Lists whose kind is off' => static function (): void {
        global $sinkholeStubCronOperations;
        global $sinkholeStubInterfaces;

        $root = sinkholeTestTemporaryDirectory();
        $identifier = str_repeat('f', 32);

        try {
            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset(['installedpackages' => ['sinkhole' => [
                'redirect' => ['interfaces' => ['item' => ['lan']]],
                'bypass' => sinkholeBypassTestStorage([[
                    'id' => $identifier,
                    'descr' => 'Invented dormant Tor List',
                    'url' => 'https://example.test/dormant-tor.txt',
                    'kind' => BypassConfiguration::KIND_TOR,
                    'enabled' => 'on',
                ]]),
            ]]]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            pfsensePackageSinkholeAdapter(new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            ));

            pfsensePackageSinkholeInstallCron();
            sinkholeTestAssertSame(
                false,
                $sinkholeStubCronOperations[0][1],
                'A dormant list alone must not keep the update cron enabled.',
            );

            config_set_path('installedpackages/sinkhole/bypass/block_tor', 'on');
            $sinkholeStubCronOperations = [];
            pfsensePackageSinkholeInstallCron();
            sinkholeTestAssertSame(
                true,
                $sinkholeStubCronOperations[0][1],
                'Turning on the list kind must enable the shared update cron.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Discovery advertise validation rejects a disabled Resolver TLS service' => static function (): void {
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;
        global $sinkholeStubRealInterfaces;

        $root = sinkholeTestTemporaryDirectory();

        try {
            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset(['installedpackages' => ['sinkhole' => []]]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $sinkholeStubInterfaceAddresses = ['lan' => ['ipv4' => '192.0.2.1']];
            $sinkholeStubRealInterfaces = ['lan' => 'igc0'];
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            $threw = false;

            try {
                $adapter->saveBypassConfiguration(
                    sinkholeBypassTestStorage([], ['discovery' => 'advertise']),
                    [
                        'enabled' => false,
                        'interfaces' => ['lan'],
                        'exempt_sources' => [],
                        'exempt_destinations' => [],
                    ],
                );
            } catch (ValidationException $exception) {
                $threw = $exception->messageKey() === 'bypass_discovery_tls_required'
                    && str_contains($exception->messageArguments()[0], 'SSL/TLS service is off');
            }

            sinkholeTestAssertSame(true, $threw, 'Advertise must fail with a clear TLS-service reason.');
            sinkholeTestAssertSame(
                [],
                config_get_path('installedpackages/sinkhole/bypass', []),
                'Failed validation must not persist the Bypass setting.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Discovery advertise accepts pfSense wrapped Resolver certificates' => static function (): void {
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;
        global $sinkholeStubRealInterfaces;

        $root = sinkholeTestTemporaryDirectory();

        try {
            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset([
                'unbound' => [
                    'enable' => 'on',
                    'enablessl' => 'on',
                    'tlsport' => '853',
                    'sslcertref' => 'invented-resolver-certificate',
                ],
                'cert' => [[
                    'refid' => 'invented-resolver-certificate',
                    'crt' => base64_encode(sinkholeBypassTestCertificate()),
                ]],
                'installedpackages' => ['sinkhole' => []],
            ]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $sinkholeStubInterfaceAddresses = ['lan' => ['ipv4' => '192.0.2.1']];
            $sinkholeStubRealInterfaces = ['lan' => 'igc0'];
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            $tls = $adapter->dnsResolverTlsStatus();

            sinkholeTestAssertSame(true, $tls['service_enabled'], 'The Resolver TLS switch must be detected.');
            sinkholeTestAssertSame(true, $tls['enabled'], 'The wrapped certificate must be usable for DDR.');
            sinkholeTestAssertSame('resolver.example.test', $tls['hostname'], 'DDR must use the certificate DNS SAN.');
            sinkholeTestAssertSame(853, $tls['port'], 'DDR must advertise the standard DNS-over-TLS port.');

            $adapter->saveBypassConfiguration(
                sinkholeBypassTestStorage([], ['discovery' => 'advertise']),
                [
                    'enabled' => false,
                    'interfaces' => ['lan'],
                    'exempt_sources' => [],
                    'exempt_destinations' => [],
                ],
            );

            sinkholeTestAssertSame(
                'advertise',
                config_get_path('installedpackages/sinkhole/bypass/discovery'),
                'A usable wrapped certificate must pass DDR save validation.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Bypass anchor listing suppresses stderr and accepts an absent child' => static function (): void {
        global $sinkholeStubCommands;
        global $sinkholeStubExecOutputs;
        global $sinkholeStubExecStatuses;

        $root = sinkholeTestTemporaryDirectory();

        try {
            $paths = sinkholeBypassTestPaths($root);
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            $rulesCommand = "/sbin/pfctl -a 'sinkhole/bypass' -sr 2>/dev/null";
            $tablesCommand = "/sbin/pfctl -a 'sinkhole/bypass' -sT 2>/dev/null";
            $parentAnchorsCommand = "/sbin/pfctl -a 'sinkhole' -sA 2>/dev/null";

            sinkholeStubReset([]);
            file_put_contents($paths->bypassAnchorFile, 'invented stale anchor');
            file_put_contents($paths->bypassAnchorDigestFile, 'invented stale digest');
            $sinkholeStubExecOutputs[$rulesCommand] = ['pfctl: Anchor does not exist.'];
            $sinkholeStubExecOutputs[$tablesCommand] = ['pfctl: Anchor does not exist.'];
            $sinkholeStubExecStatuses[$rulesCommand] = 1;
            $sinkholeStubExecStatuses[$tablesCommand] = 1;
            $sinkholeStubExecStatuses[$parentAnchorsCommand] = 0;

            $adapter->flushBypassAnchor();

            sinkholeTestAssertSame(
                [$rulesCommand, $tablesCommand, $parentAnchorsCommand],
                $sinkholeStubCommands,
                'An absent Bypass child must be inspected without issuing a flush.',
            );
            sinkholeTestAssertSame(false, file_exists($paths->bypassAnchorFile), 'An absent anchor must remove stale text.');
            sinkholeTestAssertSame(false, file_exists($paths->bypassAnchorDigestFile), 'An absent anchor must remove its digest.');
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'A ruleless Bypass anchor stays absent and current without repeated loads' => static function (): void {
        global $sinkholeStubBypassAnchorLoaded;
        global $sinkholeStubCommands;
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;
        global $sinkholeStubRealInterfaces;

        $root = sinkholeTestTemporaryDirectory();

        try {
            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset(['installedpackages' => ['sinkhole' => [
                'redirect' => ['interfaces' => ['item' => ['lan']]],
                'bypass' => sinkholeBypassTestStorage(
                    [],
                    ['block_encrypted_dns' => 'on'],
                ),
            ]]]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $sinkholeStubInterfaceAddresses = ['lan' => []];
            $sinkholeStubRealInterfaces = ['lan' => 'igc0'];
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );

            sinkholeTestAssertSame(
                'flushed',
                $adapter->applyBypassAnchor(),
                'An interface without an address must leave no Bypass anchor.',
            );
            sinkholeTestAssertSame(
                false,
                $sinkholeStubBypassAnchorLoaded,
                'No Bypass rules must be loaded.',
            );
            sinkholeTestAssertSame(
                false,
                file_exists($paths->bypassAnchorFile),
                'A ruleless Bypass configuration must write no anchor.',
            );
            sinkholeTestAssertSame(
                false,
                file_exists($paths->bypassAnchorDigestFile),
                'A ruleless Bypass configuration must retain no anchor digest.',
            );
            $status = $adapter->bypassAnchorStatus();
            sinkholeTestAssertSame(
                false,
                $status['loaded'],
                'An absent Bypass anchor must not report as loaded.',
            );
            sinkholeTestAssertSame(
                false,
                $status['anchor_loaded'],
                'The ruleless Bypass anchor must stay absent.',
            );
            sinkholeTestAssertSame(
                false,
                $status['out_of_date'],
                'An intentionally absent Bypass anchor must be current.',
            );
            sinkholeTestAssertSame(
                0,
                $status['rule_count'],
                'An absent Bypass anchor must report zero block rules.',
            );

            $sinkholeStubCommands = [];
            sinkholeTestAssertSame(
                'matching',
                $adapter->reconcileBypassAnchor(),
                'The first minute reconciliation must keep the absent anchor current.',
            );
            sinkholeTestAssertSame(
                'matching',
                $adapter->reconcileBypassAnchor(),
                'Repeated minute reconciliation must keep the absent anchor current.',
            );
            sinkholeTestAssertSame(
                false,
                str_contains(implode("\n", $sinkholeStubCommands), " -f '"),
                'Repeated reconciliation must issue no Bypass anchor load.',
            );
            sinkholeTestAssertSame(
                false,
                str_contains(implode("\n", $sinkholeStubCommands), ' -F all'),
                'Repeated reconciliation must issue no Bypass anchor flush.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'IP and Bypass anchors coexist and disabling Bypass leaves IP loaded' => static function (): void {
        global $sinkholeStubBypassAnchorLoaded;
        global $sinkholeStubCommands;
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;
        global $sinkholeStubIpAnchorLoaded;
        global $sinkholeStubRealInterfaces;

        $root = sinkholeTestTemporaryDirectory();

        try {
            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset(['installedpackages' => ['sinkhole' => [
                'redirect' => ['interfaces' => ['item' => ['lan']]],
                'bypass' => sinkholeBypassTestStorage([], ['block_tls_quic' => 'on']),
                'ip' => [
                    'enabled' => 'on',
                    'interfaces' => ['item' => ['lan']],
                    'directions' => ['item' => ['outbound']],
                    'lists' => ['item' => []],
                    'countries' => ['item' => []],
                    'account_id' => '',
                    'license_key' => '',
                    'allowlist' => ['item' => []],
                ],
            ]]]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $sinkholeStubInterfaceAddresses = ['lan' => ['ipv4' => '192.0.2.1']];
            $sinkholeStubRealInterfaces = ['lan' => 'igc0'];
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            $adapter->applyIpAnchor();
            $adapter->applyBypassAnchor();
            pfsensePackageSinkholeAdapter($adapter);

            sinkholeTestAssertSame(true, $sinkholeStubIpAnchorLoaded, 'The IP anchor must be loaded.');
            sinkholeTestAssertSame(true, $sinkholeStubBypassAnchorLoaded, 'The Bypass anchor must be loaded.');
            sinkholeTestAssertSame(
                "anchor \"sinkhole/ip\"\nanchor \"sinkhole/bypass\"\n",
                pfsensePackageSinkholeFilterRules('pfearly'),
                'A filter reload must register both independent early anchors.',
            );
            $sinkholeStubIpAnchorLoaded = false;
            $sinkholeStubBypassAnchorLoaded = false;
            $sinkholeStubCommands = [];

            sinkholeTestAssertSame(
                'reloaded',
                $adapter->reconcileIpAnchor(),
                'The IP anchor must reload after a filter reload removes its rules.',
            );
            sinkholeTestAssertSame(
                'reloaded',
                $adapter->reconcileBypassAnchor(),
                'The Bypass anchor must reload after a filter reload removes its rules.',
            );
            sinkholeTestAssertSame(true, $sinkholeStubIpAnchorLoaded, 'The IP anchor must be restored.');
            sinkholeTestAssertSame(true, $sinkholeStubBypassAnchorLoaded, 'The Bypass anchor must be restored.');
            sinkholeTestAssertContains(
                "/sbin/pfctl -a 'sinkhole/ip' -f '",
                implode("\n", $sinkholeStubCommands),
                'Filter-reload recovery must load the IP anchor from its fixed file.',
            );
            sinkholeTestAssertContains(
                "/sbin/pfctl -a 'sinkhole/bypass' -f '",
                implode("\n", $sinkholeStubCommands),
                'Filter-reload recovery must load the Bypass anchor from its fixed file.',
            );
            config_set_path('installedpackages/sinkhole/bypass/block_tls_quic', '');
            $sinkholeStubCommands = [];
            $adapter->applyBypassAnchor();

            sinkholeTestAssertSame(true, $sinkholeStubIpAnchorLoaded, 'Disabling Bypass must not disturb IP blocking.');
            sinkholeTestAssertSame(false, $sinkholeStubBypassAnchorLoaded, 'Disabling Bypass must flush its own anchor.');
            sinkholeTestAssertSame(
                false,
                str_contains(implode("\n", $sinkholeStubCommands), "sinkhole/ip' -F all"),
                'The Bypass flush must issue no IP-anchor command.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'A Bypass reference exception leaves the IP anchor reference intact' => static function (): void {
        global $sinkholeBypassTestCertificateLookupFailure;
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;
        global $sinkholeStubLogs;

        $root = sinkholeTestTemporaryDirectory();

        try {
            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset([
                'unbound' => [
                    'enable' => 'on',
                    'enablessl' => 'on',
                    'tlsport' => '853',
                    'sslcertref' => 'invented-certificate',
                ],
                'installedpackages' => ['sinkhole' => [
                    'redirect' => ['interfaces' => ['item' => ['lan']]],
                    'bypass' => sinkholeBypassTestStorage([], ['block_tls_quic' => 'on']),
                    'ip' => [
                        'enabled' => 'on',
                        'interfaces' => ['item' => ['lan']],
                        'directions' => ['item' => ['outbound']],
                        'lists' => ['item' => []],
                        'countries' => ['item' => []],
                        'account_id' => '',
                        'license_key' => '',
                        'allowlist' => ['item' => []],
                    ],
                ]],
            ]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $sinkholeStubInterfaceAddresses = ['lan' => ['ipv4' => '192.0.2.1']];
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            pfsensePackageSinkholeAdapter($adapter);
            $sinkholeBypassTestCertificateLookupFailure = true;

            sinkholeTestAssertSame(
                "anchor \"sinkhole/ip\"\n",
                pfsensePackageSinkholeFilterRules('pfearly'),
                'A Bypass exception must not remove the independent IP reference.',
            );
            sinkholeTestAssertContains(
                'Bypass blocking rules were omitted: Invented Bypass certificate lookup failure.',
                implode("\n", $sinkholeStubLogs),
                'The isolated Bypass reference failure must be logged.',
            );
        } finally {
            $sinkholeBypassTestCertificateLookupFailure = false;
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'removal flushes Bypass runtime and cache while Keep Settings controls configuration' => static function (): void {
        global $sinkholeStubBypassAnchorLoaded;
        global $sinkholeStubCommands;

        $root = sinkholeTestTemporaryDirectory();
        $identifier = str_repeat('c', 32);

        try {
            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset(['installedpackages' => ['sinkhole' => [
                'keep_settings' => 'on',
                'bypass' => sinkholeBypassTestStorage(),
            ]]]);
            mkdir($paths->bypassListDirectory, 0700, true);
            file_put_contents($paths->bypassListFile($identifier), "D\tS\tcache.example.test\n");

            foreach ([
                $paths->bypassTableIpv4File,
                $paths->bypassTableIpv6File,
                $paths->bypassAnchorFile,
                $paths->bypassAnchorDigestFile,
            ] as $path) {
                file_put_contents($path, 'invented');
            }

            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            $sinkholeStubBypassAnchorLoaded = true;
            $adapter->clearBypassRuntimeData();

            sinkholeTestAssertContains(
                "/sbin/pfctl -a 'sinkhole/bypass' -F all",
                implode("\n", $sinkholeStubCommands),
                'Removal must flush the complete Bypass anchor.',
            );
            sinkholeTestAssertSame(false, is_dir($paths->bypassListDirectory), 'Removal must delete cached Bypass Lists.');
            sinkholeTestAssertSame(false, file_exists($paths->bypassAnchorFile), 'Removal must delete anchor text.');
            sinkholeTestAssertTrue(
                is_array(config_get_path('installedpackages/sinkhole/bypass', null)),
                'Keep Settings must retain the saved Bypass configuration.',
            );
            $adapter->removePersistentData();
            sinkholeTestAssertSame(
                null,
                config_get_path('installedpackages/sinkhole', null),
                'Keep Settings off must remove the package configuration.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'An IP cleanup failure does not skip Bypass removal cleanup' => static function (): void {
        global $sinkholeStubLogs;

        $root = sinkholeTestTemporaryDirectory();

        try {
            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset(['installedpackages' => ['sinkhole' => [
                'keep_settings' => 'on',
            ]]]);
            mkdir($paths->ipTableIpv4File, 0700, true);
            file_put_contents($paths->bypassTableIpv4File, "198.51.100.0/24\n");
            file_put_contents($paths->bypassAnchorFile, "# invented Bypass anchor\n");
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            pfsensePackageSinkholeAdapter($adapter);

            pfsensePackageSinkholeRemove(0);

            sinkholeTestAssertSame(
                false,
                file_exists($paths->bypassTableIpv4File)
                    || file_exists($paths->bypassAnchorFile),
                'Bypass cleanup must run after an independent IP cleanup failure.',
            );
            sinkholeTestAssertContains(
                'IP removal cleanup failed:',
                implode("\n", $sinkholeStubLogs),
                'The independent IP cleanup failure must still be logged.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Bypass block exemptions nest the blocks without passes for aliases and literals' => static function (): void {
        $interfaces = [[
            'interface' => 'lan',
            'real_interface' => 'igc0',
            'ipv4' => true,
            'ipv6' => true,
        ]];
        $configuration = [
            'block_tls_quic' => true,
            'block_encrypted_dns' => true,
            'exempt_sources' => ['IP4_CENTRALSTATION', '10.0.0.5'],
            'exempt_destinations' => ['9.9.9.9'],
            'invalid_exemptions' => [],
        ];
        $rules = BypassRuleConfiguration::anchorText(
            $interfaces,
            $configuration,
            '/var/db/sinkhole-bypass-v4.txt',
            '/var/db/sinkhole-bypass-v6.txt',
        );
        $expected = <<<'RULES'
# Sinkhole bypass protection
table <sinkhole_bypass_v4> persist file "/var/db/sinkhole-bypass-v4.txt"
table <sinkhole_bypass_v6> persist file "/var/db/sinkhole-bypass-v6.txt"
table <sinkhole_bypass_exempt_src> { 10.0.0.5 }
table <sinkhole_bypass_exempt_dst> { 9.9.9.9 }
anchor "ports" in from ! <sinkhole_bypass_exempt_src> to ! <sinkhole_bypass_exempt_dst> {
    anchor "aliases_1" in from ! <IP4_CENTRALSTATION> {
        block return in quick on igc0 inet proto { tcp udp } from any to ! (self) port 853
        block return in quick on igc0 inet6 proto { tcp udp } from any to ! (self) port 853
    }
}
anchor "providers_inet" in inet from ! <sinkhole_bypass_exempt_src> to <sinkhole_bypass_v4> {
    anchor "aliases_1" in from ! <IP4_CENTRALSTATION> {
        block return in quick on igc0 inet all
    }
}
anchor "providers_inet6" in inet6 from ! <sinkhole_bypass_exempt_src> to <sinkhole_bypass_v6> {
    anchor "aliases_1" in from ! <IP4_CENTRALSTATION> {
        block return in quick on igc0 inet6 all
    }
}
RULES;

        sinkholeTestAssertSame($expected . PHP_EOL, $rules, 'Mixed exemptions must nest every block exactly.');
        sinkholeTestAssertSame(
            0,
            preg_match('/^\s*pass\b/m', $rules),
            'Block exemptions must never pass firewall traffic.',
        );
        sinkholeTestAssertSame(
            0,
            preg_match('/^\s*anchor .*\bquick\b/m', $rules),
            'Exemption anchors must not be quick, which would end evaluation for unmatched traffic.',
        );

        $aliasRules = BypassRuleConfiguration::anchorText(
            $interfaces,
            [
                'block_tls_quic' => true,
                'block_tor' => true,
                'exempt_sources' => ['NAS_HOSTS', 'CAMERAS'],
                'exempt_destinations' => ['DNS_SERVERS'],
                'invalid_exemptions' => [],
            ],
            '/v4',
            '/v6',
        );
        $expectedAliasRules = <<<'RULES'
# Sinkhole bypass protection
table <sinkhole_bypass_v4> persist file "/v4"
table <sinkhole_bypass_v6> persist file "/v6"
anchor "ports" in from ! <NAS_HOSTS> to ! <DNS_SERVERS> {
    anchor "aliases_1" in from ! <CAMERAS> {
        block return in quick on igc0 inet proto { tcp udp } from any to ! (self) port 853
        block return in quick on igc0 inet6 proto { tcp udp } from any to ! (self) port 853
    }
}
anchor "providers_inet" in inet from any to <sinkhole_bypass_v4> {
    anchor "aliases_1" in from ! <NAS_HOSTS> to ! <DNS_SERVERS> {
        anchor "aliases_2" in from ! <CAMERAS> {
            block return in quick on igc0 inet all
        }
    }
}
anchor "providers_inet6" in inet6 from any to <sinkhole_bypass_v6> {
    anchor "aliases_1" in from ! <NAS_HOSTS> to ! <DNS_SERVERS> {
        anchor "aliases_2" in from ! <CAMERAS> {
            block return in quick on igc0 inet6 all
        }
    }
}
RULES;

        sinkholeTestAssertSame(
            $expectedAliasRules . PHP_EOL,
            $aliasRules,
            'Alias-only exemptions must reference pfSense alias tables one pair per level.',
        );
        sinkholeTestAssertSame(
            false,
            str_contains($aliasRules, 'sinkhole_bypass_exempt_'),
            'Alias-only exemptions must not declare literal tables.',
        );

        $literalRules = BypassRuleConfiguration::anchorText(
            [[
                'interface' => 'lan',
                'real_interface' => 'igc0',
                'ipv4' => true,
                'ipv6' => true,
            ]],
            [
                'block_vpn_ports' => true,
                'block_vpn' => true,
                'exempt_sources' => ['192.0.2.10', '2001:db8:5::/64', '198.51.100.9/24'],
                'exempt_destinations' => ['2606:4700:4700::1111'],
                'invalid_exemptions' => [],
            ],
            '/v4',
            '/v6',
        );
        $expectedLiteralRules = <<<'RULES'
# Sinkhole bypass protection
table <sinkhole_bypass_v4> persist file "/v4"
table <sinkhole_bypass_v6> persist file "/v6"
table <sinkhole_bypass_exempt_src> { 192.0.2.10 2001:db8:5::/64 198.51.100.0/24 }
table <sinkhole_bypass_exempt_dst> { 2606:4700:4700::1111 }
anchor "ports" in from ! <sinkhole_bypass_exempt_src> to ! <sinkhole_bypass_exempt_dst> {
    block return in quick on igc0 inet proto { tcp udp } from any to ! (self) port 1194
    block return in quick on igc0 inet proto udp from any to ! (self) port { 500 4500 51820 }
    block return in quick on igc0 inet proto esp from any to ! (self)
    block return in quick on igc0 inet6 proto { tcp udp } from any to ! (self) port 1194
    block return in quick on igc0 inet6 proto udp from any to ! (self) port { 500 4500 51820 }
    block return in quick on igc0 inet6 proto esp from any to ! (self)
}
anchor "providers_inet" in inet from ! <sinkhole_bypass_exempt_src> to <sinkhole_bypass_v4> {
    block return in quick on igc0 inet all
}
anchor "providers_inet6" in inet6 from ! <sinkhole_bypass_exempt_src> to <sinkhole_bypass_v6> {
    block return in quick on igc0 inet6 all
}
RULES;

        sinkholeTestAssertSame(
            $expectedLiteralRules . PHP_EOL,
            $literalRules,
            'Literal exemptions of both families must share one masked table per direction.',
        );

        $destinationRules = BypassRuleConfiguration::anchorText(
            [[
                'interface' => 'lan',
                'real_interface' => 'igc0',
                'ipv4' => true,
                'ipv6' => false,
            ]],
            [
                'block_tls_quic' => true,
                'block_encrypted_dns' => true,
                'exempt_sources' => [],
                'exempt_destinations' => ['1.1.1.1'],
                'invalid_exemptions' => [],
            ],
            '/v4',
            '/v6',
        );
        $expectedDestinationRules = <<<'RULES'
# Sinkhole bypass protection
table <sinkhole_bypass_v4> persist file "/v4"
table <sinkhole_bypass_v6> persist file "/v6"
table <sinkhole_bypass_exempt_dst> { 1.1.1.1 }
anchor "ports" in to ! <sinkhole_bypass_exempt_dst> {
    block return in quick on igc0 inet proto { tcp udp } from any to ! (self) port 853
}
block return in quick on igc0 inet from any to <sinkhole_bypass_v4>
RULES;

        sinkholeTestAssertSame(
            $expectedDestinationRules . PHP_EOL,
            $destinationRules,
            'Literal destinations alone must leave provider rules flat because the tables subtract them.',
        );

        $flatConfiguration = [
            'block_tls_quic' => true,
            'block_encrypted_dns' => true,
        ];
        $flatRules = BypassRuleConfiguration::anchorText($interfaces, $flatConfiguration, '/v4', '/v6');

        sinkholeTestAssertSame(
            $flatRules,
            BypassRuleConfiguration::anchorText(
                $interfaces,
                array_replace($flatConfiguration, [
                    'exempt_sources' => [],
                    'exempt_destinations' => [],
                    'invalid_exemptions' => [],
                ]),
                '/v4',
                '/v6',
            ),
            'Empty exemptions must render the unchanged flat rules.',
        );
        sinkholeTestAssertSame(
            $flatRules,
            BypassRuleConfiguration::anchorText(
                $interfaces,
                array_replace($configuration, [
                    'invalid_exemptions' => [[
                        'field' => 'block_exemptions',
                        'field_key' => 'block_exemptions',
                        'value' => 'GONE',
                        'reason' => 'invented',
                        'reason_key' => 'exempt_source_value_invalid',
                        'reason_arguments' => [],
                    ]],
                ]),
                '/v4',
                '/v6',
            ),
            'Any invalid saved exemption must keep every block without exemptions.',
        );
        sinkholeTestAssertSame(
            ['literals' => ['10.0.0.5'], 'aliases' => ['IP4_CENTRALSTATION']],
            BypassRuleConfiguration::splitExemptions([
                'IP4_CENTRALSTATION',
                '10.0.0.5',
                'bad name',
                '123',
                '{ any }',
            ]),
            'Only literal networks and pf-safe alias names may reach rule text.',
        );
    },
    'Bypass block exemptions partition invalid values without disabling the blocks' => static function (): void {
        $aliases = [
            'IP4_CENTRALSTATION' => 'host',
            'Office_Net' => 'network',
        ];
        $storage = sinkholeBypassTestStorage([], [
            'block_tls_quic' => 'on',
            'exempt_sources' => ['item' => ['IP4_CENTRALSTATION', ' 10.0.0.5 ', '10.0.0.5']],
            'exempt_destinations' => ['item' => ['2606:4700:4700:0:0:0:0:1111']],
        ]);
        $valid = BypassConfiguration::partition($storage, ['lan'], $aliases);

        sinkholeTestAssertSame(
            ['IP4_CENTRALSTATION', '10.0.0.5'],
            $valid['exempt_sources'],
            'Exempt sources must be normalized and deduplicated with the redirect rules.',
        );
        sinkholeTestAssertSame(
            ['2606:4700:4700::1111'],
            $valid['exempt_destinations'],
            'A single saved exempt destination must be accepted and canonicalized.',
        );
        sinkholeTestAssertSame(
            ['IP4_CENTRALSTATION', ' 10.0.0.5 ', '10.0.0.5'],
            $valid['stored_exempt_sources'],
            'The stored exempt sources must keep their original text for repair.',
        );
        sinkholeTestAssertSame([], $valid['invalid_exemptions'], 'Valid exemptions must report no repair.');

        $invalid = BypassConfiguration::partition(
            array_replace($storage, [
                'exempt_destinations' => ['item' => ['Renamed_Alias', 'ports_alias!']],
            ]),
            ['lan'],
            $aliases,
        );

        sinkholeTestAssertSame([], $invalid['invalid_values'], 'Invalid exemptions must not pause the blocks.');
        sinkholeTestAssertSame(true, $invalid['firewall_enabled'], 'Invalid exemptions must keep the firewall blocks on.');
        sinkholeTestAssertSame(2, count($invalid['invalid_exemptions']), 'Every invalid exemption must be listed for repair.');
        sinkholeTestAssertSame(
            'block_exemptions',
            $invalid['invalid_exemptions'][0]['field_key'],
            'Invalid block exemptions must name their own field.',
        );
        sinkholeTestAssertSame(
            'exempt_destination_value_invalid',
            $invalid['invalid_exemptions'][0]['reason_key'],
            'A missing alias must reuse the redirect validation reason.',
        );
        sinkholeTestAssertSame(
            ['sources' => [], 'destinations' => []],
            BypassConfiguration::effectiveExemptions($invalid),
            'Any invalid exemption must drop every exemption.',
        );

        $aliasLimit = BypassConfiguration::MAXIMUM_EXEMPTION_ALIASES + 1;
        $manyAliases = [];

        for ($aliasIndex = 0; $aliasIndex < $aliasLimit; $aliasIndex++) {
            $manyAliases['Alias_' . $aliasIndex] = 'host';
        }

        $limited = BypassConfiguration::partition(
            array_replace($storage, [
                'exempt_sources' => ['item' => array_keys($manyAliases)],
            ]),
            ['lan'],
            $manyAliases,
        );

        sinkholeTestAssertSame(
            'bypass_exemption_aliases_limit',
            $limited['invalid_exemptions'][0]['reason_key'] ?? '',
            'Too many aliases must be refused before the anchors nest too deep.',
        );

        $rejected = '';

        try {
            BypassConfiguration::normalizeExemptionSubmission(
                "10.0.0.5\n\nIP4_CENTRALSTATION",
                'not-an-address',
                $aliases,
            );
        } catch (ValidationException $exception) {
            $rejected = $exception->messageKey();
        }

        sinkholeTestAssertSame(
            'exempt_destination_value_invalid',
            $rejected,
            'A submitted invalid exempt destination must be refused.',
        );
        sinkholeTestAssertSame(
            [
                'exempt_sources' => ['10.0.0.5', 'IP4_CENTRALSTATION'],
                'exempt_destinations' => ['9.9.9.9'],
            ],
            BypassConfiguration::normalizeExemptionSubmission(
                "10.0.0.5\r\n\r\nIP4_CENTRALSTATION",
                '9.9.9.9',
                $aliases,
            ),
            'A valid submission must skip blank lines and keep order.',
        );
    },
    'Bypass block exemptions save round trip subtract tables and fail closed' => static function (): void {
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;
        global $sinkholeStubLogs;
        global $sinkholeStubRealInterfaces;

        $root = sinkholeTestTemporaryDirectory();
        $identifier = str_repeat('f', 32);
        $list = [
            'id' => $identifier,
            'descr' => 'Invented exemption provider list',
            'url' => 'https://example.test/exemption-provider.txt',
            'kind' => BypassConfiguration::KIND_ENCRYPTED_DNS,
            'enabled' => 'on',
        ];
        $redirect = [
            'enabled' => false,
            'interfaces' => ['lan'],
            'exempt_sources' => [],
            'exempt_destinations' => [],
        ];

        try {
            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset([
                'aliases' => [
                    'alias' => [
                        [
                            'name' => 'IP4_CENTRALSTATION',
                            'type' => 'host',
                            'address' => '192.0.2.40',
                        ],
                    ],
                ],
            ]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $sinkholeStubInterfaceAddresses = ['lan' => ['ipv4' => '192.0.2.1']];
            $sinkholeStubRealInterfaces = ['lan' => 'igc0'];
            mkdir($paths->bypassListDirectory, 0700, true);
            file_put_contents(
                $paths->bypassListFile($identifier),
                "I\t198.51.100.0/24\n",
            );
            file_put_contents(
                $paths->bypassMetadataFile($identifier),
                json_encode(['url' => $list['url']]) . PHP_EOL,
            );
            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );

            $storage = pfsensePackageSinkholeBypassStorage(
                BypassConfiguration::partition([], ['lan']),
                [$identifier => BypassConfiguration::normalizeListRow(
                    $identifier,
                    $list['descr'],
                    $list['url'],
                    true,
                    BypassConfiguration::KIND_ENCRYPTED_DNS,
                )],
                [],
                [
                    'block_tls_quic' => true,
                    'block_encrypted_dns' => true,
                    'exempt_sources' => ['IP4_CENTRALSTATION', '10.0.0.5'],
                    'exempt_destinations' => ['198.51.100.7'],
                ],
            );
            $adapter->saveBypassConfiguration($storage, $redirect);

            $stored = $adapter->getBypassConfiguration();
            sinkholeTestAssertSame(
                ['IP4_CENTRALSTATION', '10.0.0.5'],
                $stored['exempt_sources'],
                'Exempt sources must survive the XML round trip.',
            );
            sinkholeTestAssertSame(
                ['198.51.100.7'],
                $stored['exempt_destinations'],
                'A single exempt destination must survive the XML round trip.',
            );

            $ipv4Table = (string) file_get_contents($paths->bypassTableIpv4File);
            sinkholeTestAssertSame(
                false,
                str_contains($ipv4Table, '198.51.100.0/24') || str_contains($ipv4Table, '198.51.100.7/32'),
                'A literal exempt destination must be subtracted from the provider table.',
            );
            sinkholeTestAssertContains('198.51.100.6/32', $ipv4Table, 'The rest of the provider network must stay blocked.');
            sinkholeTestAssertContains('198.51.100.128/25', $ipv4Table, 'The rest of the provider network must stay blocked.');

            $anchorText = (string) file_get_contents($paths->bypassAnchorFile);
            sinkholeTestAssertSame(
                1,
                preg_match(
                    '/^anchor "ctx_[a-f0-9]+_ipv4_providers" in inet from <(sh_bc_[a-f0-9]+_4)> '
                    . 'to <sh_bd_[a-f0-9]+_4> \{\n'
                    . '    anchor "aliases_1" in from ! <IP4_CENTRALSTATION> \{\n'
                    . '        block return in quick all\n/m',
                    $anchorText,
                    $providerMatch,
                ),
                'The loaded anchor must apply the saved alias source exemption to provider blocks.',
            );
            sinkholeTestAssertSame(
                1,
                preg_match(
                    '/^table <(sh_be_[a-f0-9]+_x)> \{ 198\.51\.100\.7 \}$/m',
                    $anchorText,
                    $destinationMatch,
                ),
                'The loaded anchor must keep the saved literal exempt destination.',
            );
            sinkholeTestAssertSame(
                1,
                preg_match(
                    '/^anchor "ctx_[a-f0-9]+_ipv4_ports" in inet from <'
                    . preg_quote($providerMatch[1], '/')
                    . '> to ! <'
                    . preg_quote($destinationMatch[1], '/')
                    . '> \{\n    anchor "aliases_1" in from ! <IP4_CENTRALSTATION> \{$/m',
                    $anchorText,
                ),
                'The loaded anchor must apply both saved exemptions to port blocks.',
            );
            sinkholeTestAssertSame(
                false,
                str_contains($anchorText, '10.0.0.5'),
                'A literal exempt source must never become a blocked client address.',
            );
            sinkholeTestAssertSame(
                2,
                $adapter->bypassAnchorStatus()['rule_count'],
                'Status must count nested block rules.',
            );

            $refused = '';

            try {
                $adapter->saveBypassConfiguration(
                    array_replace($storage, [
                        'exempt_sources' => ['item' => ['Missing_Alias']],
                    ]),
                    $redirect,
                );
            } catch (ValidationException $exception) {
                $refused = $exception->messageKey();
            }

            sinkholeTestAssertSame(
                'exempt_source_value_invalid',
                $refused,
                'Saving an unknown alias must be refused.',
            );

            config_set_path('aliases', []);
            $paused = $adapter->getBypassConfiguration();
            sinkholeTestAssertSame([], $paused['invalid_values'], 'A removed alias must not pause the blocks.');
            sinkholeTestAssertSame(1, count($paused['invalid_exemptions']), 'A removed alias must need repair.');
            sinkholeTestAssertSame(
                false,
                str_contains($adapter->bypassAnchorText(), 'anchor '),
                'A removed alias must render the flat blocks with no exemption.',
            );

            $sinkholeStubLogs = [];
            $adapter->applyBypassAnchor();
            $adapter->applyBypassAnchor();
            $ignoredLogs = array_values(array_filter(
                $sinkholeStubLogs,
                static fn (string $log): bool => str_contains($log, 'saved block exemption is invalid'),
            ));
            sinkholeTestAssertSame(1, count($ignoredLogs), 'Ignored exemptions must be logged once.');
            sinkholeTestAssertSame(
                false,
                str_contains((string) file_get_contents($paths->bypassAnchorFile), 'anchor '),
                'The loaded anchor must keep every block without exemptions.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'DNS ports only mode blocks encrypted DNS provider addresses only on DNS ports' => static function (): void {
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;
        global $sinkholeStubRealInterfaces;

        $root = sinkholeTestTemporaryDirectory();
        $dnsIdentifier = str_repeat('c', 32);
        $torIdentifier = str_repeat('e', 32);
        $lists = [
            $dnsIdentifier => [
                'descr' => 'Invented encrypted DNS list',
                'url' => 'https://example.test/encrypted-dns.txt',
                'kind' => BypassConfiguration::KIND_ENCRYPTED_DNS,
                'network' => '198.51.100.0/24',
            ],
            $torIdentifier => [
                'descr' => 'Invented Tor list',
                'url' => 'https://example.test/tor.txt',
                'kind' => BypassConfiguration::KIND_TOR,
                'network' => '203.0.113.0/24',
            ],
        ];
        $redirect = [
            'enabled' => false,
            'interfaces' => ['lan'],
            'exempt_sources' => [],
            'exempt_destinations' => [],
        ];

        try {
            $paths = sinkholeBypassTestPaths($root);
            sinkholeStubReset([
                'aliases' => [
                    'alias' => [
                        [
                            'name' => 'IP4_CENTRALSTATION',
                            'type' => 'host',
                            'address' => '192.0.2.40',
                        ],
                    ],
                ],
            ]);
            $sinkholeStubInterfaces = ['lan' => 'LAN'];
            $sinkholeStubInterfaceAddresses = ['lan' => ['ipv4' => '192.0.2.1']];
            $sinkholeStubRealInterfaces = ['lan' => 'igc0'];
            mkdir($paths->bypassListDirectory, 0700, true);
            $listRows = [];

            foreach ($lists as $identifier => $list) {
                file_put_contents(
                    $paths->bypassListFile($identifier),
                    "I\t" . $list['network'] . "\n",
                );
                file_put_contents(
                    $paths->bypassMetadataFile($identifier),
                    json_encode(['url' => $list['url']]) . PHP_EOL,
                );
                $listRows[$identifier] = BypassConfiguration::normalizeListRow(
                    $identifier,
                    $list['descr'],
                    $list['url'],
                    true,
                    $list['kind'],
                );
            }

            $adapter = new PfSenseAdapter(
                $paths,
                new StateStore($paths->stateFile, $paths->statusFile),
            );
            $storage = pfsensePackageSinkholeBypassStorage(
                BypassConfiguration::partition([], ['lan']),
                $listRows,
                [],
                [
                    'block_encrypted_dns' => true,
                    'encrypted_dns_addresses' => BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_DNS_PORTS,
                    'block_tor' => true,
                ],
            );
            $adapter->saveBypassConfiguration($storage, $redirect);
            $rules = $adapter->bypassAnchorText();
            $clientTable = BypassRuleConfiguration::contextTableName('global', 'ipv4');
            $dnsTable = BypassRuleConfiguration::contextTableName(
                'global',
                'ipv4',
                'encrypted_dns_destinations',
            );
            $torTable = BypassRuleConfiguration::contextTableName(
                'global',
                'ipv4',
                'destinations',
            );

            sinkholeTestAssertContains(
                'table <' . $dnsTable . '> { 198.51.100.0/24 }',
                $rules,
                'Encrypted DNS provider addresses must load into their own table.',
            );
            sinkholeTestAssertContains(
                'table <' . $torTable . '> { 203.0.113.0/24 }',
                $rules,
                'Tor relay addresses must stay out of the encrypted DNS table.',
            );
            sinkholeTestAssertContains(
                'block return in quick inet proto { tcp udp } from <' . $clientTable . '> to <'
                    . $dnsTable . '> port { 53 443 853 }' . PHP_EOL,
                $rules,
                'Encrypted DNS providers must be blocked only on TCP and UDP 53, 443 and 853.',
            );
            sinkholeTestAssertContains(
                'block return in quick inet from <' . $clientTable . '> to <' . $torTable . '>' . PHP_EOL,
                $rules,
                'Tor relays must stay blocked on every port and protocol.',
            );
            sinkholeTestAssertSame(
                0,
                preg_match('/to <' . preg_quote($dnsTable, '/') . '>(?! port \{ 53 443 853 \})/', $rules),
                'No rule may block the encrypted DNS table on other ports.',
            );

            $adapter->saveBypassConfiguration(
                array_replace($storage, [
                    'exempt_sources' => ['item' => ['IP4_CENTRALSTATION']],
                ]),
                $redirect,
            );
            $aliasRules = $adapter->bypassAnchorText();

            sinkholeTestAssertSame(
                1,
                preg_match(
                    '/^anchor "ctx_[a-f0-9]+_ipv4_encrypted_dns" in inet from <'
                    . preg_quote($clientTable, '/')
                    . '> to <'
                    . preg_quote($dnsTable, '/')
                    . '> \{\n'
                    . '    anchor "aliases_1" in from ! <IP4_CENTRALSTATION> \{\n'
                    . '        block return in quick proto \{ tcp udp \} from any to any port \{ 53 443 853 \}\n'
                    . '    \}\n'
                    . '\}$/m',
                    $aliasRules,
                ),
                'Exemption nesting must keep the encrypted DNS port limit.',
            );
            sinkholeTestAssertSame(
                1,
                preg_match(
                    '/^anchor "ctx_[a-f0-9]+_ipv4_providers" in inet from <'
                    . preg_quote($clientTable, '/')
                    . '> to <'
                    . preg_quote($torTable, '/')
                    . '> \{\n'
                    . '    anchor "aliases_1" in from ! <IP4_CENTRALSTATION> \{\n'
                    . '        block return in quick all\n'
                    . '    \}\n'
                    . '\}$/m',
                    $aliasRules,
                ),
                'Exemption nesting must keep Tor relays blocked on every port.',
            );
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Encrypted DNS address blocking defaults to Strict and accepts only its three modes' => static function (): void {
        $strict = BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_STRICT;
        $dnsPorts = BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_DNS_PORTS;
        $nameOnly = BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_NAME_ONLY;
        $networkContext = 'network:' . str_repeat('a', 32);

        sinkholeTestAssertSame(
            ['strict', 'dns_ports', 'name_only'],
            [$strict, $dnsPorts, $nameOnly],
            'The stored mode values must stay stable for config.xml.',
        );
        sinkholeTestAssertSame(
            [$strict, $dnsPorts, $nameOnly],
            BypassConfiguration::ENCRYPTED_DNS_ADDRESS_MODES,
            'Only the three modes may be accepted.',
        );
        sinkholeTestAssertSame(
            $strict,
            BypassConfiguration::partition([], ['lan'])['encrypted_dns_addresses'],
            'A fresh install must use Strict.',
        );

        $upgraded = BypassConfiguration::partition(['block_encrypted_dns' => 'on'], ['lan']);
        sinkholeTestAssertSame($strict, $upgraded['encrypted_dns_addresses'], 'An upgrade with no saved mode must use Strict.');
        sinkholeTestAssertSame([], $upgraded['invalid_values'], 'A missing mode is not a repair problem.');
        sinkholeTestAssertSame(true, $upgraded['firewall_enabled'], 'Strict must enable firewall rules.');
        sinkholeTestAssertSame(true, $upgraded['dns_enabled'], 'Strict must enable DNS rules.');

        $dnsPortsPartitioned = BypassConfiguration::partition(
            ['block_encrypted_dns' => 'on', 'encrypted_dns_addresses' => $dnsPorts],
            ['lan'],
        );
        sinkholeTestAssertSame(true, $dnsPortsPartitioned['firewall_enabled'], 'DNS ports only must enable firewall rules.');
        sinkholeTestAssertSame(true, $dnsPortsPartitioned['dns_enabled'], 'DNS ports only must enable DNS rules.');

        $nameOnlyPartitioned = BypassConfiguration::partition(
            ['block_encrypted_dns' => 'on', 'encrypted_dns_addresses' => $nameOnly],
            ['lan'],
        );
        sinkholeTestAssertSame(false, $nameOnlyPartitioned['firewall_enabled'], 'Name only with Providers alone must not enable firewall rules.');
        sinkholeTestAssertSame(true, $nameOnlyPartitioned['dns_enabled'], 'Name only with Providers alone must keep DNS rules enabled.');
        sinkholeTestAssertSame(true, $nameOnlyPartitioned['enabled'], 'Name only with Providers alone must remain enabled.');

        foreach (['bogus', 'STRICT', '', 1, ['name_only'], null] as $invalidMode) {
            $partitioned = BypassConfiguration::partition(
                ['block_encrypted_dns' => 'on', 'encrypted_dns_addresses' => $invalidMode],
                ['lan'],
            );
            sinkholeTestAssertSame($strict, $partitioned['encrypted_dns_addresses'], 'An invalid saved mode must fall back to Strict.');
            sinkholeTestAssertSame([], $partitioned['invalid_values'], 'An invalid saved mode must not turn the protections off.');
            sinkholeTestAssertSame(true, $partitioned['firewall_enabled'], 'Providers must stay on with an invalid saved mode.');
            sinkholeTestAssertSame(
                $strict,
                BypassConfiguration::encryptedDnsAddressMode($invalidMode),
                'The shared whitelist must map every invalid value to Strict.',
            );
        }

        foreach ([$networkContext, 'global'] as $context) {
            sinkholeTestAssertSame(
                true,
                in_array('encrypted_dns_addresses', BypassConfiguration::fieldsForContext($context), true),
                'Every context must expose the mode: ' . $context,
            );
        }

        sinkholeStubReset(['installedpackages' => ['sinkhole' => [
            'redirect' => ['interfaces' => ['item' => ['lan']]],
            'bypass' => sinkholeBypassTestStorage(),
        ]]]);

        foreach ([$strict, $dnsPorts, $nameOnly] as $mode) {
            $submission = BypassConfiguration::submitContext(
                'global',
                ['block_encrypted_dns' => 'yes', 'encrypted_dns_addresses' => $mode, 'bypass_interfaces' => ['lan']],
                ['lan' => 'LAN'],
            );
            sinkholeTestAssertSame([], $submission['errors'], 'A valid mode must save without errors: ' . $mode);
            BypassConfiguration::storeContext('global', $submission['settings']);
            sinkholeTestAssertSame(
                $mode,
                config_get_path(BypassConfiguration::SECTION_PATH . '/encrypted_dns_addresses'),
                'Global must store the mode in config.xml: ' . $mode,
            );
            sinkholeTestAssertSame(
                $mode,
                BypassConfiguration::forContext(config_get_path(BypassConfiguration::SECTION_PATH, []), [], 'global')['encrypted_dns_addresses'],
                'Global must reload the stored mode: ' . $mode,
            );
            sinkholeTestAssertSame(
                $mode,
                pfsensePackageSinkholeBypassStorage(
                    BypassConfiguration::partition([], ['lan']),
                    [],
                    [],
                    $submission['settings'],
                )['encrypted_dns_addresses'],
                'The Global save path must keep the mode: ' . $mode,
            );

            $contextSubmission = BypassConfiguration::submitContext(
                $networkContext,
                ['enabled' => 'yes', 'block_encrypted_dns' => 'yes', 'encrypted_dns_addresses' => $mode],
                [],
                [],
                [],
            );
            sinkholeTestAssertSame([], $contextSubmission['errors'], 'A valid network mode must save: ' . $mode);
            BypassConfiguration::storeContext($networkContext, $contextSubmission['settings']);
            $rows = config_get_path(BypassConfiguration::CONTEXTS_PATH, []);
            sinkholeTestAssertSame($mode, $rows[0]['encrypted_dns_addresses'], 'A network row must store its own mode: ' . $mode);
            sinkholeTestAssertSame(
                $mode,
                BypassConfiguration::forContext(config_get_path(BypassConfiguration::SECTION_PATH, []), $rows, $networkContext)['encrypted_dns_addresses'],
                'A network row must reload its own mode: ' . $mode,
            );
        }

        foreach (['bogus', ['name_only'], "name_only\n"] as $tamperedMode) {
            $tampered = BypassConfiguration::submitContext(
                'global',
                ['block_encrypted_dns' => 'yes', 'encrypted_dns_addresses' => $tamperedMode, 'bypass_interfaces' => ['lan']],
                ['lan' => 'LAN'],
            );
            sinkholeTestAssertSame($strict, $tampered['settings']['encrypted_dns_addresses'], 'A tampered submission must save Strict.');
            sinkholeTestAssertSame(
                $strict,
                pfsensePackageSinkholeBypassStorage(
                    BypassConfiguration::partition([], ['lan']),
                    [],
                    [],
                    ['encrypted_dns_addresses' => $tamperedMode],
                )['encrypted_dns_addresses'],
                'The Global save path must write only a whitelisted mode.',
            );
        }

        $omitted = BypassConfiguration::submitContext(
            'global',
            ['block_encrypted_dns' => 'yes', 'bypass_interfaces' => ['lan']],
            ['lan' => 'LAN'],
        );
        sinkholeTestAssertSame($strict, $omitted['settings']['encrypted_dns_addresses'], 'A submission without the field must save Strict.');

        $legacyRow = [
            'context' => $networkContext,
            'enabled' => 'on',
            'block_encrypted_dns' => 'on',
            'lists' => ['item' => []],
        ];
        sinkholeTestAssertSame(
            $strict,
            BypassConfiguration::forContext(config_get_path(BypassConfiguration::SECTION_PATH, []), [$legacyRow], $networkContext)['encrypted_dns_addresses'],
            'A network row saved before the setting existed must use Strict.',
        );
    },
    'Encrypted DNS address blocking modes shape the firewall rules' => static function (): void {
        $root = sinkholeTestTemporaryDirectory();
        $clientTable = BypassRuleConfiguration::contextTableName('global', 'ipv4');
        $allPortsTable = BypassRuleConfiguration::contextTableName('global', 'ipv4', 'destinations');
        $dnsPortsTable = BypassRuleConfiguration::contextTableName('global', 'ipv4', 'encrypted_dns_destinations');
        $allPortsRule = 'block return in quick inet from <' . $clientTable . '> to <' . $allPortsTable . '>' . PHP_EOL;
        $dnsPortsRule = 'block return in quick inet proto { tcp udp } from <' . $clientTable . '> to <'
            . $dnsPortsTable . '> port { 53 443 853 }' . PHP_EOL;
        $exemptions = [
            'exempt_sources' => ['item' => ['IP4_CENTRALSTATION']],
            'exempt_destinations' => ['item' => ['198.51.100.7', 'example_site']],
        ];

        $countedTable = static function () use ($root): string {
            $paths = sinkholeBypassTestPaths($root);
            $adapter = new PfSenseAdapter($paths, new StateStore($paths->stateFile, $paths->statusFile));
            $adapter->refreshBypassTables($adapter->getBypassConfiguration());

            return (string) file_get_contents($paths->bypassTableIpv4File);
        };

        try {
            $strictRules = sinkholeBypassTestEncryptedDnsRules($root, [
                'encrypted_dns_addresses' => BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_STRICT,
            ]);

            sinkholeTestAssertContains(
                'table <' . $allPortsTable . '> { 198.51.100.0/24 203.0.113.0/24 }',
                $strictRules,
                'Strict must load encrypted DNS addresses beside Tor relays, as before the setting existed.',
            );
            sinkholeTestAssertContains($allPortsRule, $strictRules, 'Strict must block encrypted DNS addresses on every port and protocol.');
            sinkholeTestAssertContains('198.51.100.0/24', $countedTable(), 'Strict must count encrypted DNS addresses as loaded.');
            sinkholeTestAssertSame(false, str_contains($strictRules, '<' . $dnsPortsTable . '>'), 'Strict must not use the DNS-ports table.');
            sinkholeTestAssertSame(false, str_contains($strictRules, 'port { 53 443 853 }'), 'Strict must not limit addresses to DNS ports.');
            sinkholeTestAssertSame(
                $strictRules,
                sinkholeBypassTestEncryptedDnsRules($root),
                'A Global section with no saved mode must load exactly the Strict rules.',
            );
            sinkholeTestAssertSame(
                $strictRules,
                sinkholeBypassTestEncryptedDnsRules($root, ['encrypted_dns_addresses' => 'every_port']),
                'An invalid saved mode must load exactly the Strict rules.',
            );

            $dnsPortsRules = sinkholeBypassTestEncryptedDnsRules($root, [
                'encrypted_dns_addresses' => BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_DNS_PORTS,
            ]);
            sinkholeTestAssertContains('table <' . $dnsPortsTable . '> { 198.51.100.0/24 }', $dnsPortsRules, 'DNS ports only must load its own table.');
            sinkholeTestAssertContains('table <' . $allPortsTable . '> { 203.0.113.0/24 }', $dnsPortsRules, 'Tor must stay in the every-port table.');
            sinkholeTestAssertContains($dnsPortsRule, $dnsPortsRules, 'DNS ports only must block TCP and UDP 53, 443, and 853.');
            sinkholeTestAssertContains($allPortsRule, $dnsPortsRules, 'Tor must stay blocked on every port in DNS ports only.');
            sinkholeTestAssertContains('198.51.100.0/24', $countedTable(), 'DNS ports only must count encrypted DNS addresses as loaded.');

            $nameOnlyRules = sinkholeBypassTestEncryptedDnsRules($root, [
                'encrypted_dns_addresses' => BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_NAME_ONLY,
            ]);
            sinkholeTestAssertSame(false, str_contains($nameOnlyRules, '198.51.100.'), 'Name only must load no encrypted DNS address into any table.');
            sinkholeTestAssertSame(false, str_contains($nameOnlyRules, '<' . $dnsPortsTable . '>'), 'Name only must not use the DNS-ports table.');
            sinkholeTestAssertContains('table <' . $allPortsTable . '> { 203.0.113.0/24 }', $nameOnlyRules, 'Tor must stay loaded in Name only.');
            sinkholeTestAssertContains($allPortsRule, $nameOnlyRules, 'Tor must stay blocked on every port in Name only.');

            $nameOnlyCount = $countedTable();
            sinkholeTestAssertSame(false, str_contains($nameOnlyCount, '198.51.100.'), 'Name only must not count encrypted DNS addresses as loaded.');
            sinkholeTestAssertContains('203.0.113.0/24', $nameOnlyCount, 'Tor addresses must still be counted in Name only.');
            sinkholeTestAssertSame(
                '',
                sinkholeBypassTestEncryptedDnsRules($root, [
                    'block_tor' => '',
                    'encrypted_dns_addresses' => BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_NAME_ONLY,
                ]),
                'Name only with Providers alone must load no firewall rule.',
            );
            $nameOnlyPaths = sinkholeBypassTestPaths($root);
            $nameOnlyAdapter = new PfSenseAdapter($nameOnlyPaths, new StateStore($nameOnlyPaths->stateFile, $nameOnlyPaths->statusFile));
            sinkholeTestAssertSame(
                '',
                $nameOnlyAdapter->bypassRuleText(),
                'Name only with Providers alone must not register a pfearly anchor hook.',
            );

            $vpnListId = str_repeat('f', 32);
            file_put_contents($nameOnlyPaths->bypassListFile($vpnListId), "I\t198.18.0.0/24\n");
            file_put_contents(
                $nameOnlyPaths->bypassMetadataFile($vpnListId),
                json_encode(['url' => 'https://example.test/vpn.txt']) . PHP_EOL,
            );
            $vpnListRow = [
                'id' => $vpnListId,
                'descr' => 'Invented VPN list',
                'url' => 'https://example.test/vpn.txt',
                'enabled' => 'on',
                'kind' => BypassConfiguration::KIND_VPN,
            ];
            $existingLists = config_get_path(BypassConfiguration::SECTION_PATH . '/lists/item', []);
            $existingLists[] = $vpnListRow;
            config_set_path(BypassConfiguration::SECTION_PATH . '/lists/item', $existingLists);
            config_set_path(BypassConfiguration::SECTION_PATH . '/block_vpn', 'on');
            config_set_path(BypassConfiguration::SECTION_PATH . '/block_tor', '');

            foreach ([
                BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_DNS_PORTS,
                BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_NAME_ONLY,
            ] as $mode) {
                config_set_path(BypassConfiguration::SECTION_PATH . '/encrypted_dns_addresses', $mode);

                $vpnRules = $nameOnlyAdapter->bypassAnchorText();
                sinkholeTestAssertContains(
                    'table <' . $allPortsTable . '> { 198.18.0.0/24 }',
                    $vpnRules,
                    'VPN addresses must stay in the every-port table in ' . $mode . '.',
                );
                sinkholeTestAssertContains(
                    $allPortsRule,
                    $vpnRules,
                    'VPN addresses must stay blocked on every port in ' . $mode . '.',
                );
            }

            foreach ([
                BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_STRICT,
                BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_DNS_PORTS,
                BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_NAME_ONLY,
            ] as $mode) {
                $rules = sinkholeBypassTestEncryptedDnsRules($root, array_replace($exemptions, [
                    'encrypted_dns_addresses' => $mode,
                ]));

                sinkholeTestAssertSame(
                    0,
                    preg_match('/(?:\{ | )198\.51\.100\.(?:7(?:\/32)?|0\/24)(?: |$)/m', $rules),
                    'A literal exempt destination must be subtracted in ' . $mode . '.',
                );
                $aliasLevel = '    anchor "aliases_1" in from ! <IP4_CENTRALSTATION> to ! <example_site> \\{\\n';
                sinkholeTestAssertSame(
                    1,
                    preg_match(
                        '/^anchor "ctx_[a-f0-9]+_ipv4_providers" in inet from <' . preg_quote($clientTable, '/')
                        . '> to <' . preg_quote($allPortsTable, '/') . '> \\{\\n'
                        . $aliasLevel
                        . '        block return in quick all\\n/m',
                        $rules,
                    ),
                    'Every-port blocks must keep both alias exemptions in ' . $mode . '.',
                );
                sinkholeTestAssertSame(
                    ($mode === BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_DNS_PORTS) ? 1 : 0,
                    preg_match(
                        '/^anchor "ctx_[a-f0-9]+_ipv4_encrypted_dns" in inet from <' . preg_quote($clientTable, '/')
                        . '> to <' . preg_quote($dnsPortsTable, '/') . '> \\{\\n'
                        . $aliasLevel
                        . '        block return in quick proto \\{ tcp udp \\} from any to any port \\{ 53 443 853 \\}\\n/m',
                        $rules,
                    ),
                    'Only DNS ports only may add the DNS-port chain, with both alias exemptions, in ' . $mode . '.',
                );
                sinkholeTestAssertContains('block return in quick all' . PHP_EOL, $rules, 'Every-port blocks must remain in ' . $mode . '.');

                if ($mode === BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_NAME_ONLY) {
                    sinkholeTestAssertSame(false, str_contains($rules, '198.51.100.'), 'Name only must stay address-free with exemptions.');
                } else {
                    sinkholeTestAssertContains('198.51.100.128/25', $rules, 'The rest of the provider network must stay blocked in ' . $mode . '.');
                }

                sinkholeTestAssertSame(
                    $mode === BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_DNS_PORTS,
                    str_contains($rules, 'block return in quick proto { tcp udp } from any to any port { 53 443 853 }'),
                    'Only DNS ports only may nest a DNS-port block in ' . $mode . '.',
                );
            }
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Network and device contexts keep their own encrypted DNS address mode' => static function (): void {
        global $sinkholeStubInterfaceAddresses;
        global $sinkholeStubInterfaces;
        global $sinkholeStubRealInterfaces;

        $root = sinkholeTestTemporaryDirectory();
        $listIdentifier = str_repeat('c', 32);
        $networkIdentifier = str_repeat('a', 32);
        $deviceIdentifier = str_repeat('d', 32);
        $networkContext = 'network:' . $networkIdentifier;
        $deviceContext = 'device:' . $deviceIdentifier;
        $url = 'https://example.test/encrypted-dns.txt';

        try {
            $paths = sinkholeBypassTestPaths($root);
            mkdir($paths->bypassListDirectory, 0700, true);
            file_put_contents($paths->bypassListFile($listIdentifier), "I\t198.51.100.0/24\n");
            file_put_contents($paths->bypassMetadataFile($listIdentifier), json_encode(['url' => $url]) . PHP_EOL);
            mkdir(dirname($paths->runtimeClientMapFile), 0700, true);
            file_put_contents($paths->runtimeClientMapFile, json_encode([
                'schema_version' => 2,
                'networks' => [[
                    'id' => $networkIdentifier,
                    'cidrs' => ['192.0.2.0/24'],
                ]],
                'interfaces' => [[
                    'name' => 'lan',
                    'cidrs' => ['192.0.2.0/24'],
                ]],
                'devices' => ['192.0.2.10' => $deviceIdentifier],
            ], JSON_THROW_ON_ERROR));

            foreach ([
                BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_DNS_PORTS,
                BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_NAME_ONLY,
            ] as $networkMode) {
                sinkholeStubReset(['installedpackages' => ['sinkhole' => [
                    'redirect' => ['interfaces' => ['item' => ['lan']]],
                    'bypass' => sinkholeBypassTestStorage([[
                        'id' => $listIdentifier,
                        'descr' => 'Invented encrypted DNS list',
                        'url' => $url,
                        'enabled' => 'on',
                        'kind' => BypassConfiguration::KIND_ENCRYPTED_DNS,
                    ]], ['block_encrypted_dns' => 'on']),
                    'networks' => ['item' => [[
                        'id' => $networkIdentifier,
                        'interface' => 'lan',
                        'lists' => ['item' => []],
                        'allowed_domains' => ['item' => []],
                        'enabled' => 'on',
                    ]]],
                    'devices' => ['item' => [[
                        'id' => $deviceIdentifier,
                        'descr' => 'Invented device',
                        'identifiers' => ['item' => [[
                            'type' => 'ip',
                            'value' => '192.0.2.10',
                            'interface' => '',
                        ]]],
                        'lists' => ['item' => []],
                        'allowed_domains' => ['item' => []],
                        'enabled' => 'on',
                    ]]],
                    'bypass_contexts' => ['item' => [
                        [
                            'context' => $networkContext,
                            'enabled' => 'on',
                            'block_encrypted_dns' => 'on',
                            'encrypted_dns_addresses' => $networkMode,
                            'lists' => ['item' => [$listIdentifier]],
                        ],
                        [
                            // Saved before the setting existed, so it must behave as Strict.
                            'context' => $deviceContext,
                            'enabled' => 'on',
                            'block_encrypted_dns' => 'on',
                            'lists' => ['item' => [$listIdentifier]],
                        ],
                    ]],
                ]]]);
                $sinkholeStubInterfaces = ['lan' => 'LAN'];
                $sinkholeStubInterfaceAddresses = ['lan' => ['ipv4' => '192.0.2.1', 'ipv4_prefix' => 24]];
                $sinkholeStubRealInterfaces = ['lan' => 'igc0'];
                $rules = (new PfSenseAdapter(
                    $paths,
                    new StateStore($paths->stateFile, $paths->statusFile),
                ))->bypassAnchorText();
                $networkClients = BypassRuleConfiguration::contextTableName($networkContext, 'ipv4');
                $networkAllPorts = BypassRuleConfiguration::contextTableName($networkContext, 'ipv4', 'destinations');
                $networkDnsPorts = BypassRuleConfiguration::contextTableName($networkContext, 'ipv4', 'encrypted_dns_destinations');
                $deviceClients = BypassRuleConfiguration::contextTableName($deviceContext, 'ipv4');
                $deviceAllPorts = BypassRuleConfiguration::contextTableName($deviceContext, 'ipv4', 'destinations');

                sinkholeTestAssertContains(
                    'block return in quick inet from <' . $deviceClients . '> to <' . $deviceAllPorts . '>' . PHP_EOL,
                    $rules,
                    'A device row with no saved mode must block on every port beside a ' . $networkMode . ' network.',
                );
                sinkholeTestAssertSame(
                    false,
                    str_contains($rules, '<' . $networkAllPorts . '>'),
                    'A ' . $networkMode . ' network must not block encrypted DNS addresses on every port.',
                );
                sinkholeTestAssertSame(
                    $networkMode === BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_DNS_PORTS,
                    str_contains(
                        $rules,
                        'block return in quick inet proto { tcp udp } from <' . $networkClients . '> to <'
                            . $networkDnsPorts . '> port { 53 443 853 }' . PHP_EOL,
                    ),
                    'Only a DNS ports only network may block on the DNS ports.',
                );
                sinkholeTestAssertSame(
                    $networkMode === BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_DNS_PORTS,
                    str_contains($rules, 'table <' . $networkDnsPorts . '> { 198.51.100.0/24 }'),
                    'Only a DNS ports only network may load its own encrypted DNS table.',
                );
            }
        } finally {
            sinkholeTestRemoveTemporaryDirectory($root);
        }
    },
    'Counted Bypass addresses skip encrypted DNS lists used only by Name only contexts' => static function (): void {
        $identifier = str_repeat('c', 32);
        $context = static fn (string $mode): array => [
            'enabled' => true,
            'invalid_values' => [],
            'block_encrypted_dns' => true,
            'block_tor' => true,
            'encrypted_dns_addresses' => $mode,
            'selected_lists' => [$identifier],
        ];
        $configuration = static fn (string $globalMode, string $networkMode): array => array_replace(
            $context($globalMode),
            [
                'global_enabled' => true,
                'contexts' => ['network:' . str_repeat('a', 32) => $context($networkMode)],
            ],
        );
        $strict = BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_STRICT;
        $nameOnly = BypassConfiguration::ENCRYPTED_DNS_ADDRESSES_NAME_ONLY;
        $dnsKind = BypassConfiguration::KIND_ENCRYPTED_DNS;

        sinkholeTestAssertSame(
            true,
            BypassConfiguration::sourceAddressesUsedAnywhere($configuration($nameOnly, $strict), $identifier, $dnsKind),
            'A Strict network must count addresses even when Global is Name only.',
        );
        sinkholeTestAssertSame(
            true,
            BypassConfiguration::sourceAddressesUsedAnywhere($configuration($strict, $nameOnly), $identifier, $dnsKind),
            'A Strict Global must count addresses even when a network is Name only.',
        );
        sinkholeTestAssertSame(
            false,
            BypassConfiguration::sourceAddressesUsedAnywhere($configuration($nameOnly, $nameOnly), $identifier, $dnsKind),
            'Addresses must not be counted when every context is Name only.',
        );
        sinkholeTestAssertSame(
            true,
            BypassConfiguration::sourceUsedAnywhere($configuration($nameOnly, $nameOnly), $identifier, $dnsKind),
            'Name only must keep the list in use for DNS name blocking.',
        );
        sinkholeTestAssertSame(
            true,
            BypassConfiguration::sourceAddressesUsedAnywhere(
                $configuration($nameOnly, $nameOnly),
                $identifier,
                BypassConfiguration::KIND_TOR,
            ),
            'Name only must not affect Tor lists.',
        );
    },
    'Bypass pages classes privileges and translations are packaged' => static function (): void {
        $workspace = dirname(__DIR__);
        $plist = (string) file_get_contents($workspace . '/port/pkg-plist');
        $makefile = (string) file_get_contents($workspace . '/port/Makefile.template');
        $privileges = (string) file_get_contents(
            $workspace . '/port/files/usr/local/pkg/priv/sinkhole.priv.inc',
        );
        $catalogs = require($workspace . '/port/files/usr/local/pkg/sinkhole/Translations.php');

        foreach ([
            'pkg/sinkhole/BypassConfiguration.php',
            'pkg/sinkhole/BypassListStore.php',
            'pkg/sinkhole/BypassParser.php',
            'pkg/sinkhole/BypassRuleConfiguration.php',
            'pkg/sinkhole/BypassUpdater.php',
            'pkg/sinkhole/UnboundCustomOptions.php',
            'www/sinkhole-bypass.php',
            'www/sinkhole-bypass_edit.php',
        ] as $path) {
            sinkholeTestAssertContains($path, $plist, 'The package manifest must install ' . $path);
        }

        sinkholeTestAssertSame(false, str_contains($plist, 'sinkhole-redirect.php'), 'The old Redirect page must not be installed.');
        sinkholeTestAssertContains('/www/sinkhole-bypass.php', $makefile, 'The Bypass page must be staged.');
        sinkholeTestAssertContains('page-firewall-sinkhole-bypass-edit', $privileges, 'The editor needs its own privilege.');

        foreach ([
            'bypass',
            'bypass_interfaces_help',
            'bypass_discovery_help',
            'bypass_discovery_tls_required',
            'bypass_warning',
            'discovery_zone',
            'missing',
            'present',
            'revision_saved_bypass',
        ] as $key) {
            sinkholeTestAssertTrue(isset($catalogs['en_US'][$key]), 'The English Bypass catalog key must exist: ' . $key);
        }

        foreach ($catalogs as $locale => $catalog) {
            foreach ([
                'encrypted_dns_addresses',
                'encrypted_dns_addresses_help',
                'encrypted_dns_addresses_strict',
                'encrypted_dns_addresses_dns_ports',
                'encrypted_dns_addresses_name_only',
                'bxpage_protection_mode',
            ] as $key) {
                sinkholeTestAssertTrue(
                    is_string($catalog[$key] ?? null) && $catalog[$key] !== '',
                    'Every catalog must translate the address blocking setting: ' . $locale . ' ' . $key,
                );
            }
        }

        sinkholeTestAssertContains(
            '%1$s',
            $catalogs['en_US']['bypass_discovery_help'],
            'Discovery help must retain the live DNS Resolver SSL/TLS service state.',
        );
        sinkholeTestAssertContains(
            "certificate also lists the firewall's address",
            $catalogs['en_US']['bypass_discovery_help'],
            'Discovery help must explain verified discovery certificate addressing.',
        );
        sinkholeTestAssertContains(
            'RFC 9462',
            $catalogs['en_US']['bypass_discovery_help'],
            'Discovery help must identify the verified discovery standard.',
        );
    },
]);

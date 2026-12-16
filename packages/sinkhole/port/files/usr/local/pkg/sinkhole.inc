<?php

declare(strict_types=1);

use PfSense\Sinkhole\Domain\AlertConfiguration;
use PfSense\Sinkhole\Domain\BypassConfiguration;
use PfSense\Sinkhole\Domain\ListConfiguration;
use PfSense\Sinkhole\Domain\IpConfiguration;
use PfSense\Sinkhole\Domain\SafeSearchConfiguration;
use PfSense\Sinkhole\Domain\ScopeConfiguration;
use PfSense\Sinkhole\Domain\ServiceConfiguration;
use PfSense\Sinkhole\Domain\Settings;
use PfSense\Sinkhole\Domain\ValidationException;
use PfSense\Sinkhole\Runtime\CatalogCache;
use PfSense\Sinkhole\Runtime\BypassListStore;
use PfSense\Sinkhole\Runtime\Compiler;
use PfSense\Sinkhole\Runtime\Context;
use PfSense\Sinkhole\Runtime\FileLock;
use PfSense\Sinkhole\Runtime\FileSystem;
use PfSense\Sinkhole\Runtime\GitHubReleaseSource;
use PfSense\Sinkhole\Runtime\PackagePaths;
use PfSense\Sinkhole\Runtime\PfSenseAdapter;
use PfSense\Sinkhole\Runtime\RestoreHeal;
use PfSense\Sinkhole\Runtime\RestoreHealReleaseNotVerifiableException;
use PfSense\Sinkhole\Runtime\SavedListStore;
use PfSense\Sinkhole\Runtime\ServiceRegistryCache;
use PfSense\Sinkhole\Runtime\StateStore;
use PfSense\Sinkhole\Runtime\Translator;
use PfSense\Sinkhole\Runtime\UpdateLog;
use PfSense\Sinkhole\Runtime\UpdateManager;

require_once('config.inc');
require_once('pfsense-utils.inc');
require_once('services.inc');
require_once('util.inc');
require_once(__DIR__ . '/sinkhole/Compiler.php');
require_once(__DIR__ . '/sinkhole/BypassConfiguration.php');
require_once(__DIR__ . '/sinkhole/BypassListStore.php');
require_once(__DIR__ . '/sinkhole/CatalogCache.php');
require_once(__DIR__ . '/sinkhole/Context.php');
require_once(__DIR__ . '/sinkhole/AlertConfiguration.php');
require_once(__DIR__ . '/sinkhole/FileLock.php');
require_once(__DIR__ . '/sinkhole/FileSystem.php');
require_once(__DIR__ . '/sinkhole/GitHubReleaseSource.php');
require_once(__DIR__ . '/sinkhole/ListConfiguration.php');
require_once(__DIR__ . '/sinkhole/IpConfiguration.php');
require_once(__DIR__ . '/sinkhole/RedirectConfiguration.php');
require_once(__DIR__ . '/sinkhole/RestoreHeal.php');
require_once(__DIR__ . '/sinkhole/SafeSearchConfiguration.php');
require_once(__DIR__ . '/sinkhole/ScopeConfiguration.php');
require_once(__DIR__ . '/sinkhole/ServiceConfiguration.php');
require_once(__DIR__ . '/sinkhole/ServiceRegistryCache.php');
require_once(__DIR__ . '/sinkhole/PackagePaths.php');
require_once(__DIR__ . '/sinkhole/PfSenseAdapter.php');
require_once(__DIR__ . '/sinkhole/SavedListStore.php');
require_once(__DIR__ . '/sinkhole/Settings.php');
require_once(__DIR__ . '/sinkhole/StateStore.php');
require_once(__DIR__ . '/sinkhole/Translator.php');
require_once(__DIR__ . '/sinkhole/UpdateLog.php');
require_once(__DIR__ . '/sinkhole/UpdateManager.php');
require_once(__DIR__ . '/sinkhole/ValidationException.php');

/**
 * pfSense Package Sinkhole - Translate.
 *
 * @param string $key - Stable package catalog key.
 * @param array<int, scalar|null> $arguments - Positional message arguments.
 *
 * @return string
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeTranslate(string $key, array $arguments = []): string
{
    return Translator::translate($key, $arguments);
}

/**
 * pfSense Package Sinkhole - Device Identifier Labels.
 *
 * Formats every normalized identifier compactly for tables, selectors, notices,
 * and summaries.
 *
 * @param array $device - Normalized device row.
 * @param array<string, string> $interfaces - Interface names and descriptions.
 *
 * @return list<string>
 *
 * @since 1.3.0
 */
function pfsensePackageSinkholeDeviceIdentifierLabels(
    array $device,
    array $interfaces,
): array {
    $typeLabels = [
        ScopeConfiguration::DEVICE_IP => pfsensePackageSinkholeTranslate('ip_address'),
        ScopeConfiguration::DEVICE_STATIC_MAPPING => pfsensePackageSinkholeTranslate('dhcp_static_mapping'),
        ScopeConfiguration::DEVICE_MAC => pfsensePackageSinkholeTranslate('mac_address'),
    ];
    $labels = [];

    foreach ($device['identifiers'] ?? [] as $identifier) {
        if (!is_array($identifier)) {
            continue;
        }

        $type = (string) ($identifier['type'] ?? '');
        $value = (string) ($identifier['value'] ?? '');

        if ($type === ScopeConfiguration::DEVICE_STATIC_MAPPING) {
            $interface = (string) ($identifier['interface'] ?? '');
            $value = ($interfaces[$interface] ?? $interface) . ' / ' . $value;
        }

        $labels[] = ($typeLabels[$type] ?? $type) . ': ' . $value;
    }

    return $labels;
}

/**
 * pfSense Package Sinkhole - Device Label.
 *
 * Adds compact identifier context to a device name wherever one device must be
 * distinguished from another.
 *
 * @param array $device - Normalized device row.
 * @param array<string, string> $interfaces - Interface names and descriptions.
 *
 * @return string
 *
 * @since 1.3.0
 */
function pfsensePackageSinkholeDeviceLabel(array $device, array $interfaces): string
{
    $name = (string) ($device['name'] ?? '');
    $identifiers = pfsensePackageSinkholeDeviceIdentifierLabels($device, $interfaces);

    return ($identifiers === []) ? $name : $name . ' — ' . implode(', ', $identifiers);
}

/**
 * pfSense Package Sinkhole - Translate Mapped Value.
 *
 * @param string $map - Translation mapping name.
 * @param string $value - Runtime value to map.
 * @param array<int, scalar|null> $arguments - Positional message arguments.
 * @param string|null $fallbackValue - Fixed mapped value used for unknown runtime values.
 *
 * @return string
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeTranslateMapped(
    string $map,
    string $value,
    array $arguments = [],
    ?string $fallbackValue = null,
): string {
    return Translator::translateMapped($map, $value, $arguments, $fallbackValue);
}

/**
 * pfSense Package Sinkhole - Throwable Message.
 *
 * Translates validation failures from their stable key. Unexpected runtime failures
 * retain their technical English detail inside a translated wrapper.
 *
 * @param Throwable $throwable - User-visible failure.
 *
 * @return string
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeThrowableMessage(Throwable $throwable): string
{
    if ($throwable instanceof ValidationException) {
        return pfsensePackageSinkholeTranslateMapped(
            'validation',
            $throwable->messageKey(),
            $throwable->messageArguments(),
        );
    }

    return pfsensePackageSinkholeTranslate('unexpected_error', [$throwable->getMessage()]);
}

/**
 * pfSense Package Sinkhole - Log Non-Fatal Restore Failure.
 *
 * Restore reconciliation must never interrupt package Sync, including when the
 * ordinary adapter logger is itself unavailable during an unusual boot state.
 *
 * @param string $message - English system-log message.
 *
 * @return void
 *
 * @since 1.2.3
 */
function pfsensePackageSinkholeLogNonFatalRestoreFailure(string $message): void
{
    try {
        pfsensePackageSinkholeAdapter()->log($message);
    } catch (Throwable) {
        try {
            if (function_exists('log_error')) {
                log_error('Sinkhole: ' . $message);
            }
        } catch (Throwable) {
            // Restore recovery failures must never escape package Sync.
        }
    }
}

/**
 * pfSense Package Sinkhole - Registered Package.
 *
 * The exact installed-package row supplies the names pfSense used when it filed
 * its repository-only package-reinstall notice after a configuration restore.
 *
 * @return array|null
 *
 * @since 1.2.3
 */
function pfsensePackageSinkholeRegisteredPackage(): ?array
{
    $packages = pfsensePackageSinkholeAdapter()->readConfigurationPath('installedpackages/package', []);

    if (!is_array($packages)) {
        return null;
    }

    foreach ($packages as $package) {
        if (!is_array($package)) {
            continue;
        }

        $name = $package['name'] ?? null;
        $internalName = $package['internal_name'] ?? null;
        $configurationFile = $package['configurationfile'] ?? null;

        if (
            $configurationFile === 'sinkhole.xml'
            || $name === 'Sinkhole'
            || $internalName === 'Sinkhole'
        ) {
            return $package;
        }
    }

    return null;
}

/**
 * pfSense Package Sinkhole - False Removal Notice Texts.
 *
 * Mirrors pkg-utils.inc with both possible package-name forms so matching stays
 * exact in every language supplied by pfSense's gettext catalog.
 *
 * @param array $package - Registered installed-package row.
 * @param string $productLabel - pfSense product label.
 * @param callable|null $translate - Optional gettext-compatible test boundary.
 *
 * @return list<string>
 *
 * @since 1.2.3
 */
function pfsensePackageSinkholeFalseRemovalNoticeTexts(
    array $package,
    string $productLabel,
    ?callable $translate = null,
): array {
    $name = $package['name'] ?? null;

    if (!is_string($name) || $name === '' || $productLabel === '') {
        return [];
    }

    $translate ??= static fn(string $message): string => pfsensePackageSinkholeAdapter()->translatePlatformText($message);
    $template = $translate(
        'Package %s does not exist in current %s version and it has been removed.',
    );

    if (!is_string($template) || $template === '') {
        return [];
    }

    $packageNames = [$name];
    $internalName = $package['internal_name'] ?? null;

    if (is_string($internalName) && $internalName !== '') {
        $packageNames[] = $name . ' (' . $internalName . ')';
    }

    return array_values(array_unique(array_map(
        static fn(string $packageName): string => sprintf(
            $template,
            $packageName,
            $productLabel,
        ),
        $packageNames,
    )));
}

/**
 * pfSense Package Sinkhole - Reconcile Restore Notice.
 *
 * Closes only pfSense's exact false removal notice and files one localized,
 * About-linked reassurance while the installed package code proves it remains.
 *
 * @param callable|null $translate - Optional gettext-compatible test boundary.
 * @param string|null $productLabel - Optional product-label test boundary.
 *
 * @return void
 *
 * @since 1.2.3
 */
function pfsensePackageSinkholeReconcileRestoreNotice(
    ?callable $translate = null,
    ?string $productLabel = null,
): void {
    try {
        $package = pfsensePackageSinkholeRegisteredPackage();

        if (!is_array($package)) {
            return;
        }

        $platformAdapter = pfsensePackageSinkholeAdapter();
        $missingNoticeFunction = $platformAdapter->requireNoticeApi(true);

        if ($missingNoticeFunction !== null) {
            throw new RuntimeException(
                'Required notice function is unavailable: ' . $missingNoticeFunction,
            );
        }

        if ($productLabel === null) {
            $productLabel = $platformAdapter->productLabel();

            if ($productLabel === null) {
                throw new RuntimeException('The pfSense product label is unavailable.');
            }
        }

        $falseNoticeTexts = pfsensePackageSinkholeFalseRemovalNoticeTexts(
            $package,
            $productLabel,
            $translate,
        );

        if (count($falseNoticeTexts) === 0) {
            return;
        }

        $storedFalseNoticeTexts = array_map(
            static fn(string $falseNoticeText): string => htmlentities($falseNoticeText),
            $falseNoticeTexts,
        );
        $notices = $platformAdapter->getNotices();

        if ($notices === false) {
            return;
        }

        if (!is_array($notices)) {
            throw new RuntimeException('pfSense returned an invalid notice collection.');
        }

        $falseNoticeQueueKeys = [];
        $storedRestoreNoticeId = htmlentities(UpdateManager::RESTORE_NOTICE_ID);
        $restoreNoticeExists = array_key_exists(
            UpdateManager::RESTORE_NOTICE_ID,
            $notices,
        );

        foreach ($notices as $noticeQueueKey => $notice) {
            if (!is_array($notice)) {
                continue;
            }

            if (($notice['id'] ?? null) === $storedRestoreNoticeId) {
                $restoreNoticeExists = true;
            }

            $noticeText = $notice['notice'] ?? null;

            if (
                is_string($noticeText)
                && in_array($noticeText, $storedFalseNoticeTexts, true)
            ) {
                $falseNoticeQueueKeys[] = (string) $noticeQueueKey;
            }
        }

        if (count($falseNoticeQueueKeys) === 0) {
            return;
        }

        foreach ($falseNoticeQueueKeys as $falseNoticeQueueKey) {
            $platformAdapter->closeNotice($falseNoticeQueueKey);
        }

        if ($restoreNoticeExists) {
            return;
        }

        $platformAdapter->fileNotice(
            UpdateManager::RESTORE_NOTICE_ID,
            pfsensePackageSinkholeTranslate('configuration_restore_reassurance'),
            'Sinkhole',
            UpdateManager::ABOUT_PAGE,
            1,
            true,
        );
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeLogNonFatalRestoreFailure(
            'Unable to reconcile the configuration-restore notice: '
            . $throwable->getMessage(),
        );
    }
}

/**
 * pfSense Package Sinkhole - Close Package Notices.
 *
 * pfSense keys notices by timestamp and closes only one matching entry per call.
 * Removal therefore closes every package notice by its queue key.
 *
 * @return void
 *
 * @since 1.2.3
 */
function pfsensePackageSinkholeClosePackageNotices(): void
{
    $platformAdapter = pfsensePackageSinkholeAdapter();

    if ($platformAdapter->requireNoticeApi(false) !== null) {
        return;
    }

    $notices = $platformAdapter->getNotices();

    if (!is_array($notices)) {
        return;
    }

    $storedNoticeIds = array_map(
        static fn(string $noticeId): string => htmlentities($noticeId),
        [
            UpdateManager::NOTICE_ID,
            UpdateManager::RESTORE_NOTICE_ID,
        ],
    );

    foreach ($notices as $noticeQueueKey => $notice) {
        if (
            !is_array($notice)
            || !in_array($notice['id'] ?? null, $storedNoticeIds, true)
        ) {
            continue;
        }

        $platformAdapter->closeNotice((string) $noticeQueueKey);
    }
}

/**
 * pfSense Package Sinkhole - Invalid Reason.
 *
 * @param array $invalidValue - Invalid saved row or value.
 *
 * @return string
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeInvalidReason(array $invalidValue): string
{
    $key = $invalidValue['reason_key'] ?? null;
    $arguments = $invalidValue['reason_arguments'] ?? [];

    if (is_string($key) && is_array($arguments)) {
        return pfsensePackageSinkholeTranslateMapped(
            'validation',
            $key,
            array_values($arguments),
        );
    }

    return is_string($invalidValue['reason'] ?? null)
        ? $invalidValue['reason']
        : pfsensePackageSinkholeTranslate('unknown');
}

/**
 * pfSense Package Sinkhole - Localize Package GUI.
 *
 * Translates the generic package editor's parsed XML before it builds the General
 * form. pfSense-owned wording stays in pfSense's gettext domain.
 *
 * @param array $package - Parsed package GUI definition.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeLocalizePackageGui(array &$package): void
{
    $package['title'] = pfsensePackageSinkholeAdapter()->translatePlatformText('Firewall') . '/Sinkhole';
    $package['aftersaveredirect'] = sprintf(
        '/pkg_edit.php?xml=sinkhole.xml&id=0&savemsg=%s',
        rawurlencode(pfsensePackageSinkholeTranslate('settings_saved_applying')),
    );
    $sourceValues = [
        'General',
        'Clients',
        'Lists',
        'Blocking',
        'Services',
        'SafeSearch',
        'Alerts',
        'Bypass',
        'IP',
        'Status',
        'About',
        'Resolver',
        'Rebind Exceptions',
        'Domains allowed to answer with private addresses despite DNS rebinding protection, one per line, such as plex.direct.',
        'Expired Answer Lifetime',
        'Seconds an expired cached answer may still be served. 0 means no limit; empty keeps the DNS Resolver default.',
        'Expired Answer Wait',
        'Milliseconds to wait for a fresh answer before serving an expired one. 0 answers from cache right away; empty keeps the DNS Resolver default.',
        'Enable',
        'Enable scheduled list updates and DNS Resolver integration.',
        'Update Frequency',
        'Hourly',
        'Every 6 hours',
        'Daily',
        'Weekly',
        'Choose how often enabled block lists update.',
        'Keep Settings',
        'Keep lists and settings when the package is removed.',
        'Package Updates',
        'Update Checks',
        'Monthly',
        'Never',
        'Check GitHub for new Sinkhole releases on a stable randomized schedule.',
        'Remote Notifications',
        'Also send each new-version notice through configured pfSense remote notification services.',
    ];

    if (isset($package['tabs']['tab']) && is_array($package['tabs']['tab'])) {
        foreach ($package['tabs']['tab'] as &$tab) {
            if (
                is_array($tab)
                && is_string($tab['text'] ?? null)
                && in_array($tab['text'], $sourceValues, true)
            ) {
                $tab['text'] = pfsensePackageSinkholeTranslateMapped(
                    'package_gui',
                    $tab['text'],
                );
            }
        }
        unset($tab);
    }

    if (!isset($package['fields']['field']) || !is_array($package['fields']['field'])) {
        return;
    }

    foreach ($package['fields']['field'] as &$field) {
        if (!is_array($field)) {
            continue;
        }

        foreach (['name', 'fielddescr', 'description'] as $property) {
            if (
                is_string($field[$property] ?? null)
                && in_array($field[$property], $sourceValues, true)
            ) {
                $field[$property] = pfsensePackageSinkholeTranslateMapped(
                    'package_gui',
                    $field[$property],
                );
            }
        }

        if (($field['fieldname'] ?? null) === 'serve_expired_client_timeout') {
            if (pfsensePackageSinkholeAdapter()->configurationPathEnabled('unbound', 'dnsrecordcache')) {
                $field['description'] .= ' ' . pfsensePackageSinkholeTranslate('serve_expired_pfsense_on');
            } else {
                $field['description'] .= ' ' . pfsensePackageSinkholeTranslate('serve_expired_pfsense_off');
            }
        }

        if (!isset($field['options']['option']) || !is_array($field['options']['option'])) {
            continue;
        }

        foreach ($field['options']['option'] as &$option) {
            if (
                is_array($option)
                && is_string($option['name'] ?? null)
                && in_array($option['name'], $sourceValues, true)
            ) {
                $option['name'] = pfsensePackageSinkholeTranslateMapped(
                    'package_gui',
                    $option['name'],
                );
            }
        }
        unset($option);
    }
    unset($field);
}

/**
 * pfSense Package Sinkhole - Adapter.
 *
 * Reuses one adapter per WebGUI request while command-line runs construct their own
 * runtime boundary.
 *
 * @param PfSenseAdapter|null $replacement - Test-only request adapter replacement.
 *
 * @return PfSenseAdapter
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeAdapter(?PfSenseAdapter $replacement = null): PfSenseAdapter
{
    static $adapter = null;

    if ($replacement instanceof PfSenseAdapter) {
        $adapter = $replacement;
    }

    if (!$adapter instanceof PfSenseAdapter) {
        $adapter = new PfSenseAdapter();
    }

    return $adapter;
}

/**
 * pfSense Package Sinkhole - Tabs.
 *
 * The generic General page and ten custom pages share this ordered tab definition.
 *
 * @param string $active - Active tab.
 *
 * @return list<array{0: string, 1: bool, 2: string}>
 *
 * @since 1.0.0
 * @since 1.3.0
 */
function pfsensePackageSinkholeTabs(string $active): array
{
    $tabs = [
        'general' => '/pkg_edit.php?xml=sinkhole.xml&id=0',
        'clients' => '/sinkhole-clients.php',
        'lists' => '/sinkhole-lists.php',
        'blocking' => '/sinkhole-blocking.php',
        'services' => '/sinkhole-services.php',
        'safesearch' => '/sinkhole-safesearch.php',
        'alerts' => '/sinkhole-alerts.php',
        'bypass' => '/sinkhole-bypass.php',
        'ip' => '/sinkhole-ip.php',
        'status' => '/sinkhole-status.php',
        'about' => '/sinkhole-about.php',
    ];
    $result = [];

    foreach ($tabs as $key => $url) {
        $result[] = [
            pfsensePackageSinkholeTranslateMapped('tab', $key),
            $key === $active,
            $url,
        ];
    }

    return $result;
}

/**
 * pfSense Package Sinkhole - Update Running.
 *
 * pfSense validates the PID recorded in a reusable lock by receiving the lock file
 * path, rather than a parsed PID value from the caller.
 *
 * @param PackagePaths $paths - Package paths.
 *
 * @return bool
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeUpdateRunning(PackagePaths $paths): bool
{
    return FileSystem::isRegularFile($paths->updateLockFile)
        && pfsensePackageSinkholeAdapter()->processIdFileRunning($paths->updateLockFile);
}

/**
 * pfSense Package Sinkhole - Status Presentation.
 *
 * Keeps inactive deployment and loaded-generation text consistent with the same
 * Resolver reason shown in the Sinkhole summary row.
 *
 * @param array{active: bool, owner: string, reason: string, reason_key?: string, reason_arguments?: array} $resolverStatus - Resolver status.
 * @param bool $sinkholeEnabled - Whether Sinkhole is deliberately enabled.
 * @param bool $deploymentNeeded - Digest-based deployment state.
 * @param string $deploymentReason - Digest-based deployment reason.
 * @param string $loadedGeneration - Last loaded marker value.
 *
 * @return array{
 *     status_text: string,
 *     deployment_needed: bool,
 *     deployment_reason: string,
 *     loaded_generation: string
 * }
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeStatusPresentation(
    array $resolverStatus,
    bool $sinkholeEnabled,
    bool $deploymentNeeded,
    string $deploymentReason,
    string $loadedGeneration,
): array {
    $statusText = pfsensePackageSinkholeTranslateMapped(
        'resolver_state',
        ($resolverStatus['active']) ? 'active' : 'inactive',
    );
    $reason = $resolverStatus['reason'];
    $reasonKey = $resolverStatus['reason_key'] ?? '';
    $reasonArguments = $resolverStatus['reason_arguments'] ?? [];

    if (is_string($reasonKey) && $reasonKey !== '' && is_array($reasonArguments)) {
        $reason = pfsensePackageSinkholeTranslateMapped(
            'resolver_reason',
            $reasonKey,
            array_values($reasonArguments),
        );
    }

    if ($reason !== '') {
        $statusText = pfsensePackageSinkholeTranslate(
            'status_with_reason',
            [$statusText, $reason],
        );
    }

    if (!$sinkholeEnabled) {
        return [
            'status_text' => $statusText,
            'deployment_needed' => false,
            'deployment_reason' => '',
            'loaded_generation' => pfsensePackageSinkholeTranslate('module_not_loaded'),
        ];
    }

    if ($resolverStatus['active'] === false) {
        return [
            'status_text' => $statusText,
            'deployment_needed' => true,
            'deployment_reason' => $statusText,
            'loaded_generation' => pfsensePackageSinkholeTranslate('module_not_loaded'),
        ];
    }

    return [
        'status_text' => $statusText,
        'deployment_needed' => $deploymentNeeded,
        'deployment_reason' => $deploymentReason,
        'loaded_generation' => ($loadedGeneration === '')
            ? pfsensePackageSinkholeTranslate('none')
            : $loadedGeneration,
    ];
}

/**
 * pfSense Package Sinkhole - Generation Summary.
 *
 * Gives the Update Log poller the same compile, deployment and loaded-generation
 * text the Status page's Summary shows, so those cells change during a run.
 *
 * @param PackagePaths $paths - Package paths.
 *
 * @return array{
 *     compile_needed: string,
 *     compiled_generation: string,
 *     deployment_needed: string,
 *     deployed_generation: string,
 *     loaded_generation: string
 * }
 *
 * @since 1.2.0
 */
function pfsensePackageSinkholeGenerationSummary(PackagePaths $paths): array
{
    $deployedGeneration = '';
    $deployedDigest = '';
    $loadedGeneration = '';
    $generationPath = FileSystem::resolveManagedGeneration(
        $paths->runtimeDataDirectory,
        $paths->runtimeStorageDirectory,
    );
    $manifestPath = ($generationPath === null) ? '' : $generationPath . '/manifest.json';

    if ($manifestPath !== '' && FileSystem::isRegularFile($manifestPath)) {
        try {
            $manifestContents = file_get_contents($manifestPath);
            $manifest = is_string($manifestContents)
                ? json_decode($manifestContents, true, 16, JSON_THROW_ON_ERROR)
                : null;

            if (is_array($manifest) && is_string($manifest['generation'] ?? null)) {
                $deployedGeneration = $manifest['generation'];
            }

            if (is_array($manifest) && is_string($manifest['content_digest'] ?? null)) {
                $deployedDigest = $manifest['content_digest'];
            }
        } catch (Throwable) {
            // An unreadable manifest reads as no deployed generation, as on the page.
            $deployedGeneration = '';
        }
    }

    $compileStatus = (new StateStore($paths->stateFile, $paths->statusFile))->compileStatus();
    $compiledGeneration = is_string($compileStatus['generation']) ? $compileStatus['generation'] : '';
    $compiledDigest = is_string($compileStatus['digest']) ? $compileStatus['digest'] : '';

    if (FileSystem::isRegularFile($paths->loadedGenerationFile)) {
        $loadedContents = file_get_contents($paths->loadedGenerationFile);
        $loadedGeneration = is_string($loadedContents) ? trim($loadedContents) : '';
    }

    $deploymentNeeded = true;
    $deploymentReason = '';

    if ($generationPath === null) {
        $deploymentReason = pfsensePackageSinkholeTranslate('runtime_generation_missing');
    } elseif ($compiledDigest === '') {
        $deploymentReason = pfsensePackageSinkholeTranslate('compiled_digest_missing');
    } elseif ($deployedDigest === '') {
        $deploymentReason = pfsensePackageSinkholeTranslate('runtime_digest_missing');
    } elseif ($compiledDigest !== $deployedDigest) {
        $deploymentReason = pfsensePackageSinkholeTranslate('deployed_digest_mismatch');
    } else {
        $deploymentNeeded = false;
    }

    $dnsIntegrationWanted = false;

    try {
        $dnsIntegrationWanted = pfsensePackageSinkholeAdapter()->dnsIntegrationWanted();
        $resolverStatus = pfsensePackageSinkholeAdapter()->dnsResolverStatus($dnsIntegrationWanted);
    } catch (Throwable $throwable) {
        $resolverStatus = [
            'active' => false,
            'owner' => '',
            'reason' => pfsensePackageSinkholeThrowableMessage($throwable),
        ];
    }

    $statusPresentation = pfsensePackageSinkholeStatusPresentation(
        $resolverStatus,
        $dnsIntegrationWanted,
        $deploymentNeeded,
        $deploymentReason,
        $loadedGeneration,
    );
    $noneText = pfsensePackageSinkholeTranslate('none');

    return [
        'compile_needed' => pfsensePackageSinkholeTranslateMapped(
            'boolean',
            ($compileStatus['needed']) ? 'true' : 'false',
        ),
        'compiled_generation' => ($compiledGeneration === '') ? $noneText : $compiledGeneration,
        'deployment_needed' => pfsensePackageSinkholeTranslateMapped(
            'boolean',
            ($statusPresentation['deployment_needed']) ? 'true' : 'false',
        ),
        'deployed_generation' => ($deployedGeneration === '') ? $noneText : $deployedGeneration,
        'loaded_generation' => $statusPresentation['loaded_generation'],
    ];
}

/**
 * pfSense Package Sinkhole - Update Log Response.
 *
 * Builds the Status page's read-only polling answer: new log text after an
 * offset, whether an update holds the lock, and the live Summary cells.
 *
 * @param PackagePaths          $paths - Package paths.
 * @param array<string, mixed>  $query - Untrusted query parameters.
 *
 * @return array{status: int, body: array<string, mixed>}
 *
 * @since 1.2.0
 */
function pfsensePackageSinkholeUpdateLogResponse(PackagePaths $paths, array $query): array
{
    $offsetValue = $query['offset'] ?? '0';
    $runValue = $query['run'] ?? '';

    if (!is_string($offsetValue) || preg_match('/^[0-9]{1,9}$/D', $offsetValue) !== 1) {
        return [
            'status' => 400,
            'body' => ['error' => 'The offset must be a whole number of bytes.'],
        ];
    }

    if (
        !is_string($runValue)
        || ($runValue !== '' && preg_match(UpdateLog::RUN_PATTERN, $runValue) !== 1)
    ) {
        return [
            'status' => 400,
            'body' => ['error' => 'The run identifier is invalid.'],
        ];
    }

    // The lock is read before the log, so a finished run's closing line is always included.
    $running = pfsensePackageSinkholeUpdateRunning($paths);
    $log = UpdateLog::read($paths->updateLogFile, (int) $offsetValue, $runValue);
    $summary = null;

    try {
        $summary = pfsensePackageSinkholeGenerationSummary($paths);
        $summary['update_running'] = pfsensePackageSinkholeTranslateMapped(
            'boolean',
            ($running) ? 'true' : 'false',
        );
    } catch (Throwable) {
        // The log still streams when a Summary value cannot be read; the cells keep their text.
        $summary = null;
    }

    return [
        'status' => 200,
        'body' => [
            'running' => $running,
            'run' => $log['run'],
            'offset' => $log['offset'],
            'size' => $log['size'],
            'text' => $log['text'],
            'reset' => $log['reset'],
            'summary' => $summary,
        ],
    ];
}

/**
 * pfSense Package Sinkhole - Get Settings.
 *
 * Returns the untrusted general settings record for form display and validation.
 *
 * @return array
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeGetSettings(): array
{
    return pfsensePackageSinkholeAdapter()->getSettings();
}

/**
 * pfSense Package Sinkhole - Get Lists.
 *
 * Normalizes saved custom-page rows before the WebGUI or compiler uses them.
 *
 * @return array<string, array{id: string, name: string, url: string, enabled: bool, global: bool}>
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeGetLists(): array
{
    return ListConfiguration::normalizeLists(pfsensePackageSinkholeAdapter()->getLists());
}

/**
 * pfSense Package Sinkhole - Get List Configuration.
 *
 * Returns valid rows for runtime work and invalid rows for WebGUI repair without one
 * malformed saved entry interrupting the package.
 *
 * @return array{lists: array, invalid_rows: list<array>}
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeGetListConfiguration(): array
{
    return ListConfiguration::partitionLists(pfsensePackageSinkholeAdapter()->getLists());
}

/**
 * pfSense Package Sinkhole - Get Allowed Domains.
 *
 * Returns repeated allowlist configuration elements exactly as stored.
 *
 * @return array
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeGetAllowedDomains(): array
{
    return pfsensePackageSinkholeAdapter()->getAllowedDomains();
}

/**
 * pfSense Package Sinkhole - Get Blocked Services.
 *
 * @return array
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeGetBlockedServices(): array
{
    return pfsensePackageSinkholeAdapter()->getBlockedServices();
}

/**
 * pfSense Package Sinkhole - Save Blocked Services.
 *
 * @param array $configuration - Canonical per-scope selections.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeSaveBlockedServices(array $configuration): void
{
    pfsensePackageSinkholeAdapter()->saveBlockedServices($configuration);
}

/**
 * pfSense Package Sinkhole - Get SafeSearch.
 *
 * @return array
 *
 * @since 1.1.0
 */
function pfsensePackageSinkholeGetSafeSearch(): array
{
    return pfsensePackageSinkholeAdapter()->getSafeSearch();
}

/**
 * pfSense Package Sinkhole - Save SafeSearch.
 *
 * @param array $configuration - Canonical per-scope choices.
 *
 * @return void
 *
 * @since 1.1.0
 */
function pfsensePackageSinkholeSaveSafeSearch(array $configuration): void
{
    pfsensePackageSinkholeAdapter()->saveSafeSearch($configuration);
}

/**
 * pfSense Package Sinkhole - Save Lists.
 *
 * Converts normalized boolean flags to pfSense checkbox storage and writes one
 * configuration revision.
 *
 * @param array<string, array{id: string, name: string, url: string, enabled: bool, global: bool}> $lists - Lists.
 * @param list<string> $allowedDomains - Normalized allowed domains.
 * @param list<array> $invalidRows - Invalid rows to preserve for repair.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeSaveLists(
    array $lists,
    array $allowedDomains,
    array $invalidRows = [],
): void
{
    $storageLists = [];

    foreach ($lists as $identifier => $list) {
        $storageLists[$identifier] = [
            'id' => $identifier,
            'descr' => $list['name'],
            'url' => $list['url'],
            'enabled' => ($list['enabled']) ? 'on' : '',
            'global' => ($list['global']) ? 'on' : '',
        ];
    }

    pfsensePackageSinkholeAdapter()->saveListConfiguration(
        $storageLists,
        $allowedDomains,
        $invalidRows,
    );
}

/**
 * pfSense Package Sinkhole - Get Scope Configuration.
 *
 * Returns valid scopes and preserved malformed rows for the custom page.
 *
 * @return array
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeGetScopeConfiguration(): array
{
    return pfsensePackageSinkholeAdapter()->getScopePartitions();
}

/**
 * pfSense Package Sinkhole - List Usage Counts.
 *
 * Counts valid network and device assignments for the Lists table.
 *
 * @return array<string, int>
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeListUsageCounts(): array
{
    $lists = pfsensePackageSinkholeGetLists();
    $scopes = pfsensePackageSinkholeGetScopeConfiguration();

    return ScopeConfiguration::listUsageCounts(
        $lists,
        $scopes['networks'],
        $scopes['devices'],
    );
}

/**
 * pfSense Package Sinkhole - Bypass List Usage Counts.
 *
 * Counts Global plus each network and device context that selects every Bypass
 * List, for the Lists table.
 *
 * @return array<string, int>
 *
 * @since 1.3.1
 */
function pfsensePackageSinkholeBypassListUsageCounts(): array
{
    return BypassConfiguration::listUsageCounts(
        pfsensePackageSinkholeGetBypassConfiguration(),
    );
}

/**
 * pfSense Package Sinkhole - IP List Usage Counts.
 *
 * Counts Global plus each network and device context that selects every IP list,
 * for the Lists table.
 *
 * @param array<string, array> $lists - Valid IP lists.
 *
 * @return array<string, int>
 *
 * @since 1.3.1
 */
function pfsensePackageSinkholeIpListUsageCounts(array $lists): array
{
    $counts = array_fill_keys(array_keys($lists), 0);
    $storedSection = pfsensePackageSinkholeAdapter()->readConfigurationPath('installedpackages/sinkhole/ip', []);
    $storedRows = pfsensePackageSinkholeAdapter()->readConfigurationPath('installedpackages/sinkhole/ip_contexts/item', []);
    $section = is_array($storedSection) ? $storedSection : [];
    $rows = is_array($storedRows) ? $storedRows : [];
    $contexts = array_merge([Context::GLOBAL], IpConfiguration::contextKeys());

    foreach ($contexts as $context) {
        $settings = IpConfiguration::forContext($section, $rows, $context);
        $selection = is_array($settings['list_ids'] ?? null) ? $settings['list_ids'] : [];

        foreach (array_unique(array_filter($selection, 'is_string')) as $identifier) {
            if (isset($counts[$identifier])) {
                $counts[$identifier]++;
            }
        }
    }

    return $counts;
}

/**
 * pfSense Package Sinkhole - Save Scopes.
 *
 * Converts normalized boolean flags to pfSense checkbox storage before one save.
 *
 * @param array<string, array> $networks - Valid networks.
 * @param array<string, array> $devices - Valid devices in precedence order.
 * @param list<array> $invalidNetworks - Preserved invalid networks.
 * @param list<array> $invalidDevices - Preserved invalid devices.
 *
 * @return void
 *
 * @since 1.0.0
 * @since 1.3.0
 */
function pfsensePackageSinkholeSaveScopes(
    array $networks,
    array $devices,
    array $invalidNetworks = [],
    array $invalidDevices = [],
): void {
    $storageNetworks = [];
    $storageDevices = [];

    foreach ($networks as $identifier => $network) {
        $storageNetworks[$identifier] = [
            'id' => $identifier,
            'interface' => $network['interface'],
            'lists' => [
                'item' => array_values($network['lists']),
            ],
            'allowed_domains' => [
                'item' => array_values($network['allowed_domains']),
            ],
            'enabled' => $network['enabled'] ? 'on' : '',
        ];
    }

    foreach ($devices as $identifier => $device) {
        $storageDevices[$identifier] = [
            'id' => $identifier,
            'descr' => $device['name'],
            'identifiers' => [
                'item' => array_values($device['identifiers']),
            ],
            'lists' => [
                'item' => array_values($device['lists']),
            ],
            'allowed_domains' => [
                'item' => array_values($device['allowed_domains']),
            ],
            'enabled' => $device['enabled'] ? 'on' : '',
        ];
    }

    pfsensePackageSinkholeAdapter()->saveScopeConfiguration(
        $storageNetworks,
        $storageDevices,
        $invalidNetworks,
        $invalidDevices,
    );
}

/**
 * pfSense Package Sinkhole - Remove Context Settings.
 *
 * Drops the Services, SafeSearch, Bypass, and IP settings a deleted network or
 * device owned. Only the in-memory configuration changes; the caller's next save
 * writes them in the same revision.
 *
 * @param string $context - ``network:<id>`` or ``device:<id>``.
 *
 * @return void
 *
 * @since 1.3.0
 */
function pfsensePackageSinkholeRemoveContextSettings(string $context): void
{
    $parsed = Context::parse($context);

    if ($parsed === null || !in_array($parsed['type'], ['network', 'device'], true)) {
        return;
    }

    $kind = $parsed['type'] . 's';
    $services = ServiceConfiguration::partition(
        pfsensePackageSinkholeAdapter()->readConfigurationPath('installedpackages/sinkhole/services', []),
    );

    if (isset($services[$kind][$parsed['id']])) {
        unset($services[$kind][$parsed['id']]);
        pfsensePackageSinkholeAdapter()->writeConfigurationPath('installedpackages/sinkhole/services', ServiceConfiguration::storage($services));
    }

    $safeSearch = SafeSearchConfiguration::partition(
        pfsensePackageSinkholeAdapter()->readConfigurationPath('installedpackages/sinkhole/safesearch', []),
    );

    if (isset($safeSearch[$kind][$parsed['id']])) {
        unset($safeSearch[$kind][$parsed['id']]);
        pfsensePackageSinkholeAdapter()->writeConfigurationPath('installedpackages/sinkhole/safesearch', SafeSearchConfiguration::storage($safeSearch));
    }

    foreach ([BypassConfiguration::class, IpConfiguration::class] as $configurationClass) {
        if (method_exists($configurationClass, 'removeContext')) {
            $configurationClass::removeContext($context);
        }
    }
}

/**
 * pfSense Package Sinkhole - Get Alert Configuration.
 *
 * Returns valid rules and malformed repair rows together.
 *
 * @return array{alerts: array<string, array>, invalid_rows: list<array>}
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeGetAlertConfiguration(): array
{
    return pfsensePackageSinkholeAdapter()->getAlertPartitions();
}

/**
 * pfSense Package Sinkhole - Save Alerts.
 *
 * @param array<string, array> $alerts - Valid alert rules.
 * @param list<array> $invalidRows - Invalid rows retained for repair.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeSaveAlerts(
    array $alerts,
    array $invalidRows = [],
): void {
    pfsensePackageSinkholeAdapter()->saveAlertConfiguration($alerts, $invalidRows);
}

/**
 * pfSense Package Sinkhole - Get Redirect Configuration.
 *
 * Returns valid settings and preserved malformed values for the redirect page and
 * NAT rule hook.
 *
 * @return array
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeGetRedirectConfiguration(): array
{
    return pfsensePackageSinkholeAdapter()->getRedirectConfiguration();
}

/**
 * pfSense Package Sinkhole - Save Redirect Configuration.
 *
 * Persists one validated record before pfSense reloads its filter asynchronously.
 *
 * @param array{enabled: bool, interfaces: list<string>, exempt_sources: list<string>, exempt_destinations?: list<string>} $configuration - Redirect configuration.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeSaveRedirect(array $configuration): void
{
    pfsensePackageSinkholeAdapter()->saveRedirectConfiguration($configuration);
    pfsensePackageSinkholeInstallCron();
}

/**
 * pfSense Package Sinkhole - Get Bypass Configuration.
 *
 * @return array
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeGetBypassConfiguration(): array
{
    return pfsensePackageSinkholeAdapter()->getBypassConfiguration();
}

/**
 * pfSense Package Sinkhole - Bypass Storage.
 *
 * @param array $configuration - Partitioned Bypass configuration.
 * @param array<string, array> $lists - Valid Bypass Lists.
 * @param list<array> $invalidRows - Malformed rows retained for repair.
 * @param array|null $settings - Optional submitted setting overrides.
 *
 * @return array
 *
 * @since 1.0.0
 * @since 1.2.0
 * @since 1.3.1
 */
function pfsensePackageSinkholeBypassStorage(
    array $configuration,
    array $lists,
    array $invalidRows,
    ?array $settings = null,
): array {
    $rows = [];

    foreach ($lists as $list) {
        $rows[] = [
            'id' => $list['id'],
            'descr' => $list['name'],
            'kind' => $list['kind'],
            'url' => $list['url'],
            'enabled' => $list['enabled'] ? 'on' : '',
        ];
    }

    foreach ($invalidRows as $invalidRow) {
        if (is_array($invalidRow) && array_key_exists('row', $invalidRow)) {
            $rows[] = $invalidRow['row'];
        }
    }

    $explicitSelection = is_array($settings)
        && is_array($settings['selected_lists'] ?? null);
    $settings ??= $configuration;
    $storage = ['lists' => ['item' => $rows]];

    foreach (BypassConfiguration::BOOLEAN_FIELDS as $field) {
        $storage[$field] = ($settings[$field] ?? false) === true ? 'on' : '';
    }

    $storage['discovery'] = is_string($settings['discovery'] ?? null)
        ? $settings['discovery']
        : BypassConfiguration::DISCOVERY_OFF;
    $storage['encrypted_dns_addresses'] = BypassConfiguration::encryptedDnsAddressMode(
        $settings['encrypted_dns_addresses'] ?? null,
    );

    foreach (['exempt_sources', 'exempt_destinations'] as $field) {
        $storage[$field] = [
            'item' => is_array($settings[$field] ?? null)
                ? array_values($settings[$field])
                : [],
        ];
    }

    $existing = pfsensePackageSinkholeAdapter()->readConfigurationPath(BypassConfiguration::SECTION_PATH, []);

    if (
        is_array($existing)
        && array_key_exists(BypassConfiguration::CONTEXT_MIGRATION_FLAG, $existing)
    ) {
        $storage[BypassConfiguration::CONTEXT_MIGRATION_FLAG] =
            $existing[BypassConfiguration::CONTEXT_MIGRATION_FLAG];
    }

    // Global's own list selection is kept once it is explicit; before the
    // one-time migration, Global still uses every source.
    if (
        $explicitSelection
        || (
            is_array($existing)
            && array_key_exists(BypassConfiguration::GLOBAL_LISTS_MIGRATION_FLAG, $existing)
        )
    ) {
        $listIdentifiers = array_fill_keys(array_keys($lists), true);
        $selection = is_array($settings['selected_lists'] ?? null)
            ? $settings['selected_lists']
            : [];
        $storage['selected_lists'] = [
            'item' => array_values(array_filter(
                $selection,
                static fn(mixed $identifier): bool => is_string($identifier)
                    && isset($listIdentifiers[$identifier]),
            )),
        ];
        $storage[BypassConfiguration::GLOBAL_LISTS_MIGRATION_FLAG] = 'on';
    }

    return $storage;
}

/**
 * pfSense Package Sinkhole - Migrate Bypass Contexts.
 *
 * Copies the former Global policy once to every existing network and device.
 * Copies outside the former Apply-to interfaces are stored disabled, and rows
 * already created by an administrator are never replaced.
 *
 * @param bool $rowsAdded - Set to whether any context row was created, which is
 *                          the only change that alters compiled Bypass output.
 *
 * @return bool Whether configuration changed.
 *
 * @since 1.3.0
 */
function pfsensePackageSinkholeMigrateBypassContexts(?bool &$rowsAdded = null): bool
{
    $rowsAdded = false;
    $section = pfsensePackageSinkholeAdapter()->readConfigurationPath(BypassConfiguration::SECTION_PATH, []);
    $section = is_array($section) ? $section : [];

    if (array_key_exists(BypassConfiguration::CONTEXT_MIGRATION_FLAG, $section)) {
        return false;
    }

    $redirect = pfsensePackageSinkholeGetRedirectConfiguration();
    $global = BypassConfiguration::partition(
        $section,
        is_array($redirect['interfaces'] ?? null) ? $redirect['interfaces'] : [],
        pfsensePackageSinkholeAdapter()->getHostNetworkAliases(),
    );
    $applyInterfaces = array_fill_keys($global['interfaces'], true);
    $selectedSources = array_keys($global['lists']);
    $globalEnabled = $global['enabled'] && $global['invalid_values'] === [];
    $rowsValue = pfsensePackageSinkholeAdapter()->readConfigurationPath(BypassConfiguration::CONTEXTS_PATH, []);

    if (is_array($rowsValue) && count($rowsValue) === 1 && array_key_exists('item', $rowsValue)) {
        $rowsValue = $rowsValue['item'];
    }

    $rows = is_array($rowsValue) && $rowsValue !== []
        ? (array_key_exists('context', $rowsValue) ? [$rowsValue] : array_values($rowsValue))
        : [];
    $existingRowCount = count($rows);
    $existing = [];

    foreach ($rows as $row) {
        if (is_array($row) && is_string($row['context'] ?? null)) {
            $existing[$row['context']] = true;
        }
    }

    $copy = static function (string $context, bool $enabled) use (
        $global,
        $globalEnabled,
        $selectedSources,
    ): array {
        $row = [
            'context' => $context,
            'enabled' => $enabled && $globalEnabled ? 'on' : '',
            'discovery' => $global['discovery'],
            'encrypted_dns_addresses' => BypassConfiguration::encryptedDnsAddressMode(
                $global['encrypted_dns_addresses'] ?? null,
            ),
            'lists' => ['item' => $selectedSources],
            'exempt_sources' => ['item' => $global['stored_exempt_sources']],
            'exempt_destinations' => ['item' => $global['stored_exempt_destinations']],
        ];

        foreach (BypassConfiguration::BOOLEAN_FIELDS as $field) {
            $row[$field] = $global[$field] ? 'on' : '';
        }

        return $row;
    };
    $networkRows = pfsensePackageSinkholeAdapter()->readConfigurationPath('installedpackages/sinkhole/networks/item', []);

    if (is_array($networkRows) && array_key_exists('id', $networkRows)) {
        $networkRows = [$networkRows];
    }

    foreach (is_array($networkRows) ? $networkRows : [] as $network) {
        if (!is_array($network) || !is_string($network['id'] ?? null)) {
            continue;
        }

        $context = 'network:' . $network['id'];

        if (
            preg_match('/^network:[a-f0-9]{32}$/D', $context) !== 1
            || isset($existing[$context])
        ) {
            continue;
        }

        $interface = is_string($network['interface'] ?? null) ? $network['interface'] : '';
        $rows[] = $copy($context, isset($applyInterfaces[$interface]));
        $existing[$context] = true;
    }

    $deviceRows = pfsensePackageSinkholeAdapter()->readConfigurationPath('installedpackages/sinkhole/devices/item', []);

    if (is_array($deviceRows) && array_key_exists('id', $deviceRows)) {
        $deviceRows = [$deviceRows];
    }

    foreach (is_array($deviceRows) ? $deviceRows : [] as $device) {
        if (!is_array($device) || !is_string($device['id'] ?? null)) {
            continue;
        }

        $context = 'device:' . $device['id'];

        if (
            preg_match('/^device:[a-f0-9]{32}$/D', $context) !== 1
            || isset($existing[$context])
        ) {
            continue;
        }

        $identifiers = $device['identifiers'] ?? [];

        if (is_array($identifiers) && count($identifiers) === 1 && array_key_exists('item', $identifiers)) {
            $identifiers = $identifiers['item'];
        }

        if (!is_array($identifiers) || $identifiers === []) {
            $identifiers = [[
                'interface' => $device['interface'] ?? '',
            ]];
        } elseif (array_key_exists('type', $identifiers)) {
            $identifiers = [$identifiers];
        } else {
            $identifiers = array_values($identifiers);
        }

        $enabled = false;

        foreach ($identifiers as $identifier) {
            $interface = is_array($identifier) && is_string($identifier['interface'] ?? null)
                ? $identifier['interface']
                : '';

            if (isset($applyInterfaces[$interface])) {
                $enabled = true;

                break;
            }
        }

        $rows[] = $copy($context, $enabled);
        $existing[$context] = true;
    }

    $rowsAdded = count($rows) > $existingRowCount;
    $section[BypassConfiguration::CONTEXT_MIGRATION_FLAG] = 'on';
    pfsensePackageSinkholeAdapter()->writeConfigurationPath(BypassConfiguration::SECTION_PATH, $section);
    pfsensePackageSinkholeAdapter()->writeConfigurationPath(BypassConfiguration::CONTEXTS_PATH, array_values($rows));

    return true;
}

/**
 * pfSense Package Sinkhole - Migrate Bypass Global Lists.
 *
 * Global used every Bypass source until 1.3.1. This stores that as Global's own
 * selection once, with every source that exists at upgrade, so nothing changes.
 * Sources added later are selected nowhere until a context selects them.
 *
 * @return bool Whether configuration changed.
 *
 * @since 1.3.1
 */
function pfsensePackageSinkholeMigrateBypassGlobalLists(): bool
{
    $section = pfsensePackageSinkholeAdapter()->readConfigurationPath(BypassConfiguration::SECTION_PATH, []);

    if ($section === null || $section === '') {
        $section = [];
    }

    // A malformed saved section stays untouched for repair.
    if (!is_array($section)) {
        return false;
    }

    if (array_key_exists(BypassConfiguration::GLOBAL_LISTS_MIGRATION_FLAG, $section)) {
        return false;
    }

    $listValue = $section['lists'] ?? [];

    if (is_array($listValue) && count($listValue) === 1 && array_key_exists('item', $listValue)) {
        $listValue = $listValue['item'];
    }

    $listPartition = BypassConfiguration::partitionLists($listValue);
    $section['selected_lists'] = ['item' => array_keys($listPartition['lists'])];
    $section[BypassConfiguration::GLOBAL_LISTS_MIGRATION_FLAG] = 'on';
    pfsensePackageSinkholeAdapter()->writeConfigurationPath(BypassConfiguration::SECTION_PATH, $section);

    return true;
}

/**
 * pfSense Package Sinkhole - Migrate IP Global Lists.
 *
 * Until its form is saved, Global IP uses every enabled IP list, so a list added
 * later would switch on for Global by itself. This stores that implicit choice as
 * Global's own selection once (a stored list_ids key, even empty, is explicit), so
 * nothing changes and later lists apply only where a context selects them.
 *
 * @return bool Whether configuration changed.
 *
 * @since 1.3.1
 */
function pfsensePackageSinkholeMigrateIpGlobalLists(): bool
{
    $section = pfsensePackageSinkholeAdapter()->readConfigurationPath('installedpackages/sinkhole/ip', []);

    if ($section === null || $section === '') {
        $section = [];
    }

    // A malformed saved section stays untouched for repair.
    if (!is_array($section) || array_key_exists('list_ids', $section)) {
        return false;
    }

    $listValue = $section['lists'] ?? [];

    if (is_array($listValue) && count($listValue) === 1 && array_key_exists('item', $listValue)) {
        $listValue = $listValue['item'];
    }

    $listPartition = IpConfiguration::partitionLists($listValue);
    $selected = [];

    foreach ($listPartition['lists'] as $identifier => $list) {
        if (($list['enabled'] ?? false) === true) {
            $selected[] = $identifier;
        }
    }

    $section['list_ids'] = ['item' => $selected];
    pfsensePackageSinkholeAdapter()->writeConfigurationPath('installedpackages/sinkhole/ip', $section);

    return true;
}

/**
 * pfSense Package Sinkhole - Save Bypass Configuration.
 *
 * @param array $storage - Complete Bypass storage record.
 * @param array $redirectConfiguration - Existing redirect settings with shared interfaces.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeSaveBypass(
    array $storage,
    array $redirectConfiguration,
): void {
    pfsensePackageSinkholeAdapter()->saveBypassConfiguration(
        $storage,
        $redirectConfiguration,
    );
    pfsensePackageSinkholeInstallCron();
    pfsensePackageSinkholeAdapter()->runApplyInBackground();
}

/**
 * pfSense Package Sinkhole - Get IP Configuration.
 *
 * @return array
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeGetIpConfiguration(): array
{
    return pfsensePackageSinkholeAdapter()->getIpConfiguration();
}

/**
 * pfSense Package Sinkhole - Migrate IP Contexts.
 *
 * Copies the historical global per-context policy once to every existing client.
 * Existing rows win, while Apply-to interfaces decide each copied enabled flag.
 *
 * @return bool Whether configuration changed.
 *
 * @since 1.3.0
 */
function pfsensePackageSinkholeMigrateIpContexts(): bool
{
    $storedSection = pfsensePackageSinkholeAdapter()->readConfigurationPath('installedpackages/sinkhole/ip', []);
    $section = is_array($storedSection) ? $storedSection : [];
    $migrationVersion = $section[IpConfiguration::CONTEXT_MIGRATION_FIELD] ?? '';

    if (is_string($migrationVersion) && $migrationVersion !== '') {
        return false;
    }

    $unwrapItems = static function (mixed $value): array {
        if (is_array($value) && count($value) === 1 && array_key_exists('item', $value)) {
            $value = $value['item'];
        }

        if ($value === null || $value === '' || $value === []) {
            return [];
        }

        if (
            is_array($value)
            && (
                array_key_exists('id', $value)
                || array_key_exists('context', $value)
                || array_key_exists('type', $value)
            )
        ) {
            return [$value];
        }

        return is_array($value) ? array_values($value) : [$value];
    };
    $stringItems = static function (mixed $value) use ($unwrapItems): array {
        return array_values(array_filter(
            $unwrapItems($value),
            static fn(mixed $item): bool => is_string($item),
        ));
    };
    $applyInterfaces = $stringItems($section['interfaces'] ?? []);
    $directions = $stringItems($section['directions'] ?? []);
    $countries = $stringItems($section['countries'] ?? []);
    $allowlist = $stringItems($section['allowlist'] ?? []);
    $enabledListIdentifiers = [];

    foreach ($unwrapItems($section['lists'] ?? []) as $list) {
        if (
            is_array($list)
            && is_string($list['id'] ?? null)
            && preg_match('/^[a-f0-9]{32}$/D', $list['id']) === 1
            && (($list['enabled'] ?? '') === 'on' || ($list['enabled'] ?? null) === true)
        ) {
            $enabledListIdentifiers[$list['id']] = true;
        }
    }
    $enabledListIdentifiers = array_keys($enabledListIdentifiers);

    $globalEnabled = ($section['enabled'] ?? '') === 'on'
        || ($section['enabled'] ?? null) === true;
    $storedContextRows = pfsensePackageSinkholeAdapter()->readConfigurationPath('installedpackages/sinkhole/ip_contexts/item', []);
    $contextRows = $unwrapItems(is_array($storedContextRows) ? $storedContextRows : []);
    $existingContexts = [];

    foreach ($contextRows as $contextRow) {
        if (is_array($contextRow) && is_string($contextRow['context'] ?? null)) {
            $existingContexts[$contextRow['context']] = true;
        }
    }

    $makeRow = static function (
        string $context,
        bool $enabled,
    ) use (
        $directions,
        $enabledListIdentifiers,
        $countries,
        $allowlist,
    ): array {
        return [
            'context' => $context,
            'enabled' => $enabled ? 'on' : '',
            'directions' => ['item' => $directions],
            'list_ids' => ['item' => $enabledListIdentifiers],
            'countries' => ['item' => $countries],
            'allowlist' => ['item' => $allowlist],
        ];
    };
    $networkRows = pfsensePackageSinkholeAdapter()->readConfigurationPath('installedpackages/sinkhole/networks/item', []);

    foreach ($unwrapItems(is_array($networkRows) ? $networkRows : []) as $network) {
        if (!is_array($network)) {
            continue;
        }

        $identifier = is_string($network['id'] ?? null) ? $network['id'] : '';
        $context = 'network:' . $identifier;

        if (
            preg_match('/^[a-f0-9]{32}$/D', $identifier) !== 1
            || isset($existingContexts[$context])
        ) {
            continue;
        }

        $interface = is_string($network['interface'] ?? null)
            ? $network['interface']
            : '';
        $contextRows[] = $makeRow(
            $context,
            $globalEnabled && in_array($interface, $applyInterfaces, true),
        );
        $existingContexts[$context] = true;
    }

    $deviceRows = pfsensePackageSinkholeAdapter()->readConfigurationPath('installedpackages/sinkhole/devices/item', []);

    foreach ($unwrapItems(is_array($deviceRows) ? $deviceRows : []) as $device) {
        if (!is_array($device)) {
            continue;
        }

        $identifier = is_string($device['id'] ?? null) ? $device['id'] : '';
        $context = 'device:' . $identifier;

        if (
            preg_match('/^[a-f0-9]{32}$/D', $identifier) !== 1
            || isset($existingContexts[$context])
        ) {
            continue;
        }

        $identifierInterfaces = [];

        foreach ($unwrapItems($device['identifiers'] ?? []) as $identifierRow) {
            if (is_array($identifierRow) && is_string($identifierRow['interface'] ?? null)) {
                $identifierInterfaces[] = $identifierRow['interface'];
            }
        }

        if (is_string($device['interface'] ?? null)) {
            $identifierInterfaces[] = $device['interface'];
        }

        $enabled = $globalEnabled && count(array_intersect(
            $identifierInterfaces,
            $applyInterfaces,
        )) > 0;
        $contextRows[] = $makeRow($context, $enabled);
        $existingContexts[$context] = true;
    }

    $section[IpConfiguration::CONTEXT_MIGRATION_FIELD] =
        IpConfiguration::CONTEXT_MIGRATION_VERSION;

    pfsensePackageSinkholeAdapter()->writeConfigurationPath('installedpackages/sinkhole/ip', $section);
    pfsensePackageSinkholeAdapter()->writeConfigurationPath('installedpackages/sinkhole/ip_contexts/item', $contextRows);

    return true;
}

/**
 * pfSense Package Sinkhole - Save IP Configuration.
 *
 * @param array $storage - Complete validated storage record.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeSaveIp(array $storage): void
{
    pfsensePackageSinkholeAdapter()->saveIpConfiguration($storage);
    pfsensePackageSinkholeInstallCron();
    pfsensePackageSinkholeAdapter()->runApplyInBackground();
}

/**
 * pfSense Package Sinkhole - Filter Rules.
 *
 * Supplies independent IP and Bypass anchor references plus local DNS redirect
 * pass rules to pfearly, nothing to filter, and NAT redirects to the NAT pass.
 *
 * @param string $ruleType - pfSense rule-discovery type.
 *
 * @return string
 *
 * @since 1.0.0
 * @since 1.3.4
 */
function pfsensePackageSinkholeFilterRules(string $ruleType): string
{
    if (!in_array($ruleType, ['pfearly', 'filter', 'nat'], true)) {
        return '';
    }

    if ($ruleType === 'filter') {
        return '';
    }

    $adapter = pfsensePackageSinkholeAdapter();

    if ($ruleType === 'pfearly') {
        $ruleText = '';

        try {
            $ruleText .= $adapter->ipRuleText();
        } catch (Throwable $throwable) {
            $adapter->log('IP blocking rules were omitted: ' . $throwable->getMessage());
        }

        try {
            $ruleText .= $adapter->bypassRuleText();
        } catch (Throwable $throwable) {
            $adapter->log('Bypass blocking rules were omitted: ' . $throwable->getMessage());
        }

        try {
            $ruleText .= $adapter->redirectFilterRuleText();
        } catch (Throwable $throwable) {
            $adapter->log('Local DNS redirect rules were omitted: ' . $throwable->getMessage());
        }

        if ($ruleText !== '') {
            try {
                $adapter->clearRedirectRuleError();
            } catch (Throwable $throwable) {
                $adapter->log(
                    'Unable to clear the package-rule error after loading early rules: '
                    . $throwable->getMessage(),
                );
            }
        }

        return $ruleText;
    }

    try {
        $adapter->clearRedirectRuleError();

        return $adapter->redirectRuleText();
    } catch (Throwable $throwable) {
        $adapter->log(
            'DNS redirect rules were omitted: ' . $throwable->getMessage(),
        );

        return '';
    }
}

/**
 * pfSense Package Sinkhole - Redirect Status.
 *
 * Detects the generated comment in pfSense's loaded-rule source and reports the
 * package parse file that discover_pkg_rules() keeps after a failure.
 *
 * @param string $rulesPath - pfSense generated rules path.
 * @param string $errorPath - pfSense package parse-error path.
 *
 * @return array{loaded: bool, comment_present: bool, out_of_date: bool, parse_error: string, rejected_text: string}
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeRedirectStatus(
    string $rulesPath = '/tmp/rules.debug',
    string $errorPath = '/tmp/rules.packages.sinkhole',
): array {
    return pfsensePackageSinkholeAdapter()->redirectRuleStatus($rulesPath, $errorPath);
}

/**
 * pfSense Package Sinkhole - IP Rule Status.
 *
 * @return array
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeIpRuleStatus(): array
{
    return pfsensePackageSinkholeAdapter()->ipRuleStatus();
}

/**
 * pfSense Package Sinkhole - Bypass Rule Status.
 *
 * @return array
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeBypassRuleStatus(): array
{
    return pfsensePackageSinkholeAdapter()->bypassRuleStatus();
}

/**
 * pfSense Package Sinkhole - Get Cron Fields.
 *
 * Maps only validated fixed schedule names to pfSense cron fields.
 *
 * @param string   $frequency - Update frequency.
 * @param int|null $minute    - Installation-specific randomized minute.
 *
 * @return array{string, string, string, string, string}
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeGetCronFields(string $frequency, ?int $minute = null): array
{
    $minute ??= 0;
    $minuteField = (string) $minute;

    return match ($frequency) {
        'hourly' => [$minuteField, '*', '*', '*', '*'],
        'every_six_hours' => [$minuteField, '*/6', '*', '*', '*'],
        'weekly' => [$minuteField, '0', '*', '*', '0'],
        'daily' => [$minuteField, '0', '*', '*', '*'],
        default => [$minuteField, '0', '*', '*', '*'],
    };
}

/**
 * pfSense Package Sinkhole - Get Update Schedule.
 *
 * Generates invalid or absent randomized components once and persists them beside
 * the package settings so frequency changes and resynchronization remain stable.
 * Removal may still reach this getter through a config callback, so the durable
 * marker suppresses every write once teardown begins.
 *
 * @return array{minute: int, hour: int, weekday: int, monthday: int}
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeGetUpdateSchedule(): array
{
    $storedSchedule = pfsensePackageSinkholeAdapter()->readConfigurationPath(PackagePaths::UPDATE_SCHEDULE_PATH, []);
    $storedSchedule = is_array($storedSchedule) ? $storedSchedule : [];
    $schedule = UpdateManager::stableCronSchedule($storedSchedule);
    $normalizedStoredSchedule = [];
    $paths = pfsensePackageSinkholeAdapter()->packagePaths();
    $stateStore = new StateStore($paths->stateFile, $paths->statusFile);
    $removing = true;

    try {
        $removing = $stateStore->removing();
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Unable to read the removal marker; not saving the update schedule: '
            . $throwable->getMessage(),
        );
    }

    foreach (array_keys($schedule) as $key) {
        $storedValue = $storedSchedule[$key] ?? null;

        if (is_int($storedValue) || (is_string($storedValue) && ctype_digit($storedValue))) {
            $normalizedStoredSchedule[$key] = (int) $storedValue;
        }
    }

    if ($removing === false && $normalizedStoredSchedule !== $schedule) {
        pfsensePackageSinkholeAdapter()->writeConfigurationPath(PackagePaths::UPDATE_SCHEDULE_PATH, $schedule);
        pfsensePackageSinkholeAdapter()->saveConfiguration(pfsensePackageSinkholeTranslate('stable_update_schedule_saved'));
    }

    return $schedule;
}

/**
 * pfSense Package Sinkhole - Install Update Cron.
 *
 * Reconciles the independent GitHub release check. Never removes only scheduled
 * checks; the About page's manual check remains available.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeInstallUpdateCron(): void
{
    pfsensePackageSinkholeAdapter()->installCronJob(PackagePaths::UPDATE_CHECK_COMMAND, false);

    if (UpdateManager::isAvailable() === false) {
        return;
    }

    $settings = pfsensePackageSinkholeGetSettings();
    $frequency = (string) ($settings['update_check_frequency'] ?? 'weekly');

    if ($frequency === 'never') {
        return;
    }

    $fields = UpdateManager::cronFields(
        $frequency,
        pfsensePackageSinkholeGetUpdateSchedule(),
    );

    if ($fields === null) {
        return;
    }

    pfsensePackageSinkholeAdapter()->installCronJob(
        PackagePaths::UPDATE_CHECK_COMMAND,
        true,
        $fields[0],
        $fields[1],
        $fields[2],
        $fields[3],
        $fields[4],
        'root',
    );
}

/**
 * pfSense Package Sinkhole - Build Restore-Heal Command.
 *
 * Produces one self-contained detached shell command whose pinned values come
 * only from release metadata verified before it enters pfSense configuration.
 *
 * @param array $metadata - Verified installed-release metadata.
 *
 * @return string
 *
 * @throws InvalidArgumentException When metadata is not safe and exact.
 *
 * @since 1.2.3
 */
function pfsensePackageSinkholeBuildRestoreHealCommand(array $metadata): string
{
    $version = $metadata['version'] ?? null;
    $packageFile = $metadata['file'] ?? null;
    $packageUrl = $metadata['url'] ?? null;
    $expectedSha256 = $metadata['sha256'] ?? null;

    if (
        !is_string($version)
        || preg_match(
            '/^[0-9]+(?:\.[0-9]+){1,3}(?:[-+][0-9A-Za-z.-]+)?$/',
            $version,
        ) !== 1
        || !is_string($packageFile)
        || !is_string($packageUrl)
        || !is_string($expectedSha256)
        || preg_match('/^[a-f0-9]{64}$/', $expectedSha256) !== 1
    ) {
        throw new InvalidArgumentException('Restore-heal release metadata is invalid.');
    }

    $expectedPackageFile = UpdateManager::PACKAGE_NAME . '-' . $version . '.pkg';
    $expectedPackageUrl = GitHubReleaseSource::assetUrl(
        UpdateManager::DOWNLOAD_PREFIX,
        $version,
        $expectedPackageFile,
    );

    if (
        $packageFile !== $expectedPackageFile
        || $packageUrl !== $expectedPackageUrl
        || UpdateManager::isAllowedAssetUrl($packageUrl) === false
    ) {
        throw new InvalidArgumentException('Restore-heal release coordinates are invalid.');
    }

    $scriptUrl = GitHubReleaseSource::assetUrl(
        GitHubReleaseSource::repositoryDownloadPrefix(RestoreHeal::REPOSITORY),
        $version,
        $expectedPackageFile,
    );

    if ($scriptUrl !== $packageUrl) {
        throw new InvalidArgumentException('Restore-heal release coordinates are invalid.');
    }

    try {
        return RestoreHeal::command(
            UpdateManager::RESTORE_HEAL_MARKER,
            UpdateManager::PACKAGE_NAME,
            $expectedSha256,
            $version,
        );
    } catch (RuntimeException $runtimeException) {
        throw new InvalidArgumentException($runtimeException->getMessage(), 0, $runtimeException);
    }
}

/**
 * pfSense Package Sinkhole - Restore-Heal Command Metadata.
 *
 * Reads the pinned version and SHA-256 from a tagged command, then rebuilds the
 * complete command so altered or obsolete shell text never counts as current.
 *
 * @param string $command - Stored cron command.
 *
 * @return array{version: string, file: string, url: string, sha256: string}|null
 *
 * @since 1.2.3
 */
function pfsensePackageSinkholeRestoreHealCommandMetadata(string $command): ?array
{
    if (!str_starts_with($command, UpdateManager::RESTORE_HEAL_MARKER)) {
        return null;
    }

    $pin = RestoreHeal::commandPin($command);

    if ($pin === null) {
        return null;
    }

    $version = $pin['version'];
    $sha256 = $pin['sha256'];

    $metadata = UpdateManager::restoreHealMetadataFromChecksum($version, $sha256);

    if (!is_array($metadata) || ($metadata['version'] ?? null) !== $version) {
        return null;
    }

    try {
        $expectedCommand = pfsensePackageSinkholeBuildRestoreHealCommand($metadata);
    } catch (Throwable) {
        return null;
    }

    return $command === $expectedCommand ? $metadata : null;
}

/**
 * pfSense Package Sinkhole - Has Current Restore-Heal Cron.
 *
 * A matching tagged command is sufficient to skip release lookup and all cron
 * mutation, including when another stale tagged entry is also still present.
 *
 * @param string $installedVersion - Installed package version.
 *
 * @return bool
 *
 * @since 1.2.3
 */
function pfsensePackageSinkholeHasCurrentRestoreHealCron(string $installedVersion): bool
{
    $normalizedInstalledVersion = UpdateManager::restoreHealReleaseVersion($installedVersion);

    if (!is_string($normalizedInstalledVersion)) {
        return false;
    }

    $storedItems = pfsensePackageSinkholeAdapter()->readConfigurationPath('cron/item', []);

    if (!is_array($storedItems)) {
        return false;
    }

    foreach ($storedItems as $storedItem) {
        if (!is_array($storedItem)) {
            continue;
        }

        $command = $storedItem['command'] ?? null;

        if (!is_string($command)) {
            continue;
        }

        $metadata = pfsensePackageSinkholeRestoreHealCommandMetadata($command);

        if (
            is_array($metadata)
            && ($metadata['version'] ?? null) === $normalizedInstalledVersion
        ) {
            return true;
        }
    }

    return false;
}

/**
 * pfSense Package Sinkhole - Reconcile Restore-Heal Cron.
 *
 * Replaces every command carrying Sinkhole's fixed prefix in one configuration
 * write, preserving unrelated cron entries and applying the live crontab once.
 *
 * @param array|null $metadata - Verified release metadata, or null to remove.
 *
 * @return void
 *
 * @since 1.2.3
 */
function pfsensePackageSinkholeReconcileRestoreHealCron(?array $metadata): void
{
    $command = null;

    if (is_array($metadata)) {
        try {
            $command = pfsensePackageSinkholeBuildRestoreHealCommand($metadata);
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeLogNonFatalRestoreFailure(
                'Unable to build the configuration-restore recovery job: '
                . $throwable->getMessage(),
            );

            return;
        }
    }

    $storedItems = pfsensePackageSinkholeAdapter()->readConfigurationPath('cron/item', []);
    $storedItems = is_array($storedItems) ? array_values($storedItems) : [];
    $desiredItems = [];

    foreach ($storedItems as $storedItem) {
        if (
            is_array($storedItem)
            && str_starts_with(
                (string) ($storedItem['command'] ?? ''),
                UpdateManager::RESTORE_HEAL_MARKER,
            )
        ) {
            continue;
        }

        $desiredItems[] = $storedItem;
    }

    if (is_string($command)) {
        $desiredItems[] = [
            'minute' => '*/15',
            'hour' => '*',
            'mday' => '*',
            'month' => '*',
            'wday' => '*',
            'who' => 'root',
            'command' => $command,
        ];
    }

    if ($storedItems === $desiredItems) {
        return;
    }

    if (count($desiredItems) === 0) {
        pfsensePackageSinkholeAdapter()->removeConfigurationPath('cron/item');
    } else {
        pfsensePackageSinkholeAdapter()->writeConfigurationPath('cron/item', $desiredItems);
    }

    pfsensePackageSinkholeAdapter()->saveConfiguration(pfsensePackageSinkholeTranslate('revision_restore_heal_cron'));
    pfsensePackageSinkholeAdapter()->regenerateCrontab();
}

/**
 * pfSense Package Sinkhole - Install Restore-Heal Cron.
 *
 * Reuses an exact current pin without I/O, keeps every existing pin through a
 * transient lookup failure, and removes pins only after a definitive answer.
 *
 * @param callable|null $metadataProvider - Optional release-metadata test boundary.
 * @param string|null $installedVersion - Optional installed-version test boundary.
 *
 * @return void
 *
 * @since 1.2.3
 */
function pfsensePackageSinkholeInstallRestoreHealCron(
    ?callable $metadataProvider = null,
    ?string $installedVersion = null,
): void {
    try {
        $installedVersion ??= UpdateManager::installedVersion();

        if (!is_string($installedVersion) || $installedVersion === '') {
            throw new RuntimeException('The installed package version is unavailable.');
        }

        $normalizedInstalledVersion = UpdateManager::restoreHealReleaseVersion(
            $installedVersion,
        );

        if (!is_string($normalizedInstalledVersion)) {
            throw new RestoreHealReleaseNotVerifiableException(
                'The installed package version does not identify a release.',
            );
        }

        try {
            RestoreHeal::pruneCache(UpdateManager::PACKAGE_NAME, $normalizedInstalledVersion);
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeLogNonFatalRestoreFailure(
                'Unable to prune the configuration-restore package cache: '
                . $throwable->getMessage(),
            );
        }

        if (pfsensePackageSinkholeHasCurrentRestoreHealCron($normalizedInstalledVersion)) {
            return;
        }

        if (is_callable($metadataProvider)) {
            $resolvedMetadata = $metadataProvider();
        } elseif (PHP_OS_FAMILY === 'BSD' && file_exists('/etc/version')) {
            $updateManager = new UpdateManager($normalizedInstalledVersion);
            $resolvedMetadata = $updateManager->fetchRestoreHealMetadata();
        } else {
            return;
        }

        if (
            !is_array($resolvedMetadata)
            || ($resolvedMetadata['version'] ?? null) !== $normalizedInstalledVersion
        ) {
            throw new RuntimeException(
                'The restore-heal lookup returned invalid release metadata.',
            );
        }
    } catch (RestoreHealReleaseNotVerifiableException) {
        $resolvedMetadata = null;
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeLogNonFatalRestoreFailure(
            'Unable to verify the installed release for configuration restore: '
            . $throwable->getMessage(),
        );

        return;
    }

    try {
        pfsensePackageSinkholeReconcileRestoreHealCron($resolvedMetadata);
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeLogNonFatalRestoreFailure(
            'Unable to reconcile the configuration-restore recovery job: '
            . $throwable->getMessage(),
        );
    }
}

/**
 * pfSense Package Sinkhole - Remove Restore-Heal Cron.
 *
 * Every deliberate removal drops the recovery job and its package cache, whatever
 * Keep Settings says; only pfSense's restore flag keeps them, because a restored
 * configuration still needs the job to reinstall Sinkhole.
 *
 * @param string $packageSyncFlag - pfSense package-sync flag path.
 * @param string $cacheDirectory - Restore-heal package cache folder.
 *
 * @return void
 *
 * @since 1.2.3
 */
function pfsensePackageSinkholeRemoveRestoreHealCron(
    string $packageSyncFlag = UpdateManager::PACKAGE_SYNC_FLAG,
    string $cacheDirectory = RestoreHeal::DIRECTORY,
): void {
    if (file_exists($packageSyncFlag)) {
        return;
    }

    try {
        RestoreHeal::removeCache($cacheDirectory);
        pfsensePackageSinkholeReconcileRestoreHealCron(null);
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeLogNonFatalRestoreFailure(
            'Unable to remove the configuration-restore recovery job: '
            . $throwable->getMessage(),
        );
    }
}

/**
 * pfSense Package Sinkhole - Compile.
 *
 * Builds current scope-ready data after list configuration changes and during package
 * synchronization.
 *
 * @return array
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeCompile(): array
{
    $paths = pfsensePackageSinkholeAdapter()->packagePaths();
    $store = new SavedListStore($paths);
    $compiler = new Compiler(
        $paths,
        $store,
        null,
        null,
        new BypassListStore($paths),
    );
    $dnsBlockingEnabled = Settings::fromStorage(
        pfsensePackageSinkholeAdapter()->getSettings(),
    )['enabled'];

    return $compiler->compile(
        $dnsBlockingEnabled ? pfsensePackageSinkholeAdapter()->getLists() : [],
        pfsensePackageSinkholeAdapter()->getAllowedDomains(),
        pfsensePackageSinkholeAdapter()->usesMemoryFileSystem(),
        static fn(): bool => pfsensePackageSinkholeAdapter()->isIntegrationActive(),
        static function (): array {
            pfsensePackageSinkholeAdapter()->refreshConfiguration();
            $dnsBlockingEnabled = Settings::fromStorage(
                pfsensePackageSinkholeAdapter()->getSettings(),
            )['enabled'];

            return [
                'lists' => $dnsBlockingEnabled
                    ? pfsensePackageSinkholeAdapter()->getLists()
                    : [],
                'allowed_domains' => pfsensePackageSinkholeAdapter()->getAllowedDomains(),
                'networks' => $dnsBlockingEnabled
                    ? pfsensePackageSinkholeAdapter()->getNetworks()
                    : [],
                'devices' => $dnsBlockingEnabled
                    ? pfsensePackageSinkholeAdapter()->getDevices()
                    : [],
                'alerts' => $dnsBlockingEnabled
                    ? pfsensePackageSinkholeAdapter()->getAlerts()
                    : [],
                'services' => $dnsBlockingEnabled
                    ? pfsensePackageSinkholeAdapter()->getBlockedServices()
                    : [],
                'bypass' => pfsensePackageSinkholeAdapter()->getBypassConfiguration(),
                'safesearch' => $dnsBlockingEnabled
                    ? pfsensePackageSinkholeAdapter()->getSafeSearch()
                    : [],
            ];
        },
        false,
        static function (): void {
            pfsensePackageSinkholeAdapter()->synchronizeIntegrationUnderLock();
        },
    );
}

/**
 * pfSense Package Sinkhole - Install Cron.
 *
 * Reconciles the update, client refresh, alert, and Bypass-check entries. Native
 * code updates each fixed command in place only when its desired state differs.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeInstallCron(): void
{
    $enabled = false;
    $ipEnabled = false;
    $bypassEnabled = false;
    $bypassUpdateEnabled = false;
    $bypassConfiguration = [
        'dns_enabled' => false,
        'firewall_enabled' => false,
        'lists' => [],
    ];
    $updateEnabled = false;
    $clientRefreshEnabled = false;
    $alertsEnabled = false;
    $redirectCheckEnabled = false;
    $fields = ['0', '0', '*', '*', '*'];

    try {
        $settings = Settings::fromStorage(pfsensePackageSinkholeGetSettings());
        $enabled = $settings['enabled'];
        $ipEnabled = pfsensePackageSinkholeAdapter()->ipBlockingEnabled();
        $bypassConfiguration = pfsensePackageSinkholeGetBypassConfiguration();
        $bypassEnabled = $bypassConfiguration['enabled'];
        $bypassUpdateEnabled = $bypassEnabled || count(array_filter(
            $bypassConfiguration['lists'],
            static fn(array $list): bool => ($list['enabled'] ?? false) === true
                && is_string($list['kind'] ?? null)
                && BypassConfiguration::sourceUsedAnywhere(
                    $bypassConfiguration,
                    (string) ($list['id'] ?? ''),
                    $list['kind'],
                ),
        )) > 0;
        $updateEnabled = $enabled || $ipEnabled || $bypassUpdateEnabled;

        if ($updateEnabled) {
            $minute = pfsensePackageSinkholeAdapter()->cronMinute();
            $fields = pfsensePackageSinkholeGetCronFields(
                $settings['update_frequency'],
                $minute,
            );
        }

        $clientRefreshEnabled = pfsensePackageSinkholeClientRefreshEnabled(
            $enabled,
            $bypassConfiguration,
        ) || pfsensePackageSinkholeAdapter()->ipClientRefreshRequired();

        if ($enabled) {
            $alertsEnabled = count(array_filter(
                pfsensePackageSinkholeAdapter()->getAlerts(),
                static fn(array $alert): bool => ($alert['enabled'] ?? false) === true,
            )) > 0;
            $redirectConfiguration = pfsensePackageSinkholeAdapter()
                ->getRedirectConfiguration();
            $redirectCheckEnabled = $redirectConfiguration['enabled'];
        }

        $redirectCheckEnabled = $redirectCheckEnabled
            || $ipEnabled
            || $bypassConfiguration['firewall_enabled'];
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log($throwable->getMessage());
    }

    pfsensePackageSinkholeAdapter()->installCronJob(
        PackagePaths::COMMAND . ' --update',
        $updateEnabled,
        $fields[0],
        $fields[1],
        $fields[2],
        $fields[3],
        $fields[4],
        'root',
    );
    pfsensePackageSinkholeAdapter()->installCronJob(
        PackagePaths::COMMAND . ' --refresh-clients',
        $clientRefreshEnabled,
        '*',
        '*',
        '*',
        '*',
        '*',
        'root',
    );
    pfsensePackageSinkholeAdapter()->installCronJob(
        PackagePaths::COMMAND . ' --alerts',
        $enabled && $alertsEnabled,
        '*',
        '*',
        '*',
        '*',
        '*',
        'root',
    );
    pfsensePackageSinkholeAdapter()->installCronJob(
        PackagePaths::COMMAND . ' --redirect-check',
        $redirectCheckEnabled,
        '*',
        '*',
        '*',
        '*',
        '*',
        'root',
    );

    if (!$enabled || !$alertsEnabled) {
        pfsensePackageSinkholeClearAlertHistory(
            pfsensePackageSinkholeAdapter()->packagePaths(),
        );
    }

    if (!$redirectCheckEnabled) {
        pfsensePackageSinkholeClearRedirectCheckFiles(5);
    }
}

/**
 * pfSense Package Sinkhole - Client Refresh Enabled.
 *
 * Client discovery is needed when DNS blocking has an enabled network or device
 * scope, or whenever Bypass owns a context for DNS or firewall precedence.
 *
 * @param bool  $dnsBlockingEnabled - Whether ordinary DNS blocking is enabled.
 * @param array $bypassConfiguration - Validated Bypass configuration.
 *
 * @return bool
 *
 * @since 1.0.0
 * @since 1.3.0
 */
function pfsensePackageSinkholeClientRefreshEnabled(
    bool $dnsBlockingEnabled,
    array $bypassConfiguration,
): bool {
    if (($bypassConfiguration['enabled'] ?? false) === true) {
        return true;
    }

    if ($dnsBlockingEnabled === false) {
        return false;
    }

    $scopes = array_merge(
        array_values(pfsensePackageSinkholeAdapter()->getNetworks()),
        array_values(pfsensePackageSinkholeAdapter()->getDevices()),
    );

    return count(array_filter(
        $scopes,
        static fn(array $scope): bool => ($scope['enabled'] ?? false) === true,
    )) > 0;
}

/**
 * pfSense Package Sinkhole - Clear Redirect Check Files.
 *
 * Removes the transient previous observation and reusable lock after its fixed
 * schedule is absent, without placing minute-changing state under "/cf/conf".
 *
 * @param int $lockTimeoutSeconds - Maximum redirect-check lock wait.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeClearRedirectCheckFiles(
    int $lockTimeoutSeconds = 0,
): void {
    try {
        $cleared = pfsensePackageSinkholeAdapter()->clearRedirectCheckFiles(
            $lockTimeoutSeconds,
        );

        if ($cleared === false) {
            pfsensePackageSinkholeAdapter()->log(
                'Redirect check is still running; transient cleanup is pending.',
            );
        }
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Unable to clear redirect check files: ' . $throwable->getMessage(),
        );
    }
}

/**
 * pfSense Package Sinkhole - Clear Alert History.
 *
 * Once the alert schedule is absent, remove every queued or repeated block record
 * by fixed name. A lock timeout does not leave history behind indefinitely.
 *
 * @param PackagePaths $paths - Package paths.
 * @param int $lockTimeoutSeconds - Maximum alert-lock wait.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeClearAlertHistory(
    PackagePaths $paths,
    int $lockTimeoutSeconds = 40,
): void {
    $lock = new FileLock($paths->alertLockFile);
    $locked = false;

    try {
        $locked = $lock->acquire($lockTimeoutSeconds);
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Alert history lock failed; clearing fixed files now: '
            . $throwable->getMessage(),
        );
    }

    if (!$locked) {
        pfsensePackageSinkholeAdapter()->log(sprintf(
            'Alert job is still running after %d seconds; clearing fixed history files now.',
            $lockTimeoutSeconds,
        ));
    }

    try {
        foreach ([
            $paths->eventsFile,
            $paths->eventsProcessingFile,
            $paths->eventsDroppedFile,
            $paths->alertRepeatStateFile,
        ] as $path) {
            try {
                FileSystem::removeFixedFile($path);
            } catch (Throwable $throwable) {
                pfsensePackageSinkholeAdapter()->log(
                    'Unable to clear alert history file: ' . $throwable->getMessage(),
                );
            }
        }
    } finally {
        if ($locked) {
            $lock->release();
        }
    }
}

/**
 * pfSense Package Sinkhole - Disable Cron.
 *
 * Removes all fixed schedule entries during disablement and removal.
 *
 * @param bool $clearAlertHistory - Whether to remove queued and repeated blocks.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeDisableCron(bool $clearAlertHistory = true): void
{
    pfsensePackageSinkholeAdapter()->installCronJob(PackagePaths::COMMAND . ' --update', false);
    pfsensePackageSinkholeAdapter()->installCronJob(PackagePaths::COMMAND . ' --refresh-clients', false);
    pfsensePackageSinkholeAdapter()->installCronJob(PackagePaths::COMMAND . ' --alerts', false);
    pfsensePackageSinkholeAdapter()->installCronJob(PackagePaths::COMMAND . ' --redirect-check', false);
    pfsensePackageSinkholeAdapter()->installCronJob(PackagePaths::UPDATE_CHECK_COMMAND, false);

    pfsensePackageSinkholeClearRedirectCheckFiles(40);

    if ($clearAlertHistory) {
        pfsensePackageSinkholeClearAlertHistory(
            pfsensePackageSinkholeAdapter()->packagePaths(),
        );
    }
}

/**
 * pfSense Package Sinkhole - Install.
 *
 * Starts a new installed lifecycle by clearing removal and stop markers before the
 * ordinary package synchronization evaluates current settings.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeInstall(): void
{
    $paths = pfsensePackageSinkholeAdapter()->packagePaths();
    $stateStore = new StateStore($paths->stateFile, $paths->statusFile);

    try {
        $stateStore->clearRemoving();
        $stateStore->clearStopRequest();
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Unable to start the installed lifecycle: ' . $throwable->getMessage(),
        );
    }

    pfsensePackageSinkholeAdapter()->saveConfiguration(pfsensePackageSinkholeTranslate('revision_registered_redirect_hook'));
    pfsensePackageSinkholeSync();

    try {
        $redirectConfiguration = pfsensePackageSinkholeGetRedirectConfiguration();
        $bypassConfiguration = pfsensePackageSinkholeGetBypassConfiguration();

        if (
            $redirectConfiguration['enabled'] === false
            && pfsensePackageSinkholeAdapter()->ipBlockingEnabled() === false
            && $bypassConfiguration['firewall_enabled'] === false
        ) {
            return;
        }

        pfsensePackageSinkholeAdapter()->reloadFilter();
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Unable to apply Sinkhole package rules after install or upgrade: '
            . $throwable->getMessage(),
        );
    }
}

/**
 * pfSense Package Sinkhole - Clear Removal Runtime Files.
 *
 * Removes fixed transient status and lock names only after their locks are no
 * longer held, matching the redirect-check cleanup's unlink-after-release order.
 *
 * @param PackagePaths $paths - Package-owned paths.
 * @param int $lockTimeoutSeconds - Maximum client and status lock wait.
 * @param bool $alertLockReleased - Whether removal acquired and released the alert lock.
 * @param bool $runtimeLockReleased - Whether removal acquired and released the runtime lock.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeClearRemovalRuntimeFiles(
    PackagePaths $paths,
    int $lockTimeoutSeconds,
    bool $alertLockReleased,
    bool $runtimeLockReleased,
): void {
    $releasedLockFiles = [];

    if ($alertLockReleased) {
        $releasedLockFiles[] = $paths->alertLockFile;
    }

    if ($runtimeLockReleased) {
        $releasedLockFiles[] = $paths->runtimeLockFile;
    }

    foreach ($releasedLockFiles as $releasedLockFile) {
        try {
            FileSystem::removeFixedFile($releasedLockFile);
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'Unable to remove a released Sinkhole lock file: '
                . $throwable->getMessage(),
            );
        }
    }

    $clientLock = new FileLock($paths->clientLockFile);

    try {
        if ($clientLock->acquire($lockTimeoutSeconds)) {
            $clientLock->release();
            FileSystem::removeFixedFile($paths->clientLockFile);
        }
    } catch (Throwable $throwable) {
        $clientLock->release();
        pfsensePackageSinkholeAdapter()->log(
            'Unable to remove the Sinkhole client lock file: ' . $throwable->getMessage(),
        );
    }

    $statusLock = new FileLock($paths->statusLockFile);

    try {
        if ($statusLock->acquire($lockTimeoutSeconds)) {
            FileSystem::removeFixedFile($paths->statusFile);
            $statusLock->release();
            FileSystem::removeFixedFile($paths->statusLockFile);
        }
    } catch (Throwable $throwable) {
        $statusLock->release();
        pfsensePackageSinkholeAdapter()->log(
            'Unable to remove Sinkhole status files: ' . $throwable->getMessage(),
        );
    }
}

/**
 * pfSense Package Sinkhole - Synchronize.
 *
 * Runs on install, upgrade, and General-page saves to keep cron, compiled local data,
 * the Python slot, runtime files, and RAM-disk boot restoration consistent.
 *
 * @return void
 *
 * @since 1.0.0
 * @since 1.3.1
 */
function pfsensePackageSinkholeSync(
    int $lockTimeoutSeconds = Compiler::RUNTIME_LOCK_TIMEOUT_SECONDS,
): void
{
    $adapter = pfsensePackageSinkholeAdapter();

    pfsensePackageSinkholeReconcileRestoreNotice();

    try {
        $adapter->relayBootRestoreStatus();
    } catch (Throwable) {
        // The early-boot status handoff must never interrupt package Sync.
    }

    $paths = $adapter->packagePaths();
    $stateStore = new StateStore($paths->stateFile, $paths->statusFile);
    $removing = true;

    try {
        $removing = $stateStore->removing();
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Unable to read the removal marker; disabling integration: '
            . $throwable->getMessage(),
        );
    }

    if ($removing === false) {
        try {
            if (pfsensePackageSinkholeMigrateIpContexts()) {
                pfsensePackageSinkholeAdapter()->saveConfiguration(pfsensePackageSinkholeTranslate('revision_saved_ip_blocking'));
            }
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'IP context migration failed: ' . $throwable->getMessage(),
            );
        }
    }

    if ($removing) {
        pfsensePackageSinkholeDisableCron();
    } else {
        try {
            $bypassRowsAdded = false;

            if (pfsensePackageSinkholeMigrateBypassContexts($bypassRowsAdded)) {
                pfsensePackageSinkholeAdapter()->saveConfiguration(pfsensePackageSinkholeTranslate('revision_saved_bypass'));

                if ($bypassRowsAdded) {
                    $stateStore->markCompileNeeded();
                }
            }
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'Bypass context migration failed: ' . $throwable->getMessage(),
            );
        }

        try {
            if (pfsensePackageSinkholeMigrateBypassGlobalLists()) {
                pfsensePackageSinkholeAdapter()->saveConfiguration(pfsensePackageSinkholeTranslate('revision_saved_bypass'));
            }
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'Bypass Global list migration failed: ' . $throwable->getMessage(),
            );
        }

        try {
            if (pfsensePackageSinkholeMigrateIpGlobalLists()) {
                pfsensePackageSinkholeAdapter()->saveConfiguration(pfsensePackageSinkholeTranslate('revision_saved_ip_blocking'));
            }
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'IP Global list migration failed: ' . $throwable->getMessage(),
            );
        }

        pfsensePackageSinkholeInstallCron();
        pfsensePackageSinkholeInstallUpdateCron();
        pfsensePackageSinkholeInstallRestoreHealCron();
    }

    $lock = new FileLock($paths->runtimeLockFile);
    $locked = false;
    $applyCurrentSynchronization = true;

    try {
        $locked = $lock->acquire($lockTimeoutSeconds);
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Runtime lock failed; synchronization is pending: ' . $throwable->getMessage(),
        );
    }

    if ($locked === false) {
        $applyCurrentSynchronization = false;

        try {
            $stateStore->markSyncPending();
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'Unable to record pending synchronization: ' . $throwable->getMessage(),
            );
        }

        pfsensePackageSinkholeAdapter()->log(sprintf(
            'Runtime lock timed out after %d seconds; synchronization is pending.',
            $lockTimeoutSeconds,
        ));

        try {
            $locked = $lock->acquire();
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'Runtime lock retry failed; synchronization remains pending: '
                . $throwable->getMessage(),
            );
        }
    }

    if ($locked) {
        try {
            if ($applyCurrentSynchronization) {
                pfsensePackageSinkholeAdapter()->synchronizeIntegrationUnderLock();
            }

            while ($stateStore->consumeSyncPending()) {
                try {
                    pfsensePackageSinkholeAdapter()->synchronizeIntegrationUnderLock();
                } catch (Throwable $throwable) {
                    $stateStore->markSyncPending();

                    throw $throwable;
                }
            }
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'Synchronization failed: ' . $throwable->getMessage(),
            );
        } finally {
            $lock->release();
        }
    }

    try {
        pfsensePackageSinkholeAdapter()->applyIpAnchor();
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'IP anchor synchronization failed: ' . $throwable->getMessage(),
        );
    }

    try {
        pfsensePackageSinkholeAdapter()->applyBypassAnchor();
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Bypass anchor synchronization failed: ' . $throwable->getMessage(),
        );
    }

    if ($removing) {
        return;
    }

    try {
        if ($stateStore->removing()) {
            pfsensePackageSinkholeDisableCron();

            return;
        }

        $settings = Settings::fromStorage(pfsensePackageSinkholeGetSettings());
        $bypassConfiguration = pfsensePackageSinkholeGetBypassConfiguration();
        $hasEnabledBypassList = count(array_filter(
            $bypassConfiguration['lists'],
            static fn(array $list): bool => ($list['enabled'] ?? false) === true
                && is_string($list['kind'] ?? null)
                && BypassConfiguration::sourceUsedAnywhere(
                    $bypassConfiguration,
                    (string) ($list['id'] ?? ''),
                    $list['kind'],
                ),
        )) > 0;

        if (
            $settings['enabled']
            || pfsensePackageSinkholeAdapter()->ipBlockingEnabled()
            || $bypassConfiguration['enabled']
            || $hasEnabledBypassList
        ) {
            pfsensePackageSinkholeAdapter()->runApplyInBackground();
        }
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Background apply handoff failed: ' . $throwable->getMessage(),
        );
    }

    try {
        $settings = Settings::fromStorage(pfsensePackageSinkholeGetSettings());
        $bypassConfiguration = pfsensePackageSinkholeGetBypassConfiguration();

        if (pfsensePackageSinkholeClientRefreshEnabled(
            $settings['enabled'],
            $bypassConfiguration,
        ) || pfsensePackageSinkholeAdapter()->ipClientRefreshRequired()) {
            pfsensePackageSinkholeAdapter()->runClientRefreshInBackground();
        }
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Background client refresh handoff failed: ' . $throwable->getMessage(),
        );
    }
}

/**
 * pfSense Package Sinkhole - Mark Removing.
 *
 * Package removal entry points record durable intent before schedules, runtime
 * files, settings, or Resolver configuration can change.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeMarkRemoving(): void
{
    $paths = pfsensePackageSinkholeAdapter()->packagePaths();
    $stateStore = new StateStore($paths->stateFile, $paths->statusFile);
    $wasRemoving = false;
    $markedRemoving = false;

    try {
        $wasRemoving = $stateStore->removing();
        $stateStore->markRemoving();
        $markedRemoving = true;
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Unable to record package removal: ' . $throwable->getMessage(),
        );
    }

    try {
        pfsensePackageSinkholeAdapter()->flushIpAnchor();
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Unable to flush the Sinkhole IP anchor during removal: '
            . $throwable->getMessage(),
        );
    }

    try {
        pfsensePackageSinkholeAdapter()->flushBypassAnchor();
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Unable to flush the Sinkhole Bypass anchor during removal: '
            . $throwable->getMessage(),
        );
    }

    if ($markedRemoving === true && $wasRemoving === false) {
        try {
            pfsensePackageSinkholeAdapter()->reloadFilter();
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'Unable to remove Sinkhole package rules: ' . $throwable->getMessage(),
            );
        }
    }
}

/**
 * pfSense Package Sinkhole - Deinstall.
 *
 * Stops scheduling, restores Resolver settings, and removes runtime files and boot
 * state. Persistent data remains available across package upgrades.
 *
 * @param int $lockTimeoutSeconds - Maximum runtime-lock wait.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeDeinstall(
    int $lockTimeoutSeconds = Compiler::RUNTIME_LOCK_TIMEOUT_SECONDS,
): void
{
    pfsensePackageSinkholeDisableCron();
    $paths = pfsensePackageSinkholeAdapter()->packagePaths();
    $lock = new FileLock($paths->runtimeLockFile);
    $locked = false;

    try {
        $locked = $lock->acquire($lockTimeoutSeconds);
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Runtime lock failed during deinstall: ' . $throwable->getMessage(),
        );
    }

    if ($locked === false) {
        pfsensePackageSinkholeAdapter()->log(sprintf(
            'Runtime lock timed out after %d seconds; restoring the Resolver now.',
            $lockTimeoutSeconds,
        ));
    }

    try {
        pfsensePackageSinkholeAdapter()->disableDnsResolverIntegration(true);
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log('Deinstall failed: ' . $throwable->getMessage());
    } finally {
        if ($locked) {
            $lock->release();
        }
    }
}

/**
 * pfSense Package Sinkhole - Delete Configuration Entry.
 *
 * A package-GUI delete request disables transient integration but preserves lists,
 * compiler state, and saved data for an explicit package removal decision.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeDelete(): void
{
    pfsensePackageSinkholeDeinstall();
}

/**
 * pfSense Package Sinkhole - Package Deinstall.
 *
 * FreeBSD sets "PKG_UPGRADE" while replacing a package. Upgrade deinstalls retain
 * schedules, integration, runtime files, settings, and saved data while the removal
 * marker protects the gap until the install hook clears it. An ordinary package
 * removal performs the complete removal flow.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholePackageDeinstall(): void
{
    $packageUpgrade = getenv('PKG_UPGRADE');

    if (is_string($packageUpgrade) && $packageUpgrade !== '') {
        pfsensePackageSinkholeMarkRemoving();

        return;
    }

    pfsensePackageSinkholeRemove();
}

/**
 * pfSense Package Sinkhole - Remove.
 *
 * Performs deinstall cleanup and deletes package-owned persistent data only for a
 * package removal, not for the upgrade deinstall hook.
 *
 * @param int $lockTimeoutSeconds - Maximum runtime, release, and update lock wait.
 *
 * @return void
 *
 * @since 1.0.0
 * @since 1.3.0
 */
function pfsensePackageSinkholeRemove(
    int $lockTimeoutSeconds = Compiler::RUNTIME_LOCK_TIMEOUT_SECONDS,
): void
{
    $paths = pfsensePackageSinkholeAdapter()->packagePaths();

    pfsensePackageSinkholeClosePackageNotices();

    // A repeated pre-deinstall callback must not recreate the deleted state store.
    if (
        pfsensePackageSinkholeAdapter()->readConfigurationPath('installedpackages/sinkhole', null) === null
        && file_exists($paths->persistentDirectory) === false
        && is_link($paths->persistentDirectory) === false
    ) {
        return;
    }

    pfsensePackageSinkholeMarkRemoving();
    pfsensePackageSinkholeDisableCron(false);

    $keepSettings = true;

    try {
        $settings = Settings::fromStorage(pfsensePackageSinkholeGetSettings());
        $keepSettings = $settings['keep_settings'];
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Invalid removal settings; keeping saved data: ' . $throwable->getMessage(),
        );
    }

    pfsensePackageSinkholeRemoveRestoreHealCron();

    $stateStore = new StateStore($paths->stateFile, $paths->statusFile);

    if ($keepSettings === false) {
        try {
            $stateStore->requestStop();
        } catch (Throwable $throwable) {
            $keepSettings = true;
            pfsensePackageSinkholeAdapter()->log(
                'Unable to stop update jobs; keeping saved data: ' . $throwable->getMessage(),
            );
        }
    }

    $alertLock = new FileLock($paths->alertLockFile);
    $alertLocked = false;

    try {
        $alertLocked = $alertLock->acquire($lockTimeoutSeconds);
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Alert lock failed during removal: ' . $throwable->getMessage(),
        );
    }

    if ($alertLocked === false) {
        pfsensePackageSinkholeAdapter()->log(sprintf(
            'Alert job is still running after %d seconds; restoring the Resolver now.',
            $lockTimeoutSeconds,
        ));
        $keepSettings = true;
    }

    $runtimeLock = new FileLock($paths->runtimeLockFile);
    $runtimeLocked = false;

    try {
        $runtimeLocked = $runtimeLock->acquire($lockTimeoutSeconds);
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Runtime lock failed during removal: ' . $throwable->getMessage(),
        );
    }

    if ($runtimeLocked === false) {
        pfsensePackageSinkholeAdapter()->log(sprintf(
            'Runtime lock timed out after %d seconds; restoring the Resolver now.',
            $lockTimeoutSeconds,
        ));
    }

    try {
        pfsensePackageSinkholeAdapter()->uninstall(
            true,
            true,
            $lockTimeoutSeconds,
            false,
        );
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log('Removal failed: ' . $throwable->getMessage());
    } finally {
        if ($runtimeLocked) {
            $runtimeLock->release();
        }

        if ($alertLocked) {
            $alertLock->release();
        }
    }

    try {
        pfsensePackageSinkholeAdapter()->clearRedirectRuleError();
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Unable to remove the DNS redirect rule error file: '
            . $throwable->getMessage(),
        );
    }

    pfsensePackageSinkholeClearRemovalRuntimeFiles(
        $paths,
        $lockTimeoutSeconds,
        $alertLocked,
        $runtimeLocked,
    );

    try {
        CatalogCache::removeCacheFiles($paths);
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Unable to remove the popular-list catalog cache: '
            . $throwable->getMessage(),
        );
    }

    try {
        ServiceRegistryCache::removeCacheFile($paths);
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Unable to remove the blocked-services registry cache: '
            . $throwable->getMessage(),
        );
    }

    $releaseLock = new FileLock($paths->releaseLockFile);
    $releaseLocked = false;

    try {
        $releaseLocked = $releaseLock->acquire($lockTimeoutSeconds);
    } catch (Throwable $throwable) {
        pfsensePackageSinkholeAdapter()->log(
            'Release lock failed during removal; keeping saved data: '
            . $throwable->getMessage(),
        );
    }

    if ($releaseLocked === false) {
        pfsensePackageSinkholeAdapter()->log(sprintf(
            'Release lock is still held after %d seconds; keeping saved data.',
            $lockTimeoutSeconds,
        ));

        return;
    }

    $updateLock = new FileLock($paths->updateLockFile);
    $updateLocked = false;

    try {
        try {
            $updateLocked = $updateLock->acquire($lockTimeoutSeconds);
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'Update lock failed during removal; keeping saved data: '
                . $throwable->getMessage(),
            );
        }

        if ($updateLocked === false) {
            pfsensePackageSinkholeAdapter()->log(sprintf(
                $keepSettings
                    ? 'Update lock is still held after %d seconds; runtime cleanup is pending.'
                    : 'Update lock is still held after %d seconds; keeping saved data.',
                $lockTimeoutSeconds,
            ));

            return;
        }

        try {
            pfsensePackageSinkholeAdapter()->clearIpRuntimeData(0, true);
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'IP removal cleanup failed: ' . $throwable->getMessage(),
            );
        }

        try {
            pfsensePackageSinkholeAdapter()->clearBypassRuntimeData(0, true);
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'Bypass removal cleanup failed: ' . $throwable->getMessage(),
            );
        }

        try {
            FileSystem::removeFixedFile($paths->updateLogFile);
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'Unable to remove the Sinkhole update log: ' . $throwable->getMessage(),
            );
        }

        try {
            if (!$keepSettings) {
                pfsensePackageSinkholeAdapter()->removePersistentData();
            }
        } catch (Throwable $throwable) {
            pfsensePackageSinkholeAdapter()->log(
                'Persistent removal cleanup failed; keeping saved data: '
                . $throwable->getMessage(),
            );
        }
    } finally {
        $updateLock->release();
        $releaseLock->release();

        $releasedUpdateLockFiles = [$paths->releaseLockFile];

        if ($updateLocked) {
            array_unshift($releasedUpdateLockFiles, $paths->updateLockFile);
        }

        foreach ($releasedUpdateLockFiles as $lockFile) {
            try {
                FileSystem::removeFixedFile($lockFile);
            } catch (Throwable $throwable) {
                pfsensePackageSinkholeAdapter()->log(
                    'Unable to remove a released Sinkhole update lock file: '
                    . $throwable->getMessage(),
                );
            }
        }
    }
}

/**
 * pfSense Package Sinkhole - Validate.
 *
 * Gives immediate form errors for unsupported schedules, an installed and enabled
 * pfBlockerNG, and a Python slot owned by another package; runtime code repeats
 * the same validation before side effects.
 *
 * @param array    $post        - Submitted values.
 * @param string[] $inputErrors - Validation errors.
 *
 * @return void
 *
 * @since 1.0.0
 */
function pfsensePackageSinkholeValidate(array $post, array &$inputErrors): void
{
    try {
        Settings::fromStorage($post);
    } catch (Throwable $throwable) {
        $inputErrors[] = pfsensePackageSinkholeThrowableMessage($throwable);
    }

    $updateCheckFrequency = (string) ($post['update_check_frequency'] ?? 'weekly');

    if (!in_array($updateCheckFrequency, ['daily', 'weekly', 'monthly', 'never'], true)) {
        $inputErrors[] = pfsensePackageSinkholeTranslate('update_check_frequency_invalid');
    } elseif (UpdateManager::isAvailable() === false && $updateCheckFrequency !== 'never') {
        $inputErrors[] = pfsensePackageSinkholeTranslate(
            'update_checks_unavailable_repository',
        );
    }

    try {
        Settings::resolverFromStorage($post);
    } catch (Throwable $throwable) {
        $inputErrors[] = pfsensePackageSinkholeThrowableMessage($throwable);
    }

    if (($post['enabled'] ?? '') !== 'on') {
        return;
    }

    if (pfsensePackageSinkholeAdapter()->configurationPathEnabled('unbound') === false) {
        $inputErrors[] = pfsensePackageSinkholeTranslate('dns_resolver_disabled');

        return;
    }

    if (pfsensePackageSinkholeAdapter()->pfBlockerNgActive()) {
        $inputErrors[] = pfsensePackageSinkholeTranslate('pfblockerng_active');

        return;
    }

    $owner = pfsensePackageSinkholeAdapter()->pythonScriptOwner();

    if ($owner !== '' && $owner !== 'sinkhole') {
        $inputErrors[] = pfsensePackageSinkholeTranslate(
            'dns_resolver_python_slot_owned',
            [htmlspecialchars($owner, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')],
        );
    }
}

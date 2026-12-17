<?php

declare(strict_types=1);

namespace PfSense\Sinkhole\Runtime;

use JsonException;
use RuntimeException;
use Throwable;

require_once(__DIR__ . '/PackagePaths.php');
require_once(__DIR__ . '/FileLock.php');
require_once(__DIR__ . '/GitHubReleaseSource.php');
require_once(__DIR__ . '/Platform.php');
require_once(__DIR__ . '/ReleaseSource.php');
require_once(__DIR__ . '/RestoreHeal.php');
require_once(__DIR__ . '/Translator.php');

/**
 * Restore-Heal Release Not Verifiable Exception.
 *
 * A definitive release answer uses this type so package Sync can remove a
 * stale recovery job without treating transient transport failures as absence.
 *
 * @since 1.2.3
 */
final class RestoreHealReleaseNotVerifiableException extends RuntimeException
{
}

/**
 * Release Update Lock Runner.
 *
 * Release checks serialize with one another without blocking on package tasks.
 * Self-update takes the release lock before waiting for the package task lock.
 *
 * @since 1.3.0
 */
final class ReleaseUpdateLockRunner
{
    /** @var int @since 1.3.0 */
    public const RELEASE_LOCK_TIMEOUT_SECONDS = 30;

    /** @var int @since 1.3.0 */
    public const PACKAGE_LOCK_TIMEOUT_SECONDS = 1800;

    /**
     * Release Update Lock Runner - Constructor.
     *
     * Tests can shorten both bounded waits without changing production behavior.
     *
     * @param FileLock $releaseLock - Release check and install lock.
     * @param FileLock|null $packageLock - Long-running package task lock for self-update.
     * @param string $statusFile - Background update status path.
     * @param int $releaseLockTimeoutSeconds - Maximum release lock wait.
     * @param int $packageLockTimeoutSeconds - Maximum package task wait.
     *
     * @since 1.3.0
     */
    public function __construct(
        private readonly FileLock $releaseLock,
        private readonly ?FileLock $packageLock,
        private readonly string $statusFile = PackagePaths::UPDATE_STATUS_FILE,
        private readonly int $releaseLockTimeoutSeconds = self::RELEASE_LOCK_TIMEOUT_SECONDS,
        private readonly int $packageLockTimeoutSeconds = self::PACKAGE_LOCK_TIMEOUT_SECONDS,
    ) {
    }

    /**
     * Release Update Lock Runner - Run.
     *
     * Checks take only the release lock. Installs take release then package, and
     * always release package before release when the operation ends.
     *
     * @param bool $selfUpdate - Whether the operation installs the release.
     * @param callable(): array $operation - Locked release operation.
     *
     * @return array{completed: bool, message: string|null, state: array|null}
     *
     * @since 1.3.0
     */
    public function run(bool $selfUpdate, callable $operation): array
    {
        try {
            if ($this->releaseLock->acquire($this->releaseLockTimeoutSeconds) === false) {
                $message = Translator::translate('release_operation_running');

                if ($selfUpdate) {
                    UpdateManager::failQueuedSelfUpdate($message, $this->statusFile);
                }

                return [
                    'completed' => false,
                    'message' => $message,
                    'state' => null,
                ];
            }

            if ($selfUpdate && $this->packageLock === null) {
                throw new RuntimeException('Self-update requires the package task lock.');
            }

            if ($selfUpdate && $this->packageLock->acquire() === false) {
                UpdateManager::markQueuedSelfUpdateWaiting(
                    Translator::translate('update_waiting_for_task'),
                    $this->statusFile,
                );

                if ($this->packageLock->acquire($this->packageLockTimeoutSeconds) === false) {
                    $message = Translator::translate('update_task_still_running');

                    UpdateManager::failQueuedSelfUpdate($message, $this->statusFile);

                    return [
                        'completed' => false,
                        'message' => $message,
                        'state' => null,
                    ];
                }
            }

            return [
                'completed' => true,
                'message' => null,
                'state' => $operation(),
            ];
        } finally {
            $this->packageLock?->release();
            $this->releaseLock->release();
        }
    }
}

/**
 * Update Manager.
 *
 * Scheduled checks, notices, and the About tab share this boundary so every
 * verification step remains independently testable. Releases come from a
 * ReleaseSource and pfSense calls go through the platform adapter.
 *
 * @since 1.0.0
 */
final class UpdateManager
{
    /** @var string The GitHub release source owns this URL. @since 1.0.0 */
    public const RELEASES_API = GitHubReleaseSource::RELEASES_API;

    /** @var string The GitHub release source owns this URL. @since 1.0.0 */
    public const DOWNLOAD_PREFIX = GitHubReleaseSource::DOWNLOAD_PREFIX;

    /** @var string @since 1.0.0 */
    public const NOTICE_ID = 'sinkhole-update-available';

    /** @var string @since 1.0.0 */
    public const PACKAGE_NAME = 'pfSense-pkg-Sinkhole';

    /** @var string @since 1.0.0 */
    public const PACKAGE_DATA_DIRECTORY = '/usr/local/share/pfSense-pkg-Sinkhole';

    /** @var string @since 1.0.0 */
    public const SIGNING_KEYS_FILE = self::PACKAGE_DATA_DIRECTORY . '/release-signing.pub';

    /** @var string @since 1.0.0 */
    public const SSH_KEYGEN_COMMAND = '/usr/bin/ssh-keygen';

    /** @var string @since 1.0.0 */
    public const ABOUT_PAGE = '/sinkhole-about.php';

    /** @var string @since 1.2.3 */
    public const RESTORE_HEAL_MARKER = ': sinkhole-restore-heal;';

    /** @var string @since 1.2.3 */
    public const RESTORE_HEAL_DIRECTORY = '/conf/sinkhole/restore-heal';

    /** @var string @since 1.2.3 */
    public const PACKAGE_SYNC_FLAG = '/conf/needs_package_sync';

    /** @var string @since 1.2.3 */
    public const RESTORE_NOTICE_ID = 'sinkhole-configuration-restore';

    /** @var int Oldest saved check the About tab shows without rechecking. @since 1.4.1 */
    public const RECHECK_MAX_AGE_SECONDS = 3600;

    /** @var int Longest the About tab waits for its recheck before it shows the saved state. @since 1.4.1 */
    public const RECHECK_TIMEOUT_SECONDS = 10;

    /** @var int Wait after a page-load recheck before the About tab tries again. @since 1.4.1 */
    public const RECHECK_RETRY_SECONDS = 900;

    /** @var int Time without progress after which a running status counts as a stopped install. @since 1.4.1 */
    public const STALE_RUNNING_STATUS_SECONDS = 2 * ReleaseUpdateLockRunner::RELEASE_LOCK_TIMEOUT_SECONDS;

    /** @var int Age after which a temp file left by an interrupted write is removed. @since 1.4.1 */
    public const TEMPORARY_FILE_MAX_AGE_SECONDS = 3600;

    /** @var int Longest one release lookup may take, kept under the About tab recheck limit. @since 1.4.1 */
    public const RELEASE_METADATA_TIMEOUT_SECONDS = GitHubReleaseSource::RELEASE_METADATA_TIMEOUT_SECONDS;

    /** @var int @since 1.0.0 @private */
    private const PACKAGE_DOWNLOAD_LIMIT = 64 * 1024 * 1024;

    /** @var int @since 1.0.0 @private */
    private const AUXILIARY_DOWNLOAD_LIMIT = 64 * 1024;

    /** @var string @since 1.0.0 @private */
    private const PKG_COMMAND = '/usr/local/sbin/pkg';

    /**
     * Update Manager - Constructor.
     *
     * Production uses the GitHub release source and fixed trust paths. Tests can
     * isolate releases, state, and command boundaries without exposing those
     * overrides to the WebGUI.
     *
     * @param string $installedVersion - Installed package version.
     * @param ReleaseSource $releaseSource - Where releases and their assets come from.
     * @param string $updatesFile - Persistent update metadata path.
     * @param string $statusFile - Background update status path.
     * @param string $signingKeysFile - Test release signing key path.
     * @param string $sshKeygenCommand - Test OpenSSH executable path.
     *
     * @since 1.0.0
     */
    public function __construct(
        private readonly string $installedVersion,
        private readonly ReleaseSource $releaseSource = new GitHubReleaseSource(),
        private readonly string $updatesFile = PackagePaths::UPDATES_FILE,
        private readonly string $statusFile = PackagePaths::UPDATE_STATUS_FILE,
        private readonly string $signingKeysFile = self::SIGNING_KEYS_FILE,
        private readonly string $sshKeygenCommand = self::SSH_KEYGEN_COMMAND,
    ) {
    }

    /**
     * Update Manager - Is Available.
     *
     * A generated package without a GitHub release endpoint cannot check updates.
     * Sinkhole always supplies both reviewed repository constants.
     *
     * @return bool
     *
     * @since 1.0.0
     */
    public static function isAvailable(): bool
    {
        return GitHubReleaseSource::isAvailable();
    }

    /**
     * Update Manager - Is No Public Release Status.
     *
     * GitHub uses HTTP 404 when a repository has no public release, which is a
     * successful empty update result rather than an update-check failure.
     *
     * @param int $statusCode - HTTP response status.
     *
     * @return bool
     *
     * @since 1.0.0
     */
    public static function isNoPublicReleaseStatus(int $statusCode): bool
    {
        return $statusCode === 404;
    }

    /**
     * Update Manager - Is Check Stale.
     *
     * A missing, unreadable, or future time counts as stale, so a clock correction
     * cannot keep an old release on the About tab.
     *
     * @param string|null $checkedAt - Saved check time.
     * @param int         $now       - Current Unix timestamp.
     *
     * @return bool
     *
     * @since 1.4.1
     */
    public static function isCheckStale(?string $checkedAt, int $now): bool
    {
        return self::isOlderThan($checkedAt, $now, self::RECHECK_MAX_AGE_SECONDS);
    }

    /**
     * Update Manager - Is Trusted Fetch Site.
     *
     * The page-load recheck changes saved state on a GET, so a link or image on
     * another site must not start it. A browser that sends no Sec-Fetch-Site
     * header gets no page-load recheck; Check Now and the scheduled check still
     * work there.
     *
     * @param string|null $fetchSite - Sec-Fetch-Site request header.
     *
     * @return bool
     *
     * @since 1.4.1
     */
    public static function isTrustedFetchSite(?string $fetchSite): bool
    {
        return $fetchSite === 'same-origin' || $fetchSite === 'none';
    }

    /**
     * Update Manager - Should Recheck On Load.
     *
     * Only a plain page load opened from this page or by the user, by a user
     * allowed to use Check Now, rechecks, while update checks are on, the saved
     * check is stale, no recent self-update result would be cleared, and the
     * last page-load try is past the retry wait.
     *
     * @param bool        $updatesAvailable - Whether this package has GitHub update checks.
     * @param bool        $canManageUpdates - Whether the user may check for and install updates.
     * @param string      $requestMethod    - HTTP request method.
     * @param string|null $fetchSite        - Sec-Fetch-Site request header.
     * @param string|null $actionError      - Error from an update action on this request.
     * @param array|null  $status           - Saved self-update status.
     * @param string      $checkFrequency   - Configured update check frequency.
     * @param string|null $checkedAt        - Saved check time.
     * @param string|null $lastAttemptAt    - Start time of the last page-load recheck.
     * @param int         $now              - Current Unix timestamp.
     *
     * @return bool
     *
     * @since 1.4.1
     */
    public static function shouldRecheckOnLoad(
        bool $updatesAvailable,
        bool $canManageUpdates,
        string $requestMethod,
        ?string $fetchSite,
        ?string $actionError,
        ?array $status,
        string $checkFrequency,
        ?string $checkedAt,
        ?string $lastAttemptAt,
        int $now,
    ): bool {
        return $updatesAvailable
            && $canManageUpdates
            && $requestMethod === 'GET'
            && self::isTrustedFetchSite($fetchSite)
            && $actionError === null
            && self::statusAllowsRecheck($status, $now)
            && $checkFrequency !== 'never'
            && self::isCheckStale($checkedAt, $now)
            && self::isOlderThan($lastAttemptAt, $now, self::RECHECK_RETRY_SECONDS);
    }

    /**
     * Update Manager - Release Lock Wait Seconds.
     *
     * A page-load check gives up at once, so the About tab never waits behind
     * another check or install.
     *
     * @param bool $pageLoad - Whether the About tab started the check when it opened.
     *
     * @return int
     *
     * @since 1.4.1
     */
    public static function releaseLockWaitSeconds(bool $pageLoad): int
    {
        return $pageLoad ? 0 : ReleaseUpdateLockRunner::RELEASE_LOCK_TIMEOUT_SECONDS;
    }

    /**
     * Update Manager - Is Release Lock Free.
     *
     * A slow or waiting install still holds the lock, so the About tab and its
     * poll use this to tell it from a stopped one. A lock that cannot be opened
     * counts as held, so a live install is never shown as stopped.
     *
     * @param string $path - Release lock path.
     *
     * @return bool
     *
     * @since 1.4.1
     */
    public static function isReleaseLockFree(string $path = PackagePaths::RELEASE_LOCK_FILE): bool
    {
        $releaseLockProbe = new FileLock($path);

        try {
            $releaseLockFree = $releaseLockProbe->acquire(0);
        } catch (Throwable) {
            $releaseLockFree = false;
        }

        $releaseLockProbe->release();

        return $releaseLockFree;
    }

    /**
     * Update Manager - Record Recheck Attempt.
     *
     * The time is saved whatever the check's result, so a check that fails or is
     * stopped still makes the next page loads wait.
     *
     * @param int    $now  - Current Unix timestamp.
     * @param string $path - Attempt file path.
     *
     * @return void
     *
     * @throws RuntimeException When the attempt file cannot be written.
     *
     * @since 1.4.1
     */
    public static function recordRecheckAttempt(int $now, string $path = PackagePaths::RECHECK_ATTEMPT_FILE): void
    {
        self::writeJsonAtomically($path, [
            'attempted_at' => gmdate(DATE_ATOM, $now),
        ]);
    }

    /**
     * Update Manager - Read Recheck Attempt.
     *
     * A missing or unreadable file counts as no attempt, so a damaged file never
     * blocks the About tab's recheck for good.
     *
     * @param string $path - Attempt file path.
     *
     * @return string|null
     *
     * @since 1.4.1
     */
    public static function readRecheckAttempt(string $path = PackagePaths::RECHECK_ATTEMPT_FILE): ?string
    {
        if (is_readable($path) === false) {
            return null;
        }

        try {
            $attempt = self::readJsonObject($path, self::translate('saved_update_check_state_unreadable'));
        } catch (RuntimeException) {
            return null;
        }

        $attemptedAt = $attempt['attempted_at'] ?? null;

        return is_string($attemptedAt) && $attemptedAt !== '' ? $attemptedAt : null;
    }

    /**
     * Update Manager - Read State After Recheck.
     *
     * The check may remove or settle the self-update status even when it then
     * fails, so the status is always read again. Only a successful check
     * replaces the state.
     *
     * @param int         $returnCode       - Exit code of the recheck command.
     * @param array       $previousState    - Update-check state read before the recheck.
     * @param string      $updatesFile      - Updates file path.
     * @param string      $statusFile       - Status file path.
     * @param string|null $installedVersion - Installed version, or null to read it from pfSense.
     *
     * @return array{state: array, status: array|null}
     *
     * @since 1.4.1
     */
    public static function readStateAfterRecheck(
        int $returnCode,
        array $previousState,
        string $updatesFile = PackagePaths::UPDATES_FILE,
        string $statusFile = PackagePaths::UPDATE_STATUS_FILE,
        ?string $installedVersion = null,
    ): array {
        $state = $previousState;

        if ($returnCode === 0) {
            try {
                $state = self::readUpdatesState($updatesFile);
            } catch (Throwable) {
                // The state read before the recheck stays on the page.
            }
        }

        try {
            $status = self::readStatusState($statusFile, $installedVersion);
        } catch (Throwable) {
            $status = null;
        }

        return [
            'state' => $state,
            'status' => $status,
        ];
    }

    /**
     * Update Manager - Update Actions.
     *
     * A running status hides Update to so no job overwrites a live install. It
     * shows Check Now, even under Never, only after no progress with the lock free;
     * a slow or waiting install keeps that lock and shows neither button.
     *
     * @param array|null $status          - Saved self-update status.
     * @param bool       $updateAvailable - Whether a newer release is offered.
     * @param bool       $releaseLockFree - Whether no check or install holds the release lock.
     * @param int        $now             - Current Unix timestamp.
     *
     * @return array{updateTo: bool, checkNow: bool}
     *
     * @since 1.4.1
     */
    public static function updateActions(?array $status, bool $updateAvailable, bool $releaseLockFree, int $now): array
    {
        $statusState = is_array($status) ? ($status['state'] ?? null) : null;

        if ($statusState === 'running') {
            return [
                'updateTo' => false,
                'checkNow' => self::isStoppedInstall($status, $releaseLockFree, $now),
            ];
        }

        $updateTo = $updateAvailable && $statusState !== 'succeeded';

        return [
            'updateTo' => $updateTo,
            'checkNow' => $updateTo === false,
        ];
    }

    /**
     * Update Manager - Status For Display.
     *
     * A stopped install's running status stays saved until a check settles it, so
     * the page would otherwise spin and poll forever. Check Now's test keeps a live
     * install that holds the release lock on its progress.
     *
     * @param array|null $status          - Saved self-update status.
     * @param bool       $releaseLockFree - Whether no check or install holds the release lock.
     * @param int        $now             - Current Unix timestamp.
     *
     * @return array|null
     *
     * @since 1.4.1
     */
    public static function statusForDisplay(?array $status, bool $releaseLockFree, int $now): ?array
    {
        if (self::isStoppedInstall($status, $releaseLockFree, $now) === false) {
            return $status;
        }

        return [
            'state' => 'failed',
            'message' => self::translate('update_stopped_before_finish'),
        ] + $status;
    }

    /**
     * Update Manager - Is Stale Running Status.
     *
     * A real install holds the release lock for its whole run. Only a job still
     * waiting for that lock runs without it, so a running status with no progress
     * for twice the lock wait was left by a stopped install.
     *
     * @param array $status - Saved self-update status.
     * @param int   $now    - Current Unix timestamp.
     *
     * @return bool
     *
     * @since 1.4.1
     */
    public static function isStaleRunningStatus(array $status, int $now): bool
    {
        $statusUpdatedAt = $status['updated_at'] ?? $status['started_at'] ?? null;

        return self::isOlderThan(
            is_string($statusUpdatedAt) ? $statusUpdatedAt : null,
            $now,
            self::STALE_RUNNING_STATUS_SECONDS,
        );
    }

    /**
     * Update Manager - Assert Environment.
     *
     * Fixed system includes provide configuration, proxy, notice, and logging
     * functions without loading package integration side effects.
     *
     * @return void
     *
     * @throws RuntimeException When the host lacks a required pfSense boundary.
     *
     * @since 1.0.0
     */
    public static function assertEnvironment(): void
    {
        if (self::isAvailable() === false) {
            throw new RuntimeException(self::translate('update_checks_unavailable_repository'));
        }

        Platform::adapter()->assertUpdateEnvironment();
    }

    /**
     * Update Manager - Check.
     *
     * Fetches the latest release, preserves normalized state, and creates at most
     * one notice for each newly observed version when the caller requests one.
     *
     * @param bool $remoteNotifications - Whether remote notice delivery is enabled.
     * @param bool $fileNotice - Whether to file a new-version notice.
     * @param bool $markNotified - Whether a check that files no notice records the release as seen.
     *
     * @return array
     *
     * @throws Throwable When release or state processing fails.
     *
     * @since 1.0.0
     * @since 1.3.0
     */
    public function check(bool $remoteNotifications, bool $fileNotice, bool $markNotified = true): array
    {
        $this->clearStatus();

        $state = self::readUpdatesState($this->updatesFile);
        $checkedAt = gmdate(DATE_ATOM);

        try {
            $release = $this->releaseSource->fetchLatestRelease();

            // GitHub publishes the release before its build attaches the package. A newer
            // release that can't be installed yet stays unseen until its files are there.
            if (
                self::isNewerVersion($this->installedVersion, $release['version'])
                && $this->releaseInstallable($release) === false
            ) {
                $state['checked_at'] = $checkedAt;
                $state['last_error'] = null;

                self::writeJsonAtomically($this->updatesFile, $state);

                return $state;
            }

            $state = [
                'checked_at' => $checkedAt,
                'latest_version' => $release['version'],
                'tag' => $release['tag'],
                'release_url' => $release['release_url'],
                'published_at' => $release['published_at'],
                'notified_version' => $state['notified_version'],
                'last_error' => null,
            ];
            $state = self::synchronizeNotice(
                $state,
                $this->installedVersion,
                $release['version'],
                $remoteNotifications,
                $fileNotice,
                $markNotified,
            );

            self::writeJsonAtomically($this->updatesFile, $state);

            return $state;
        } catch (Throwable $throwable) {
            if (
                $throwable instanceof RuntimeException
                && self::isNoPublicReleaseStatus($throwable->getCode())
            ) {
                $state = [
                    'checked_at' => $checkedAt,
                    'latest_version' => null,
                    'tag' => null,
                    'release_url' => null,
                    'published_at' => null,
                    'notified_version' => $state['notified_version'],
                    'last_error' => null,
                ];

                self::writeJsonAtomically($this->updatesFile, $state);

                return $state;
            }

            $state['checked_at'] = $checkedAt;
            $state['last_error'] = $throwable->getMessage();

            self::writeJsonAtomically($this->updatesFile, $state);
            $this->logFailure($throwable);

            throw $throwable;
        }
    }

    /**
     * Update Manager - Release Installable.
     *
     * Applies the self-update's own asset and signature rules, so a release is
     * offered only once its package, checksum, and required signature are attached.
     *
     * @param array $release - Parsed release.
     *
     * @return bool
     *
     * @since 1.3.2
     */
    public function releaseInstallable(array $release): bool
    {
        try {
            $assets = self::selectUpdateAssets($release, $this->releaseSource->assetUrlPrefix());

            self::assertSignatureRequirements($assets, self::readSigningKeys($this->signingKeysFile));
        } catch (Throwable) {
            return false;
        }

        return true;
    }

    /**
     * Update Manager - Cron Fields.
     *
     * Stable random components are shared across daily, weekly, and monthly
     * frequencies so changing the setting never redraws the schedule.
     *
     * @param string $frequency - Daily, weekly, monthly, or never.
     * @param array $schedule - Stable random schedule values.
     *
     * @return array{string, string, string, string, string}|null
     *
     * @since 1.0.0
     */
    public static function cronFields(string $frequency, array $schedule): ?array
    {
        $minute = (string) $schedule['minute'];
        $hour = (string) $schedule['hour'];

        return match ($frequency) {
            'daily' => [$minute, $hour, '*', '*', '*'],
            'weekly' => [$minute, $hour, '*', '*', (string) $schedule['weekday']],
            'monthly' => [$minute, $hour, (string) $schedule['monthday'], '*', '*'],
            'never' => null,
            default => [$minute, $hour, '*', '*', (string) $schedule['weekday']],
        };
    }

    /**
     * Update Manager - Installed Version.
     *
     * The installed-package record is authoritative, with shipped package metadata
     * serving as the lifecycle fallback used by the About page and CLI.
     *
     * @return string|null
     *
     * @since 1.0.0
     */
    public static function installedVersion(): ?string
    {
        foreach (Platform::adapter()->installedPackages() as $installedPackage) {
            if (
                !is_array($installedPackage)
                || ($installedPackage['name'] ?? null) !== 'Sinkhole'
            ) {
                continue;
            }

            $installedPackageVersion = $installedPackage['version'] ?? null;

            if (is_string($installedPackageVersion) && $installedPackageVersion !== '') {
                return $installedPackageVersion;
            }
        }

        $packageInfoPath = self::PACKAGE_DATA_DIRECTORY . '/info.xml';

        if (is_readable($packageInfoPath) === false) {
            return null;
        }

        $packageInfo = Platform::adapter()->parsePackageXml($packageInfoPath, 'pfsensepkgs');
        $packageInfoPackage = is_array($packageInfo)
            ? ($packageInfo['package'] ?? null)
            : null;

        if (!is_array($packageInfoPackage)) {
            return null;
        }

        $packageInfoVersion = $packageInfoPackage['version'] ?? null;

        if (!is_string($packageInfoVersion)) {
            $packageInfoPackageFirst = $packageInfoPackage[0] ?? null;
            $packageInfoVersion = is_array($packageInfoPackageFirst)
                ? ($packageInfoPackageFirst['version'] ?? null)
                : null;
        }

        return is_string($packageInfoVersion) && $packageInfoVersion !== ''
            ? $packageInfoVersion
            : null;
    }

    /**
     * Update Manager - Is Allowed Asset URL.
     *
     * Production accepts only the Sinkhole GitHub release download path. The CLI
     * may supply one explicit test prefix for an isolated fake release server.
     *
     * @param string $url - Asset URL.
     * @param string $downloadPrefix - Allowed prefix.
     *
     * @return bool
     *
     * @since 1.0.0
     */
    public static function isAllowedAssetUrl(
        string $url,
        string $downloadPrefix = self::DOWNLOAD_PREFIX,
    ): bool {
        return $downloadPrefix !== '' && str_starts_with($url, $downloadPrefix);
    }

    /**
     * Update Manager - Is Newer Version.
     *
     * Git tags may carry one leading letter while package metadata stores the
     * semantic version alone, so both values are normalized first.
     *
     * @param string $installedVersion - Installed version.
     * @param string $latestVersion - Latest release version.
     *
     * @return bool
     *
     * @since 1.0.0
     */
    public static function isNewerVersion(
        string $installedVersion,
        string $latestVersion,
    ): bool {
        $normalizedInstalledVersion = self::normalizeVersion($installedVersion);
        $normalizedLatestVersion = self::normalizeVersion($latestVersion);

        return version_compare(
            $normalizedLatestVersion,
            $normalizedInstalledVersion,
            '>',
        );
    }

    /**
     * Update Manager - Queue Self Update.
     *
     * A queued state closes the detached-launch race so status polling begins
     * before the background CLI has loaded package classes.
     *
     * @param string|null $version - Expected version from the last check.
     * @param string $path - Status file path.
     *
     * @return void
     *
     * @since 1.0.0
     */
    public static function queueSelfUpdate(
        ?string $version,
        string $path = PackagePaths::UPDATE_STATUS_FILE,
    ): void {
        $timestamp = gmdate(DATE_ATOM);

        self::writeJsonAtomically($path, [
            'state' => 'running',
            'message' => self::translate('update_starting'),
            'version' => $version,
            'started_at' => $timestamp,
            'updated_at' => $timestamp,
            'finished_at' => null,
        ]);
    }

    /**
     * Update Manager - Mark Queued Self Update Waiting.
     *
     * Preserves the queued version and start time while the release operation
     * waits for a list, IP, or Bypass update to release the package lock.
     *
     * @param string $message - Complete localized waiting message.
     * @param string $path - Status file path.
     *
     * @return void
     *
     * @since 1.3.0
     */
    public static function markQueuedSelfUpdateWaiting(
        string $message,
        string $path = PackagePaths::UPDATE_STATUS_FILE,
    ): void {
        $timestamp = gmdate(DATE_ATOM);
        $queuedState = null;

        try {
            if (is_readable($path)) {
                $queuedState = self::readJsonObject(
                    $path,
                    self::translate('saved_self_update_status_unreadable'),
                );
            }
        } catch (Throwable) {
            // A fresh running state safely replaces malformed queued state.
        }

        self::writeJsonAtomically($path, [
            'state' => 'running',
            'message' => $message,
            'version' => is_array($queuedState)
                ? ($queuedState['version'] ?? null)
                : null,
            'started_at' => is_array($queuedState)
                ? ($queuedState['started_at'] ?? $timestamp)
                : $timestamp,
            'updated_at' => $timestamp,
            'finished_at' => null,
        ]);
    }

    /**
     * Update Manager - Fail Queued Self Update.
     *
     * Environment and lock failures happen before selfUpdate() writes normal
     * progress, so the polling WebGUI receives a terminal failure state here.
     *
     * @param string $message - Complete localized failure.
     * @param string $path - Status file path.
     *
     * @return void
     *
     * @since 1.0.0
     */
    public static function failQueuedSelfUpdate(
        string $message,
        string $path = PackagePaths::UPDATE_STATUS_FILE,
    ): void {
        $timestamp = gmdate(DATE_ATOM);
        $queuedState = null;

        try {
            $queuedState = self::readStatusState($path);
        } catch (Throwable) {
            // A fresh terminal state safely replaces malformed queued state.
        }

        self::writeJsonAtomically($path, [
            'state' => 'failed',
            'message' => $message,
            'version' => is_array($queuedState)
                ? ($queuedState['version'] ?? null)
                : null,
            'started_at' => is_array($queuedState)
                ? ($queuedState['started_at'] ?? $timestamp)
                : $timestamp,
            'updated_at' => $timestamp,
            'finished_at' => $timestamp,
        ]);
    }

    /**
     * Update Manager - Read Status State.
     *
     * The About page and its polling request share the same normalized read.
     * Missing state means no detached update has reported progress. A running
     * install whose version pfSense now reports as installed is settled as
     * succeeded, because pkg add -f can replace the package before the
     * detached update writes its own final state.
     *
     * @param string $path - Status file path.
     * @param string|null $installedVersion - Installed version, or null to read it from pfSense.
     *
     * @return array|null
     *
     * @throws RuntimeException When saved status is malformed.
     *
     * @since 1.0.0
     */
    public static function readStatusState(
        string $path = PackagePaths::UPDATE_STATUS_FILE,
        ?string $installedVersion = null,
    ): ?array {
        if (is_readable($path) === false) {
            return null;
        }

        $status = self::readJsonObject(
            $path,
            self::translate('saved_self_update_status_unreadable'),
        );

        return self::settleInstalledSelfUpdate($status, $path, $installedVersion);
    }

    /**
     * Update Manager - Read Updates State.
     *
     * Missing release state returns a complete null-filled shape. Stored values are
     * normalized before callers compare or render them.
     *
     * @param string $path - Updates file path.
     *
     * @return array
     *
     * @throws RuntimeException When saved release state is malformed.
     *
     * @since 1.0.0
     */
    public static function readUpdatesState(
        string $path = PackagePaths::UPDATES_FILE,
    ): array {
        $state = [
            'checked_at' => null,
            'latest_version' => null,
            'tag' => null,
            'release_url' => null,
            'published_at' => null,
            'notified_version' => null,
            'last_error' => null,
        ];

        if (is_readable($path) === false) {
            return $state;
        }

        $storedState = self::readJsonObject(
            $path,
            self::translate('saved_update_check_state_unreadable'),
        );

        foreach (array_keys($state) as $key) {
            $storedValue = $storedState[$key] ?? null;
            $state[$key] = is_string($storedValue) && $storedValue !== ''
                ? $storedValue
                : null;
        }

        return $state;
    }

    /**
     * Update Manager - Read Signing Keys.
     *
     * A missing or comment-only trust file permits unsigned releases. Any malformed
     * non-comment line fails closed before release assets are downloaded.
     *
     * @param string $path - Signing key file path.
     *
     * @return list<string>
     *
     * @throws RuntimeException When an existing key file is invalid.
     *
     * @since 1.0.0
     */
    public static function readSigningKeys(string $path): array
    {
        if (file_exists($path) === false) {
            return [];
        }

        if (is_readable($path) === false) {
            throw new RuntimeException(self::translate('signing_key_file_invalid'));
        }

        $contents = @file_get_contents($path);

        if (!is_string($contents)) {
            throw new RuntimeException(self::translate('signing_key_file_invalid'));
        }

        $keys = [];

        foreach (explode("\n", $contents) as $line) {
            $line = trim(str_replace("\r", '', $line));

            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }

            if (
                preg_match(
                    '/^ssh-ed25519\s+(AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+\/]{43})(?:\s.*)?$/',
                    $line,
                    $matches,
                ) !== 1
            ) {
                throw new RuntimeException(self::translate('signing_key_file_invalid'));
            }

            $key = $matches[1];
            $decodedKey = base64_decode($key, true);

            if (!is_string($decodedKey) || strlen($decodedKey) !== 51) {
                throw new RuntimeException(self::translate('signing_key_file_invalid'));
            }

            $keys[] = $key;
        }

        return $keys;
    }

    /**
     * Update Manager - Allowed Signers Content.
     *
     * Each key is restricted to the package principal and signature namespace so a
     * signature created for another product or purpose cannot authorize an update.
     *
     * @param list<string> $keys - Trusted Ed25519 public key data.
     *
     * @return string
     *
     * @since 1.0.0
     */
    public static function allowedSignersContent(array $keys): string
    {
        $content = '';

        foreach ($keys as $key) {
            $content .= self::PACKAGE_NAME
                . ' namespaces="'
                . self::PACKAGE_NAME
                . '" ssh-ed25519 '
                . $key
                . "\n";
        }

        return $content;
    }

    /**
     * Update Manager - Select Update Assets.
     *
     * The API digest wins over a checksum asset. Every selected URL must remain
     * under the exact configured release-download prefix.
     *
     * @param array $release - Parsed release.
     * @param string $downloadPrefix - Allowed asset URL prefix.
     *
     * @return array{package: array, digest: string|null, checksum: array|null, signature: array|null}
     *
     * @throws RuntimeException When required assets or URLs are invalid.
     *
     * @since 1.0.0
     */
    public static function selectUpdateAssets(
        array $release,
        string $downloadPrefix = self::DOWNLOAD_PREFIX,
    ): array {
        $version = (string) ($release['version'] ?? '');
        $packageAssetName = self::PACKAGE_NAME . '-' . $version . '.pkg';
        $checksumAssetName = $packageAssetName . '.sha256';
        $signatureAssetName = $packageAssetName . '.sig';
        $packageAsset = null;
        $checksumAsset = null;
        $signatureAsset = null;
        $releaseAssets = is_array($release['assets'] ?? null)
            ? $release['assets']
            : [];

        foreach ($releaseAssets as $asset) {
            if (!is_array($asset)) {
                continue;
            }

            $assetName = $asset['name'] ?? null;

            if ($assetName === $packageAssetName) {
                $packageAsset = $asset;
            } elseif ($assetName === $checksumAssetName) {
                $checksumAsset = $asset;
            } elseif ($assetName === $signatureAssetName) {
                $signatureAsset = $asset;
            }
        }

        if (!is_array($packageAsset)) {
            throw new RuntimeException(self::translate(
                'package_asset_missing',
                [$packageAssetName],
            ));
        }

        $packageAssetUrl = $packageAsset['url'] ?? null;

        if (
            !is_string($packageAssetUrl)
            || self::isAllowedAssetUrl($packageAssetUrl, $downloadPrefix) === false
        ) {
            throw new RuntimeException(self::translate('asset_url_untrusted'));
        }

        if (is_array($signatureAsset)) {
            $signatureAssetUrl = $signatureAsset['url'] ?? null;

            if (
                !is_string($signatureAssetUrl)
                || self::isAllowedAssetUrl($signatureAssetUrl, $downloadPrefix) === false
            ) {
                throw new RuntimeException(self::translate('asset_url_untrusted'));
            }
        }

        $packageDigest = $packageAsset['digest'] ?? null;

        if (
            is_string($packageDigest)
            && preg_match('/^sha256:[a-fA-F0-9]{64}$/', $packageDigest) === 1
        ) {
            return [
                'package' => $packageAsset,
                'digest' => $packageDigest,
                'checksum' => null,
                'signature' => $signatureAsset,
            ];
        }

        if (!is_array($checksumAsset)) {
            throw new RuntimeException(self::translate(
                'digest_or_checksum_missing',
                [$checksumAssetName],
            ));
        }

        $checksumAssetUrl = $checksumAsset['url'] ?? null;

        if (
            !is_string($checksumAssetUrl)
            || self::isAllowedAssetUrl($checksumAssetUrl, $downloadPrefix) === false
        ) {
            throw new RuntimeException(self::translate('asset_url_untrusted'));
        }

        return [
            'package' => $packageAsset,
            'digest' => null,
            'checksum' => $checksumAsset,
            'signature' => $signatureAsset,
        ];
    }

    /**
     * Update Manager - Restore-Heal Metadata From Checksum.
     *
     * Builds the immutable package coordinates saved in configuration only when
     * the matching release checksum is a single verifiable SHA-256 value.
     *
     * @param string $version - Installed package version.
     * @param string $checksum - Hash-only checksum asset contents.
     * @param string $downloadPrefix - Allowed release asset URL prefix.
     *
     * @return array{version: string, file: string, url: string, sha256: string}|null
     *
     * @since 1.2.3
     */
    public static function restoreHealMetadataFromChecksum(
        string $version,
        string $checksum,
        string $downloadPrefix = self::DOWNLOAD_PREFIX,
    ): ?array {
        $normalizedVersion = self::restoreHealReleaseVersion($version);

        if (!is_string($normalizedVersion)) {
            return null;
        }

        $digest = self::checksumDigest($checksum);

        if (!is_string($digest)) {
            return null;
        }

        $packageFile = self::PACKAGE_NAME . '-' . $normalizedVersion . '.pkg';
        $packageUrl = GitHubReleaseSource::assetUrl($downloadPrefix, $normalizedVersion, $packageFile);

        if (self::isAllowedAssetUrl($packageUrl, $downloadPrefix) === false) {
            return null;
        }

        return [
            'version' => $normalizedVersion,
            'file' => $packageFile,
            'url' => $packageUrl,
            'sha256' => substr($digest, strlen('sha256:')),
        ];
    }

    /**
     * Update Manager - Restore-Heal Release Version.
     *
     * Normalizes only versions that can identify an immutable GitHub release so
     * Sync can reject development package versions without a network request.
     *
     * @param string $version - Installed package version.
     *
     * @return string|null
     *
     * @since 1.2.3
     */
    public static function restoreHealReleaseVersion(string $version): ?string
    {
        $normalizedVersion = self::normalizeVersion($version);

        if (
            preg_match(
                '/^[0-9]+(?:\.[0-9]+){1,3}(?:[-+][0-9A-Za-z.-]+)?$/',
                $normalizedVersion,
            ) !== 1
        ) {
            return null;
        }

        return $normalizedVersion;
    }

    /**
     * Update Manager - Fetch Restore-Heal Metadata.
     *
     * Downloads the installed release's pinned checksum through the same bounded,
     * proxy-aware transport used by self-update before configuration stores it.
     *
     * @return array{version: string, file: string, url: string, sha256: string}
     *
     * @throws RestoreHealReleaseNotVerifiableException When the installed release
     *     definitively has no usable checksum.
     * @throws Throwable When the checksum lookup fails transiently.
     *
     * @since 1.2.3
     */
    public function fetchRestoreHealMetadata(): array
    {
        $normalizedVersion = self::restoreHealReleaseVersion($this->installedVersion);

        if (!is_string($normalizedVersion)) {
            throw new RestoreHealReleaseNotVerifiableException(
                'The installed package version does not identify a release.',
            );
        }

        $packageFile = self::PACKAGE_NAME . '-' . $normalizedVersion . '.pkg';
        $checksumUrl = $this->releaseSource->releaseAssetUrl(
            $normalizedVersion,
            $packageFile . '.sha256',
        );

        if (self::isAllowedAssetUrl($checksumUrl, $this->releaseSource->assetUrlPrefix()) === false) {
            throw new RestoreHealReleaseNotVerifiableException(
                'The installed release checksum URL is not verifiable.',
            );
        }

        $temporaryDirectory = $this->createTemporaryDirectory();
        $checksumPath = $temporaryDirectory . '/' . $packageFile . '.sha256';

        try {
            try {
                $this->releaseSource->downloadAsset(
                    $checksumUrl,
                    $checksumPath,
                    self::AUXILIARY_DOWNLOAD_LIMIT,
                );
            } catch (RuntimeException $runtimeException) {
                if (self::isNoPublicReleaseStatus($runtimeException->getCode())) {
                    throw new RestoreHealReleaseNotVerifiableException(
                        'The installed release has no checksum asset.',
                        $runtimeException->getCode(),
                        $runtimeException,
                    );
                }

                throw $runtimeException;
            }

            $checksum = @file_get_contents($checksumPath);

            if (!is_string($checksum)) {
                $failureMessage = self::translate(
                    'release_asset_download_failed',
                    ['the checksum could not be read'],
                );

                throw new RuntimeException($failureMessage);
            }

            $metadata = self::restoreHealMetadataFromChecksum(
                $normalizedVersion,
                $checksum,
                $this->releaseSource->assetUrlPrefix(),
            );

            if (!is_array($metadata)) {
                throw new RestoreHealReleaseNotVerifiableException(
                    'The installed release checksum is not a usable SHA-256 value.',
                );
            }

            return $metadata;
        } finally {
            $this->removeTemporaryDirectory($temporaryDirectory);
        }
    }

    /**
     * Update Manager - Assert Signature Requirements.
     *
     * A configured signing key makes the matching detached signature mandatory.
     * Comment-only trust files deliberately preserve unsigned installation.
     *
     * @param array $assets - Selected package release assets.
     * @param list<string> $keys - Trusted signing keys.
     *
     * @return void
     *
     * @throws RuntimeException When a keyed release omits its signature.
     *
     * @since 1.0.0
     */
    public static function assertSignatureRequirements(array $assets, array $keys): void
    {
        if (count($keys) === 0 || is_array($assets['signature'] ?? null)) {
            return;
        }

        $package = $assets['package'] ?? null;
        $packageName = is_array($package) ? ($package['name'] ?? '') : '';
        $signatureAssetName = (string) $packageName . '.sig';

        throw new RuntimeException(self::translate(
            'signature_asset_missing',
            [$signatureAssetName],
        ));
    }

    /**
     * Update Manager - Verify Release Signature.
     *
     * OpenSSH verifies the package bytes from standard input before pkg reads any
     * archive metadata or attempts installation.
     *
     * @param string $packagePath - Downloaded package path.
     * @param string $signaturePath - Detached signature path.
     * @param list<string> $keys - Trusted signing keys.
     * @param string $directory - Private allowed-signers directory.
     *
     * @return void
     *
     * @throws RuntimeException When verification cannot complete successfully.
     *
     * @since 1.0.0
     */
    public function verifyReleaseSignature(
        string $packagePath,
        string $signaturePath,
        array $keys,
        string $directory,
    ): void {
        if (
            is_file($this->sshKeygenCommand) === false
            || is_executable($this->sshKeygenCommand) === false
        ) {
            throw new RuntimeException(self::translate('ssh_keygen_unavailable'));
        }

        $allowedSignersPath = $directory . '/allowed_signers';
        $allowedSignersContent = self::allowedSignersContent($keys);
        $allowedSignersBytes = @file_put_contents(
            $allowedSignersPath,
            $allowedSignersContent,
            LOCK_EX,
        );

        if (
            $allowedSignersBytes !== strlen($allowedSignersContent)
            || @chmod($allowedSignersPath, 0600) === false
        ) {
            throw new RuntimeException(self::translate('package_command_start_failed'));
        }

        $verificationResult = $this->runCommand([
            $this->sshKeygenCommand,
            '-Y',
            'verify',
            '-f',
            $allowedSignersPath,
            '-I',
            self::PACKAGE_NAME,
            '-n',
            self::PACKAGE_NAME,
            '-s',
            $signaturePath,
        ], $packagePath);

        if ($verificationResult['exit_code'] !== 0) {
            throw new RuntimeException(self::translate('release_signature_invalid'));
        }
    }

    /**
     * Update Manager - Self Update.
     *
     * The caller owns the package FileLock. Installation begins only after URL,
     * size, digest, optional signature, and package metadata verification.
     *
     * @param bool $remoteNotifications - Whether later notices may reach remote channels.
     *
     * @return array
     *
     * @throws Throwable When any update step fails.
     *
     * @since 1.0.0
     */
    public function selfUpdate(bool $remoteNotifications): array
    {
        $temporaryDirectory = null;
        $startedAt = gmdate(DATE_ATOM);

        $this->writeStatus(
            'running',
            self::translate('checking_latest_release'),
            null,
            $startedAt,
            null,
        );

        try {
            $signingKeys = self::readSigningKeys($this->signingKeysFile);
            $release = $this->releaseSource->fetchLatestRelease();
            $version = $release['version'];

            if (self::isNewerVersion($this->installedVersion, $version) === false) {
                $state = $this->saveReleaseState(
                    $release,
                    $version,
                    $remoteNotifications,
                );

                $this->writeStatus(
                    'succeeded',
                    self::translate('version_already_installed', [$version]),
                    $version,
                    $startedAt,
                    gmdate(DATE_ATOM),
                );

                return $state;
            }

            $assets = self::selectUpdateAssets($release, $this->releaseSource->assetUrlPrefix());

            self::assertSignatureRequirements($assets, $signingKeys);

            $temporaryDirectory = $this->createTemporaryDirectory();
            $packagePath = $temporaryDirectory . '/' . $assets['package']['name'];

            $this->writeStatus(
                'running',
                self::translate('downloading_version_checksum', [$version]),
                $version,
                $startedAt,
                null,
            );

            $this->releaseSource->downloadAsset(
                $assets['package']['url'],
                $packagePath,
                self::PACKAGE_DOWNLOAD_LIMIT,
            );

            $expectedDigest = $assets['digest'];

            if (is_array($assets['checksum'])) {
                $checksumPath = $temporaryDirectory . '/' . $assets['checksum']['name'];

                $this->releaseSource->downloadAsset(
                    $assets['checksum']['url'],
                    $checksumPath,
                    self::AUXILIARY_DOWNLOAD_LIMIT,
                );

                $checksumContents = @file_get_contents($checksumPath);
                $expectedDigest = is_string($checksumContents)
                    ? self::checksumDigest($checksumContents)
                    : null;
            }

            $this->writeStatus(
                'running',
                self::translate('verifying_version', [$version]),
                $version,
                $startedAt,
                null,
            );

            if (
                !is_string($expectedDigest)
                || self::verifyDigest($packagePath, $expectedDigest) === false
            ) {
                throw new RuntimeException(self::translate('package_digest_mismatch'));
            }

            if (count($signingKeys) > 0 && is_array($assets['signature'])) {
                $signaturePath = $temporaryDirectory . '/' . $assets['signature']['name'];

                $this->releaseSource->downloadAsset(
                    $assets['signature']['url'],
                    $signaturePath,
                    self::AUXILIARY_DOWNLOAD_LIMIT,
                );

                $this->verifyReleaseSignature(
                    $packagePath,
                    $signaturePath,
                    $signingKeys,
                    $temporaryDirectory,
                );
            }

            $this->verifyPackageMetadata($packagePath, $version);

            $this->writeStatus(
                'running',
                self::translate('installing_version', [$version]),
                $version,
                $startedAt,
                null,
            );

            $installResult = $this->runCommand([
                self::PKG_COMMAND,
                'add',
                '-f',
                $packagePath,
            ]);

            if ($installResult['exit_code'] !== 0) {
                throw new RuntimeException(self::translate(
                    'pkg_install_failed',
                    [$installResult['exit_code']],
                ));
            }

            try {
                RestoreHeal::storeVerifiedPackage($packagePath, self::PACKAGE_NAME, $version);
            } catch (Throwable $cacheThrowable) {
                $this->logFailure($cacheThrowable);
            }

            $state = $this->saveReleaseState(
                $release,
                $version,
                $remoteNotifications,
            );

            $this->writeStatus(
                'succeeded',
                self::translate('version_installed', [$version]),
                $version,
                $startedAt,
                gmdate(DATE_ATOM),
            );

            return $state;
        } catch (Throwable $throwable) {
            $this->writeStatus(
                'failed',
                $throwable->getMessage(),
                isset($version) && is_string($version) ? $version : null,
                $startedAt,
                gmdate(DATE_ATOM),
            );
            $this->logFailure($throwable);

            throw $throwable;
        } finally {
            if (is_string($temporaryDirectory)) {
                $this->removeTemporaryDirectory($temporaryDirectory);
            }
        }
    }

    /**
     * Update Manager - Stable Cron Schedule.
     *
     * Existing valid values win without consulting the random source. Production
     * uses random_int() while tests can provide deterministic values.
     *
     * @param array $storedSchedule - Previously stored schedule.
     * @param callable|null $randomInteger - Optional integer generator.
     *
     * @return array{minute: int, hour: int, weekday: int, monthday: int}
     *
     * @since 1.0.0
     */
    public static function stableCronSchedule(
        array $storedSchedule,
        ?callable $randomInteger = null,
    ): array {
        $ranges = [
            'minute' => [0, 59],
            'hour' => [0, 23],
            'weekday' => [0, 6],
            'monthday' => [1, 28],
        ];
        $schedule = [];
        $randomInteger ??= static fn (int $minimum, int $maximum): int => random_int(
            $minimum,
            $maximum,
        );

        foreach ($ranges as $key => $range) {
            $storedValue = $storedSchedule[$key] ?? null;
            $minimum = $range[0];
            $maximum = $range[1];

            if (
                (
                    is_int($storedValue)
                    || (is_string($storedValue) && ctype_digit($storedValue))
                )
                && (int) $storedValue >= $minimum
                && (int) $storedValue <= $maximum
            ) {
                $schedule[$key] = (int) $storedValue;
                continue;
            }

            $schedule[$key] = $randomInteger($minimum, $maximum);
        }

        return $schedule;
    }

    /**
     * Update Manager - Synchronize Notice.
     *
     * Each remote version creates at most one bell notice when requested. Manual
     * checks mark the version as notified without filing or sending it; page-load
     * checks mark nothing, so the scheduled check still announces it.
     *
     * @param array $state - Update state.
     * @param string $installedVersion - Installed version.
     * @param string $latestVersion - Latest release version.
     * @param bool $remoteNotifications - Whether remote delivery is enabled.
     * @param bool $fileNotice - Whether to file a new-version notice.
     * @param bool $markNotified - Whether a check that files no notice records the release as seen.
     *
     * @return array
     *
     * @since 1.0.0
     * @since 1.3.0
     */
    public static function synchronizeNotice(
        array $state,
        string $installedVersion,
        string $latestVersion,
        bool $remoteNotifications,
        bool $fileNotice,
        bool $markNotified = true,
    ): array {
        if (self::isNewerVersion($installedVersion, $latestVersion) === false) {
            Platform::adapter()->closeNotice(self::NOTICE_ID);

            return $state;
        }

        if (($state['notified_version'] ?? null) === $latestVersion) {
            return $state;
        }

        if ($fileNotice === false) {
            if ($markNotified) {
                $state['notified_version'] = $latestVersion;
            }

            return $state;
        }

        $state['notified_version'] = $latestVersion;

        Platform::adapter()->fileNotice(
            self::NOTICE_ID,
            self::translate('sinkhole_version_available', [$latestVersion]),
            'Sinkhole',
            self::ABOUT_PAGE,
            1,
            $remoteNotifications === false,
        );

        return $state;
    }

    /**
     * Update Manager - Checksum Digest.
     *
     * The checksum asset contains one hexadecimal hash only. Filenames and other
     * checksum formats fail closed.
     *
     * @param string $checksum - Checksum file contents.
     *
     * @return string|null
     *
     * @since 1.0.0
     */
    public static function checksumDigest(string $checksum): ?string
    {
        $normalizedChecksum = trim($checksum);

        if (preg_match('/^[a-fA-F0-9]{64}$/', $normalizedChecksum) !== 1) {
            return null;
        }

        return 'sha256:' . strtolower($normalizedChecksum);
    }

    /**
     * Update Manager - Verify Digest.
     *
     * A constant-time comparison verifies the downloaded package against the
     * digest supplied by GitHub or its hash-only checksum asset.
     *
     * @param string $packagePath - Downloaded package path.
     * @param string $digest - Expected digest.
     *
     * @return bool
     *
     * @since 1.0.0
     */
    public static function verifyDigest(string $packagePath, string $digest): bool
    {
        if (preg_match('/^sha256:([a-fA-F0-9]{64})$/', $digest, $matches) !== 1) {
            return false;
        }

        $actualDigest = hash_file('sha256', $packagePath);

        return is_string($actualDigest)
            && hash_equals(
                strtolower($matches[1]),
                strtolower($actualDigest),
            );
    }

    /**
     * Update Manager - Clear Status.
     *
     * The caller holds the release lock, which a live install keeps for its whole
     * run, so a running status that saved progress recently stays, an older one is
     * saved as failed, and every finished or unreadable status is removed.
     *
     * @return void
     *
     * @throws RuntimeException When a stopped install's status cannot be saved.
     *
     * @since 1.0.0
     * @private
     */
    private function clearStatus(): void
    {
        if (file_exists($this->statusFile) === false) {
            return;
        }

        try {
            $status = self::readJsonObject(
                $this->statusFile,
                self::translate('saved_self_update_status_unreadable'),
            );
        } catch (RuntimeException) {
            @unlink($this->statusFile);

            return;
        }

        // An install can finish before its process writes the final status, so a
        // running status for the installed version settles as succeeded first.
        $status = self::settleInstalledSelfUpdate($status, $this->statusFile, $this->installedVersion);

        if (($status['state'] ?? null) !== 'running') {
            @unlink($this->statusFile);

            return;
        }

        $now = time();

        if (self::isStaleRunningStatus($status, $now) === false) {
            return;
        }

        $statusVersion = $status['version'] ?? null;
        $statusStartedAt = $status['started_at'] ?? null;
        $finishedAt = gmdate(DATE_ATOM, $now);

        $this->writeStatus(
            'failed',
            self::translate('update_stopped_before_finish'),
            is_string($statusVersion) ? $statusVersion : null,
            is_string($statusStartedAt) ? $statusStartedAt : $finishedAt,
            $finishedAt,
        );
    }

    /**
     * Update Manager - Create Temporary Directory.
     *
     * Release artifacts and allowed signers remain inside one private random
     * directory that is removed after every success or failure.
     *
     * @return string
     *
     * @throws RuntimeException When the directory cannot be created.
     *
     * @since 1.0.0
     * @private
     */
    private function createTemporaryDirectory(): string
    {
        try {
            $suffix = bin2hex(random_bytes(16));
        } catch (Throwable $throwable) {
            throw new RuntimeException(
                self::translate('private_update_directory_failed'),
                0,
                $throwable,
            );
        }

        $temporaryDirectory = sys_get_temp_dir() . '/sinkhole-' . $suffix;

        if (mkdir($temporaryDirectory, 0700) === false) {
            throw new RuntimeException(self::translate('private_update_directory_failed'));
        }

        return $temporaryDirectory;
    }

    /**
     * Update Manager - Log Failure.
     *
     * Operator-visible failures reach pfSense's system log through the platform
     * adapter without recording release payloads, signing keys, or package contents.
     *
     * @param Throwable $throwable - Failure to log.
     *
     * @return void
     *
     * @since 1.0.0
     * @private
     */
    private function logFailure(Throwable $throwable): void
    {
        Platform::adapter()->systemLog('Sinkhole: ' . $throwable->getMessage());
    }

    /**
     * Update Manager - Normalize Version.
     *
     * Removes one optional Git tag prefix before semantic version comparison.
     * Whitespace surrounding package metadata is ignored.
     *
     * @param string $version - Package version or release tag.
     *
     * @return string
     *
     * @since 1.0.0
     * @private
     */
    private static function normalizeVersion(string $version): string
    {
        return preg_replace('/^[vV]/', '', trim($version), 1) ?? trim($version);
    }

    /**
     * Update Manager - Read JSON Object.
     *
     * Update state must decode to an object-like associative array rather than a
     * list so malformed local state never changes update decisions.
     *
     * @param string $path - JSON path.
     * @param string $errorMessage - Localized malformed-file message.
     *
     * @return array
     *
     * @throws RuntimeException When the file is not a JSON object.
     *
     * @since 1.0.0
     * @private
     */
    private static function readJsonObject(string $path, string $errorMessage): array
    {
        $contents = @file_get_contents($path);

        if (!is_string($contents)) {
            throw new RuntimeException($errorMessage);
        }

        try {
            $decoded = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $jsonException) {
            throw new RuntimeException($errorMessage, 0, $jsonException);
        }

        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new RuntimeException($errorMessage);
        }

        return $decoded;
    }

    /**
     * Update Manager - Remove Temporary Directory.
     *
     * Only fixed children of the exact random directory are unlinked before the
     * private update directory itself is removed.
     *
     * @param string $temporaryDirectory - Generated update directory.
     *
     * @return void
     *
     * @since 1.0.0
     * @private
     */
    private function removeTemporaryDirectory(string $temporaryDirectory): void
    {
        $entries = @scandir($temporaryDirectory);

        foreach (is_array($entries) ? $entries : [] as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }

            $entryPath = $temporaryDirectory . '/' . $entry;

            if (is_file($entryPath) || is_link($entryPath)) {
                @unlink($entryPath);
            }
        }

        @rmdir($temporaryDirectory);
    }

    /**
     * Update Manager - Run Command.
     *
     * Fixed executables receive separated arguments. Signature verification can
     * stream one reviewed package file through standard input.
     *
     * @param list<string> $command - Executable and arguments.
     * @param string|null $stdinPath - Optional standard-input file.
     *
     * @return array{exit_code: int, stdout: string, stderr: string}
     *
     * @throws RuntimeException When the process cannot start.
     *
     * @since 1.0.0
     * @private
     */
    private function runCommand(array $command, ?string $stdinPath = null): array
    {
        $descriptorSpecification = [
            0 => is_string($stdinPath)
                ? ['file', $stdinPath, 'r']
                : ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $pipes = [];
        $process = proc_open($command, $descriptorSpecification, $pipes);

        if (!is_resource($process)) {
            throw new RuntimeException(self::translate('package_command_start_failed'));
        }

        if ($stdinPath === null) {
            fclose($pipes[0]);
        }

        $standardOutput = stream_get_contents($pipes[1]);
        $standardError = stream_get_contents($pipes[2]);

        fclose($pipes[1]);
        fclose($pipes[2]);

        $exitCode = proc_close($process);

        return [
            'exit_code' => $exitCode,
            'stdout' => is_string($standardOutput) ? $standardOutput : '',
            'stderr' => is_string($standardError) ? $standardError : '',
        ];
    }

    /**
     * Update Manager - Save Release State.
     *
     * A successful install or no-op refreshes release metadata and closes a notice
     * once the effective installed version is current.
     *
     * @param array $release - Parsed release.
     * @param string $effectiveVersion - Version treated as installed.
     * @param bool $remoteNotifications - Whether remote notices are enabled.
     *
     * @return array
     *
     * @since 1.0.0
     * @private
     */
    private function saveReleaseState(
        array $release,
        string $effectiveVersion,
        bool $remoteNotifications,
    ): array {
        $previousState = self::readUpdatesState($this->updatesFile);
        $state = [
            'checked_at' => gmdate(DATE_ATOM),
            'latest_version' => $release['version'],
            'tag' => $release['tag'],
            'release_url' => $release['release_url'],
            'published_at' => $release['published_at'],
            'notified_version' => $previousState['notified_version'],
            'last_error' => null,
        ];
        $state = self::synchronizeNotice(
            $state,
            $effectiveVersion,
            $release['version'],
            $remoteNotifications,
            true,
        );

        self::writeJsonAtomically($this->updatesFile, $state);

        return $state;
    }

    /**
     * Update Manager - Settle Installed Self Update.
     *
     * pfSense records the new package version when pkg add -f finishes, so a
     * running install with that version is complete even if the detached update
     * never wrote its own final state.
     *
     * @param array $status - Saved status.
     * @param string $path - Status file path.
     * @param string|null $installedVersion - Installed version, or null to read it from pfSense.
     *
     * @return array
     *
     * @since 1.2.1
     * @private
     */
    private static function settleInstalledSelfUpdate(
        array $status,
        string $path,
        ?string $installedVersion,
    ): array {
        $statusVersion = $status['version'] ?? null;

        if (
            ($status['state'] ?? null) !== 'running'
            || !is_string($statusVersion)
            || $statusVersion === ''
        ) {
            return $status;
        }

        $installedVersion ??= self::installedVersion();

        if (
            !is_string($installedVersion)
            || self::normalizeVersion($installedVersion) !== self::normalizeVersion($statusVersion)
        ) {
            return $status;
        }

        $timestamp = gmdate(DATE_ATOM);
        $settledStatus = [
            'state' => 'succeeded',
            'message' => self::translate('version_installed', [$statusVersion]),
            'version' => $statusVersion,
            'started_at' => $status['started_at'] ?? $timestamp,
            'updated_at' => $timestamp,
            'finished_at' => $timestamp,
        ];

        try {
            self::writeJsonAtomically($path, $settledStatus);
        } catch (Throwable) {
            // The settled state is still returned when the status file can't be rewritten.
        }

        return $settledStatus;
    }

    /**
     * Update Manager - Status Allows Recheck.
     *
     * Recent progress blocks the recheck. A stopped install is allowed so the
     * check settles it, and a live one still holds the release lock, so it skips. A
     * check removes a finished result, so that result stays visible for an hour.
     *
     * @param array|null $status - Saved self-update status.
     * @param int        $now    - Current Unix timestamp.
     *
     * @return bool
     *
     * @since 1.4.1
     * @private
     */
    private static function statusAllowsRecheck(?array $status, int $now): bool
    {
        if ($status === null) {
            return true;
        }

        $statusState = $status['state'] ?? null;

        if ($statusState === 'running') {
            return self::isStaleRunningStatus($status, $now);
        }

        if ($statusState !== 'succeeded' && $statusState !== 'failed') {
            return false;
        }

        $statusFinishedAt = $status['finished_at'] ?? $status['updated_at'] ?? null;

        return self::isCheckStale(is_string($statusFinishedAt) ? $statusFinishedAt : null, $now);
    }

    /**
     * Update Manager - Is Stopped Install.
     *
     * Check Now and the shown status both use this, so the About tab never offers
     * Check Now for an install that it still shows as running.
     *
     * @param array|null $status          - Saved self-update status.
     * @param bool       $releaseLockFree - Whether no check or install holds the release lock.
     * @param int        $now             - Current Unix timestamp.
     *
     * @return bool
     *
     * @since 1.4.1
     * @private
     */
    private static function isStoppedInstall(?array $status, bool $releaseLockFree, int $now): bool
    {
        return is_array($status)
            && ($status['state'] ?? null) === 'running'
            && $releaseLockFree
            && self::isStaleRunningStatus($status, $now);
    }

    /**
     * Update Manager - Is Older Than.
     *
     * A missing, unreadable, or future time counts as old, so a clock fix can't
     * block a check. A backward jump can briefly count a just-queued self-update as
     * stopped until selfUpdate() saves its running status again.
     *
     * @param string|null $savedAt - Saved time.
     * @param int         $now     - Current Unix timestamp.
     * @param int         $maxAge  - Largest age in seconds that still counts as recent.
     *
     * @return bool
     *
     * @since 1.4.1
     * @private
     */
    private static function isOlderThan(?string $savedAt, int $now, int $maxAge): bool
    {
        if ($savedAt === null || $savedAt === '') {
            return true;
        }

        $savedTimestamp = strtotime($savedAt);

        if ($savedTimestamp === false) {
            return true;
        }

        $age = $now - $savedTimestamp;

        return $age < 0 || $age > $maxAge;
    }

    /**
     * Update Manager - Remove Stale Temporary Files.
     *
     * Only plain files named like this class's temp files and older than the temp
     * file age are removed, so folders, links, and live files always stay.
     *
     * @param string $directory - Folder that holds the update files.
     * @param int    $now       - Current Unix timestamp.
     *
     * @return void
     *
     * @since 1.4.1
     * @private
     */
    private static function removeStaleTemporaryFiles(string $directory, int $now): void
    {
        $entries = @scandir($directory);

        if ($entries === false) {
            return;
        }

        foreach ($entries as $entry) {
            if (preg_match('/^\.update-[A-Za-z0-9]{6,}$/', $entry) !== 1) {
                continue;
            }

            $entryPath = $directory . '/' . $entry;
            $entryStat = @lstat($entryPath);

            if (
                $entryStat === false
                || ($entryStat['mode'] & 0170000) !== 0100000
                || $now - $entryStat['mtime'] <= self::TEMPORARY_FILE_MAX_AGE_SECONDS
            ) {
                continue;
            }

            @unlink($entryPath);
        }
    }

    /**
     * Update Manager - Verify Package Metadata.
     *
     * pkg inspects the verified archive only after optional signature verification.
     * Both package name and version must match the selected release exactly.
     *
     * @param string $packagePath - Downloaded package path.
     * @param string $version - Expected version.
     *
     * @return void
     *
     * @throws RuntimeException When archive metadata does not match.
     *
     * @since 1.0.0
     * @private
     */
    private function verifyPackageMetadata(string $packagePath, string $version): void
    {
        $queryResult = $this->runCommand([
            self::PKG_COMMAND,
            'query',
            '-F',
            $packagePath,
            '%n %v',
        ]);
        $expectedMetadata = self::PACKAGE_NAME . ' ' . $version;
        $actualMetadata = trim($queryResult['stdout']);

        if (
            $queryResult['exit_code'] !== 0
            || $actualMetadata !== $expectedMetadata
        ) {
            throw new RuntimeException(self::translate('package_metadata_invalid'));
        }
    }

    /**
     * Update Manager - Write Status.
     *
     * The polling About tab consumes one complete atomic progress snapshot.
     * Finished timestamps distinguish terminal states from active work.
     *
     * @param string $state - Running, succeeded, or failed.
     * @param string $message - Localized status message.
     * @param string|null $version - Release version when known.
     * @param string $startedAt - Start timestamp.
     * @param string|null $finishedAt - Finish timestamp.
     *
     * @return void
     *
     * @since 1.0.0
     * @private
     */
    private function writeStatus(
        string $state,
        string $message,
        ?string $version,
        string $startedAt,
        ?string $finishedAt,
    ): void {
        self::writeJsonAtomically($this->statusFile, [
            'state' => $state,
            'message' => $message,
            'version' => $version,
            'started_at' => $startedAt,
            'updated_at' => gmdate(DATE_ATOM),
            'finished_at' => $finishedAt,
        ]);
    }

    /**
     * Update Manager - Write JSON Atomically.
     *
     * Update state uses private permissions and a same-directory rename so readers
     * never observe a partial JSON document.
     *
     * @param string $path - Destination path.
     * @param array $data - JSON object.
     *
     * @return void
     *
     * @throws RuntimeException When state cannot be replaced atomically.
     *
     * @since 1.0.0
     * @private
     */
    private static function writeJsonAtomically(string $path, array $data): void
    {
        $directory = dirname($path);

        if (!is_dir($directory) && mkdir($directory, 0700, true) === false) {
            throw new RuntimeException(self::translate('update_state_save_failed'));
        }

        @chmod($directory, 0700);

        self::removeStaleTemporaryFiles($directory, time());

        $temporaryPath = tempnam($directory, '.update-');

        if ($temporaryPath === false || chmod($temporaryPath, 0600) === false) {
            throw new RuntimeException(self::translate('update_state_save_failed'));
        }

        try {
            $encoded = json_encode(
                $data,
                JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR,
            );
        } catch (JsonException $jsonException) {
            @unlink($temporaryPath);

            throw new RuntimeException(
                self::translate('update_state_save_failed'),
                0,
                $jsonException,
            );
        }

        if (file_put_contents($temporaryPath, $encoded . PHP_EOL, LOCK_EX) === false) {
            @unlink($temporaryPath);

            throw new RuntimeException(self::translate('update_state_save_failed'));
        }

        if (rename($temporaryPath, $path) === false) {
            @unlink($temporaryPath);

            throw new RuntimeException(self::translate('update_state_save_failed'));
        }

        @chmod($path, 0600);
    }

    /**
     * Update Manager - Translate.
     *
     * Every operator-visible update message comes from Sinkhole's English source
     * catalog and follows the configured pfSense locale fallback.
     *
     * @param string $key - Stable catalog key.
     * @param array<int, scalar|null> $arguments - Positional arguments.
     *
     * @return string
     *
     * @since 1.0.0
     * @private
     */
    private static function translate(string $key, array $arguments = []): string
    {
        return Translator::translate($key, $arguments);
    }
}

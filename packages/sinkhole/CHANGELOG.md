# pfsense-pkg-sinkhole

## 1.4.7 - 2027-01-02

### UPDATED
- Nova 0.71.2 and `@cbnventures/docusaurus-preset-nova` 0.71.2, and updated documentation UI and error-page translations across all 17 non-English locales.

### FIXED
- Client map refreshes and boot-time restores now stage temporary files in the root-owned storage directory and verify the client directory mode without modifying existing directory permissions.
- WebGUI edit pages for lists, bypass lists, IP lists, alerts, and clients no longer save a new duplicate entry when a submitted form references an item that failed to load.
- Large multi-list builds now bound open chunk handles during domain and bypass merges so compilation does not exhaust file descriptors.

## 1.4.6 - 2027-01-01

### UPDATED
- Nova 0.71.1 and `@cbnventures/docusaurus-preset-nova` 0.71.1.

## 1.4.5 - 2026-12-26

### UPDATED
- Nova 0.70.2 and `@cbnventures/docusaurus-preset-nova` 0.70.2.
- The documentation site now serves project-specific Privacy Policy (`/privacy/`) and Terms of Use (`/terms/`) addenda in the footer and cookie window, replacing `/website-privacy/` with a redirect to `/privacy/`.

## 1.4.4 - 2026-12-25

### UPDATED
- Nova 0.70.1 and `@cbnventures/docusaurus-preset-nova` 0.70.1, removing the hardcoded CookieGate privacy policy date so the documentation site reads it from the Website Privacy Addendum.
- Local Nova linking script (`scripts/link-nova.mjs`) and conventions now support `NOVA_SKIP_LINK=1` to test against published npm packages.

## 1.4.3 - 2026-12-22

### UPDATED
- Tests now report code coverage with a 75% minimum and run once per check instead of twice, and the publish workflow writes a coverage badge.
- Nova 0.70.0 and `@cbnventures/docusaurus-preset-nova` 0.70.0, so the documentation site serves its own fonts instead of loading them from Google Fonts, and GitHub workflows now stop with a clear error when a required secret or variable is empty.

### ADDED
- The cookie window on the documentation site now links to a Website Privacy Addendum that explains what the site collects and how to change your choice.

## 1.4.2 - 2026-12-17

### UPDATED
- Nova 0.66.0 and `@cbnventures/docusaurus-preset-nova` 0.66.0 for CookieGate 2.0.0 compatibility on the documentation site, and normalized Markdown table formatting in translated documentation.

## 1.4.1 - 2026-12-17

### FIXED
- The About tab now shows a self-update that stopped partway, including one that stops while the tab is open, as "The update stopped before it finished." instead of a spinner and its last progress message, and stops checking for progress. It also no longer turns the update bar green or red while a self-update is still running, and a finished self-update now shows green even when an earlier update check failed.
- Update checks no longer delete the status of a self-update that is still running, so the About tab keeps showing its progress. A self-update that stopped partway, for example after a reboot, no longer hides Check Now, even when update checks are set to Never. Clicking Check Now, the next scheduled check, or the check when the About tab opens clears the stopped update. It counts as succeeded when pfSense already reports the new version, and as failed otherwise. After a failure, Update to is offered again so you can retry.
- The About tab rechecks GitHub when the saved update check is more than an hour old, so "Version X is available" and Update to X name the newest release. The recheck waits about 10 seconds at most and is limited to users allowed to use Check Now. It files no notice and leaves the next scheduled check to announce the release. If the check is stopped after about 10 seconds, or another check or install is already running, the tab waits 15 minutes before checking again. If the request to GitHub fails, that error is saved as the latest check, so the tab waits an hour. The recheck runs only when the browser reports that the tab was opened from pfSense itself or from a typed address or bookmark, so a link or image on another site can't start it. Browsers that don't send this report skip the recheck; Check Now and the scheduled check still work there. Every GitHub release lookup, including the scheduled check, now gives up after 6 seconds instead of 20, so a slow GitHub answer is saved as a failed check before the About tab stops its recheck. Package downloads still allow 20 seconds.
- Sinkhole now removes update temp files that an interrupted save left behind for more than an hour.

## 1.4.0 - 2026-12-16

### ADDED
- Bypass has a new Address Blocking setting under Providers in the Encrypted DNS section, chosen separately for Global and each network or device, that decides how Providers blocks addresses from Encrypted DNS lists. "Block every port" blocks them on every port as before and is the default for new installs and upgrades. "Block DNS ports only" blocks them only on TCP and UDP ports 53, 443, and 853, so services that share a CDN address with a listed provider stay reachable on other ports, though websites on that address still break over HTTPS on port 443. "Block names only" blocks the provider names in DNS without blocking their addresses. Tor and VPN list addresses stay blocked on every port. Status shows Global's choice, the All overview marks contexts that don't block every port, and the docs explain each choice and how to exempt a website by name with a pfSense host alias.

## 1.3.7 - 2026-12-12

### UPDATED
- Documentation dependency `glob` to 15.0.3.
- Nova 0.62.1 and `@cbnventures/docusaurus-preset-nova` 0.62.1, refreshing GitHub publish workflows, documentation conventions, and the 60-minute publish workflow timeout.

## 1.3.6 - 2026-12-09

### UPDATED
- Documentation replaces "scope" terminology with "context", renames the configuration guide to `/docs/configure/contexts/` across all 18 locales, and adds client redirects from `/docs/configure/scopes/`.
- Nova 0.61.1, which points the support request form at the `SPONSOR_EXEMPT` file and refreshes GitHub workflows, ignore rules, and repository conventions.

## 1.3.5 - 2026-11-27

### UPDATED
- The documentation site now loads Google Analytics and Microsoft Clarity directly instead of through Google Tag Manager and has its own fonts and colors, and the project uses Nova 0.54.0.

## 1.3.4 - 2026-11-24

### FIXED
- Plain-DNS redirect now allows direct port 53 queries to each selected interface whenever the DNS Resolver listens there, so isolated VLANs that block private-network destinations keep normal client DNS working after manual port-forward rules are removed.

## 1.3.3 - 2026-11-21

### UPDATED
- Nova 0.49.0, which type-checks the package's scripts and tests without `skipLibCheck` and keeps error stack traces on one line in non-interactive output such as CI logs.
- Package Manager listing and package description, which now match the project's short and long descriptions.
- pfSense configuration, cron, notice, and filter calls in the lifecycle hooks, CLI, pages, and settings helpers, which now all go through the platform adapter, while GitHub releases, MaxMind GeoLite2, the AdGuard registry, and the pfBlockerNG feed list each sit behind their own source adapter that reaches the network only through the download client. The package check fails when any other file makes those calls directly.

## 1.3.2 - 2026-11-19

### FIXED
- Check for Updates offers a new version only once its package, checksum, and signature are attached to the release, so Update never fails while a release is still being built.

## 1.3.1 - 2026-11-19

### UPDATED
- Lists manages every list source in DNS, Bypass, and IP tabs with a Used By column, and the Bypass and IP tabs only choose which lists each context uses.
- Global Bypass protection and Global IP blocking choose their own lists like every network and device; upgrading keeps the lists Global already used, so nothing changes until you edit it, and a list added later applies only where you select it.

## 1.3.0 - 2026-11-18

### UPDATED
- A manual Check for Updates on the About tab files no notice, since the About tab already shows the result, and later scheduled checks don't announce that version again.
- Networks and devices are defined on the new Clients tab, the lists and allowed domains each one uses are on Blocking (which replaces Scopes), and Lists only manages list sources.

### FIXED
- The allowed-domains boxes show the saved domains without an extra blank line at the end.
- Uninstalling Sinkhole with Keep Settings on removes its configuration-restore recovery job, so the package stays uninstalled instead of reinstalling itself within 15 minutes.
- The configuration-restore recovery job keeps a checksum-verified copy of the package, so a restore onto the same firewall can reinstall Sinkhole while offline, and a second run never starts while one is still working.
- Check for Updates on the About tab works while a list, IP, or Bypass update runs instead of failing with "Another package operation is already running", and an update installed from the About tab waits for that update to finish.

### ADDED
- A context row on Blocking, Services, SafeSearch, Alerts, Bypass, and IP switches between All, Global, each network, and each device, with a banner that names what you're editing and a choice that follows you between tabs.
- A device on Clients can hold several IP addresses, MAC addresses, and DHCP static mappings, so a device with more than one network adapter or a rotating private Wi-Fi address needs only one entry.
- Bypass protection and IP and country blocking have their own settings for Global, each network, and each device, with a device's settings taking precedence over its network's and a network's over Global; upgrading copies the current settings into every network and device.

## 1.2.3 - 2026-11-18

### UPDATED
- The About tab's tested releases include pfSense CE 2.9.1 and pfSense Plus 26.07.1, which both passed install, update, a blocking test, and removal end to end.

### FIXED
- A full configuration restore no longer leaves pfSense's false "has been removed" notice behind: on the same firewall Sinkhole replaces it with a notice that the package and its settings are unchanged, and on a new firewall Sinkhole reinstalls itself within 15 minutes from its checksum-verified release.

## 1.2.2 - 2026-11-18

### UPDATED
- Bypass firewall blocks (TLS and QUIC, Providers, Tor, and both VPN blocks) reject connections instead of silently dropping them, so a blocked client gets a TCP reset or ICMP unreachable and falls back to the firewall's resolver right away instead of waiting for a timeout.

## 1.2.1 - 2026-11-17

### FIXED
- An update installed from the About tab now shows as installed once pfSense reports the new version, instead of spinning on "Installing version" when the install replaced the package before the update could finish.
- IP lists published as one JSON object per line, such as the Spamhaus DROP feeds that the pfBlockerNG catalog now links to, load their networks from each "cidr" field instead of failing with "The download contains no valid IP networks."

## 1.2.0 - 2026-11-17

### UPDATED
- The Lists box on a network or device scope can be dragged taller to show more lists.
- Add from Catalog is now a button next to Add under the Lists, IP and Bypass tables, replacing the mostly empty panel at the bottom of each page.
- Block and Bypass names now load from a memory-mapped index, raising the limit from 2 million to 10 million unique names at about 18 bytes each, and Status shows Compiled Names against the limit.
- New lists, including ones added from the catalog, start with Global unticked.

### FIXED
- DNS Redirect loads its rules whenever Sinkhole and the DNS Resolver are running, even while pfBlockerNG or another script holds the Resolver's Python Module, and Status and the Bypass tab warn when Redirect is on but not loaded.
- Changing a list's URL now discards the copy saved from the old URL, even when the first download from the new URL fails.
- The notes under the Safe Addresses and Devices tables now show as info boxes below the panel, like the rest of pfSense.

### ADDED
- An Update Log on the Status page that follows each update live, from downloads through deploy, with no refreshing.
- Exempt Sources and Exempt Destinations for the Bypass blocks (TLS and QUIC, Providers, Tor, VPN providers, standard VPN ports), taking addresses, networks, or aliases.

## 1.1.0 - 2026-11-16

### UPDATED
- Sinkhole stays inactive while pfBlockerNG is installed and enabled, including when its DNSBL runs in Unbound mode.

### FIXED
- Korean on pfSense Plus (ko_KR) now shows Sinkhole's pages in Korean instead of English.

### ADDED
- A Resolver section on the General tab sets rebind exceptions (such as plex.direct) and the expired-answer lifetime and wait, written into Sinkhole's managed Custom options block.
- A SafeSearch tab locks Google (every country domain), YouTube (Moderate or Strict), Bing, DuckDuckGo, Brave Search, Startpage, Ecosia, Yandex and Pixabay into their safe modes per scope, and can block Qwant.

## 1.0.2 - 2026-11-11

### FIXED
- A failed RAM-disk boot restore is written to the system log under `sinkhole` and raises a pfSense notice once Sinkhole starts, instead of failing silently.

## 1.0.1 - 2026-11-10

### UPDATED
- Release packages are built, signed, and attached to the GitHub release by the same publish workflow that deploys the documentation.

## 1.0.0 - 2026-11-10

### ADDED
- One package that installs on any supported pfSense release, marked vital so pfSense upgrades keep it installed; remove it with pkg delete -f.
- A guard that leaves the DNS Resolver's Python module to pfBlockerNG's DNSBL when it owns it, and removal that restores the previous DNS Resolver settings, with a Keep Settings option that keeps lists and settings.
- A Status tab with the deployment, list update, scope, alert, Bypass, IP, and service state, and an About tab with the package version, project links, the pfSense releases each version was tested on, and ways to support the project.
- Alerts for blocked lookups on chosen lists, networks, or devices, sent once per device and domain through pfSense notifications.
- A Services tab that blocks whole services per scope from a public services registry, cached on the firewall so list updates never wait on the network.
- A catalog search for popular DNS and IP block lists, fetched at run time and shown as cards grouped by category or maintainer.
- Update checks that raise a pfSense notification and an Update button on the About tab that installs the latest release after checking its SHA-256 and its signature.
- Package-owned WebGUI, status, notification, and runtime translations for all 18 pfSense language choices.
- Saved copies of every list, so DNS answers from the last good data right after a DNS Resolver restart or a reboot, RAM-disk installs included, and a failed download keeps the previous copy.
- Network and device scopes, so each network gets the global lists plus its own and each device, matched by IP address, DHCP static mapping, or MAC address, gets its network's lists plus its own, with allowed domains at every level.
- IP and country blocking with IP lists and MaxMind GeoLite2 country data under the administrator's own license key, loaded into a Sinkhole firewall anchor that stays in place across filter reloads.
- A native installable pfSense package that blocks domains through the DNS Resolver using block lists in hosts, plain domain, and adblock formats, answers blocked names with 0.0.0.0 and ::, and loads new list data without restarting the DNS Resolver.
- A Bypass tab, with everything off by default, that keeps devices on chosen interfaces from going around Sinkhole: it can send plain DNS to the firewall, block DNS over TLS and QUIC to other servers, block encrypted-DNS providers, Tor relays and VPN providers from lists the admin adds by URL or from the Bypass catalog, block standard VPN ports, turn off Firefox's automatic DNS over HTTPS and iCloud Private Relay, and answer encrypted-DNS discovery.

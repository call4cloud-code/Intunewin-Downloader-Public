# Win32 app migration

For a trusted download, right-click the ZIP and select **Properties → Unblock → Apply**
if that option is shown. Extract the entire ZIP, then run **IntuneWin Downloader.exe**.
Keep the `App` folder beside the launcher.

The Migration tab uses .NET APIs to package the extracted installer in the app
itself.

## Migrate directly from the source

1. Open **Migration → Source apps** on the enrolled source device. The list
   uses the **Win32 apps** catalog and shows supported assigned updates as
   separate entries, including updates found in saved downloads. Use
   **Refresh updates** to check the device's policies again.
2. Check individual apps or choose **Select all**. With **Select all**,
   the run also includes assigned updates it discovers while checking the
   selected apps.
3. Sign in to the source and destination tenants, check both tenant IDs,
   and choose the download folder. Each device-code prompt has **Copy code**,
   **Open Microsoft sign-in**, and **Cancel**. Use **Settings** for tenant and public
   client overrides or to configure a destination app registration. Source
   Graph needs delegated `DeviceManagementApps.Read.All`. The destination
   needs `DeviceManagementApps.ReadWrite.All`.
4. Click **Migrate App**. The tool uses Safe
   Download with the device's Intune connection, exports into each app's
   `Export` folder, and uploads apps that have matching migration settings.
   Migration reads the source app's install and uninstall commands, detection
   rules, and requirement rules from Graph before requesting the corresponding
   content version from the enrolled device. If Graph cannot read a specific
   app, matching settings from the device or a saved download can still be
   used. Each row shows its current stage. The two workers share package bytes
   when the source returns the same SHA-256 digest. Each app keeps its own
   settings and output folder.
   Migration can reuse saved settings that match the downloaded app ID,
   source tenant, content version, and setup file. If a selected base app
   needs its own settings and the device supplies a
   verified assigned update, Migration can queue the update before downloading
   the base package. The update goes through the same download, export, and
   upload steps and is queued once. Skipped uploads show the reason and any
   update result under **View details**. A download with a known setup file can still be
   exported locally when its migration settings are missing.

When matching settings and an assigned update are unavailable, supported
per-machine MSI packages can use locally derived install and detection
settings. These use MSI product-code detection and a Windows 10 1607
minimum. A matching Patch My PC package uses the ScriptRunner commands
and keeps its packaged configuration.

Click **Activity** beside the spinner to see the batch progress ring and
each numbered app's current stage or result. A green check marks each app
that Intune confirmed was published. The processed count includes
published, skipped, and failed apps. The latest batch stays available after
it finishes. Use **Export report** to save a CSV of the batch results in
the download folder's `ToolLogs` subfolder.
The bottom log records migration milestones and skip reasons as they occur.
Migration checks the recorded app ID in the connected destination before
skipping an earlier upload. If Graph confirms the app is missing, migration
can recreate it. The old receipt is kept as archived history.
If Intune cannot provide or renew an upload location, migration makes one
more attempt with a fresh upload file in the same app and content version.

An assigned update uses its own package, install settings, detection rules,
and requirement rules. If its policy and the catalog omit the publisher, the
destination uses **Unknown**. A previously saved update can be reused when the
source tenant, app ID, content version, and migration settings match.

## Connect to the destination and work with downloads

1. In the source tenant, use **Safe Download** for a Win32 app. If you already
   have source Graph access, **Safe Download + Graph** can save the authoritative
   app settings alongside the download.
2. In **Migration**, sign in under **Destination tenant**. To change the
   connection method or supply a tenant ID, open **Settings**.
   **User sign-in with device code** requests delegated
   `DeviceManagementApps.ReadWrite.All`. It uses the Microsoft Graph PowerShell
   client by default. You can also enter an approved public client's ID. An
   administrator must consent to the permission, and the signed-in account
   must be able to create Intune apps. Leave the tenant ID blank to use the
   tenant returned by your sign-in, or enter a tenant ID to target it directly.
   Tenant policy must allow device code sign-in.
   **App registration with client secret** connects as the app and requires
   the destination tenant ID. Its registration needs admin consent for the **application** permission
   `DeviceManagementApps.ReadWrite.All`. The secret is used for the current
   connection and is cleared from the input after it is submitted.
3. Check the account or app and tenant shown after connecting. Open
   **Downloaded apps**, choose the folder, scan it, and select the apps you want.
   **Export selected .intunewin** packages extracted downloads into their
   `Export` folders and can also be used offline. **Upload selected** packages
   ready apps as needed and uploads them.
4. **Scan, export and upload all downloads** packages and uploads every
   ready app from the chosen folder and shows the reason for each skipped app.
5. **Published** means Intune confirmed the content version and the downloader
   verified the returned detection and requirement rules. Review the resulting
   app's program and return codes in Intune before adding assignments.

Migration adds a saved Graph icon or the extracted `AppIcon.png` after
publishing. To supply an icon, save `AppIcon.png` or `AppIcon.jpg` in the
download's `Metadata` folder and scan again. For a standalone package, put
a PNG or JPG with the same base filename next to the `.intunewin`. Local
icons can be up to 1 MB. To add or replace the icon on an app published by
this tool, connect to the same destination, select the app and choose
**Update published app icon**.

## Download an assigned update separately

On the enrolled source device, scan your existing downloads in
**Migration → Downloaded apps**.
Select a base app whose saved IME policy identifies an assigned **Update for**
entry and click **Safe Download assigned update** under step 2. Intune must
return the update's exact app ID and content version. The downloader saves it
as a separate row with its own detection and requirement scripts. The policy
must contain a supported requirement rule. When the policy has no minimum OS,
the destination app uses Windows 10 1607 as its minimum.

Connect to the destination and select **Upload selected** for the update row.
The new app is unassigned. This download uses the source device's existing
Intune context and does not trigger an install.

The uploader creates new, unassigned Win32 apps. It preserves supported file,
registry, MSI and PowerShell detection rules and supported requirements. Source
assignments, dependencies, supersedence, categories and scope tags require
manual review and are not applied. Win32 apps that use Intune-hosted scripts
as the actual installer or uninstaller are excluded pending support for
those separate script objects. Source commands and scripts may also reference
infrastructure specific to the original organization.

If an upload is interrupted after the destination app might have been created,
the tab displays a review status, along with the new ID if it is known.
Inspect that app in Intune before attempting another create. Receipts are under
`%LOCALAPPDATA%\IntuneWinDownloader\Migration\<destination-tenant-id>`.
They hold only an upload state and, if known, the destination app ID. There is
no automatic rollback or deletion of destination apps.

## Source Graph sign-in

In the source Entra tenant, register a public client application or use one
the tenant has already approved. Enable **Allow public client flows** and grant
admin consent for the Microsoft Graph delegated `DeviceManagementApps.Read.All`
permission. Use an account that can read apps in source Intune, and ensure the
tenant allows device code sign-in.

In **Migration → Downloaded apps**, select the rows that need Graph and choose **Fetch source
settings**. If the downloader needs a source sign-in, it opens the same
device-code prompt as **Sign in to source with device code**. Use **Settings**
before signing in if you need to enter a source tenant or public client ID.
The downloader reuses an eligible source Graph session from **Win32 apps**
when available. The destination sign-in has its own session and permissions.

## Already packaged apps

For a standalone package, place a JSON file named
`<file>.intunewin.migration.json` beside it. The file contains a
`schemaVersion` of `1`, the package-relative `setupFile`, and an `app`
object with writable Microsoft Graph `win32LobApp` settings. The example below
uses a registry key for detection; replace all values with the real settings
for your app. Package metadata named `Detection.xml` contains encryption and
packaging data, so a separate detection rule is still needed.

For a download with missing source settings, a configured package in its
`Export` folder also appears in the regular download scan when its setup file
matches. The row identifies these as locally authored export settings.

```json
{
  "schemaVersion": 1,
  "setupFile": "setup.exe",
  "app": {
    "@odata.type": "#microsoft.graph.win32LobApp",
    "displayName": "Example app",
    "publisher": "Example company",
    "description": "Example application",
    "installCommandLine": "setup.exe /quiet",
    "uninstallCommandLine": "setup.exe /uninstall /quiet",
    "installExperience": { "runAsAccount": "system" },
    "rules": [
      {
        "@odata.type": "#microsoft.graph.win32LobAppRegistryRule",
        "ruleType": "detection",
        "keyPath": "HKEY_LOCAL_MACHINE\\SOFTWARE\\ExampleCompany\\ExampleApp",
        "valueName": "",
        "operationType": "exists",
        "check32BitOn64System": false
      }
    ]
  }
}
```

## Build and verify

On Windows, run `Build-Release.ps1` from the source folder to publish the x64
app with the .NET and Windows App SDK runtime files. Keep the published
directory together when launching `IntuneWinDownloader.WinUI.exe`.

The standalone checks in `tests/` exercise inventory and rule mapping,
independent package-format verification, and the complete upload state
sequence using simulated Graph and Azure Storage responses. Run each with
`dotnet run --project tests/<check>/<check>.csproj -c Release`. The checks
do not contact or modify a tenant.

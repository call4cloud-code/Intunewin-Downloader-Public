# IntuneWin Downloader

**Version 0.6.156 · Windows x64**

Download Win32 apps available to an Intune-enrolled device, export assigned remediation scripts, and migrate Win32 apps to another Intune tenant. Migration can download an app, rebuild its `.intunewin` package, and publish it to the destination in one run.

## Download and launch

1. If you downloaded the ZIP from a source you trust, right-click the ZIP, choose **Properties**, and select **Unblock** and **Apply** if the option appears. Do this before extracting so you only need to unblock the archive once.
2. Extract the complete `IntuneWinDownloader-0.6.156-win-x64.zip` archive. If you extracted it before unblocking the ZIP, extract it again into a fresh folder.
3. Open **IntuneWin Downloader.exe** and accept the Windows elevation prompt. Keep the `App` folder beside the launcher. It must include `App\App.xbf`.
4. For device-based downloads, run the tool on the enrolled source device. It loads the device's Company Portal catalog at startup. If needed, click **Initialize**, then **Load apps**.

The ZIP includes the .NET and WinUI runtime files in `App`. Version 0.6.152 introduced this layout and reduced the archive from about **86 MB to 65 MB**.

## Download Win32 apps

In **Win32 apps**, choose a download folder, check one or more apps, and pick a download mode:

- **1. Safe Download** downloads, decrypts, and extracts the package using the device's Intune connection. It does not start an installation. Use this if you only have access through the enrolled device.
- **2. Safe Download + Graph** also saves the source app settings when Graph can read them. Use **Sign in / test Graph** to connect. This mode needs delegated `DeviceManagementApps.Read.All` and an account that can read Intune apps in the source tenant. If the permission is missing, use **Grant permission** with an account that can grant consent.

Safe Download can recover the installer even when the device only exposes a separate update policy. For the original app's install and uninstall commands, detection rules, and requirements, use source Graph or saved settings verified for that exact app and content version. **Install test** is a separate action that runs the selected installer locally.

Click **Activity** above the app list during or after a download. The progress ring counts processed apps. Each numbered row shows its current step, a green check when it downloads successfully, or the reason it failed. Use **Export report** after the run to save the results under `ToolLogs` in the download folder.

## Migrate apps to another tenant

1. On the enrolled source device, open **Migration → Source apps**.
2. Use **Sign in to source with device code** and **Sign in to destination with device code**. Each opens a prompt with **Copy code**, **Open Microsoft sign-in**, and **Cancel**. Check the tenant shown after each connection. The source and destination must be different tenants.
3. Choose the download folder. Check the apps you want or click **Select all** to include the device's catalog and supported assigned updates. Use **Refresh updates** to check again for assigned updates.
4. Click **Migrate App**. The tool reads the source app settings, downloads the matching content, exports a new `.intunewin` into the app's `Export` folder, and uploads it. **Migrate App** becomes available once both connections are ready and apps are selected.
5. Open **Activity** to see the progress ring and each app's result. A green check shows that Intune confirmed the app was published. Use **Export report** after the run to save a CSV of published, skipped, and failed apps under `ToolLogs` in the download folder.

Source device-code sign-in uses delegated `DeviceManagementApps.Read.All`. Destination device-code sign-in uses delegated `DeviceManagementApps.ReadWrite.All`. The Graph client needs admin consent for the relevant permission, the user needs the corresponding Intune access, and tenant policy must allow device-code sign-in. Open **Settings** to enter optional tenant and public client IDs or choose **App registration with client secret** for the destination. App registration connects as the application and uses the application permission `DeviceManagementApps.ReadWrite.All` with admin consent.

Migration copies install and uninstall commands, supported detection and requirement rules (including PowerShell detection scripts), and the app icon when available. If a verified assigned update is available in place of a base app, it uses the update's own content and rules. Apps that lack enough verified settings show a reason in **Activity**. New apps are published **unassigned**. Review the app in the destination and configure any assignments, dependencies, supersedence, categories, and scope tags there.

For existing downloads, open **Migration → Downloaded apps** and **Scan folder**. Use **Export selected .intunewin** to repackage selected downloads locally, or **Upload selected** to publish ready apps. **Fetch source settings** uses the source Graph connection to fill in missing settings. **Scan, export and upload all downloads** runs the export and upload in bulk. Repackaging is built in and needs no separate Content Prep Tool. The ZIP includes `MIGRATION.md` with details on local metadata, update packages, and icons.

## Download remediations

On the enrolled device, open **Remediations** and click **Download remediations**. The tool uses the device's Intune connection and saves the assigned scripts under `HealthScripts` in the selected download folder. Double-click an entry to preview `detect.ps1` and `remediate.ps1`.

## Version history

| Version | Changes |
| --- | --- |
| **0.6.156** | Migration merges repeated installer return codes when their outcomes match. If an entry is invalid or has conflicting outcomes, Activity identifies the entry or code to review. |
| **0.6.155** | Uses the documented Graph path to remove a failed upload file before retrying. Logs why the Azure upload location was renewed and preserves both errors if cleanup fails. |
| **0.6.154** | Source and destination device-code sign-in now use the same prompt with copy, browser, and cancel actions. The source prompt also appears when **Fetch source settings** needs a sign-in. |
| **0.6.153** | Added an **Activity** panel for Win32 downloads with a progress ring, numbered per-app results, and CSV export. Win32 and Migration now show green checks for successful results. |
| **0.6.152** | Added a top-level launcher and moved the bundled runtime into `App`. Reduced the x64 ZIP from about 86 MB to 65 MB. |
| **0.6.151** | Added separate source and destination Graph connections and moved tenant and client overrides into **Settings**. Direct migration reads matching source Graph settings first. Parallel workers reuse identical payloads while keeping each app's settings separate. Storage retries use a fresh upload file within the same app and content version. |
| **0.6.150** | Checks recorded app IDs against the connected destination before skipping a prior upload. If Graph confirms an app was deleted, migration can recreate it. Queues verified assigned updates before downloading an unsuitable base package. |
| **0.6.149** | Added the numbered **Activity** list, progress ring, and CSV report. Improved explanations for missing policy and added a retry for upload storage failures. |
| **0.6.148** | Distinguished already published, already created, and uncertain upload outcomes. Displays the destination app ID when available. |
| **0.6.147** | Improved matching against saved app settings and added fallback settings for verified MSI and Patch My PC packages. |
| **0.6.145–0.6.146** | Added the **Migrate App** button, parallel migration for up to two apps, and migration activity in the shared log. Hid the IME live install flow from **Win32 apps**. |
| **0.6.141–0.6.144** | Added direct migration from the source device catalog, fixed the Migration view and its selection controls, and added automatic assigned update fallback with clearer skip messages. |
| **0.6.138–0.6.140** | Added migration progress and clearer Graph errors, app icon upload, and separate downloads for assigned updates. |
| **0.6.132–0.6.137** | Added export and bulk upload for existing downloads, device-code and app registration connection options, and a header that fits narrower windows. |
| **0.6.128–0.6.131** | Introduced the Migration tab and built-in `.intunewin` repackaging, added verification of destination rules after publishing, and fixed startup and Migration layout issues. |
| **0.6.119–0.6.126** | Added the Remediations tab and improved its download folder handling and script previews. |
| **0.6.118** | Added separate safe, Graph-assisted, and IME live download modes. |

<details>
<summary>Earlier versions</summary>

| Version | Changes |
| --- | --- |
| 0.6.84 | Fixed app selection and IME install command handling. |
| 0.6.53–0.6.55 | Added log export and install and uninstall command details. Improved committed content version handling. |
| 0.6.36–0.6.39 | Moved to a WinUI 3 interface and C# backend. Fixed committed content version and theme issues. |
| 0.4.7 | Added local install tests in system or user context. |
| 0.3.0–0.3.1 | Cleaned up legacy token code and opened the extracted folder after download. |
| 0.2.0–0.2.1 | Made WAM the default token path and improved legacy token handling. |
| 0.1.0 | First GUI with Company Portal catalog discovery, download, decryption, and extraction. |

</details>

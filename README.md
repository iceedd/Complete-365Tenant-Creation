# Complete-365Tenant-Creation

A PowerShell 7 menu (`Main-Menu.ps1`) that builds a baseline Microsoft 365 tenant for a new client: Entra ID groups, admin and break-glass accounts, Conditional Access, Intune device policies, Exchange, Defender for Office 365, SharePoint and Purview.

This README is written for the engineer running it. It says what every script does to the tenant, what it asks you, what it overwrites, and the order to run them in. Every fact here was taken from the code at the commit this README ships with; where the code and the menu text disagree, this README follows the code.

---

## Before you start

| Need | Detail |
|---|---|
| PowerShell | 7.0 or later (`pwsh`). |
| Account | A Global Administrator in the client tenant. |
| Graph modules | Installed for the current user on first run. |
| ExchangeOnlineManagement | 3.7.2 or later. The Exchange, Security and Purview menus install or update it. |
| SharePoint Online module | Windows only. The SharePoint menu installs it through Windows PowerShell 5.1 and imports it with `-UseWindowsPowerShell`. On macOS/Linux the SharePoint scripts other than Site-Groups will not run. |
| Licences | See the licence table below. Nothing in the scripts checks licences except the menu's P2 prompt and Web-Filtering. |

### Licences each part needs

| Feature | Licence | Scripts affected |
|---|---|---|
| Dynamic membership groups | Entra ID **P1** (the menu wrongly says P2; see Known issues) | Security-Groups, Device-Groups |
| Conditional Access | Entra ID P1 (included in Business Premium) | CA-Policies |
| Risk-based CA (user/sign-in risk) | Entra ID **P2** | CA policies C001, C004, C005 |
| Intune | Intune Plan 1 (in Business Premium / E3 / E5) | All Intune scripts |
| Safe Attachments, Safe Links, anti-phishing impersonation | Defender for Office 365 P1 or P2 | Security 2 and 3 |
| EDR policy, web content filtering | Defender for Endpoint (Business or P2) plus the Intune connector | Configuration-Policies (EDR), Web-Filtering |

Business Basic and Business Standard have no Entra P1. On those tenants the three dynamic security groups fail to create, the menu then never marks Security Groups as complete, and most other options stay locked.

---

## Running it

```powershell
git clone https://github.com/iceedd/Complete-365Tenant-Creation.git
cd Complete-365Tenant-Creation
pwsh -File Main-Menu.ps1
```

What happens when it starts:

1. **Self-update.** It compares its version with `Main-Menu.ps1` on GitHub `main`. If GitHub is newer it overwrites the local file and relaunches.
2. **Modules.** It installs and imports `Microsoft.Graph.Authentication` and `Microsoft.Graph.Identity.DirectoryManagement`.
3. **Saved progress.** If `$env:TEMP\M365AutomationState.json` is under 24 hours old it loads the progress flags. It does not reconnect you.
4. **Menu.** Until you connect, only **8 Connect** and **0 Exit** are shown.

Every sub-script is downloaded from GitHub `main` when you pick it and cached for the session. Local copies of the sub-scripts are never run by the menu. After a script is changed on GitHub, press **9** (clears the cache and the saved progress file) or restart the menu.

### Main menu

| Key | What it does |
|---|---|
| 8 | Connect to the tenant. One `Connect-MgGraph` sign-in with 17 delegated scopes. Each service menu asks for any extra scopes it needs on entry, so expect more consent prompts the first time you open Entra, Exchange, SharePoint, Security and Purview. |
| 1 | Entra ID menu |
| 2 | Intune menu |
| 3 | Exchange menu (connects Exchange Online first, `-DisableWAM`) |
| 4 | SharePoint menu (connects SharePoint Online first, Windows only) |
| 5 | Security & Defender menu |
| 6 | Purview menu |
| 7 | Quick Start Wizard: walks you through Security Groups, Admin Accounts, Device Groups, Config Policies, Compliance Policies and Conditional Access by opening the right menu for each. It does not run scripts itself. |
| 9 | Clear the script cache and the saved progress file |
| d / r / a | Hidden: debug menu (status override, auth and licence info), recommendations test, per-service auth status |
| 0 | Save progress, disconnect Graph, exit |

**One tenant per session.** To move to another client, exit with 0 and start the menu again.

### What the menu locks until something else is done

The menu decides "done" by looking for objects by name in the tenant, not by remembering what you ran.

| Option | Unlocked when |
|---|---|
| Entra 2 CA, 3 Admin, 4 Users, Intune 7 App Protection, Exchange 2 Archive, Exchange 3 Distribution Lists | All four groups exist: NoMFA Exclusion Group, BITS Admin Users, SSPR Eligible Users, Helpdesk Operator Group |
| Entra 5 Password Policies | At least 2 of the 4 BITS-Admin accounts exist |
| Entra 6 Auth Methods | At least one CA policy is **On** (report-only does not count) and its name contains BITS, Admin or MFA, or it was created in the last 30 days |
| Intune 2, 3, 5, 6 | All seven device groups exist (UAT Device Group is not checked) |
| Intune 4 | Device groups and at least 2 compliance policies exist |

Every other option is always available.

---

## Build order for a new client tenant

Do these in order. Each step says what the script changes so you know what you are agreeing to.

| # | Menu | Script | Notes |
|---|---|---|---|
| 1 | 8 | Connect | Sign in as Global Admin. |
| 2 | Entra 1 | Security Groups | Wait 5–10 minutes for dynamic membership. |
| 3 | Entra 3 | Admin Accounts | **Save the passwords it prints. They are shown once.** This also puts BG02 in the NoMFA group, which CA needs. Register a FIDO2 key on BG01 and BG02 now (see Break-glass accounts). |
| 4 | Entra 2 | Conditional Access | At the first prompt choose **2**. Pressing Enter (1) only compares and creates nothing. Security Defaults gets turned off here, so plan step 5. |
| 5 | — | Review and switch on CA | All blocking policies are created report-only. Nothing enforces MFA until you switch at least C002 on. Do that as soon as the report-only results look right. |
| 6 | Entra 6 | Authentication Methods | Unlocks only after a CA policy is On. |
| 7 | Entra 5 | Password Policies | Sets passwords to never expire on the default domain. SSPR is manual. |
| 8 | Entra 4 | User Creation | Separate tool (see below). Any time after step 2. |
| 9 | Intune 1 | Device Groups | Autopilot devices need group tag `WIN-AP-Corp`. |
| 10 | Intune 3 | Compliance Policies | |
| 11 | Intune 2 | Configuration Policies | Connect Defender for Endpoint to Intune first, or the EDR policy fails. Re-run after connecting; existing policies are skipped. |
| 12 | Intune 6 | Winget Auto Update | Add the app blacklist by hand afterwards. |
| 13 | Intune 7 | App Protection | Fill the `CA-BYOD-Mobile` group before switching C009 on. |
| 14 | Exchange 1–3 | Shared mailboxes, archive, distribution lists | Run Archive after user mailboxes exist and are licensed. |
| 15 | Security 2, 3 | Safe Attachments/Links, Anti-Phishing | No confirmation prompt: they apply as soon as you pick them. |
| 16 | Security 1 | Web Filtering | Expect it to fall back to manual instructions. |
| 17 | SharePoint | Sites, groups, sharing | See SharePoint below for which option to use. |
| 18 | Purview 1 | Retention | Retains all mailbox and M365 Group content for 7 years. Confirm the client wants this. |
| 19 | Manual | Everything in "Manual steps" below | |

---

## Break-glass accounts (BG01 and BG02)

Admin-Creation makes two emergency Global Admin accounts:

- **BITS-Admin-BG01**: covered by Conditional Access like any other admin.
- **BITS-Admin-BG02**: in the NoMFA Exclusion Group, so every CA policy the scripts create excludes it.

Excluding BG02 from Conditional Access is correct. Microsoft says emergency accounts should be excluded from CA so a broken policy cannot lock everyone out. **But excluded from CA does not mean it can sign in with a password only:**

- Microsoft enforces MFA on the Azure portal, Entra admin centre, Intune admin centre and Microsoft 365 admin centre for **every** account, break-glass included. There is no opt-out. A password-only BG02 cannot get into the admin portals.
- Microsoft's guidance is to give break-glass accounts a phishing-resistant method that is **not** the same as your normal admins' methods and not tied to one person's phone: a FIDO2 security key (passkey) or certificate-based authentication.
- Keep at least two break-glass accounts, store their keys and passwords in separate secure places, and test them at least every 90 days.

What to do for each client:

1. Register a FIDO2 security key on BG01 and a different key on BG02 straight after step 3.
2. Store each key and its password separately (for example, two safes, or a safe plus a sealed envelope held by a director).
3. Check the Passkey (FIDO2) method's targets include both accounts after Auth-Methods runs (it switches the method on but does not change who it targets).
4. Set up sign-in alerts for both accounts.

Sources: [Manage emergency access accounts](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access) · [Mandatory MFA for admin portals](https://learn.microsoft.com/entra/identity/authentication/concept-mandatory-multifactor-authentication)

---

## What each script does

All scripts preview what they will do and ask Y/N before creating anything, **except** where noted. None writes a log file; output is on screen only. Every script also accepts `-NonInteractive`, `-ConfigFile` and `-ResultPath`, but the menu never passes them, so those only work when you run a script directly.

### Entra ID

#### Entra 1 – Security Groups (`entra/Security-Groups.ps1`)

Creates these security groups, skipping any that already exist by name:

| Group | Type | Membership |
|---|---|---|
| NoMFA Exclusion Group | Assigned | Break-glass only. Excluded from every CA policy. |
| BITS Admin Users | Dynamic | UPN or display name contains `BITS-Admin` |
| SSPR Eligible Users | Dynamic | Enabled members, excluding BITS-Admin accounts |
| Helpdesk Operator Group | Dynamic | Display name starts `BITS-Admin-Cloud` or `BITS-Admin-HD` |
| CA-GEO-International | Assigned | Staff based outside the UK, excluded from C007 |
| `License - <product>` | Assigned | One per active licence SKU, with that licence attached (group-based licensing) |

It also gives Helpdesk Operator Group the Intune **Help Desk Operator** role on all devices. Existing groups are never changed. Re-run after the client buys new licences to get the new `License -` groups.

#### Entra 3 – Admin Accounts (`entra/Admin-Creation.ps1`)

Creates four accounts on the default domain, with no licence and no forced password change:

| Account | Roles (permanent, not PIM) | Groups |
|---|---|---|
| BITS-Admin-Cloud | Intune Administrator; Entra joined device local administrator | BITS Admin Users, Helpdesk Operator Group |
| BITS-Admin-HD | User, Authentication, Exchange, Teams, Intune and SharePoint Administrator | BITS Admin Users, Helpdesk Operator Group |
| BITS-Admin-BG01 | Global Administrator | BITS Admin Users |
| BITS-Admin-BG02 | Global Administrator | BITS Admin Users, NoMFA Exclusion Group |

- Passwords (12 characters, 18 for BG accounts) are printed once at the end. They are not saved anywhere.
- It waits 60 seconds per new account before assigning roles, so expect about 4 minutes.
- Existing accounts are skipped, but their groups and roles are re-applied. Passwords are never changed.
- The menu label says "with PIM". There is no PIM in the script.

#### Entra 2 – Conditional Access (`entra/CA-Policies.ps1`)

Prompts, in order:

1. **Compare only (1, default) or compare then create (2).** Choose 2 to build.
2. Turn off Security Defaults? (only if on; N stops the run)
3. Create any missing group: NoMFA Exclusion Group, CA-BYOD-Windows, CA-UK-Travel-Exclusion
4. Emergency account UPN (only if the NoMFA group has no user in it)
5. Report-only or On, for each policy that is allowed to be On (C002, C004, C005, C010, C012; default report-only)
6. Create these CA policies?
7. Only on re-runs: fix an old-style C007, and add the NoMFA group to existing policies' exclusions

**Prompts 2–4 change the tenant before the confirm at prompt 6.** Answering N at prompt 6 does not undo them. It also creates a "UK" named location (GB, unknown countries excluded).

| Code | Policy | Applies to | Result | Created as |
|---|---|---|---|---|
| C001 | Block High Risk Users | All users, high user risk | Block | Report-only (needs P2) |
| C002 | MFA Required for All Users | All users | MFA | Your choice |
| C003 | Block Non Corporate Devices | All users except admins, sync accounts and partner sign-ins | Compliant or hybrid-joined device | Report-only |
| C004 | MFA + Password Change for Medium Risk | All users, medium user risk | MFA and password change | Your choice (needs P2) |
| C005 | MFA for Risky Sign-Ins | All users, medium/high sign-in risk | MFA | Your choice (needs P2) |
| C006 | Block Legacy Authentication | All users, legacy clients | Block | Report-only |
| C007 | Block Sign-In Outside UK | All users and guests, except CA-GEO-International, CA-UK-Travel-Exclusion and partner sign-ins | Block | Report-only |
| C008 | Block Device Code Flow | All users | Block | Report-only |
| C009 | BYOD Android and iOS App Protection | All users, Office 365 on Android/iOS | MFA and app protection policy | Report-only |
| C010 | Windows BYOD (Browser Access) | CA-BYOD-Windows | MFA, app-enforced restrictions | Your choice |
| C011 | Windows BYOD (Block Native Apps) | CA-BYOD-Windows | Block desktop apps | Report-only |
| C012 | Guest Access | Guests and external users | MFA, daily sign-in | Your choice |

Every policy excludes the NoMFA Exclusion Group and the emergency accounts in it. Policies that can block sign-in are always created report-only, so you switch them on yourself in the Entra admin centre once the report-only results look right.

Re-runs skip policies by name and never rewrite their settings. They print a Missing / Matches / Differs comparison first.

Before switching on:

- **C003** has no platform filter and does not exclude guests or BYOD devices. Switched on as-is it would block guests and every BYOD phone and laptop.
- **C009** applies to all mobile users, but the app protection policies only cover members of `CA-BYOD-Mobile`. Fill that group first.
- **C010/C011** only apply to members of `CA-BYOD-Windows`, which starts empty.

#### Entra 6 – Authentication Methods (`entra/Auth-Methods.ps1`)

Sets the tenant authentication methods policy:

| Method | Set to |
|---|---|
| Microsoft Authenticator, Passkey (FIDO2), Temporary Access Pass, software OATH, hardware OATH | Enabled |
| SMS, voice call, email OTP | **Disabled for everyone** |

It only changes each method's on/off state, not who it targets. It also switches on the Authenticator registration campaign (snooze 14 days) for all users except the NoMFA group, and turns off legacy per-user MFA for members of the NoMFA group.

Users who only have SMS or voice registered will need to register a new method. Turning off email OTP may fail if "allow external users to use email OTP" is on. Turning off SMS/voice also removes them as SSPR methods.

#### Entra 5 – Password Policies (`entra/Password-Policies.ps1`)

The only change it makes: **passwords on the default domain never expire** (notification window 14 days). It overwrites any existing expiry. SSPR, the banned password list and smart lockout are printed as manual steps; the preview lists them under "will be configured" but the script does not set them.

#### Entra 4 – User Creation

Downloads and runs a separate tool, [M365-UserProvisioning-Tool](https://github.com/iceedd/M365-UserProvisioning-Tool), in a new PowerShell window, passing it your current Graph token. `entra/User-Creation.ps1` is an old stub and is not used.

### Intune

#### Intune 1 – Device Groups (`Intune/Device-Groups.ps1`)

Creates 8 dynamic device groups, skipping existing ones by name (rules are never updated):

| Group | Rule |
|---|---|
| Windows Devices (Autopilot) | Autopilot devices with group tag / OrderID `WIN-AP-Corp` |
| macOS Devices / iOS Devices / Android Devices | OS type |
| Corporate Owned Devices / Personal Devices | Ownership |
| Pilot Device Group | Device name starts `PILOT-` (Autopatch Test ring) |
| UAT Device Group | Device name starts `UAT-` (Autopatch Ring1) |

**Every Windows policy in this repo is assigned to Windows Devices (Autopilot).** A Windows device without the `WIN-AP-Corp` tag gets none of them.

#### Intune 3 – Compliance Policies (`Intune/Compliance-Policies.ps1`)

| Policy | Main requirements | Assigned to |
|---|---|---|
| Windows 10/11 Basic Compliance | BitLocker on; minimum build 10.0.18362. No password requirement. | Windows Devices (Autopilot), Corporate Owned Devices |
| macOS Basic Compliance | 8-char password, FileVault, SIP, firewall + stealth mode; macOS 12+ | macOS Devices, Corporate Owned Devices |
| iOS Basic Compliance | 6-char alphanumeric passcode, no jailbreak; iOS 15+ | iOS Devices, Corporate Owned Devices |
| Android Basic Compliance | 6-char password, encryption, no root; Android 8+ | Android Devices, Corporate Owned Devices |

Non-compliant devices are marked non-compliant immediately (no grace period). **On a re-run, existing policies with the same name are overwritten with these settings** (the summary still calls them "Skipped"). Assignments are only set when a policy is first created. The Android policy is the device-administrator type, which Microsoft has deprecated.

#### Intune 2 – Configuration Policies (`Intune/Configuration-Policies.ps1`)

Asks for the LAPS admin account name (default `Localadmin`), then creates 19 Windows Settings Catalog policies from `Intune/AllPolicies_Complete.json`. Existing policies are skipped by name and never changed.

| Policy | What it does |
|---|---|
| Default Web Pages | Edge home and startup page = the client's SharePoint |
| Defender Configuration | Intrusion prevention on |
| Disable UAC for Quickassist | Turns off the UAC secure desktop prompt |
| Edge Update Policy | Edge stable channel, auto-update |
| EDR Policy | Defender for Endpoint EDR onboarding from the connector |
| Enable Bitlocker | Requires BitLocker on OS, fixed and removable drives, TPM startup |
| Enable Built-in Administrator Account | Enables the built-in admin and renames it to the LAPS name |
| LAPS | Windows LAPS, backed up to Entra ID, 30-day rotation |
| Office Updates Configuration | Office automatic updates on |
| OneDrive Configuration | Silent sign-in, Files On-Demand, Known Folder Move |
| Outlook Configuration | Turns off "Coming soon", caches shared mail |
| Power Options | Lid, power button and sleep settings |
| Prevent Users From Unenrolling Devices | Blocks manual unenrolment (also assigned to Corporate Owned Devices) |
| Sharepoint File Sync | OneDrive auto-mount of a team site (placeholder; see Known issues) |
| System Services | Disables four Xbox services |
| Tamper Protection | Defender tamper protection |
| Web Sign-in Policy | Allows web sign-in (Temporary Access Pass at the Windows logon) |
| NGP Windows Default Policy | Full Defender Antivirus baseline (also assigned to Corporate Owned Devices) |
| WindowsHelloforBusiness | Windows Hello, 6-digit minimum PIN, biometrics on |

All are assigned to Windows Devices (Autopilot) unless noted. The client's SharePoint URL is built from the first part of the tenant's **default** domain, so if the default domain is a custom domain (`client.co.uk`) the URL will be wrong; check the Edge and OneDrive policies after the run.

If the EDR policy fails, connect Defender for Endpoint to Intune (Intune admin centre > Endpoint security > Microsoft Defender for Endpoint) and re-run.

#### Intune 6 – Winget Auto Update (`Intune/WAU-Deployment.ps1`)

Creates three things, all assigned to Windows Devices (Autopilot):

1. Uploads the WAU ADMX/ADML templates (from `Intune/ADMX/`).
2. Adds the Store app `WinGet-AutoUpdate-Configurator` (ID `XP89BSK82W9J28`) as **Required**.
3. Creates the Administrative Templates profile **WAU - MSP Configuration**: daily at 12:00, success-only notifications, no shortcuts, not on logon, not on metered connections, blacklist mode.

**Manual follow-up:** open WAU - MSP Configuration > Application List and add `Microsoft.Teams`, `Microsoft.OneDrive`, `Microsoft.Edge`, `Microsoft.Office`, `Microsoft.WindowsTerminal`, `Microsoft.PowerShell`. The script turns the list on but leaves it empty. The closing "12 of 12 settings" line is fixed text; check the real count printed above it.

#### Intune 7 – App Protection (`Intune/App-Protection-Policies.ps1`)

Creates the group `CA-BYOD-Mobile` if missing (asks first; it starts **empty**), then the Android and iOS App Protection Policies for Outlook, Teams, OneDrive, Word, Excel, PowerPoint and SharePoint:

- 6-digit app PIN (skipped if the device has a PIN), 5 retries
- Data only moves between managed apps; no backup, Save As or print
- Links open in Edge; access rechecked every 30 minutes; wipe after 90 days offline
- Android: screenshots blocked. iOS: third-party keyboards blocked.

Assigned to `CA-BYOD-Mobile`, excluding the NoMFA group. On re-run, existing policies' settings are reapplied, but assignments are not; if the NoMFA group didn't exist on the first run, add the exclusion by hand.

#### Intune 4 and 5 – App Deployment, Autopilot

Not built yet. They print a link to do it in the Intune admin centre.

### Exchange

The Exchange menu signs in to Exchange Online when you open it.

#### Exchange 1 – Shared Mailboxes (`Exchange/Shared-MB-Creation.ps1`)

Asks for the address, display name and alias, creates the shared mailbox, and turns on "save sent items in the shared mailbox" for Send As and Send on Behalf. It refuses an address that already exists. **It does not grant any permissions**: add Full Access and Send As in the Exchange admin centre. The description you type is not saved.

#### Exchange 2 – Archive & Quotas (`Exchange/Archive-Policies.ps1`)

For **every user mailbox** in the tenant (not shared mailboxes): enables the online archive and sets quotas to warn at 40 GB, stop sending at 45 GB, stop send/receive at 49 GB. It overwrites any custom quota. It creates no retention or archive policy despite the name. Users added later are only covered when you run it again.

#### Exchange 3 – Distribution Lists (`Exchange/Distribution-Lists.ps1`)

Asks for name, address, alias, description and members (comma-separated; invalid addresses are dropped silently). No owner is set. The suggested address uses the first accepted domain, which may be `.onmicrosoft.com`; check it before pressing Enter. If the alias already exists, the whole run stops, not just that list.

#### Exchange 4 – Mail Flow Rules

Not built yet.

### Security

#### Security 1 – Web Filtering (`Security/Web-Filtering.ps1`)

Tries to create a "Default Web Filter" policy blocking 8 categories (cults, gambling, nudity, pornography, sex education, tasteless, violence, peer-to-peer). Web content filtering has no Graph API, so expect it to fail and print the manual steps: Defender portal > Settings > Endpoints > Web content filtering > Add policy.

#### Security 2 – Safe Attachments & Safe Links (`Security/Safe-Attachments.ps1`)

**No confirmation prompt.** Creates or **overwrites** "Default Safe Attachments Policy" (Dynamic Delivery) and "Default Safe Links Policy" (email, Teams and Office apps; click tracking on; no click-through; URL rewrite on), each with a rule at priority 0 for all accepted domains. It turns on organisation customisation first if the tenant needs it. Rules are not updated on re-run, so domains added later must be added to the rules by hand.

#### Security 3 – Anti-Phishing (`Security/Anti-Phishing.ps1`)

**No confirmation prompt.** Creates or **overwrites** "Default Anti-Phishing Policy": spoof intelligence and mailbox intelligence on, safety tips on, threshold 2, suspicious mail to Junk. User and domain impersonation protection are **off**. Rule at priority 0 for all accepted domains.

### SharePoint (Windows only)

Pick **one** way to set up sites:

- **Option A:** SharePoint 1 Site Creation, then 2 Permission Groups. Uses SharePoint's own Owners/Members/Visitors groups.
- **Option B:** SharePoint 4 Site Groups, mode 1. Creates the site and Entra security groups `SPO-<site>-Owners`, `-Members`, `-Guests` and puts them in the site's permission levels.

Then run SharePoint 3 for the tenant sharing settings.

| Script | What it does |
|---|---|
| 1 Site Creation | Asks title, Team or Communication site, URL, owner UPN. Creates each site with a 1 GB quota. Skips existing URLs. Description is not saved. |
| 2 Permission Groups | Audits sites for groups with Full Control, Edit and Read, and creates `<Site> Owners/Members/Visitors` where one is missing (asks first). "All sites" includes system sites. |
| 3 External Sharing | **Tenant-wide** sharing settings. Presets: 1 Secure (existing guests only, guest access expires 30 days, internal links, view), 2 Collaboration (new and existing guests, 60 days, direct links, view), 3 Internal only, 4 Custom. If one setting fails, the ones before it stay applied. |
| 4 Site Groups | Option B above. On existing sites it can also set sharing per site and **replace** the site owner. "All sites" creates three Entra groups per site, including system sites. |

### Purview

#### Purview 1 – Retention (`Purview/Retention-Policies.ps1`)

Checks you hold Compliance Administrator, Compliance Data Administrator, Records Management or Global Administrator (direct assignment only), signs in to Security & Compliance (a second sign-in), then creates **"7 Year Archive"**: keep all Exchange mailbox and Microsoft 365 Group content for 2555 days, no deletion. It is on immediately and applies to every mailbox and group. If a previous run created the policy but not its rule, a re-run skips it and leaves it without a rule; check in the Purview portal.

#### Purview 2 and 3 – DLP, Sensitivity Labels

Not built yet.

---

## Manual steps after the scripts

- Switch on report-only CA policies one at a time after reviewing their results (Entra admin centre > Protection > Conditional Access).
- Register FIDO2 keys on BG01 and BG02, store them separately, set sign-in alerts.
- Configure SSPR, the banned password list and smart lockout (printed by Password Policies).
- Connect Defender for Endpoint to Intune; set up web content filtering in the Defender portal.
- Register Autopilot devices with group tag `WIN-AP-Corp`; create the Autopilot profile.
- Add the WAU blacklist apps.
- Fill `CA-BYOD-Mobile` and `CA-BYOD-Windows`; put overseas staff in `CA-GEO-International`.
- Grant shared mailbox permissions.
- Deploy apps, mail flow rules, DLP and sensitivity labels by hand.

---

## Known issues

These come from reading the code; none has been fixed yet.

- **P2 prompt is wrong.** The menu says dynamic groups need Entra ID P2 and offers a "static" fallback. Dynamic groups need P1, and there is no static fallback. Its SKU list also counts Business Standard and Business Premium as P2. On E3 (P1) tenants you will see a P2 warning: choose "run anyway".
- **Auth Methods stays locked** if every CA policy is left report-only.
- **No MFA enforcement window.** CA turns Security Defaults off but creates policies report-only, so nothing enforces MFA until you switch C002 on.
- **CA "STOPPED, no policies were created or changed"** can be printed after Security Defaults, groups and the named location were already changed.
- **C003 and C009** conflict with the BYOD and guest policies if switched on as-is (see CA above).
- **Compliance and App Protection re-runs** overwrite settings but report "Skipped".
- **Re-runs never fix assignments.** If a group was missing on the first run, Configuration, Compliance, WAU and App Protection objects stay unassigned.
- **Configuration policies:** the OneDrive Known Folder Move tenant ID is blank, Sharepoint File Sync has no real library to mount, and the SharePoint URL is wrong when the default domain is a custom domain.
- **Admin passwords** are generated with `Get-Random`, which is not a cryptographic random generator.
- **Shared/ScriptHelpers.ps1** is loaded but no script uses it.
- **Supply chain:** every script, and the self-update, runs straight from GitHub `main` in a Global Admin session with no integrity check. Protect `main` accordingly.

---

## Repository layout

```
Main-Menu.ps1            Menu, sign-in, gating, script download
entra/                   Security-Groups, Admin-Creation, CA-Policies, Auth-Methods, Password-Policies, User-Creation (stub)
Intune/                  Device-Groups, Configuration-Policies, Compliance-Policies, WAU-Deployment, App-Protection-Policies,
                         App-Deployment (placeholder), Autopilot-Config (placeholder), AllPolicies_Complete.json,
                         CompliancePolicies_Complete.json, ADMX/
Exchange/                Shared-MB-Creation, Archive-Policies, Distribution-Lists, Mail-Flow-Rules (placeholder)
Security/                Web-Filtering, Safe-Attachments, Anti-Phishing
SharePoint/              Site-Creation, Permission-Groups, External-Sharing, Site-Groups
Purview/                 Retention-Policies, DLP-Policies (placeholder), Sensitivity-Labels (placeholder)
Shared/ScriptHelpers.ps1 Helper library (currently unused)
Tests/                   Unit, Integration, Smoke and E2E tests
Build/Build.ps1          Local PSScriptAnalyzer run
```

---

## Development

Run lint locally before opening a pull request:

```powershell
./Build/Build.ps1
```

This runs PSScriptAnalyzer with `PSScriptAnalyzerSettings.psd1`. CI: `ci.yml` lints every push to `main`, `dev`, `feature/**` and `claude/**` and every PR to `main`; `smoke-test.yml` runs an app-only smoke test against the test tenant on PRs to `main`; `e2e-test.yml` is run by hand.

1. Branch off `main`.
2. Run `./Build/Build.ps1` and fix any issues.
3. Open a pull request to `main`; CI must pass before merging.

Because the menu runs scripts straight from `main`, anything merged is live for every engineer on their next run.

# OpenClaw Static Security Analysis

## Executive Totals
- Semgrep findings: **34**
- Dependency advisories (lockfile audit): **0** (CVE references counted: **0**)
- Scan paths: `src`, `extensions`, `apps`, `scripts`, `ui`
- Semgrep rulesets: `p/security-audit`, `p/secrets`, `p/owasp-top-ten`
- Minimum Semgrep severity included: `WARNING`
- Semgrep scan duration: 1370814 ms
- Dependency audit duration: 444 ms

## Dependency CVEs and advisories (pnpm / npm audit)

- No dependency vulnerabilities reported by the lockfile audit (or audit was skipped / unavailable).

## Semgrep findings linked to CVE identifiers

- No Semgrep findings included an explicit CVE identifier in rule metadata or messages.

## Semgrep: findings by CWE (where provided)
- `CWE-311: Missing Encryption of Sensitive Data`: **10**
- `CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')`: **7**
- `CWE-798: Use of Hard-coded Credentials`: **7**
- `CWE-269: Improper Privilege Management`: **2**
- `CWE-287: Improper Authentication`: **2**
- `CWE-319: Cleartext Transmission of Sensitive Information`: **2**
- `CWE-327: Use of a Broken or Risky Cryptographic Algorithm`: **2**
- `CWE-295: Improper Certificate Validation`: **1**
- `CWE-926: Improper Export of Android Application Components`: **1**

## Semgrep: findings by CVE (metadata/message)

- None

## Findings By Vulnerability Type (rolled-up)

- Auth and Session: **13**
- Injection: **7**
- Other: **6**
- Secrets Exposure: **6**
- Insecure Crypto: **2**

## Findings By Severity

- ERROR: **8**
- WARNING: **26**

## Detailed Findings By Type

### Auth and Session
- Description: Potential authentication/session handling weakness.
- Severity spread: WARNING=13
- Total findings: 13
- Locations:
  - `apps/macos/Sources/OpenClaw/CanvasWindowController.swift:314` | `WARNING` | `swift.lang.storage.storage-protections.swift-data-protection` | CWE: `CWE-311: Missing Encryption of Sensitive Data` | File storage was observed that does not leverage the platforms strongest available protection mechanisms. Where feasible, data should be stored with `completeFileProtection` or `completeUnlessOpen`, ensuring that data is sufficiently protected at rest. By default, data is unlocked the first time the user authenticates after boot.
  - `apps/macos/Sources/OpenClaw/ExecApprovals.swift:340` | `WARNING` | `swift.lang.storage.storage-protections.swift-data-protection` | CWE: `CWE-311: Missing Encryption of Sensitive Data` | File storage was observed that does not leverage the platforms strongest available protection mechanisms. Where feasible, data should be stored with `completeFileProtection` or `completeUnlessOpen`, ensuring that data is sufficiently protected at rest. By default, data is unlocked the first time the user authenticates after boot.
  - `apps/macos/Sources/OpenClaw/OpenClawConfigFile.swift:59` | `WARNING` | `swift.lang.storage.storage-protections.swift-data-protection` | CWE: `CWE-311: Missing Encryption of Sensitive Data` | File storage was observed that does not leverage the platforms strongest available protection mechanisms. Where feasible, data should be stored with `completeFileProtection` or `completeUnlessOpen`, ensuring that data is sufficiently protected at rest. By default, data is unlocked the first time the user authenticates after boot.
  - `apps/macos/Sources/OpenClaw/OpenClawConfigFile.swift:365` | `WARNING` | `swift.lang.storage.storage-protections.swift-data-protection` | CWE: `CWE-311: Missing Encryption of Sensitive Data` | File storage was observed that does not leverage the platforms strongest available protection mechanisms. Where feasible, data should be stored with `completeFileProtection` or `completeUnlessOpen`, ensuring that data is sufficiently protected at rest. By default, data is unlocked the first time the user authenticates after boot.
  - `apps/macos/Sources/OpenClaw/OpenClawConfigFile.swift:503` | `WARNING` | `swift.lang.storage.storage-protections.swift-data-protection` | CWE: `CWE-311: Missing Encryption of Sensitive Data` | File storage was observed that does not leverage the platforms strongest available protection mechanisms. Where feasible, data should be stored with `completeFileProtection` or `completeUnlessOpen`, ensuring that data is sufficiently protected at rest. By default, data is unlocked the first time the user authenticates after boot.
  - `apps/macos/Sources/OpenClaw/PortGuardian.swift:413` | `WARNING` | `swift.lang.storage.storage-protections.swift-data-protection` | CWE: `CWE-311: Missing Encryption of Sensitive Data` | File storage was observed that does not leverage the platforms strongest available protection mechanisms. Where feasible, data should be stored with `completeFileProtection` or `completeUnlessOpen`, ensuring that data is sufficiently protected at rest. By default, data is unlocked the first time the user authenticates after boot.
  - `apps/macos/Tests/OpenClawIPCTests/GatewayLaunchAgentManagerTests.swift:17` | `WARNING` | `swift.lang.storage.storage-protections.swift-data-protection` | CWE: `CWE-311: Missing Encryption of Sensitive Data` | File storage was observed that does not leverage the platforms strongest available protection mechanisms. Where feasible, data should be stored with `completeFileProtection` or `completeUnlessOpen`, ensuring that data is sufficiently protected at rest. By default, data is unlocked the first time the user authenticates after boot.
  - `apps/macos/Tests/OpenClawIPCTests/GatewayLaunchAgentManagerTests.swift:34` | `WARNING` | `swift.lang.storage.storage-protections.swift-data-protection` | CWE: `CWE-311: Missing Encryption of Sensitive Data` | File storage was observed that does not leverage the platforms strongest available protection mechanisms. Where feasible, data should be stored with `completeFileProtection` or `completeUnlessOpen`, ensuring that data is sufficiently protected at rest. By default, data is unlocked the first time the user authenticates after boot.
  - `apps/shared/OpenClawKit/Sources/OpenClawKit/DeviceAuthStore.swift:101` | `WARNING` | `swift.lang.storage.storage-protections.swift-data-protection` | CWE: `CWE-311: Missing Encryption of Sensitive Data` | File storage was observed that does not leverage the platforms strongest available protection mechanisms. Where feasible, data should be stored with `completeFileProtection` or `completeUnlessOpen`, ensuring that data is sufficiently protected at rest. By default, data is unlocked the first time the user authenticates after boot.
  - `apps/shared/OpenClawKit/Sources/OpenClawKit/DeviceIdentity.swift:100` | `WARNING` | `swift.lang.storage.storage-protections.swift-data-protection` | CWE: `CWE-311: Missing Encryption of Sensitive Data` | File storage was observed that does not leverage the platforms strongest available protection mechanisms. Where feasible, data should be stored with `completeFileProtection` or `completeUnlessOpen`, ensuring that data is sufficiently protected at rest. By default, data is unlocked the first time the user authenticates after boot.
  - `apps/shared/OpenClawKit/Sources/OpenClawKit/GenericPasswordKeychainStore.swift:56` | `WARNING` | `swift.biometrics-and-auth.missing-user-auth.keychain-without-user-auth` | CWE: `CWE-287: Improper Authentication` | The application was observed to store keychain items that do not leverage user authentication. Requiring the user to provide authentication increases the confidence that the person using the phone is indeed authorized to view the information being retrieved.
  - `apps/shared/OpenClawKit/Sources/OpenClawKit/GenericPasswordKeychainStore.swift:66` | `WARNING` | `swift.biometrics-and-auth.missing-user-auth.keychain-without-user-auth` | CWE: `CWE-287: Improper Authentication` | The application was observed to store keychain items that do not leverage user authentication. Requiring the user to provide authentication increases the confidence that the person using the phone is indeed authorized to view the information being retrieved.
  - `src/agents/model-auth-label.test.ts:45` | `WARNING` | `javascript.lang.hardcoded.tokens.hardcoded-github-pat.hardcoded-github-pat` | CWE: `CWE-798: Use of Hard-coded Credentials` | A secret is hard-coded in the application. Secrets stored in source code, such as credentials, identifiers, and other types of sensitive data, can be leaked and used by internal or external malicious actors. Use environment variables to securely provide credentials and other secrets or retrieve them from a secure vault or Hardware Security Module (HSM).

### Injection
- Description: Potential query, template, or script injection risk.
- Severity spread: WARNING=7
- Total findings: 7
- Locations:
  - `extensions/voice-call/src/webhook/realtime-handler.ts:118` | `WARNING` | `javascript.express.security.injection.raw-html-format.raw-html-format` | CWE: `CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')` | User data flows into the host portion of this manually-constructed HTML. This can introduce a Cross-Site-Scripting (XSS) vulnerability if this comes from user-provided input. Consider using a sanitization library such as DOMPurify to sanitize the HTML within.
  - `src/auto-reply/reply/export-html/template.html:58` | `WARNING` | `generic.html-templates.security.var-in-script-tag.var-in-script-tag` | CWE: `CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')` | Detected a template variable used in a script tag. Although template variables are HTML escaped, HTML escaping does not always prevent cross-site scripting (XSS) attacks when used directly in JavaScript. If you need this data on the rendered page, consider placing it in the HTML portion (outside of a script tag). Alternatively, use a JavaScript-specific encoder, such as the one available in OWASP ESAPI. For Django, you may also consider using the 'json_script' template tag and retrieving the data in your script by using the element ID (e.g., `document.getElementById`).
  - `src/auto-reply/reply/export-html/template.html:63` | `WARNING` | `generic.html-templates.security.var-in-script-tag.var-in-script-tag` | CWE: `CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')` | Detected a template variable used in a script tag. Although template variables are HTML escaped, HTML escaping does not always prevent cross-site scripting (XSS) attacks when used directly in JavaScript. If you need this data on the rendered page, consider placing it in the HTML portion (outside of a script tag). Alternatively, use a JavaScript-specific encoder, such as the one available in OWASP ESAPI. For Django, you may also consider using the 'json_script' template tag and retrieving the data in your script by using the element ID (e.g., `document.getElementById`).
  - `src/auto-reply/reply/export-html/template.html:72` | `WARNING` | `generic.html-templates.security.var-in-script-tag.var-in-script-tag` | CWE: `CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')` | Detected a template variable used in a script tag. Although template variables are HTML escaped, HTML escaping does not always prevent cross-site scripting (XSS) attacks when used directly in JavaScript. If you need this data on the rendered page, consider placing it in the HTML portion (outside of a script tag). Alternatively, use a JavaScript-specific encoder, such as the one available in OWASP ESAPI. For Django, you may also consider using the 'json_script' template tag and retrieving the data in your script by using the element ID (e.g., `document.getElementById`).
  - `src/auto-reply/reply/export-html/template.html:81` | `WARNING` | `generic.html-templates.security.var-in-script-tag.var-in-script-tag` | CWE: `CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')` | Detected a template variable used in a script tag. Although template variables are HTML escaped, HTML escaping does not always prevent cross-site scripting (XSS) attacks when used directly in JavaScript. If you need this data on the rendered page, consider placing it in the HTML portion (outside of a script tag). Alternatively, use a JavaScript-specific encoder, such as the one available in OWASP ESAPI. For Django, you may also consider using the 'json_script' template tag and retrieving the data in your script by using the element ID (e.g., `document.getElementById`).
  - `src/media/server.ts:66` | `WARNING` | `javascript.express.security.audit.xss.direct-response-write.direct-response-write` | CWE: `CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')` | Detected directly writing to a Response object from user-defined input. This bypasses any HTML escaping and may expose your application to a Cross-Site-scripting (XSS) vulnerability. Instead, use 'resp.render()' to render safely escaped HTML.
  - `ui/src/ui/chat/tool-cards.test.ts:377` | `WARNING` | `javascript.lang.security.audit.unknown-value-with-script-tag.unknown-value-with-script-tag` | CWE: `CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')` | Cannot determine what 'container' is and it is used with a '<script>' tag. This could be susceptible to cross-site scripting (XSS). Ensure 'container' is not externally controlled, or sanitize this data.

### Other
- Description: Finding did not match a specific vulnerability category mapping.
- Severity spread: ERROR=2, WARNING=4
- Total findings: 6
- Locations:
  - `scripts/docker/cleanup-smoke/Dockerfile:34` | `ERROR` | `dockerfile.security.missing-user-entrypoint.missing-user-entrypoint` | CWE: `CWE-269: Improper Privilege Management` | By not specifying a USER, a program in the container may run as 'root'. This is a security hazard. If an attacker can control a process running as root, they may have control over the container. Ensure that the last USER in a Dockerfile is a USER other than 'root'.
  - `scripts/docker/install-sh-smoke/Dockerfile:30` | `ERROR` | `dockerfile.security.missing-user-entrypoint.missing-user-entrypoint` | CWE: `CWE-269: Improper Privilege Management` | By not specifying a USER, a program in the container may run as 'root'. This is a security hazard. If an attacker can control a process running as root, they may have control over the container. Ensure that the last USER in a Dockerfile is a USER other than 'root'.
  - `apps/android/app/src/main/AndroidManifest.xml:74` | `WARNING` | `java.android.security.exported_activity.exported_activity` | CWE: `CWE-926: Improper Export of Android Application Components` | The application exports an activity. Any application on the device can launch the exported activity which may compromise the integrity of your application or its data.  Ensure that any exported activities do not have privileged access to your application's control plane.
  - `apps/ios/Sources/Info.plist:46` | `WARNING` | `swift.insecure-communication.ats.ats-insecure-website-load.ATS-insecure-webview-loads` | CWE: `CWE-319: Cleartext Transmission of Sensitive Information` | The application's App Transport Security (ATS) configuration allows for insecure accessing of HTTP content in WebViews. This means that connections accessed in a WebView may be accessed via HTTP, potentially leaking that data to others on the local network, or to other network devices the network traffic traverses (proxies, firewalls, load balancers, etc).
  - `apps/macos/Sources/OpenClaw/Resources/Info.plist:67` | `WARNING` | `swift.insecure-communication.ats.ats-insecure-website-load.ATS-insecure-webview-loads` | CWE: `CWE-319: Cleartext Transmission of Sensitive Information` | The application's App Transport Security (ATS) configuration allows for insecure accessing of HTTP content in WebViews. This means that connections accessed in a WebView may be accessed via HTTP, potentially leaking that data to others on the local network, or to other network devices the network traffic traverses (proxies, firewalls, load balancers, etc).
  - `apps/macos/Sources/OpenClaw/Resources/Info.plist:71` | `WARNING` | `swift.insecure-communication.ats.ats-ct.ATS-consider-ct` | CWE: `CWE-295: Improper Certificate Validation` | The application's App Transport Security (ATS) configuration does not leverage the Certificate Transparency option. By opting in for Certificate Transparency (CT), rogue CA or compromised CA issued certificates may be identified and blocked, creating a more reliably secure TLS channel.

### Secrets Exposure
- Description: Potential hardcoded or exposed credentials and sensitive material.
- Severity spread: ERROR=6
- Total findings: 6
- Locations:
  - `extensions/googlechat/src/channel.test.ts:180` | `ERROR` | `generic.secrets.security.detected-google-gcm-service-account.detected-google-gcm-service-account` | CWE: `CWE-798: Use of Hard-coded Credentials` | Google (GCM) Service account detected
  - `extensions/googlechat/src/channel.test.ts:409` | `ERROR` | `generic.secrets.security.detected-google-gcm-service-account.detected-google-gcm-service-account` | CWE: `CWE-798: Use of Hard-coded Credentials` | Google (GCM) Service account detected
  - `extensions/googlechat/src/channel.test.ts:452` | `ERROR` | `generic.secrets.security.detected-google-gcm-service-account.detected-google-gcm-service-account` | CWE: `CWE-798: Use of Hard-coded Credentials` | Google (GCM) Service account detected
  - `extensions/googlechat/src/channel.test.ts:493` | `ERROR` | `generic.secrets.security.detected-google-gcm-service-account.detected-google-gcm-service-account` | CWE: `CWE-798: Use of Hard-coded Credentials` | Google (GCM) Service account detected
  - `extensions/googlechat/src/setup-surface.ts:177` | `ERROR` | `generic.secrets.security.detected-google-gcm-service-account.detected-google-gcm-service-account` | CWE: `CWE-798: Use of Hard-coded Credentials` | Google (GCM) Service account detected
  - `src/config/redact-snapshot.test.ts:87` | `ERROR` | `generic.secrets.security.detected-google-gcm-service-account.detected-google-gcm-service-account` | CWE: `CWE-798: Use of Hard-coded Credentials` | Google (GCM) Service account detected

### Insecure Crypto
- Description: Potential weak cryptographic primitive, mode, or randomness usage.
- Severity spread: WARNING=2
- Total findings: 2
- Locations:
  - `extensions/feishu/src/monitor.webhook-e2e.test.ts:47` | `WARNING` | `javascript.crypto.weak-symmetric-mode.weak-symmetric-mode` | CWE: `CWE-327: Use of a Broken or Risky Cryptographic Algorithm` | Detected the use of `createCipheriv("aes-256-cbc")` which is considered a weak cryptographic mode. Where possible, leverage the industry standard recommendation which is to use a block cipher such as `AES` with at least `128-bit` strength, an example of a secure algorithm is `AES-256-GCM`. If your company has its own guidelines, you should follow your company's internal best practices.
  - `scripts/debug-claude-usage.ts:173` | `WARNING` | `javascript.crypto.weak-symmetric-mode.weak-symmetric-mode` | CWE: `CWE-327: Use of a Broken or Risky Cryptographic Algorithm` | Detected the use of `createDecipheriv("aes-128-cbc")` which is considered a weak cryptographic mode. Where possible, leverage the industry standard recommendation which is to use a block cipher such as `AES` with at least `128-bit` strength, an example of a secure algorithm is `AES-256-GCM`. If your company has its own guidelines, you should follow your company's internal best practices.

## Affected Files

- `extensions/googlechat/src/channel.test.ts`: 4
- `src/auto-reply/reply/export-html/template.html`: 4
- `apps/macos/Sources/OpenClaw/OpenClawConfigFile.swift`: 3
- `apps/macos/Sources/OpenClaw/Resources/Info.plist`: 2
- `apps/macos/Tests/OpenClawIPCTests/GatewayLaunchAgentManagerTests.swift`: 2
- `apps/shared/OpenClawKit/Sources/OpenClawKit/GenericPasswordKeychainStore.swift`: 2
- `apps/android/app/src/main/AndroidManifest.xml`: 1
- `apps/ios/Sources/Info.plist`: 1
- `apps/macos/Sources/OpenClaw/CanvasWindowController.swift`: 1
- `apps/macos/Sources/OpenClaw/ExecApprovals.swift`: 1
- `apps/macos/Sources/OpenClaw/PortGuardian.swift`: 1
- `apps/shared/OpenClawKit/Sources/OpenClawKit/DeviceAuthStore.swift`: 1
- `apps/shared/OpenClawKit/Sources/OpenClawKit/DeviceIdentity.swift`: 1
- `extensions/feishu/src/monitor.webhook-e2e.test.ts`: 1
- `extensions/googlechat/src/setup-surface.ts`: 1
- `extensions/voice-call/src/webhook/realtime-handler.ts`: 1
- `scripts/debug-claude-usage.ts`: 1
- `scripts/docker/cleanup-smoke/Dockerfile`: 1
- `scripts/docker/install-sh-smoke/Dockerfile`: 1
- `src/agents/model-auth-label.test.ts`: 1
- `src/config/redact-snapshot.test.ts`: 1
- `src/media/server.ts`: 1
- `ui/src/ui/chat/tool-cards.test.ts`: 1

## Affected Libraries (import heuristics)

- `vitest`: 5
- `node:crypto`: 2
- `express`: 1
- `json5`: 1
- `lit`: 1
- `node:child_process`: 1
- `openclaw/plugin-sdk/setup`: 1

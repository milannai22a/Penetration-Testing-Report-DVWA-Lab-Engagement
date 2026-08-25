# Penetration Testing Report — DVWA Lab Engagement

**Prepared for:** Training Program Submission
**Author / Tester:** Milan Nai (Kali Linux system user: `ramiro`)
**Engagement Dates:** 2026-08-21 to 2026-08-23
**Engagement Type:** Authorized, simulated penetration test (educational lab)
**Target:** Damn Vulnerable Web Application (DVWA), self-hosted lab instance (`127.0.0.1`)

---

## 1. Executive Summary

This report presents the results of a simulated, authorized penetration test performed against a self-hosted instance of Damn Vulnerable Web Application (DVWA), used strictly as an educational lab target. The engagement combined a reconnaissance phase with a targeted web application security assessment, following a structured methodology aligned with the OWASP Testing Guide and NIST SP 800-115.

Testing identified **three exploitable vulnerabilities** and **several supporting configuration weaknesses**. The most significant finding is a **High-severity SQL Injection** vulnerability that permits full enumeration of the application's user database, including password hashes. Two **Medium-severity Cross-Site Scripting (XSS)** vulnerabilities (Reflected and DOM-based) were also confirmed, which — notably — are made more dangerous by a supporting weakness identified during reconnaissance: session cookies issued without the `HttpOnly` flag, which would allow a successful XSS payload to directly steal a victim's session cookie.

Additional lower-risk observations from the reconnaissance phase (outdated server software, missing HTTP security headers, and exposed directory listings) further reduce the target's overall security posture, though none were independently exploited during this engagement.

| Severity | Count |
|---|---|
| High | 1 |
| Medium | 2 |
| Low / Informational | 4 |

All findings are consistent with DVWA's intended design as an intentionally vulnerable training platform. Remediation guidance for each finding is provided in Section 6, and retest recommendations are provided in Section 7.

---

## 2. Scope and Rules of Engagement

- **Target host:** `127.0.0.1` (localhost)
- **Target application:** Damn Vulnerable Web Application (DVWA) v1.10 *Development*
- **Authorization:** Self-owned lab environment, used strictly for personal training under a controlled, isolated setup, consistent with DVWA's own documented guidance for legal use
- **Testing window:** 2026-08-21 (reconnaissance) and 2026-08-23 (web application assessment)
- **Permitted activities:** Passive/active reconnaissance, non-destructive exploitation of web application logic flaws, evidence capture via screenshots and tool output logs
- **Prohibited activities:** Any scanning, probing, or testing of hosts or services outside the local DVWA instance; any denial-of-service or destructive testing
- **DVWA Security Level:** Low, used to clearly demonstrate underlying weaknesses without WAF/filter interference

---

## 3. Methodology

Testing followed a phased approach consistent with NIST SP 800-115 (Planning, Discovery, Attack, Reporting) and the OWASP Testing Guide's approach to information gathering and vulnerability identification.

### Phase 1 — Planning
Scope and rules of engagement were defined (Section 2) prior to any testing activity, confirming the target as a self-owned, authorized lab instance.

### Phase 2 — Discovery / Reconnaissance
- **Host discovery:** `nmap -sn` to confirm the target was live.
- **Port and service enumeration:** `nmap -sV -sC -p-` for full-port scanning with service/version detection and default NSE scripts.
- **Web technology fingerprinting:** `whatweb` to identify server, backend language, and application signatures.
- **Web server configuration review:** `nikto` to check for common misconfigurations, missing headers, and exposed directories.
- **Manual review:** Browser-based inspection of the DVWA home page and application structure.

### Phase 3 — Attack / Vulnerability Testing
Manual, safe proof-of-concept testing was performed against specific DVWA modules, using OWASP Top 10-aligned test cases:
- **SQL Injection module** — boolean-based and UNION-based injection test cases against the `User ID` parameter.
- **XSS (Reflected) module** — script injection into the name input field.
- **XSS (DOM) module** — script injection via the `default` URL parameter.

All payloads used were non-destructive proof-of-concept strings intended solely to demonstrate the presence of a flaw, not to cause harm.

### Phase 4 — Reporting
Findings were consolidated, risk-rated using CVSS v3.1, and documented with evidence, impact analysis, and remediation guidance (this report).

---

## 4. Summary of Findings

| ID | Finding | Category | Severity | CVSS v3.1 |
|---|---|---|---|---|
| F-01 | SQL Injection (boolean- and UNION-based) | Injection | **High** | 8.1 |
| F-02 | Reflected Cross-Site Scripting | Injection | **Medium** | 6.1 |
| F-03 | DOM-based Cross-Site Scripting | Injection | **Medium** | 6.1 |
| F-04 | Session cookies missing `HttpOnly` flag | Security Misconfiguration | Low | — (qualitative) |
| F-05 | Missing HTTP security headers | Security Misconfiguration | Low | — (qualitative) |
| F-06 | Outdated Apache version (2.4.25) | Vulnerable Components | Low | — (qualitative) |
| F-07 | Directory indexing on `/config/` and `/docs/` | Security Misconfiguration | Informational | — (qualitative) |

---

## 5. Detailed Findings and Evidence

### F-01: SQL Injection — *High (CVSS 8.1)*
**CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`

**Location:** SQL Injection module — `User ID` input field

**Description:** User-supplied input is concatenated directly into a backend SQL query without parameterization or sanitization.

**Evidence:**

*Step 1 — Payload submitted in the `User ID` field:*

![SQLi payload input](report-assets/sqli-01-payload-input.png)

*Step 2 — Boolean-based bypass (`1' OR '1'='1`) returns every row of the `users` table instead of a single record:*

![SQLi boolean bypass results](report-assets/sqli-02-boolean-bypass-results.png)

*Step 3 — UNION-based injection (`1' UNION SELECT user, password FROM users #`) returns usernames alongside password hashes (e.g. `admin` / `5f4dcc3b5aa765d61d8327deb882cf99`), confirming arbitrary column/table extraction was possible:*

![SQLi UNION hash extraction](report-assets/sqli-03-union-hash-extraction.png)

**Impact:** An attacker could bypass intended query logic to enumerate the entire user table, extract credential hashes, and potentially pivot to further attacks depending on database account privileges.

---

### F-02: Reflected Cross-Site Scripting — *Medium (CVSS 6.1)*
**CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`

**Location:** XSS (Reflected) module — "What's your name?" input field

**Description:** User input submitted via the name field is reflected back into the page's HTML response without output encoding, allowing injected script to execute in the victim's browser.

**Evidence:**

*Payload `<script>alert('XSS')</script>` submitted into the name field, reflected unescaped into the page (visible as raw script tags in the input box, with "Hello" rendered below):*

![Reflected XSS payload and output](report-assets/xss-reflected-01-payload-output.png)

*Resulting JavaScript execution — browser alert dialog confirming the injected script ran:*

![Reflected XSS alert popup](report-assets/xss-reflected-02-alert-popup.png)

**Impact:** An attacker could craft a malicious link that, when clicked by a victim, executes arbitrary JavaScript in the victim's browser session.

---

### F-03: DOM-based Cross-Site Scripting — *Medium (CVSS 6.1)*
**CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`

**Location:** XSS (DOM) module — `default` URL parameter

**Description:** The `default` parameter is written into the page's DOM client-side without sanitization, allowing injected script to execute without any request reaching the server for that value.

**Evidence:**

*Payload delivered via the `default` URL parameter — `localhost/vulnerabilities/xss_d/?default=<script>alert(1)</script>`:*

![DOM XSS payload in URL](report-assets/xss-dom-01-payload-url.png)

*Resulting JavaScript execution — browser alert dialog confirming the injected script ran client-side, with no server round-trip required for this value:*

![DOM XSS alert popup](report-assets/xss-dom-02-alert-popup.png)

**Impact:** Equivalent to F-02, with the added risk that the payload is not visible in server-side logs, complicating detection.

**Compounding factor:** Both F-02 and F-03 are made more severe in combination with **F-04** (missing `HttpOnly` cookie flag) — in a real deployment, either XSS finding could be weaponized to directly exfiltrate the `PHPSESSID` session cookie via `document.cookie`, leading to full session hijacking rather than just script execution in isolation.

---

### F-04: Session Cookies Missing `HttpOnly` Flag — *Low*

**Location:** Application-wide (`PHPSESSID`, `security` cookies)

**Description:** Both nikto and nmap's NSE cookie-flag check independently confirmed that session cookies are issued without the `HttpOnly` attribute.

**Evidence:** `nikto` reported both `PHPSESSID` and `security` cookies "created without the httponly flag"; `nmap`'s `http-cookie-flags` script confirmed the same for `/`.

**Impact:** Without `HttpOnly`, client-side JavaScript (including an attacker's XSS payload) can read the session cookie directly, enabling session hijacking if combined with F-02 or F-03.

---

### F-05: Missing HTTP Security Headers — *Low*

**Description:** `nikto` identified the absence of several recommended security headers: `Content-Security-Policy`, `X-Content-Type-Options`, `Strict-Transport-Security`, `Referrer-Policy`, and `Permissions-Policy`.

**Impact:** Absence of these headers removes browser-level defense-in-depth protections against clickjacking, MIME-sniffing attacks, and (in combination with F-02/F-03) reduces the friction for a successful XSS exploit chain.

---

### F-06: Outdated Apache Version — *Low*

**Description:** `nikto` flagged the server banner as Apache/2.4.25 (Debian), noted as outdated relative to current stable releases at time of testing.

**Impact:** Running outdated server software increases exposure to any vulnerabilities patched in later releases; exact risk depends on which CVEs apply to the specific version in use.

---

### F-07: Directory Indexing Exposed — *Informational*

**Description:** `nikto` identified directory indexing enabled on `/config/` (with a note that configuration information may be available remotely) and `/docs/`.

**Impact:** Directory indexing can expose file structure and, in the case of `/config/`, potentially sensitive configuration details to an attacker performing reconnaissance.

---

## 6. Remediation Summary

| ID | Recommendation |
|---|---|
| F-01 | Use parameterized queries/prepared statements for all database access; apply least-privilege database accounts; validate input type (e.g. numeric-only for `User ID`); use salted strong password hashing (bcrypt/argon2) |
| F-02, F-03 | Apply context-aware output encoding for all user-supplied data rendered into HTML/DOM; avoid unsafe DOM sinks (`innerHTML`, `document.write`); implement a Content Security Policy |
| F-04 | Set the `HttpOnly` flag on all session cookies |
| F-05 | Configure the web server to send recommended security headers (CSP, X-Content-Type-Options, Strict-Transport-Security, Referrer-Policy, Permissions-Policy) |
| F-06 | Upgrade Apache to the latest stable release and establish a regular patching cadence |
| F-07 | Disable directory indexing (`Options -Indexes` in Apache config) and restrict access to `/config/` |

---

## 7. Retest Recommendations

- Re-test F-01 through F-03 after remediation using the same proof-of-concept payloads to confirm the injection points are no longer exploitable.
- Verify F-04 by re-inspecting cookie attributes (via `nmap`'s `http-cookie-flags` script or browser developer tools) to confirm `HttpOnly` is set.
- Re-run the `nikto` scan post-remediation to confirm F-05, F-06, and F-07 no longer appear in output.
- Consider expanding the retest scope to include Brute Force/Weak Session IDs and File Inclusion/File Upload modules, which were out of scope for this engagement but remain untested attack surface within the same application.
- Repeat testing at DVWA's Medium and High security levels to validate that any implemented mitigations hold up under partial application-level filtering, not just at Low security.

---

## 8. Tools and Resources Used

| Tool / Resource | Purpose |
|---|---|
| `nmap` | Host discovery, port/service/version scanning |
| `whatweb` | Web technology fingerprinting |
| `nikto` | Web server misconfiguration scanning |
| DVWA (Damn Vulnerable Web Application) | Target lab application |
| Web browser (manual testing) | Payload submission and evidence capture |
| OWASP Testing Guide | Testing methodology reference |
| NIST SP 800-115 | Overall engagement methodology reference |
| CVSS v3.1 Documentation | Risk scoring reference |

No credentials, API keys, or sensitive data are included in this report. Password hashes shown belong to DVWA's own publicly documented default test dataset and do not represent real user data.

---

## 9. Conclusion

This engagement confirmed that the DVWA lab target, at its Low security setting, contains a High-severity SQL Injection vulnerability and two Medium-severity XSS vulnerabilities, compounded by several supporting configuration weaknesses identified during reconnaissance. Taken together, these findings illustrate a realistic exploit chain: an attacker could use XSS to steal a session cookie left unprotected by a missing `HttpOnly` flag, or use SQL Injection to directly extract user credentials — both consistent with common real-world risks described in the OWASP Top 10. All findings are remediable using standard secure development practices, and retesting is recommended once fixes are applied.

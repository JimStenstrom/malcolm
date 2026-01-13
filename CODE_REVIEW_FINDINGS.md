# Malcolm Critical Code Review Findings

**Review Date:** 2026-01-13
**Reviewer:** Claude Code
**Branch:** `claude/malcolm-code-review-zzBHV`
**Upstream Repository:** https://github.com/cisagov/Malcolm

## Executive Summary

Malcolm is a comprehensive network traffic analysis platform maintained by Idaho National Laboratory (INL) in cooperation with CISA. This critical code review identified several security concerns, code quality issues, and areas for improvement. The project shows signs of mature development but has accumulated technical debt and security configurations that favor convenience over hardened defaults.

**Note:** Several issues may already be tracked upstream at https://github.com/cisagov/Malcolm/issues

---

## Critical Security Issues

### 1. SSL/TLS Certificate Verification Disabled by Default

**Severity:** HIGH
**Files Affected:**
- `config/opensearch.env.example:23` - `OPENSEARCH_SSL_CERTIFICATE_VERIFICATION=false`
- `api/project/config.py:41` - Default value is `'false'`
- `api/project/__init__.py:1125,1143,1417` - `verify=False` hardcoded

**Description:**
SSL certificate verification is disabled by default across multiple components. This exposes the system to man-in-the-middle (MITM) attacks when communicating with OpenSearch, NetBox, and Arkime services.

```python
# api/project/__init__.py:1125
"arkime": (lambda: requests.get(arkimeStatusUrl, verify=False).raise_for_status() or True, False),

# api/project/__init__.py:1417
response = requests.get(url, headers=headers, verify=False)
```

**Recommendation:**
- Change default to `true` for production deployments
- Document the security implications prominently
- Consider separate dev/prod configuration profiles

**Related Upstream Issues:** May relate to configuration system overhaul (#766, #767, #768)

---

### 2. Default Credentials in Configuration Examples

**Severity:** HIGH
**Files Affected:**
- `config/netbox-secret.env.example:8` - `SUPERUSER_PASSWORD=admin`
- `config/postgres.env.example:6,10,14` - Default passwords like `xxxxxxxxxxxxxxxx`

**Description:**
Example configuration files contain weak default passwords. Users who deploy without changing these expose their systems to unauthorized access.

```
SUPERUSER_NAME=admin
SUPERUSER_PASSWORD=admin
```

**Recommendation:**
- Remove all default passwords from example files
- Force password generation during installation
- Add a startup check that refuses to run with default credentials

---

### 3. Role-Based Access Control Header Spoofing Risk

**Severity:** MEDIUM-HIGH
**File:** `api/project/__init__.py:265-382`

**Description:**
The API relies on `X-Forwarded-Roles` header for authorization:

```python
client_roles = [role for role in map(str.strip, req.headers.get('X-Forwarded-Roles', '').split(',')) if role]
```

If nginx is misconfigured or bypassed, attackers can inject arbitrary roles by setting this header directly.

**Recommendation:**
- Ensure nginx always strips/overwrites this header from external requests
- Add documentation warning about this security-critical configuration
- Consider JWT-based authentication for stronger guarantees

---

### 4. Container Security - Elevated Privileges

**Severity:** MEDIUM
**File:** `docker-compose.yml`

**Description:**
Several containers run with elevated Linux capabilities that increase attack surface:

```yaml
# arkime-live, zeek-live, suricata-live, pcap-capture
cap_add:
  - IPC_LOCK
  - SYS_RESOURCE
  - NET_ADMIN
  - NET_RAW
  - SYS_NICE
  - SYS_ADMIN  # pcap-capture only
```

Additionally, `arkime-live`, `zeek-live`, and `suricata-live` use `network_mode: host` which breaks container network isolation.

**Recommendation:**
- Document security implications of live capture mode
- Consider running live capture containers in a separate, isolated deployment
- Use Linux namespaces where possible instead of full host network mode

---

### 5. Shell Injection Vulnerabilities

**Severity:** MEDIUM
**Files Affected:**
- `scripts/malcolm_utils.py:1421` - `shell=True` in subprocess
- `scripts/malcolm_common.py:548` - `os.system()` usage

**Description:**
Use of `shell=True` and `os.system()` can lead to command injection if user input flows to these functions:

```python
# scripts/malcolm_utils.py:1421
[command], input=stdin, universal_newlines=True, capture_output=True, shell=True, timeout=timeout

# scripts/malcolm_common.py:548
os.system("clear" if platform.system() != PLATFORM_WINDOWS else "cls")
```

**Recommendation:**
- Audit all call sites to ensure no user input reaches these functions
- Replace `shell=True` with explicit command lists where possible
- Replace `os.system()` with subprocess calls

---

## Code Quality Issues

### 6. Deprecated Python APIs

**Severity:** LOW
**Files Affected:**
- `api/project/__init__.py:404,412`
- `shared/bin/zeek_threat_feed_utils.py:1063,1109`

**Description:**
The code uses `datetime.utcfromtimestamp()` which is deprecated since Python 3.12:

```python
datetime.utcfromtimestamp(int(start_time_str))
```

**Recommendation:**
Replace with timezone-aware alternatives:
```python
datetime.fromtimestamp(int(start_time_str), tz=timezone.utc)
```

---

### 7. Suppressed Security Warnings

**Severity:** LOW
**File:** `api/project/__init__.py:169`

**Description:**
Security warnings from urllib3 are globally suppressed:

```python
urllib3.disable_warnings()
```

This hides legitimate security concerns during development and operation.

**Recommendation:**
- Remove global warning suppression
- Handle specific warnings at the point of use if truly necessary

---

### 8. Missing Input Validation

**Severity:** MEDIUM
**File:** `api/project/__init__.py`

**Description:**
The API accepts filter parameters that are passed directly to OpenSearch queries without comprehensive validation:

```python
def getfilters(args):
    if filters := args.get("filter"):
        if isinstance(filters, str):
            filters = json.loads(filters)  # Could throw, but no validation of content
```

While OpenSearch DSL provides some protection, malformed or malicious filter structures could cause unexpected behavior.

**Recommendation:**
- Add schema validation for filter parameters
- Implement rate limiting on API endpoints
- Add audit logging for query operations

---

### 9. Broad Exception Handling

**Severity:** LOW
**Files:** Multiple

**Description:**
Many functions use broad `except Exception` blocks that can hide real errors:

```python
except Exception as e:
    if debugApi:
        print(f"{type(e).__name__}: {str(e)} ...")
```

**Recommendation:**
- Catch specific exception types
- Ensure all exceptions are logged (not just in debug mode)
- Consider structured logging for better observability

---

### 10. TODOs and Incomplete Features

**Severity:** INFO
**Files:** Multiple

**Description:**
The codebase contains several TODO comments indicating incomplete work:

- `api/project/__init__.py:1222` - Deprecated API usage acknowledged but not fixed
- `scripts/control.py:935` - NetBox backup not implemented for Kubernetes
- `scripts/malcolm_common.py:1747` - Duplicate log filtering not implemented

---

## Existing Upstream Issues (Reference)

The following issues are already tracked at https://github.com/cisagov/Malcolm/issues:

| Issue | Title | Relevance |
|-------|-------|-----------|
| #849 | stun_nat log parsing error | Bug - Logstash parsing |
| #843 | zeek_intel_setup.sh orphaned lock file | Bug - Cloud deployments |
| #827 | Raspberry Pi build broken | Bug - Platform support |
| #775 | Network statistics aggregation issue | Bug - Dashboard |
| #766-768 | Configuration system overhaul | Enhancement - May address some security issues |

---

## Recommendations Summary

### Immediate Actions (Security)
1. Change SSL verification default to `true` for production
2. Remove default passwords from example configurations
3. Add header validation/stripping in nginx configuration
4. Audit `shell=True` usage for injection risks

### Short-term Actions (Code Quality)
1. Replace deprecated `datetime.utcfromtimestamp()` calls
2. Remove global warning suppression
3. Add input validation for API filter parameters
4. Implement rate limiting on API endpoints

### Long-term Actions (Architecture)
1. Implement proper secret management (e.g., HashiCorp Vault integration)
2. Add CSRF protection to API endpoints
3. Implement comprehensive audit logging
4. Consider separate hardened configuration profiles for production deployments

---

## Conclusion

Malcolm is a sophisticated and valuable network security monitoring platform. The issues identified are common in complex security tooling that must balance usability with security. The security concerns around default configurations are particularly important to address, as users deploying Malcolm in sensitive environments may not realize the implications of the defaults.

Given the note that this project may be "thrown over the fence," maintaining these findings as documentation and potentially contributing fixes upstream would benefit the broader community of Malcolm users.

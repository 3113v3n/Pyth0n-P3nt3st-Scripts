"""Constants and regex collections used by mobile static scanning."""

from __future__ import annotations

import re


class MobileStaticScanConstants:
    """Shared static-scan constants for Android/iOS artifact analysis."""

    MAX_FILE_SIZE_BYTES = 8 * 1024 * 1024
    MAX_TEXT_CHARS_PER_FILE = 500_000
    MAX_STRINGS_PER_FILE = 5_000
    THREAD_FACTOR = 2
    NUCLEI_TEMPLATE_SYNC_TTL_SECONDS = 24 * 60 * 60

    PRINTABLE_RE = re.compile(rb"[\x20-\x7E]{8,}")
    URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'<>]+", re.IGNORECASE)
    IP_RE = re.compile(
        # (?<!\d) blocks a match starting mid-digit-run (e.g. the "22.12.2.3"
        # tail of OID "...1722.12.2.3" — confirmed on a real app bundling a
        # PDF/crypto library whose embedded ASN.1 OID string literals were
        # being reported as discovered IP addresses); (?<!\d\.) additionally
        # blocks the first octet of an *already-matched* earlier group from
        # being re-matched as the start of a second, overlapping IP in a
        # 5+-component chain like "1.2.3.4.5".
        r"(?<!\d)(?<!\d\.)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\.\d)"
    )
    URL_TRAILING_JUNK_RE = re.compile(r"[.,;:)\]}>\"']+$")
    URL_PLACEHOLDER_RE = re.compile(r"%[a-zA-Z]")
    HOSTNAME_RE = re.compile(
        r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
        re.IGNORECASE,
    )
    IPV4_EXACT_RE = re.compile(
        r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$"
    )
    IP_CONTEXT_RE = re.compile(
        r"(?i)\b(?:ip|host|addr|address|src|source|dst|dest|destination|from|to|endpoint|server|dns)\b"
    )
    BASE64_TOKEN_RE = re.compile(r"\b(?:[A-Za-z0-9+/]{24,}={0,2})\b")
    BASE64_DATA_URI_PREFIX_RE = re.compile(
        r"(?i)data:(image|font|audio|video|application/(?:pdf|zip|gzip|octet-stream|x-font-ttf|x-font-woff|woff2?|vnd\.ms-fontobject))"
        r"[^,\n]{0,120};base64,"
    )
    BASE64_MAX_DECODE_DEPTH = 5
    MAX_BASE64_DECODE_BYTES = 8 * 1024 * 1024
    ANDROID_INT_LITERAL_RE = re.compile(r"(?<![\w$])(0x[0-9a-fA-F]{6,10}|\d{8,10})(?![\w$])")
    JAVA_STATIC_INT_ASSIGN_RE = re.compile(
        r"\b(?:public|private|protected)?\s*(?:static\s+)?(?:final\s+)?int\s+"
        r"([A-Za-z_$][\w$]*)\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*;"
    )
    SMALI_STATIC_INT_ASSIGN_RE = re.compile(
        r"\.field\s+[^\n]*\s+([A-Za-z_$][\w$]*)\s*:\s*I\s*=\s*(0x[0-9a-fA-F]+|\d+)"
    )
    JAVA_CLASS_RE = re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)\b")
    SMALI_CLASS_RE = re.compile(r"\.class[^\n]*\s+L([^;]+);")
    QUALIFIED_SYMBOL_RE = re.compile(r"\b([A-Za-z_$][\w$]*\.[A-Za-z_$][\w$]*)\b")
    SMALI_FIELD_REF_RE = re.compile(r"L([^;]+);->([A-Za-z_$][\w$]*)\s*:\s*I")

    TEXT_EXTENSIONS = {
        ".xml", ".json", ".txt", ".cfg", ".conf", ".ini", ".properties", ".yaml", ".yml",
        ".js", ".html", ".htm", ".css", ".csv", ".md", ".smali", ".java", ".kt", ".kts",
        ".swift", ".m", ".mm", ".plist", ".entitlements", ".gradle", ".pro", ".pbxproj",
    }
    BINARY_SKIP_EXTENSIONS = {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico", ".mp3", ".wav", ".ogg",
        ".mp4", ".mov", ".avi", ".ttf", ".otf", ".woff", ".woff2", ".so",
    }

    # React Native/Hermes (index.android.bundle, main.jsbundle) and large JSON
    # config/asset files routinely exceed MAX_FILE_SIZE_BYTES and commonly carry
    # hardcoded API endpoints/keys. Rather than skip them outright, these get a
    # bounded prefix scan instead of a hard skip.
    LARGE_TEXT_SCAN_EXTENSIONS = {".js", ".json", ".bundle", ".jsbundle"}
    LARGE_TEXT_SCAN_PREFIX_BYTES = 32 * 1024 * 1024

    URL_IGNORE_RE = re.compile(
        r"\.(?:css|gif|jpeg|jpg|ogg|otf|png|svg|ttf|woff|woff2)(?:\?|$)",
        re.IGNORECASE,
    )
    URL_NOISE_HOSTS = {
        "schemas.android.com",
        "android.googlesource.com",
        "www.w3.org",
        # Standards/RFC bodies — never real app endpoints
        "semver.org", "www.iana.org", "www.ietf.org", "tools.ietf.org", "www.rfc-editor.org",
        "openid.net", "www.unicode.org", "cldr.unicode.org", "www.unoosa.org",
        "unitsofmeasure.org", "ns.adobe.com",
        # Library documentation hosts
        "joda-time.sourceforge.net", "www.apache.org", "www.joda.org",
        "youtrack.jetbrains.com", "issuetracker.google.com",
        # Kotlin/Java doc hosts
        "kotlinlang.org", "docs.oracle.com",
    }
    # File path prefixes where http:// references are expected library/doc content.
    # We skip emitting cleartext endpoint risk findings for these paths.
    CLEARTEXT_SKIP_PATH_PREFIXES = (
        "unknown/google/",
        "unknown/googleapis/",
        "meta-inf/",
        "original/meta-inf/",
        "assets/dexguard",
    )
    # File suffixes that are documentation/license carriers, not application logic.
    CLEARTEXT_SKIP_SUFFIXES = (
        ".proto",
        "license.txt",
        "notice.txt",
        "license",
        "notice",
        "changelog",
        "readme",
        "authors",
        "copying",
    )
    # Known library smali package prefixes where TLS indicator patterns are expected
    # (they implement the API, they don't bypass it). Suppresses false positives in
    # HostnameVerifier/X509TrustManager scanning.
    TLS_LIBRARY_PATH_PREFIXES = (
        "smali_classes3/okhttp3/",
        "smali_classes3/okio/",
        "smali/com/google/android/libraries/places/",
        "smali_classes2/com/google/android/libraries/places/",
        "smali_classes3/com/google/firebase/perf/",
        "smali_classes2/com/google/android/gms/",
        "smali/com/google/android/gms/",
    )
    REPO_REFERENCE_HOSTS = {"github.com", "www.github.com", "gitlab.com", "bitbucket.org"}
    NETWORK_CONTEXT_HINTS = (
        "http://", "https://", "wss://", "host", "ip", "endpoint",
        "server", "socket", "connect", "address", "dns",
    )
    VERSION_CONTEXT_HINTS = (
        "version", "openssl", "libssl", "changelog", "release", "build", "sdk",
    )
    OID_CONTEXT_HINTS = (
        "oid", "asn1", "x509", "pkcs", "objectidentifier", "object identifier",
    )
    KNOWN_PUBLIC_SERVICE_IPS = {"1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}
    DANGEROUS_ANDROID_PERMISSIONS = {
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.READ_CALENDAR",
        "android.permission.WRITE_CALENDAR",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO",
        "android.permission.READ_PHONE_STATE",
        "android.permission.CALL_PHONE",
    }
    # Permissions deprecated in a given API level, with reason and replacement.
    DEPRECATED_ANDROID_PERMISSIONS: dict[str, tuple[int, str]] = {
        "android.permission.USE_FINGERPRINT": (28, "Replaced by USE_BIOMETRIC (API 28+)"),
        "android.permission.READ_PHONE_NUMBERS": (30, "Covered by READ_PHONE_STATE since API 30"),
        "android.permission.GET_ACCOUNTS": (26, "No longer grants account visibility (API 26+)"),
        "android.permission.PROCESS_OUTGOING_CALLS": (29, "Replaced by CALL_SCREENING role (API 29+)"),
        "android.permission.MOUNT_UNMOUNT_FILESYSTEMS": (0, "Legacy filesystem mount permission"),
    }
    # Keywords in activity/service class names that suggest a debug/test component.
    TEST_COMPONENT_KEYWORDS = (
        "uitest", "ui_test", "uiautomation", "debugactivity", "testactivity",
        "devactivity", "devsettings", "debugsettings", "stubactivity",
        "mockactivity", "sandboxactivity",
    )
    # High-severity location permissions — banking apps rarely need fine location.
    HIGH_SENSITIVITY_PERMISSIONS = {
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.RECORD_AUDIO",
    }

    SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
        ("AWS Access Key", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
        ("Google API Key", "high", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
        ("Stripe Live Key", "high", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
        ("GitHub Token", "high", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
        (
            "JWT Token",
            "medium",
            re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
        ),
        (
            "Hardcoded Credential Assignment",
            "high",
            re.compile(
                r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret|access[_-]?key)\b"
                r"\s*(?:[:=]|=>)\s*[\"'][^\"'\n]{6,}[\"']"
            ),
        ),
        (
            "Bearer/Auth Header Token",
            "high",
            re.compile(r"(?i)\b(?:authorization|bearer)\b[^\n]{0,120}"),
        ),
    ]

    NOISE_SECRET_VALUES = {
        "password", "passwd", "secret", "token", "apikey", "api_key", "changeme",
        "default", "dummy", "sample", "example", "test", "none", "null", "undefined",
        "your_password", "your_token", "insert_here",
    }
    OBFUSCATED_SECRET_KEYWORDS = (
        "access_key",
        "accesskey",
        "apikey",
        "api_key",
        "auth",
        "authorization",
        "bearer",
        "client_id",
        "client_secret",
        "credential",
        "jwt",
        "key",
        "otp",
        "pass",
        "password",
        "pin",
        "private",
        "refresh",
        "salt",
        "secret",
        "seed",
        "signing",
        "token",
    )
    SECRET_VALUE_RE = re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret|access[_-]?key)\b"
        r"\s*(?:[:=]|=>)\s*[\"']([^\"'\n]{6,})[\"']"
    )

    RISK_INDICATORS: list[tuple[str, str, str, tuple[str, ...]]] = [
        (
            "webview",
            "Potentially Unsafe WebView Usage",
            "medium",
            (
                "setjavascriptenabled(true)",
                "addjavascriptinterface(",
                "setallowfileaccess(true)",
                "setallowuniversalaccessfromfileurls(true)",
                "onreceivedsslerror",
                ".proceed()",
            ),
        ),
        (
            "tls",
            "Potential TLS Trust Bypass",
            "high",
            (
                "allowallhostnameverifier",
                "trustallcerts",
                "x509trustmanager",
                "hostnameverifier",
            ),
        ),
        (
            "deeplink",
            "Potential Deep Link Attack Surface",
            "low",
            (
                "android.intent.action.view",
                "cfbundleurltypes",
                "openurl(",
                "continueuseractivity",
            ),
        ),
    ]

    ADVANCED_RISK_REGEX: list[tuple[str, str, str, re.Pattern[str]]] = [
        (
            "hardcoded_secret",
            "Embedded Private Key Material",
            "critical",
            re.compile(
                r"-----BEGIN(?: RSA| EC| DSA| OPENSSH)? PRIVATE KEY-----",
                re.IGNORECASE,
            ),
        ),
        (
            "crypto",
            "Weak Hash Algorithm Usage",
            "high",
            re.compile(
                r"(?i)(?:"
                r"messagedigest\.getinstance\(\"(?:md5|sha-1)\"\)"          # Java/Kotlin source
                r"|const-string[^\n]+\"(?:md5|sha-1)\""                     # Smali bytecode
                r")"
            ),
        ),
        (
            "crypto",
            "Weak Cipher Mode (ECB) Usage",
            "high",
            re.compile(
                r"(?i)(?:"
                r"cipher\.getinstance\(\"[^\"]*ecb[^\"]*\"\)"               # Java/Kotlin source
                r"|const-string[^\n]+\"[^\"]*(?:ecb)[^\"]*\""               # Smali bytecode
                r")"
            ),
        ),
        (
            "crypto",
            "Weak Cipher Algorithm Usage",
            "high",
            re.compile(
                r"(?i)(?:"
                r"cipher\.getinstance\(\"(?:des|desede|rc2|rc4)[^\"]*\"\)"  # Java/Kotlin source
                r"|const-string[^\n]+\"(?:des|desede|rc2|rc4)(?:/[^\"]+)?\""  # Smali bytecode
                r")"
            ),
        ),
        (
            "webview",
            "WebView Mixed Content Always Allow",
            "high",
            re.compile(r"(?i)setmixedcontentmode\s*\(\s*websettings\.mixed_content_always_allow"),
        ),
        (
            "webview",
            "WebView File URL Access Relaxed",
            "high",
            re.compile(r"(?i)setallowfileaccessfromfileurls\s*\(\s*true\s*\)"),
        ),
        (
            "crypto",
            "Potential Insecure PRNG (SHA1PRNG)",
            "medium",
            re.compile(r"(?i)sha1prng"),
        ),
        (
            "logging",
            "Sensitive Data Logged to Console",
            "medium",
            re.compile(r"(?i)log\.[vdiew]\([^\n]*(?:password|token|secret|api[_-]?key)"),
        ),
        (
            "data_access",
            "Potential SQL Injection Sink (rawQuery Concatenation)",
            "high",
            re.compile(r"(?i)rawquery\s*\([^\n]*\+[^\n]*\)"),
        ),
        (
            "data_access",
            "Potential SQL Injection Sink (execSQL Concatenation)",
            "high",
            re.compile(r"(?i)execsql\s*\([^\n]*\+[^\n]*\)"),
        ),
        (
            "storage",
            "Legacy World-Readable/Writeable Storage Mode",
            "high",
            re.compile(r"(?i)\bMODE_WORLD_(?:READABLE|WRITEABLE)\b"),
        ),
        (
            "logging",
            "Sensitive Data Logged in NSLog/print",
            "medium",
            re.compile(r"(?i)\b(?:nslog|print)\s*\([^\n]*(?:password|token|secret|api[_-]?key)"),
        ),
        (
            "intent_security",
            "Potential Broadcast Exposure (Heuristic)",
            "low",
            re.compile(r"(?i)\bsendbroadcast\s*\("),
        ),
        # ── Modern Android attack techniques (2024-2026 relevance) ──────────
        # Intent redirection (CWE-926): an extra extracted from an inbound
        # Intent is handed straight to startActivity/startService, letting a
        # malicious app reach components that are not exported themselves.
        (
            "intent_security",
            "Potential Intent Redirection Into Internal Component",
            "high",
            re.compile(
                r"(?is)get(?:parcelable|serializable|extras?)[a-z]*\s*\([^\n]{0,160}?"
                r"\bstart(?:activity|activityforresult|service|foregroundservice)\s*\("
            ),
        ),
        # Mutable PendingIntents can be re-filled or hijacked by another app.
        # Presence only: the analyst must confirm whether FLAG_IMMUTABLE is set
        # (mandatory for apps targeting Android 12+).
        (
            "intent_security",
            "PendingIntent Mutability Review Required",
            "low",
            re.compile(r"(?i)\bpendingintent\.get(?:activity|activities|broadcast|service|foregroundservice)\s*\("),
        ),
        # Loading executable code at runtime defeats static review and is the
        # standard delivery mechanism for droppers and overlay malware.
        (
            "code_integrity",
            "Dynamic Code Loading",
            "medium",
            re.compile(r"(?i)\b(?:inmemorydexclassloader|dexclassloader|pathclassloader|baseloader)\s*\("),
        ),
        # Accessibility abuse powers overlay (ATS) credential theft in banking
        # trojans — the service can read and click on behalf of the user.
        (
            "overlay",
            "Accessibility Service Declared (Overlay Abuse Vector)",
            "medium",
            re.compile(r"(?i)\b(?:bind_accessibility_service|accessibilityservice|setaccessibilityfocus)\b"),
        ),
        # Overlay/tapjacking protection explicitly disabled on a view.
        (
            "overlay",
            "Tapjacking Protection Explicitly Disabled",
            "medium",
            re.compile(r"(?i)setfiltertoucheswhenobscured\s*\(\s*false\s*\)"),
        ),
        # Screen capture lets a hostile process read the rendered UI (OTPs).
        (
            "privacy",
            "Screen Capture Capability (MediaProjection)",
            "medium",
            re.compile(r"(?i)\b(?:mediaprojection|createvirtualdisplay|createscreencaptureintent)\b"),
        ),
        # Clipboard reads are a live OTP/interception vector on Android 10+.
        (
            "privacy",
            "Clipboard Read (Potential OTP Interception)",
            "low",
            re.compile(r"(?i)\b(?:getprimaryclip|primaryclip|clipboardmanager|setprimaryclip)\b"),
        ),
        # Provider path traversal: user-controlled filename concatenated into
        # the file lookup performed by openFile().
        (
            "data_access",
            "ContentProvider openFile Path Concatenation",
            "high",
            re.compile(r"(?i)openfile\s*\([^\n]{0,140}(?:\+|\.concat)\s*[^\n]{0,100}\)"),
        ),
        # Embedded cloud backend configuration: the starting point for the
        # mobile -> external validation bridge.
        (
            "cloud_config",
            "Embedded Cloud Backend Configuration",
            "medium",
            re.compile(
                r"(?i)(?:firebaseio\.com|firebasedatabase\.app|firebase_database_url|"
                r"google-services|s3\.amazonaws\.com|storage\.googleapis\.com|"
                r"blob\.core\.windows\.net)"
            ),
        ),
        # Third-party SDK tokens are commonly extracted from repackaged apps.
        (
            "hardcoded_secret",
            "Embedded Third-Party SDK Token",
            "medium",
            re.compile(r"(?i)\b(?:facebook_app_id|facebook_client_token|fb_[a-z_]*token|twitter_consumer_secret)\b"),
        ),
        # ── iOS ─────────────────────────────────────────────────────────────
        # App Transport Security relaxed: the modern equivalent of allowing
        # cleartext on iOS.
        (
            "transport_security",
            "iOS App Transport Security Relaxed",
            "high",
            re.compile(r"(?i)\bnsallowsarbitraryloads(?:inwebcontent|forlocalnetworking|inmedia|forwebsockets)?\b"),
        ),
        # Keychain items accessible while the device is locked (including from
        # a backup) are readable by anyone holding the device.
        (
            "hardcoded_secret",
            "iOS Keychain Item Accessible Always",
            "high",
            re.compile(r"(?i)\bksecattraccessible(?:always|always[b]?)\b"),
        ),
        # UIWebView is deprecated and carries unfixed legacy issues.
        (
            "webview",
            "Deprecated UIWebView Usage",
            "medium",
            re.compile(r"(?i)\buiwebview\b"),
        ),
    ]

    SEVERITY_WEIGHTS = {
        "critical": 10,
        "high": 7,
        "medium": 4,
        "low": 2,
        "info": 1,
    }

    CONTROL_INDICATORS: list[tuple[str, str, str, tuple[str, ...]]] = [
        (
            "integrity",
            "Play Integrity/SafetyNet Signal",
            "info",
            ("integritymanager", "play integrity", "safetynet", "ctsprofilematch", "basicintegrity"),
        ),
        (
            "anti_tamper",
            "App Signature Validation Logic",
            "info",
            (
                "getsigningcertificates",
                "packageinfo.signatures",
                "signinginfo",
                "getpackageinfo(",
                "certificatefactory.getinstance",
                "messagedigest.getinstance(\"sha-256\")",
            ),
        ),
        (
            "anti_root",
            "Root/Jailbreak Detection Logic",
            "info",
            (
                "isdevice rooted",
                "jailbreak",
                "cydia",
                "magisk",
                "su/bin/su",
                "test-keys",
                "ro.debuggable",
                "ro.secure",
            ),
        ),
        (
            "anti_debug",
            "Anti-Debugging Signal",
            "info",
            ("isdebuggerconnected", "debugger", "ptrace", "tracerpid"),
        ),
        (
            "pinning",
            "Certificate Pinning Signal",
            "info",
            ("certificatepinner", "network_security_config", "sec_trust_evaluate", "trustkit"),
        ),
        (
            "secure_storage",
            "Secure Storage API Usage",
            "info",
            ("androidkeystore", "encryptedsharedpreferences", "keychain", "ksecattr"),
        ),
        (
            "remote_config",
            "Firebase Remote Config in Use",
            "info",
            ("firebaseremoteconfig", "remoteconfig.getinstance", "remoteconfigregistrar"),
        ),
        (
            "obfuscation",
            "Code Obfuscation / Anti-Reversing Tool Detected",
            "info",
            ("pairip", "dexguard", "proguard", "r8", "vmrunner", "vmdecryptor"),
        ),
    ]

    # Sensitivity map: permission -> severity override (when it warrants more than "low")
    PERMISSION_SEVERITY_OVERRIDES: dict[str, str] = {
        "android.permission.ACCESS_FINE_LOCATION": "medium",
        "android.permission.READ_SMS": "high",
        "android.permission.RECEIVE_SMS": "high",
        "android.permission.RECORD_AUDIO": "medium",
    }

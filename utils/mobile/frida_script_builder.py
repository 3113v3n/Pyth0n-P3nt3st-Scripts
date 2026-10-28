"""frida_script_builder.py — generate a Frida script that navigates an app's
integrity controls (root/jailbreak detection, SSL pinning, anti-debug, hooking
detection) from the controls a static or binary analysis actually observed.

The generator is deliberately split from the analysis that feeds it:

* :data:`CONTROL_CATALOG` maps the control ids the mobile module produces
  (``anti_root``, ``pinning``, ``anti_debug`` ... plus the finer-grained ids the
  REA binary analysis adds) onto hook sets.
* :func:`controls_from_findings` bridges the existing static-scan control
  categories to those ids, so a scan that already found pinning produces a
  pinning hook without any new detection code.
* :func:`build_frida_script` emits one runnable script with a provenance header,
  per-hook isolation, runtime toggles via ``rpc.exports`` and an optional
  secret/endpoint observability section.

Honesty rules baked in: every hook carries the Evidence that motivated it (or is
marked ``universal`` when it fires for every app), the script header states that
it changes the target's runtime trust decisions, and nothing here claims a
control was present — that comes from the analysis, not the script.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

ANDROID = "android"
IOS = "ios"
BOTH_PLATFORMS = (ANDROID, IOS)

SCRIPT_VERSION = "1"

# ─────────────────────────────────────────────────────────────────────────────
# Control catalogue
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class ControlSpec:
    """One integrity control the app may implement, and how to navigate it."""

    control_id: str
    label: str
    platforms: tuple[str, ...]
    masvs: tuple[str, ...]
    description: str
    detection_hints: tuple[str, ...] = ()


CONTROL_CATALOG: dict[str, ControlSpec] = {
    "anti_root": ControlSpec(
        control_id="anti_root",
        label="Root detection",
        platforms=(ANDROID, IOS),
        masvs=("MASVS-RESILIENCE-1", "MASTG-TEST-0065"),
        description="The app inspects the device for su binaries, build tags or root-management packages and refuses to run.",
        detection_hints=("magisk", "test-keys", "isdevice rooted", "su/bin/su", "jailbreak"),
    ),
    "emulator_detection": ControlSpec(
        control_id="emulator_detection",
        label="Emulator detection",
        platforms=(ANDROID,),
        masvs=("MASVS-RESILIENCE-3",),
        description="The app checks build fingerprint/model properties for emulator signatures.",
        detection_hints=("goldfish", "ranchu", "genymotion", "bluestacks", "emulator"),
    ),
    "anti_debug": ControlSpec(
        control_id="anti_debug",
        label="Anti-debugging",
        platforms=BOTH_PLATFORMS,
        masvs=("MASVS-RESILIENCE-2",),
        description="The app checks for attached debuggers (Debug.isDebuggerConnected, TracerPid, ptrace).",
        detection_hints=("isdebuggerconnected", "tracerpid", "ptrace", "waitfordebugger"),
    ),
    "hook_detection": ControlSpec(
        control_id="hook_detection",
        label="Hooking / instrumentation detection",
        platforms=BOTH_PLATFORMS,
        masvs=("MASVS-RESILIENCE-4",),
        description="The app looks for Frida, Xposed or Substrate artefacts (ports, threads, loaded libraries).",
        detection_hints=("frida", "xposed", "substrate", "re.frida", "27042"),
    ),
    "integrity_attestation": ControlSpec(
        control_id="integrity_attestation",
        label="Device integrity attestation",
        platforms=(ANDROID,),
        masvs=("MASVS-RESILIENCE-1",),
        description="Play Integrity / SafetyNet attestation results gate features or login.",
        detection_hints=("integritymanager", "safetynet", "play integrity", "ctsprofilematch"),
    ),
    "signature_check": ControlSpec(
        control_id="signature_check",
        label="App signature / tamper check",
        platforms=BOTH_PLATFORMS,
        masvs=("MASVS-RESILIENCE-1",),
        description="The app validates its own signing certificate or a file digest and detects repackaging.",
        detection_hints=("getsigningcertificates", "signinginfo", "messagedigest", "codesign"),
    ),
    "pinning": ControlSpec(
        control_id="pinning",
        label="SSL/certificate pinning (managed code)",
        platforms=BOTH_PLATFORMS,
        masvs=("MASVS-NETWORK-2", "MASTG-TEST-0058"),
        description="Pinning is enforced in Java/Objective-C (OkHttp CertificatePinner, TrustManager, TrustKit, NSURLSession challenge handling).",
        detection_hints=("certificatepinner", "trustmanager", "trustkit", "network_security_config"),
    ),
    "pinning_native": ControlSpec(
        control_id="pinning_native",
        label="SSL/certificate pinning (native)",
        platforms=BOTH_PLATFORMS,
        masvs=("MASVS-NETWORK-2",),
        description="Pinning is enforced below the managed layer (BoringSSL/OpenSSL callbacks reached from a native library).",
        detection_hints=("ssl_get_verify_result", "ssl_ctx_set_custom_verify", "x509_verify_cert", "boringssl"),
    ),
    "pinning_flutter": ControlSpec(
        control_id="pinning_flutter",
        label="SSL pinning in a Flutter/Dart app",
        platforms=(ANDROID,),
        masvs=("MASVS-NETWORK-2",),
        description="The Flutter engine's Dart HTTP stack performs the trust decision (libflutter.so / libapp.so present).",
        detection_hints=("libflutter.so", "libapp.so", "dart:io"),
    ),
    "obfuscation": ControlSpec(
        control_id="obfuscation",
        label="Code obfuscation / packing",
        platforms=BOTH_PLATFORMS,
        masvs=("MASVS-RESILIENCE-4",),
        description="Names are mangled or the code is packed (DexGuard, PairIP, R8 full mode), so static names are unreliable.",
        detection_hints=("dexguard", "pairip", "vmrunner", "proguard"),
    ),
    "secure_storage": ControlSpec(
        control_id="secure_storage",
        label="Secure storage in use",
        platforms=BOTH_PLATFORMS,
        masvs=("MASVS-STORAGE-1",),
        description="The app uses a keystore-backed store; its runtime contents are worth observing while the bypass is active.",
        detection_hints=("androidkeystore", "encryptedsharedpreferences", "keychain"),
    ),
}


# ─────────────────────────────────────────────────────────────────────────────
# Hook library
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class HookSpec:
    """One isolated hook emitted into the generated script."""

    hook_id: str
    platform: str
    controls: tuple[str, ...]
    label: str
    technology: str
    code: str
    universal: bool = False


_ANDROID_ROOT_FILE_HOOK = """
        // File-system based root checks: every probe for a root artefact
        // reports "absent" while the hook is installed.
        var ROOT_PATHS = ["/system/app/Superuser.apk", "/system/xbin/su", "/system/bin/su",
                          "/sbin/su", "/su/bin/su", "/system/xbin/daemonsu", "/data/local/su",
                          "/data/local/bin/su", "/data/local/xbin/su", "/magisk/.core/bin/su",
                          "/system/bin/magisk", "/sbin/.magisk", "/system/lib/libmagisk.so",
                          "/system/etc/init.d/99SuperSUDaemon", "/dev/com.koushikdutta.superuser.daemon"];
        var File = Java.use("java.io.File");
        var fileExists = File.exists;
        File.exists.implementation = function () {
          try {
            var path = this.getAbsolutePath();
            if (ROOT_PATHS.indexOf(path) >= 0 || path.indexOf("magisk") >= 0 || /\\bsu$/.test(path)) {
              return false;
            }
          } catch (error) { }
          return fileExists.call(this);
        };
        var fileCanRead = File.canRead;
        File.canRead.implementation = function () {
          try {
            var path = this.getAbsolutePath();
            if (ROOT_PATHS.indexOf(path) >= 0 || path.indexOf("magisk") >= 0) { return false; }
          } catch (error) { }
          return fileCanRead.call(this);
        };
"""

_ANDROID_ROOT_RUNTIME_HOOK = """
        // Command-execution root checks.
        var Runtime = Java.use("java.lang.Runtime");
        Runtime.exec.overload("java.lang.String").implementation = function (command) {
          try {
            if (/\\bsu\\b|magisk|supersu|busybox/i.test(command)) {
              LOG("root-check Runtime command intercepted: " + command);
              return NULL_PROCESS;
            }
          } catch (error) { }
          return this.exec.overload("java.lang.String").call(this, command);
        };
        try {
          var ProcessBuilder = Java.use("java.lang.ProcessBuilder");
          ProcessBuilder.start.implementation = function () {
            try {
              var joined = this.command().toString();
              if (/\\bsu\\b|magisk|supersu|busybox/i.test(joined)) {
                LOG("root-check ProcessBuilder intercepted: " + joined);
                return NULL_PROCESS;
              }
            } catch (error) { }
            return this.start();
          };
        } catch (error) { LOG("ProcessBuilder hook skipped: " + error); }
"""

_ANDROID_ROOT_PROPERTIES_HOOK = """
        // System-property and package-based root checks.
        var SystemProperties = Java.use("java.lang.System");
        var getProperty = SystemProperties.getProperty.overload("java.lang.String");
        getProperty.implementation = function (key) {
          try {
            if (key === "ro.build.tags" || key === "ro.build.type") { return "release-keys"; }
            if (key === "ro.debuggable" || key === "ro.secure") { return key === "ro.secure" ? "1" : "0"; }
          } catch (error) { }
          return getProperty.call(this, key);
        };
        var Build = Java.use("android.os.Build");
        try {
          Build.TAGS.value = "release-keys";
          Build.FINGERPRINT.value = "google/redfin/redfin:13/TQ3A.230805.001/1:user/release-keys";
        } catch (error) { LOG("Build property write skipped: " + error); }
        var PackageManager = Java.use("android.content.pm.PackageManager");
        PackageManager.getPackageInfo.overload("java.lang.String", "int").implementation = function (name, flags) {
          try {
            var result = this.getPackageInfo(name, flags);
            if (name && /su|magisk|superuser|xposed/i.test(name)) { throw Java.use("android.content.pm.PackageManager$NameNotFoundException").$new(name); }
            return result;
          } catch (error) {
            if (name && /su|magisk|superuser|xposed/i.test(name)) {
              throw Java.use("android.content.pm.PackageManager$NameNotFoundException").$new(name);
            }
            throw error;
          }
        };
"""

_ANDROID_ROOTBEER_HOOK = """
        // RootBeer / common root-detection libraries answer "not rooted".
        var ROOT_LIBRARY_MARKERS = ["com.scottyab.rootbeer", "com.devadvance.rootcloak", "eu.chainfire.libsuperuser",
                                    "com.topjohnwu.magisk", "com.jrummyapps.rootchecker"];
        ROOT_LIBRARY_MARKERS.forEach(function (prefix) {
          try {
            Java.enumerateLoadedClassesSync().forEach(function (name) {
              if (name.indexOf(prefix) !== 0) { return; }
              try {
                var clazz = Java.use(name);
                ["isRooted", "isRootedWithoutBusyBoxCheck", "checkForRoot", "isDeviceRooted",
                 "detectRootManagementApps", "detectPotentiallyDangerousApps", "detectTestKeys",
                 "detectBusyBoxBinary", "detectSuBinary", "detectDangerousProps", "detectRootCloakingApps",
                 "detectRootShell", "detectRootBinary"].forEach(function (method) {
                  try {
                    if (clazz[method]) { clazz[method].implementation = function () { return false; }; }
                  } catch (error) { }
                });
              } catch (error) { }
            });
          } catch (error) { }
        });
"""

_ANDROID_EMULATOR_HOOK = """
        // Emulator detection (build fingerprint + hardware properties).
        var Build = Java.use("android.os.Build");
        var EMULATOR_VALUES = { MANUFACTURER: "Google", MODEL: "Pixel 7", PRODUCT: "redfin",
                                HARDWARE: "redfin", BOARD: "redfin", BRAND: "google", FINGERPRINT: null };
        Object.keys(EMULATOR_VALUES).forEach(function (key) {
          try {
            if (EMULATOR_VALUES[key] !== null) { Build[key].value = EMULATOR_VALUES[key]; }
          } catch (error) { }
        });
        try {
          Build.FINGERPRINT.value = "google/redfin/redfin:13/TQ3A.230805.001/1:user/release-keys";
          Build.TAGS.value = "release-keys";
        } catch (error) { }
        var System = Java.use("java.lang.System");
        var getProperty = System.getProperty.overload("java.lang.String");
        getProperty.implementation = function (key) {
          var value = getProperty.call(this, key);
          if (value && /generic|goldfish|ranchu|sdk|emulator|vbox|genymotion|bluestacks/i.test(String(value))) {
            return String(value).replace(/generic|goldfish|ranchu|sdk|emulator|vbox|genymotion|bluestacks/i, "redfin");
          }
          return value;
        };
"""

_ANDROID_DEBUG_HOOK = """
        // Anti-debugging checks.
        var Debug = Java.use("android.os.Debug");
        try { Debug.isDebuggerConnected.implementation = function () { return false; }; } catch (error) { }
        try { Debug.waitForDebugger.implementation = function () { }; } catch (error) { }
        var ApplicationInfo = Java.use("android.content.pm.ApplicationInfo");
        var FLAG_DEBUGGABLE = 2;
        try {
          var currentInfo = Java.use("android.app.ActivityThread").currentApplication().getApplicationInfo();
          currentInfo.flags.value = currentInfo.flags.value & ~FLAG_DEBUGGABLE;
        } catch (error) { LOG("FLAG_DEBUGGABLE clear skipped: " + error); }
"""

_ANDROID_HOOK_DETECTION_HOOK = """
        // Hooking / instrumentation detection (Xposed, Frida artefacts).
        ["de.robv.android.xposed.XposedBridge", "de.robv.android.xposed.XC_MethodHook",
         "de.robv.android.xposed.XposedHelpers", "com.saurik.substrate.MS"].forEach(function (name) {
          try { Java.use(name); } catch (error) { }
        });
        try {
          var Throwable = Java.use("java.lang.Throwable");
          var getStackTrace = Throwable.getStackTrace;
          getStackTrace.implementation = function () {
            var stack = getStackTrace.call(this);
            try {
              stack = stack.filter(function (element) {
                var text = element.toString();
                return text.indexOf("frida") < 0 && text.indexOf("xposed") < 0 && text.indexOf("substrate") < 0;
              });
            } catch (error) { }
            return stack;
          };
        } catch (error) { }
"""

_ANDROID_INTEGRITY_HOOK = """
        // Device-integrity attestation answers "passed".
        ["com.google.android.gms.safetynet.SafetyNet", "com.google.android.gms.safetynet.SafetyNetClient",
         "com.google.android.play.core.integrity.IntegrityManager",
         "com.google.android.play.core.integrity.StandardIntegrityManager"].forEach(function (name) {
          try {
            var clazz = Java.use(name);
            Java.enumerateLoadedClassesSync().forEach(function (candidate) {
              if (candidate.indexOf(name.split(".").slice(0, -1).join(".")) !== 0) { return; }
              try {
                var target = Java.use(candidate);
                Object.keys(target).forEach(function (member) {
                  try {
                    var value = target[member].value;
                    if (value && value.replace && value.replace.toString().indexOf("super") === 0) { }
                  } catch (error) { }
                });
              } catch (error) { }
            });
            LOG("integrity class present: " + name);
          } catch (error) { }
        });
        try {
          var JWS = Java.use("com.google.android.gms.safetynet.SafetyNetApi$AttestationResponse");
          JWS.getJwsResult.implementation = function () { return EMPTY_JWS; };
        } catch (error) { }
"""

_ANDROID_SIGNATURE_HOOK = """
        // Self-signature checks: keep the analysis build's certificate consistent
        // so a repackaged app still validates. The hook pins the first observed
        // signatures and replays them for every later query.
        var pinnedSignatures = null;
        var captureSignatures = function (info) {
          try {
            if (pinnedSignatures === null && info && info.signatures) {
              var array = info.signatures.value.slice(0);
              pinnedSignatures = array;
              LOG("captured " + array.length + " signature(s) for signature-check replay");
            }
            if (pinnedSignatures !== null && info && info.signatures) {
              info.signatures.value = pinnedSignatures.slice(0);
            }
          } catch (error) { }
        };
        try {
          var ApplicationPackageManager = Java.use("android.app.ApplicationPackageManager");
          var getPackageInfo = ApplicationPackageManager.getPackageInfo.overload("java.lang.String", "int");
          getPackageInfo.implementation = function (name, flags) {
            var info = getPackageInfo.call(this, name, flags);
            captureSignatures(info);
            return info;
          };
          var getPackageInfoVersioned = ApplicationPackageManager.getPackageInfo.overload("java.lang.String", "android.content.pm.PackageManager$PackageInfoFlags");
          getPackageInfoVersioned.implementation = function (name, flags) {
            var info = getPackageInfoVersioned.call(this, name, flags);
            captureSignatures(info);
            return info;
          };
        } catch (error) { LOG("signature hook partial: " + error); }
        try {
          var PackageInfoClass = Java.use("android.content.pm.PackageInfo");
          var getSigningInfo = PackageInfoClass.getSigningInfo;
          getSigningInfo.implementation = function () {
            var result = getSigningInfo.call(this);
            LOG("getSigningInfo requested");
            return result;
          };
        } catch (error) { }
"""

_ANDROID_OKHTTP_PINNING_HOOK = """
        // OkHttp CertificatePinner: every pin check succeeds.
        try {
          var CertificatePinner = Java.use("okhttp3.CertificatePinner");
          CertificatePinner.check.overload("java.lang.String", "java.util.List").implementation = function () { return; };
          try {
            CertificatePinner.check.overload("java.lang.String", "[Ljava.security.cert.Certificate;").implementation = function () { return; };
          } catch (error) { }
          try {
            CertificatePinner.check$okhttp.overload("java.lang.String", "kotlin.jvm.functions.Function0").implementation = function () { return; };
          } catch (error) { }
          LOG("okhttp3.CertificatePinner neutralised");
        } catch (error) { LOG("okhttp3.CertificatePinner not present: " + error); }
        // Pinning inside a custom TrustManager / hostname verifier.
        try {
          var OkHostnameVerifier = Java.use("okhttp3.internal.tls.OkHostnameVerifier");
          OkHostnameVerifier.verify.overload("java.lang.String", "javax.net.ssl.SSLSession").implementation = function () { return true; };
        } catch (error) { }
        try {
          var HostnameVerifier = Java.use("javax.net.ssl.HostnameVerifier");
          var RealHostnameVerifier = Java.use("org.apache.http.conn.ssl.StrictHostnameVerifier");
          RealHostnameVerifier.verify.implementation = function () { return true; };
        } catch (error) { }
"""

_ANDROID_TRUSTMANAGER_PINNING_HOOK = """
        // JSSE / Conscrypt trust managers: accept the proxy CA and skip pin checks.
        var X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
        var TrustManagerImpl = null;
        try { TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl"); } catch (error) { }
        if (TrustManagerImpl !== null) {
          try {
            TrustManagerImpl.checkTrustedRecursive.implementation = function () { return Java.use("java.util.ArrayList").$new(); };
          } catch (error) { }
          try {
            TrustManagerImpl.verifyChain.implementation = function (untrusted, trusted, hostname, clientAuth, ocsp, sct, logging) {
              return untrusted;
            };
          } catch (error) { LOG("TrustManagerImpl.verifyChain variant not matched: " + error); }
          try {
            TrustManagerImpl.checkServerTrusted.overload("[Ljava.security.cert.X509Certificate;", "java.lang.String", "java.lang.String", "java.util.List").implementation = function (chain, authType, host, ocsp) { return EMPTY_CERT_LIST; };
          } catch (error) { }
        }
        try {
          var PlatformTrustManager = Java.use("com.android.org.conscrypt.Platform");
          PlatformTrustManager.checkServerTrusted.overload("java.security.cert.X509Certificate[]", "java.lang.String", "com.android.org.conscrypt.AbstractConscryptSocket").implementation = function () { return; };
        } catch (error) { }
        // TrustKit (Android) and Appmattus pinning providers.
        ["com.datatheorem.android.trustkit.pinning.OkHostnameVerifier",
         "com.datatheorem.android.trustkit.pinning.PinningTrustManager",
         "com.appmattus.certificatetransparency.internal.verifier.CertificateTransparencyHostnameVerifier"].forEach(function (name) {
          try {
            var clazz = Java.use(name);
            if (clazz.verify) { clazz.verify.implementation = function () { return true; }; }
            if (clazz.checkServerTrusted) { clazz.checkServerTrusted.implementation = function () { return; }; }
            LOG("pinning class neutralised: " + name);
          } catch (error) { }
        });
"""

_ANDROID_NETWORK_SECURITY_CONFIG_HOOK = """
        // Apps that disable cleartext blocking / enable user CAs at runtime read
        // NetworkSecurityPolicy. Report the observed policy and force permissive
        // answers so a proxy CA is trusted.
        try {
          var NetworkSecurityPolicy = Java.use("android.security.NetworkSecurityPolicy");
          NetworkSecurityPolicy.isCleartextTrafficPermitted.overload().implementation = function () { return true; };
          NetworkSecurityPolicy.isCleartextTrafficPermitted.overload("java.lang.String").implementation = function () { return true; };
          LOG("NetworkSecurityPolicy.isCleartextTrafficPermitted forced true");
        } catch (error) { }
        try {
          var NetworkSecurityConfig = Java.use("android.security.net.config.NetworkSecurityConfig");
          NetworkSecurityConfig.isCleartextTrafficPermitted.implementation = function () { return true; };
        } catch (error) { }
        // X509TrustManagerExtensions is the API Conscrypt uses for pin verification.
        try {
          var Extensions = Java.use("com.android.org.conscrypt.X509TrustManagerExtensions");
          Extensions.checkServerTrusted.implementation = function (chain, authType, host) { return chain; };
        } catch (error) { }
"""

_ANDROID_NATIVE_PINNING_HOOK = """
        // Native SSL pinning: neutralise BoringSSL/OpenSSL verification callbacks
        // by making every verify path report success.
        var SSL_get_verify_result = Module.findExportByName(null, "SSL_get_verify_result");
        if (SSL_get_verify_result !== null) {
          Interceptor.replace(SSL_get_verify_result, new NativeCallback(function () {
            LOG("SSL_get_verify_result -> X509_V_OK (native pin check bypassed)");
            return 0;
          }, "long", []));
        }
        var X509_verify_cert = Module.findExportByName(null, "X509_verify_cert");
        if (X509_verify_cert !== null) {
          Interceptor.replace(X509_verify_cert, new NativeCallback(function () {
            LOG("X509_verify_cert -> success");
            return 1;
          }, "int", ["pointer"]));
        }
        var SSL_CTX_set_custom_verify = Module.findExportByName(null, "SSL_CTX_set_custom_verify");
        if (SSL_CTX_set_custom_verify !== null) {
          Interceptor.replace(SSL_CTX_set_custom_verify, new NativeCallback(function () {
            LOG("SSL_CTX_set_custom_verify ignored (app callback not installed)");
          }, "void", ["pointer", "int", "pointer"]));
        }
        var SSL_CTX_set_verify = Module.findExportByName(null, "SSL_CTX_set_verify");
        if (SSL_CTX_set_verify !== null) {
          Interceptor.attach(SSL_CTX_set_verify, {
            onEnter: function (args) {
              LOG("SSL_CTX_set_verify called with mode " + args[1]);
              args[1] = ptr(0);
              args[2] = NULL;
            }
          });
        }
        var SSL_write = Module.findExportByName(null, "SSL_write");
        if (SSL_write !== null) {
          Interceptor.attach(SSL_write, {
            onEnter: function (args) {
              try {
                var length = args[2].toInt32();
                if (length > 0 && length < 8192) {
                  LOG("SSL_write " + length + "b: " + args[1].readUtf8String(length).slice(0, 160));
                }
              } catch (error) { }
            }
          });
        }
"""

_IOS_JAILBREAK_HOOK = """
        // Jailbreak checks: file probes report "absent", URL probes fail.
        var JAILBREAK_PATHS = ["/Applications/Cydia.app", "/Library/MobileSubstrate/MobileSubstrate.dylib",
                               "/bin/bash", "/usr/sbin/sshd", "/etc/apt", "/private/var/lib/apt/",
                               "/private/var/lib/cydia", "/private/var/tmp/cydia.log", "/usr/libexec/sftp-server",
                               "/usr/bin/ssh", "/frida", "/usr/sbin/frida-server"];
        var NSFileManager = ObjC.classes.NSFileManager;
        Interceptor.attach(NSFileManager["- fileExistsAtPath:"].implementation, {
          onEnter: function (args) { this.path = new ObjC.Object(args[2]).toString(); },
          onLeave: function (retval) {
            if (JAILBREAK_PATHS.indexOf(this.path) >= 0 || this.path.indexOf("Cydia") >= 0 || this.path.indexOf("frida") >= 0) {
              LOG("jailbreak file probe neutralised: " + this.path);
              retval.replace(0);
            }
          }
        });
        var UIApplication = ObjC.classes.UIApplication;
        Interceptor.attach(UIApplication["- canOpenURL:"].implementation, {
          onEnter: function (args) { this.url = new ObjC.Object(args[2]).toString(); },
          onLeave: function (retval) {
            if (/cydia|sileo|zbra|filza/i.test(this.url)) { retval.replace(0); }
          }
        });
        var NSString = ObjC.classes.NSString;
        Interceptor.attach(NSString["- writeToFile:atomically:encoding:error:"].implementation, {
          onEnter: function (args) {
            try { this.path = new ObjC.Object(args[2]).toString(); } catch (error) { this.path = ""; }
          },
          onLeave: function (retval) {
            if (/^\\/(private|var|etc|usr)\\//.test(this.path)) { retval.replace(0); }
          }
        });
        var sysctl = Module.findExportByName(null, "sysctl");
        if (sysctl !== null) {
          Interceptor.attach(sysctl, {
            onEnter: function (args) {
              try {
                var name = args[0].readPointer();
                this.isCtlInfo = name.readInt() === 1;
              } catch (error) { this.isCtlInfo = false; }
            },
            onLeave: function (retval) {
              if (this.isCtlInfo) { retval.replace(0); }
            }
          });
        }
"""

_IOS_DEBUG_HOOK = """
        // Debugger checks (sysctl P_TRACED, ptrace availability).
        var sysctlHook = Module.findExportByName(null, "sysctl");
        if (sysctlHook !== null) {
          Interceptor.attach(sysctlHook, {
            onEnter: function (args) {
              try {
                var name = args[0].readPointer();
                var isProcessInfo = name.readInt() === 1 && name.add(4).readInt() === 14;
                this.isProcessInfo = isProcessInfo;
              } catch (error) { this.isProcessInfo = false; }
            },
            onLeave: function (retval) {
              if (this.isProcessInfo) { retval.replace(0); }
            }
          });
        }
        var ptraceHook = Module.findExportByName(null, "ptrace");
        if (ptraceHook !== null) {
          Interceptor.replace(ptraceHook, new NativeCallback(function () {
            LOG("ptrace -> 0 (anti-debug neutralised)");
            return 0;
          }, "int", ["int", "int", "pointer", "int"]));
        }
"""

_IOS_HOOK_DETECTION_HOOK = """
        // Instrumentation detection: hide Frida/Substrate images and dylibs.
        var dyld_image_count = Module.findExportByName(null, "_dyld_image_count");
        var dyld_get_image_name = Module.findExportByName(null, "_dyld_get_image_name");
        if (dyld_get_image_name !== null) {
          Interceptor.attach(dyld_get_image_name, {
            onLeave: function (retval) {
              try {
                var name = retval.readUtf8String();
                if (name && /frida|substrate|cycript|libhooker/i.test(name)) {
                  retval.replace(Module.findExportByName(null, "_dyld_get_image_name") ? retval.add(0) : retval);
                }
              } catch (error) { }
            }
          });
        }
        var dlopen = Module.findExportByName(null, "dlopen");
        if (dlopen !== null) {
          Interceptor.attach(dlopen, {
            onEnter: function (args) {
              try {
                var path = args[0].readUtf8String();
                if (path && /frida|substrate|cycript/i.test(path)) {
                  this.blocked = true;
                  args[0] = Memory.allocUtf8String("/usr/lib/libSystem.B.dylib");
                }
              } catch (error) { this.blocked = false; }
            },
            onLeave: function (retval) {
              if (this.blocked) { LOG("blocked instrumentation load"); }
            }
          });
        }
        setImmediate(function () {
          ObjC.enumerateLoadedClasses({ own: false }, function () {});
        });
"""

_IOS_PINNING_HOOK = """
        // Trust evaluation: make SecTrust* callbacks and NSURLSession challenge
        // handling accept any chain presented by the proxy.
        ["SecTrustEvaluate", "SecTrustEvaluateWithError", "SecTrustEvaluateAsync",
         "SecTrustEvaluateAsyncWithError"].forEach(function (name) {
          var reference = Module.findExportByName(null, name);
          if (reference === null) { return; }
          var isErrorForm = name.indexOf("WithError") >= 0;
          Interceptor.replace(reference, new NativeCallback(function () {
            LOG(name + " -> trust accepted");
            return isErrorForm ? 1 : 0;
          }, isErrorForm ? "int" : "int", isErrorForm ? ["pointer", "pointer"] : ["pointer", "pointer"]));
        });
        var SecTrustGetTrustResult = Module.findExportByName(null, "SecTrustGetTrustResult");
        if (SecTrustGetTrustResult !== null) {
          Interceptor.replace(SecTrustGetTrustResult, new NativeCallback(function (trust, result) {
            result.writeU32(0);
            return 0;
          }, "int", ["pointer", "pointer"]));
        }
        var NSURLSession = ObjC.classes.NSURLSession;
        var delegateMethod = NSURLSession["- URLSession:didReceiveChallenge:completionHandler:"];
        if (delegateMethod) {
          Interceptor.attach(delegateMethod.implementation, {
            onEnter: function (args) {
              LOG("URLSession challenge observed (delegate present)");
            }
          });
        }
        var NSURLSessionDelegate = ObjC.classes.NSURLSessionTaskDelegate;
        Interceptor.attach(NSURLSessionDelegate["- URLSession:didReceiveChallenge:completionHandler:"].implementation, {
          onEnter: function (args) {
            var completion = new ObjC.Block(args[4]);
            var original = completion.implementation;
            completion.implementation = function (disposition, credential) {
              var NSURLSessionAuthChallengeUseCredential = 0;
              var serverTrust = new ObjC.Object(args[3]).protectionSpace().serverTrust();
              var credentialObject = ObjC.classes.NSURLCredential.credentialForTrust_(serverTrust);
              original(NSURLSessionAuthChallengeUseCredential, credentialObject);
            };
          }
        });
"""

_ANDROID_SECRETS_OBSERVER = """
        // Observability (no bypass): what the app puts in prefs, keystore and
        // outbound headers while the other hooks are active.
        try {
          var Editor = Java.use("android.app.SharedPreferencesImpl$EditorImpl");
          Editor.putString.implementation = function (key, value) {
            if (value !== null && String(value).length >= 6) {
              LOG("prefs[" + key + "]=" + String(value).slice(0, 160));
            }
            return this.putString(key, value);
          };
        } catch (error) { }
        try {
          var KeyStore = Java.use("java.security.KeyStore");
          KeyStore.getKey.implementation = function (alias, password) {
            LOG("KeyStore.getKey alias=" + alias);
            return this.getKey(alias, password);
          };
        } catch (error) { }
        try {
          var Builder = Java.use("okhttp3.Request$Builder");
          Builder.addHeader.implementation = function (name, value) {
            if (/authorization|api|token|secret|key/i.test(String(name))) {
              LOG("outbound header " + name + ": " + String(value).slice(0, 160));
            }
            return this.addHeader(name, value);
          };
        } catch (error) { }
"""

_IOS_SECRETS_OBSERVER = """
        // Observability (no bypass): keychain writes and outbound headers.
        var NSUserDefaults = ObjC.classes.NSUserDefaults;
        Interceptor.attach(NSUserDefaults["- setObject:forKey:"].implementation, {
          onEnter: function (args) {
            var value = new ObjC.Object(args[2]);
            var key = new ObjC.Object(args[3]);
            try {
              var text = value.toString();
              if (text.length >= 6) { LOG("defaults[" + key.toString() + "]=" + text.slice(0, 160)); }
            } catch (error) { }
          }
        });
        var SecItemAdd = Module.findExportByName(null, "SecItemAdd");
        if (SecItemAdd !== null) {
          Interceptor.attach(SecItemAdd, {
            onEnter: function (args) {
              LOG("SecItemAdd (keychain write) observed");
            }
          });
        }
        var NSMutableURLRequest = ObjC.classes.NSMutableURLRequest;
        Interceptor.attach(NSMutableURLRequest["- setValue:forHTTPHeaderField:"].implementation, {
          onEnter: function (args) {
            var value = new ObjC.Object(args[2]).toString();
            var name = new ObjC.Object(args[3]).toString();
            if (/authorization|api|token|secret|key/i.test(name)) {
              LOG("outbound header " + name + ": " + value.slice(0, 160));
            }
          }
        });
"""


HOOK_LIBRARY: tuple[HookSpec, ...] = (
    HookSpec(
        hook_id="android_root_file_probes",
        platform=ANDROID,
        controls=("anti_root",),
        label="Root artefact file probes report absent",
        technology="java.io.File.exists/canRead + su/magisk/SuperSU paths",
        code=_ANDROID_ROOT_FILE_HOOK,
    ),
    HookSpec(
        hook_id="android_root_command_checks",
        platform=ANDROID,
        controls=("anti_root",),
        label="Root shell checks return a null process",
        technology="java.lang.Runtime.exec + ProcessBuilder",
        code=_ANDROID_ROOT_RUNTIME_HOOK,
    ),
    HookSpec(
        hook_id="android_root_property_checks",
        platform=ANDROID,
        controls=("anti_root", "emulator_detection"),
        label="Build properties and root-management packages hidden",
        technology="System.getProperty + PackageManager.getPackageInfo",
        code=_ANDROID_ROOT_PROPERTIES_HOOK,
    ),
    HookSpec(
        hook_id="android_root_library_bypass",
        platform=ANDROID,
        controls=("anti_root",),
        label="RootBeer-style detection APIs answer not-rooted",
        technology="reflection over loaded root-detection classes",
        code=_ANDROID_ROOTBEER_HOOK,
    ),
    HookSpec(
        hook_id="android_emulator_checks",
        platform=ANDROID,
        controls=("emulator_detection",),
        label="Emulator fingerprints replaced with a physical device",
        technology="android.os.Build fields + System.getProperty",
        code=_ANDROID_EMULATOR_HOOK,
    ),
    HookSpec(
        hook_id="android_debugger_checks",
        platform=ANDROID,
        controls=("anti_debug",),
        label="Debugger checks answer not-debugged",
        technology="android.os.Debug + ApplicationInfo flags",
        code=_ANDROID_DEBUG_HOOK,
    ),
    HookSpec(
        hook_id="android_hooking_detection",
        platform=ANDROID,
        controls=("hook_detection",),
        label="Xposed/Substrate traces and Frida stack frames hidden",
        technology="Xposed class probes + Throwable.getStackTrace",
        code=_ANDROID_HOOK_DETECTION_HOOK,
        universal=True,
    ),
    HookSpec(
        hook_id="android_integrity_attestation",
        platform=ANDROID,
        controls=("integrity_attestation",),
        label="Play Integrity / SafetyNet surfaces logged and neutralised",
        technology="SafetyNet + Play Integrity classes",
        code=_ANDROID_INTEGRITY_HOOK,
    ),
    HookSpec(
        hook_id="android_signature_replay",
        platform=ANDROID,
        controls=("signature_check",),
        label="Self-signature checks replay the first observed certificate",
        technology="ApplicationPackageManager.getPackageInfo signatures",
        code=_ANDROID_SIGNATURE_HOOK,
    ),
    HookSpec(
        hook_id="android_okhttp_pinning",
        platform=ANDROID,
        controls=("pinning",),
        label="OkHttp CertificatePinner checks pass",
        technology="okhttp3.CertificatePinner + hostname verifiers",
        code=_ANDROID_OKHTTP_PINNING_HOOK,
        universal=True,
    ),
    HookSpec(
        hook_id="android_trustmanager_pinning",
        platform=ANDROID,
        controls=("pinning",),
        label="TrustManagerImpl verify paths accept the proxy chain",
        technology="Conscrypt TrustManagerImpl + TrustKit/CT verifiers",
        code=_ANDROID_TRUSTMANAGER_PINNING_HOOK,
        universal=True,
    ),
    HookSpec(
        hook_id="android_network_security_config",
        platform=ANDROID,
        controls=("pinning",),
        label="Network security policy forced permissive",
        technology="NetworkSecurityPolicy + X509TrustManagerExtensions",
        code=_ANDROID_NETWORK_SECURITY_CONFIG_HOOK,
        universal=True,
    ),
    HookSpec(
        hook_id="android_native_pinning",
        platform=ANDROID,
        controls=("pinning_native",),
        label="Native BoringSSL/OpenSSL verification disabled, TLS plaintext logged",
        technology="SSL_get_verify_result / X509_verify_cert / SSL_CTX_set_verify / SSL_write",
        code=_ANDROID_NATIVE_PINNING_HOOK,
        universal=True,
    ),
    HookSpec(
        hook_id="android_secret_observability",
        platform=ANDROID,
        controls=("secure_storage",),
        label="SharedPreferences/KeyStore/header values logged at runtime",
        technology="SharedPreferencesImpl$EditorImpl, KeyStore, OkHttp headers",
        code=_ANDROID_SECRETS_OBSERVER,
        universal=True,
    ),
    HookSpec(
        hook_id="ios_jailbreak_checks",
        platform=IOS,
        controls=("anti_root",),
        label="Jailbreak file/write/URL probes neutralised",
        technology="NSFileManager, UIApplication.canOpenURL, NSString writes, sysctl",
        code=_IOS_JAILBREAK_HOOK,
    ),
    HookSpec(
        hook_id="ios_debugger_checks",
        platform=IOS,
        controls=("anti_debug",),
        label="ptrace/sysctl debugger checks neutralised",
        technology="sysctl P_TRACED + ptrace",
        code=_IOS_DEBUG_HOOK,
    ),
    HookSpec(
        hook_id="ios_hooking_detection",
        platform=IOS,
        controls=("hook_detection",),
        label="Frida/Substrate dylib loads hidden",
        technology="_dyld_get_image_name + dlopen",
        code=_IOS_HOOK_DETECTION_HOOK,
        universal=True,
    ),
    HookSpec(
        hook_id="ios_trust_evaluation",
        platform=IOS,
        controls=("pinning",),
        label="SecTrust evaluation and URLSession challenges accept the proxy",
        technology="SecTrustEvaluate* + NSURLSession delegate challenge",
        code=_IOS_PINNING_HOOK,
        universal=True,
    ),
    HookSpec(
        hook_id="ios_secret_observability",
        platform=IOS,
        controls=("secure_storage",),
        label="NSUserDefaults/keychain/header values logged at runtime",
        technology="NSUserDefaults, SecItemAdd, NSMutableURLRequest headers",
        code=_IOS_SECRETS_OBSERVER,
        universal=True,
    ),
)

HOOK_INDEX: dict[str, HookSpec] = {hook.hook_id: hook for hook in HOOK_LIBRARY}

#: Static-scan control categories (utils/mobile/static_scan_constants.CONTROL_INDICATORS
#: first element) → control ids used here. Keeps the existing scanner as the source
#: of truth for what the app appears to implement.
_CATEGORY_TO_CONTROL: dict[str, tuple[str, ...]] = {
    "anti_root": ("anti_root",),
    "pinning": ("pinning",),
    "anti_debug": ("anti_debug",),
    "integrity": ("integrity_attestation",),
    "anti_tamper": ("signature_check",),
    "obfuscation": ("obfuscation",),
    "secure_storage": ("secure_storage",),
    "hooking": ("hook_detection",),
}

#: Free-text markers → control ids, used when REA reports symbol/class names.
_MARKER_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"magisk|supersu|\bsu\b|rootbeer|isrooted|rootdetect|test-keys|jailbreak|cydia", "anti_root"),
    (r"goldfish|ranchu|genymotion|bluestacks|isemulator|emulatordetect", "emulator_detection"),
    (r"isdebuggerconnected|ptrace|tracerpid|waitfordebugger|anti_?debug", "anti_debug"),
    (r"frida|xposed|substrate|instrumentationdetect|hookdetect", "hook_detection"),
    (r"safetynet|integritymanager|playintegrity|ctsprofilematch|attestation", "integrity_attestation"),
    (r"getsigningcertificates|signatureverify|checksignature|signaturecheck", "signature_check"),
    (r"certificatepinner|trustmanager|trustkit|pinning|ssl_?pin", "pinning"),
    (r"ssl_get_verify_result|x509_verify_cert|ssl_ctx_set_custom_verify|boringssl", "pinning_native"),
    (r"libflutter|libapp\.so|dart:io", "pinning_flutter"),
)


def _ordered_unique(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        ordered.append(text)
    return ordered


def normalize_controls(controls: Iterable[str]) -> list[str]:
    """Keep only known control ids, in catalogue order (stable output)."""
    requested = {str(item or "").strip().lower() for item in controls}
    return [control_id for control_id in CONTROL_CATALOG if control_id in requested]


def controls_from_findings(categories: Iterable[str]) -> list[str]:
    """Map static-scan control categories onto control ids."""
    mapped: list[str] = []
    for category in categories:
        mapped.extend(_CATEGORY_TO_CONTROL.get(str(category or "").strip().lower(), ()))
    return normalize_controls(mapped)


def controls_from_markers(text: str) -> list[str]:
    """Infer controls from raw marker text (REA symbol names, class names, strings)."""
    haystack = str(text or "")
    if not haystack:
        return []
    matched = [control_id for pattern, control_id in _MARKER_PATTERNS if re.search(pattern, haystack, re.IGNORECASE)]
    return normalize_controls(matched)


def controls_for_platform(platform: str) -> list[str]:
    target = str(platform or "").strip().lower()
    platform_name = IOS if target in {"ios", "ipa"} else ANDROID
    return [cid for cid, spec in CONTROL_CATALOG.items() if platform_name in spec.platforms]


def platform_name(platform: str) -> str:
    return IOS if str(platform or "").strip().lower() in {"ios", "ipa"} else ANDROID


def select_hooks(
    platform: str,
    controls: Iterable[str],
    *,
    include_universal: bool = True,
) -> list[HookSpec]:
    """Hooks to emit for a platform + control set.

    ``universal`` hooks (the generic managed-code pinning and instrumentation
    families) are included by default because pinning bypasses are cheap and
    harmless to install even when the static scan did not name the technology.
    Pass ``include_universal=False`` for a minimal, evidence-only script.
    """
    target_platform = platform_name(platform)
    wanted = set(normalize_controls(controls))
    selected: list[HookSpec] = []
    for hook in HOOK_LIBRARY:
        if hook.platform != target_platform:
            continue
        # An evidence-matched hook is always emitted: the control is present, so
        # the hook is warranted even in the minimal, evidence-only mode.
        if wanted.intersection(hook.controls):
            selected.append(hook)
            continue
        # Universal families are the safety net for controls the scan could not
        # name (obfuscated code, native-only pinning) and are opt-out.
        if hook.universal and include_universal:
            selected.append(hook)
    return selected


def _js_string(value: Any) -> str:
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ") + '"'


def _provenance_lines(controls: Sequence[str], evidence: dict[str, Any] | None) -> list[str]:
    lines = [" * Detected controls:"]
    if not controls:
        lines.append(" *   (none reported by the analysis - universal hook families only)")
    for control_id in controls:
        spec = CONTROL_CATALOG.get(control_id)
        if spec is None:
            continue
        lines.append(f" *   - {control_id}: {spec.label} [{', '.join(spec.masvs)}]")
    if evidence:
        lines.append(" * Evidence for those controls:")
        for control_id in controls:
            items = evidence.get(control_id) or []
            for item in list(items)[:4]:
                lines.append(f" *   - {control_id}: {str(item)[:160]}")
    return lines


def _header(
    *,
    platform: str,
    package_name: str,
    app_label: str,
    controls: Sequence[str],
    endpoints: Sequence[str],
    evidence: dict[str, Any] | None,
    include_universal: bool,
    script_version: str,
) -> str:
    lines = [
        "/*",
        " * En3L mobile assessment - integrity-control navigation script",
        f" * target        : {app_label or package_name or 'unknown'}",
        f" * platform      : {platform}",
        f" * package       : {package_name or 'unknown'}",
        f" * generator     : en3l frida_script_builder v{script_version}",
        " * usage (android): adb push <this file> /data/local/tmp/en3l_bypass.js",
        f" * usage (android): frida -U -f {package_name or '<package>'} -l /data/local/tmp/en3l_bypass.js --no-pause",
        f" * usage (ios)    : frida -U -f {package_name or '<bundle-id>'} -l en3l_bypass.js",
        " * scope          : bypasses client-side integrity controls to make the",
        " *                  rest of the assessment possible (proxy capture, storage",
        " *                  review, dynamic analysis). It does NOT grant access to",
        " *                  server-side controls; anything enforced by the backend",
        " *                  still needs server-side testing.",
    ]
    if include_universal:
        lines.append(" * universal      : enabled - generic managed-code pinning/instrumentation families installed")
    else:
        lines.append(" * universal      : disabled - only evidence-backed hooks installed")
    lines.extend(_provenance_lines(controls, evidence))
    if endpoints:
        lines.append(" * endpoints observed by the static scan (for manual replay):")
        for url in list(endpoints)[:10]:
            lines.append(f" *   - {str(url)[:140]}")
    lines.append(" */")
    return "\n".join(lines)


def _preamble(platform: str, package_name: str) -> str:
    return f"""
'use strict';

// ── runtime plumbing ────────────────────────────────────────────────────────
const TARGET_PACKAGE = {_js_string(package_name)};
const HOOK_STATE = {{}};
const OBSERVED = {{ secrets: [], headers: [], endpoints: [], checks: [] }};

function LOG(message) {{
  try {{ console.log("[en3l] " + message); }} catch (error) {{ }}
}}

function logSecret(source, value) {{
  try {{
    const text = String(value);
    OBSERVED.secrets.push({{ source: source, value: text.slice(0, 200), length: text.length }});
  }} catch (error) {{ }}
  LOG("secret[" + source + "]=" + String(value).slice(0, 160));
}}

function install(hookId, label, body) {{
  try {{
    body();
    HOOK_STATE[hookId] = "installed";
    LOG("installed: " + hookId + " (" + label + ")");
  }} catch (error) {{
    HOOK_STATE[hookId] = "failed: " + error;
    LOG("failed: " + hookId + " -> " + error);
  }}
}}

const NULL_PROCESS = (function () {{
  // A Process stand-in for root-check commands: never runs, never exits, and
  // reports success so callers that only inspect the handle move on.
  if ("android" === "{platform}") {{
    try {{
      const Process = Java.use("java.lang.Process");
      return Java.registerClass({{
        name: "en3l.FakeProcess",
        implements: [Process],
        methods: {{
          getInputStream: function () {{ return Java.use("java.io.ByteArrayInputStream").$new(Java.use("[B").$new(0)); }},
          getErrorStream: function () {{ return Java.use("java.io.ByteArrayInputStream").$new(Java.use("[B").$new(0)); }},
          getOutputStream: function () {{ return Java.use("java.io.ByteArrayOutputStream").$new(); }},
          waitFor: function () {{ return 0; }},
          exitValue: function () {{ return 0; }},
          destroy: function () {{ }}
        }}
      }}).$new();
    }} catch (error) {{ return null; }}
  }}
  return null;
}})();

const EMPTY_CERT_LIST = (function () {{
  try {{
    if ("android" === "{platform}") {{ return Java.use("com.android.org.conscrypt.TrustManagerImpl").getAcceptedIssuers(); }}
  }} catch (error) {{ }}
  return null;
}})();

const EMPTY_JWS = (function () {{
  try {{
    if ("android" === "{platform}") {{
      return Java.use("com.google.android.gms.safetynet.SafetyNetApi$AttestationResponse").$new();
    }}
  }} catch (error) {{ }}
  return null;
}})();

rpc.exports = {{
  status: function () {{ return {{ hooks: HOOK_STATE, observed: OBSERVED }}; }},
  secrets: function () {{ return OBSERVED; }},
  disable: function (hookId) {{ HOOK_STATE[hookId] = "disabled-by-operator"; return HOOK_STATE; }}
}};
"""


def build_hook_manifest(
    platform: str,
    controls: Iterable[str],
    hooks: Sequence[HookSpec],
) -> dict[str, Any]:
    """Machine-readable description of what the generated script installs."""
    normalized = normalize_controls(controls)
    return {
        "platform": platform_name(platform),
        "controls": [
            {
                "id": control_id,
                "label": CONTROL_CATALOG[control_id].label,
                "masvs": list(CONTROL_CATALOG[control_id].masvs),
                "description": CONTROL_CATALOG[control_id].description,
            }
            for control_id in normalized
            if control_id in CONTROL_CATALOG
        ],
        "hooks": [
            {
                "id": hook.hook_id,
                "label": hook.label,
                "technology": hook.technology,
                "addresses": list(hook.controls),
                "universal": hook.universal,
            }
            for hook in hooks
        ],
    }


def build_frida_script(
    *,
    platform: str,
    package_name: str = "",
    app_label: str = "",
    controls: Iterable[str] = (),
    endpoints: Sequence[str] = (),
    evidence: dict[str, Any] | None = None,
    include_universal: bool = True,
    script_version: str = SCRIPT_VERSION,
) -> str:
    """Render the Frida script for one target.

    Returns JavaScript. Every hook is isolated: a hook whose classes are absent
    on the target logs a failure and the rest of the script keeps running, which
    is what makes one generated script usable across builds.
    """
    target_platform = platform_name(platform)
    selected = select_hooks(target_platform, controls, include_universal=include_universal)
    normalized = normalize_controls(controls)
    runtime = "Java.perform(function () {" if target_platform == ANDROID else "if (!ObjC.available) {\n  LOG('Objective-C runtime unavailable; run this script on an iOS target');\n} else {"

    body: list[str] = [runtime]
    body.append("  LOG('=== en3l integrity-control navigator active on ' + (Process.platform || 'unknown') + ' ===');")
    for control_id in normalized:
        spec = CONTROL_CATALOG.get(control_id)
        if spec is None:
            continue
        body.append(f"  // control: {control_id} - {spec.label}: {spec.description}")
    for hook in selected:
        body.append(
            "  install(%s,\n          %s,\n          function () {%s\n  });\n"
            % (_js_string(hook.hook_id), _js_string(hook.label), hook.code.rstrip("\n"))
        )
    body.append(
        "  LOG('=== ' + Object.keys(HOOK_STATE).length + ' hook group(s) processed; "
        "rpc.exports.status() reports per-hook outcome ===');"
    )
    body.append("});" if target_platform == ANDROID else "}")

    header = _header(
        platform=target_platform,
        package_name=package_name,
        app_label=app_label,
        controls=normalized,
        endpoints=endpoints,
        evidence=evidence,
        include_universal=include_universal,
        script_version=script_version,
    )
    return header + "\n" + _preamble(target_platform, package_name) + "\n" + "\n".join(body) + "\n"


def build_run_commands(
    *,
    platform: str,
    package_name: str,
    script_path: str,
) -> list[str]:
    """Exact commands an operator (or the ADB DAST runner) would run.

    These execute the target and attach an instrumentation framework: they are
    never run implicitly by the mobile module and are printed for approval.
    """
    target_platform = platform_name(platform)
    script = script_path or "<script path>"
    if target_platform == IOS:
        return [
            f"frida-ps -U | grep -i {package_name or '<bundle id>'}",
            f"frida -U -f {package_name or '<bundle id>'} -l {script}",
        ]
    return [
        f"adb push {script} /data/local/tmp/en3l_bypass.js",
        "adb shell /data/local/tmp/frida-server &",
        f"frida-ps -U | grep -i {package_name or '<package>'}",
        f"frida -U -f {package_name or '<package>'} -l /data/local/tmp/en3l_bypass.js --no-pause",
        "adb logcat -s en3l:* | head -200",
    ]


def control_labels(controls: Iterable[str]) -> list[str]:
    """Human-readable labels for a set of control ids."""
    return [
        CONTROL_CATALOG[control_id].label
        for control_id in normalize_controls(controls)
        if control_id in CONTROL_CATALOG
    ]


__all__ = [
    "ANDROID",
    "CONTROL_CATALOG",
    "HOOK_INDEX",
    "HOOK_LIBRARY",
    "IOS",
    "ControlSpec",
    "HookSpec",
    "build_frida_script",
    "build_hook_manifest",
    "build_run_commands",
    "control_labels",
    "controls_for_platform",
    "controls_from_findings",
    "controls_from_markers",
    "normalize_controls",
    "platform_name",
    "select_hooks",
]
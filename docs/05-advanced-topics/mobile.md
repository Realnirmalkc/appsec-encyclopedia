# Mobile Application Security

Securing iOS, Android, and cross-platform mobile applications.

---

## Quick Wins

```bash
# 1. Static analysis (iOS)
xcodebuild analyze -scheme MyApp

# 2. Static analysis (Android)
./gradlew lint

# 3. Mobile-specific scanning
# MobSF - Mobile Security Framework
docker run -it -p 8000:8000 opensecurity/mobile-security-framework-mobsf

# 4. Runtime testing (Frida)
frida-ps -Uai  # List apps on USB device

# 5. Certificate pinning test
# objection -g com.myapp -d explore
# objection -g com.myapp -d sslpinning disable
```

---

## iOS Security

### Secure Coding Patterns (Swift)

```swift
// Security/KeychainManager.swift
import Security
import Foundation

class KeychainManager {
    static let shared = KeychainManager()
    
    private init() {}
    
    func save(_ data: Data, forKey key: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAttrSynchronizable as String: false
        ]
        
        SecItemDelete(query as CFDictionary)
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.saveFailed(status)
        }
    }
    
    func load(key: String) throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            throw KeychainError.loadFailed(status)
        }
        return data
    }
    
    func delete(key: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key
        ]
        SecItemDelete(query as CFDictionary)
    }
}

enum KeychainError: Error {
    case saveFailed(OSStatus)
    case loadFailed(OSStatus)
}
```

```swift
// Network/NetworkSecurity.swift
import Foundation
import Network

class NetworkSecurity {
    static let shared = NetworkSecurity()
    
    private let session: URLSession
    
    private init() {
        let config = URLSessionConfiguration.default
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 60
        config.waitsForConnectivity = true
        
        // Certificate pinning
        let delegate = PinningDelegate()
        self.session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }
    
    func request<T: Decodable>(_ endpoint: Endpoint) async throws -> T {
        var request = endpoint.urlRequest
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        
        // Add auth token
        if let token = try? KeychainManager.shared.load(key: "auth_token"),
           let tokenString = String(data: token, encoding: .utf8) {
            request.setValue("Bearer \(tokenString)", forHTTPHeaderField: "Authorization")
        }
        
        let (data, response) = try await session.data(for: request)
        
        guard let httpResponse = response as? HTTPURLResponse else {
            throw NetworkError.invalidResponse
        }
        
        guard 200..<300 ~= httpResponse.statusCode else {
            throw NetworkError.httpError(httpResponse.statusCode, data)
        }
        
        return try JSONDecoder().decode(T.self, from: data)
    }
}

class PinningDelegate: NSObject, URLSessionDelegate {
    private let pinnedHashes = [
        "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
    ]
    
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust,
              let certificate = SecTrustGetCertificateAtIndex(serverTrust, 0) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        
        let publicKey = SecCertificateCopyKey(certificate)!
        let publicKeyData = SecKeyCopyExternalRepresentation(publicKey, nil)! as Data
        let hash = publicKeyData.sha256.base64EncodedString()
        let pinnedHash = "sha256/\(hash)="
        
        if pinnedHashes.contains(pinnedHash) {
            let credential = URLCredential(trust: serverTrust)
            completionHandler(.useCredential, credential)
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}
```

### App Transport Security (ATS)

```xml
<!-- Info.plist -->
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSAllowsArbitraryLoads</key>
    <false/>
    <key>NSExceptionDomains</key>
    <dict>
        <key>api.example.com</key>
        <dict>
            <key>NSIncludesSubdomains</key>
            <true/>
            <key>NSExceptionRequiresForwardSecrecy</key>
            <true/>
            <key>NSExceptionMinimumTLSVersion</key>
            <string>TLSv1.2</string>
            <key>NSRequiresCertificateTransparency</key>
            <true/>
        </dict>
    </dict>
</dict>
```

### Runtime Protection

```swift
// Security/RuntimeProtection.swift
import UIKit

class RuntimeProtection {
    static func checkJailbreak() -> Bool {
        // Check for common jailbreak indicators
        let paths = [
            "/Applications/Cydia.app",
            "/Library/MobileSubstrate/MobileSubstrate.dylib",
            "/bin/bash",
            "/usr/sbin/sshd",
            "/etc/apt",
            "/private/var/lib/apt"
        ]
        
        for path in paths {
            if FileManager.default.fileExists(atPath: path) {
                return true
            }
        }
        
        // Check if we can write outside sandbox
        do {
            try "test".write(toFile: "/private/jailbreak_test.txt", atomically: true, encoding: .utf8)
            try FileManager.default.removeItem(atPath: "/private/jailbreak_test.txt")
            return true
        } catch {
            // Expected - sandbox prevents this
        }
        
        return false
    }
    
    static func checkDebugger() -> Bool {
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride
        let result = sysctl(&mib, 4, &info, &size, nil, 0)
        return result == 0 && (info.kp_proc.p_flag & P_TRACED) != 0
    }
    
    static func disableScreenshots() {
        // Prevent screenshots in sensitive screens
        NotificationCenter.default.addObserver(
            forName: UIApplication.userDidTakeScreenshotNotification,
            object: nil,
            queue: .main
        ) { _ in
            // Clear sensitive data, show overlay, etc.
        }
    }
}

// Usage in AppDelegate
func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
    if RuntimeProtection.checkJailbreak() {
        // Log, restrict functionality, or exit
        print("⚠️ Jailbreak detected")
    }
    
    if RuntimeProtection.checkDebugger() {
        print("⚠️ Debugger attached")
    }
    
    return true
}
```

---

## Android Security

### Secure Coding Patterns (Kotlin)

```kotlin
// security/KeyStoreManager.kt
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator

class KeyStoreManager(private val context: Context) {
    private val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val alias = "app_master_key"
    
    init {
        if (!keyStore.containsAlias(alias)) {
            generateKey()
        }
    }
    
    private fun generateKey() {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)  // Requires biometric/auth
            .setInvalidatedByBiometricEnrollment(true)
            .build()
        keyGenerator.init(spec)
        keyGenerator.generateKey()
    }
    
    fun encrypt(data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val secretKey = keyStore.getKey(alias, null) as javax.crypto.SecretKey
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        return cipher.doFinal(data)
    }
    
    fun decrypt(encryptedData: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val secretKey = keyStore.getKey(alias, null) as javax.crypto.SecretKey
        cipher.init(Cipher.DECRYPT_MODE, secretKey)
        return cipher.doFinal(encryptedData)
    }
}
```

```kotlin
// network/NetworkSecurity.kt
import okhttp3.OkHttpClient
import okhttp3.Request
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

class NetworkSecurity(private val context: Context) {
    
    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .certificatePinner(certificatePinner)
            .addInterceptor { chain ->
                val request = chain.request().newBuilder()
                    .addHeader("Accept", "application/json")
                    .addHeader("Content-Type", "application/json")
                    .apply {
                        // Add auth token
                        val token = getAuthToken()
                        if (token != null) {
                            addHeader("Authorization", "Bearer $token")
                        }
                    }
                    .build()
                chain.proceed(request)
            }
            .build()
    }
    
    private val certificatePinner = CertificatePinner.Builder()
        .add("api.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .add("api.example.com", "sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")
        .build()
    
    suspend fun <T> request(endpoint: Endpoint): T = withContext(Dispatchers.IO) {
        val request = Request.Builder()
            .url(endpoint.url)
            .method(endpoint.method, endpoint.body?.toRequestBody())
            .build()
        
        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) {
                throw NetworkException(response.code, response.body?.string())
            }
            parseResponse(response.body?.string())
        }
    }
    
    // Custom TrustManager for additional validation
    private fun createTrustManager(): X509TrustManager {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init((context.applicationContext.getSystemService(Context.KEYSTORE_SERVICE) as KeyStore).also { it.load(null) })
        return tmf.trustManagers.first { it is X509TrustManager } as X509TrustManager
    }
}
```

### Network Security Config

```xml
<!-- res/xml/network_security_config.xml -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
    
    <domain-config cleartextTrafficPermitted="false">
        <domain includeSubdomains="true">api.example.com</domain>
        <pin-set expiration="2025-01-01">
            <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
            <pin digest="SHA-256">BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=</pin>
        </pin-set>
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </domain-config>
    
    <debug-overrides>
        <trust-anchors>
            <certificates src="user" />
        </trust-anchors>
    </debug-overrides>
</network-security-config>
```

```xml
<!-- AndroidManifest.xml -->
<application
    android:networkSecurityConfig="@xml/network_security_config"
    android:usesCleartextTraffic="false"
    ... >
</application>
```

### Runtime Protection

```kotlin
// security/RuntimeProtection.kt
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug

object RuntimeProtection {
    
    fun checkRoot(context: Context): Boolean {
        // Check for su binary
        val suPaths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/system/su", "/system/bin/.ext/su", "/system/xbin/.ext/su"
        )
        if (suPaths.any { File(it).exists() }) return true
        
        // Check for root packages
        val rootPackages = listOf(
            "com.noshufou.android.su", "com.thirdparty.superuser",
            "eu.chainfire.supersu", "com.koushikdutta.superuser"
        )
        val pm = context.packageManager
        if (rootPackages.any { pm.getPackageInfo(it, 0) != null }) return true
        
        // Check for busybox
        if (Runtime.getRuntime().exec("which busybox").waitFor() == 0) return true
        
        return false
    }
    
    fun checkDebugger(): Boolean {
        return Debug.isDebuggerConnected()
    }
    
    fun checkEmulator(): Boolean {
        return Build.FINGERPRINT.startsWith("generic")
            || Build.FINGERPRINT.startsWith("unknown")
            || Build.MODEL.contains("google_sdk")
            || Build.MODEL.contains("Emulator")
            || Build.MODEL.contains("Android SDK built for x86")
            || Build.MANUFACTURER.contains("Genymotion")
            || Build.BRAND.startsWith("generic")
            || Build.DEVICE.startsWith("generic")
            || Build.PRODUCT.contains("sdk")
    }
    
    fun checkHooking(): Boolean {
        // Check for Frida, Xposed, etc.
        val suspiciousLibs = listOf("frida", "xposed", "substrate", "dobby")
        val maps = File("/proc/self/maps").readText()
        return suspiciousLibs.any { maps.contains(it) }
    }
}

// Usage in Application class
class MyApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        
        if (RuntimeProtection.checkRoot(this)) {
            // Log, restrict functionality
        }
        
        if (RuntimeProtection.checkDebugger()) {
            // Exit or restrict
        }
        
        if (RuntimeProtection.checkHooking()) {
            // Detected instrumentation
        }
    }
}
```

---

## Cross-Platform (React Native, Flutter, Xamarin)

### React Native Security

```javascript
// security/storage.js
import * as Keychain from 'react-native-keychain';
import { Platform } from 'react-native';

export const SecureStorage = {
  async setItem(key: string, value: string) {
    if (Platform.OS === 'ios') {
      await Keychain.setGenericPassword(key, value, {
        accessible: Keychain.ACCESSIBLE.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
        accessControl: Keychain.ACCESS_CONTROL.DEVICE_PASSCODE,
      });
    } else {
      await Keychain.setGenericPassword(key, value, {
        accessControl: Keychain.ACCESS_CONTROL.BIOMETRY_ANY_OR_DEVICE_CREDENTIAL,
      });
    }
  },
  
  async getItem(key: string): Promise<string | null> {
    const credentials = await Keychain.getGenericPassword({ service: key });
    return credentials ? credentials.password : null;
  },
  
  async removeItem(key: string) {
    await Keychain.resetGenericPassword({ service: key });
  }
};

// network/api.js
import { certificatePinning } from 'react-native-ssl-pinning';

const pinnedCerts = [
  'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
  'sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB='
];

export const api = {
  async request(endpoint, options = {}) {
    const token = await SecureStorage.getItem('auth_token');
    
    const response = await fetch(`https://api.example.com${endpoint}`, {
      ...options,
      headers: {
        'Accept': 'application/json',
        'Content-Type': 'application/json',
        ...(token && { 'Authorization': `Bearer ${token}` }),
        ...options.headers,
      },
    });
    
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    
    return response.json();
  }
};

// Certificate pinning fetch
export const pinnedFetch = (url, options) => {
  return certificatePinning.fetch(url, {
    ...options,
    sslPinning: {
      certs: pinnedCerts,
    },
  });
};
```

### Flutter Security

```dart
// security/secure_storage.dart
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class SecureStorage {
  static const _storage = FlutterSecureStorage(
    aOptions: AndroidOptions(
      encryptedSharedPreferences: true,
      keyCipherAlgorithm: 'AES/GCM/NoPadding',
      storageCipherAlgorithm: 'AES/GCM/NoPadding',
    ),
    iOptions: IOSOptions(
      accessibility: KeychainAccessibility.first_unlock_this_device,
    ),
  );
  
  static Future<void> write(String key, String value) =>
      _storage.write(key: key, value: value);
  
  static Future<String?> read(String key) => _storage.read(key: key);
  
  static Future<void> delete(String key) => _storage.delete(key: key);
}

// network/api.dart
import 'package:http/http.dart' as http;
import 'package:http_parser/http_parser.dart';

class ApiClient {
  final http.Client _client;
  final List<String> _pinnedHashes = [
    'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    'sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
  ];
  
  ApiClient() : _client = http.Client() {
    // Custom HttpClient with certificate pinning
    // Use http2_consent or custom BadCertificateCallback
  }
  
  Future<T> request<T>(String endpoint, {
    String method = 'GET',
    Map<String, String>? headers,
    dynamic body,
    required T Function(dynamic) fromJson,
  }) async {
    final token = await SecureStorage.read('auth_token');
    
    final request = http.Request(method, Uri.parse('https://api.example.com$endpoint'))
      ..headers.addAll({
        'Accept': 'application/json',
        'Content-Type': 'application/json',
        if (token != null) 'Authorization': 'Bearer $token',
        ...?headers,
      })
      ..body = body != null ? jsonEncode(body) : '';
    
    // Certificate pinning via custom BadCertificateCallback
    // (implementation depends on http client wrapper)
    
    final response = await _client.send(request);
    
    if (response.statusCode >= 400) {
      throw ApiException(response.statusCode, response.body);
    }
    
    return fromJson(jsonDecode(response.body));
  }
}
```

---

## Mobile Testing

### Static Analysis

```bash
# iOS - Xcode Static Analyzer
xcodebuild analyze -workspace MyApp.xcworkspace -scheme MyApp -configuration Release

# Android - Lint
./gradlew lintDebug

# Cross-platform - MobSF
# Upload .ipa/.apk to MobSF web UI or API
curl -X POST http://localhost:8000/api/v1/upload \
  -F "file=@MyApp.apk" \
  -H "Authorization: Bearer $MOBSF_API_KEY"

# Get scan results
curl http://localhost:8000/api/v1/scan/12345/json \
  -H "Authorization: Bearer $MOBSF_API_KEY"
```

### Dynamic Analysis (Frida/Objection)

```bash
# Frida - hook SSL pinning
frida -U -f com.myapp -l disable_ssl_pinning.js --no-pause

# disable_ssl_pinning.js
Java.perform(function() {
    // OkHttp3
    var OkHttpClient = Java.use("okhttp3.OkHttpClient");
    OkHttpClient.setCertificatePinner.implementation = function(pinner) {
        console.log("Certificate pinning disabled");
        return this;
    };
    
    // Network Security Config bypass
    var NetworkSecurityConfig = Java.use("android.security.net.config.NetworkSecurityConfig");
    NetworkSecurityConfig.getDefault.implementation = function() {
        return null;
    };
});

# Objection - interactive runtime exploration
objection -g com.myapp -d explore
# Then: sslpinning disable, root disable, etc.
```

### Penetration Testing Checklist

```markdown
# Mobile Penetration Test Checklist

## Data Storage
- [ ] No sensitive data in SharedPreferences/UserDefaults
- [ ] No sensitive data in SQLite/CoreData unencrypted
- [ ] No sensitive data in logs (Logcat/NSLog)
- [ ] No sensitive data in clipboard
- [ ] No sensitive data in screenshots/cache
- [ ] Keychain/Keystore used for secrets
- [ ] Biometric protection for key access

## Network
- [ ] Certificate pinning implemented
- [ ] TLS 1.2+ enforced
- [ ] No cleartext traffic (ATS/Network Security Config)
- [ ] HSTS via server config
- [ ] API keys not in code

## Authentication
- [ ] Biometric authentication option
- [ ] Session timeout implemented
- [ ] Token refresh rotation
- [ ] Device binding (optional)
- [ ] MFA support

## Platform
- [ ] Jailbreak/root detection
- [ ] Debugger detection
- [ ] Hooking detection (Frida, Xposed)
- [ ] Emulator detection
- [ ] Code obfuscation (R8/ProGuard, Swift obfuscation)
- [ ] Anti-tampering (signature verification)

## Privacy
- [ ] Minimal permissions requested
- [ ] Privacy labels accurate (App Store)
- [ ] Data deletion on logout/account delete
- [ ] No tracking without consent
```

---

## Further Reading

- [OWASP MASVS](https://mas.owasp.org/) - Mobile Application Security Verification Standard
- [OWASP Mobile Top 10](https://owasp.org/www-project-mobile-top-10/)
- [iOS Security Guide](https://support.apple.com/guide/security/welcome/web)
- [Android Security](https://source.android.com/security)
- [Mobile Security Testing Guide](https://github.com/OWASP/owasp-mstg)

---

*Mobile apps run in hostile environments. Assume device compromise. Encrypt at rest. Pin certificates. Detect tampering. Test with MobSF + Frida.*
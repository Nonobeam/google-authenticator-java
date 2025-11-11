## Java Google Authenticator (HOTP/TOTP)

A lightweight Java library for generating and validating one-time passwords (TOTP and HOTP) compatible with the Google Authenticator mobile app. I’m building this for long-term usage in mobile Google Authenticator flows that support web applications and web design projects.

### Why this exists
- Long-lived, self-hosted alternative to third-party SDKs
- Minimal dependencies and easy to embed in existing Java backends
- Works with the Google Authenticator app for 2FA/MFA
- 100% JVM compatible and fully interoperable with Kotlin

## Features
- **TOTP and HOTP** support per RFC 6238 / RFC 4226
- **Base32 or Hex secrets** (Base32 is what Google Authenticator typically uses)
- **Configurable** digits, time step, window, and HMAC algorithm
- **Google Authenticator compatible** codes

## Requirements
- Java 8+ (or higher)

## Getting started
You can consume the code directly (copy the `per.nonobeam.ggauthenticator` package into your project), or reference this module in a multi-module build. No external runtime dependencies are required for core usage.

### Option A: Quick TOTP with sensible defaults
Use `AuthenticatorService` for Base32 or Hex secrets with validation windows and configuration.

```java
import per.nonobeam.ggauthenticator.AuthenticatorService;
import per.nonobeam.ggauthenticator.OTPType;

public class ExampleTotp {
    public static void main(String[] args) {
        // Example Base32 secret (use your own per user)
        String base32Secret = "JBSWY3DPEHPK3PXP";

        AuthenticatorService totp = new AuthenticatorService(OTPType.TOTP);

        // Generate current TOTP code (default: 6 digits, 30s step, SHA1)
        String code = totp.generateOTP(base32Secret);

        // Validate a user-submitted code (default window = 1 time step on each side)
        boolean valid = totp.validateOTP(base32Secret, code);
        System.out.println("Valid? " + valid);
    }
}
```

### Option B: HOTP (counter-based)
```java
import per.nonobeam.ggauthenticator.AuthenticatorService;
import per.nonobeam.ggauthenticator.OTPType;

public class ExampleHotp {
    public static void main(String[] args) {
        String base32Secret = "JBSWY3DPEHPK3PXP";
        long counter = 1L; // maintain per user

        AuthenticatorService hotp = new AuthenticatorService(OTPType.HOTP);

        String code = hotp.generateOTP(base32Secret, counter);
        boolean valid = hotp.validateOTP(base32Secret, code, counter);
        System.out.println("Valid? " + valid);
    }
}
```

### Advanced configuration
```java
import per.nonobeam.ggauthenticator.AuthenticatorService;
import per.nonobeam.ggauthenticator.OTPType;
import per.nonobeam.ggauthenticator.algorithm.CryptoAlgorithm;

public class ExampleConfig {
    public static void main(String[] args) {
        String base32Secret = "JBSWY3DPEHPK3PXP";

        AuthenticatorService totp = new AuthenticatorService(OTPType.TOTP);
        totp.setDigits(6);            // e.g., 6 or 8
        totp.setTotpTimeStep(30);     // seconds
        totp.setTotpWindow(1);        // steps to tolerate clock skew
        totp.setCrypto(CryptoAlgorithm.HMAC_SHA1); // see enum for available algorithms

        String code = totp.generateOTP(base32Secret);
        boolean valid = totp.validateOTP(base32Secret, code);
        System.out.println("Valid? " + valid);
    }
}
```

### Low-level static API
`OTPGenerator` offers static helpers if you prefer that style. Note: when using `OTPGenerator` directly for TOTP/HOTP, pass the secret as Hex unless you handle Base32 decoding yourself. If you want Base32 support automatically, prefer `AuthenticatorService`.

```java
import per.nonobeam.ggauthenticator.OTPGenerator;

public class ExampleStatic {
    public static void main(String[] args) {
        // Hex-encoded secret
        String hexSecret = "3132333435363738393031323334353637383930";

        String code = OTPGenerator.generateTOTP(hexSecret);
        boolean valid = OTPGenerator.validateTOTP(hexSecret, code);
        System.out.println("Valid? " + valid);
    }
}
```

## Using with Google Authenticator
- Google Authenticator typically uses **Base32** secrets.
- You can construct an otpauth provisioning URI (not included as a helper in this library) and display it as a QR code for users to scan:

```
otpauth://totp/<ISSUER>:<ACCOUNT>?secret=<BASE32_SECRET>&issuer=<ISSUER>&digits=6&period=30
```

Example:
```
otpauth://totp/MyApp:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=MyApp&digits=6&period=30
```

Any QR code library can render this URI for onboarding.

## Kotlin support
This library is plain Java on the JVM and is fully interoperable with Kotlin. You can call it directly from Kotlin without wrappers.

### Kotlin TOTP example
```kotlin
import per.nonobeam.ggauthenticator.AuthenticatorService
import per.nonobeam.ggauthenticator.OTPType

fun main() {
    val base32Secret = "JBSWY3DPEHPK3PXP"
    val totp = AuthenticatorService(OTPType.TOTP)

    val code = totp.generateOTP(base32Secret)
    val valid = totp.validateOTP(base32Secret, code)
    println("Valid? $valid")
}
```

### Kotlin HOTP example
```kotlin
import per.nonobeam.ggauthenticator.AuthenticatorService
import per.nonobeam.ggauthenticator.OTPType

fun main() {
    val base32Secret = "JBSWY3DPEHPK3PXP"
    val counter = 1L
    val hotp = AuthenticatorService(OTPType.HOTP)

    val code = hotp.generateOTP(base32Secret, counter)
    val valid = hotp.validateOTP(base32Secret, code, counter)
    println("Valid? $valid")
}
```

## Security notes
- Store per-user secrets securely (at rest encryption, restricted access).
- Use Base32 secrets for compatibility with Google Authenticator.
- Enforce rate limits and lockouts on verification.
- Ensure server clocks are NTP-synced; adjust `totpWindow` for acceptable drift.
- Never log secrets or full codes.

## Roadmap
- Optional helper to build provisioning URIs
- Optional QR code helper for onboarding
- Extended algorithm options and test vectors

## License
MIT (or your preferred license). Update this section to reflect the actual license you intend to use.



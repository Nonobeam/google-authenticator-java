package per.nonobeam.ggauthenticator;

import per.nonobeam.ggauthenticator.algorithm.CryptoAlgorithm;
import per.nonobeam.ggauthenticator.algorithm.HOTP;
import per.nonobeam.ggauthenticator.algorithm.TOTP;
import per.nonobeam.ggauthenticator.algorithm.utils.TransferUtil;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

public class OTPGenerator {

    private static final int DEFAULT_DIGITS = 6;
    private static final int DEFAULT_TOTP_TIME_STEP = 30;
    private static final int DEFAULT_TOTP_WINDOW = 1;

    public static String generateOTP(OTPType type, String secret, long counter) {
        return generateOTP(type, secret, counter, DEFAULT_DIGITS);
    }

    public static String generateOTP(OTPType type, String secret, long counter, int digits) {
        return generateOTP(type, secret, counter, digits, CryptoAlgorithm.HMAC_SHA1);
    }

    public static String generateOTP(OTPType type, String secret, long counter, int digits, CryptoAlgorithm crypto) {
        try {
            if (type == OTPType.HOTP) {
                byte[] secretBytes = TransferUtil.hexStringToBytes(secret);
                return HOTP.generateOTP(secretBytes, counter, digits, false, -1);
            } else {
                String timeHex = Long.toHexString(counter);
                String digitsStr = String.valueOf(digits);
                return TOTP.generateTOTP(secret, timeHex, digitsStr, crypto);
            }
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new RuntimeException("Failed to generate OTP", e);
        }
    }

    public static String generateTOTP(String secret) {
      return generateTOTP(secret, DEFAULT_DIGITS);
    }

    public static String generateTOTP(String secret, int digits) {
        long currentTimeStep = System.currentTimeMillis() / 1000 / DEFAULT_TOTP_TIME_STEP;
        return generateOTP(OTPType.TOTP, secret, currentTimeStep, digits);
    }

    public static String generateHOTP(String secret, long counter) {
        return generateOTP(OTPType.HOTP, secret, counter, DEFAULT_DIGITS);
    }

    public static String generateHOTP(String secret, long counter, int digits) {
        return generateOTP(OTPType.HOTP, secret, counter, digits);
    }

    public static boolean validateOTP(OTPType type, String secret, String otp, long counter) {
        return validateOTP(type, secret, otp, counter, DEFAULT_DIGITS);
    }

    public static boolean validateOTP(OTPType type, String secret, String otp, long counter, int digits) {
        return validateOTP(type, secret, otp, counter, digits, DEFAULT_TOTP_WINDOW);
    }

    public static boolean validateOTP(OTPType type, String secret, String otp, long counter, int digits, int window) {
        if (type == OTPType.HOTP) {
            String generatedOTP = generateOTP(OTPType.HOTP, secret, counter, digits);
            return generatedOTP.equals(otp);
        } else {
            long currentTimeStep = System.currentTimeMillis() / 1000 / DEFAULT_TOTP_TIME_STEP;
            for (int i = -window; i <= window; i++) {
                long timeStep = currentTimeStep + i;
                String generatedOTP = generateOTP(OTPType.TOTP, secret, timeStep, digits);
                if (generatedOTP.equals(otp)) {
                    return true;
                }
            }
            return false;
        }
    }

    public static boolean validateTOTP(String secret, String otp) {
      return validateTOTP(secret, otp, DEFAULT_TOTP_WINDOW);
    }

    public static boolean validateTOTP(String secret, String otp, int window) {
        long currentTimeStep = System.currentTimeMillis() / 1000 / DEFAULT_TOTP_TIME_STEP;
        return validateOTP(OTPType.TOTP, secret, otp, currentTimeStep, DEFAULT_DIGITS, window);
    }

    public static boolean validateHOTP(String secret, String otp, long counter) {
        return validateOTP(OTPType.HOTP, secret, otp, counter, DEFAULT_DIGITS);
    }
}

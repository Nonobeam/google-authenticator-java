package per.nonobeam.ggauthenticator;

import per.nonobeam.ggauthenticator.algorithm.CryptoAlgorithm;
import per.nonobeam.ggauthenticator.algorithm.HOTP;
import per.nonobeam.ggauthenticator.algorithm.TOTP;
import per.nonobeam.ggauthenticator.algorithm.utils.TransferUtil;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

public class AuthenticatorService {

    private final OTPType type;
    private int digits = 6;
    private int totpTimeStep = 30;
    private int totpWindow = 1;
    private CryptoAlgorithm crypto = CryptoAlgorithm.HMAC_SHA1;

    public AuthenticatorService(OTPType type) {
        this.type = type;
    }

    public AuthenticatorService(OTPType type, int digits) {
        this.type = type;
        this.digits = digits;
    }

    public AuthenticatorService(OTPType type, int digits, CryptoAlgorithm crypto) {
        this.type = type;
        this.digits = digits;
        this.crypto = crypto;
    }

    public void setDigits(int digits) {
        this.digits = digits;
    }

    public void setTotpTimeStep(int totpTimeStep) {
        this.totpTimeStep = totpTimeStep;
    }

    public void setTotpWindow(int totpWindow) {
        this.totpWindow = totpWindow;
    }

    public void setCrypto(CryptoAlgorithm crypto) {
        this.crypto = crypto;
    }

    public String generateOTP(String secret) {
        if (type == OTPType.HOTP) {
            throw new IllegalArgumentException("HOTP requires a counter parameter. Use generateOTP(String secret, long counter) instead.");
        }
        long currentTimeStep = System.currentTimeMillis() / 1000 / totpTimeStep;
        return generateOTP(secret, currentTimeStep);
    }

    public String generateOTP(String secret, long counter) {
        try {
            if (type == OTPType.HOTP) {
                byte[] secretBytes = decodeSecret(secret);
                return HOTP.generateOTP(secretBytes, counter, digits, false, -1);
            } else {
                String secretHex = TransferUtil.bytesToHex(decodeSecret(secret));
                String timeHex = Long.toHexString(counter);
                String digitsStr = String.valueOf(digits);
                return TOTP.generateTOTP(secretHex, timeHex, digitsStr, crypto);
            }
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new RuntimeException("Failed to generate OTP", e);
        }
    }

    public boolean validateOTP(String secret, String otp) {
        if (type == OTPType.HOTP) {
            throw new IllegalArgumentException("HOTP requires a counter parameter. Use validateOTP(String secret, String otp, long counter) instead.");
        }
        long currentTimeStep = System.currentTimeMillis() / 1000 / totpTimeStep;
        return validateOTP(secret, otp, currentTimeStep);
    }

    public boolean validateOTP(String secret, String otp, long counter) {
        if (type == OTPType.HOTP) {
            String generatedOTP = generateOTP(secret, counter);
            return generatedOTP.equals(otp);
        } else {
            long currentTimeStep = System.currentTimeMillis() / 1000 / totpTimeStep;
            for (int i = -totpWindow; i <= totpWindow; i++) {
                long timeStep = currentTimeStep + i;
                String generatedOTP = generateOTP(secret, timeStep);
                if (generatedOTP.equals(otp)) {
                    return true;
                }
            }
            return false;
        }
    }

    public OTPType getType() {
        return type;
    }

    public int getDigits() {
        return digits;
    }

    public int getTotpTimeStep() {
        return totpTimeStep;
    }

    public int getTotpWindow() {
        return totpWindow;
    }

    public CryptoAlgorithm getCrypto() {
        return crypto;
    }

    private byte[] decodeSecret(String secret) {
        secret = secret.replaceAll("\\s", "").toUpperCase();
        if (isBase32(secret)) {
            return base32Decode(secret);
        } else if (isHex(secret)) {
            return TransferUtil.hexStringToBytes(secret);
        } else {
            throw new IllegalArgumentException("Secret must be Base32 or hex encoded");
        }
    }

    private boolean isBase32(String str) {
        return str.matches("^[A-Z2-7]+=*$");
    }

    private boolean isHex(String str) {
        return str.matches("^[0-9A-Fa-f]+$");
    }

    private byte[] base32Decode(String base32) {
        base32 = base32.replaceAll("=", "");
        int length = base32.length();
        int buffer = 0;
        int bitsLeft = 0;
        int count = 0;
        byte[] result = new byte[length * 5 / 8];
        
        for (int i = 0; i < length; i++) {
            char c = base32.charAt(i);
            int value;
            if (c >= 'A' && c <= 'Z') {
                value = c - 'A';
            } else if (c >= '2' && c <= '7') {
                value = 26 + (c - '2');
            } else {
                continue;
            }
            
            buffer = (buffer << 5) | value;
            bitsLeft += 5;
            
            if (bitsLeft >= 8) {
                result[count++] = (byte) (buffer >> (bitsLeft - 8));
                bitsLeft -= 8;
            }
        }
        
        byte[] finalResult = new byte[count];
        System.arraycopy(result, 0, finalResult, 0, count);
        return finalResult;
    }
}

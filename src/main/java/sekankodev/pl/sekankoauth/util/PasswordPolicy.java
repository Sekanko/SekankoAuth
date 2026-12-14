package sekankodev.pl.sekankoauth.util;

/**
 * Password limits shared by validation and the password encoder.
 */
public final class PasswordPolicy {
    public static final int MIN_LENGTH = 8;

    /**
     * BCrypt only uses the first 72 bytes of a password; Spring Security's BCryptPasswordEncoder rejects longer
     * passwords in encode() with an exception. The limit is in UTF-8 bytes, not characters - change it together
     * with the password encoder.
     */
    public static final int MAX_BYTES = 72;

    private PasswordPolicy() {
    }
}

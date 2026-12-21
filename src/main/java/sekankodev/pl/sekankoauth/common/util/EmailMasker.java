package sekankodev.pl.sekankoauth.common.util;

import org.apache.commons.lang3.StringUtils;

/**
 * Hides most of an e-mail address where the full address is not needed (notifications, the security event log),
 * so the log does not become a second store of addresses.
 */
public final class EmailMasker {
    private EmailMasker() {
    }

    /**
     * {@code jan.kowalski@poczta.pl} becomes {@code j***@poczta.pl}.
     */
    public static String mask(String email) {
        if (StringUtils.isBlank(email)) {
            return "";
        }
        int at = email.lastIndexOf('@');
        if (at < 1) {
            return "***";
        }
        return email.charAt(0) + "***" + email.substring(at);
    }
}

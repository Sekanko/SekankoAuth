package sekankodev.pl.sekankoauth.common.util;

import java.util.Locale;
import org.apache.commons.lang3.StringUtils;

public final class EmailNormalizer {
    private EmailNormalizer() {
    }

    public static String normalize(String email) {
        if (StringUtils.isBlank(email)) {
            return null;
        }
        return email.strip().toLowerCase(Locale.ROOT);
    }
}

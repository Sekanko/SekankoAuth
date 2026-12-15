package sekankodev.pl.sekankoauth.common.util;

import java.time.Duration;

/**
 * Polish, human-friendly text of a configured period for the legal texts and e-mails: whole days from two days up
 * ("7 dni"), otherwise whole hours ("24 godziny", "1 godzina"), otherwise minutes.
 */
public final class DurationFormatter {
    private DurationFormatter() {
    }

    public static String format(Duration duration) {
        if (duration.toDaysPart() >= 2 && duration.toHoursPart() == 0 && duration.toMinutesPart() == 0) {
            return duration.toDays() + " " + plural(duration.toDays(), "dzień", "dni", "dni");
        }
        if (duration.toMinutesPart() == 0 && !duration.isZero() && duration.toHours() > 0) {
            return duration.toHours() + " " + plural(duration.toHours(), "godzina", "godziny", "godzin");
        }
        long minutes = Math.max(1, (duration.getSeconds() + 59) / 60);
        return minutes + " " + plural(minutes, "minuta", "minuty", "minut");
    }

    private static String plural(long n, String one, String few, String many) {
        if (n == 1) {
            return one;
        }
        long lastTwo = n % 100;
        long last = n % 10;
        return last >= 2 && last <= 4 && !(lastTwo >= 12 && lastTwo <= 14) ? few : many;
    }
}

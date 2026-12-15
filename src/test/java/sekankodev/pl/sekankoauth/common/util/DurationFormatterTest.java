package sekankodev.pl.sekankoauth.common.util;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Single-method class: tests are flat.
 */
class DurationFormatterTest {

    @ParameterizedTest
    @CsvSource({
            "P7D, 7 dni",
            "P30D, 30 dni",
            "P365D, 365 dni",
            "P2D, 2 dni",
            "P1D, 24 godziny",
            "PT24H, 24 godziny",
            "PT1H, 1 godzina",
            "PT2H, 2 godziny",
            "PT5H, 5 godzin",
            "PT12H, 12 godzin",
            "PT22H, 22 godziny",
            "PT30H, 30 godzin",
            "PT1M, 1 minuta",
            "PT3M, 3 minuty",
            "PT15M, 15 minut",
            "PT90M, 90 minut",
            "PT0S, 1 minuta",
            "PT20S, 1 minuta"
    })
    void formatsInTheMostNaturalPolishUnit(String duration, String expected) {
        assertThat(DurationFormatter.format(Duration.parse(duration))).isEqualTo(expected);
    }
}

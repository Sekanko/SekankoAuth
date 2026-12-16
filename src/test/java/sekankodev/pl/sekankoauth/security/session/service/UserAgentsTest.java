package sekankodev.pl.sekankoauth.security.session.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Single-method class: tests are flat.
 */
class UserAgentsTest {

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', textBlock = """
            Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:120.0) Gecko/20100101 Firefox/120.0 | Firefox / macOS
            Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36 | Chrome / Windows
            Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36 Edg/120.0 | Edge / Windows
            Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36 OPR/105.0 | Opera / Windows
            Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15 | Safari / macOS
            Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile Safari/604.1 | Safari / iOS
            Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36 | Chrome / Android
            Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0 | Firefox / Linux
            """)
    void describesBrowserAndSystem(String userAgent, String expected) {
        assertThat(UserAgents.describe(userAgent)).isEqualTo(expected);
    }

    @Test
    void showsOnlyTheSystemWhenBrowserIsUnknown() {
        assertThat(UserAgents.describe("MyApp/1.0 (Linux)")).isEqualTo("Linux");
    }

    @Test
    void shortensUnrecognizedAgent() {
        String described = UserAgents.describe("curl/8.4.0 " + "x".repeat(200));

        assertThat(described).startsWith("curl/8.4.0").hasSize(UserAgents.MAX_RAW_LENGTH).endsWith("...");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"  "})
    void isNullWithoutUserAgent(String userAgent) {
        assertThat(UserAgents.describe(userAgent)).isNull();
    }
}

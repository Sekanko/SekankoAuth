package sekankodev.pl.sekankoauth.common.util;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class EmailMaskerTest {

    @Test
    void keepsFirstLetterAndDomain() {
        assertThat(EmailMasker.mask("jan.kowalski@poczta.pl")).isEqualTo("j***@poczta.pl");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"  "})
    void blankBecomesEmpty(String email) {
        assertThat(EmailMasker.mask(email)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"no-at-sign", "@domain.pl"})
    void malformedAddressIsHiddenCompletely(String email) {
        assertThat(EmailMasker.mask(email)).isEqualTo("***");
    }
}

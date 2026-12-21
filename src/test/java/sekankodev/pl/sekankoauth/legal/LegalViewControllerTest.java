package sekankodev.pl.sekankoauth.legal;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.ui.ExtendedModelMap;
import sekankodev.pl.sekankoauth.authserver.config.TokenProperties;
import sekankodev.pl.sekankoauth.common.RetentionProperties;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

class LegalViewControllerTest {
    private final LegalViewController controller = new LegalViewController(
            RetentionProperties.of(Duration.ofDays(7), Duration.ofDays(30), Duration.ofDays(365), Duration.ofDays(5), Duration.ofDays(14)),
            new TokenProperties(Duration.ofMinutes(15), Duration.ofDays(30), Duration.ofMinutes(5)));
    private final ExtendedModelMap model = new ExtendedModelMap();

    LegalViewControllerTest() {
        ReflectionTestUtils.setField(controller, "termsVersion", "2026-12-16");
        ReflectionTestUtils.setField(controller, "contactEmail", "kontakt@sekankodev.pl");
        ReflectionTestUtils.setField(controller, "hostingProvider", "Host Sp. z o.o.");
        ReflectionTestUtils.setField(controller, "mailProvider", "Poczta S.A.");
        ReflectionTestUtils.setField(controller, "verificationTokenTtl", Duration.ofHours(24));
        ReflectionTestUtils.setField(controller, "passwordResetTokenTtl", Duration.ofHours(1));
    }

    @Nested
    class Terms {

        @Test
        void returnsTermsViewWithLegalAttributes() {
            assertThat(controller.terms(model)).isEqualTo("legal/terms");

            assertThat(model)
                    .containsEntry("termsVersion", "2026-12-16")
                    .containsEntry("contactEmail", "kontakt@sekankodev.pl")
                    .containsEntry("verificationGrace", "7 dni");
        }
    }

    @Nested
    class PrivacyPolicy {

        @Test
        void returnsPolicyViewWithProvidersAndRetentionPeriods() {
            assertThat(controller.privacyPolicy(model)).isEqualTo("legal/privacy-policy");

            assertThat(model)
                    .containsEntry("hostingProvider", "Host Sp. z o.o.")
                    .containsEntry("mailProvider", "Poczta S.A.")
                    .containsEntry("auditRetentionDays", 365L)
                    .containsEntry("verificationGrace", "7 dni")
                    .containsEntry("verificationTokenTtl", "24 godziny")
                    .containsEntry("passwordResetTokenTtl", "1 godzina")
                    .containsEntry("refreshTokenTtl", "30 dni")
                    .containsEntry("backupRetention", "14 dni")
                    .containsEntry("clientNotificationMaxAge", "5 dni")
                    .containsEntry("unverifiedAccountDays", 37L);
        }
    }
}

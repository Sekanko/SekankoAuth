package sekankodev.pl.sekankoauth.security.config;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityHeadersTest {

    @Nested
    class ContentSecurityPolicy {
        private final List<String> directives = List.of(SecurityHeaders.CONTENT_SECURITY_POLICY.split(";\\s*"));

        @Test
        void allowsOnlyOwnScriptsAndStyles() {
            assertThat(directives).contains("script-src 'self'", "style-src 'self'", "default-src 'self'");
            assertThat(SecurityHeaders.CONTENT_SECURITY_POLICY).doesNotContain("unsafe-inline", "unsafe-eval");
        }

        @Test
        void allowsDiscordAvatarsAndNothingElseExternal() {
            assertThat(directives).contains("img-src 'self' https://cdn.discordapp.com data:");
            assertThat(SecurityHeaders.CONTENT_SECURITY_POLICY.replace("https://cdn.discordapp.com", "")).doesNotContain("http");
        }

        @Test
        void forbidsFramingPluginsAndBaseTagInjection() {
            assertThat(directives).contains("frame-ancestors 'none'", "object-src 'none'", "base-uri 'self'");
        }

        @Test
        void hasNoFormActionBecauseItWouldBlockRedirectsToClients() {
            assertThat(SecurityHeaders.CONTENT_SECURITY_POLICY).doesNotContain("form-action");
        }
    }

    @Nested
    class PermissionsPolicy {

        @Test
        void disablesSensitiveFeatures() {
            assertThat(SecurityHeaders.PERMISSIONS_POLICY)
                    .contains("camera=()", "microphone=()", "geolocation=()", "payment=()");
        }
    }
}

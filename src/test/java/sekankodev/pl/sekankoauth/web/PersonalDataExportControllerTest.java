package sekankodev.pl.sekankoauth.web;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.gdpr.PersonalDataExport;
import sekankodev.pl.sekankoauth.gdpr.PersonalDataExportService;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PersonalDataExportControllerTest {
    private static final ZoneId ZONE = ZoneId.of("Europe/Warsaw");
    private static final Authentication JOHNNY = UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of());

    @Mock
    private PersonalDataExportService exportService;

    private PersonalDataExportController controller;

    private void createController() {
        controller = new PersonalDataExportController(exportService, JsonMapper.builder().build());
        ReflectionTestUtils.setField(controller, "timeZone", ZONE);
    }

    private static PersonalDataExport data() {
        return new PersonalDataExport(
                Instant.parse("2026-12-15T10:00:00Z"),
                new PersonalDataExport.Account(UUID.fromString("11111111-1111-1111-1111-111111111111"), "johnny", "johnny_b",
                        "john@example.com", true, null, null, null, null, true, null, null,
                        Instant.parse("2026-01-01T10:00:00Z"), "2026-12-15", Instant.parse("2026-01-01T10:00:00Z")),
                Set.of("ROLE_USER"), List.of(), List.of(), List.of());
    }

    @Nested
    class Export {

        @Test
        void returnsJsonAttachmentThatIsNotCached() {
            createController();
            when(exportService.export("johnny")).thenReturn(Optional.of(data()));

            ResponseEntity<byte[]> response = controller.export(JOHNNY);

            assertThat(response.getStatusCode().value()).isEqualTo(200);
            assertThat(response.getHeaders().getContentType()).isEqualTo(MediaType.APPLICATION_JSON);
            assertThat(response.getHeaders().getCacheControl()).contains("no-store");
            assertThat(response.getHeaders().getFirst(HttpHeaders.CONTENT_DISPOSITION))
                    .isEqualTo("attachment; filename=\"sekankoauth-dane-" + LocalDate.now(ZONE) + ".json\"");
        }

        @Test
        void bodyIsJsonOfTheExport() {
            createController();
            when(exportService.export("johnny")).thenReturn(Optional.of(data()));

            String json = new String(controller.export(JOHNNY).getBody(), java.nio.charset.StandardCharsets.UTF_8);

            assertThat(json)
                    .contains("\"login\"")
                    .contains("johnny_b")
                    .contains("ROLE_USER")
                    .contains("2026-12-15T10:00:00Z")
                    .doesNotContain("password");
        }

        @Test
        void isNotFoundForUnknownUser() {
            createController();
            when(exportService.export("johnny")).thenReturn(Optional.empty());

            assertThat(controller.export(JOHNNY).getStatusCode().value()).isEqualTo(404);
        }
    }
}

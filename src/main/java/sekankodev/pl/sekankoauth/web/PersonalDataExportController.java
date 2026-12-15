package sekankodev.pl.sekankoauth.web;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import tools.jackson.databind.json.JsonMapper;
import sekankodev.pl.sekankoauth.gdpr.PersonalDataExportService;

import java.time.LocalDate;
import java.time.ZoneId;

/**
 * Download of the personal data of the logged-in user as a JSON file (GDPR art. 15 and 20). The response is never
 * cached: it holds personal data.
 */
@Controller
@RequiredArgsConstructor
public class PersonalDataExportController {
    static final String EXPORT_URL = "/account/export";

    private final PersonalDataExportService exportService;
    private final JsonMapper jsonMapper;

    @Value("${sekanko.mail.time-zone}")
    private ZoneId timeZone;

    @GetMapping(EXPORT_URL)
    public ResponseEntity<byte[]> export(Authentication authentication) {
        return exportService.export(authentication.getName())
                .map(data -> ResponseEntity.ok()
                        .contentType(MediaType.APPLICATION_JSON)
                        .cacheControl(CacheControl.noStore())
                        .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment()
                                .filename("sekankoauth-dane-" + LocalDate.now(timeZone) + ".json").build().toString())
                        .body(jsonMapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(data)))
                .orElseGet(() -> ResponseEntity.notFound().build());
    }
}

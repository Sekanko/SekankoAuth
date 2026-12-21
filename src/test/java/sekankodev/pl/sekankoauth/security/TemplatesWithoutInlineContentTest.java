package sekankodev.pl.sekankoauth.security;

import org.junit.jupiter.api.Test;
import sekankodev.pl.sekankoauth.security.config.SecurityHeaders;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The Content-Security-Policy ({@link SecurityHeaders#CONTENT_SECURITY_POLICY}) has neither 'unsafe-inline' for scripts
 * nor for styles, so a template with inline code would silently stop working in the browser. Fails at build time instead.
 */
class TemplatesWithoutInlineContentTest {
    private static final List<Pattern> FORBIDDEN = List.of(
            Pattern.compile("<style\\b", Pattern.CASE_INSENSITIVE),
            Pattern.compile("<script(?![^>]*\\bsrc=)(?![^>]*\\bth:src=)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\sstyle\\s*=", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\sth:style\\s*=", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\sth:attr\\s*=\\s*\"[^\"]*style", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\sth:on[a-z]+\\s*=", Pattern.CASE_INSENSITIVE),
            Pattern.compile("javascript:", Pattern.CASE_INSENSITIVE));

    @Test
    void templatesHaveNoInlineScriptsStylesOrHandlers() throws IOException, URISyntaxException {
        Path templates = Path.of(getClass().getResource("/templates").toURI());
        List<String> violations;
        try (Stream<Path> files = Files.walk(templates)) {
            violations = files.filter(file -> file.toString().endsWith(".html"))
                    .flatMap(file -> violationsIn(file, templates))
                    .toList();
        }

        assertThat(violations).isEmpty();
    }

    private static Stream<String> violationsIn(Path file, Path root) {
        try {
            String content = Files.readString(file);
            return FORBIDDEN.stream()
                    .filter(pattern -> pattern.matcher(content).find())
                    .map(pattern -> root.relativize(file) + " matches " + pattern.pattern());
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}

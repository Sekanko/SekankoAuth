package sekankodev.pl.sekankoauth.security.session.service;

import org.apache.commons.lang3.StringUtils;

import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Turns a User-Agent into something a person recognizes ("Firefox / macOS"). Not a parser: a handful of
 * substrings, checked in order (Chrome-based browsers also say "Safari", Android also says "Linux").
 * An unrecognized agent is shown shortened, so the list never has a blank entry.
 */
final class UserAgents {
    static final int MAX_RAW_LENGTH = 60;

    private static final List<Map.Entry<String, String>> BROWSERS = List.of(
            Map.entry("Edg/", "Edge"), Map.entry("OPR/", "Opera"), Map.entry("Firefox/", "Firefox"),
            Map.entry("Chrome/", "Chrome"), Map.entry("Safari/", "Safari"));
    private static final List<Map.Entry<String, String>> SYSTEMS = List.of(
            Map.entry("Windows", "Windows"), Map.entry("Android", "Android"), Map.entry("iPhone", "iOS"),
            Map.entry("iPad", "iOS"), Map.entry("Mac OS X", "macOS"), Map.entry("Linux", "Linux"));

    private UserAgents() {
    }

    /**
     * @return {@code null} for a missing User-Agent
     */
    static String describe(String userAgent) {
        if (StringUtils.isBlank(userAgent)) {
            return null;
        }
        String label = String.join(" / ", Stream.of(match(BROWSERS, userAgent), match(SYSTEMS, userAgent))
                .filter(part -> part != null)
                .toList());
        return label.isEmpty() ? StringUtils.abbreviate(userAgent.strip(), MAX_RAW_LENGTH) : label;
    }

    private static String match(List<Map.Entry<String, String>> known, String userAgent) {
        return known.stream()
                .filter(entry -> userAgent.contains(entry.getKey()))
                .map(Map.Entry::getValue)
                .findFirst()
                .orElse(null);
    }
}

package sekankodev.pl.sekankoauth;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Properties;
import java.util.Set;

/**
 * Keys of src/main/resources/messages.properties, so tests can check that a key returned by the code
 * really has a message (a typo would show the raw key on the page).
 */
public final class MessageKeys {
    private static final Set<String> KEYS = load();

    private MessageKeys() {
    }

    public static Set<String> all() {
        return KEYS;
    }

    private static Set<String> load() {
        try (InputStream in = MessageKeys.class.getResourceAsStream("/messages.properties")) {
            if (in == null) {
                throw new IllegalStateException("messages.properties not found on the classpath");
            }
            Properties properties = new Properties();
            properties.load(new InputStreamReader(in, StandardCharsets.UTF_8));
            return properties.stringPropertyNames();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}

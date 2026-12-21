package sekankodev.pl.sekankoauth.authserver.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.context.MessageSource;
import org.springframework.stereotype.Component;

import java.util.Collection;
import java.util.List;
import java.util.Locale;

/**
 * Human-readable (Polish) descriptions of OAuth2 scopes for the consent page and the connected applications list.
 * Looks up {@code scope.<name>} in messages.properties; a scope without an entry (e.g. a custom {@code hub.read} that
 * nobody described yet) is shown by its raw name, so the user never sees a blank line or a missing-key marker.
 */
@Component
@RequiredArgsConstructor
public class ScopeDescriptions {
    private static final String KEY_PREFIX = "scope.";

    private final MessageSource messageSource;

    public record ScopeView(String name, String description) {
    }

    public List<ScopeView> describe(Collection<String> scopes, Locale locale) {
        return scopes.stream()
                .map(scope -> new ScopeView(scope, messageSource.getMessage(KEY_PREFIX + scope, null, scope, locale)))
                .toList();
    }
}

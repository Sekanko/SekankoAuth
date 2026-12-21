package sekankodev.pl.sekankoauth.authserver.service;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Derives the {@code aud} claim of access tokens. Custom scopes are named {@code <resource>.<permission>}
 * (e.g. {@code hub.read}); the resource is the audience a resource server checks for, so a token granted
 * {@code hub.read} is accepted by the "hub" API and not by "other". Standard scopes (openid, profile...) have no dot.
 */
final class Audiences {
    private Audiences() {
    }

    /**
     * The client itself first, then the distinct resources of the dotted scopes in the order of the scopes.
     */
    static List<String> forAccessToken(String clientId, Collection<String> scopes) {
        Set<String> audiences = new LinkedHashSet<>();
        audiences.add(clientId);
        for (String scope : scopes) {
            int dot = scope.indexOf('.');
            if (dot > 0) {
                audiences.add(scope.substring(0, dot));
            }
        }
        // a plain ArrayList: the claim is stored with the authorization (JdbcOAuth2AuthorizationService, Jackson with
        // an allowlist of types) and immutable JDK lists (List.of/copyOf) are refused when it is read back,
        // which broke /userinfo and the refresh token grant
        return new ArrayList<>(audiences);
    }
}

package sekankodev.pl.sekankoauth.web;

import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import sekankodev.pl.sekankoauth.security.AuthorizationServerSecurityConfig;
import sekankodev.pl.sekankoauth.authserver.ScopeDescriptions;
import sekankodev.pl.sekankoauth.user.UserQueryService;

import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * The consent page: the authorization endpoint redirects here ({@code consentPage}) when a client asks for scopes
 * the user has not approved yet. The form posts back to the authorization endpoint with the chosen scopes; posting
 * none is a refusal ({@code access_denied}). Scopes approved earlier are shown as already granted - the server keeps
 * them on its own, the form does not have to send them. {@code openid} only identifies the user, so it is not offered.
 * <p>
 * The path is not part of the authorization server chain: it is a normal page of the default chain, so it needs a login.
 */
@Controller
@RequiredArgsConstructor
public class ConsentViewController {
    public static final String CONSENT_URL = AuthorizationServerSecurityConfig.CONSENT_URL;

    private static final String VIEW = "consent";

    private final RegisteredClientRepository clientRepository;
    private final OAuth2AuthorizationConsentService consentService;
    private final AuthorizationServerSettings authorizationServerSettings;
    private final UserQueryService userQueryService;
    private final ScopeDescriptions scopeDescriptions;

    @GetMapping(CONSENT_URL)
    public String consent(
            Authentication authentication,
            @RequestParam("client_id") String clientId,
            @RequestParam("scope") String scope,
            @RequestParam(value = "state", required = false) String state,
            Locale locale,
            Model model
    ) {
        RegisteredClient client = clientRepository.findByClientId(clientId);
        if (client == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown client");
        }
        OAuth2AuthorizationConsent current = consentService.findById(client.getId(), authentication.getName());
        Set<String> granted = current == null ? Set.of() : current.getScopes();

        Set<String> toApprove = new LinkedHashSet<>();
        Set<String> alreadyApproved = new LinkedHashSet<>();
        for (String requested : StringUtils.delimitedListToStringArray(scope, " ")) {
            if (!StringUtils.hasText(requested) || OidcScopes.OPENID.equals(requested)) {
                continue;
            }
            (granted.contains(requested) ? alreadyApproved : toApprove).add(requested);
        }

        model.addAttribute("clientName", client.getClientName());
        model.addAttribute("clientId", client.getClientId());
        model.addAttribute("state", state);
        model.addAttribute("scopesToApprove", scopeDescriptions.describe(toApprove, locale));
        model.addAttribute("scopesApproved", scopeDescriptions.describe(alreadyApproved, locale));
        model.addAttribute("displayName", userQueryService.getAccountSummary(authentication.getName()).displayName());
        model.addAttribute("authorizationEndpoint", authorizationServerSettings.getAuthorizationEndpoint());
        return VIEW;
    }
}

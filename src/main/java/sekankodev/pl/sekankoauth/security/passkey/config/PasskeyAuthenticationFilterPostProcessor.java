package sekankodev.pl.sekankoauth.security.passkey.config;

import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.web.authentication.HttpMessageConverterAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.session.ChangeSessionIdAuthenticationStrategy;
import org.springframework.security.web.authentication.session.CompositeSessionAuthenticationStrategy;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CsrfAuthenticationStrategy;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationFilter;

import java.util.List;

/**
 * Turns the passkey login of Spring Security ({@code POST /login/webauthn}) into the second factor of the logged-in
 * user:
 * <ul>
 *     <li>{@link PasskeyAuthenticationProvider} instead of Spring's provider,</li>
 *     <li>MFA on: the authorities of the current login (roles, the first factor) are merged into the result
 *     when both belong to the same user,</li>
 *     <li>a new session id and a new CSRF token after the step-up, like after a login (session fixation; the session
 *     registry follows the id). The page that asked for the passkey is left right after the JSON answer, and the next
 *     page gets the new token,</li>
 *     <li>the shared {@link SecurityContextRepository} and {@link RequestCache}: the JSON answer sends the browser back
 *     to the admin page that asked for the passkey.</li>
 * </ul>
 */
public class PasskeyAuthenticationFilterPostProcessor implements ObjectPostProcessor<WebAuthnAuthenticationFilter> {
    private final PasskeyAuthenticationProvider authenticationProvider;
    private final SecurityContextRepository securityContextRepository;
    private final RequestCache requestCache;
    private final CsrfTokenRepository csrfTokenRepository;

    public PasskeyAuthenticationFilterPostProcessor(
            PasskeyAuthenticationProvider authenticationProvider,
            SecurityContextRepository securityContextRepository,
            RequestCache requestCache,
            CsrfTokenRepository csrfTokenRepository
    ) {
        this.authenticationProvider = authenticationProvider;
        this.securityContextRepository = securityContextRepository;
        this.requestCache = requestCache;
        this.csrfTokenRepository = csrfTokenRepository;
    }

    @Override
    public <O extends WebAuthnAuthenticationFilter> O postProcess(O filter) {
        filter.setAuthenticationManager(new ProviderManager(authenticationProvider));
        filter.setMfaEnabled(true);
        filter.setSessionAuthenticationStrategy(new CompositeSessionAuthenticationStrategy(List.of(
                new ChangeSessionIdAuthenticationStrategy(), new CsrfAuthenticationStrategy(csrfTokenRepository))));
        filter.setSecurityContextRepository(securityContextRepository);
        HttpMessageConverterAuthenticationSuccessHandler successHandler = new HttpMessageConverterAuthenticationSuccessHandler();
        successHandler.setRequestCache(requestCache);
        filter.setAuthenticationSuccessHandler(successHandler);
        return filter;
    }
}

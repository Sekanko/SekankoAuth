package sekankodev.pl.sekankoauth.security.passkey.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import sekankodev.pl.sekankoauth.security.passkey.config.PasskeyManagementAuthorizationManager;
import sekankodev.pl.sekankoauth.security.passkey.repository.PasskeyCredentialRepository;

import java.io.IOException;

/**
 * Guards Spring Security's passkey registration endpoints where the usual authorization rules do not reach:
 * <ul>
 *     <li>{@code POST /webauthn/register/options}: Spring's {@code PublicKeyCredentialCreationOptionsFilter} answers
 *     it before the {@code AuthorizationFilter} (only checking that someone is logged in) and creates the WebAuthn
 *     user entity of the account. Here the passkey management rule
 *     ({@link PasskeyManagementAuthorizationManager}) is applied first; a denial is an
 *     {@link AuthorizationDeniedException}, handled like any other (403, the passkey page or the login page).</li>
 *     <li>{@code POST /webauthn/register}: a label rejected by {@link PasskeyCredentialRepository} becomes 400 instead
 *     of an error page.</li>
 * </ul>
 * Must run after the {@code ExceptionTranslationFilter} and before Spring's WebAuthn filters.
 */
public class PasskeyRegistrationGuardFilter extends OncePerRequestFilter {
    static final String REGISTRATION_OPTIONS_URL = "/webauthn/register/options";
    static final String REGISTRATION_URL = "/webauthn/register";

    private final RequestMatcher registrationOptions = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.POST, REGISTRATION_OPTIONS_URL);
    private final RequestMatcher registration = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.POST, REGISTRATION_URL);
    private final AuthorizationManager<HttpServletRequest> authorization;
    private final SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

    public PasskeyRegistrationGuardFilter(AuthorizationManager<HttpServletRequest> authorization) {
        this.authorization = authorization;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        if (registrationOptions.matches(request)) {
            AuthorizationResult result = authorization.authorize(
                    () -> securityContextHolderStrategy.getContext().getAuthentication(), request);
            if (result == null || !result.isGranted()) {
                throw new AuthorizationDeniedException("Passkey management is not allowed",
                        result != null ? result : new AuthorizationDecision(false));
            }
        }
        if (!registration.matches(request)) {
            filterChain.doFilter(request, response);
            return;
        }
        try {
            filterChain.doFilter(request, response);
        } catch (PasskeyCredentialRepository.InvalidPasskeyLabelException e) {
            if (response.isCommitted()) {
                throw e;
            }
            response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
        }
    }
}

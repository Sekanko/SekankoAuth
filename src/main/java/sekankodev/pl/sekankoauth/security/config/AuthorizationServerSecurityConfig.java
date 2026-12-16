package sekankodev.pl.sekankoauth.security.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.oidc.web.authentication.OidcLogoutAuthenticationSuccessHandler;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.logout.LogoutFilter;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import sekankodev.pl.sekankoauth.authserver.client.ClientAccessValidator;
import sekankodev.pl.sekankoauth.authserver.config.OidcLogoutHandler;
import sekankodev.pl.sekankoauth.authserver.service.OidcUserInfoService;
import sekankodev.pl.sekankoauth.security.filter.EmailVerificationRequiredFilter;
import sekankodev.pl.sekankoauth.security.filter.TermsAcceptanceRequiredFilter;
import sekankodev.pl.sekankoauth.security.session.filter.SessionDeviceFilter;
import sekankodev.pl.sekankoauth.security.session.service.SessionDeviceRegistry;
import sekankodev.pl.sekankoauth.user.service.UserQueryService;

import java.util.List;
import java.util.Set;

/**
 * Security filter chain of the OAuth2 Authorization Server endpoints (authorize, token, userinfo, logout...), tried
 * before the default chain of {@link SecurityConfig}. Keys and storage are in
 * {@link sekankodev.pl.sekankoauth.authserver.config.AuthorizationServerConfig}.
 */
@Configuration
public class AuthorizationServerSecurityConfig {
    /**
     * Our own consent page; it is not an authorization server endpoint, so the default chain serves it.
     */
    public static final String CONSENT_URL = "/oauth2/consent";

    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerSecurityFilterChain(
            HttpSecurity http,
            RequestCache requestCache,
            SecurityContextRepository securityContextRepository,
            OidcUserInfoService oidcUserInfoService,
            UserQueryService userQueryService,
            AuthorizationServerSettings authorizationServerSettings,
            OidcLogoutHandler oidcLogoutHandler,
            SessionRegistry sessionRegistry,
            SessionDeviceRegistry sessionDeviceRegistry
    ) {
        OAuth2AuthorizationServerConfigurer authorizationServerConfigurer = new OAuth2AuthorizationServerConfigurer();
        OidcLogoutAuthenticationSuccessHandler logoutSuccessHandler = new OidcLogoutAuthenticationSuccessHandler();
        logoutSuccessHandler.setLogoutHandler(oidcLogoutHandler);
        return http
                .securityMatcher(authorizationServerConfigurer.getEndpointsMatcher())
                .with(authorizationServerConfigurer, authorizationServer -> authorizationServer
                        // our own consent page; it is not an authorization server endpoint, so the default chain serves it
                        .authorizationEndpoint(authorization -> authorization
                                .consentPage(CONSENT_URL)
                                .authenticationProviders(this::restrictClientAccess))
                        .oidc(oidc -> oidc
                                .userInfoEndpoint(userInfo -> userInfo.userInfoMapper(context ->
                                        oidcUserInfoService.loadUserInfo(
                                                context.getAuthorization().getPrincipalName(),
                                                context.getAccessToken().getScopes()
                                        )
                                ))
                                // RP-initiated logout (/connect/logout): also revokes the client's tokens
                                .logoutEndpoint(logout -> logout.logoutResponseHandler(logoutSuccessHandler))
                        )
                )
                .authorizeHttpRequests(authorize -> authorize
                        .anyRequest().authenticated()
                )
                .headers(SecurityHeaders::apply)
                .requestCache(cache -> cache.requestCache(requestCache))
                .securityContext(context -> context.securityContextRepository(securityContextRepository))
                // an expired session (password changed, account blocked) must not authorize client applications
                .sessionManagement(session -> SecurityConfig.trackSessions(session, sessionRegistry))
                // lets /userinfo (and other OIDC endpoints) accept the access token as a Bearer token
                .oauth2ResourceServer(resourceServer -> resourceServer.jwt(Customizer.withDefaults()))
                .addFilterAfter(new SessionDeviceFilter(sessionDeviceRegistry), LogoutFilter.class)
                // after the security context is loaded, before the authorization endpoint filter
                .addFilterAfter(
                        new TermsAcceptanceRequiredFilter(
                                PathPatternRequestMatcher.withDefaults().matcher(authorizationServerSettings.getAuthorizationEndpoint()),
                                userQueryService, requestCache),
                        LogoutFilter.class
                )
                .addFilterAfter(
                        new EmailVerificationRequiredFilter(
                                authorizationServerSettings.getAuthorizationEndpoint(), userQueryService),
                        LogoutFilter.class
                )
                .exceptionHandling(exceptions -> exceptions
                        .defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint(SecurityConfig.LOGIN_PAGE),
                                htmlRequestMatcher()
                        )
                )
                .build();
    }

    /**
     * Disabled clients and clients restricted to a role: see {@link ClientAccessValidator}.
     */
    private void restrictClientAccess(List<AuthenticationProvider> providers) {
        providers.stream()
                .filter(OAuth2AuthorizationCodeRequestAuthenticationProvider.class::isInstance)
                .map(OAuth2AuthorizationCodeRequestAuthenticationProvider.class::cast)
                .forEach(provider -> provider.setAuthenticationValidator(ClientAccessValidator.withDefaultValidators()));
    }

    /**
     * Matches only requests that explicitly accept HTML (browsers). Without ignoring the {@code MediaType.ALL} wildcard, any client sending
     * the default Accept header (curl, HTTP libraries) would be redirected to /login instead of getting 401.
     */
    private static MediaTypeRequestMatcher htmlRequestMatcher() {
        MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
        matcher.setIgnoredMediaTypes(Set.of(MediaType.ALL));
        return matcher;
    }
}

package sekankodev.pl.sekankoauth.security.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AccountStatusUserDetailsChecker;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.authorization.AllRequiredFactorsAuthorizationManager;
import org.springframework.security.authorization.AuthorityAuthorizationManager;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationManagers;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.SessionManagementConfigurer;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.session.SessionRegistryImpl;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.ExceptionTranslationFilter;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.logout.LogoutFilter;
import org.springframework.security.web.context.DelegatingSecurityContextRepository;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.session.HttpSessionEventPublisher;
import org.springframework.security.web.util.matcher.AndRequestMatcher;
import org.springframework.security.web.util.matcher.NegatedRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import sekankodev.pl.sekankoauth.discord.controller.DiscordLoginFailureHandler;
import sekankodev.pl.sekankoauth.discord.controller.DiscordLoginSuccessHandler;
import sekankodev.pl.sekankoauth.discord.service.DiscordOAuth2Service;
import sekankodev.pl.sekankoauth.security.filter.TermsAcceptanceRequiredFilter;
import sekankodev.pl.sekankoauth.security.passkey.config.PasskeyAuthenticationFilterPostProcessor;
import sekankodev.pl.sekankoauth.security.passkey.config.PasskeyAuthenticationProvider;
import sekankodev.pl.sekankoauth.security.passkey.config.PasskeyManagementAuthorizationManager;
import sekankodev.pl.sekankoauth.security.passkey.filter.PasskeyRegistrationGuardFilter;
import sekankodev.pl.sekankoauth.security.passkey.service.PasskeyService;
import sekankodev.pl.sekankoauth.security.ratelimit.LoginAttemptService;
import sekankodev.pl.sekankoauth.security.ratelimit.LoginLockFilter;
import sekankodev.pl.sekankoauth.security.ratelimit.RateLimitProperties;
import sekankodev.pl.sekankoauth.security.ratelimit.RequestRateLimitFilter;
import sekankodev.pl.sekankoauth.security.session.filter.SessionDeviceFilter;
import sekankodev.pl.sekankoauth.security.session.service.SessionDeviceRegistry;
import sekankodev.pl.sekankoauth.user.service.UserQueryService;

import java.time.Duration;
import java.util.List;

/**
 * The default security filter chain (login form, Discord login, Thymeleaf pages) and the beans both chains share.
 * The chain of the OAuth2 Authorization Server endpoints is in {@link AuthorizationServerSecurityConfig}, response
 * headers in {@link SecurityHeaders}, keys and storage in
 * {@link sekankodev.pl.sekankoauth.authserver.config.AuthorizationServerConfig}.
 */
@Configuration
@EnableWebSecurity
@EnableConfigurationProperties(RateLimitProperties.class)
public class SecurityConfig {
    @Value("${sekanko.admin.role}")
    private String adminRole;

    /**
     * How long a confirmed passkey counts for the admin panel and passkey management; then it is asked for again.
     */
    @Value("${sekanko.admin.passkey-factor-validity}")
    private Duration passkeyFactorValidity;

    static final String LOGIN_PAGE = "/login";
    /**
     * Where an administrator without a confirmed passkey is sent (missing {@link FactorGrantedAuthority#WEBAUTHN_AUTHORITY}).
     */
    public static final String PASSKEY_PAGE = "/login/passkey";
    private static final String ADMIN_PAGES = "/admin/**";
    private static final String REGISTER_PAGE = "/register";
    private static final String FORGOT_PASSWORD_PAGE = "/forgot-password";
    private static final String RESET_PASSWORD_PAGE = "/reset-password";
    private static final String USERNAME_PARAMETER = "username";
    private static final String SESSION_EXPIRED_URL = LOGIN_PAGE + "?expired";
    private static final String[] PUBLIC_PATHS = {
            "/", LOGIN_PAGE, REGISTER_PAGE, "/regulamin", "/polityka-prywatnosci", "/verify-email", "/verify-email/result",
            FORGOT_PASSWORD_PAGE, RESET_PASSWORD_PAGE,
            "/css/**", "/js/**", "/favicon.ico", "/error", "/actuator/health"
    };

    @Bean
    @Order(2)
    public SecurityFilterChain defaultSecurityFilterChain(
            HttpSecurity http,
            DiscordOAuth2Service discordOAuth2Service,
            RequestCache requestCache,
            SecurityContextRepository securityContextRepository,
            DiscordLoginSuccessHandler discordLoginSuccessHandler,
            DiscordLoginFailureHandler discordLoginFailureHandler,
            RateLimitProperties rateLimitProperties,
            LoginAttemptService loginAttemptService,
            SessionRegistry sessionRegistry,
            SessionDeviceRegistry sessionDeviceRegistry,
            UserQueryService userQueryService,
            WebAuthnRelyingPartyOperations passkeyRelyingParty,
            PasskeyService passkeyService,
            CsrfTokenRepository csrfTokenRepository
    ) {
        AuthenticationFailureHandler loginFailureHandler = new SimpleUrlAuthenticationFailureHandler(LOGIN_PAGE + "?error");
        return http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(PUBLIC_PATHS).permitAll()
                        .requestMatchers(ADMIN_PAGES).access(adminWithPasskey(adminRole, passkeyFactorValidity))
                        .requestMatchers("/webauthn/register/**", "/account/passkeys/**")
                        .access(new PasskeyManagementAuthorizationManager<>(adminRole, passkeyFactorValidity, passkeyService))
                        .anyRequest().authenticated()
                )
                .csrf(csrf -> csrf.csrfTokenRepository(csrfTokenRepository))
                .exceptionHandling(exceptions -> exceptions.defaultDeniedHandlerForMissingAuthority(
                        new LoginUrlAuthenticationEntryPoint(PASSKEY_PAGE), FactorGrantedAuthority.WEBAUTHN_AUTHORITY))
                .webAuthn(webAuthn -> webAuthn
                        // the relying party (rpId, origin, name) is the bean of PasskeyConfig
                        .disableDefaultRegistrationPage(true)
                        .withObjectPostProcessor(new PasskeyAuthenticationFilterPostProcessor(
                                new PasskeyAuthenticationProvider(passkeyRelyingParty, userQueryService),
                                securityContextRepository, requestCache, csrfTokenRepository))
                )
                // the registration options endpoint of webAuthn() runs before the AuthorizationFilter; a fixed slot
                // right after the ExceptionTranslationFilter is before it whatever the order of registration
                .addFilterAfter(new PasskeyRegistrationGuardFilter(
                                new PasskeyManagementAuthorizationManager<>(adminRole, passkeyFactorValidity, passkeyService)),
                        ExceptionTranslationFilter.class)
                .headers(SecurityHeaders::apply)
                .requestCache(cache -> cache.requestCache(requestCache))
                .securityContext(context -> context.securityContextRepository(securityContextRepository))
                .sessionManagement(session -> trackSessions(session, sessionRegistry))
                .formLogin(form -> form
                        .loginPage(LOGIN_PAGE)
                        .loginProcessingUrl(LOGIN_PAGE)
                        .usernameParameter(USERNAME_PARAMETER)
                        .failureHandler(loginFailureHandler)
                        .permitAll()
                )
                .addFilterAfter(new SessionDeviceFilter(sessionDeviceRegistry), LogoutFilter.class)
                .addFilterAfter(
                        new TermsAcceptanceRequiredFilter(accountPagesRequiringTerms(), userQueryService, requestCache),
                        LogoutFilter.class
                )
                .addFilterBefore(
                        new RequestRateLimitFilter(rateLimitProperties, LOGIN_PAGE, REGISTER_PAGE,
                                List.of(FORGOT_PASSWORD_PAGE, RESET_PASSWORD_PAGE)),
                        UsernamePasswordAuthenticationFilter.class
                )
                .addFilterBefore(
                        new LoginLockFilter(LOGIN_PAGE, USERNAME_PARAMETER, loginAttemptService, loginFailureHandler),
                        UsernamePasswordAuthenticationFilter.class
                )
                .oauth2Login(oauth2 -> oauth2
                        .loginPage(LOGIN_PAGE)
                        .userInfoEndpoint(userInfo -> userInfo.userService(discordOAuth2Service))
                        .successHandler(discordLoginSuccessHandler)
                        .failureHandler(discordLoginFailureHandler)
                        .permitAll()
                )
                .build();
    }

    /**
     * The admin panel needs the role and a passkey confirmed in this session (second factor) within
     * {@code passkeyValidity}; an older confirmation sends the administrator to the passkey page again. The role is
     * checked first, so a user without it gets 403 instead of the passkey page. Normal login, the account page and the
     * OAuth2 endpoints stay single-factor.
     */
    static AuthorizationManager<RequestAuthorizationContext> adminWithPasskey(String adminRole, Duration passkeyValidity) {
        return AuthorizationManagers.allOf(
                AuthorityAuthorizationManager.hasAuthority(adminRole),
                AllRequiredFactorsAuthorizationManager.<RequestAuthorizationContext>builder()
                        .requireFactor(factor -> factor.webauthnAuthority().validDuration(passkeyValidity))
                        .build());
    }

    /**
     * The account pages need the current terms accepted. Downloading the data and deleting the account do not:
     * the rights of access and erasure must not depend on accepting new terms.
     */
    static RequestMatcher accountPagesRequiringTerms() {
        PathPatternRequestMatcher.Builder paths = PathPatternRequestMatcher.withDefaults();
        return new AndRequestMatcher(
                new OrRequestMatcher(paths.matcher("/account"), paths.matcher("/account/**")),
                new NegatedRequestMatcher(new OrRequestMatcher(
                        paths.matcher(HttpMethod.GET, "/account/export"),
                        paths.matcher(HttpMethod.POST, "/account/delete"))));
    }

    /**
     * Registers every login in the {@link SessionRegistry} (no limit on the number of sessions), so the sessions
     * of a user can be expired after a password change, blocking or deletion
     * ({@link sekankodev.pl.sekankoauth.security.session.listener.AccessRevocationListener}). An expired session is logged out
     * on its next request.
     */
    static void trackSessions(SessionManagementConfigurer<HttpSecurity> session, SessionRegistry sessionRegistry) {
        session.sessionConcurrency(concurrency -> concurrency
                .maximumSessions(-1)
                .sessionRegistry(sessionRegistry)
                .expiredUrl(SESSION_EXPIRED_URL));
    }

    /**
     * In memory: sessions are not shared between instances either.
     */
    @Bean
    public SessionRegistry sessionRegistry() {
        return new SessionRegistryImpl();
    }

    /**
     * Tells the {@link SessionRegistry} about ended and renamed sessions (logout, timeout, session fixation protection).
     */
    @Bean
    public HttpSessionEventPublisher httpSessionEventPublisher() {
        return new HttpSessionEventPublisher();
    }

    /**
     * Only the OAuth2 authorization request (sent by a client app, e.g. Hoi4dle) and the pages of the admin panel
     * (asked for before logging in or before confirming the passkey) are worth returning to after login.
     * Any other page visited before logging in (terms, a typo, a 404, ...) must not overwrite them -
     * without a saved request the user lands on the default target ("/").
     */
    @Bean
    public RequestCache requestCache(AuthorizationServerSettings authorizationServerSettings) {
        PathPatternRequestMatcher.Builder paths = PathPatternRequestMatcher.withDefaults();
        HttpSessionRequestCache requestCache = new HttpSessionRequestCache();
        requestCache.setRequestMatcher(new OrRequestMatcher(
                paths.matcher(HttpMethod.GET, authorizationServerSettings.getAuthorizationEndpoint()),
                paths.matcher(HttpMethod.GET, ADMIN_PAGES)));
        return requestCache;
    }

    /**
     * Spring Security's default CSRF token store, as a bean so the passkey step-up can rotate the token
     * ({@link PasskeyAuthenticationFilterPostProcessor}) in the same store the CSRF filter reads.
     */
    @Bean
    public CsrfTokenRepository csrfTokenRepository() {
        return new HttpSessionCsrfTokenRepository();
    }

    /**
     * Same combination Spring Security uses by default, shared by both chains and {@link DiscordLoginSuccessHandler}
     * so the Discord handler saves the context exactly where the filters will look for it.
     */
    @Bean
    public SecurityContextRepository securityContextRepository() {
        return new DelegatingSecurityContextRepository(
                new RequestAttributeSecurityContextRepository(),
                new HttpSessionSecurityContextRepository()
        );
    }

    /**
     * See {@link PasswordPolicy#MAX_BYTES} before changing the algorithm.
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    /**
     * Login form provider. Spring Security checks the account status (disabled, locked, expired) before the password
     * by default, so any password would reveal that a disabled account exists ("account inactive" instead of
     * "bad credentials"). Here the status is checked only after a correct password.
     */
    @Bean
    public DaoAuthenticationProvider loginAuthenticationProvider(
            UserDetailsService userDetailsService,
            PasswordEncoder passwordEncoder
    ) {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder);
        provider.setPreAuthenticationChecks(user -> {
        });
        provider.setPostAuthenticationChecks(new AccountStatusUserDetailsChecker());
        return provider;
    }

    @Bean
    public DefaultOAuth2UserService defaultOAuth2UserService() {
        return new DefaultOAuth2UserService();
    }
}

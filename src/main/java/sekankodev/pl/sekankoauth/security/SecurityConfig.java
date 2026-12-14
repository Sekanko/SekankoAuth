package sekankodev.pl.sekankoauth.security;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AccountStatusUserDetailsChecker;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.server.authorization.oidc.web.authentication.OidcLogoutAuthenticationSuccessHandler;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.logout.LogoutFilter;
import org.springframework.security.web.context.DelegatingSecurityContextRepository;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import sekankodev.pl.sekankoauth.authserver.EmailVerificationRequiredFilter;
import sekankodev.pl.sekankoauth.authserver.OidcLogoutHandler;
import sekankodev.pl.sekankoauth.authserver.OidcUserInfoService;
import sekankodev.pl.sekankoauth.discord.DiscordLoginFailureHandler;
import sekankodev.pl.sekankoauth.discord.DiscordLoginSuccessHandler;
import sekankodev.pl.sekankoauth.discord.DiscordOAuth2Service;
import sekankodev.pl.sekankoauth.security.ratelimit.LoginAttemptService;
import sekankodev.pl.sekankoauth.security.ratelimit.LoginLockFilter;
import sekankodev.pl.sekankoauth.security.ratelimit.RateLimitProperties;
import sekankodev.pl.sekankoauth.security.ratelimit.RequestRateLimitFilter;
import sekankodev.pl.sekankoauth.user.UserQueryService;

import java.util.List;
import java.util.Set;

/**
 * Security filter chains: (1) OAuth2 Authorization Server endpoints, (2) the rest of the application
 * (login form, Discord login, Thymeleaf pages). Authorization server infrastructure (keys, JDBC storage)
 * is in {@link sekankodev.pl.sekankoauth.authserver.AuthorizationServerConfig}.
 */
@Configuration
@EnableWebSecurity
@EnableConfigurationProperties(RateLimitProperties.class)
public class SecurityConfig {
    private static final String LOGIN_PAGE = "/login";
    private static final String REGISTER_PAGE = "/register";
    private static final String FORGOT_PASSWORD_PAGE = "/forgot-password";
    private static final String RESET_PASSWORD_PAGE = "/reset-password";
    private static final String USERNAME_PARAMETER = "username";
    private static final String[] PUBLIC_PATHS = {
            "/", LOGIN_PAGE, REGISTER_PAGE, "/regulamin", "/verify-email", "/verify-email/result",
            FORGOT_PASSWORD_PAGE, RESET_PASSWORD_PAGE,
            "/css/**", "/js/**", "/favicon.ico", "/error"
    };

    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerSecurityFilterChain(
            HttpSecurity http,
            RequestCache requestCache,
            SecurityContextRepository securityContextRepository,
            OidcUserInfoService oidcUserInfoService,
            UserQueryService userQueryService,
            AuthorizationServerSettings authorizationServerSettings,
            OidcLogoutHandler oidcLogoutHandler
    ) {
        OAuth2AuthorizationServerConfigurer authorizationServerConfigurer = new OAuth2AuthorizationServerConfigurer();
        OidcLogoutAuthenticationSuccessHandler logoutSuccessHandler = new OidcLogoutAuthenticationSuccessHandler();
        logoutSuccessHandler.setLogoutHandler(oidcLogoutHandler);
        return http
                .securityMatcher(authorizationServerConfigurer.getEndpointsMatcher())
                .with(authorizationServerConfigurer, authorizationServer -> authorizationServer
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
                .requestCache(cache -> cache.requestCache(requestCache))
                .securityContext(context -> context.securityContextRepository(securityContextRepository))
                // lets /userinfo (and other OIDC endpoints) accept the access token as a Bearer token
                .oauth2ResourceServer(resourceServer -> resourceServer.jwt(Customizer.withDefaults()))
                // after the security context is loaded, before the authorization endpoint filter
                .addFilterAfter(
                        new EmailVerificationRequiredFilter(
                                authorizationServerSettings.getAuthorizationEndpoint(), userQueryService),
                        LogoutFilter.class
                )
                .exceptionHandling(exceptions -> exceptions
                        .defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint(LOGIN_PAGE),
                                htmlRequestMatcher()
                        )
                )
                .build();
    }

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
            LoginAttemptService loginAttemptService
    ) {
        AuthenticationFailureHandler loginFailureHandler = new SimpleUrlAuthenticationFailureHandler(LOGIN_PAGE + "?error");
        return http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(PUBLIC_PATHS).permitAll()
                        .anyRequest().authenticated()
                )
                .requestCache(cache -> cache.requestCache(requestCache))
                .securityContext(context -> context.securityContextRepository(securityContextRepository))
                .formLogin(form -> form
                        .loginPage(LOGIN_PAGE)
                        .loginProcessingUrl(LOGIN_PAGE)
                        .usernameParameter(USERNAME_PARAMETER)
                        .failureHandler(loginFailureHandler)
                        .permitAll()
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
     * Matches only requests that explicitly accept HTML (browsers). Without ignoring the {@code MediaType.ALL} wildcard, any client sending
     * the default Accept header (curl, HTTP libraries) would be redirected to /login instead of getting 401.
     */
    private static MediaTypeRequestMatcher htmlRequestMatcher() {
        MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
        matcher.setIgnoredMediaTypes(Set.of(MediaType.ALL));
        return matcher;
    }

    /**
     * Only the OAuth2 authorization request (sent by a client app, e.g. sekanko-hub) is worth returning to after login.
     * Any other page visited before logging in (terms, a typo, a 404, ...) must not overwrite it -
     * without a saved request the user lands on the default target ("/").
     */
    @Bean
    public RequestCache requestCache(AuthorizationServerSettings authorizationServerSettings) {
        HttpSessionRequestCache requestCache = new HttpSessionRequestCache();
        requestCache.setRequestMatcher(PathPatternRequestMatcher.withDefaults()
                .matcher(HttpMethod.GET, authorizationServerSettings.getAuthorizationEndpoint()));
        return requestCache;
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

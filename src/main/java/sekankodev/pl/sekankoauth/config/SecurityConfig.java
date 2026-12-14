package sekankodev.pl.sekankoauth.config;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.*;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.context.DelegatingSecurityContextRepository;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import com.nimbusds.jose.jwk.RSAKey;
import sekankodev.pl.sekankoauth.service.DiscordOAuth2Service;
import sekankodev.pl.sekankoauth.service.OidcUserInfoService;
import sekankodev.pl.sekankoauth.service.SekankoUserDetailService;

import java.security.KeyStore;
import java.util.Set;

@Slf4j
@Configuration
@EnableWebSecurity
public class SecurityConfig  {
    @Value("${jwt.keystore.file}")
    private String keyStoreFile;

    @Value("${jwt.keystore.password}")
    private String keyStorePassword;

    @Value("${jwt.key.alias}")
    private String keyAlias;

    @Value("${jwt.key.password}")
    private String keyPassword;

    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerSecurityFilterChain(
            HttpSecurity http,
            RequestCache requestCache,
            SecurityContextRepository securityContextRepository,
            OidcUserInfoService oidcUserInfoService
    ) {
       OAuth2AuthorizationServerConfigurer authorizationServerConfigurer = new OAuth2AuthorizationServerConfigurer();
       return http
               .securityMatcher(authorizationServerConfigurer.getEndpointsMatcher())
               .with(authorizationServerConfigurer, (authorizationServer) ->
                       authorizationServer.oidc(oidc -> oidc
                               .userInfoEndpoint(userInfo -> userInfo.userInfoMapper(context ->
                                       oidcUserInfoService.loadUserInfo(
                                               context.getAuthorization().getPrincipalName(),
                                               context.getAccessToken().getScopes()
                                       )
                               ))
                       )
               )
               .authorizeHttpRequests((authorize -> authorize
                       .anyRequest().authenticated()
               ))
               .requestCache(cache -> cache.requestCache(requestCache))
               .securityContext(context -> context.securityContextRepository(securityContextRepository))
               // lets /userinfo (and other OIDC endpoints) accept the access token as a Bearer token
               .oauth2ResourceServer(resourceServer -> resourceServer.jwt(Customizer.withDefaults()))
               .exceptionHandling((exceptions) ->
                       exceptions.defaultAuthenticationEntryPointFor(
                               new LoginUrlAuthenticationEntryPoint("/login"),
                               htmlRequestMatcher()
                       )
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

    @Bean
    @Order(2)
    public SecurityFilterChain defaultSecurityFilterChain(
            HttpSecurity http,
            DiscordOAuth2Service discordOAuth2Service,
            RequestCache requestCache,
            SecurityContextRepository securityContextRepository,
            DiscordLoginSuccessHandler discordLoginSuccessHandler
    ) {
        return http
                .authorizeHttpRequests((authorize) -> authorize
                        .requestMatchers("/", "/login", "/register", "/regulamin", "/css/**", "/js/**", "/favicon.ico", "/error").permitAll()
                        .anyRequest().authenticated()
                )
                .requestCache(cache -> cache.requestCache(requestCache))
                .securityContext(context -> context.securityContextRepository(securityContextRepository))
                .formLogin(form -> form
                        .loginPage("/login")
                        .loginProcessingUrl("/login")
                        .permitAll()
                )
                .oauth2Login(oauth2 -> oauth2
                        .loginPage("/login")
                        .userInfoEndpoint(userInfo -> userInfo.userService(discordOAuth2Service))
                        .successHandler(discordLoginSuccessHandler)
                        .permitAll()
                )
                .build();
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

    @Bean
    public RegisteredClientRepository registeredClientRepository(JdbcTemplate jdbcTemplate) {
        return new JdbcRegisteredClientRepository(jdbcTemplate);
    }

    @Bean
    public OAuth2AuthorizationService authorizationService(JdbcTemplate jdbcTemplate, RegisteredClientRepository registeredClientRepository) {
        return new JdbcOAuth2AuthorizationService(jdbcTemplate, registeredClientRepository);
    }

    @Bean
    public OAuth2AuthorizationConsentService authorizationConsentService(JdbcTemplate jdbcTemplate, RegisteredClientRepository registeredClientRepository) {
        return new JdbcOAuth2AuthorizationConsentService(jdbcTemplate, registeredClientRepository);
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

   @Bean
    public JWKSource<SecurityContext> jwkSource() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        ClassPathResource resource = new ClassPathResource(keyStoreFile);

        keyStore.load(resource.getInputStream(), keyStorePassword.toCharArray());

        RSAKey rsaKey = RSAKey.load(
                keyStore,
                keyAlias,
                keyPassword.toCharArray()
        );

        return new ImmutableJWKSet<>(new JWKSet(rsaKey));
    }

    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
    }

    @Bean
    public DiscordLoginSuccessHandler discordLoginSuccessHandler(
            RequestCache requestCache,
            SecurityContextRepository securityContextRepository
    ) {
        return new DiscordLoginSuccessHandler(requestCache, securityContextRepository);
    }

    /**
     * The principal stored in the authorization is a plain User (allowlist of the JDBC authorization service),
     * so the user id and roles are loaded from the database by login.
     * {@code sub} is the user UUID in the access token and the ID token (and in /userinfo, see
     * {@link OidcUserInfoService}) - unlike the login, the id never changes.
     */
    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> jwtCustomizer(SekankoUserDetailService userDetailsService) {
        return context -> {
            boolean accessToken = OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
            boolean idToken = OidcParameterNames.ID_TOKEN.equals(context.getTokenType().getValue());
            if (!accessToken && !idToken) {
                return;
            }

            String login = resolveLogin(context.getPrincipal().getPrincipal());
            if (login == null) {
                return;
            }

            userDetailsService.findTokenClaims(login).ifPresentOrElse(
                    user -> context.getClaims().claims(claims -> {
                        claims.put("sub", user.id().toString());
                        if (accessToken) {
                            claims.put("login", user.login());
                            claims.put("roles", user.roles());
                        }
                    }),
                    () -> log.warn("User '{}' not found while issuing {} for client '{}'; "
                                    + "token issued without custom claims (sub = login, no roles)",
                            login, context.getTokenType().getValue(), context.getRegisteredClient().getClientId())
            );
        };
    }

    private static String resolveLogin(Object principal) {
        if (principal instanceof UserDetails userDetails) {
            return userDetails.getUsername();
        }
        if (principal instanceof String login) {
            return login;
        }
        return null;
    }

    @Bean
    public DefaultOAuth2UserService defaultOAuth2UserService() {
        return new DefaultOAuth2UserService();
    }
}

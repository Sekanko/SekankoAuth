package sekankodev.pl.sekankoauth.config;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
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
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.server.authorization.*;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import com.nimbusds.jose.jwk.RSAKey;
import sekankodev.pl.sekankoauth.records.SekankoUserDetails;
import sekankodev.pl.sekankoauth.service.DiscordOAuth2Service;
import sekankodev.pl.sekankoauth.service.SekankoUserDetailService;

import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.util.Set;
import java.util.stream.Collectors;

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
    public SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http, RequestCache requestCache){
       OAuth2AuthorizationServerConfigurer authorizationServerConfigurer = new OAuth2AuthorizationServerConfigurer();
       return http
               .securityMatcher(authorizationServerConfigurer.getEndpointsMatcher())
               .with(authorizationServerConfigurer, (authorizationServer) ->
                       authorizationServer.oidc(Customizer.withDefaults())
               )
               .authorizeHttpRequests((authorize -> authorize
                       .anyRequest().authenticated()
               ))
               .requestCache(cache -> cache.requestCache(requestCache))
               .exceptionHandling((exceptions) ->
                       exceptions.defaultAuthenticationEntryPointFor(
                               new LoginUrlAuthenticationEntryPoint("/login"),
                               new MediaTypeRequestMatcher(MediaType.TEXT_HTML)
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
            DiscordLoginSuccessHandler discordLoginSuccessHandler
    ) {
        return http
                .csrf(csrf -> csrf.ignoringRequestMatchers("/api/auth/**"))
                .authorizeHttpRequests((authorize) -> authorize
                        .requestMatchers("/", "/login", "/register", "/regulamin", "/css/**", "/js/**", "/favicon.ico", "/error").permitAll()
                        .requestMatchers("/api/auth/**").permitAll()
                        .anyRequest().authenticated()
                )
                .requestCache(cache -> cache.requestCache(requestCache))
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
    public DiscordLoginSuccessHandler discordLoginSuccessHandler() {
        return new DiscordLoginSuccessHandler();
    }

    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> jwtCustomizer(SekankoUserDetailService userDetailsService) {
        return context -> {
            if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
                return;
            }

            SekankoUserDetails userDetails = resolveUserDetails(context.getPrincipal().getPrincipal(), userDetailsService);
            if (userDetails == null) {
                return;
            }

            context.getClaims().claims(claims -> {
                claims.put("sub", userDetails.getId());
                claims.put("login", userDetails.getUsername());
                Set<String> roles = userDetails.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .collect(Collectors.toSet());
                claims.put("roles", roles);
            });
        };
    }

    private static SekankoUserDetails resolveUserDetails(Object principal, SekankoUserDetailService userDetailsService) {
        if (principal instanceof SekankoUserDetails userDetails) {
            return userDetails;
        }
        if (principal instanceof UserDetails userDetails) {
            try {
                UserDetails loaded = userDetailsService.loadUserByUsername(userDetails.getUsername());
                return loaded instanceof SekankoUserDetails sekankoUser ? sekankoUser : null;
            } catch (UsernameNotFoundException ignored) {
                return null;
            }
        }
        if (principal instanceof String username) {
            try {
                UserDetails loaded = userDetailsService.loadUserByUsername(username);
                return loaded instanceof SekankoUserDetails sekankoUser ? sekankoUser : null;
            } catch (UsernameNotFoundException ignored) {
                return null;
            }
        }
        return null;
    }

    @Bean
    public DefaultOAuth2UserService defaultOAuth2UserService() {
        return new DefaultOAuth2UserService();
    }
}

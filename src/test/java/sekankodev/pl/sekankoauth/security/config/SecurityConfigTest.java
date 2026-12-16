package sekankodev.pl.sekankoauth.security.config;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.authorization.FactorAuthorizationDecision;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.arguments;

/**
 * The beans of {@link SecurityConfig}. The filter chains themselves need a running context (HttpSecurity),
 * so they are not covered here.
 */
class SecurityConfigTest {
    private final SecurityConfig config = new SecurityConfig();

    @Nested
    class RequestCacheBean {
        private final RequestCache requestCache = config.requestCache(AuthorizationServerSettings.builder().build());
        private final MockHttpServletResponse response = new MockHttpServletResponse();

        private MockHttpServletRequest request(String method, String path) {
            MockHttpServletRequest request = new MockHttpServletRequest(method, path);
            request.setSession(new MockHttpSession());
            return request;
        }

        @Test
        void savesAuthorizationRequestOfClientApp() {
            MockHttpServletRequest authorize = request("GET", "/oauth2/authorize");
            authorize.setQueryString("client_id=sekanko-hub&response_type=code");

            requestCache.saveRequest(authorize, response);

            assertThat(requestCache.getRequest(authorize, response))
                    .isNotNull()
                    .satisfies(saved -> assertThat(saved.getRedirectUrl()).contains("/oauth2/authorize?client_id=sekanko-hub"));
        }

        static Stream<Arguments> notWorthReturningTo() {
            return Stream.of(
                    arguments("GET", "/regulamin"),
                    arguments("GET", "/account"),
                    arguments("GET", "/does-not-exist"),
                    arguments("GET", "/oauth2/authorize/extra"),
                    arguments("POST", "/oauth2/authorize"),
                    arguments("GET", "/oauth2/token")
            );
        }

        @ParameterizedTest(name = "{0} {1}")
        @MethodSource("notWorthReturningTo")
        void ignoresOtherRequests(String method, String path) {
            MockHttpServletRequest request = request(method, path);

            requestCache.saveRequest(request, response);

            assertThat(requestCache.getRequest(request, response)).isNull();
        }

        @Test
        void savesAdminPage() {
            // asked for before logging in or before confirming the passkey
            MockHttpServletRequest adminPage = request("GET", "/admin/users");

            requestCache.saveRequest(adminPage, response);

            assertThat(requestCache.getRequest(adminPage, response))
                    .isNotNull()
                    .satisfies(saved -> assertThat(saved.getRedirectUrl()).contains("/admin/users"));
        }

        @Test
        void ignoresPostToAdminPage() {
            MockHttpServletRequest block = request("POST", "/admin/users/1/block");

            requestCache.saveRequest(block, response);

            assertThat(requestCache.getRequest(block, response)).isNull();
        }

        @Test
        void followsCustomAuthorizationEndpoint() {
            RequestCache custom = config.requestCache(
                    AuthorizationServerSettings.builder().authorizationEndpoint("/auth/authorize").build());
            MockHttpServletRequest authorize = request("GET", "/auth/authorize");
            MockHttpServletRequest defaultPath = request("GET", "/oauth2/authorize");

            custom.saveRequest(authorize, response);
            custom.saveRequest(defaultPath, response);

            assertThat(custom.getRequest(authorize, response)).isNotNull();
            assertThat(custom.getRequest(defaultPath, response)).isNull();
        }
    }

    @Nested
    class SecurityContextRepositoryBean {
        private final SecurityContextRepository repository = config.securityContextRepository();
        private final Authentication authentication =
                UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of());

        @Test
        void savesContextInRequestAndSession() {
            MockHttpServletRequest request = new MockHttpServletRequest();
            SecurityContext context = new SecurityContextImpl(authentication);

            repository.saveContext(context, request, new MockHttpServletResponse());

            assertThat(repository.containsContext(request)).isTrue();
            assertThat(request.getSession(false)).isNotNull();
            assertThat(request.getSession(false)
                    .getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY)).isSameAs(context);
        }

        @Test
        void nextRequestOfSameSessionSeesTheContext() {
            MockHttpServletRequest first = new MockHttpServletRequest();
            repository.saveContext(new SecurityContextImpl(authentication), first, new MockHttpServletResponse());
            MockHttpServletRequest next = new MockHttpServletRequest();
            next.setSession(first.getSession(false));

            assertThat(repository.loadDeferredContext(next).get().getAuthentication()).isSameAs(authentication);
        }

        @Test
        void newSessionHasNoContext() {
            MockHttpServletRequest request = new MockHttpServletRequest();

            assertThat(repository.containsContext(request)).isFalse();
            assertThat(repository.loadDeferredContext(request).get().getAuthentication()).isNull();
        }
    }

    @Nested
    class PasswordEncoderBean {
        private final PasswordEncoder encoder = config.passwordEncoder();

        @Test
        void usesBcrypt() {
            assertThat(encoder).isInstanceOf(BCryptPasswordEncoder.class);
            assertThat(encoder.encode("secret123")).startsWith("$2a$10$");
        }

        @Test
        void matchesOnlyTheSamePassword() {
            String hash = encoder.encode("secret123");

            assertThat(encoder.matches("secret123", hash)).isTrue();
            assertThat(encoder.matches("Secret123", hash)).isFalse();
            assertThat(encoder.matches("secret123 ", hash)).isFalse();
        }

        @Test
        void saltsEveryHash() {
            assertThat(encoder.encode("secret123")).isNotEqualTo(encoder.encode("secret123"));
        }

        @Test
        void acceptsPasswordsUpToPolicyLimit() {
            assertThatNoException().isThrownBy(() -> encoder.encode("a".repeat(PasswordPolicy.MAX_BYTES)));
            assertThatNoException().isThrownBy(() -> encoder.encode("ż".repeat(PasswordPolicy.MAX_BYTES / 2)));
        }

        @Test
        void rejectsPasswordsOverPolicyLimit() {
            // if this fails after changing the encoder, update PasswordPolicy.MAX_BYTES and @MaxBytes on the form
            assertThatIllegalArgumentException().isThrownBy(() -> encoder.encode("a".repeat(PasswordPolicy.MAX_BYTES + 1)));
            assertThatIllegalArgumentException().isThrownBy(() -> encoder.encode("ż".repeat(PasswordPolicy.MAX_BYTES / 2 + 1)));
        }

        @Test
        void doesNotMatchAgainstMissingHash() {
            assertThat(encoder.matches("secret123", null)).isFalse();
            assertThat(encoder.matches("secret123", "")).isFalse();
        }
    }

    @Nested
    class LoginAuthenticationProvider {
        private static final BCryptPasswordEncoder FAST_ENCODER = new BCryptPasswordEncoder(4);
        private static final String HASH = FAST_ENCODER.encode("secret123");

        private Authentication login(UnaryOperator<User.UserBuilder> account, String rawPassword) {
            UserDetails user = account.apply(User.withUsername("johnny").password(HASH).authorities("ROLE_USER")).build();
            DaoAuthenticationProvider provider = config.loginAuthenticationProvider(
                    login -> {
                        if (!login.equals("johnny")) {
                            throw new UsernameNotFoundException(login);
                        }
                        return user;
                    },
                    FAST_ENCODER);
            return provider.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("johnny", rawPassword));
        }

        @Test
        void activeAccountWithCorrectPasswordLogsIn() {
            Authentication result = login(UnaryOperator.identity(), "secret123");

            assertThat(result.isAuthenticated()).isTrue();
            assertThat(result.getName()).isEqualTo("johnny");
        }

        @Test
        void activeAccountWithWrongPasswordIsRejected() {
            assertThatThrownBy(() -> login(UnaryOperator.identity(), "wrong")).isInstanceOf(BadCredentialsException.class);
        }

        @Test
        void unknownLoginLooksLikeWrongPassword() {
            DaoAuthenticationProvider provider = config.loginAuthenticationProvider(
                    login -> {
                        throw new UsernameNotFoundException(login);
                    },
                    FAST_ENCODER);

            assertThatThrownBy(() -> provider.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("ghost", "secret123")))
                    .isInstanceOf(BadCredentialsException.class);
        }

        static Stream<Arguments> inactiveAccounts() {
            return Stream.of(
                    arguments("disabled", (UnaryOperator<User.UserBuilder>) b -> b.disabled(true), DisabledException.class),
                    arguments("locked", (UnaryOperator<User.UserBuilder>) b -> b.accountLocked(true), LockedException.class),
                    arguments("credentials expired", (UnaryOperator<User.UserBuilder>) b -> b.credentialsExpired(true),
                            CredentialsExpiredException.class)
            );
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("inactiveAccounts")
        void inactiveAccountWithCorrectPasswordGetsStatusError(String description, UnaryOperator<User.UserBuilder> account,
                                                               Class<? extends Exception> expected) {
            assertThatThrownBy(() -> login(account, "secret123")).isInstanceOf(expected);
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("inactiveAccounts")
        void inactiveAccountWithWrongPasswordLooksLikeWrongPassword(String description, UnaryOperator<User.UserBuilder> account,
                                                                    Class<? extends Exception> ignored) {
            // the status must not be revealed to someone who does not know the password
            assertThatThrownBy(() -> login(account, "wrong")).isInstanceOf(BadCredentialsException.class);
        }

        @Test
        void usesGivenPasswordEncoder() {
            DaoAuthenticationProvider provider = config.loginAuthenticationProvider(
                    login -> User.withUsername("johnny").password("{noop}plain").authorities("ROLE_USER").build(),
                    FAST_ENCODER);

            // a hash from another encoder does not match
            assertThatThrownBy(() -> provider.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("johnny", "plain")))
                    .isInstanceOf(BadCredentialsException.class);
        }
    }

    @Nested
    class DefaultOAuth2UserServiceBean {

        @Test
        void createsNewInstance() {
            assertThat(config.defaultOAuth2UserService()).isNotNull().isNotSameAs(config.defaultOAuth2UserService());
        }
    }

    @Nested
    class CsrfTokenRepositoryBean {

        @Test
        void keepsTheTokenInTheSessionLikeSpringsDefault() {
            assertThat(config.csrfTokenRepository()).isInstanceOf(HttpSessionCsrfTokenRepository.class);
        }
    }

    @Nested
    class AdminWithPasskey {

        private static final Duration VALIDITY = Duration.ofHours(2);

        /**
         * FACTOR_* authorities as Spring creates them at login: with the time of the login.
         */
        private AuthorizationResult authorize(String... authorities) {
            return authorize(Arrays.stream(authorities)
                    .<GrantedAuthority>map(authority -> authority.startsWith("FACTOR_")
                            ? FactorGrantedAuthority.fromAuthority(authority) : new SimpleGrantedAuthority(authority))
                    .toList());
        }

        private AuthorizationResult authorize(List<GrantedAuthority> authorities) {
            Authentication authentication = UsernamePasswordAuthenticationToken.authenticated("johnny", null, authorities);
            return SecurityConfig.adminWithPasskey("ROLE_ADMIN", VALIDITY).authorize(() -> authentication, null);
        }

        @Test
        void asksForPasskeyAgainAfterTheValidity() {
            AuthorizationResult result = authorize(List.of(new SimpleGrantedAuthority("ROLE_ADMIN"),
                    FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.WEBAUTHN_AUTHORITY)
                            .issuedAt(Instant.now().minus(VALIDITY).minusSeconds(1)).build()));

            assertThat(result.isGranted()).isFalse();
            assertThat(result).isInstanceOfSatisfying(FactorAuthorizationDecision.class, decision ->
                    assertThat(decision.getFactorErrors()).singleElement().satisfies(error -> assertThat(error.isExpired()).isTrue()));
        }

        @Test
        void grantsAdministratorWithConfirmedPasskey() {
            assertThat(authorize("ROLE_ADMIN", FactorGrantedAuthority.PASSWORD_AUTHORITY,
                    FactorGrantedAuthority.WEBAUTHN_AUTHORITY).isGranted()).isTrue();
        }

        @Test
        void asksAdministratorForPasskeyAfterPasswordOrDiscordLogin() {
            AuthorizationResult password = authorize("ROLE_ADMIN", FactorGrantedAuthority.PASSWORD_AUTHORITY);
            AuthorizationResult discord = authorize("ROLE_ADMIN", FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY);

            assertThat(List.of(password, discord)).allSatisfy(result -> {
                assertThat(result.isGranted()).isFalse();
                assertThat(result).isInstanceOfSatisfying(FactorAuthorizationDecision.class, decision ->
                        assertThat(decision.getFactorErrors())
                                .extracting(error -> error.getRequiredFactor().getAuthority())
                                .containsExactly(FactorGrantedAuthority.WEBAUTHN_AUTHORITY));
            });
        }

        @Test
        void deniesNonAdministratorWithoutAskingForPasskey() {
            AuthorizationResult result = authorize("ROLE_USER", FactorGrantedAuthority.PASSWORD_AUTHORITY);

            assertThat(result.isGranted()).isFalse();
            assertThat(result).isNotInstanceOf(FactorAuthorizationDecision.class);
        }

        @Test
        void passkeyAloneIsNotEnough() {
            assertThat(authorize("ROLE_USER", FactorGrantedAuthority.WEBAUTHN_AUTHORITY).isGranted()).isFalse();
        }
    }

    @Nested
    class AccountPagesRequiringTerms {
        private final RequestMatcher matcher = SecurityConfig.accountPagesRequiringTerms();

        static Stream<Arguments> requests() {
            return Stream.of(
                    arguments("GET", "/account", true),
                    arguments("POST", "/account/password", true),
                    arguments("POST", "/account/email", true),
                    arguments("POST", "/account/discord/link", true),
                    arguments("GET", "/account/export", false),
                    arguments("POST", "/account/delete", false),
                    arguments("POST", "/logout", false),
                    arguments("GET", "/terms/accept", false),
                    arguments("GET", "/regulamin", false),
                    arguments("GET", "/admin/users", false)
            );
        }

        @ParameterizedTest(name = "{0} {1} -> {2}")
        @MethodSource("requests")
        void matchesAccountPagesExceptExportAndDelete(String method, String path, boolean expected) {
            assertThat(matcher.matches(new MockHttpServletRequest(method, path))).isEqualTo(expected);
        }
    }
}

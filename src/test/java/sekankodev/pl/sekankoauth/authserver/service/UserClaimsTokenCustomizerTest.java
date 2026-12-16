package sekankodev.pl.sekankoauth.authserver.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import sekankodev.pl.sekankoauth.authserver.client.SekankoClientSettings;
import sekankodev.pl.sekankoauth.authserver.config.JwkProperties;
import sekankodev.pl.sekankoauth.user.dto.UserTokenClaims;
import sekankodev.pl.sekankoauth.user.service.UserQueryService;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.InstanceOfAssertFactories.collection;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserClaimsTokenCustomizerTest {
    private static final UUID USER_ID = UUID.fromString("88888888-8888-8888-8888-888888888888");
    private static final OAuth2TokenType ID_TOKEN = new OAuth2TokenType(OidcParameterNames.ID_TOKEN);
    private static final RegisteredClient CLIENT = RegisteredClient.withId("client-1")
            .clientId("sekanko-hub")
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("http://127.0.0.1:3000/callback")
            .build();

    private static final JwkProperties SIGNING_KEYS =
            new JwkProperties(null, "store", List.of(new JwkProperties.Key("key-2", "p"), new JwkProperties.Key("key-1", "p")));

    @Mock
    private UserQueryService userQueryService;

    private UserClaimsTokenCustomizer customizer;

    @BeforeEach
    void setUp() {
        customizer = new UserClaimsTokenCustomizer(userQueryService, SIGNING_KEYS);
    }

    private static Authentication userPrincipal(String login) {
        User user = new User(login, "", List.of());
        return UsernamePasswordAuthenticationToken.authenticated(user, null, user.getAuthorities());
    }

    /**
     * Mirrors what the authorization server prepares before calling the customizer: {@code sub} = principal name.
     */
    private static JwtEncodingContext context(OAuth2TokenType tokenType, Authentication principal) {
        JwtClaimsSet.Builder claims = JwtClaimsSet.builder()
                .issuer("http://localhost:8080")
                .subject(principal.getName());
        return JwtEncodingContext.with(JwsHeader.with(SignatureAlgorithm.RS256), claims)
                .registeredClient(CLIENT)
                .principal(principal)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .tokenType(tokenType)
                .build();
    }

    private static Map<String, Object> claimsAfter(UserClaimsTokenCustomizer customizer, JwtEncodingContext context) {
        customizer.customize(context);
        return context.getClaims().build().getClaims();
    }

    private void stubUser(String login) {
        stubUser(login, true);
    }

    private void stubUser(String login, boolean enabled) {
        when(userQueryService.findTokenClaims(login))
                .thenReturn(Optional.of(new UserTokenClaims(USER_ID, login, Set.of("ROLE_USER", "ROLE_ADMIN"), enabled, false)));
    }

    @Test
    void accessTokenGetsUserIdLoginAndRoles() {
        stubUser("johnny");

        Map<String, Object> claims = claimsAfter(customizer, context(OAuth2TokenType.ACCESS_TOKEN, userPrincipal("johnny")));

        assertThat(claims)
                .containsEntry("sub", USER_ID.toString())
                .containsEntry("login", "johnny")
                // claims set before the customizer are kept (iss is stored as a URL, hence only the key)
                .containsKey("iss");
        assertThat(claims.get("roles")).asInstanceOf(collection(String.class))
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
    }

    @Test
    void idTokenGetsOnlyUserIdAsSubject() {
        stubUser("johnny");

        Map<String, Object> claims = claimsAfter(customizer, context(ID_TOKEN, userPrincipal("johnny")));

        assertThat(claims)
                .containsEntry("sub", USER_ID.toString())
                .doesNotContainKeys("login", "roles");
    }

    @Test
    void refreshTokenIsNotCustomized() {
        Map<String, Object> claims = claimsAfter(customizer, context(OAuth2TokenType.REFRESH_TOKEN, userPrincipal("johnny")));

        assertThat(claims).containsEntry("sub", "johnny").doesNotContainKeys("login", "roles");
        verifyNoInteractions(userQueryService);
    }

    @Test
    void acceptsLoginAsStringPrincipal() {
        stubUser("johnny");
        Authentication stringPrincipal = new TestingAuthenticationToken("johnny", null);

        Map<String, Object> claims = claimsAfter(customizer, context(OAuth2TokenType.ACCESS_TOKEN, stringPrincipal));

        assertThat(claims).containsEntry("sub", USER_ID.toString()).containsEntry("login", "johnny");
    }

    @Test
    void refusesTokenWhenLoginCannotBeResolvedFromPrincipal() {
        // e.g. a Discord OAuth2User that was not swapped by DiscordLoginSuccessHandler
        DefaultOAuth2User oauthUser = new DefaultOAuth2User(List.of(), Map.of("id", "123456"), "id");
        Authentication oauthPrincipal = new TestingAuthenticationToken(oauthUser, null);

        assertThatThrownBy(() -> customizer.customize(context(OAuth2TokenType.ACCESS_TOKEN, oauthPrincipal)))
                .isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                        ex -> assertThat(ex.getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_GRANT));
        verifyNoInteractions(userQueryService);
    }

    @Test
    void refusesTokenForNullPrincipal() {
        Authentication nullPrincipal = new TestingAuthenticationToken(null, null);
        JwtEncodingContext context = JwtEncodingContext
                .with(JwsHeader.with(SignatureAlgorithm.RS256), JwtClaimsSet.builder().subject("anonymous"))
                .registeredClient(CLIENT)
                .principal(nullPrincipal)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .build();

        assertThatThrownBy(() -> customizer.customize(context))
                .isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                        ex -> assertThat(ex.getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_GRANT));
        verifyNoInteractions(userQueryService);
    }

    @ParameterizedTest
    @MethodSource("customizedTokenTypes")
    void refusesTokenForDeletedUser(OAuth2TokenType tokenType) {
        when(userQueryService.findTokenClaims("ghost")).thenReturn(Optional.empty());
        JwtEncodingContext context = context(tokenType, userPrincipal("ghost"));

        assertThatThrownBy(() -> customizer.customize(context))
                .isInstanceOfSatisfying(OAuth2AuthenticationException.class, ex -> {
                    assertThat(ex.getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_GRANT);
                    assertThat(ex.getError().getDescription()).isEqualTo("User not found");
                });
        assertThat(context.getClaims().build().getClaims()).doesNotContainKeys("login", "roles");
    }

    /**
     * Covers both grants that reach the customizer with an existing authorization: the code exchange
     * (e.g. a session created before the account was disabled) and refresh_token.
     */
    @ParameterizedTest
    @MethodSource("customizedTokenTypes")
    void refusesTokenForDisabledUser(OAuth2TokenType tokenType) {
        stubUser("johnny", false);
        JwtEncodingContext context = context(tokenType, userPrincipal("johnny"));

        assertThatThrownBy(() -> customizer.customize(context))
                .isInstanceOfSatisfying(OAuth2AuthenticationException.class, ex -> {
                    assertThat(ex.getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_GRANT);
                    assertThat(ex.getError().getDescription()).isEqualTo("Account is disabled");
                });
        // nothing from the user record ends up in the claims
        assertThat(context.getClaims().build().getClaims())
                .containsEntry("sub", "johnny")
                .doesNotContainKeys("login", "roles");
    }

    private static Stream<OAuth2TokenType> customizedTokenTypes() {
        return Stream.of(OAuth2TokenType.ACCESS_TOKEN, ID_TOKEN);
    }

    @Test
    void refreshTokenGrantIsCustomized() {
        stubUser("johnny");
        JwtEncodingContext context = JwtEncodingContext
                .with(JwsHeader.with(SignatureAlgorithm.RS256), JwtClaimsSet.builder().subject("johnny"))
                .registeredClient(CLIENT)
                .principal(userPrincipal("johnny"))
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .build();

        assertThat(claimsAfter(customizer, context)).containsEntry("sub", USER_ID.toString());
    }

    /**
     * The principal of client_credentials is the client, so a user whose login equals the client_id
     * must not lend its id and roles to the token.
     */
    @Test
    void clientCredentialsGrantIsNotCustomized() {
        JwtEncodingContext context = JwtEncodingContext
                .with(JwsHeader.with(SignatureAlgorithm.RS256), JwtClaimsSet.builder().subject("sekanko-hub"))
                .registeredClient(CLIENT)
                .principal(userPrincipal("sekanko-hub"))
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .build();

        assertThat(claimsAfter(customizer, context)).containsEntry("sub", "sekanko-hub").doesNotContainKeys("login", "roles");
        verifyNoInteractions(userQueryService);
    }

    @Test
    void customTokenTypeIsNotCustomized() {
        Map<String, Object> claims = claimsAfter(customizer, context(new OAuth2TokenType("custom"), userPrincipal("johnny")));

        assertThat(claims).doesNotContainKeys("login", "roles");
        verifyNoInteractions(userQueryService);
    }

    private static RegisteredClient clientWith(ClientSettings settings) {
        return RegisteredClient.from(CLIENT).clientSettings(settings).build();
    }

    private static JwtEncodingContext contextFor(RegisteredClient client, AuthorizationGrantType grant, Set<String> scopes) {
        return JwtEncodingContext
                .with(JwsHeader.with(SignatureAlgorithm.RS256), JwtClaimsSet.builder().subject("johnny"))
                .registeredClient(client)
                .principal(userPrincipal("johnny"))
                .authorizationGrantType(grant)
                .authorizedScopes(scopes)
                .tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .build();
    }

    @Test
    void everyTokenIsSignedWithTheFirstConfiguredKey() {
        JwtEncodingContext userToken = context(OAuth2TokenType.REFRESH_TOKEN, userPrincipal("johnny"));
        JwtEncodingContext clientToken = contextFor(CLIENT, AuthorizationGrantType.CLIENT_CREDENTIALS, Set.of());

        customizer.customize(userToken);
        customizer.customize(clientToken);

        assertThat(userToken.getJwsHeader().build().getKeyId()).isEqualTo("key-2");
        assertThat(clientToken.getJwsHeader().build().getKeyId()).isEqualTo("key-2");
    }

    @Test
    void accessTokenAudienceIsClientAndResourcesOfCustomScopes() {
        stubUser("johnny");
        JwtEncodingContext context = contextFor(CLIENT, AuthorizationGrantType.AUTHORIZATION_CODE,
                Set.of("openid", "hub.read"));

        assertThat(claimsAfter(customizer, context).get("aud")).asInstanceOf(collection(String.class))
                .containsExactly("sekanko-hub", "hub");
    }

    @ParameterizedTest
    @MethodSource("userGrants")
    void refusesTokenForDisabledClient(AuthorizationGrantType grant) {
        RegisteredClient disabled = clientWith(SekankoClientSettings.newClient().setting(SekankoClientSettings.DISABLED, true).build());
        JwtEncodingContext context = contextFor(disabled, grant, Set.of("openid"));

        assertThatThrownBy(() -> customizer.customize(context))
                .isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                        ex -> assertThat(ex.getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT));
        verifyNoInteractions(userQueryService);
    }

    private static Stream<AuthorizationGrantType> grantsOfAUser() {
        return Stream.of(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN);
    }

    private static Stream<AuthorizationGrantType> userGrants() {
        return Stream.concat(grantsOfAUser(), Stream.of(AuthorizationGrantType.CLIENT_CREDENTIALS));
    }

    @ParameterizedTest
    @MethodSource("grantsOfAUser")
    void refusesTokenForUserWithoutRequiredRoleOnRefreshToo(AuthorizationGrantType grant) {
        stubUser("johnny");
        RegisteredClient restricted = clientWith(SekankoClientSettings.newClient()
                .setting(SekankoClientSettings.REQUIRED_ROLE, "ROLE_BETA").build());
        JwtEncodingContext context = contextFor(restricted, grant, Set.of("openid"));

        assertThatThrownBy(() -> customizer.customize(context))
                .isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                        ex -> assertThat(ex.getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_GRANT));
    }

    @Test
    void issuesTokenForUserWithRequiredRole() {
        stubUser("johnny");
        RegisteredClient restricted = clientWith(SekankoClientSettings.newClient()
                .setting(SekankoClientSettings.REQUIRED_ROLE, "ROLE_ADMIN").build());

        Map<String, Object> claims = claimsAfter(customizer,
                contextFor(restricted, AuthorizationGrantType.AUTHORIZATION_CODE, Set.of("openid")));

        assertThat(claims).containsEntry("sub", USER_ID.toString());
    }
}

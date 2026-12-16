package sekankodev.pl.sekankoauth.discord.controller;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import sekankodev.pl.sekankoauth.discord.model.DiscordErrorCodes;
import sekankodev.pl.sekankoauth.discord.service.DiscordOAuth2Service;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class DiscordLoginSuccessHandlerTest {
    private static final String LOCAL_LOGIN = "discord_123456";
    private static final GrantedAuthority ROLE_USER = new SimpleGrantedAuthority("ROLE_USER");
    private static final GrantedAuthority ROLE_ADMIN = new SimpleGrantedAuthority("ROLE_ADMIN");
    private static final FactorGrantedAuthority AUTHORIZATION_CODE_FACTOR =
            FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY);

    @Mock
    private RequestCache requestCache;
    @Mock
    private SecurityContextRepository securityContextRepository;

    private DiscordLoginSuccessHandler handler;
    private final MockHttpServletRequest request = new MockHttpServletRequest();
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        handler = new DiscordLoginSuccessHandler(requestCache, securityContextRepository);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    /**
     * The user returned by DiscordOAuth2Service: Discord attributes + the local login, local roles.
     */
    private static OAuth2User discordPrincipal() {
        return new DefaultOAuth2User(
                List.of(ROLE_USER, ROLE_ADMIN),
                Map.of("id", "123456", "username", "neo", "email", "neo@example.com",
                        DiscordOAuth2Service.LOCAL_LOGIN_ATTRIBUTE, LOCAL_LOGIN),
                DiscordOAuth2Service.LOCAL_LOGIN_ATTRIBUTE);
    }

    private static OAuth2AuthenticationToken discordToken(GrantedAuthority... tokenAuthorities) {
        OAuth2AuthenticationToken token = new OAuth2AuthenticationToken(discordPrincipal(), List.of(tokenAuthorities), "discord");
        token.setDetails("web-details");
        return token;
    }

    private static Authentication currentAuthentication() {
        return SecurityContextHolder.getContext().getAuthentication();
    }

    private static List<String> authorityNames(Authentication authentication) {
        return authentication.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList();
    }

    @Test
    void replacesDiscordTokenWithLocalAuthentication() throws Exception {
        handler.onAuthenticationSuccess(request, response, discordToken(ROLE_USER, ROLE_ADMIN, AUTHORIZATION_CODE_FACTOR));

        Authentication local = currentAuthentication();
        assertThat(local).isInstanceOf(UsernamePasswordAuthenticationToken.class);
        assertThat(local.isAuthenticated()).isTrue();
        assertThat(local.getName()).isEqualTo(LOCAL_LOGIN);
        assertThat(local.getCredentials()).isNull();
        assertThat(local.getDetails()).isEqualTo("web-details");
    }

    @Test
    void principalIsPlainUserWithoutDiscordAttributes() throws Exception {
        handler.onAuthenticationSuccess(request, response, discordToken(ROLE_USER, AUTHORIZATION_CODE_FACTOR));

        // exactly User: only allow-listed classes can be serialized into oauth2_authorization
        assertThat(currentAuthentication().getPrincipal())
                .isExactlyInstanceOf(User.class)
                .satisfies(principal -> {
                    User user = (User) principal;
                    assertThat(user.getUsername()).isEqualTo(LOCAL_LOGIN);
                    assertThat(user.getPassword()).isEmpty();
                    assertThat(user.getAuthorities()).containsExactlyInAnyOrder(ROLE_USER, ROLE_ADMIN);
                });
    }

    @Test
    void keepsFactorAuthorityOfTheDiscordToken() throws Exception {
        handler.onAuthenticationSuccess(request, response, discordToken(ROLE_USER, AUTHORIZATION_CODE_FACTOR));

        assertThat(authorityNames(currentAuthentication()))
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN", FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY);
    }

    @Test
    void addsAuthorizationCodeFactorWhenTokenHasNone() throws Exception {
        handler.onAuthenticationSuccess(request, response, discordToken(ROLE_USER));

        assertThat(currentAuthentication().getAuthorities())
                .filteredOn(FactorGrantedAuthority.class::isInstance)
                .extracting(GrantedAuthority::getAuthority)
                .containsExactly(FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY);
    }

    @Test
    void doesNotDuplicateFactorAuthority() throws Exception {
        handler.onAuthenticationSuccess(request, response, discordToken(ROLE_USER, AUTHORIZATION_CODE_FACTOR));

        assertThat(authorityNames(currentAuthentication()))
                .filteredOn(FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY::equals)
                .hasSize(1);
    }

    @Test
    void dropsNonFactorAuthoritiesThatOnlyTheDiscordTokenHas() throws Exception {
        handler.onAuthenticationSuccess(request, response,
                discordToken(ROLE_USER, new SimpleGrantedAuthority("SCOPE_identify"), AUTHORIZATION_CODE_FACTOR));

        assertThat(authorityNames(currentAuthentication())).doesNotContain("SCOPE_identify");
    }

    @Test
    void savesLocalContextInRepository() throws Exception {
        handler.onAuthenticationSuccess(request, response, discordToken(ROLE_USER, AUTHORIZATION_CODE_FACTOR));

        ArgumentCaptor<SecurityContext> saved = ArgumentCaptor.forClass(SecurityContext.class);
        verify(securityContextRepository).saveContext(saved.capture(), any(), any());
        assertThat(saved.getValue().getAuthentication()).isSameAs(currentAuthentication());
    }

    @Test
    void redirectsToDefaultTargetWithoutSavedRequest() throws Exception {
        handler.onAuthenticationSuccess(request, response, discordToken(ROLE_USER, AUTHORIZATION_CODE_FACTOR));

        assertThat(response.getRedirectedUrl()).isEqualTo("/");
    }

    @Test
    void redirectsToSavedRequest() throws Exception {
        // e.g. the /oauth2/authorize request of a client app that triggered the login
        String authorizeUrl = "http://localhost:8080/oauth2/authorize?client_id=sekanko-hub&response_type=code";
        SavedRequest savedRequest = mock(SavedRequest.class);
        when(savedRequest.getRedirectUrl()).thenReturn(authorizeUrl);
        when(requestCache.getRequest(request, response)).thenReturn(savedRequest);

        handler.onAuthenticationSuccess(request, response, discordToken(ROLE_USER, AUTHORIZATION_CODE_FACTOR));

        assertThat(response.getRedirectedUrl()).isEqualTo(authorizeUrl);
    }

    @Test
    void rejectsNonOAuth2Authentication() {
        Authentication formLogin = UsernamePasswordAuthenticationToken.authenticated("johnny", null, List.of(ROLE_USER));

        assertRejectedAndSessionCleared(formLogin);
    }

    @Test
    void rejectsDiscordTokenWithoutLocalLogin() {
        OAuth2User withoutLocalLogin = new DefaultOAuth2User(List.of(ROLE_USER), Map.of("id", "123456"), "id");
        OAuth2AuthenticationToken token = new OAuth2AuthenticationToken(withoutLocalLogin, List.of(ROLE_USER), "discord");

        assertRejectedAndSessionCleared(token);
    }

    @Test
    void rejectsDiscordTokenWithoutPrincipal() {
        OAuth2AuthenticationToken token = mock(OAuth2AuthenticationToken.class);
        when(token.getPrincipal()).thenReturn(null);

        assertRejectedAndSessionCleared(token);
    }

    private void assertRejectedAndSessionCleared(Authentication authentication) {
        assertThatThrownBy(() -> handler.onAuthenticationSuccess(request, response, authentication))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .satisfies(e -> assertThat(((OAuth2AuthenticationException) e).getError().getErrorCode())
                        .isEqualTo(DiscordErrorCodes.MISSING_LOCAL_LOGIN));

        // the context the filter saved before calling the handler is overwritten with an empty one
        ArgumentCaptor<SecurityContext> saved = ArgumentCaptor.forClass(SecurityContext.class);
        verify(securityContextRepository).saveContext(saved.capture(), any(), any());
        assertThat(saved.getValue().getAuthentication()).isNull();
        assertThat(currentAuthentication()).isNull();
        assertThat(response.getRedirectedUrl()).isNull();
        verifyNoInteractions(requestCache);
    }
}

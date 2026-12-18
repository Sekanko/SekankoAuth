package sekankodev.pl.sekankoauth.security.passkey.config;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import org.springframework.security.web.webauthn.authentication.HttpSessionPublicKeyCredentialRequestOptionsRepository;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationFilter;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import sekankodev.pl.sekankoauth.user.service.UserQueryService;
import sekankodev.pl.sekankoauth.user.dto.UserTokenClaims;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * Runs Spring's {@link WebAuthnAuthenticationFilter} configured by the post-processor, with the passkey verification
 * itself mocked: the passkey must be merged into the login of the session (second factor), not replace it.
 */
@ExtendWith(MockitoExtension.class)
class PasskeyAuthenticationFilterPostProcessorTest {
    private static final String ASSERTION = """
            {"id": "dYF7EGnRFFIXkpXi9XU2wg", "rawId": "dYF7EGnRFFIXkpXi9XU2wg", "type": "public-key",
             "response": {"authenticatorData": "y9GqwTRaMpzVDbXq1dyEAXVOxrou08k22ggRC45MKNgdAAAAAA",
                          "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0",
                          "signature": "MEYCIQCW2BcUkRCAXDmGxwMi78jknenZ7_amWrUJEYoTkweldAIhAMD0EMp1rw2GfwhdrsFIeDsL7tfOXVPwOtfqJntjAo4z",
                          "userHandle": "Q3_0Xd64_HW0BlKRAJnVagJTpLKLgARCj8zjugpRnVo"},
             "clientExtensionResults": {}, "authenticatorAttachment": "platform"}
            """;

    @Mock
    private WebAuthnRelyingPartyOperations relyingParty;
    @Mock
    private UserQueryService userQueryService;

    private final HttpSessionRequestCache requestCache = new HttpSessionRequestCache();
    private final HttpSessionSecurityContextRepository contextRepository = new HttpSessionSecurityContextRepository();
    private final HttpSessionCsrfTokenRepository csrfTokenRepository = new HttpSessionCsrfTokenRepository();
    private final MockHttpSession session = new MockHttpSession();
    private final MockHttpServletResponse response = new MockHttpServletResponse();
    private WebAuthnAuthenticationFilter filter;

    @BeforeEach
    void setUp() {
        filter = new PasskeyAuthenticationFilterPostProcessor(
                new PasskeyAuthenticationProvider(relyingParty, userQueryService), contextRepository, requestCache, csrfTokenRepository)
                .postProcess(new WebAuthnAuthenticationFilter());
    }

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    private MockHttpServletRequest passkeyRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/login/webauthn");
        request.setSession(session);
        // newer spring-test no longer reports a requested session id as valid by default, which the session fixation
        // protection (a new session id after the step-up) needs
        request.setRequestedSessionIdValid(true);
        request.setContentType(MediaType.APPLICATION_JSON_VALUE);
        request.setContent(ASSERTION.getBytes());
        PublicKeyCredentialRequestOptions options = PublicKeyCredentialRequestOptions.builder()
                .challenge(Bytes.random()).rpId("localhost").build();
        new HttpSessionPublicKeyCredentialRequestOptionsRepository().save(request, response, options);
        return request;
    }

    private void loggedInWithPassword() {
        Authentication password = UsernamePasswordAuthenticationToken.authenticated(
                new User("johnny", "", AuthorityUtils.createAuthorityList("ROLE_ADMIN")), null,
                AuthorityUtils.createAuthorityList("ROLE_ADMIN", FactorGrantedAuthority.PASSWORD_AUTHORITY));
        SecurityContextHolder.setContext(new SecurityContextImpl(password));
    }

    private void passkeyOfJohnnyIsValid() {
        when(relyingParty.authenticate(any())).thenReturn(ImmutablePublicKeyCredentialUserEntity.builder()
                .id(Bytes.random()).name("johnny").displayName("johnny").build());
        when(userQueryService.findTokenClaims("johnny")).thenReturn(Optional.of(
                new UserTokenClaims(UUID.randomUUID(), "johnny", Set.of("ROLE_ADMIN"), true, false)));
    }

    @Test
    void mergesPasskeyIntoTheLoginOfTheSessionAndReturnsToSavedAdminPage() throws Exception {
        loggedInWithPassword();
        passkeyOfJohnnyIsValid();
        MockHttpServletRequest request = passkeyRequest();
        String oldSessionId = session.getId();
        CsrfToken oldCsrfToken = csrfTokenRepository.generateToken(request);
        csrfTokenRepository.saveToken(oldCsrfToken, request, response);
        MockHttpServletRequest adminPage = new MockHttpServletRequest("GET", "/admin/users");
        adminPage.setSession(session);
        requestCache.saveRequest(adminPage, response);

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getContentAsString()).contains("\"authenticated\":true").contains("/admin/users");
        Authentication result = SecurityContextHolder.getContext().getAuthentication();
        assertThat(result.getName()).isEqualTo("johnny");
        assertThat(result.getPrincipal()).isInstanceOf(User.class);
        assertThat(AuthorityUtils.authorityListToSet(result.getAuthorities())).containsExactlyInAnyOrder(
                "ROLE_ADMIN", FactorGrantedAuthority.PASSWORD_AUTHORITY, FactorGrantedAuthority.WEBAUTHN_AUTHORITY);
        // saved in the session for the next requests, under a new session id
        assertThat(contextRepository.loadDeferredContext(request).get().getAuthentication()).isEqualTo(result);
        assertThat(request.getSession().getId()).isNotEqualTo(oldSessionId);
        // the CSRF token of the page that asked for the passkey is gone; the next page gets a new one
        assertThat(oldCsrfToken).isNotNull();
        assertThat(csrfTokenRepository.loadToken(request)).isNull();
    }

    @Test
    void refusesPasskeyWithoutLogin() throws Exception {
        MockHttpServletRequest request = passkeyRequest();

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }
}

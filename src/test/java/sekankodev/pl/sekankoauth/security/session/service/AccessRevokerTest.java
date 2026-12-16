package sekankodev.pl.sekankoauth.security.session.service;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.session.SessionRegistryImpl;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AccessRevokerTest {
    private final SessionRegistry sessionRegistry = new SessionRegistryImpl();
    @Mock
    private JdbcTemplate jdbcTemplate;

    private AccessRevoker revoker;

    @BeforeEach
    void setUp() {
        revoker = new AccessRevoker(sessionRegistry, jdbcTemplate);
    }

    private static User formPrincipal(String login) {
        return new User(login, "", List.of());
    }

    private static DefaultOAuth2User discordPrincipal(String login) {
        return new DefaultOAuth2User(List.of(), Map.of("login", login), "login");
    }

    @AfterEach
    void clearRequest() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Nested
    class ActiveSessions {

        @Test
        void returnsSessionsOfFormAndDiscordLoginsOfTheAccountOnly() {
            sessionRegistry.registerNewSession("form", formPrincipal("johnny"));
            sessionRegistry.registerNewSession("discord", discordPrincipal("johnny"));
            sessionRegistry.registerNewSession("other", formPrincipal("mary"));

            assertThat(revoker.activeSessions("johnny")).extracting("sessionId").containsExactlyInAnyOrder("form", "discord");
        }

        @Test
        void skipsExpiredSessions() {
            sessionRegistry.registerNewSession("old", formPrincipal("johnny"));
            sessionRegistry.getSessionInformation("old").expireNow();

            assertThat(revoker.activeSessions("johnny")).isEmpty();
        }
    }

    @Nested
    class ExpireSessions {

        @Test
        void expiresAllExceptTheKeptOne() {
            sessionRegistry.registerNewSession("keep", formPrincipal("johnny"));
            sessionRegistry.registerNewSession("drop", formPrincipal("johnny"));
            sessionRegistry.registerNewSession("other", formPrincipal("mary"));

            assertThat(revoker.expireSessions("johnny", "keep")).isEqualTo(1);

            assertThat(sessionRegistry.getSessionInformation("keep").isExpired()).isFalse();
            assertThat(sessionRegistry.getSessionInformation("drop").isExpired()).isTrue();
            assertThat(sessionRegistry.getSessionInformation("other").isExpired()).isFalse();
        }

        @Test
        void expiresEverythingWithoutKeptSession() {
            sessionRegistry.registerNewSession("a", formPrincipal("johnny"));
            sessionRegistry.registerNewSession("b", discordPrincipal("johnny"));

            assertThat(revoker.expireSessions("johnny", null)).isEqualTo(2);
        }
    }

    @Nested
    class Revoke {

        @Test
        void expiresSessionsAndDeletesAuthorizations() {
            sessionRegistry.registerNewSession("a", formPrincipal("johnny"));
            when(jdbcTemplate.update("DELETE FROM oauth2_authorization WHERE principal_name = ?", "johnny")).thenReturn(3);

            revoker.revoke("johnny", null);

            assertThat(sessionRegistry.getSessionInformation("a").isExpired()).isTrue();
            verify(jdbcTemplate).update("DELETE FROM oauth2_authorization WHERE principal_name = ?", "johnny");
        }

        @Test
        void keepsConsents() {
            revoker.revoke("johnny", null);

            verify(jdbcTemplate).update("DELETE FROM oauth2_authorization WHERE principal_name = ?", "johnny");
            verifyNoMoreInteractions(jdbcTemplate);
        }
    }

    @Nested
    class DeleteConsents {

        @Test
        void deletesConsentsOfThePrincipal() {
            revoker.deleteConsents("johnny");

            verify(jdbcTemplate).update("DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", "johnny");
        }
    }

    @Nested
    class CurrentSessionId {

        @Test
        void isNullOutsideOfARequest() {
            assertThat(AccessRevoker.currentSessionId()).isNull();
        }

        @Test
        void isTheSessionOfTheRequest() {
            MockHttpServletRequest request = new MockHttpServletRequest();
            MockHttpSession session = new MockHttpSession();
            request.setSession(session);
            RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

            assertThat(AccessRevoker.currentSessionId()).isEqualTo(session.getId());
        }

        @Test
        void isNullAndCreatesNoSessionWhenTheRequestHasNone() {
            MockHttpServletRequest request = new MockHttpServletRequest();
            RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

            assertThat(AccessRevoker.currentSessionId()).isNull();
            assertThat(request.getSession(false)).isNull();
        }
    }
}

package sekankodev.pl.sekankoauth.security;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import sekankodev.pl.sekankoauth.TestcontainersConfiguration;
import sekankodev.pl.sekankoauth.config.Profiles;
import sekankodev.pl.sekankoauth.security.config.SecurityConfig;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasProperty;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The passkey as the second factor of the admin panel, through the real filter chain of {@link SecurityConfig}
 * (Testcontainers, needs Docker). The logins are put into the session directly: a password or Discord login gives
 * a factor authority (FACTOR_PASSWORD / FACTOR_AUTHORIZATION_CODE), a confirmed passkey FACTOR_WEBAUTHN.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles(Profiles.TEST)
@Import(TestcontainersConfiguration.class)
class AdminPasskeyAccessTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private static RequestPostProcessor login(String... authorities) {
        return loginAs("johnny", authorities);
    }

    /**
     * FACTOR_* authorities as Spring creates them at login: with the time of the login.
     */
    private static RequestPostProcessor loginAs(String login, String... authorities) {
        List<GrantedAuthority> granted = Arrays.stream(authorities)
                .<GrantedAuthority>map(authority -> authority.startsWith("FACTOR_")
                        ? FactorGrantedAuthority.fromAuthority(authority) : new SimpleGrantedAuthority(authority))
                .toList();
        User principal = new User(login, "", granted);
        return authentication(UsernamePasswordAuthenticationToken.authenticated(principal, null, granted));
    }

    private int userEntities(String login) {
        return jdbcTemplate.queryForObject("SELECT count(*) FROM user_entities WHERE name = ?", Integer.class, login);
    }

    private static RequestPostProcessor adminWithPassword() {
        return login("ROLE_USER", "ROLE_ADMIN", FactorGrantedAuthority.PASSWORD_AUTHORITY);
    }

    private static RequestPostProcessor adminWithPasskey() {
        return login("ROLE_USER", "ROLE_ADMIN", FactorGrantedAuthority.PASSWORD_AUTHORITY,
                FactorGrantedAuthority.WEBAUTHN_AUTHORITY);
    }

    @Nested
    class AdminPanel {

        @Test
        void sendsAdministratorWithoutPasskeyToPasskeyPage() throws Exception {
            mockMvc.perform(get("/admin/users").with(adminWithPassword()))
                    .andExpect(status().isFound())
                    .andExpect(header().string("Location", startsWith(SecurityConfig.PASSKEY_PAGE + "?")))
                    // the passkey page sends the browser back here after the confirmation
                    .andExpect(request().sessionAttribute("SPRING_SECURITY_SAVED_REQUEST",
                            hasProperty("redirectUrl", containsString("/admin/users"))));
        }

        @Test
        void sendsDiscordAdministratorWithoutPasskeyToPasskeyPage() throws Exception {
            mockMvc.perform(get("/admin/users")
                            .with(login("ROLE_USER", "ROLE_ADMIN", FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY)))
                    .andExpect(status().isFound())
                    .andExpect(header().string("Location", startsWith(SecurityConfig.PASSKEY_PAGE + "?")));
        }

        @Test
        void letsAdministratorWithConfirmedPasskeyIn() throws Exception {
            mockMvc.perform(get("/admin/users").with(adminWithPasskey()))
                    .andExpect(status().isOk());
        }

        @Test
        void forbidsNonAdministrator() throws Exception {
            mockMvc.perform(get("/admin/users").with(login("ROLE_USER", FactorGrantedAuthority.PASSWORD_AUTHORITY,
                            FactorGrantedAuthority.WEBAUTHN_AUTHORITY)))
                    .andExpect(status().isForbidden());
        }

        @Test
        void sendsAdministratorWithExpiredPasskeyConfirmationToPasskeyPage() throws Exception {
            List<GrantedAuthority> authorities = List.of(new SimpleGrantedAuthority("ROLE_ADMIN"),
                    FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY),
                    FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.WEBAUTHN_AUTHORITY)
                            .issuedAt(Instant.now().minus(Duration.ofHours(2)).minusSeconds(5)).build());
            User principal = new User("johnny", "", authorities);

            mockMvc.perform(get("/admin/users")
                            .with(authentication(UsernamePasswordAuthenticationToken.authenticated(principal, null, authorities))))
                    .andExpect(status().isFound())
                    .andExpect(header().string("Location", startsWith(SecurityConfig.PASSKEY_PAGE + "?")));
        }

        @Test
        void forbidsAccountDeletionToNonAdministrator() throws Exception {
            mockMvc.perform(post("/admin/users/" + UUID.randomUUID() + "/delete").with(csrf())
                            .param("confirmation", "x")
                            .with(login("ROLE_USER", FactorGrantedAuthority.PASSWORD_AUTHORITY)))
                    .andExpect(status().isForbidden());
        }

        @Test
        void sendsAnonymousToLogin() throws Exception {
            mockMvc.perform(get("/admin/users"))
                    .andExpect(status().isFound())
                    .andExpect(redirectedUrl("/login"));
        }
    }

    @Nested
    class SingleFactorPages {

        @Test
        void accountPageNeedsNoPasskeyAndShowsPasskeysToAdministrator() throws Exception {
            mockMvc.perform(get("/account").with(adminWithPassword()))
                    .andExpect(status().isOk())
                    .andExpect(content().string(containsString("id=\"passkey-register-form\"")))
                    .andExpect(content().string(containsString("/js/passkey.js")));
        }

        @Test
        void accountPageHasNoPasskeysForOtherUsers() throws Exception {
            mockMvc.perform(get("/account").with(login("ROLE_USER", FactorGrantedAuthority.PASSWORD_AUTHORITY)))
                    .andExpect(status().isOk())
                    .andExpect(content().string(not(containsString("passkey-register-form"))));
        }
    }

    @Nested
    class PasskeyPage {

        @Test
        void isRenderedForLoggedInUser() throws Exception {
            mockMvc.perform(get(SecurityConfig.PASSKEY_PAGE).with(adminWithPassword()))
                    .andExpect(status().isOk())
                    .andExpect(content().string(containsString("/js/passkey.js")))
                    .andExpect(content().string(containsString("name=\"_csrf\"")));
        }

        @Test
        void needsLogin() throws Exception {
            mockMvc.perform(get(SecurityConfig.PASSKEY_PAGE))
                    .andExpect(status().isFound())
                    .andExpect(redirectedUrl("/login"));
        }
    }

    @Nested
    class PasskeyEndpoints {

        @Test
        void passkeyIsNotALoginOfItsOwn() throws Exception {
            mockMvc.perform(post("/login/webauthn").with(csrf()).contentType("application/json").content("{}"))
                    .andExpect(status().isUnauthorized());
        }

        @Test
        void authenticationOptionsUseLocalRelyingParty() throws Exception {
            mockMvc.perform(post("/webauthn/authenticate/options").with(csrf()).with(adminWithPassword()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.rpId").value("localhost"))
                    .andExpect(jsonPath("$.challenge").isNotEmpty());
        }

        @Test
        void registrationOptionsUseLoginAsUserName() throws Exception {
            mockMvc.perform(post("/webauthn/register/options").with(csrf()).with(adminWithPassword()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.rp.id").value("localhost"))
                    .andExpect(jsonPath("$.rp.name").value("SekankoAuth"))
                    .andExpect(jsonPath("$.user.name").value("johnny"));
        }

        @Test
        void forbidsRegistrationOptionsToNonAdministratorWithoutCreatingUserEntity() throws Exception {
            // Spring answers this endpoint before the AuthorizationFilter: the guard filter must stop it
            mockMvc.perform(post("/webauthn/register/options").with(csrf())
                            .with(loginAs("mallory", "ROLE_USER", FactorGrantedAuthority.PASSWORD_AUTHORITY)))
                    .andExpect(status().isForbidden());

            assertThat(userEntities("mallory")).isZero();
        }

        @Test
        void sendsAnonymousRegistrationOptionsRequestToLogin() throws Exception {
            mockMvc.perform(post("/webauthn/register/options").with(csrf()))
                    .andExpect(status().isFound())
                    .andExpect(redirectedUrl("/login"));
        }

        @Test
        void givesRegistrationOptionsToAdministratorAndCreatesUserEntity() throws Exception {
            mockMvc.perform(post("/webauthn/register/options").with(csrf())
                            .with(loginAs("admin-options", "ROLE_USER", "ROLE_ADMIN", FactorGrantedAuthority.PASSWORD_AUTHORITY)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.user.name").value("admin-options"));

            assertThat(userEntities("admin-options")).isOne();
        }

        @Test
        void forbidsRegistrationToNonAdministrator() throws Exception {
            mockMvc.perform(post("/webauthn/register").with(csrf())
                            .with(login("ROLE_USER", FactorGrantedAuthority.PASSWORD_AUTHORITY))
                            .contentType("application/json").content("{}"))
                    .andExpect(status().isForbidden());
        }

        @Test
        void forbidsDeletingPasskeyToNonAdministrator() throws Exception {
            mockMvc.perform(post("/account/passkeys/abc/delete").with(csrf())
                            .with(login("ROLE_USER", FactorGrantedAuthority.PASSWORD_AUTHORITY)))
                    .andExpect(status().isForbidden());
        }

        @Test
        void administratorWithoutPasskeysGetsDeleteAnswered() throws Exception {
            // no passkey yet: nothing to confirm, the (unknown) passkey is simply not found
            mockMvc.perform(post("/account/passkeys/abc/delete").with(csrf()).with(adminWithPassword()))
                    .andExpect(status().isFound())
                    .andExpect(redirectedUrl("/account"));
        }
    }
}

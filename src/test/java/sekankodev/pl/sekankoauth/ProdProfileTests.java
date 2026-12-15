package sekankodev.pl.sekankoauth;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import sekankodev.pl.sekankoauth.config.Profiles;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The {@code prod} profile boots with only the environment variables it asks for (dummy values here; the database
 * comes from Testcontainers, the keystore from the test resources) and exposes nothing but {@code /actuator/health}.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles(Profiles.PROD)
@Import(TestcontainersConfiguration.class)
@TestPropertySource(properties = {
        "DB_URL=jdbc:postgresql://unused:5432/unused",
        "DB_USERNAME=unused",
        "DB_PASSWORD=unused",
        "SMTP_HOST=localhost",
        "SMTP_USERNAME=unused",
        "SMTP_PASSWORD=unused",
        "PUBLIC_URL=https://auth.example.test",
        "DISCORD_CLIENT_ID=unused",
        "DISCORD_CLIENT_SECRET=unused",
        "SEKANKO_JWT_KEYSTORE=classpath:test-jwt-keys.p12",
        "SEKANKO_JWT_KEYSTORE_PASSWORD=test-password",
        "SEKANKO_JWT_KEYS_0_ALIAS=test-jwt",
        "SEKANKO_JWT_KEYS_0_PASSWORD=test-password",
        "logging.file.name=target/prod-profile-test.log"
})
class ProdProfileTests {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void contextLoads() {
        assertThat(mockMvc).isNotNull();
    }

    @Nested
    class Actuator {

        @Test
        void healthIsPublicAndShowsNoDetails() throws Exception {
            mockMvc.perform(get("/actuator/health"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("UP"))
                    .andExpect(jsonPath("$.components").doesNotExist());
        }

        @Test
        void otherEndpointsAreNotExposed() throws Exception {
            for (String path : new String[]{"/actuator", "/actuator/env", "/actuator/beans", "/actuator/info"}) {
                int status = mockMvc.perform(get(path)).andReturn().getResponse().getStatus();
                assertThat(status).as(path).isIn(401, 403, 404, 302);
            }
        }
    }

    @Nested
    class PublicPages {

        @Test
        void loginPageIsServed() throws Exception {
            mockMvc.perform(get("/login")).andExpect(status().isOk()).andExpect(content().contentTypeCompatibleWith("text/html"));
        }
    }
}

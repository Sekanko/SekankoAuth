package sekankodev.pl.sekankoauth;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import sekankodev.pl.sekankoauth.config.Profiles;

/**
 * Starts the whole application against a real PostgreSQL (Testcontainers, needs Docker): checks the bean
 * wiring, the Liquibase migrations and that the JPA entities match the schema ({@code ddl-auto=validate}).
 */
@SpringBootTest
@ActiveProfiles(Profiles.TEST)
@Import(TestcontainersConfiguration.class)
class SekankoAuthApplicationTests {

    @Test
    void contextLoads() {
    }
}

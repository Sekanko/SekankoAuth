package sekankodev.pl.sekankoauth;

import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import sekankodev.pl.sekankoauth.config.ProfileConfig;

@Profile(value = ProfileConfig.LOCAL)
public class DataInitializer implements CommandLineRunner {
    @Override
    public void run(String... args) throws Exception {

    }
}

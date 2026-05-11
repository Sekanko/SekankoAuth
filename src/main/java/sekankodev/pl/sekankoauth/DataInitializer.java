package sekankodev.pl.sekankoauth;

import lombok.RequiredArgsConstructor;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import sekankodev.pl.sekankoauth.config.ProfileConfig;
import sekankodev.pl.sekankoauth.records.RegisterRequest;
import sekankodev.pl.sekankoauth.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.service.SekankoUserDetailService;

@Component
@Profile(value = ProfileConfig.LOCAL)
@RequiredArgsConstructor
public class DataInitializer implements CommandLineRunner {
    private final SekankoUserDetailService userService;
    private final SekankoUserRepository userRepository;
    @Override
    public void run(String... args) throws Exception {
        if (!userRepository.existsByLogin("sekanko")) {

            RegisterRequest adminRequest = new RegisterRequest(
                    "sekanko",
                    "1234",
                    "sekanko",
                    "kontakt@sekanko.pl"
            );

            userService.register(adminRequest);
            IO.println("Test account created: sekanko / 1234");
        } else {
            IO.println("User 'sekanko' exists. If it was previously created, use 'sekanko' as login and '1234' as password.");
        }


    }
}

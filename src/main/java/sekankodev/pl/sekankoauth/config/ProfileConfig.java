package sekankodev.pl.sekankoauth.config;

import org.springframework.stereotype.Component;

@Component
public interface ProfileConfig {
    String LOCAL = "local";
    String PROD = "prod";
    String TEST = "test";
}

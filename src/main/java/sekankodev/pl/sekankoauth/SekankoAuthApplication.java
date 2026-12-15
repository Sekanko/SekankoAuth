package sekankodev.pl.sekankoauth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import sekankodev.pl.sekankoauth.common.RetentionProperties;

@SpringBootApplication
@EnableConfigurationProperties(RetentionProperties.class)
public class SekankoAuthApplication {

    public static void main(String[] args) {
        SpringApplication.run(SekankoAuthApplication.class, args);
    }

}

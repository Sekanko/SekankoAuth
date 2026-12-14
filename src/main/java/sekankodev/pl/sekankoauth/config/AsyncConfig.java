package sekankodev.pl.sekankoauth.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableAsync;

/**
 * Enables {@code @Async} (e-mails are sent in the background, on the task executor configured by Spring Boot).
 * Exceptions thrown by asynchronous methods are logged by Spring's default handler.
 */
@Configuration
@EnableAsync
public class AsyncConfig {
}

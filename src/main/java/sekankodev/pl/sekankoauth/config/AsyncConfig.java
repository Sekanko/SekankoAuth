package sekankodev.pl.sekankoauth.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

/**
 * Enables {@code @Async} (e-mails are sent in the background, on the task executor configured by Spring Boot).
 * Exceptions thrown by asynchronous methods are logged by Spring's default handler.
 * <p>
 * Service messages to all accounts ({@code @Async(ANNOUNCEMENT_EXECUTOR)}) get their own single thread, so a long
 * mass sending neither occupies the shared executor nor runs twice at the same time. Spring Boot keeps its own
 * executor next to this one because of {@code spring.task.execution.mode=force}. On shutdown the sending gets up to
 * {@value #ANNOUNCEMENT_SHUTDOWN_SECONDS} seconds to finish; after that it is interrupted and the message stays
 * unfinished in the history.
 */
@Configuration
@EnableAsync
public class AsyncConfig {
    public static final String ANNOUNCEMENT_EXECUTOR = "announcementExecutor";
    static final int ANNOUNCEMENT_SHUTDOWN_SECONDS = 60;

    @Bean(ANNOUNCEMENT_EXECUTOR)
    public ThreadPoolTaskExecutor announcementExecutor() {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(1);
        executor.setThreadNamePrefix("announcement-");
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(ANNOUNCEMENT_SHUTDOWN_SECONDS);
        return executor;
    }
}

package sekankodev.pl.sekankoauth.config;

import org.junit.jupiter.api.Test;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;

class AsyncConfigTest {

    @Test
    void announcementExecutorHasSingleThread() {
        ThreadPoolTaskExecutor executor = new AsyncConfig().announcementExecutor();

        assertThat(executor.getCorePoolSize()).isEqualTo(1);
        assertThat(executor.getMaxPoolSize()).isEqualTo(1);
        assertThat(executor.getThreadNamePrefix()).isEqualTo("announcement-");
    }

    @Test
    void announcementExecutorLetsTheSendingFinishOnShutdown() {
        ThreadPoolTaskExecutor executor = new AsyncConfig().announcementExecutor();

        assertThat(ReflectionTestUtils.getField(executor, "waitForTasksToCompleteOnShutdown")).isEqualTo(true);
        assertThat(ReflectionTestUtils.getField(executor, "awaitTerminationMillis")).isEqualTo(60_000L);
    }
}

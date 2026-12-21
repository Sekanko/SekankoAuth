package sekankodev.pl.sekankoauth.security.ratelimit;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

class LoginAttemptServiceTest {
    private LoginAttemptService service;

    @BeforeEach
    void setUp() {
        RateLimitProperties.Limit unused = new RateLimitProperties.Limit(1, Duration.ofMinutes(1));
        service = new LoginAttemptService(new RateLimitProperties(unused, unused, unused,
                new RateLimitProperties.Limit(3, Duration.ofMinutes(15)), new RateLimitProperties.Limit(5, Duration.ofMinutes(15)), unused));
    }

    private static UsernamePasswordAuthenticationToken attempt(String login, String ip) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr(ip);
        UsernamePasswordAuthenticationToken token = UsernamePasswordAuthenticationToken.unauthenticated(login, "wrong");
        token.setDetails(new WebAuthenticationDetails(request));
        return token;
    }

    private void fail(String login, String ip) {
        service.onBadCredentials(new AuthenticationFailureBadCredentialsEvent(attempt(login, ip), new BadCredentialsException("x")));
    }

    @Test
    void locksALoginForTheAddressItWasGuessedFrom() {
        for (int i = 0; i < 3; i++) {
            fail("Johnny", "203.0.113.5");
        }

        assertThat(service.isLocked("johnny", "203.0.113.5")).isTrue();
    }

    @Test
    void anotherAddressDoesNotShareTheLock() {
        for (int i = 0; i < 3; i++) {
            fail("johnny", "203.0.113.5");
        }

        assertThat(service.isLocked("johnny", "198.51.100.7")).isFalse();
    }

    @Test
    void doesNotLockBeforeTheLimit() {
        fail("johnny", "203.0.113.5");
        fail("johnny", "203.0.113.5");

        assertThat(service.isLocked("johnny", "203.0.113.5")).isFalse();
    }

    @Test
    void successfulLoginClearsOnlyThatAddress() {
        for (int i = 0; i < 3; i++) {
            fail("johnny", "203.0.113.5");
            fail("johnny", "198.51.100.7");
        }

        service.onSuccess(new AuthenticationSuccessEvent(
                UsernamePasswordAuthenticationToken.authenticated("johnny", null, java.util.List.of())));
        assertThat(service.isLocked("johnny", "203.0.113.5")).isTrue();

        UsernamePasswordAuthenticationToken success = UsernamePasswordAuthenticationToken.authenticated("johnny", null, java.util.List.of());
        success.setDetails(attempt("johnny", "203.0.113.5").getDetails());
        service.onSuccess(new AuthenticationSuccessEvent(success));

        assertThat(service.isLocked("johnny", "203.0.113.5")).isFalse();
        assertThat(service.isLocked("johnny", "198.51.100.7")).isTrue();
    }

    @Test
    void resetLiftsTheLockForEveryAddress() {
        for (int i = 0; i < 3; i++) {
            fail("johnny", "203.0.113.5");
            fail("johnny", "198.51.100.7");
            fail("johnny2", "203.0.113.5");
        }

        service.reset("Johnny");

        assertThat(service.isLocked("johnny", "203.0.113.5")).isFalse();
        assertThat(service.isLocked("johnny", "198.51.100.7")).isFalse();
        assertThat(service.isLocked("johnny2", "203.0.113.5")).isTrue();
    }

    @Test
    void ipv6AddressesOfOneNetworkShareTheLock() {
        for (int i = 0; i < 3; i++) {
            fail("johnny", "2001:db8:1:2:aaaa::" + i);
        }

        assertThat(service.isLocked("johnny", "2001:db8:1:2:bbbb::9")).isTrue();
        assertThat(service.isLocked("johnny", "2001:db8:1:3::1")).isFalse();
    }

    @Test
    void locksTheLoginForEveryAddressAfterManyFailuresOverall() {
        for (int i = 0; i < 5; i++) {
            fail("johnny", "203.0.113." + i);
        }

        assertThat(service.isLocked("johnny", "198.51.100.7")).isTrue();
        assertThat(service.isLocked("kate", "198.51.100.7")).isFalse();
    }

    @Test
    void successfulLoginClearsTheLoginWideLock() {
        for (int i = 0; i < 5; i++) {
            fail("johnny", "203.0.113." + i);
        }
        UsernamePasswordAuthenticationToken success = UsernamePasswordAuthenticationToken.authenticated("johnny", null, java.util.List.of());
        success.setDetails(attempt("johnny", "203.0.113.200").getDetails());
        service.onSuccess(new AuthenticationSuccessEvent(success));

        assertThat(service.isLocked("johnny", "198.51.100.7")).isFalse();
    }

    @Test
    void resetLiftsTheLoginWideLock() {
        for (int i = 0; i < 5; i++) {
            fail("johnny", "203.0.113." + i);
        }

        service.reset("johnny");

        assertThat(service.isLocked("johnny", "198.51.100.7")).isFalse();
    }

    @Test
    void nullLoginIsNeverLocked() {
        assertThat(service.isLocked(null, "203.0.113.5")).isFalse();
    }

    @Test
    void masksTheLoginForTheLog() {
        assertThat(LoginAttemptService.mask("  hunter2-secret  ")).isEqualTo("hu*** (14 chars)")
                .doesNotContain("secret");
        assertThat(LoginAttemptService.mask("a")).isEqualTo("a*** (1 chars)");
    }
}

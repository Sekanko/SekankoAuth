package sekankodev.pl.sekankoauth.security.ratelimit;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;

/**
 * Limits form submissions (POST) per client IP address (an IPv6 address counts as its /64 network): login, registration and password reset.
 * Over the limit the request gets 429 with {@code Retry-After} and the error page.
 * <p>
 * The IP address is {@code request.getRemoteAddr()}: behind a reverse proxy the server has to be configured
 * to take it from the forwarded headers, otherwise all clients share one limit.
 * Not a bean on purpose: Spring Boot would also register a Filter bean in the servlet container, outside the chain.
 */
@Slf4j
public class RequestRateLimitFilter extends OncePerRequestFilter {
    private record Rule(String name, RequestMatcher matcher, AttemptCounter counter) {
    }

    private final List<Rule> rules;

    public RequestRateLimitFilter(RateLimitProperties properties, String loginUrl, String registerUrl,
                                  List<String> passwordResetUrls) {
        Clock clock = Clock.systemUTC();
        PathPatternRequestMatcher.Builder paths = PathPatternRequestMatcher.withDefaults();
        AttemptCounter passwordReset = counter(properties.passwordReset(), clock);
        this.rules = new ArrayList<>(List.of(
                new Rule("login", paths.matcher(HttpMethod.POST, loginUrl), counter(properties.login(), clock)),
                new Rule("register", paths.matcher(HttpMethod.POST, registerUrl), counter(properties.register(), clock))
        ));
        // one shared limit for requesting the e-mail and setting the new password
        passwordResetUrls.forEach(url ->
                rules.add(new Rule("password-reset", paths.matcher(HttpMethod.POST, url), passwordReset)));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        for (Rule rule : rules) {
            if (rule.matcher().matches(request)) {
                String ip = ClientAddressKey.of(request.getRemoteAddr());
                if (!rule.counter().tryAcquire(ip)) {
                    log.warn("Rate limit '{}' exceeded for {}", rule.name(), ip);
                    response.setHeader(HttpHeaders.RETRY_AFTER, String.valueOf(rule.counter().secondsUntilReset(ip)));
                    response.sendError(HttpStatus.TOO_MANY_REQUESTS.value());
                    return;
                }
                break;
            }
        }
        chain.doFilter(request, response);
    }

    private static AttemptCounter counter(RateLimitProperties.Limit limit, Clock clock) {
        return new AttemptCounter(limit.maxAttempts(), limit.window(), false, clock);
    }
}

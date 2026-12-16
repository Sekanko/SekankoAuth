package sekankodev.pl.sekankoauth.security.config;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;

/**
 * Response headers shared by both security filter chains.
 */
public final class SecurityHeaders {
    private SecurityHeaders() {
    }

    /**
     * No inline scripts or styles anywhere (the templates only load /js and /css), so nothing needs
     * {@code 'unsafe-inline'}. Avatars come from the Discord CDN. {@code form-action} is left out on purpose:
     * browsers also apply it to the redirects that follow a form post, and the login and consent forms are answered
     * with a redirect to the client application (any redirect URI an administrator registers), the Discord link
     * form with one to discord.com - a fixed list would break them. Forms in our templates only post to this server.
     */
    public static final String CONTENT_SECURITY_POLICY = "default-src 'self'; img-src 'self' https://cdn.discordapp.com data:; "
            + "style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'";

    public static final String PERMISSIONS_POLICY = "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
            + "magnetometer=(), microphone=(), payment=(), usb=()";

    /**
     * Same-origin: our pages carry tokens in their URL (/verify-email, /reset-password) and the authorization
     * endpoint takes the request parameters in its URL, so no address of ours may be sent to another site (Discord,
     * client applications). Not "no-referrer": browsers then send {@code Origin: null} with same-origin form posts.
     */
    public static void apply(HeadersConfigurer<HttpSecurity> headers) {
        headers
                .contentSecurityPolicy(csp -> csp.policyDirectives(CONTENT_SECURITY_POLICY))
                .referrerPolicy(referrer -> referrer.policy(ReferrerPolicy.SAME_ORIGIN))
                .permissionsPolicyHeader(permissions -> permissions.policy(PERMISSIONS_POLICY));
    }
}

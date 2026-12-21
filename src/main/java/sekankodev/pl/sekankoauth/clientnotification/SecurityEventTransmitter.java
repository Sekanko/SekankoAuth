package sekankodev.pl.sekankoauth.clientnotification;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * Push delivery of a Security Event Token (RFC 8935): POST of the token as {@code application/secevent+jwt}; any 2xx
 * (the RFC uses 202) means accepted. Redirects are not followed (a redirect is a failure: the URI must be the
 * registered one), the host has to resolve to public addresses only, and connecting and reading time out, so one slow client cannot hold up the delivery job.
 */
@Component
public class SecurityEventTransmitter {
    static final MediaType SECEVENT_JWT = MediaType.parseMediaType("application/secevent+jwt");
    static final Duration TIMEOUT = Duration.ofSeconds(5);

    private final RestClient restClient;
    private final NotificationAddressPolicy addressPolicy;

    @Autowired
    public SecurityEventTransmitter(NotificationAddressPolicy addressPolicy) {
        this(RestClient.builder().requestFactory(requestFactory()).build(), addressPolicy);
    }

    SecurityEventTransmitter(RestClient restClient, NotificationAddressPolicy addressPolicy) {
        this.restClient = restClient;
        this.addressPolicy = addressPolicy;
    }

    /**
     * HTTP/1.1 only: over plain http the JDK client would otherwise ask for an h2c upgrade, and some servers
     * (Node.js among them) answer that by closing the connection.
     */
    static HttpClient newHttpClient() {
        return HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    private static JdkClientHttpRequestFactory requestFactory() {
        JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(newHttpClient());
        requestFactory.setReadTimeout(TIMEOUT);
        return requestFactory;
    }

    /**
     * The token goes as bytes, so no charset parameter is added to the content type.
     *
     * The address is checked again here ({@link NotificationAddressPolicy}), because DNS can change after it was saved.
     *
     * @throws RestClientException when the address is not allowed, or the client did not accept the event
     *                             (I/O error, timeout or a status other than 2xx)
     */
    public void send(String uri, String token) {
        if (!addressPolicy.isAllowed(URI.create(uri).getHost())) {
            throw new RestClientException("The notification address is not allowed (not a public address)");
        }
        HttpStatusCode status = restClient.post()
                .uri(URI.create(uri))
                .contentType(SECEVENT_JWT)
                .accept(MediaType.APPLICATION_JSON)
                .body(token.getBytes(StandardCharsets.US_ASCII))
                .exchange((request, response) -> response.getStatusCode());
        if (!status.is2xxSuccessful()) {
            throw new RestClientException("HTTP " + status.value());
        }
    }
}

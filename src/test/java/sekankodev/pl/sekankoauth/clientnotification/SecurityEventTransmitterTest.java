package sekankodev.pl.sekankoauth.clientnotification;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.io.IOException;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withException;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;

class SecurityEventTransmitterTest {
    private static final String URI = "https://app.example.com/events";

    @Nested
    class Send {
        private MockRestServiceServer server;
        private SecurityEventTransmitter transmitter;

        @BeforeEach
        void setUp() {
            RestClient.Builder builder = RestClient.builder();
            server = MockRestServiceServer.bindTo(builder).build();
            transmitter = new SecurityEventTransmitter(builder.build(), new NotificationAddressPolicy(true));
        }

        @Test
        void postsTheTokenAsSecEventJwtAndAcceptsAccepted() {
            server.expect(requestTo(URI))
                    .andExpect(method(HttpMethod.POST))
                    .andExpect(header(HttpHeaders.CONTENT_TYPE, "application/secevent+jwt"))
                    .andExpect(header(HttpHeaders.ACCEPT, "application/json"))
                    .andExpect(content().string("a.b.c"))
                    .andRespond(withStatus(HttpStatus.ACCEPTED));

            transmitter.send(URI, "a.b.c");

            server.verify();
        }

        @Test
        void acceptsAnyOtherSuccess() {
            server.expect(requestTo(URI)).andRespond(withStatus(HttpStatus.NO_CONTENT));

            transmitter.send(URI, "a.b.c");

            server.verify();
        }

        @Test
        void refusesANonPublicAddressWithoutSending() {
            RestClient.Builder builder = RestClient.builder();
            MockRestServiceServer strict = MockRestServiceServer.bindTo(builder).build();
            SecurityEventTransmitter guarded = new SecurityEventTransmitter(builder.build(),
                    new NotificationAddressPolicy(false, host -> new java.net.InetAddress[]{
                            java.net.InetAddress.getByAddress(new byte[]{10, 0, 0, 5})}));

            assertThatThrownBy(() -> guarded.send(URI, "a.b.c")).isInstanceOf(RestClientException.class)
                    .hasMessageContaining("not allowed");

            strict.verify();
        }

        @Test
        void failsOnErrorStatus() {
            server.expect(requestTo(URI)).andRespond(withStatus(HttpStatus.INTERNAL_SERVER_ERROR));

            assertThatThrownBy(() -> transmitter.send(URI, "a.b.c")).isInstanceOf(RestClientException.class).hasMessage("HTTP 500");
        }

        @Test
        void failsOnRedirect() {
            server.expect(requestTo(URI)).andRespond(withStatus(HttpStatus.FOUND).location(java.net.URI.create("https://evil.example.com/")));

            assertThatThrownBy(() -> transmitter.send(URI, "a.b.c")).isInstanceOf(RestClientException.class).hasMessage("HTTP 302");
        }

        @Test
        void failsOnIoError() {
            server.expect(requestTo(URI)).andRespond(withException(new IOException("Connection refused")));

            assertThatThrownBy(() -> transmitter.send(URI, "a.b.c")).isInstanceOf(RestClientException.class);
        }
    }

    @Nested
    class NewHttpClient {

        @Test
        void usesHttp11WithoutRedirectsAndTimesOutConnecting() {
            HttpClient client = SecurityEventTransmitter.newHttpClient();

            assertThat(client.version()).isEqualTo(HttpClient.Version.HTTP_1_1);
            assertThat(client.followRedirects()).isEqualTo(HttpClient.Redirect.NEVER);
            assertThat(client.connectTimeout()).isEqualTo(Optional.of(Duration.ofSeconds(5)));
        }
    }
}

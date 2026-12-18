package sekankodev.pl.sekankoauth.clientnotification;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.UnknownHostException;

import static org.assertj.core.api.Assertions.assertThat;

class NotificationAddressPolicyTest {

    private static NotificationAddressPolicy resolvingTo(String... literals) {
        return new NotificationAddressPolicy(false, host -> {
            InetAddress[] addresses = new InetAddress[literals.length];
            for (int i = 0; i < literals.length; i++) {
                addresses[i] = InetAddress.getByName(literals[i]);
            }
            return addresses;
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "127.1.2.3", "::1", "0.0.0.0", "::", "0.1.2.3", "10.0.0.1", "172.16.0.1",
            "172.31.255.255", "192.168.1.1", "169.254.169.254", "fe80::1", "fc00::1", "fd12:3456::1", "100.64.0.1",
            "100.127.255.255", "224.0.0.1", "ff02::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1"})
    void rejectsNonPublicAddresses(String address) {
        assertThat(resolvingTo(address).isAllowed("app.example.com")).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"8.8.8.8", "1.1.1.1", "172.15.0.1", "172.32.0.1", "100.63.255.255", "100.128.0.1",
            "93.184.216.34", "2606:4700:4700::1111"})
    void allowsPublicAddresses(String address) {
        assertThat(resolvingTo(address).isAllowed("app.example.com")).isTrue();
    }

    @Test
    void rejectsAHostWithAnyNonPublicAddress() {
        assertThat(resolvingTo("8.8.8.8", "10.0.0.1").isAllowed("app.example.com")).isFalse();
    }

    @Test
    void rejectsAHostThatDoesNotResolve() {
        NotificationAddressPolicy policy = new NotificationAddressPolicy(false, host -> {
            throw new UnknownHostException(host);
        });

        assertThat(policy.isAllowed("nowhere.invalid")).isFalse();
    }

    @Test
    void rejectsMissingHost() {
        assertThat(resolvingTo("8.8.8.8").isAllowed(null)).isFalse();
        assertThat(resolvingTo("8.8.8.8").isAllowed(" ")).isFalse();
    }

    @Test
    void allowsEverythingWhenPrivateAddressesAreAllowed() {
        NotificationAddressPolicy policy = new NotificationAddressPolicy(true, host -> {
            throw new AssertionError("must not resolve");
        });

        assertThat(policy.isAllowed("localhost")).isTrue();
    }
}

package sekankodev.pl.sekankoauth.security.ratelimit;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ClientAddressKeyTest {

    @Test
    void keepsIpv4AsItIs() {
        assertThat(ClientAddressKey.of("203.0.113.5")).isEqualTo("203.0.113.5");
    }

    @Test
    void reducesIpv6ToItsSlash64Prefix() {
        assertThat(ClientAddressKey.of("2001:db8:1:2:aaaa:bbbb:cccc:dddd")).isEqualTo("2001:db8:1:2::/64");
        assertThat(ClientAddressKey.of("2001:0DB8:0001:0002::1")).isEqualTo(ClientAddressKey.of("2001:db8:1:2:ffff::2"));
        assertThat(ClientAddressKey.of("2001:db8:1:2::1")).isNotEqualTo(ClientAddressKey.of("2001:db8:1:3::1"));
    }

    @Test
    void mapsIpv4MappedIpv6ToIpv4() {
        assertThat(ClientAddressKey.of("::ffff:203.0.113.5")).isEqualTo("203.0.113.5");
    }

    @Test
    void returnsUnparseableValuesAsTheyAre() {
        assertThat(ClientAddressKey.of("not:an:address")).isEqualTo("not:an:address");
        assertThat(ClientAddressKey.of("unknown")).isEqualTo("unknown");
    }

    @Test
    void usesPlaceholderForMissingAddress() {
        assertThat(ClientAddressKey.of(null)).isEqualTo("unknown");
    }
}

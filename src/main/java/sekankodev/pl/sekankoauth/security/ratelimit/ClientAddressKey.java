package sekankodev.pl.sekankoauth.security.ratelimit;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Key under which a client is counted by the rate limits. An IPv4 address is used as it is. A whole IPv6 /64 network
 * belongs to one subscriber, who can send from any address in it, so an IPv6 address is reduced to its /64 prefix;
 * otherwise the limits could be avoided by changing the address on every request. An IPv4-mapped IPv6 address
 * counts as the IPv4 address. Anything that is not a literal address is returned unchanged (no name lookup is made).
 */
final class ClientAddressKey {
    private static final String UNKNOWN_ADDRESS = "unknown";
    private static final int PREFIX_BYTES = 8;

    private ClientAddressKey() {
    }

    static String of(String remoteAddress) {
        if (remoteAddress == null) {
            return UNKNOWN_ADDRESS;
        }
        if (remoteAddress.indexOf(':') < 0) {
            return remoteAddress;
        }
        try {
            InetAddress address = InetAddress.getByName(remoteAddress);
            if (address instanceof Inet4Address) {
                return address.getHostAddress();
            }
            byte[] bytes = address.getAddress();
            StringBuilder prefix = new StringBuilder();
            for (int i = 0; i < PREFIX_BYTES; i += 2) {
                if (i > 0) {
                    prefix.append(':');
                }
                prefix.append(Integer.toHexString(((bytes[i] & 0xff) << 8) | (bytes[i + 1] & 0xff)));
            }
            return prefix.append("::/64").toString();
        } catch (UnknownHostException e) {
            return remoteAddress;
        }
    }
}

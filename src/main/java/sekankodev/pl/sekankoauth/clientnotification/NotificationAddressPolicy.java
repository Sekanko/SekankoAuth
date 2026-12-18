package sekankodev.pl.sekankoauth.clientnotification;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Which hosts a notification may be sent to. The notification address is typed by an administrator, so without a
 * check it could be pointed at services inside the server's network (SSRF). A host is allowed only when every address
 * it resolves to is public: not loopback, link-local, private (10/8, 172.16/12, 192.168/16, fc00::/7), "this
 * network" (0/8, ::), multicast or carrier-grade NAT (100.64/10).
 * <p>
 * The check runs when the address is saved and again right before every delivery (DNS can change in between).
 * {@code sekanko.client-notification.allow-private-addresses=true} (the local profile, where the client runs on
 * localhost) turns it off.
 */
@Component
public class NotificationAddressPolicy {
    @FunctionalInterface
    public interface Resolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    private final boolean allowPrivateAddresses;
    private final Resolver resolver;

    @Autowired
    public NotificationAddressPolicy(
            @Value("${sekanko.client-notification.allow-private-addresses:false}") boolean allowPrivateAddresses) {
        this(allowPrivateAddresses, InetAddress::getAllByName);
    }

    public NotificationAddressPolicy(boolean allowPrivateAddresses, Resolver resolver) {
        this.allowPrivateAddresses = allowPrivateAddresses;
        this.resolver = resolver;
    }

    /**
     * Whether the host resolves, and only to public addresses; a host that does not resolve is not allowed.
     */
    public boolean isAllowed(String host) {
        if (allowPrivateAddresses) {
            return true;
        }
        if (host == null || host.isBlank()) {
            return false;
        }
        try {
            InetAddress[] addresses = resolver.resolve(host);
            if (addresses.length == 0) {
                return false;
            }
            for (InetAddress address : addresses) {
                if (!isPublic(address)) {
                    return false;
                }
            }
            return true;
        } catch (UnknownHostException | SecurityException e) {
            return false;
        }
    }

    static boolean isPublic(InetAddress address) {
        if (address.isLoopbackAddress() || address.isLinkLocalAddress() || address.isSiteLocalAddress()
                || address.isAnyLocalAddress() || address.isMulticastAddress()) {
            return false;
        }
        byte[] bytes = address.getAddress();
        if (address instanceof Inet4Address) {
            int first = bytes[0] & 0xFF;
            int second = bytes[1] & 0xFF;
            boolean thisNetwork = first == 0;
            boolean carrierGradeNat = first == 100 && (second & 0xC0) == 64;
            return !thisNetwork && !carrierGradeNat;
        }
        boolean uniqueLocal = (bytes[0] & 0xFE) == 0xFC;
        return !uniqueLocal;
    }
}

package sekankodev.pl.sekankoauth.records;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.User;

import java.util.Collection;
import java.util.UUID;

public class SekankoUserDetails extends User {
    private final UUID id;

    public SekankoUserDetails(String username, String password, Collection<? extends GrantedAuthority> authorities, UUID id) {
        super(username, password, authorities);
        this.id = id;
    }

    public String getId() {
        return id.toString();
    }
}

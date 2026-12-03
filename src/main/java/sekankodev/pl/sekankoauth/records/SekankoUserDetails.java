package sekankodev.pl.sekankoauth.records;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.oauth2.core.user.OAuth2User;

import java.util.Collection;
import java.util.Map;
import java.util.UUID;

public class SekankoUserDetails extends User implements OAuth2User {
    private final UUID id;
    private final Map<String, Object> attributes;

    public SekankoUserDetails(String username, String password,Collection<? extends GrantedAuthority> authorities, UUID id) {
        this(username, password, authorities, id, Map.of());
    }

    public SekankoUserDetails(String username, String password, Collection<? extends GrantedAuthority> authorities, UUID id, Map<String, Object> attributes) {
        super(username, password, authorities);
        this.id = id;
        this.attributes = attributes != null ? attributes : Map.of();
    }

    public String getId() {
        return id.toString();
    }

    @Override
    public Map<String, Object> getAttributes() {
        return attributes;
    }

    @Override
    public String getName() {
        return this.getUsername();
    }
}

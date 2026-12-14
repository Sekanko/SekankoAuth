package sekankodev.pl.sekankoauth.model;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.experimental.Accessors;
import org.apache.commons.lang3.StringUtils;
import sekankodev.pl.sekankoauth.util.EmailNormalizer;

import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

@Entity
@NoArgsConstructor
@AllArgsConstructor
@Getter
@Setter
@Table(name = "sekanko_users")
@Accessors(chain = true)
public class SekankoUser {
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;
    @Column(unique = true)
    private String email;
    private boolean emailVerified = false;
    @Column(unique = true, nullable = false)
    private String login;
    private String password;

    @Column(unique = true, nullable = false)
    private String username;

    @Column(unique = true)
    private String discordId;

    private String nickname;
    private String avatarUrl;
    private boolean enabled = true;

    @ManyToMany(fetch = FetchType.LAZY)
    @JoinTable(
            name = "user_roles",
            joinColumns = @JoinColumn(name = "user_id"),
            inverseJoinColumns = @JoinColumn(name = "role_id")
    )
    private Set<Role> roles = new HashSet<>();

    /**
     * Discord accounts have a technical login (discord_&lt;id&gt;), so the nickname is preferred when present.
     */
    public String getDisplayName() {
        return StringUtils.isNotBlank(nickname) ? nickname : username;
    }

    public SekankoUser setEmail(String email) {
        this.email = EmailNormalizer.normalize(email);
        return this;
    }
}

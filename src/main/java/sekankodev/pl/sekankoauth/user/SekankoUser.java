package sekankodev.pl.sekankoauth.user;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.experimental.Accessors;
import org.apache.commons.lang3.StringUtils;
import sekankodev.pl.sekankoauth.common.util.EmailNormalizer;
import sekankodev.pl.sekankoauth.role.Role;

import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

@Entity
@NoArgsConstructor
@Getter
@Setter
@Table(name = "sekanko_users")
@Accessors(chain = true)
public class SekankoUser {
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;
    /**
     * Unique only among verified addresses (partial index), so an unconfirmed address does not block its real owner.
     */
    private String email;
    private boolean emailVerified = false;
    /**
     * New address requested on the account page; replaces {@link #email} only once confirmed.
     */
    private String pendingEmail;
    /**
     * Unique regardless of letter case (index on lower(login)), stored as typed.
     */
    @Column(nullable = false)
    private String login;
    private String password;

    @Column(unique = true, nullable = false)
    private String username;

    @Column(unique = true)
    private String discordId;

    private String nickname;
    private String avatarUrl;
    private boolean enabled = true;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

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

    public SekankoUser setPendingEmail(String pendingEmail) {
        this.pendingEmail = EmailNormalizer.normalize(pendingEmail);
        return this;
    }

    /**
     * Discord accounts get a random password nobody knows, so password-protected actions
     * (password change and reset, e-mail change) are not available for them.
     */
    public boolean hasLocalPassword() {
        return discordId == null;
    }

    /**
     * Until when the e-mail address has to be confirmed, or {@code null} when there is nothing to confirm.
     */
    public Instant emailVerificationDeadline(Duration gracePeriod) {
        if (email == null || emailVerified || createdAt == null) {
            return null;
        }
        return createdAt.plus(gracePeriod);
    }

    /**
     * After the deadline the account is restricted: the user can log in, but only to the account page
     * (to confirm the address); client applications get no tokens. {@link #enabled} is not touched,
     * it stays reserved for blocking by an administrator.
     */
    public boolean isEmailVerificationOverdue(Duration gracePeriod, Instant now) {
        Instant deadline = emailVerificationDeadline(gracePeriod);
        return deadline != null && deadline.isBefore(now);
    }

    @PrePersist
    void onCreate() {
        if (createdAt == null) {
            createdAt = Instant.now();
        }
    }
}

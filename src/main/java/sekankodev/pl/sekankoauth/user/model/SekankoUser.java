package sekankodev.pl.sekankoauth.user.model;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.experimental.Accessors;
import org.apache.commons.lang3.StringUtils;
import org.hibernate.annotations.BatchSize;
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
    /**
     * Technical logins of accounts created by a Discord login ({@code discord_<id>}); reserved, local registration
     * cannot use it.
     */
    public static final String DISCORD_LOGIN_PREFIX = "discord_";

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
    /**
     * {@code null} for accounts created by a Discord login: they have no password and cannot use the login form.
     */
    private String password;

    @Column(unique = true, nullable = false)
    private String username;

    /**
     * Linked Discord account: set on accounts created by a Discord login, and on local accounts linked from /account.
     */
    @Column(unique = true)
    private String discordId;

    /**
     * Discord display name (global_name), refreshed on every Discord login.
     */
    private String nickname;
    /**
     * Discord avatar hash (not a URL), refreshed on every Discord login; the URL is built in /userinfo.
     */
    private String discordAvatarHash;
    private boolean enabled = true;
    /**
     * Why and when an administrator blocked the account ({@code enabled = false}); both {@code null} otherwise.
     */
    @Column(length = 500)
    private String blockedReason;
    private Instant blockedAt;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    /**
     * When and which version of the terms was accepted ({@code sekanko.terms.version}); {@code null} for accounts
     * created before acceptance was recorded.
     */
    private Instant termsAcceptedAt;
    private String termsVersion;

    @ManyToMany(fetch = FetchType.LAZY)
    @BatchSize(size = 50)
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
     * Accounts created by a Discord login have no password, so password-protected actions
     * (password change and reset, e-mail change, unlinking Discord) are not available for them.
     */
    public boolean hasLocalPassword() {
        return password != null;
    }

    public SekankoUser acceptTerms(String version, Instant at) {
        this.termsVersion = version;
        this.termsAcceptedAt = at;
        return this;
    }

    /**
     * The address to send notifications to: only a verified one is known to belong to the account owner.
     */
    public String verifiedEmail() {
        return emailVerified ? email : null;
    }

    public SekankoUser block(String reason, Instant at) {
        this.enabled = false;
        this.blockedReason = reason;
        this.blockedAt = at;
        return this;
    }

    public SekankoUser unblock() {
        this.enabled = true;
        this.blockedReason = null;
        this.blockedAt = null;
        return this;
    }

    public boolean isDiscordLinked() {
        return discordId != null;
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

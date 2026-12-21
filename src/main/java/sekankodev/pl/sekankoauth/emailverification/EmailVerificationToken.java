package sekankodev.pl.sekankoauth.emailverification;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.experimental.Accessors;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;

import java.time.Instant;
import java.util.UUID;

/**
 * Single-use token sent in the verification e-mail. Only the SHA-256 hash is stored, so a database leak
 * does not expose usable links. {@code email} is the address the token was issued for - if the user's
 * address changes, the old link stops working.
 */
@Entity
@NoArgsConstructor
@Getter
@Setter
@Accessors(chain = true)
@Table(name = "email_verification_tokens")
public class EmailVerificationToken {
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private SekankoUser user;

    @Column(nullable = false, unique = true, length = 64)
    private String tokenHash;

    @Column(nullable = false)
    private String email;

    @Column(nullable = false)
    private Instant createdAt;

    @Column(nullable = false)
    private Instant expiresAt;
}

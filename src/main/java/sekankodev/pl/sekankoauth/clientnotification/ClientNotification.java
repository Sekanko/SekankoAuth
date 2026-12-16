package sekankodev.pl.sekankoauth.clientnotification;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.experimental.Accessors;

import java.time.Instant;
import java.util.UUID;

/**
 * An account deletion notification waiting for delivery to one client application (outbox row). The id is the
 * {@code jti} of the Security Event Token, so a client can recognize a repeated delivery. The row is deleted once the
 * client accepts the event, or when delivery is given up.
 */
@Entity
@NoArgsConstructor
@Getter
@Setter
@Accessors(chain = true)
@Table(name = "client_notification")
public class ClientNotification {
    static final int MAX_ERROR = 500;

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    /**
     * The {@code client_id} of the registered client: the audience of the token.
     */
    @Column(nullable = false, updatable = false, length = 100)
    private String clientId;

    /**
     * Id of the deleted account: the {@code sub} of its tokens.
     */
    @Column(nullable = false, updatable = false)
    private UUID subject;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    @Column(nullable = false)
    private int attempts;

    @Column(nullable = false)
    private Instant nextAttemptAt;

    /**
     * Short reason of the last failed delivery, without personal data.
     */
    @Column(length = MAX_ERROR)
    private String lastError;
}

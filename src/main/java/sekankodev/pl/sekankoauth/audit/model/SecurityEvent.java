package sekankodev.pl.sekankoauth.audit.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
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
 * One entry of the security event log. {@code userId} is a plain column (cleared by the database when the account
 * is deleted), so the log never blocks or loads the user; the login is kept as it was at the time of the event.
 */
@Entity
@NoArgsConstructor
@Getter
@Setter
@Accessors(chain = true)
@Table(name = "security_event")
public class SecurityEvent {
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    private UUID userId;
    private String login;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private SecurityEventType type;

    private String ip;
    private String userAgent;
    private String details;

    /**
     * Who did it when that is not the subject of the event (an administrator). Never part of the personal data export.
     */
    private String actor;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;
}

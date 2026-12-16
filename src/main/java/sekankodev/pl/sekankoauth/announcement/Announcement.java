package sekankodev.pl.sekankoauth.announcement;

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
 * A service message sent by an administrator to every account with a confirmed e-mail address, kept as the record
 * of the notice. {@code recipientCount} is the number of such accounts when the message was queued; the sent and
 * failed counters grow while it is sent, and {@code finishedAt} stays {@code null} until the sending ends.
 */
@Entity
@NoArgsConstructor
@Getter
@Setter
@Accessors(chain = true)
@Table(name = "announcement")
public class Announcement {
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(nullable = false, updatable = false, length = 200)
    private String subject;

    @Column(nullable = false, updatable = false, columnDefinition = "text")
    private String body;

    /**
     * Login of the administrator.
     */
    @Column(nullable = false, updatable = false, length = 100)
    private String sentBy;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    @Column(nullable = false, updatable = false)
    private int recipientCount;

    @Column(nullable = false)
    private int sentCount;

    @Column(nullable = false)
    private int failedCount;

    private Instant finishedAt;
}

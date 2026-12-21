package sekankodev.pl.sekankoauth.clientnotification;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface ClientNotificationRepository extends JpaRepository<ClientNotification, UUID> {
    @Query(value = "SELECT id FROM client_notification WHERE next_attempt_at <= :now ORDER BY next_attempt_at LIMIT :limit",
            nativeQuery = true)
    List<UUID> findDueIds(Instant now, int limit);

    /**
     * Locks the row for the current transaction, or returns nothing when another instance is delivering it already
     * or it is no longer due (delivered or rescheduled in the meantime).
     */
    @Query(value = "SELECT * FROM client_notification WHERE id = :id AND next_attempt_at <= :now FOR UPDATE SKIP LOCKED",
            nativeQuery = true)
    Optional<ClientNotification> lockIfDue(UUID id, Instant now);

    /**
     * Deletes the notifications queued before {@code cutoff} (given up), in the current transaction.
     *
     * @return how many were deleted
     */
    @Modifying
    @Query("DELETE FROM ClientNotification n WHERE n.createdAt < :cutoff")
    int deleteCreatedBefore(Instant cutoff);
}

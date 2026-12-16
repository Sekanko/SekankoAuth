package sekankodev.pl.sekankoauth.audit.repository;

import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import sekankodev.pl.sekankoauth.audit.model.SecurityEvent;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Repository
public interface SecurityEventRepository extends JpaRepository<SecurityEvent, UUID> {
    /**
     * Newest first; the page limits the number of rows.
     */
    List<SecurityEvent> findByUserIdOrderByCreatedAtDesc(UUID userId, Pageable page);

    @Modifying
    @Query("DELETE FROM SecurityEvent e WHERE e.createdAt < :before")
    int deleteOlderThan(@Param("before") Instant before);
}

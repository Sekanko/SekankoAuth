package sekankodev.pl.sekankoauth.user;

import org.springframework.data.jpa.repository.EntityGraph;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
public interface SekankoUserRepository extends JpaRepository<SekankoUser, UUID> {
    @EntityGraph(attributePaths = "roles")
    Optional<SekankoUser> findByLogin(String login);
    boolean existsByUsername(String username);
    boolean existsByEmail(String email);
    boolean existsByLogin(String login);

    @Query("""
            SELECT CASE WHEN COUNT(u) > 0 THEN true ELSE false END
            FROM SekankoUser u
            WHERE u.login = :login
               OR u.username = :username
               OR u.email = :email
            """)
    boolean existsByLoginOrUsernameOrEmail(
       @Param("login") String login,
       @Param("username") String username,
       @Param("email") String email
    );

    @EntityGraph(attributePaths = "roles")
    Optional<SekankoUser> findByDiscordId(String discordId);

    /**
     * Locks the user row until the end of the transaction (serializes concurrent actions on one account).
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT u FROM SekankoUser u WHERE u.id = :id")
    Optional<SekankoUser> findByIdForUpdate(@Param("id") UUID id);
}

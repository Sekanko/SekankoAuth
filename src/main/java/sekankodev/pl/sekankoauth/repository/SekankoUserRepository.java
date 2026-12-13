package sekankodev.pl.sekankoauth.repository;

import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import sekankodev.pl.sekankoauth.model.SekankoUser;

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
}

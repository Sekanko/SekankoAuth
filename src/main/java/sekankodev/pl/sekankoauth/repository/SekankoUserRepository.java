package sekankodev.pl.sekankoauth.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import sekankodev.pl.sekankoauth.model.SekankoUser;

import java.util.Optional;
import java.util.UUID;

@Repository
public interface SekankoUserRepository extends JpaRepository<SekankoUser, UUID> {
    Optional<SekankoUser> findByLogin(String login);
    boolean existsByUsername(String username);
    boolean existsByEmail(String email);
    boolean existsByLogin(String login);

    Optional<SekankoUser> findByDiscordId(String discordId);
}

package sekankodev.pl.sekankoauth.user.repository;

import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.EntityGraph;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import sekankodev.pl.sekankoauth.user.dto.EmailRecipient;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface SekankoUserRepository extends JpaRepository<SekankoUser, UUID> {
    /**
     * Case-insensitive (logins are unique regardless of letter case); matches the index on lower(login).
     */
    @EntityGraph(attributePaths = "roles")
    @Query("SELECT u FROM SekankoUser u WHERE lower(u.login) = lower(:login)")
    Optional<SekankoUser> findByLogin(@Param("login") String login);

    boolean existsByUsername(String username);

    /**
     * Whether any account has the role (for the one-shot admin bootstrap).
     */
    boolean existsByRoles_Name(String roleName);

    /**
     * Only a verified address belongs to an account; unverified ones may repeat.
     */
    boolean existsByEmailAndEmailVerifiedTrue(String email);

    boolean existsByEmailAndEmailVerifiedTrueAndIdNot(String email, UUID id);

    /**
     * Account that owns the address (verified), for the password reset.
     */
    Optional<SekankoUser> findByEmailAndEmailVerifiedTrue(String email);

    @Query("""
            SELECT CASE WHEN COUNT(u) > 0 THEN true ELSE false END
            FROM SekankoUser u
            WHERE lower(u.login) = lower(:login)
            """)
    boolean existsByLogin(@Param("login") String login);

    /**
     * Login (case-insensitive), username or verified e-mail already taken.
     */
    @Query("""
            SELECT CASE WHEN COUNT(u) > 0 THEN true ELSE false END
            FROM SekankoUser u
            WHERE lower(u.login) = lower(:login)
               OR u.username = :username
               OR (u.email = :email AND u.emailVerified = true)
            """)
    boolean existsByLoginOrUsernameOrEmail(
       @Param("login") String login,
       @Param("username") String username,
       @Param("email") String email
    );

    @EntityGraph(attributePaths = "roles")
    Optional<SekankoUser> findByDiscordId(String discordId);

    /**
     * Admin search: login, username or e-mail containing {@code query} (case-insensitive), newest accounts first.
     * An empty query lists the newest accounts. Roles are loaded in batches (see {@code SekankoUser#roles}): a fetch
     * join with a page limit would make Hibernate page in memory.
     */
    @Query("""
            SELECT u FROM SekankoUser u
            WHERE :query = ''
               OR lower(u.login) LIKE concat('%', :query, '%')
               OR lower(u.username) LIKE concat('%', :query, '%')
               OR u.email LIKE concat('%', :query, '%')
            ORDER BY u.createdAt DESC
            """)
    List<SekankoUser> search(@Param("query") String query, Pageable page);

    /**
     * Locks the user row until the end of the transaction (serializes concurrent actions on one account).
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT u FROM SekankoUser u WHERE u.id = :id")
    Optional<SekankoUser> findByIdForUpdate(@Param("id") UUID id);

    /**
     * Removes an address confirmed by {@code ownerId} from every other account, where it can only be unverified
     * (current or pending address). Pending changes of the owner are flushed first.
     */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            UPDATE SekankoUser u
            SET u.email = CASE WHEN u.email = :email THEN NULL ELSE u.email END,
                u.pendingEmail = CASE WHEN u.pendingEmail = :email THEN NULL ELSE u.pendingEmail END
            WHERE u.id <> :ownerId
              AND ((u.email = :email AND u.emailVerified = false) OR u.pendingEmail = :email)
            """)
    int releaseUnverifiedEmail(@Param("email") String email, @Param("ownerId") UUID ownerId);

    /**
     * Accounts that cannot log in without a confirmed address: e-mail set but never confirmed, not linked to Discord
     * (a Discord login needs no address), with a local password (an account without one is a Discord account), created
     * before {@code createdBefore}. There is no last-login column, so the age is that of the account.
     */
    @Query("""
            SELECT u FROM SekankoUser u
            WHERE u.email IS NOT NULL AND u.emailVerified = false AND u.discordId IS NULL AND u.password IS NOT NULL
              AND u.createdAt < :createdBefore
            """)
    List<SekankoUser> findUnverifiedCreatedBefore(@Param("createdBefore") Instant createdBefore);

    /**
     * Accounts with a confirmed e-mail address (blocked ones included): the recipients of service messages.
     */
    @Query("SELECT COUNT(u) FROM SekankoUser u WHERE u.email IS NOT NULL AND u.emailVerified = true")
    long countWithVerifiedEmail();

    /**
     * The next page of {@link #countWithVerifiedEmail() accounts with a confirmed address} after {@code afterId}, by id,
     * so pages stay stable while accounts are added or deleted.
     */
    @Query("""
            SELECT new sekankodev.pl.sekankoauth.user.dto.EmailRecipient(u.id, u.email) FROM SekankoUser u
            WHERE u.email IS NOT NULL AND u.emailVerified = true AND u.id > :afterId
            ORDER BY u.id
            """)
    List<EmailRecipient> findVerifiedEmailsAfter(@Param("afterId") UUID afterId, Pageable page);
}

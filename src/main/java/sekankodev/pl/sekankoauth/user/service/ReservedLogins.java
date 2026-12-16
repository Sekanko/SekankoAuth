package sekankodev.pl.sekankoauth.user.service;

/**
 * Logins that cannot be registered because they would be confused with something else. The user package only
 * asks; the sources of reserved names (e.g. OAuth2 client ids in authserver) implement it, so user does not depend
 * on the authorization server.
 */
public interface ReservedLogins {
    boolean isReserved(String login);
}

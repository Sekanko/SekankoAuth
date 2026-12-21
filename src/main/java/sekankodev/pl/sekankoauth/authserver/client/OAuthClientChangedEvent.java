package sekankodev.pl.sekankoauth.authserver.client;

/**
 * Published after an administrator changed an OAuth2 client (created, updated, secret reset, enabled, disabled).
 * Not tied to a transaction. Never carries a secret.
 *
 * @param change short description, e.g. "created (public)"
 * @param actor  the administrator
 */
public record OAuthClientChangedEvent(String clientId, String change, String actor) {
}

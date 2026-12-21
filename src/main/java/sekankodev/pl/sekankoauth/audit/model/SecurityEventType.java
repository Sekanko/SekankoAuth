package sekankodev.pl.sekankoauth.audit.model;

/**
 * Kinds of entries in the security event log. Stored by name, so a constant must not be renamed.
 */
public enum SecurityEventType {
    LOGIN_SUCCESS,
    LOGIN_FAILURE,
    PASSWORD_CHANGED,
    PASSWORD_RESET,
    PASSWORD_INVALIDATED,
    EMAIL_CHANGE_REQUESTED,
    EMAIL_CHANGED,
    DISCORD_LINKED,
    DISCORD_UNLINKED,
    ACCOUNT_BLOCKED,
    ACCOUNT_UNBLOCKED,
    ACCOUNT_DELETED,
    ROLE_GRANTED,
    ROLE_REVOKED,
    CLIENT_ACCESS_REVOKED,
    SESSIONS_REVOKED,
    TERMS_ACCEPTED,
    DATA_EXPORTED,
    ADMIN_CLIENT_CHANGED,
    ANNOUNCEMENT_SENT,
    PASSKEY_REGISTERED,
    PASSKEY_REMOVED
}

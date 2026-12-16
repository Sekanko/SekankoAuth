package sekankodev.pl.sekankoauth.admin.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * The OAuth2 client form of the admin panel. Text fields are parsed and validated by
 * {@link sekankodev.pl.sekankoauth.admin.service.AdminClientService}, so the rules are in one place.
 * <p>
 * A bean with setters, not a record: an unchecked checkbox is missing from the request, which a record constructor
 * would report as a binding error for a primitive; a bean gets the default ({@code false}) from the form field marker.
 * The defaults are those of a new client: confidential, asks for consent, gets the profile and e-mail scopes.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class AdminClientForm {
    /** only used when creating (a client id cannot be changed) */
    private String clientId = "";
    private String clientName = "";
    /** only used when creating (public clients have no secret and cannot get one later) */
    private boolean confidential = true;
    /** one URI per line */
    private String redirectUris = "";
    /** one URI per line, may be empty */
    private String postLogoutRedirectUris = "";
    /** where the account deletion notification is sent, empty for none */
    private String accountDeletionNotificationUri = "";
    private boolean profileScope = true;
    private boolean emailScope = true;
    /** {@code <resource>.<permission>} scopes separated by spaces, commas or new lines */
    private String customScopes = "";
    private boolean requireConsent = true;
    /** name of the role a user needs to use the client, empty for any user */
    private String requiredRole = "";
    private boolean disabled = false;

    /**
     * A new client.
     */
    public static AdminClientForm blank() {
        return new AdminClientForm();
    }
}

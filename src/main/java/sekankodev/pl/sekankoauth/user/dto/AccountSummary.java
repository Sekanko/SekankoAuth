package sekankodev.pl.sekankoauth.user.dto;

/**
 * Data for the /account page.
 *
 * @param unverifiedEmail the user's e-mail if it still needs verification, otherwise {@code null}
 */
public record AccountSummary(String displayName, String unverifiedEmail) {
}

package sekankodev.pl.sekankoauth.user.event;

/**
 * Published after a user accepted the current terms.
 *
 * @param version the version of the terms accepted
 */
public record TermsAcceptedEvent(String login, String version) {
}

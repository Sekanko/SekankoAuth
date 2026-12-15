package sekankodev.pl.sekankoauth.user.event;

/**
 * Published when a user downloaded the export of their personal data. Not tied to a transaction.
 */
public record PersonalDataExportedEvent(String login) {
}

package sekankodev.pl.sekankoauth.user.event;

/**
 * Published when someone tried to register with the verified e-mail address of an existing account. Nothing is
 * created and the registrant is not told; the owner is warned at the address.
 */
public record RegistrationOnTakenEmailEvent(String email, String displayName) {
}

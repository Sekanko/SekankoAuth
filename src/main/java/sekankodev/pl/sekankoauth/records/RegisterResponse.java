package sekankodev.pl.sekankoauth.records;

public record RegisterResponse(String message) {
    public static final RegisterResponse SUCCESS = new RegisterResponse("User registered successfully");
    public static final RegisterResponse FAILURE = new RegisterResponse("User registration failed");
}

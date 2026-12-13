package sekankodev.pl.sekankoauth.records;

public record RegisterResponse(String message) {
    public static final RegisterResponse SUCCESS = new RegisterResponse("User registered successfully");
}

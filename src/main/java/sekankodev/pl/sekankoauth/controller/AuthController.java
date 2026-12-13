package sekankodev.pl.sekankoauth.controller;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import sekankodev.pl.sekankoauth.records.RegisterRequest;
import sekankodev.pl.sekankoauth.records.RegisterResponse;
import sekankodev.pl.sekankoauth.service.SekankoUserDetailService;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
@CrossOrigin(origins = "*", maxAge = 3600)
public class AuthController {
    private final SekankoUserDetailService userService;

    @PostMapping("/register")
    public ResponseEntity<RegisterResponse> register(@Valid @RequestBody RegisterRequest request) {
        return ResponseEntity.ok(userService.register(request));
    }


}

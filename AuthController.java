package edu.nu.owaspapivulnlab.web;

import jakarta.validation.Valid; // FIX (Task 6): New import for DTO validation
import jakarta.validation.constraints.Email; // FIX (Task 6): New import for DTO validation
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.crypto.password.PasswordEncoder; // FIX (Task 1): New import for password hashing
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import edu.nu.owaspapivulnlab.service.JwtService;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {
    private final AppUserRepository users;
    private final JwtService jwt;
    private final PasswordEncoder passwordEncoder; // FIX (Task 1): New field

    // FIX (Task 1): Inject PasswordEncoder
    public AuthController(AppUserRepository users, JwtService jwt, PasswordEncoder passwordEncoder) {
        this.users = users;
        this.jwt = jwt;
        this.passwordEncoder = passwordEncoder;
    }

    // FIX (Task 6): New DTO for signup to prevent Mass Assignment of 'role'/'isAdmin'
    public static class SignupReq {
        @NotBlank private String username;
        @NotBlank private String password;
        @NotBlank @Email private String email; // FIX (Task 9 - implicit): Add email format validation

        // Getters and setters omitted for brevity, but should be present if not using Lombok @Value
        public String getUsername() { return username; }
        public String getPassword() { return password; }
        public String getEmail() { return email; }
        public void setUsername(String username) { this.username = username; }
        public void setPassword(String password) { this.password = password; }
        public void setEmail(String email) { this.email = email; }
    }

    public static class LoginReq {
        @NotBlank
        private String username;
        @NotBlank
        private String password;

        public LoginReq() {}
        public LoginReq(String username, String password) {
            this.username = username;
            this.password = password;
        }

        public String username() { return username; }
        public String password() { return password; }

        public void setUsername(String username) { this.username = username; }
        public void setPassword(String password) { this.password = password; }
    }

    public static class TokenRes {
        private String token;
        public TokenRes() {}
        public TokenRes(String token) { this.token = token; }
        public String getToken() { return token; }
        public void setToken(String token) { this.token = token; }
    }

    // FIX (Task 1): Add new public registration/signup endpoint
    @PostMapping("/signup")
    public ResponseEntity<?> register(@Valid @RequestBody SignupReq req) {
        // FIX (Task 9): Input validation check for existing user (business logic)
        if (users.findByUsername(req.getUsername()).isPresent()) {
            // FIX (Task 8 - implicit): Return non-detailed error
            return ResponseEntity.badRequest().body(Map.of("error", "Username already exists"));
        }

        // FIX (Task 1, 6): Hash password; explicitly set default safe roles/flags to prevent Mass Assignment
        AppUser newUser = AppUser.builder()
                .username(req.getUsername())
                .password(passwordEncoder.encode(req.getPassword()))
                .email(req.getEmail())
                .role("USER")      // Safe default role
                .isAdmin(false)    // Safe default admin status
                .build();

        users.save(newUser);
        return ResponseEntity.ok().body(Map.of("message", "User registered successfully"));
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginReq req) {
        // FIX (Task 5: conceptual): Rate limiting should be applied here

        AppUser user = users.findByUsername(req.username()).orElse(null);
        
        // FIX (Task 1): Use passwordEncoder.matches for secure password check
        if (user != null && passwordEncoder.matches(req.password(), user.getPassword())) {
            Map<String, Object> claims = new HashMap<>();
            claims.put("role", user.getRole());
            
            // FIX (Task 3): Add user ID to JWT for BOLA checks in controllers
            claims.put("userId", user.getId()); 
            // VULN removed: isAdmin claim is removed/ignored by JwtFilter (Task 7) to prevent elevation

            String token = jwt.issue(user.getUsername(), claims);
            return ResponseEntity.ok(new TokenRes(token));
        }
        
        // FIX (Task 8 - implicit): Return generic 401
        Map<String, String> error = new HashMap<>();
        error.put("error", "invalid credentials");
        return ResponseEntity.status(401).body(error);
    }
}
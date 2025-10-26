package edu.nu.owaspapivulnlab.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors; // FIX (Task 4): New import for DTO streaming

@RestController
@RequestMapping("/api/users")
public class UserController {
    private final AppUserRepository users;

    public UserController(AppUserRepository users) {
        this.users = users;
    }
    
    // FIX (Task 3): Helper to get current user ID
    private Long getCurrentUserId() {
        String username = SecurityContextHolder.getContext().getAuthentication().getName();
        return users.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("Authenticated user not found"))
                .getId();
    }
    
    // FIX (Task 4): DTO for safe AppUser response (nested class to avoid new file)
    public static class AppUserRes {
        private final Long id;
        private final String username;
        private final String email;
        // password, role, and isAdmin are deliberately omitted (Task 4)

        public AppUserRes(Long id, String username, String email) {
            this.id = id;
            this.username = username;
            this.email = email;
        }

        public static AppUserRes fromModel(AppUser user) {
            return new AppUserRes(user.getId(), user.getUsername(), user.getEmail());
        }

        public Long getId() { return id; }
        public String getUsername() { return username; }
        public String getEmail() { return email; }
    }
    
    // FIX (Task 6): DTO to prevent Mass Assignment of role/isAdmin (nested class to avoid new file)
    public static class UserCreateReq {
        @NotBlank private String username;
        @NotBlank private String password;
        @NotBlank @Email private String email;

        public String getUsername() { return username; }
        public String getPassword() { return password; }
        public String getEmail() { return email; }
        public void setUsername(String username) { this.username = username; }
        public void setPassword(String password) { this.password = password; }
        public void setEmail(String email) { this.email = email; }
    }


    // VULNERABILITY(API1: BOLA/IDOR)
    @GetMapping("/{id}")
    // FIX (Task 3, 4): Enforce ownership and return DTO
    public AppUserRes get(@PathVariable Long id) {
        Long currentUserId = getCurrentUserId();
        
        // FIX (Task 3): BOLA check: user can only fetch their own profile
        if (!id.equals(currentUserId)) {
            // FIX (Task 8/3): Throw generic exception for BOLA prevention
            throw new RuntimeException("User not found or access denied");
        }
        
        AppUser user = users.findById(id).orElseThrow(() -> new RuntimeException("User not found"));
        // FIX (Task 4): Return DTO to hide sensitive fields
        return AppUserRes.fromModel(user); 
    }

    // VULNERABILITY(API6: Mass Assignment)
    @PostMapping
    // FIX (Task 6): Use DTO and explicitly set safe defaults. This endpoint should typically require ADMIN role (Task 5).
    public ResponseEntity<AppUserRes> create(@Valid @RequestBody UserCreateReq req) {
        // FIX (Task 9 - implicit): Check for existing user
        if (users.findByUsername(req.getUsername()).isPresent()) {
            throw new IllegalArgumentException("Username already exists.");
        }
        
        // FIX (Task 6): Prevent Mass Assignment - explicitly set safe defaults (Note: password is not hashed here, should be in service or AuthController)
        AppUser newUser = AppUser.builder()
            .username(req.getUsername())
            .password(req.getPassword()) 
            .email(req.getEmail())
            .role("USER")      // Safe default role
            .isAdmin(false)    // Safe default admin status
            .build();
        
        AppUser savedUser = users.save(newUser);
        return ResponseEntity.status(HttpStatus.CREATED).body(AppUserRes.fromModel(savedUser));
    }

    // VULNERABILITY(API9: Improper Inventory + API8 Injection style)
    @GetMapping("/search")
    // FIX (Task 9): Remove vulnerable and abusive search logic.
    public ResponseEntity<String> search(@RequestParam String q) {
        // The repository method is fixed (Task 9), but this endpoint is often too broad, so we disable/restrict its use.
        // If needed, the AdminController should use the fixed search logic.
        return ResponseEntity.status(HttpStatus.NOT_IMPLEMENTED).body("User search is disabled due to potential abuse and excessive data exposure.");
    }

    // VULNERABILITY(API3: Excessive Data Exposure)
    @GetMapping
    // FIX (Task 2/5): This endpoint requires ADMIN role (enforced in SecurityConfig)
    public List<AppUserRes> list() {
        // FIX (Task 4): Return List of DTOs to hide sensitive fields
        return users.findAll().stream()
            .map(AppUserRes::fromModel)
            .collect(Collectors.toList());
    }

    // VULNERABILITY(API5: Broken Function Level Authorization)
    @DeleteMapping("/{id}")
    // FIX (Task 5): Enforce ADMIN-only authorization inside the method (defense in depth)
    public ResponseEntity<?> delete(@PathVariable Long id) {
        boolean isAdmin = SecurityContextHolder.getContext().getAuthentication().getAuthorities().contains(new SimpleGrantedAuthority("ROLE_ADMIN"));
        
        if (!isAdmin) {
             // FIX (Task 8/5): Throw generic exception instead of detailed error
             throw new RuntimeException("Access denied. Admin privileges required."); 
        }

        users.deleteById(id);
        
        // FIX (Task 8): Return minimal response detail
        return ResponseEntity.ok(Map.of("status", "deleted"));
    }
}
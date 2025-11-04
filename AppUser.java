package edu.nu.owaspapivulnlab.model;

import jakarta.persistence.*;
import jakarta.validation.constraints.*;
import lombok.*;
import com.fasterxml.jackson.annotation.JsonIgnore; // FIX (Task 3): New import to hide password in default serialization

@Entity @Data @NoArgsConstructor @AllArgsConstructor @Builder
public class AppUser {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @NotBlank
    private String username;

    // FIX (Task 1): Password must now be stored as a BCrypt hash.
    // FIX (Task 3): Use @JsonIgnore to prevent exposing the hash in any API response 
    // that might accidentally return the full model instead of the DTO (defense in depth).
    @NotBlank
    @JsonIgnore
    private String password;

    // VULNERABILITY(API6: Mass Assignment) is mitigated in the controllers 
    // by using DTOs for input, but the fields remain for ORM/DB persistence.
    // FIX (Task 6 Conceptual): Add @JsonIgnore to further ensure these sensitive fields 
    // are not exposed/modified unintentionally when returning or receiving the full model.
    @JsonIgnore
    private String role;   // e.g., "USER" or "ADMIN"
    
    @JsonIgnore
    private boolean isAdmin;

    @Email
    private String email;
}
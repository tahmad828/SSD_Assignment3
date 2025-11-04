package edu.nu.owaspapivulnlab.model;

import jakarta.persistence.*;
import lombok.*;
import com.fasterxml.jackson.annotation.JsonIgnore; // FIX (Task 3/6): New import

@Entity @Data @NoArgsConstructor @AllArgsConstructor @Builder
public class Account {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    
    // FIX (Task 3/6): Add @JsonIgnore. 
    // This prevents the sensitive ownerUserId from being exposed in API responses 
    // and from being modified by Mass Assignment in a request body.
    @JsonIgnore
    private Long ownerUserId;
    
    private String iban;
    private Double balance;
}

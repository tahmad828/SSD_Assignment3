
package edu.nu.owaspapivulnlab.web;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder; // FIX (Task 3): New import for security context
import org.springframework.web.bind.annotation.*;
import edu.nu.owaspapivulnlab.model.Account;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AccountRepository;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;

import jakarta.validation.Valid; // FIX (Task 9): New import for DTO validation
import jakarta.validation.constraints.NotNull; 
import jakarta.validation.constraints.Positive; 

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.stream.Collectors; // FIX (Task 4): New import for DTO streaming

@RestController
@RequestMapping("/api/accounts")
public class AccountController {

    private final AccountRepository accounts;
    private final AppUserRepository users;

    public AccountController(AccountRepository accounts, AppUserRepository users) {
        this.accounts = accounts;
        this.users = users;
    }

    // FIX (Task 3): Helper method to get the current authenticated user's ID
    private Long getCurrentUserId() {
        // The principal is the username (subject) from the JWT
        String username = SecurityContextHolder.getContext().getAuthentication().getName();
        // Lookup the user to get the ID for BOLA checks
        return users.findByUsername(username)
                // FIX (Task 8 - implicit): Map internal exception to generic 500
                .orElseThrow(() -> new RuntimeException("Authenticated user not found or access denied"))
                .getId();
    }
    
    // FIX (Task 4): DTO for safe Account response (nested class to avoid new file)
    public static class AccountRes {
        private final Long id;
        private final String iban;
        private final Double balance;
        // ownerUserId is deliberately omitted (Task 4)

        public AccountRes(Long id, String iban, Double balance) {
            this.id = id;
            this.iban = iban;
            this.balance = balance;
        }

        public static AccountRes fromModel(Account account) {
            return new AccountRes(account.getId(), account.getIban(), account.getBalance());
        }

        public Long getId() { return id; }
        public String getIban() { return iban; }
        public Double getBalance() { return balance; }
    }
    
    // FIX (Task 9): Request DTO for transfer validation (nested class to avoid new file)
    public static class TransferReq {
        @NotNull(message = "Amount is required")
        @Positive(message = "Transfer amount must be positive")
        private Double amount;
        
        public Double getAmount() { return amount; }
        public void setAmount(Double amount) { this.amount = amount; }
    }


    // VULNERABILITY(API1: BOLA) - no check whether account belongs to caller
    @GetMapping("/{id}/balance")
    public Double balance(@PathVariable Long id) {
        Long currentUserId = getCurrentUserId(); // FIX (Task 3): Get current user ID
        
        Account a = accounts.findById(id).orElseThrow(() -> new RuntimeException("Account not found"));
        
        // FIX (Task 3): BOLA check: enforce ownership. User can only access their own account.
        if (!a.getOwnerUserId().equals(currentUserId)) {
            // FIX (Task 8/3): Throw a generic exception to avoid account ID enumeration (BOLA fix)
            throw new RuntimeException("Account not found or access denied");
        }
        
        return a.getBalance();
    }

    // VULNERABILITY(API4: Unrestricted Resource Consumption) - no rate limiting on transfer
    @PostMapping("/{id}/transfer")
    // FIX (Task 9): Use @Valid and DTO to enforce input validation. Remove @RequestParam Double amount
    public ResponseEntity<?> transfer(@PathVariable Long id, @Valid @RequestBody TransferReq req) { 
        // FIX (Task 5: conceptual): Rate limiting should be applied here

        Long currentUserId = getCurrentUserId(); // FIX (Task 3): Get current user ID
        
        Account a = accounts.findById(id).orElseThrow(() -> new RuntimeException("Account not found"));

        // FIX (Task 3): BOLA check: enforce ownership before performing transfer
        if (!a.getOwnerUserId().equals(currentUserId)) {
            // FIX (Task 8/3): Throw a generic exception to avoid account ID enumeration (BOLA fix)
            throw new RuntimeException("Account not found or access denied");
        }
        
        // FIX (Task 9): Business logic validation checks (reject insufficient funds)
        if (a.getBalance() < req.getAmount()) {
             // FIX (Task 8): Throw IllegalArgumentException for controlled BAD_REQUEST response
             throw new IllegalArgumentException("Insufficient funds for transfer.");
        }
        
        // FIX (Task 9): Max Limit Check 
        if (req.getAmount() > 50000.0) { // Enforce a realistic server-side limit
            throw new IllegalArgumentException("Transfer amount exceeds the maximum limit of 50000.");
        }

        a.setBalance(a.getBalance() - req.getAmount());
        accounts.save(a);
        
        Map<String, Object> response = new HashMap<>();
        response.put("status", "ok");
        // FIX (Task 4): Do not return the Account model directly, but a safe balance value
        response.put("remaining", a.getBalance()); 
        return ResponseEntity.ok(response);
    }

    // Safe-ish helper to view my accounts
    @GetMapping("/mine")
    public Object mine(Authentication auth) {
        AppUser me = users.findByUsername(auth != null ? auth.getName() : "anonymous").orElse(null);
        if (me == null) return Collections.emptyList();
        
        // FIX (Task 4): Convert Account models to safe AccountRes DTOs to hide ownerUserId
        return accounts.findByOwnerUserId(me.getId()).stream()
                .map(AccountRes::fromModel)
                .collect(Collectors.toList());
    }
}

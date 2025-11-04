package edu.nu.owaspapivulnlab.service;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys; // FIX (Task 7): New import for modern JWT key handling
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey; // FIX (Task 7): New import for SecretKey
import java.nio.charset.StandardCharsets; // FIX (Task 7): New import for character encoding
import java.util.Date;
import java.util.Map;

@Service
public class JwtService {

    // FIX (Task 7): Use SecretKey for secure signing. 
    private final SecretKey key; 

    @Value("${app.jwt.ttl-seconds:3600}") // FIX (Task 7): Use shorter default TTL if not set (e.g., 1 hour)
    private long ttlSeconds;
    
    @Value("${app.jwt.issuer:owasp-lab}") // FIX (Task 7): Add default issuer (must be set in properties)
    private String issuer;
    
    @Value("${app.jwt.audience:web,mobile}") // FIX (Task 7): Add default audience (must be set in properties)
    private String audience;

    // FIX (Task 7): Constructor to initialize SecretKey from strong secret (at least 256 bits)
    public JwtService(@Value("${app.jwt.secret}") String secret) {
        // Ensure secret is long enough (e.g., 32 characters for 256-bit key)
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    }

    // VULNERABILITY(API8): HS256 with trivial key, long TTL, missing issuer/audience
    public String issue(String subject, Map<String, Object> claims) {
        long now = System.currentTimeMillis();
        
        // FIX (Task 7): Add issuer, audience, and use the SecretKey
        return Jwts.builder()
                .setSubject(subject)
                .addClaims(claims)
                .setIssuedAt(new Date(now))
                // FIX (Task 7): Apply short TTL
                .setExpiration(new Date(now + ttlSeconds * 1000))
                .setIssuer(issuer) // FIX (Task 7): Set issuer
                .setAudience(audience) // FIX (Task 7): Set audience
                .signWith(key, SignatureAlgorithm.HS256) // FIX (Task 7): Use SecretKey and modern API
                .compact();
    }
}




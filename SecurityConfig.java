package edu.nu.owaspapivulnlab.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.filter.OncePerRequestFilter;
import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys; // FIX (Task 7): New import for modern JWT key handling
import io.jsonwebtoken.security.SignatureException; // FIX (Task 7): New import for specific exception handling
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder; // FIX (Task 1): New import for password hashing
import org.springframework.security.crypto.password.PasswordEncoder; // FIX (Task 1): New import for password hashing
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter; // New import for filter placement

import javax.crypto.SecretKey; // FIX (Task 7): New import for SecretKey
import java.io.IOException;
import java.nio.charset.StandardCharsets; // FIX (Task 7): New import for character encoding
import java.util.Collections;

@Configuration
public class SecurityConfig {

    @Value("${app.jwt.secret}")
    private String secret;
    
    // FIX (Task 1): Add BCryptPasswordEncoder bean for strong password hashing
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    // FIX (Task 2): Tighten Access Control, enforce role checks, and fix antMatchers order
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        
        http.csrf(csrf -> csrf.disable()); 
        http.sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS));

        // FIX (Task 7/2): Insert the hardened JWT filter
        http.addFilterBefore(new JwtFilter(secret), UsernamePasswordAuthenticationFilter.class);

        http.authorizeHttpRequests(reg -> reg
                // FIX (Task 2): Public/Auth endpoints remain accessible (including new /signup)
                .requestMatchers("/api/auth/**", "/h2-console/**").permitAll()
                
                // FIX (Task 2): Enforce role check on admin endpoints (MUST be before general authenticated rule)
                .requestMatchers("/api/admin/**").hasRole("ADMIN")
                
                // VULNERABILITY REMOVED: .requestMatchers(HttpMethod.GET, "/api/**").permitAll()
                
                // FIX (Task 2): All remaining endpoints now require a valid token
                .anyRequest().authenticated() 
        );
        
        // Fix for H2 console frame options (if you use it)
        http.headers(headers -> headers.frameOptions(frameOptions -> frameOptions.disable()));
        
        return http.build();
    }

    // Minimal JWT filter (VULNERABILITY: weak validation - no audience, issuer checks; long TTL)
    static class JwtFilter extends OncePerRequestFilter {
        private final SecretKey key; // FIX (Task 7): Use SecretKey for secure signing
        
        // FIX (Task 7): Load secret as SecretKey
        JwtFilter(String secret) { 
            this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            String auth = request.getHeader("Authorization");
            if (auth != null && auth.startsWith("Bearer ")) {
                String token = auth.substring(7);
                try {
                    // FIX (Task 7): Add strict validation for issuer and audience
                    Claims c = Jwts.parserBuilder()
                            .requireIssuer("owasp-lab") // FIX (Task 7): Require correct issuer
                            .requireAudience("web", "mobile") // FIX (Task 7): Require correct audience
                            .setSigningKey(key).build() // FIX (Task 7): Use SecretKey and strict validation
                            .parseClaimsJws(token).getBody();
                            
                    String user = c.getSubject(); 
                    String role = (String) c.get("role");
                    
                    // FIX (Task 6/7): isAdmin claim is deliberately ignored here to prevent privilege escalation via JWT spoofing
                    
                    UsernamePasswordAuthenticationToken authn = new UsernamePasswordAuthenticationToken(user, null,
                            role != null ? Collections.singletonList(new SimpleGrantedAuthority("ROLE_" + role)) : Collections.emptyList());
                    SecurityContextHolder.getContext().setAuthentication(authn);
                    
                } catch (ExpiredJwtException | SignatureException | MalformedJwtException e) {
                    // FIX (Task 7/8): Do NOT swallow token errors. Log (Task 8: conceptual) and send 401.
                    response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                    return;
                } catch (JwtException e) {
                    // Catch other JWT parsing errors (e.g., invalid claims like audience/issuer mismatch)
                    response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                    return;
                } 
            }
            chain.doFilter(request, response);
        }
    }
}
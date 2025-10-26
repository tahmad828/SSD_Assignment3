


package edu.nu.owaspapivulnlab.repo;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param; // FIX (Task 9): New import for named parameter
import edu.nu.owaspapivulnlab.model.AppUser;

import java.util.List;
import java.util.Optional;

public interface AppUserRepository extends JpaRepository<AppUser, Long> {
    Optional<AppUser> findByUsername(String username);

    // VULNERABILITY(API9: Improper Inventory/SQLi exemplar)
    // FIX (Task 9): Replace positional parameter (?1) with named parameter (:q) for robust parameter binding, preventing JPQL injection.
    @Query("select u from AppUser u where u.username like %:q% or u.email like %:q%")
    List<AppUser> search(@Param("q") String q);
}
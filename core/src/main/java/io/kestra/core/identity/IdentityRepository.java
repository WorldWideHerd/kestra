package io.kestra.core.identity;

import java.time.Instant;
import java.util.Optional;

import io.kestra.core.repositories.ArrayListTotal;

public interface IdentityRepository {
    Optional<LocalUser> findById(String id);

    Optional<LocalUser> findByEmail(String email);

    ArrayListTotal<LocalUser> findAll(int page, int size);

    /** Returns false when the id or normalized email already exists; never overwrites an account. */
    boolean create(LocalUser user);

    /** Compares authVersion before updating, so a concurrent password change cannot be overwritten. */
    boolean update(LocalUser user, String expectedAuthVersion);

    void createSession(LocalSession session);

    /** Resolves only unexpired sessions for enabled accounts with the same current authVersion. */
    Optional<LocalUser> findSessionUser(String tokenHash, Instant now);

    void deleteSession(String tokenHash);

    void deleteExpiredSessions(Instant now);
}

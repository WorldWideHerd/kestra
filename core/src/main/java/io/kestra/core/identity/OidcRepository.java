package io.kestra.core.identity;

import java.time.Instant;
import java.util.Optional;

import io.kestra.core.repositories.ArrayListTotal;

public interface OidcRepository {
    void createFlow(OidcFlow flow);

    /** Consumes an unexpired flow once, only for the matching browser and provider, across all webservers. */
    Optional<OidcFlow> consumeFlow(String stateHash, String browserHash, String providerId, Instant now);

    void deleteExpiredFlows(Instant now);

    Optional<ExternalIdentity> findIdentity(String issuer, String subject);

    ArrayListTotal<ExternalIdentity> findByUser(String userId, int page, int size);

    /** Links exclusively and rotates authVersion atomically; rejects owners, disabled users, and stale versions. */
    Optional<LocalUser> link(ExternalIdentity identity, String expectedAuthVersion);

    /** Removes only the caller's binding and rotates authVersion in the same transaction. */
    Optional<LocalUser> unlink(String userId, String identityId, String expectedAuthVersion);
}

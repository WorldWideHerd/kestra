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

    /** Reads the binding and account credential version from the same database snapshot. */
    Optional<LocalUser> findUserByIdentity(String issuer, String subject);

    ArrayListTotal<ExternalIdentity> findByUser(String userId, int page, int size);

    /** Links and rotates authVersion atomically with a live initiating session; rejects unavailable accounts and stale versions. */
    Optional<LocalUser> link(ExternalIdentity identity, String expectedAuthVersion, String sessionHash, Instant now);

    /** Removes only the caller's binding and rotates authVersion in the same transaction. */
    Optional<LocalUser> unlink(String userId, String identityId, String expectedAuthVersion);
}

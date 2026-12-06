package io.kestra.core.identity;

import java.time.Instant;
import java.util.Optional;

import io.kestra.core.repositories.ArrayListTotal;

public interface ServiceAccountRepository {
    Optional<LocalServiceAccount> find(String id);
    ArrayListTotal<LocalServiceAccount> list(int page, int size);
    void create(LocalServiceAccount account);
    boolean update(LocalServiceAccount account, String expectedVersion);
    boolean delete(String id, String expectedVersion);
    ArrayListTotal<ServiceAccountToken> tokens(String accountId, int page, int size);
    Optional<ServiceAccountToken> token(String accountId, String id);

    /** Locks the account and checks its version before issuing or atomically rotating a credential. */
    boolean issue(ServiceAccountToken token, String replacing, Instant now);
    /** Returns true for an existing token even when it has already been revoked. */
    boolean revoke(String accountId, String id, Instant now);
    Optional<ServiceAccountCredentials> authenticate(String hash, Instant now);
    /** Revalidates a credential id from trusted request context; this does not authenticate external credentials. */
    Optional<ServiceAccountCredentials> credentials(String accountId, String tokenId, Instant now);
}

package io.kestra.core.secret;

import java.util.List;
import java.util.Optional;

import io.kestra.core.models.AccessScope;
import io.kestra.core.models.QueryFilter;
import io.kestra.core.repositories.ArrayListTotal;

public interface ManagedSecretRepository {
    Optional<EncryptedSecret> find(String tenantId, String namespace, String key);

    /** Applies namespace permissions and filters before counting or paginating metadata. */
    ArrayListTotal<SecretMetadata> search(String tenantId, AccessScope scope, List<QueryFilter> filters, int page, int size);

    boolean create(EncryptedSecret secret);

    /** Atomically replaces a matching version; a concurrent edit or deletion returns false. */
    boolean update(EncryptedSecret secret, String expectedVersion);

    boolean delete(String tenantId, String namespace, String key, String expectedVersion);

    /** Returns at most size records after a stable id cursor whose encryption key needs rotation. */
    List<EncryptedSecret> rotationBatch(String tenantId, String activeKey, String afterId, int size);
}

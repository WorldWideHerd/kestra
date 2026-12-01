package io.kestra.repository.h2;

import java.util.Optional;

import org.jooq.Condition;

import io.kestra.core.audit.AuditService;

import io.kestra.core.models.namespaces.files.NamespaceFileMetadata;
import io.kestra.core.repositories.RepositoryBean;
import io.kestra.jdbc.repository.AbstractJdbcNamespaceFileMetadataRepository;

import jakarta.inject.Inject;
import jakarta.inject.Named;

@RepositoryBean
@H2RepositoryEnabled
public class H2NamespaceFileMetadataRepository extends AbstractJdbcNamespaceFileMetadataRepository {
    @Inject
    public H2NamespaceFileMetadataRepository(@Named("namespaceFileMetadata") H2Repository<NamespaceFileMetadata> repository, Optional<AuditService> audit) {
        super(repository, audit);
    }

    @Override
    protected Condition findCondition(String query) {
        return H2NamespaceFileMetadataRepositoryService.findCondition(jdbcRepository, query);
    }
}

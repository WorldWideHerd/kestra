package io.kestra.jdbc.repository;

import java.time.Instant;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import org.jooq.Condition;
import org.jooq.Field;
import org.jooq.Record;
import org.jooq.Table;
import org.jooq.exception.IntegrityConstraintViolationException;
import org.jooq.impl.DSL;

import io.kestra.core.models.AccessScope;
import io.kestra.core.models.QueryFilter;
import io.kestra.core.repositories.ArrayListTotal;
import io.kestra.core.repositories.RepositoryBean;
import io.kestra.core.secret.EncryptedSecret;
import io.kestra.core.secret.ManagedSecretConfiguration;
import io.kestra.core.secret.ManagedSecretRepository;
import io.kestra.core.secret.SecretIdentifiers;
import io.kestra.core.secret.SecretMetadata;
import io.kestra.core.validations.validator.TenantIdValidator;
import io.kestra.jdbc.JooqDSLContextWrapper;
import io.kestra.jdbc.runner.JdbcRepositoryEnabled;

import io.micronaut.context.annotation.Requires;

@RepositoryBean
@JdbcRepositoryEnabled
@Requires(property = ManagedSecretConfiguration.ENABLED, value = "true")
public class JdbcManagedSecretRepository implements ManagedSecretRepository {
    private static final Table<?> SECRETS = DSL.table(DSL.name("managed_secrets"));
    private static final Field<String> ID = text("id");
    private static final Field<String> TENANT = text("tenant_id");
    private static final Field<String> NAMESPACE = text("namespace");
    private static final Field<String> KEY = text("key");
    private static final Field<String> DESCRIPTION = text("description");
    private static final Field<String> VERSION = text("version");
    private static final Field<String> KEY_ID = text("key_id");
    private static final Field<String> CIPHERTEXT = text("ciphertext");
    private static final Field<Long> CREATED = DSL.field(DSL.name("created_at"), Long.class);
    private static final Field<Long> UPDATED = DSL.field(DSL.name("updated_at"), Long.class);
    private final JooqDSLContextWrapper database;

    public JdbcManagedSecretRepository(JooqDSLContextWrapper database) {
        this.database = database;
    }

    @Override
    public Optional<EncryptedSecret> find(String tenantId, String namespace, String key) {
        String id = SecretIdentifiers.id(tenantId, namespace, key);
        return database.transactionResult(config -> DSL.using(config).selectFrom(SECRETS).where(ID.eq(id))
            .and(tenant(tenantId)).and(CaseSensitiveMatch.eq(NAMESPACE, namespace)).and(CaseSensitiveMatch.eq(KEY, SecretIdentifiers.key(key)))
            .fetchOptional().map(JdbcManagedSecretRepository::secret));
    }

    @Override
    public ArrayListTotal<SecretMetadata> search(String tenantId, AccessScope scope, List<QueryFilter> filters, int page, int size) {
        long offset = ((long) page - 1) * size;
        if (page < 1 || size < 1 || size > 1000 || offset > Integer.MAX_VALUE) throw new IllegalArgumentException("The requested secret page is invalid.");
        List<Condition> conditions = new ArrayList<>();
        conditions.add(tenant(tenantId));
        conditions.add(scope(scope));
        if (filters != null) {
            if (filters.size() > 100) throw new IllegalArgumentException("At most one hundred secret filters are supported.");
            QueryFilter.validateRegexFilters(filters);
            filters.forEach(filter -> conditions.add(filter(filter, 0)));
        }
        return database.transactionResult(config -> {
            var context = DSL.using(config);
            var condition = DSL.and(conditions);
            var rows = context.select(TENANT, NAMESPACE, KEY, DESCRIPTION, VERSION, CREATED, UPDATED).from(SECRETS)
                .where(condition).orderBy(NAMESPACE.asc(), KEY.asc(), ID.asc()).limit(size).offset((int) offset)
                .fetch(JdbcManagedSecretRepository::metadata);
            return new ArrayListTotal<>(rows, context.fetchCount(SECRETS, condition));
        });
    }

    @Override
    public boolean create(EncryptedSecret secret) {
        var metadata = secret.metadata();
        String id = SecretIdentifiers.id(metadata.tenantId(), metadata.namespace(), metadata.key());
        try {
            return database.transactionResult(config -> DSL.using(config).insertInto(SECRETS)
                .columns(ID, TENANT, NAMESPACE, KEY, DESCRIPTION, VERSION, KEY_ID, CIPHERTEXT, CREATED, UPDATED)
                .values(id, metadata.tenantId(), metadata.namespace(), SecretIdentifiers.key(metadata.key()), metadata.description(), metadata.version(),
                    secret.keyId(), secret.ciphertext(), metadata.createdAt().toEpochMilli(), metadata.updatedAt().toEpochMilli()).execute() == 1);
        } catch (IntegrityConstraintViolationException failure) {
            if (isDuplicateKey(failure)) return false;
            throw failure;
        }
    }

    private static boolean isDuplicateKey(IntegrityConstraintViolationException failure) {
        if ("23505".equals(failure.sqlState())) return true;
        SQLException cause = failure.getCause(SQLException.class);
        return cause != null && "23000".equals(cause.getSQLState()) && cause.getErrorCode() == 1062;
    }

    @Override
    public boolean update(EncryptedSecret secret, String expectedVersion) {
        var metadata = secret.metadata();
        String id = SecretIdentifiers.id(metadata.tenantId(), metadata.namespace(), metadata.key());
        return database.transactionResult(config -> DSL.using(config).update(SECRETS)
            .set(DESCRIPTION, metadata.description()).set(VERSION, metadata.version()).set(KEY_ID, secret.keyId()).set(CIPHERTEXT, secret.ciphertext())
            .set(UPDATED, metadata.updatedAt().toEpochMilli()).where(ID.eq(id)).and(CaseSensitiveMatch.eq(VERSION, expectedVersion)).execute() == 1);
    }

    @Override
    public boolean delete(String tenantId, String namespace, String key, String expectedVersion) {
        String id = SecretIdentifiers.id(tenantId, namespace, key);
        return database.transactionResult(config -> DSL.using(config).deleteFrom(SECRETS).where(ID.eq(id)).and(CaseSensitiveMatch.eq(VERSION, expectedVersion)).execute() == 1);
    }

    @Override
    public List<EncryptedSecret> rotationBatch(String tenantId, String activeKey, String afterId, int size) {
        if (size < 1 || size > 1000 || afterId != null && !afterId.matches("[a-f0-9]{64}")) {
            throw new IllegalArgumentException("The secret rotation cursor or batch size is invalid.");
        }
        var condition = tenant(tenantId).and(KEY_ID.ne(activeKey));
        if (afterId != null) condition = condition.and(ID.gt(afterId));
        var selected = condition;
        return database.transactionResult(config -> DSL.using(config).selectFrom(SECRETS).where(selected)
            .orderBy(ID.asc()).limit(size).fetch(JdbcManagedSecretRepository::secret));
    }

    private static Condition tenant(String tenantId) {
        if (tenantId != null && !TenantIdValidator.isValid(tenantId)) throw new IllegalArgumentException("The secret tenant is invalid.");
        return tenantId == null ? TENANT.isNull() : CaseSensitiveMatch.eq(TENANT, tenantId);
    }

    private static Condition scope(AccessScope scope) {
        return switch (scope.kind()) {
            case GLOBAL -> DSL.noCondition();
            case DENY_ALL -> DSL.falseCondition();
            case NAMESPACES -> DSL.or(scope.namespaces().stream().map(namespace ->
                CaseSensitiveMatch.eq(NAMESPACE, namespace).or(CaseSensitiveMatch.startsWith(NAMESPACE, namespace + "."))).toList());
        };
    }

    private static Condition filter(QueryFilter filter, int depth) {
        if (depth > 16 || filter == null) throw new IllegalArgumentException("The secret search filter is invalid.");
        if (filter.isNode()) {
            if (filter.children().size() > 100) throw new IllegalArgumentException("At most one hundred secret filters are supported per group.");
            var children = filter.children().stream().map(child -> filter(child, depth + 1)).toList();
            return QueryFilter.Logical.OR == filter.logical() ? DSL.or(children) : DSL.and(children);
        }
        if (QueryFilter.Field.QUERY == filter.field()) {
            String value = string(filter.value());
            var matching = KEY.containsIgnoreCase(value).or(DSL.coalesce(DESCRIPTION, "").containsIgnoreCase(value));
            return switch (filter.operation()) {
                case EQUALS -> matching;
                case NOT_EQUALS -> matching.not();
                default -> throw new IllegalArgumentException("The secret query operator is unsupported.");
            };
        }
        if (QueryFilter.Field.NAMESPACE != filter.field()) throw new IllegalArgumentException("The secret search field is unsupported.");
        if (QueryFilter.Op.IN == filter.operation() || QueryFilter.Op.NOT_IN == filter.operation()) {
            List<?> values = filter.value() instanceof List<?> list ? list : Arrays.asList(string(filter.value()).split(","));
            if (values.size() > 100) throw new IllegalArgumentException("At most one hundred namespaces are supported in a filter.");
            var matching = DSL.or(values.stream().map(value -> CaseSensitiveMatch.eq(NAMESPACE, string(value))).toList());
            return QueryFilter.Op.IN == filter.operation() ? matching : matching.not();
        }
        String value = string(filter.value());
        return switch (filter.operation()) {
            case EQUALS -> CaseSensitiveMatch.eq(NAMESPACE, value);
            case NOT_EQUALS -> CaseSensitiveMatch.eq(NAMESPACE, value).not();
            case PREFIX -> CaseSensitiveMatch.eq(NAMESPACE, value).or(CaseSensitiveMatch.startsWith(NAMESPACE, value + "."));
            case STARTS_WITH -> CaseSensitiveMatch.startsWith(NAMESPACE, value);
            case ENDS_WITH -> NAMESPACE.endsWith(value);
            case CONTAINS -> NAMESPACE.contains(value);
            case REGEX -> NAMESPACE.likeRegex(value);
            default -> throw new IllegalArgumentException("The secret namespace operator is unsupported.");
        };
    }

    private static String string(Object value) {
        if (!(value instanceof String text) || text.length() > 1024) throw new IllegalArgumentException("Secret search values must be strings of at most 1024 characters.");
        return text;
    }

    private static SecretMetadata metadata(Record row) {
        return new SecretMetadata(row.get(TENANT), row.get(NAMESPACE), row.get(KEY), row.get(DESCRIPTION), row.get(VERSION),
            Instant.ofEpochMilli(row.get(CREATED)), Instant.ofEpochMilli(row.get(UPDATED)));
    }

    private static EncryptedSecret secret(Record row) {
        return new EncryptedSecret(metadata(row), row.get(KEY_ID), row.get(CIPHERTEXT));
    }

    private static Field<String> text(String name) {
        return DSL.field(DSL.name(name), String.class);
    }
}

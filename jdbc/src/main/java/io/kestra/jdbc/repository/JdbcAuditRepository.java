package io.kestra.jdbc.repository;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import org.jooq.Condition;
import org.jooq.Field;
import org.jooq.Record;
import org.jooq.Table;
import org.jooq.exception.IntegrityConstraintViolationException;
import org.jooq.impl.DSL;

import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditQuery;
import io.kestra.core.audit.AuditRepository;
import io.kestra.core.repositories.ArrayListTotal;
import io.kestra.core.repositories.RepositoryBean;
import io.kestra.core.serializers.JacksonMapper;
import io.kestra.jdbc.JooqDSLContextWrapper;
import io.kestra.jdbc.runner.JdbcRepositoryEnabled;

import io.micronaut.context.annotation.Requires;

@RepositoryBean
@JdbcRepositoryEnabled
@Requires(property = "kestra.server.identity.enabled", value = "true")
@Requires(property = "kestra.server.audit.enabled", notEquals = "false")
public class JdbcAuditRepository implements AuditRepository {
    private static final Table<?> EVENTS = DSL.table(DSL.name("audit_logs"));
    private static final Field<String> ID = text("id");
    private static final Field<Long> TIMESTAMP = DSL.field(DSL.name("timestamp"), Long.class);
    private static final Field<String> TENANT = text("tenant_id");
    private static final Field<String> CATEGORY = text("category");
    private static final Field<String> ACTION = text("action");
    private static final Field<String> RESOURCE = text("resource");
    private static final Field<String> NAMESPACE = text("namespace");
    private static final Field<String> RESOURCE_ID = text("resource_id");
    private static final Field<String> USER_ID = text("user_id");
    private static final Field<String> IP = text("ip_address");
    private static final Field<String> OUTCOME = text("outcome");
    private static final Field<Integer> STATUS = DSL.field(DSL.name("status"), Integer.class);
    private static final Field<String> OPERATION = text("operation");
    private static final Field<String> REQUEST_ID = text("request_id");
    private static final Field<String> CHANGE = text("account_change");
    private static final Field<String> CREDENTIAL = text("credential_id");
    private final JooqDSLContextWrapper database;

    public JdbcAuditRepository(JooqDSLContextWrapper database) {
        this.database = database;
    }

    @Override
    public boolean append(AuditEvent event) {
        try {
            return database.transactionResult(config -> DSL.using(config).insertInto(EVENTS)
                .columns(ID, TIMESTAMP, TENANT, CATEGORY, ACTION, RESOURCE, NAMESPACE, RESOURCE_ID, USER_ID, IP, OUTCOME, STATUS, OPERATION, REQUEST_ID, CHANGE, CREDENTIAL)
                .values(event.id(), event.timestamp().toEpochMilli(), event.tenantId(), event.category().name(), event.action().name(),
                    event.resource().name(), event.namespace(), event.resourceId(), event.userId(), event.ipAddress(), event.outcome().name(),
                    event.status(), event.operation(), event.requestId(), json(event.accountChange()), event.credentialId()).execute() == 1);
        } catch (IntegrityConstraintViolationException failure) {
            boolean exists = database.transactionResult(config -> DSL.using(config).fetchExists(EVENTS, ID.eq(event.id())));
            if (exists) {
                return false;
            }
            throw failure;
        }
    }

    @Override
    public ArrayListTotal<AuditEvent> find(String tenantId, AuditQuery query, int page, int size) {
        if (page < 1 || size < 1 || size > 1000) {
            throw new IllegalArgumentException("The page must be positive and the page size must be between 1 and 1000.");
        }
        long offset = ((long) page - 1) * size;
        if (offset > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("The requested page is too large.");
        }
        List<Condition> conditions = new ArrayList<>();
        conditions.add(tenantId == null ? TENANT.isNull() : TENANT.eq(tenantId));
        if (query.from() != null) conditions.add(TIMESTAMP.ge(ceilMillis(query.from())));
        if (query.to() != null) conditions.add(TIMESTAMP.lt(ceilMillis(query.to())));
        if (query.userId() != null) conditions.add(CaseSensitiveMatch.eq(USER_ID, query.userId()));
        if (query.namespace() != null) conditions.add(CaseSensitiveMatch.eq(NAMESPACE, query.namespace())
            .or(CaseSensitiveMatch.startsWith(NAMESPACE, query.namespace() + ".")));
        if (query.category() != null) conditions.add(CATEGORY.eq(query.category().name()));
        if (query.action() != null) conditions.add(ACTION.eq(query.action().name()));
        if (query.resource() != null) conditions.add(RESOURCE.eq(query.resource().name()));
        if (query.resourceId() != null) conditions.add(CaseSensitiveMatch.eq(RESOURCE_ID, query.resourceId()));
        if (query.outcome() != null) conditions.add(OUTCOME.eq(query.outcome().name()));
        return database.transactionResult(config -> {
            var context = DSL.using(config);
            Condition condition = DSL.and(conditions);
            List<AuditEvent> events = context.selectFrom(EVENTS).where(condition).orderBy(TIMESTAMP.desc(), ID.desc())
                .limit(size).offset((int) offset).fetch(JdbcAuditRepository::event);
            return new ArrayListTotal<>(events, context.fetchCount(EVENTS, condition));
        });
    }

    private static Field<String> text(String name) {
        return DSL.field(DSL.name(name), String.class);
    }

    private static long ceilMillis(Instant timestamp) {
        long millis = timestamp.toEpochMilli();
        return timestamp.getNano() % 1_000_000 == 0 ? millis : Math.addExact(millis, 1);
    }

    private static String json(AuditEvent.AccountChange change) {
        if (change == null) return null;
        try {
            return JacksonMapper.ofJson().writeValueAsString(change);
        } catch (IOException failure) {
            throw new IllegalStateException("The audit account change could not be written.", failure);
        }
    }

    private static AuditEvent.AccountChange change(String json) {
        if (json == null) return null;
        try {
            return JacksonMapper.ofJson().readValue(json, AuditEvent.AccountChange.class);
        } catch (IOException failure) {
            throw new IllegalStateException("The audit account change could not be read.", failure);
        }
    }

    private static AuditEvent event(Record row) {
        return new AuditEvent(row.get(ID), Instant.ofEpochMilli(row.get(TIMESTAMP)), row.get(TENANT),
            AuditEvent.Category.valueOf(row.get(CATEGORY)), AuditEvent.Action.valueOf(row.get(ACTION)), AuditEvent.Resource.valueOf(row.get(RESOURCE)),
            row.get(NAMESPACE), row.get(RESOURCE_ID), row.get(USER_ID), row.get(IP), AuditEvent.Outcome.valueOf(row.get(OUTCOME)),
            row.get(STATUS), row.get(OPERATION), row.get(REQUEST_ID), change(row.get(CHANGE)), row.get(CREDENTIAL));
    }
}

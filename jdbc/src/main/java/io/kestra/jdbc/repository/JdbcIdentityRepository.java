package io.kestra.jdbc.repository;

import java.time.Instant;
import java.io.IOException;
import java.util.Optional;
import java.util.List;

import org.jooq.Field;
import org.jooq.Record;
import org.jooq.Table;
import org.jooq.exception.IntegrityConstraintViolationException;
import org.jooq.impl.DSL;

import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalSession;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.serializers.JacksonMapper;
import io.kestra.core.repositories.ArrayListTotal;
import io.kestra.core.repositories.RepositoryBean;
import io.kestra.jdbc.JooqDSLContextWrapper;
import io.kestra.jdbc.runner.JdbcRepositoryEnabled;

import io.micronaut.context.annotation.Requires;

@RepositoryBean
@JdbcRepositoryEnabled
@Requires(property = "kestra.server.identity.enabled", value = "true")
public class JdbcIdentityRepository implements IdentityRepository {
    private static final Table<?> USERS = DSL.table(DSL.name("identity_users"));
    private static final Table<?> SESSIONS = DSL.table(DSL.name("identity_sessions"));
    private static final Field<String> ID = DSL.field(DSL.name("id"), String.class);
    private static final Field<String> EMAIL = DSL.field(DSL.name("email"), String.class);
    private static final Field<String> NAME = DSL.field(DSL.name("name"), String.class);
    private static final Field<String> SALT = DSL.field(DSL.name("password_salt"), String.class);
    private static final Field<String> HASH = DSL.field(DSL.name("password_hash"), String.class);
    private static final Field<String> VERSION = DSL.field(DSL.name("auth_version"), String.class);
    private static final Field<Boolean> OWNER = DSL.field(DSL.name("is_owner"), Boolean.class);
    private static final Field<Boolean> DISABLED = DSL.field(DSL.name("disabled"), Boolean.class);
    private static final Field<Long> CREATED = DSL.field(DSL.name("created_at"), Long.class);
    private static final Field<String> ROLE = DSL.field(DSL.name("role"), String.class);
    private static final Field<String> NAMESPACES = DSL.field(DSL.name("namespaces"), String.class);
    private static final Field<String> TOKEN = DSL.field(DSL.name("token_hash"), String.class);
    private static final Field<String> USER_ID = DSL.field(DSL.name("user_id"), String.class);
    private static final Field<Long> EXPIRES = DSL.field(DSL.name("expires_at"), Long.class);

    private final JooqDSLContextWrapper database;

    public JdbcIdentityRepository(JooqDSLContextWrapper database) {
        this.database = database;
    }

    @Override
    public Optional<LocalUser> findById(String id) {
        return database.transactionResult(config -> DSL.using(config).selectFrom(USERS)
            .where(ID.eq(id)).fetchOptional().map(JdbcIdentityRepository::user));
    }

    @Override
    public Optional<LocalUser> findByEmail(String email) {
        return database.transactionResult(config -> DSL.using(config).selectFrom(USERS)
            .where(EMAIL.eq(email)).fetchOptional().map(JdbcIdentityRepository::user));
    }

    @Override
    public ArrayListTotal<LocalUser> findAll(int page, int size) {
        return database.transactionResult(config -> {
            var context = DSL.using(config);
            var users = context.selectFrom(USERS).orderBy(EMAIL.asc())
                .limit(size).offset((page - 1) * size).fetch(JdbcIdentityRepository::user);
            return new ArrayListTotal<>(users, context.fetchCount(USERS));
        });
    }

    @Override
    public boolean create(LocalUser user) {
        try {
            return database.transactionResult(config -> DSL.using(config).insertInto(USERS)
                .columns(ID, EMAIL, NAME, SALT, HASH, VERSION, OWNER, DISABLED, CREATED, ROLE, NAMESPACES)
                .values(user.id(), user.email(), user.name(), user.passwordSalt(), user.passwordHash(), user.authVersion(),
                    user.owner(), user.disabled(), user.createdAt().toEpochMilli(), user.role().name(), namespaces(user.namespaces()))
                .execute() == 1);
        } catch (IntegrityConstraintViolationException e) {
            if (findById(user.id()).isPresent() || findByEmail(user.email()).isPresent()) {
                return false;
            }
            throw e;
        }
    }

    @Override
    public boolean update(LocalUser user, String expectedAuthVersion) {
        return database.transactionResult(config -> DSL.using(config).update(USERS)
            .set(NAME, user.name()).set(SALT, user.passwordSalt()).set(HASH, user.passwordHash())
            .set(VERSION, user.authVersion()).set(DISABLED, user.disabled())
            .set(ROLE, user.role().name()).set(NAMESPACES, namespaces(user.namespaces()))
            .where(ID.eq(user.id()).and(VERSION.eq(expectedAuthVersion))).execute() == 1);
    }

    @Override
    public void createSession(LocalSession session) {
        database.transaction(config -> DSL.using(config).insertInto(SESSIONS)
            .columns(TOKEN, USER_ID, VERSION, EXPIRES)
            .values(session.tokenHash(), session.userId(), session.authVersion(), session.expiresAt().toEpochMilli())
            .execute());
    }

    @Override
    public Optional<LocalUser> findSessionUser(String tokenHash, Instant now) {
        return database.transactionResult(config -> DSL.using(config).select(USERS.asterisk())
            .from(USERS).join(SESSIONS).on(ID.eq(USER_ID)
                .and(DSL.field(DSL.name("identity_users", "auth_version"), String.class)
                    .eq(DSL.field(DSL.name("identity_sessions", "auth_version"), String.class))))
            .where(TOKEN.eq(tokenHash).and(EXPIRES.gt(now.toEpochMilli())).and(DISABLED.isFalse()))
            .fetchOptional().map(JdbcIdentityRepository::user));
    }

    @Override
    public void deleteSession(String tokenHash) {
        database.transaction(config -> DSL.using(config).deleteFrom(SESSIONS).where(TOKEN.eq(tokenHash)).execute());
    }

    @Override
    public void deleteExpiredSessions(Instant now) {
        database.transaction(config -> {
            var context = DSL.using(config);
            var expired = context.select(TOKEN).from(SESSIONS).where(EXPIRES.le(now.toEpochMilli()))
                .orderBy(EXPIRES.asc()).limit(100).fetch(TOKEN);
            if (!expired.isEmpty()) {
                context.deleteFrom(SESSIONS).where(TOKEN.in(expired)).execute();
            }
        });
    }

    private static LocalUser user(Record row) {
        return new LocalUser(row.get(ID), row.get(EMAIL), row.get(NAME), row.get(SALT), row.get(HASH), row.get(VERSION),
            Boolean.TRUE.equals(row.get(OWNER)), Boolean.TRUE.equals(row.get(DISABLED)), Instant.ofEpochMilli(row.get(CREATED)),
            LocalRole.valueOf(row.get(ROLE)), namespaces(row.get(NAMESPACES)));
    }

    private static String namespaces(List<String> namespaces) {
        try {
            return JacksonMapper.ofJson().writeValueAsString(namespaces);
        } catch (IOException e) {
            throw new IllegalStateException("The account's namespace grants could not be saved.", e);
        }
    }

    private static List<String> namespaces(String json) {
        try {
            return JacksonMapper.ofJson().readValue(json, JacksonMapper.ofJson().getTypeFactory().constructCollectionType(List.class, String.class));
        } catch (IOException e) {
            throw new IllegalStateException("The account's namespace grants could not be read.", e);
        }
    }
}

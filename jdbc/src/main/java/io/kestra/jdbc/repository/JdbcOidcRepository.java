package io.kestra.jdbc.repository;

import java.time.Instant;
import java.util.Optional;

import org.jooq.DSLContext;
import org.jooq.Field;
import org.jooq.Record;
import org.jooq.Table;
import org.jooq.exception.IntegrityConstraintViolationException;
import org.jooq.impl.DSL;

import io.kestra.core.identity.ExternalIdentity;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.identity.OidcFlow;
import io.kestra.core.identity.OidcRepository;
import io.kestra.core.repositories.ArrayListTotal;
import io.kestra.core.repositories.RepositoryBean;
import io.kestra.core.utils.IdUtils;
import io.kestra.jdbc.JooqDSLContextWrapper;
import io.kestra.jdbc.runner.JdbcRepositoryEnabled;

import io.micronaut.context.annotation.Requires;

@RepositoryBean
@JdbcRepositoryEnabled
@Requires(property = "kestra.server.identity.enabled", value = "true")
@Requires(property = "kestra.server.identity.oidc.enabled", value = "true")
public class JdbcOidcRepository implements OidcRepository {
    private static final Table<?> FLOWS = DSL.table(DSL.name("identity_oidc_flows"));
    private static final Table<?> IDENTITIES = DSL.table(DSL.name("identity_external_identities"));
    private static final Table<?> USERS = DSL.table(DSL.name("identity_users"));
    private static final Table<?> SESSIONS = DSL.table(DSL.name("identity_sessions"));
    private static final Field<String> STATE = text("state_hash");
    private static final Field<String> BROWSER = text("browser_hash");
    private static final Field<String> PROVIDER = text("provider_id");
    private static final Field<String> NONCE = text("nonce");
    private static final Field<String> VERIFIER = text("verifier");
    private static final Field<Long> EXPIRES = DSL.field(DSL.name("expires_at"), Long.class);
    private static final Field<String> MODE = text("mode");
    private static final Field<String> USER_ID = text("user_id");
    private static final Field<String> VERSION = text("auth_version");
    private static final Field<String> SESSION = text("session_hash");
    private static final Field<String> CONFIGURATION = text("configuration_hash");
    private static final Field<String> RETURN = text("return_path");
    private static final Field<String> ID = text("id");
    private static final Field<String> ISSUER = text("issuer");
    private static final Field<String> SUBJECT = text("subject");
    private static final Field<Long> CREATED = DSL.field(DSL.name("created_at"), Long.class);
    private final JooqDSLContextWrapper database;

    public JdbcOidcRepository(JooqDSLContextWrapper database) {
        this.database = database;
    }

    @Override
    public void createFlow(OidcFlow flow) {
        database.transaction(config -> DSL.using(config).insertInto(FLOWS)
            .columns(STATE, BROWSER, PROVIDER, NONCE, VERIFIER, EXPIRES, MODE, USER_ID, VERSION, SESSION, CONFIGURATION, RETURN)
            .values(flow.stateHash(), flow.browserHash(), flow.providerId(), flow.nonce(), flow.verifier(), flow.expiresAt().toEpochMilli(),
                flow.mode().name(), flow.userId(), flow.authVersion(), flow.sessionHash(), flow.configurationHash(), flow.returnPath()).execute());
    }

    @Override
    public Optional<OidcFlow> consumeFlow(String stateHash, String browserHash, String providerId, Instant now) {
        return database.transactionResult(config -> {
            var context = DSL.using(config);
            var row = context.selectFrom(FLOWS).where(STATE.eq(stateHash)).and(BROWSER.eq(browserHash))
                .and(PROVIDER.eq(providerId)).and(EXPIRES.gt(now.toEpochMilli())).forUpdate().fetchOptional();
            if (row.isEmpty()) return Optional.empty();
            context.deleteFrom(FLOWS).where(STATE.eq(stateHash)).execute();
            var value = row.get();
            return Optional.of(new OidcFlow(value.get(STATE), value.get(BROWSER), value.get(PROVIDER), value.get(NONCE), value.get(VERIFIER),
                Instant.ofEpochMilli(value.get(EXPIRES)), OidcFlow.Mode.valueOf(value.get(MODE)), value.get(USER_ID), value.get(VERSION), value.get(SESSION), value.get(CONFIGURATION), value.get(RETURN)));
        });
    }

    @Override
    public void deleteExpiredFlows(Instant now) {
        database.transaction(config -> {
            var context = DSL.using(config);
            var expired = context.select(STATE).from(FLOWS).where(EXPIRES.le(now.toEpochMilli())).orderBy(EXPIRES.asc()).limit(100).fetch(STATE);
            if (!expired.isEmpty()) context.deleteFrom(FLOWS).where(STATE.in(expired)).execute();
        });
    }

    @Override
    public Optional<ExternalIdentity> findIdentity(String issuer, String subject) {
        return database.transactionResult(config -> DSL.using(config).selectFrom(IDENTITIES)
            .where(ID.eq(ExternalIdentity.key(issuer, subject))).fetchOptional().map(JdbcOidcRepository::identity));
    }

    @Override
    public Optional<LocalUser> findUserByIdentity(String issuer, String subject) {
        return database.transactionResult(config -> DSL.using(config).select(USERS.asterisk()).from(USERS)
            .join(IDENTITIES).on(DSL.field(DSL.name("identity_users", "id"), String.class)
                .eq(DSL.field(DSL.name("identity_external_identities", "user_id"), String.class)))
            .where(DSL.field(DSL.name("identity_external_identities", "id"), String.class).eq(ExternalIdentity.key(issuer, subject)))
            .fetchOptional().map(JdbcIdentityRepository::user));
    }

    @Override
    public ArrayListTotal<ExternalIdentity> findByUser(String userId, int page, int size) {
        long offset = ((long) page - 1) * size;
        if (page < 1 || size < 1 || size > 1000 || offset > Integer.MAX_VALUE) throw new IllegalArgumentException("The requested identity page is invalid.");
        return database.transactionResult(config -> {
            var context = DSL.using(config);
            var condition = USER_ID.eq(userId);
            return new ArrayListTotal<>(context.selectFrom(IDENTITIES).where(condition).orderBy(CREATED.desc(), ID.asc())
                .limit(size).offset((int) offset).fetch(JdbcOidcRepository::identity), context.fetchCount(IDENTITIES, condition));
        });
    }

    @Override
    public Optional<LocalUser> link(ExternalIdentity identity, String expectedAuthVersion, String sessionHash, Instant now) {
        try {
            return database.transactionResult(config -> {
                var context = DSL.using(config);
                var user = lockUser(context, identity.userId(), expectedAuthVersion);
                if (user.isEmpty()) return Optional.empty();
                var session = context.select(text("token_hash")).from(SESSIONS)
                    .where(text("token_hash").eq(sessionHash)).and(USER_ID.eq(identity.userId()))
                    .and(VERSION.eq(expectedAuthVersion)).and(EXPIRES.gt(now.toEpochMilli())).forUpdate().fetchOptional();
                if (session.isEmpty()) return Optional.empty();
                if (context.fetchExists(IDENTITIES, ID.eq(identity.id()).or(USER_ID.eq(identity.userId()).and(PROVIDER.eq(identity.providerId()))))) return Optional.empty();
                context.insertInto(IDENTITIES).columns(ID, ISSUER, SUBJECT, PROVIDER, USER_ID, CREATED)
                    .values(identity.id(), identity.issuer(), identity.subject(), identity.providerId(), identity.userId(), identity.createdAt().toEpochMilli()).execute();
                return Optional.of(rotate(context, user.get()));
            });
        } catch (IntegrityConstraintViolationException failure) {
            if (findIdentity(identity.issuer(), identity.subject()).isPresent()) return Optional.empty();
            throw failure;
        }
    }

    @Override
    public Optional<LocalUser> unlink(String userId, String identityId, String expectedAuthVersion) {
        return database.transactionResult(config -> {
            var context = DSL.using(config);
            var user = lockUser(context, userId, expectedAuthVersion);
            if (user.isEmpty()) return Optional.empty();
            int deleted = context.deleteFrom(IDENTITIES).where(ID.eq(identityId)).and(USER_ID.eq(userId)).execute();
            return 0 == deleted ? Optional.empty() : Optional.of(rotate(context, user.get()));
        });
    }

    private static Optional<LocalUser> lockUser(DSLContext context, String userId, String version) {
        return context.selectFrom(USERS).where(ID.eq(userId)).forUpdate().fetchOptional().map(JdbcIdentityRepository::user)
            .filter(user -> !user.owner() && !user.disabled() && user.authVersion().equals(version));
    }

    private static LocalUser rotate(DSLContext context, LocalUser user) {
        String version = IdUtils.create();
        context.update(USERS).set(VERSION, version).where(ID.eq(user.id())).execute();
        return new LocalUser(user.id(), user.email(), user.name(), user.passwordSalt(), user.passwordHash(), version,
            user.owner(), user.disabled(), user.createdAt(), user.role(), user.namespaces());
    }

    private static ExternalIdentity identity(Record row) {
        return new ExternalIdentity(row.get(ISSUER), row.get(SUBJECT), row.get(PROVIDER), row.get(USER_ID), Instant.ofEpochMilli(row.get(CREATED)));
    }

    private static Field<String> text(String name) {
        return DSL.field(DSL.name(name), String.class);
    }
}

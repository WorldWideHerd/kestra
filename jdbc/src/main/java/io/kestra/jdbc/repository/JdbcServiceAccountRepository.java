package io.kestra.jdbc.repository;

import java.io.IOException;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import io.kestra.core.identity.*;
import io.kestra.core.repositories.ArrayListTotal;
import io.kestra.core.repositories.RepositoryBean;
import io.kestra.core.serializers.JacksonMapper;
import io.kestra.jdbc.JooqDSLContextWrapper;
import io.kestra.jdbc.runner.JdbcRepositoryEnabled;
import io.micronaut.context.annotation.Requires;
import org.jooq.DSLContext;
import org.jooq.Field;
import org.jooq.Record;
import org.jooq.Table;
import org.jooq.impl.DSL;

@RepositoryBean
@JdbcRepositoryEnabled
@Requires(property = "kestra.server.identity.enabled", value = "true")
public class JdbcServiceAccountRepository implements ServiceAccountRepository {
    private static final Table<?> ACCOUNTS = DSL.table(DSL.name("identity_service_accounts"));
    private static final Table<?> TOKENS = DSL.table(DSL.name("identity_api_tokens"));
    private static final Field<String> ID = text("id");
    private static final Field<String> NAME = text("name");
    private static final Field<String> DESCRIPTION = text("description");
    private static final Field<String> ROLE = text("role");
    private static final Field<String> NAMESPACES = text("namespaces");
    private static final Field<Boolean> DISABLED = DSL.field(DSL.name("disabled"), Boolean.class);
    private static final Field<String> VERSION = text("auth_version");
    private static final Field<Long> CREATED = number("created_at");
    private static final Field<Long> UPDATED = number("updated_at");
    private static final Field<String> ACCOUNT_ID = text("account_id");
    private static final Field<String> HASH = text("token_hash");
    private static final Field<String> SCOPES = text("scopes");
    private static final Field<Long> EXPIRES = number("expires_at");
    private static final Field<Long> REVOKED = number("revoked_at");
    private final JooqDSLContextWrapper database;

    public JdbcServiceAccountRepository(JooqDSLContextWrapper database) {
        this.database = database;
    }

    @Override
    public Optional<LocalServiceAccount> find(String id) {
        return database.transactionResult(config -> DSL.using(config).selectFrom(ACCOUNTS).where(CaseSensitiveMatch.eq(ID, id))
            .fetchOptional().map(JdbcServiceAccountRepository::account));
    }

    @Override
    public ArrayListTotal<LocalServiceAccount> list(int page, int size) {
        int offset = offset(page, size);
        return database.transactionResult(config -> {
            var context = DSL.using(config);
            return new ArrayListTotal<>(context.selectFrom(ACCOUNTS).orderBy(CREATED.desc(), ID.asc()).limit(size).offset(offset)
                .fetch(JdbcServiceAccountRepository::account), context.fetchCount(ACCOUNTS));
        });
    }

    @Override
    public void create(LocalServiceAccount account) {
        database.transaction(config -> DSL.using(config).insertInto(ACCOUNTS)
            .columns(ID, NAME, DESCRIPTION, ROLE, NAMESPACES, DISABLED, VERSION, CREATED, UPDATED)
            .values(account.id(), account.name(), account.description(), account.role().name(), json(account.namespaces()), account.disabled(),
                account.version(), account.createdAt().toEpochMilli(), account.updatedAt().toEpochMilli()).execute());
    }

    @Override
    public boolean update(LocalServiceAccount account, String expectedVersion) {
        return database.transactionResult(config -> {
            var context = DSL.using(config);
            boolean changed = context.update(ACCOUNTS)
            .set(NAME, account.name()).set(DESCRIPTION, account.description()).set(ROLE, account.role().name())
            .set(NAMESPACES, json(account.namespaces())).set(DISABLED, account.disabled()).set(VERSION, account.version())
            .set(UPDATED, account.updatedAt().toEpochMilli()).where(CaseSensitiveMatch.eq(ID, account.id()))
            .and(CaseSensitiveMatch.eq(VERSION, expectedVersion)).execute() == 1;
            if (changed) context.update(TOKENS).set(REVOKED, account.updatedAt().toEpochMilli())
                .where(CaseSensitiveMatch.eq(ACCOUNT_ID, account.id())).and(REVOKED.isNull()).execute();
            return changed;
        });
    }

    @Override
    public boolean delete(String id, String expectedVersion) {
        return database.transactionResult(config -> DSL.using(config).deleteFrom(ACCOUNTS).where(CaseSensitiveMatch.eq(ID, id))
            .and(CaseSensitiveMatch.eq(VERSION, expectedVersion)).execute() == 1);
    }

    @Override
    public ArrayListTotal<ServiceAccountToken> tokens(String accountId, int page, int size) {
        int offset = offset(page, size);
        return database.transactionResult(config -> {
            var context = DSL.using(config);
            var condition = CaseSensitiveMatch.eq(ACCOUNT_ID, accountId);
            return new ArrayListTotal<>(context.selectFrom(TOKENS).where(condition).orderBy(CREATED.desc(), ID.asc())
                .limit(size).offset(offset).fetch(JdbcServiceAccountRepository::token), context.fetchCount(TOKENS, condition));
        });
    }

    @Override
    public Optional<ServiceAccountToken> token(String accountId, String id) {
        return database.transactionResult(config -> DSL.using(config).selectFrom(TOKENS).where(CaseSensitiveMatch.eq(ACCOUNT_ID, accountId))
            .and(CaseSensitiveMatch.eq(ID, id)).fetchOptional().map(JdbcServiceAccountRepository::token));
    }

    @Override
    public boolean issue(ServiceAccountToken token, String replacing, Instant now) {
        return database.transactionResult(config -> {
            var context = DSL.using(config);
            var account = context.selectFrom(ACCOUNTS).where(CaseSensitiveMatch.eq(ID, token.accountId())).forUpdate()
                .fetchOptional().map(JdbcServiceAccountRepository::account);
            if (account.isEmpty() || account.get().disabled() || !account.get().version().equals(token.accountVersion())) return false;
            if (replacing != null && context.update(TOKENS).set(REVOKED, now.toEpochMilli())
                .where(CaseSensitiveMatch.eq(ACCOUNT_ID, token.accountId())).and(CaseSensitiveMatch.eq(ID, replacing))
                .and(CaseSensitiveMatch.eq(VERSION, token.accountVersion())).and(REVOKED.isNull()).and(EXPIRES.gt(now.toEpochMilli()))
                .execute() != 1) return false;
            context.insertInto(TOKENS).columns(ID, ACCOUNT_ID, NAME, HASH, VERSION, SCOPES, NAMESPACES, CREATED, EXPIRES, REVOKED)
                .values(token.id(), token.accountId(), token.name(), token.tokenHash(), token.accountVersion(),
                    json(token.scopes().stream().map(Enum::name).sorted().toList()), json(token.namespaces()),
                    token.createdAt().toEpochMilli(), token.expiresAt().toEpochMilli(), null).execute();
            return true;
        });
    }

    @Override
    public boolean revoke(String accountId, String id, Instant now) {
        return database.transactionResult(config -> {
            var context = DSL.using(config);
            if (context.select(ID).from(ACCOUNTS).where(CaseSensitiveMatch.eq(ID, accountId)).forUpdate().fetchOptional().isEmpty()) return false;
            var condition = CaseSensitiveMatch.eq(ACCOUNT_ID, accountId).and(CaseSensitiveMatch.eq(ID, id));
            var token = context.select(REVOKED).from(TOKENS).where(condition).fetchOptional();
            if (token.isEmpty()) return false;
            if (token.get().get(REVOKED) != null) return true;
            return context.update(TOKENS).set(REVOKED, now.toEpochMilli()).where(condition).execute() == 1;
        });
    }

    @Override
    public Optional<ServiceAccountCredentials> authenticate(String hash, Instant now) {
        return database.transactionResult(config -> credentials(DSL.using(config), CaseSensitiveMatch.eq(HASH, hash), now));
    }

    @Override
    public Optional<ServiceAccountCredentials> credentials(String accountId, String tokenId, Instant now) {
        return database.transactionResult(config -> credentials(DSL.using(config), CaseSensitiveMatch.eq(ID, tokenId)
            .and(CaseSensitiveMatch.eq(ACCOUNT_ID, accountId)), now));
    }

    private static Optional<ServiceAccountCredentials> credentials(DSLContext context, org.jooq.Condition condition, Instant now) {
        return context.selectFrom(TOKENS).where(condition).and(REVOKED.isNull()).and(EXPIRES.gt(now.toEpochMilli()))
            .fetchOptional().map(JdbcServiceAccountRepository::token).flatMap(token -> context.selectFrom(ACCOUNTS)
                .where(CaseSensitiveMatch.eq(ID, token.accountId())).and(DISABLED.isFalse()).and(CaseSensitiveMatch.eq(VERSION, token.accountVersion()))
                .fetchOptional().map(JdbcServiceAccountRepository::account)
                .filter(account -> LocalRole.ADMIN != account.role() && token.scopes().contains(ApiTokenScope.READ))
                .map(account -> new ServiceAccountCredentials(account, token)));
    }

    private static LocalServiceAccount account(Record row) {
        return new LocalServiceAccount(row.get(ID), row.get(NAME), row.get(DESCRIPTION), LocalRole.valueOf(row.get(ROLE)), list(row.get(NAMESPACES)),
            Boolean.TRUE.equals(row.get(DISABLED)), row.get(VERSION), Instant.ofEpochMilli(row.get(CREATED)), Instant.ofEpochMilli(row.get(UPDATED)));
    }

    private static ServiceAccountToken token(Record row) {
        Long revoked = row.get(REVOKED);
        return new ServiceAccountToken(row.get(ID), row.get(ACCOUNT_ID), row.get(NAME), row.get(HASH), row.get(VERSION),
            list(row.get(SCOPES)).stream().map(ApiTokenScope::valueOf).collect(Collectors.toSet()), list(row.get(NAMESPACES)),
            Instant.ofEpochMilli(row.get(CREATED)), Instant.ofEpochMilli(row.get(EXPIRES)), revoked == null ? null : Instant.ofEpochMilli(revoked));
    }

    private static String json(List<String> value) {
        try { return JacksonMapper.ofJson().writeValueAsString(value); }
        catch (IOException failure) { throw new IllegalStateException("The service account permissions could not be saved.", failure); }
    }

    private static List<String> list(String value) {
        try { return JacksonMapper.ofJson().readValue(value, JacksonMapper.ofJson().getTypeFactory().constructCollectionType(List.class, String.class)); }
        catch (IOException failure) { throw new IllegalStateException("The service account permissions could not be read.", failure); }
    }

    private static int offset(int page, int size) {
        long offset = ((long) page - 1) * size;
        if (page < 1 || size < 1 || size > 1000 || offset > Integer.MAX_VALUE) throw new IllegalArgumentException("The requested account page is invalid.");
        return (int) offset;
    }

    private static Field<String> text(String name) { return DSL.field(DSL.name(name), String.class); }
    private static Field<Long> number(String name) { return DSL.field(DSL.name(name), Long.class); }
}

package io.kestra.webserver.services.identity;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;

import io.kestra.core.events.Actor;
import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditService;
import io.kestra.core.exceptions.ValidationErrorException;
import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalSession;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.repositories.ArrayListTotal;
import io.kestra.core.utils.AuthUtils;
import io.kestra.core.utils.Hashing;
import io.kestra.core.utils.IdUtils;
import io.kestra.webserver.configuration.CookiesConfiguration;
import io.kestra.webserver.services.BasicAuthService;

import io.micronaut.context.annotation.Context;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.cookie.SameSite;
import io.micronaut.http.exceptions.HttpStatusException;
import jakarta.annotation.PostConstruct;
import jakarta.inject.Inject;

@Context
@Requires(property = "kestra.server.identity.enabled", value = "true")
@Requires(property = "micronaut.security.enabled", notEquals = "true")
@Requires(property = "kestra.server-type", pattern = "WEBSERVER|STANDALONE")
public class IdentityService {
    public static final String USER_ATTRIBUTE = "io.kestra.identity.user";
    public static final String SESSION_COOKIE = "KESTRA_SESSION";
    public static final String OWNER_ID = "local-owner";
    private static final Pattern EMAIL = Pattern.compile("^[^\\s@:]+@[^\\s@]+$");
    private static final Pattern PASSWORD = Pattern.compile("(?s)(?=.{8,256}$)(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9]).*");
    private static final SecureRandom RANDOM = new SecureRandom();

    private final IdentityRepository repository;
    private final BasicAuthService legacyAuth;
    private final IdentityConfiguration configuration;
    private final CookiesConfiguration cookies;
    private final Clock clock;
    private final Optional<AuditService> audit;
    private final String dummySalt = AuthUtils.generateSalt();
    private final String dummyHash = AuthUtils.hashPassword(dummySalt, IdUtils.create());
    private final Cache<String, AtomicInteger> attempts = Caffeine.newBuilder()
        .maximumSize(10_000).expireAfterWrite(Duration.ofMinutes(1)).build();
    private volatile boolean initialized;
    private final Optional<ServiceAccountService> serviceAccounts;
    private final OwnerBootstrapConfiguration ownerBootstrap;

    @Inject
    public IdentityService(IdentityRepository repository, BasicAuthService legacyAuth, IdentityConfiguration configuration, CookiesConfiguration cookies,
        Optional<AuditService> audit, Optional<ServiceAccountService> serviceAccounts, OwnerBootstrapConfiguration ownerBootstrap) {
        this(repository, legacyAuth, configuration, cookies, Clock.systemUTC(), audit, serviceAccounts, ownerBootstrap);
    }

    public IdentityService(IdentityRepository repository, BasicAuthService legacyAuth, IdentityConfiguration configuration, CookiesConfiguration cookies, Optional<AuditService> audit) {
        this(repository, legacyAuth, configuration, cookies, Clock.systemUTC(), audit);
    }

    public IdentityService(IdentityRepository repository, BasicAuthService legacyAuth, IdentityConfiguration configuration, CookiesConfiguration cookies) {
        this(repository, legacyAuth, configuration, cookies, Clock.systemUTC());
    }

    IdentityService(IdentityRepository repository, BasicAuthService legacyAuth, IdentityConfiguration configuration, CookiesConfiguration cookies, Clock clock) {
        this(repository, legacyAuth, configuration, cookies, clock, Optional.empty());
    }

    IdentityService(IdentityRepository repository, BasicAuthService legacyAuth, IdentityConfiguration configuration, CookiesConfiguration cookies, Clock clock, Optional<AuditService> audit) {
        this(repository, legacyAuth, configuration, cookies, clock, audit, Optional.empty());
    }

    IdentityService(IdentityRepository repository, BasicAuthService legacyAuth, IdentityConfiguration configuration, CookiesConfiguration cookies, Clock clock,
        Optional<AuditService> audit, Optional<ServiceAccountService> serviceAccounts) {
        this(repository, legacyAuth, configuration, cookies, clock, audit, serviceAccounts, new OwnerBootstrapConfiguration(null, null));
    }

    IdentityService(IdentityRepository repository, BasicAuthService legacyAuth, IdentityConfiguration configuration, CookiesConfiguration cookies, Clock clock,
        Optional<AuditService> audit, Optional<ServiceAccountService> serviceAccounts, OwnerBootstrapConfiguration ownerBootstrap) {
        this.repository = repository;
        this.legacyAuth = legacyAuth;
        this.configuration = configuration;
        this.cookies = cookies;
        this.clock = clock;
        this.audit = audit;
        this.serviceAccounts = serviceAccounts;
        this.ownerBootstrap = ownerBootstrap;
    }

    @PostConstruct
    void bootstrapOwner() {
        isInitialized();
    }

    public boolean isInitialized() {
        if (initialized) {
            return true;
        }
        if (repository.findById(OWNER_ID).isPresent()) {
            initialized = true;
            return true;
        }
        if (ownerBootstrap.isConfigured()) {
            LocalUser owner;
            try {
                String email = normalizeEmail(ownerBootstrap.email());
                owner = newUser(OWNER_ID, email, email, ownerBootstrap.password(), true);
            } catch (ValidationErrorException failure) {
                throw new IllegalStateException("Invalid owner bootstrap settings. Set KESTRA_OWNER_EMAIL to a valid email address and KESTRA_OWNER_PASSWORD to 8 to 256 characters including uppercase and lowercase letters and a number.");
            }
            if (repository.create(owner)) {
                audit.ifPresent(service -> service.account(AuditEvent.Action.CREATE, null, null, owner, false));
            }
            initialized = repository.findById(OWNER_ID).isPresent();
            if (!initialized) {
                throw new IllegalStateException("The configured owner could not be created. Check for an existing account with the same email address.");
            }
            return true;
        }
        if (legacyAuth.isManagedByConfig() && !legacyAuth.validationErrors().isEmpty()) {
            throw new IllegalStateException("Invalid owner bootstrap settings in kestra.server.basic-auth. Configure a valid email address and a password containing 8 to 256 characters including uppercase and lowercase letters and a number.");
        }
        var legacy = legacyAuth.credentials();
        if (legacy != null && legacy.getPassword().startsWith("$2")) {
            String email = normalizeEmail(legacy.getUsername());
            // A fixed primary key makes migration and first-account setup mutually exclusive across nodes.
            LocalUser owner = new LocalUser(OWNER_ID, email, email, legacy.getSalt(), legacy.getPassword(), IdUtils.create(), true, false, clock.instant());
            if (repository.create(owner)) {
                audit.ifPresent(service -> service.account(AuditEvent.Action.CREATE, null, null, owner, false));
            }
            initialized = repository.findById(OWNER_ID).isPresent();
        }
        return initialized;
    }

    public LocalUser initialize(String email, String password) {
        if (isInitialized()) {
            throw new HttpStatusException(HttpStatus.CONFLICT, "Identity has already been initialized.");
        }
        LocalUser owner = newUser(OWNER_ID, email, normalizeEmail(email), password, true);
        if (!repository.create(owner)) {
            throw new HttpStatusException(HttpStatus.CONFLICT, "Identity has already been initialized.");
        }
        initialized = true;
        audit.ifPresent(service -> service.account(AuditEvent.Action.CREATE, owner, null, owner, true));
        return owner;
    }

    public Optional<LocalUser> authenticate(HttpRequest<?> request) {
        isInitialized();
        Optional<LocalUser> authenticated;
        var authorization = request.getHeaders().getAuthorization();
        if (authorization.isPresent()) {
            String header = authorization.get();
            if (header.regionMatches(true, 0, "Basic ", 0, 6)) {
                authenticated = authenticateBasic(request, header.substring(6));
            } else if (header.regionMatches(true, 0, "Bearer ", 0, 7)) {
                String token = header.substring(7);
                authenticated = token.startsWith(ServiceAccountService.TOKEN_PREFIX)
                    ? serviceAccounts.flatMap(service -> service.authenticate(request, token)) : findSession(token);
            } else {
                authenticated = Optional.empty();
            }
        } else {
            authenticated = sessionToken(request).flatMap(this::findSession);
        }
        authenticated.ifPresent(user -> request.setAttribute(USER_ATTRIBUTE, user));
        return authenticated;
    }

    public Optional<LocalUser> login(HttpRequest<?> request, String email, String password) {
        isInitialized();
        String normalized = email == null ? "" : email.trim().toLowerCase(Locale.ROOT);
        String key = Hashing.sha256Hex(normalized + "|" + request.getRemoteAddress().getAddress().getHostAddress());
        AtomicInteger counter = attempts.get(key, _ -> new AtomicInteger());
        if (counter.incrementAndGet() > 10) {
            counter.decrementAndGet();
            throw new HttpStatusException(HttpStatus.TOO_MANY_REQUESTS, "Too many sign-in attempts. Try again in one minute.");
        }
        if (normalized.length() > 256 || password == null || password.length() > 256) {
            return Optional.empty();
        }
        var user = repository.findByEmail(normalized);
        boolean matches = AuthUtils.matches(user.map(LocalUser::passwordSalt).orElse(dummySalt), password,
            user.map(LocalUser::passwordHash).orElse(dummyHash));
        if (!matches || user.isEmpty() || user.get().disabled()) {
            return Optional.empty();
        }
        attempts.invalidate(key);
        return user;
    }

    public LocalUser requireUser(HttpRequest<?> request) {
        return request.getAttribute(USER_ATTRIBUTE, LocalUser.class)
            .orElseThrow(() -> new HttpStatusException(HttpStatus.UNAUTHORIZED, "Authentication is required."));
    }

    public Optional<String> currentSessionHash(HttpRequest<?> request) {
        var authorization = request.getHeaders().getAuthorization();
        Optional<String> token = authorization.isPresent()
            ? authorization.filter(header -> header.regionMatches(true, 0, "Bearer ", 0, 7)).map(header -> header.substring(7))
            : sessionToken(request);
        return token.filter(value -> value.length() == 43).map(Hashing::sha256Hex)
            .filter(hash -> repository.findSessionUser(hash, clock.instant()).filter(user -> user.id().equals(requireUser(request).id())).isPresent());
    }

    public void requireOwner(HttpRequest<?> request) {
        if (!requireUser(request).owner()) {
            throw new HttpStatusException(HttpStatus.FORBIDDEN, "Only the identity owner can manage accounts.");
        }
    }

    public LocalUser requireAdministrator(HttpRequest<?> request) {
        LocalUser user = requireUser(request);
        if (LocalRole.ADMIN != user.role()) {
            IdentityAuthorizationService.forbidden();
        }
        return user;
    }

    public ArrayListTotal<LocalUser> listUsers(int page, int size) {
        return repository.findAll(page, size);
    }

    public LocalUser createUser(String email, String name, String password) {
        return createUser(null, email, name, password, LocalRole.VIEWER, List.of());
    }

    public LocalUser createUser(LocalUser administrator, String email, String name, String password, LocalRole role, List<String> namespaces) {
        LocalRole selectedRole = role == null ? LocalRole.VIEWER : role;
        if (administrator != null && (LocalRole.ADMIN != administrator.role() || !administrator.owner() && LocalRole.ADMIN == selectedRole)) {
            IdentityAuthorizationService.forbidden();
        }
        List<String> grants = IdentityAuthorizationService.validateNamespaces(selectedRole, namespaces);
        LocalUser basic = newUser(IdUtils.create(), email, name, password, false);
        LocalUser user = new LocalUser(basic.id(), basic.email(), basic.name(), basic.passwordSalt(), basic.passwordHash(),
            basic.authVersion(), false, false, basic.createdAt(), selectedRole, grants);
        if (!repository.create(user)) {
            throw new HttpStatusException(HttpStatus.CONFLICT, "An account with that email already exists.");
        }
        audit.ifPresent(service -> service.account(AuditEvent.Action.CREATE, administrator, null, user, true));
        return user;
    }

    public LocalUser updateUser(String id, String name, boolean disabled, String password) {
        return updateUser(null, id, name, disabled, password, null, null);
    }

    public LocalUser updateUser(LocalUser administrator, String id, String name, boolean disabled, String password, LocalRole role, List<String> namespaces) {
        LocalUser user = repository.findById(id)
            .orElseThrow(() -> new HttpStatusException(HttpStatus.NOT_FOUND, "The account does not exist."));
        if (user.owner()) {
            throw new HttpStatusException(HttpStatus.FORBIDDEN, "The identity owner must change their password through their own account.");
        }
        LocalRole selectedRole = role == null ? user.role() : role;
        if (administrator != null && (LocalRole.ADMIN != administrator.role() || !administrator.owner() &&
            (LocalRole.ADMIN == user.role() || LocalRole.ADMIN == selectedRole))) {
            IdentityAuthorizationService.forbidden();
        }
        List<String> grants = IdentityAuthorizationService.validateNamespaces(selectedRole, namespaces == null ? user.namespaces() : namespaces);
        String salt = password == null ? user.passwordSalt() : AuthUtils.generateSalt();
        if (password != null) {
            validatePassword(password);
        }
        LocalUser updated = new LocalUser(user.id(), user.email(), validateName(name), salt,
            password == null ? user.passwordHash() : AuthUtils.hashPassword(salt, password),
            IdUtils.create(), false, disabled, user.createdAt(), selectedRole, grants);
        update(user, updated);
        audit.ifPresent(service -> service.account(AuditEvent.Action.UPDATE, administrator, user, updated, password != null));
        return updated;
    }

    public LocalUser changePassword(LocalUser user, String currentPassword, String password) {
        if (currentPassword == null || currentPassword.length() > 256 || !AuthUtils.matches(user.passwordSalt(), currentPassword, user.passwordHash())) {
            throw new HttpStatusException(HttpStatus.FORBIDDEN, "The current password is incorrect.");
        }
        validatePassword(password);
        String salt = AuthUtils.generateSalt();
        LocalUser updated = new LocalUser(user.id(), user.email(), user.name(), salt, AuthUtils.hashPassword(salt, password),
            IdUtils.create(), user.owner(), false, user.createdAt(), user.role(), user.namespaces());
        update(user, updated);
        audit.ifPresent(service -> service.account(AuditEvent.Action.PASSWORD_CHANGE, user, user, updated, true));
        return updated;
    }

    public <T> MutableHttpResponse<T> signIn(HttpRequest<?> request, LocalUser user, MutableHttpResponse<T> response) {
        return signIn(request, user, response, false);
    }

    public <T> MutableHttpResponse<T> signIn(HttpRequest<?> request, LocalUser user, MutableHttpResponse<T> response, boolean requireSecure) {
        sessionToken(request).ifPresent(token -> repository.deleteSession(Hashing.sha256Hex(token)));
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        Instant expiry = clock.instant().plus(configuration.sessionTtl());
        repository.deleteExpiredSessions(clock.instant());
        repository.createSession(new LocalSession(Hashing.sha256Hex(token), user.id(), user.authVersion(), expiry));
        request.setAttribute(USER_ATTRIBUTE, user);
        return response.cookie(cookie(request, SESSION_COOKIE, token, true, configuration.sessionTtl().toSeconds(), requireSecure))
            .cookie(cookie(request, BasicAuthService.BASIC_AUTH_FLAG_COOKIE_NAME, "true", false, configuration.sessionTtl().toSeconds(), requireSecure))
            .cookie(cookie(request, BasicAuthService.BASIC_AUTH_COOKIE_NAME, "", true, 0, requireSecure))
            .header("Cache-Control", "no-store");
    }

    public <T> MutableHttpResponse<T> signOut(HttpRequest<?> request, MutableHttpResponse<T> response) {
        var authorization = request.getHeaders().getAuthorization();
        Optional<LocalUser> caller = authorization.isPresent()
            ? authorization.filter(header -> header.regionMatches(true, 0, "Bearer ", 0, 7)).flatMap(header -> findSession(header.substring(7)))
            : sessionToken(request).flatMap(this::findSession);
        caller.ifPresent(user -> request.setAttribute(USER_ATTRIBUTE, user));
        sessionToken(request).ifPresent(token -> repository.deleteSession(Hashing.sha256Hex(token)));
        request.getHeaders().getAuthorization().filter(header -> header.regionMatches(true, 0, "Bearer ", 0, 7))
            .ifPresent(header -> repository.deleteSession(Hashing.sha256Hex(header.substring(7))));
        return response.cookie(cookie(request, SESSION_COOKIE, "", true, 0))
            .cookie(cookie(request, BasicAuthService.BASIC_AUTH_FLAG_COOKIE_NAME, "", false, 0))
            .cookie(cookie(request, BasicAuthService.BASIC_AUTH_COOKIE_NAME, "", true, 0))
            .header("Cache-Control", "no-store");
    }

    public Actor actor(HttpRequest<?> request, LocalUser user) {
        return new Actor(user.id(), request.getRemoteAddress().getAddress().getHostAddress(), null,
            request.getAttribute(ServiceAccountService.TOKEN_ATTRIBUTE, String.class).orElse(null));
    }

    private Optional<LocalUser> authenticateBasic(HttpRequest<?> request, String encoded) {
        if (encoded.length() > 2048) {
            return Optional.empty();
        }
        try {
            String decoded = new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8);
            int separator = decoded.indexOf(':');
            return separator < 0 ? Optional.empty() : login(request, decoded.substring(0, separator), decoded.substring(separator + 1));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private Optional<String> sessionToken(HttpRequest<?> request) {
        return request.getCookies().findCookie(SESSION_COOKIE).map(Cookie::getValue);
    }

    private Optional<LocalUser> findSession(String token) {
        return token.length() == 43 ? repository.findSessionUser(Hashing.sha256Hex(token), clock.instant()) : Optional.empty();
    }

    private Cookie cookie(HttpRequest<?> request, String name, String value, boolean httpOnly, long maxAge) {
        return cookie(request, name, value, httpOnly, maxAge, false);
    }

    private Cookie cookie(HttpRequest<?> request, String name, String value, boolean httpOnly, long maxAge, boolean requireSecure) {
        return Cookie.of(name, value).path("/").httpOnly(httpOnly).secure(requireSecure || cookies.isSecure(request)).sameSite(SameSite.Strict).maxAge(maxAge);
    }

    private LocalUser newUser(String id, String email, String name, String password, boolean owner) {
        validatePassword(password);
        String salt = AuthUtils.generateSalt();
        return new LocalUser(id, normalizeEmail(email), validateName(name), salt, AuthUtils.hashPassword(salt, password),
            IdUtils.create(), owner, false, clock.instant());
    }

    private void update(LocalUser previous, LocalUser updated) {
        if (!repository.update(updated, previous.authVersion())) {
            throw new HttpStatusException(HttpStatus.CONFLICT, "The account changed. Reload it before trying again.");
        }
    }

    private static String normalizeEmail(String email) {
        String normalized = email == null ? "" : email.trim().toLowerCase(Locale.ROOT);
        if (normalized.length() > 256 || !EMAIL.matcher(normalized).matches()) {
            throw new ValidationErrorException(List.of("A valid email address is required."));
        }
        return normalized;
    }

    private static String validateName(String name) {
        if (name == null || name.isBlank() || name.length() > 256) {
            throw new ValidationErrorException(List.of("The account name must contain between 1 and 256 characters."));
        }
        return name.trim();
    }

    private static void validatePassword(String password) {
        if (password == null || !PASSWORD.matcher(password).matches()) {
            throw new ValidationErrorException(List.of("The password must contain 8 to 256 characters, including uppercase and lowercase letters and a number."));
        }
    }
}
